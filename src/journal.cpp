#include "relayup/journal.h"

#include "fault.h"
#include "relayup/base64.h"
#include "relayup/mini_json.h"
#include "relayup/path_utf8.h"
#include "relayup/provider.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <set>
#include <sstream>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace relayup {
namespace {

std::string string_member(const json::Value &root, std::string_view name)
{
    const auto *value = root.find(name);
    return value ? value->as_string() : std::string{};
}

bool is_sha256(std::string_view value)
{
    if (value.size() != 64)
        return false;
    for (const char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

// 已排序去重的两个集合做 ⊆ 判定（调用方保证两侧都过 normalize_preserved）。
bool is_subset(const std::vector<std::string> &candidate, const std::vector<std::string> &ceiling)
{
    return std::includes(ceiling.begin(), ceiling.end(), candidate.begin(), candidate.end());
}

Result<void> flush_path(const std::filesystem::path &path)
{
#ifdef _WIN32
    HANDLE file = CreateFileW(path.wstring().c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::Internal, "打开 journal 以落盘失败", "journal", false,
                          static_cast<int>(GetLastError()));
    const BOOL ok = FlushFileBuffers(file);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!ok)
        return make_error(ErrorCode::Internal, "journal flush 失败", "journal", false,
                          static_cast<int>(error));
#else
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0)
        return make_error(ErrorCode::Internal, "打开 journal 以落盘失败", "journal", false,
                          errno);
    const int result = ::fsync(fd);
    const int error = result == 0 ? 0 : errno;
    ::close(fd);
    if (result != 0)
        return make_error(ErrorCode::Internal, "journal fsync 失败", "journal", false, error);
#endif
    return {};
}

Result<void> flush_directory(const std::filesystem::path &path)
{
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_RDONLY
#ifdef O_DIRECTORY
                                           | O_DIRECTORY
#endif
    );
    if (fd >= 0) {
        (void)::fsync(fd);
        ::close(fd);
    }
#else
    (void)path;
#endif
    return {};
}

Result<void> replace_file(const std::filesystem::path &temp,
                          const std::filesystem::path &path)
{
#ifdef _WIN32
    // 杀毒/索引器可能在 journal 临时文件写完后短暂持有句柄，MoveFileEx 会以
    // ERROR_SHARING_VIOLATION / ERROR_ACCESS_DENIED 失败。这类是瞬态错误，
    // 短暂退避重试，避免把一次正常更新直接判失败。
    for (int attempt = 0; attempt < 10; ++attempt) {
        if (MoveFileExW(temp.wstring().c_str(), path.wstring().c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            return flush_directory(path.parent_path());
        const DWORD error = GetLastError();
        const bool transient = error == ERROR_ACCESS_DENIED ||
                               error == ERROR_SHARING_VIOLATION ||
                               error == ERROR_LOCK_VIOLATION;
        if (!transient || attempt == 9)
            return make_error(ErrorCode::Internal, "替换 journal 失败", "journal", false,
                              static_cast<int>(error));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
#else
    if (::rename(temp.c_str(), path.c_str()) != 0)
        return make_error(ErrorCode::Internal, "替换 journal 失败", "journal", false, errno);
#endif
    return flush_directory(path.parent_path());
}

} // namespace

std::string derive_update_id(std::string_view product, std::string_view manifest_raw,
                             std::string_view manifest_signature)
{
    std::string input("relayup-update-v2");
    input.push_back('\0');
    auto append = [&input](std::string_view part) {
        std::array<char, 8> length{};
        const std::uint64_t size = part.size();
        for (int i = 0; i < 8; ++i)
            length[static_cast<std::size_t>(i)] =
                static_cast<char>((size >> ((7 - i) * 8)) & 0xff);
        input.append(length.data(), length.size());
        input.append(part);
    };
    append(product);
    append(manifest_raw);
    append(manifest_signature);
    return sha256_hex(input);
}

std::vector<std::string> normalize_preserved(std::vector<std::string> paths)
{
    std::vector<std::string> out;
    out.reserve(paths.size());
    for (auto &relative : paths) {
        if (!relative.empty())
            out.push_back(std::move(relative));
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// 保留项的形状与 ApplyPolicy 侧同源：安装根内的安全相对路径。journal 侧再查一遍是
// 纵深防御——它只自述事务，不构成授权，但畸形条目不该一路走到搬运现场。助手配置的
// 上限同样过这里：装错的保留清单在 helper --check 就该红，而不是等用户点更新。
//
// 判定必须在任何平台上对同一串给出同一结论，所以绝对形先在字节层拒掉，不依赖原生 path
// 视角：Windows 的 is_absolute 把无盘符的 /example 判成"相对当前盘"而非绝对（STL 里
// root-relative 与 absolute 是两回事），POSIX 的原生判定又看不出 C:\ 与 \\server\ 是绝对
// 路径。两侧各漏一半，漏下来的差异会让同一申请在两侧得到不同的 journal 字节与不同的成败。
// 单字母加冒号（x:）在 POSIX 是合法文件名，这里按盘符一并拒：保留清单是运维登记的少数条目，
// 换来的是跨平台同结论。
bool is_safe_preserved_relative(std::string_view relative)
{
    if (relative.empty())
        return false;
    // 前导 / 或 \：POSIX 绝对、Windows 根相对与 UNC（\\server、\\?\）。
    if (relative.front() == '/' || relative.front() == '\\')
        return false;
    // 盘符前缀：C:\ 绝对、C: 当前盘根、C:foo 相对当前盘——都不在"安装根内"的语义里。
    const bool drive_prefixed = relative.size() >= 2 && relative[1] == ':' &&
                                ((relative[0] >= 'A' && relative[0] <= 'Z') ||
                                 (relative[0] >= 'a' && relative[0] <= 'z'));
    if (drive_prefixed)
        return false;
    const auto path = path_from_utf8(relative);
    if (path.is_absolute() || path.has_root_name() || path.has_root_directory() ||
        path.lexically_normal() != path)
        return false;
    for (const auto &part : path) {
        if (part == ".." || part == ".")
            return false;
    }
    return true;
}

Result<void> validate_journal_identity(const Journal &journal)
{
    if (journal.schema != kJournalSchemaVersion)
        return make_error(ErrorCode::Unsupported, "仅支持 journal schema 4", "journal");
    if (journal.product.empty() || journal.to_version.empty() || journal.to_build <= 0)
        return make_error(ErrorCode::InvalidJournal, "journal 缺少 product/version/build", "journal");
    if (!is_sha256(journal.artifact_sha256))
        return make_error(ErrorCode::InvalidJournal, "journal 产物 SHA-256 非法", "journal");
    if (journal.archive_sha256.empty() != !journal.archive_expanded_size.has_value() ||
        (!journal.archive_sha256.empty() && !is_sha256(journal.archive_sha256)))
        return make_error(ErrorCode::InvalidJournal,
                          "归档 journal 必须成对携带 SHA-256 和展开大小", "journal");
    if (journal.manifest_raw.empty() || journal.manifest_signature.empty())
        return make_error(ErrorCode::InvalidJournal, "v3 更新必须绑定签名清单", "journal");
    const std::string expected =
        derive_update_id(journal.product, journal.manifest_raw, journal.manifest_signature);
    if (journal.update_id != expected)
        return make_error(ErrorCode::InvalidJournal, "journal update_id 与签名绑定不一致", "journal");
    if (journal.install_mode != "tree" && journal.install_mode != "file")
        return make_error(ErrorCode::InvalidJournal, "install_mode 必须是 tree 或 file", "journal");
    if (journal.install_mode == "file") {
        const std::filesystem::path payload = path_from_utf8(journal.payload_file);
        if (journal.payload_file.empty() || payload.is_absolute() ||
            payload.lexically_normal() != payload || journal.payload_file.find("..") != std::string::npos)
            return make_error(ErrorCode::InvalidJournal, "单文件 payload_file 非法", "journal");
    }
    // file 模式逐文件覆盖，没有"整根换入后仍是旧内容"这回事：带清单即拒，
    // 不能静默忽略，否则宿主以为保了。
    if (journal.install_mode == "file" && !journal.preserved_paths.empty())
        return make_error(ErrorCode::InvalidJournal,
                          "file 模式不支持保留清单：没有整根换入，保留语义无处安放", "journal");
    if (journal.preserved_paths != normalize_preserved(journal.preserved_paths))
        return make_error(ErrorCode::InvalidJournal,
                          "preserved_paths 必须是排序去重后的规范形", "journal");
    if (journal.preserved_carried != normalize_preserved(journal.preserved_carried))
        return make_error(ErrorCode::InvalidJournal,
                          "preserved_carried 必须是排序去重后的规范形", "journal");
    for (const auto &relative : journal.preserved_paths) {
        if (!is_safe_preserved_relative(relative))
            return make_error(ErrorCode::InvalidJournal, "保留清单条目不是安全相对路径", "journal");
    }
    // 进度只能是申请集的子集：越界的 carried 意味着交接件被改过或写错，
    // 按它搬运等于让 journal 指挥未登记的条目。
    if (!is_subset(journal.preserved_carried, journal.preserved_paths))
        return make_error(ErrorCode::InvalidJournal,
                          "preserved_carried 必须是 preserved_paths 的子集", "journal");
    static const std::set<std::string> states = {
        "prepared", "materializing", "ready", "applying", "applied", "health_wait",
        "health_passed", "rollback_pending", "committed", "rolled_back"};
    if (!states.contains(journal.state))
        return make_error(ErrorCode::InvalidJournal, "未知事务状态：" + journal.state, "journal");
    if ((journal.state == "health_wait" || journal.state == "health_passed" ||
         journal.state == "rollback_pending" || journal.state == "committed") &&
        journal.health_nonce.empty())
        return make_error(ErrorCode::InvalidJournal, "健康事务缺少 nonce", "journal");
    if (!journal.platform_signature_mode.empty()) {
        static const std::set<std::string> modes = {"disabled", "strict", "log_only"};
        if (!modes.contains(journal.platform_signature_mode))
            return make_error(ErrorCode::InvalidJournal,
                              "未知平台签名模式：" + journal.platform_signature_mode, "journal");
    }
    if (!journal.platform_signature_status.empty()) {
        static const std::set<std::string> statuses = {
            "verified", "unsigned", "untrusted", "expired", "revoked",
            "invalid", "unsupported", "not_checked"};
        if (!statuses.contains(journal.platform_signature_status))
            return make_error(ErrorCode::InvalidJournal,
                              "未知平台签名状态：" + journal.platform_signature_status, "journal");
    }
    return {};
}

Result<Journal> parse_journal(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed)
        return parsed.error();
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidJournal, "journal 根节点必须是对象", "journal");
    const auto *schema = root.find("schema");
    if (!schema || schema->as_u64(0) != kJournalSchemaVersion)
        return make_error(ErrorCode::Unsupported, "拒绝旧版或未知 journal schema", "journal");
    static const char *forbidden[] = {"install_root", "staging_root", "backup_root",
                                      "relaunch_exe", "relaunch_args", "health_file"};
    for (const char *name : forbidden) {
        if (root.find(name))
            return make_error(ErrorCode::InvalidJournal,
                              "journal 不得包含执行路径字段：" + std::string(name), "journal");
    }
    // schema 3 起以 manifest_payload_b64 承载清单原始字节；旧的 JSON 字符串拼写直接拒绝。
    if (root.find("manifest_raw"))
        return make_error(ErrorCode::InvalidJournal,
                          "journal 必须使用 manifest_payload_b64，不得携带 manifest_raw", "journal");

    Journal journal;
    auto read_array = [&root](std::string_view name) -> Result<std::vector<std::string>> {
        std::vector<std::string> out;
        const auto *node = root.find(name);
        if (!node)
            return out;
        if (!node->is_array())
            return make_error(ErrorCode::InvalidJournal,
                              std::string("journal 字段 ") + std::string(name) + " 必须是数组",
                              "journal");
        for (const auto &item : node->children) {
            if (!item.is_string())
                return make_error(ErrorCode::InvalidJournal,
                                  std::string("journal 字段 ") + std::string(name) +
                                      " 含非字符串项",
                                  "journal");
            out.push_back(item.string);
        }
        return out;
    };
    if (auto paths = read_array("preserved_paths"); !paths)
        return paths.error();
    else
        journal.preserved_paths = normalize_preserved(paths.take());
    if (auto carried = read_array("preserved_carried"); !carried)
        return carried.error();
    else
        journal.preserved_carried = normalize_preserved(carried.take());
    journal.product = string_member(root, "product");
    journal.update_id = string_member(root, "update_id");
    journal.from_version = string_member(root, "from_version");
    journal.to_version = string_member(root, "to_version");
    journal.artifact_sha256 = string_member(root, "artifact_sha256");
    journal.archive_sha256 = string_member(root, "archive_sha256");
    journal.install_mode = string_member(root, "install_mode").empty()
                               ? "tree" : string_member(root, "install_mode");
    journal.payload_file = string_member(root, "payload_file");
    journal.manifest_signature = string_member(root, "manifest_signature");
    journal.manifest_key_id = string_member(root, "manifest_key_id");
    if (const auto *payload = root.find("manifest_payload_b64"); payload && payload->is_string()) {
        auto decoded = base64_decode(payload->string);
        if (!decoded)
            return decoded.error();
        if (decoded.value().size() > kMaxManifestBytes)
            return make_error(ErrorCode::InvalidJournal, "清单载荷超过大小上限", "journal");
        journal.manifest_raw.assign(reinterpret_cast<const char *>(decoded.value().data()),
                                    decoded.value().size());
    }
    journal.state = string_member(root, "state").empty() ? "prepared" : string_member(root, "state");
    journal.health_nonce = string_member(root, "health_nonce");
    journal.child_start_id = string_member(root, "child_start_id");
    journal.platform_signature_mode = string_member(root, "platform_signature_mode");
    journal.platform_signature_status = string_member(root, "platform_signature_status");
    journal.platform_signature_code = string_member(root, "platform_signature_code");
    journal.platform_signature_reason = string_member(root, "platform_signature_reason");
    if (const auto *v = root.find("from_build")) journal.from_build = static_cast<std::int64_t>(v->as_u64(0));
    if (const auto *v = root.find("to_build")) journal.to_build = static_cast<std::int64_t>(v->as_u64(0));
    if (const auto *v = root.find("artifact_size")) journal.artifact_size = v->as_u64(0);
    if (const auto *v = root.find("archive_size")) journal.archive_size = v->as_u64(0);
    if (const auto *v = root.find("archive_expanded_size"))
        journal.archive_expanded_size = v->as_u64(0);
    if (const auto *v = root.find("revision")) journal.revision = v->as_u64(0);
    if (const auto *v = root.find("child_pid")) journal.child_pid = v->as_u64(0);
    if (const auto *v = root.find("health_passed")) journal.health_passed = v->as_bool(false);
    if (const auto *v = root.find("recovery_count"))
        journal.recovery_count = static_cast<std::uint32_t>(v->as_u64(0));
    auto valid = validate_journal_identity(journal);
    if (!valid)
        return valid.error();
    return journal;
}

std::string serialize_journal(const Journal &journal)
{
    json::Value root = json::Value::make_object();
    root.set("schema", json::Value::make_number(journal.schema));
    root.set("product", json::Value::make_string(journal.product));
    root.set("update_id", json::Value::make_string(journal.update_id));
    root.set("from_version", json::Value::make_string(journal.from_version));
    root.set("from_build", json::Value::make_number(journal.from_build));
    root.set("to_version", json::Value::make_string(journal.to_version));
    root.set("to_build", json::Value::make_number(journal.to_build));
    root.set("artifact_sha256", json::Value::make_string(journal.artifact_sha256));
    root.set("artifact_size", json::Value::make_number(static_cast<double>(journal.artifact_size)));
    root.set("archive_sha256", json::Value::make_string(journal.archive_sha256));
    root.set("archive_size", json::Value::make_number(static_cast<double>(journal.archive_size)));
    if (journal.archive_expanded_size)
        root.set("archive_expanded_size",
                 json::Value::make_number(static_cast<double>(*journal.archive_expanded_size)));
    root.set("install_mode", json::Value::make_string(journal.install_mode));
    root.set("payload_file", json::Value::make_string(journal.payload_file));
    // 缺省即不写键：空清单的 journal 与 schema 3 时代逐字节一致（除 schema 位）。
    if (!journal.preserved_paths.empty()) {
        json::Value array = json::Value::make_array();
        for (const auto &relative : journal.preserved_paths)
            array.children.push_back(json::Value::make_string(relative));
        root.set("preserved_paths", std::move(array));
    }
    if (!journal.preserved_carried.empty()) {
        json::Value array = json::Value::make_array();
        for (const auto &relative : journal.preserved_carried)
            array.children.push_back(json::Value::make_string(relative));
        root.set("preserved_carried", std::move(array));
    }
    if (auto encoded = base64_encode(journal.manifest_raw); encoded)
        root.set("manifest_payload_b64", json::Value::make_string(encoded.take()));
    else
        root.set("manifest_payload_b64", json::Value::make_string(""));
    root.set("manifest_signature", json::Value::make_string(journal.manifest_signature));
    root.set("manifest_key_id", json::Value::make_string(journal.manifest_key_id));
    root.set("state", json::Value::make_string(journal.state));
    root.set("revision", json::Value::make_number(static_cast<double>(journal.revision)));
    root.set("health_nonce", json::Value::make_string(journal.health_nonce));
    root.set("child_pid", json::Value::make_number(static_cast<double>(journal.child_pid)));
    root.set("child_start_id", json::Value::make_string(journal.child_start_id));
    root.set("health_passed", json::Value::make_bool(journal.health_passed));
    root.set("recovery_count", json::Value::make_number(journal.recovery_count));
    root.set("platform_signature_mode", json::Value::make_string(journal.platform_signature_mode));
    root.set("platform_signature_status",
             json::Value::make_string(journal.platform_signature_status));
    root.set("platform_signature_code", json::Value::make_string(journal.platform_signature_code));
    root.set("platform_signature_reason",
             json::Value::make_string(journal.platform_signature_reason));
    return json::dump(root);
}

Result<void> write_journal(const Journal &journal, const std::filesystem::path &path)
{
    auto valid = validate_journal_identity(journal);
    if (!valid)
        return valid.error();
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建 journal 目录失败：" + ec.message(),
                          "journal", false, ec.value());
    const std::filesystem::path temp = path_with_suffix(path, ".tmp");
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied, "无法写入 journal：" + path_to_utf8(temp),
                              "journal");
        const std::string text = serialize_journal(journal);
        output.write(text.data(), static_cast<std::streamsize>(text.size()));
        output.flush();
        if (!output)
            return make_error(ErrorCode::Internal, "写入 journal 失败", "journal");
    }
    auto flushed = flush_path(temp);
    if (!flushed)
        return flushed.error();
    if (auto failed = detail::fail_point("journal_flush"); !failed)
        return failed.error();
    detail::crash_point("journal_flush");
    auto replaced = replace_file(temp, path);
    if (!replaced) {
        std::filesystem::remove(temp, ec);
        return replaced.error();
    }
    return {};
}

Result<Journal> read_journal(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "无法读取 journal：" + path_to_utf8(path), "journal");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return parse_journal(buffer.str());
}

} // namespace relayup
