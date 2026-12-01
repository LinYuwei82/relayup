#include "relayup/provider.h"

#include "relayup/archive.h"
#include "relayup/mini_json.h"
#include "relayup/path_utf8.h"
#include "relayup/sha256.h"

#include "fs_links.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <sstream>

namespace relayup {

bool is_safe_artifact_url(std::string_view url)
{
    if (url.empty())
        return false;
    // 清单里的路径是 UTF-8 字节；按 ANSI 构造 path 在 Windows 上会抛
    // "No mapping for the Unicode character" 或产生乱码。
    const std::filesystem::path path = path_from_utf8(url);
    if (path.is_absolute() || path.has_root_name() || path.has_root_directory())
        return false;
    for (const auto &part : path) {
        if (part == "..")
            return false;
    }
    return true;
}

bool is_sha256_hex(std::string_view value)
{
    if (value.size() != 64)
        return false;
    for (const char c : value) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower)
            return false;
    }
    return true;
}

namespace {

Result<DeltaInfo> parse_delta(const json::Value &value, std::string_view stage)
{
    if (!value.is_object())
        return make_error(ErrorCode::InvalidManifest, "delta 必须是对象", std::string(stage));

    DeltaInfo delta;
    delta.base_build = value.find("base_build")
                           ? static_cast<std::int64_t>(value.find("base_build")->as_u64(0))
                           : 0;
    if (delta.base_build <= 0)
        return make_error(ErrorCode::InvalidManifest, "delta.base_build 必须为正整数",
                          std::string(stage));

    if (const json::Value *files = value.find("files"); files) {
        if (!files->is_array())
            return make_error(ErrorCode::InvalidManifest, "delta.files 必须是数组",
                              std::string(stage));
        for (const auto &entry : files->children) {
            if (!entry.is_object())
                return make_error(ErrorCode::InvalidManifest, "delta.files 元素必须是对象",
                                  std::string(stage));
            DeltaFile file;
            file.path = entry.find("path") ? entry.find("path")->as_string() : "";
            file.url = entry.find("url") ? entry.find("url")->as_string() : "";
            file.size = entry.find("size") ? entry.find("size")->as_u64(0) : 0;
            file.sha256 = entry.find("sha256") ? entry.find("sha256")->as_string() : "";
            file.base_sha256 =
                entry.find("base_sha256") ? entry.find("base_sha256")->as_string() : "";
            file.result_sha256 =
                entry.find("result_sha256") ? entry.find("result_sha256")->as_string() : "";
            file.result_size =
                entry.find("result_size") ? entry.find("result_size")->as_u64(0) : 0;
            if (!is_safe_artifact_url(file.path) || file.url.empty() ||
                !is_sha256_hex(file.sha256))
                return make_error(ErrorCode::InvalidManifest,
                                  "delta 文件缺少安全的 path/url 或 SHA-256 非法",
                                  std::string(stage));
            // 二进制补丁模式必须声明旧文件哈希与结果哈希。
            if (!file.base_sha256.empty() &&
                (!is_sha256_hex(file.base_sha256) || !is_sha256_hex(file.result_sha256)))
                return make_error(ErrorCode::InvalidManifest,
                                  "delta 补丁缺少合法的 base_sha256/result_sha256",
                                  std::string(stage));
            delta.files.push_back(std::move(file));
        }
    }

    if (const json::Value *deletes = value.find("deletes"); deletes) {
        if (!deletes->is_array())
            return make_error(ErrorCode::InvalidManifest, "delta.deletes 必须是数组",
                              std::string(stage));
        for (const auto &entry : deletes->children) {
            if (!entry.is_string() || !is_safe_artifact_url(entry.string))
                return make_error(ErrorCode::InvalidManifest,
                                  "delta.deletes 必须是安全的相对路径数组",
                                  std::string(stage));
            delta.deletes.push_back(entry.string);
        }
    }

    if (delta.files.empty() && delta.deletes.empty())
        return make_error(ErrorCode::InvalidManifest, "delta 既没有 files 也没有 deletes",
                          std::string(stage));
    return delta;
}

Result<Artifact> parse_artifact(const json::Value &value, std::string_view stage)
{
    if (!value.is_object())
        return make_error(ErrorCode::InvalidManifest, "artifact 必须是对象", std::string(stage));

    Artifact artifact;
    artifact.url = value.find("url") ? value.find("url")->as_string() : "";
    artifact.sha256 = value.find("sha256") ? value.find("sha256")->as_string() : "";
    artifact.tree_sha256 =
        value.find("tree_sha256") ? value.find("tree_sha256")->as_string() : "";
    artifact.signature = value.find("signature") ? value.find("signature")->as_string() : "";
    artifact.size = value.find("size") ? value.find("size")->as_u64(0) : 0;
    artifact.archive =
        value.find("archive")
            ? value.find("archive")->as_bool(false)
            : (value.find("kind") && value.find("kind")->as_string() == "archive");
    if (const json::Value *expanded = value.find("expanded_size"); expanded) {
        if (expanded->type != json::Value::Type::Number || expanded->number < 0 ||
            expanded->number > 9007199254740991.0 || std::trunc(expanded->number) != expanded->number)
            return make_error(ErrorCode::InvalidManifest, "expanded_size 必须是非负整数",
                              std::string(stage));
        artifact.expanded_size = expanded->as_u64();
    }
    if (artifact.archive != artifact.expanded_size.has_value())
        return make_error(ErrorCode::InvalidManifest,
                          "archive=true 必须且只能搭配 expanded_size", std::string(stage));

    // mirrors / urls 都是“主 URL 之外的备用地址”数组，保持声明顺序。
    for (const char *key : {"mirrors", "urls"}) {
        const json::Value *list = value.find(key);
        if (!list || !list->is_array())
            continue;
        for (const auto &entry : list->children) {
            if (!entry.is_string() || entry.string.empty())
                continue;
            artifact.mirrors.push_back(entry.string);
        }
    }

    // 可选增量：单个 delta 对象，或 deltas 数组（多基线）。
    if (const json::Value *delta = value.find("delta"); delta) {
        auto parsed_delta = parse_delta(*delta, stage);
        if (!parsed_delta)
            return parsed_delta.error();
        artifact.deltas.push_back(parsed_delta.take());
    }
    if (const json::Value *deltas = value.find("deltas"); deltas) {
        if (!deltas->is_array())
            return make_error(ErrorCode::InvalidManifest, "deltas 必须是数组",
                              std::string(stage));
        for (const auto &entry : deltas->children) {
            auto parsed_delta = parse_delta(entry, stage);
            if (!parsed_delta)
                return parsed_delta.error();
            artifact.deltas.push_back(parsed_delta.take());
        }
    }
    // 同一 base_build 只能出现一次，避免选择歧义。
    for (std::size_t i = 0; i < artifact.deltas.size(); ++i) {
        for (std::size_t j = i + 1; j < artifact.deltas.size(); ++j) {
            if (artifact.deltas[i].base_build == artifact.deltas[j].base_build)
                return make_error(ErrorCode::InvalidManifest,
                                  "deltas 中存在重复的 base_build：" +
                                      std::to_string(artifact.deltas[i].base_build),
                                  std::string(stage));
        }
    }

    if ((artifact.url.empty() && artifact.deltas.empty()) ||
        !is_sha256_hex(artifact.sha256))
        return make_error(ErrorCode::InvalidManifest, "artifact 缺少 url 或 SHA-256 非法",
                          std::string(stage));
    if (!artifact.tree_sha256.empty() && !is_sha256_hex(artifact.tree_sha256))
        return make_error(ErrorCode::InvalidManifest, "artifact.tree_sha256 非法",
                          std::string(stage));
    if (artifact.archive && !artifact.deltas.empty() && artifact.tree_sha256.empty())
        return make_error(ErrorCode::InvalidManifest,
                          "归档增量必须声明 artifact.tree_sha256", std::string(stage));
    return artifact;
}

// Release Notes 支持 release_notes / notes 两种字段名，缺失时为空。
void fill_release_notes(UpdateInfo &info, const json::Value &root)
{
    if (const json::Value *notes = root.find("release_notes"); notes) {
        if (notes->is_string())
            info.release_notes = notes->string;
    } else if (const json::Value *notes = root.find("notes"); notes && notes->is_string()) {
        info.release_notes = notes->string;
    }
    if (const json::Value *url = root.find("release_notes_url"); url && url->is_string())
        info.release_notes_url = url->string;
}

// 平台过滤字段；minimum_system_version / supported_architectures 为别名（对齐 Sparkle）。
void fill_platform_filter(UpdateInfo &info, const json::Value &root)
{
    const json::Value *minimum = root.find("minimum_os");
    if (!minimum)
        minimum = root.find("minimum_system_version");
    if (minimum && minimum->is_string())
        info.minimum_os = minimum->string;

    const json::Value *architectures = root.find("architectures");
    if (!architectures)
        architectures = root.find("supported_architectures");
    if (architectures && architectures->is_array()) {
        for (const auto &entry : architectures->children) {
            if (entry.is_string() && !entry.string.empty())
                info.architectures.push_back(entry.string);
        }
    }
}

// rollout 支持数字或 {"percentage": n}，超出 0-100 时截断。
void fill_rollout(UpdateInfo &info, const json::Value &root)
{
    info.rollout = 100;
    const json::Value *rollout = root.find("rollout");
    if (!rollout)
        return;
    const json::Value *percentage =
        rollout->is_object() ? rollout->find("percentage") : rollout;
    if (!percentage)
        return;
    const double value = percentage->as_number(100.0);
    info.rollout = static_cast<int>(value < 0 ? 0 : (value > 100 ? 100 : value));
}

// updater 段可选；存在但字段不完整时忽略，解析错误仍然上报。
Result<std::optional<UpdaterInfo>> parse_updater(const json::Value &root)
{
    const json::Value *updater = root.find("updater");
    if (!updater || !updater->is_object())
        return std::optional<UpdaterInfo>{};

    UpdaterInfo info;
    info.version = updater->find("version") ? updater->find("version")->as_string() : "";
    info.build =
        updater->find("build") ? static_cast<std::int64_t>(updater->find("build")->as_u64(0)) : 0;
    if (const json::Value *artifact = updater->find("artifact")) {
        auto parsed = parse_artifact(*artifact, "check");
        if (!parsed)
            return parsed.error();
        info.artifact = parsed.take();
    }
    if (info.version.empty() || info.build <= 0 || info.artifact.url.empty())
        return std::optional<UpdaterInfo>{};
    return std::optional<UpdaterInfo>{std::move(info)};
}

Result<void> copy_tree(const std::filesystem::path &source, const std::filesystem::path &dest)
{
    std::error_code ec;
    std::filesystem::create_directories(dest, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建目录失败：" + ec.message(), "stage",
                          false, ec.value());

    for (std::filesystem::recursive_directory_iterator it(source, ec), end; !ec && it != end;
         it.increment(ec)) {
        const bool is_link = it->is_symlink(ec);
        std::filesystem::path relative =
            is_link ? it->path().lexically_relative(source)
                    : std::filesystem::relative(it->path(), source, ec);
        if (relative.empty() || (!is_link && ec))
            return make_error(ErrorCode::Internal, "计算相对路径失败", "stage");
        const auto target = dest / relative;
        if (is_link) {
            auto copied = detail::copy_symlink(it->path(), target, relative, "stage");
            if (!copied)
                return copied.error();
        } else if (it->is_directory(ec)) {
            std::filesystem::create_directories(target, ec);
            if (ec)
                return make_error(ErrorCode::PermissionDenied, "创建目录失败：" + ec.message(),
                                  "stage", false, ec.value());
        } else if (it->is_regular_file(ec)) {
            if (!target.parent_path().empty())
                std::filesystem::create_directories(target.parent_path(), ec);
            std::filesystem::copy_file(it->path(), target,
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (ec)
                return make_error(ErrorCode::Internal, "复制文件失败：" + ec.message(), "stage",
                                  false, ec.value());
        }
    }
    if (ec)
        return make_error(ErrorCode::Internal, "遍历产物失败：" + ec.message(), "stage", false,
                          ec.value());
    return {};
}

std::uint64_t tree_size(const std::filesystem::path &root)
{
    std::uint64_t total = 0;
    std::error_code ec;
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_regular_file(ec))
            total += static_cast<std::uint64_t>(it->file_size(ec));
    }
    return total;
}

} // namespace

Result<ManifestBundle> parse_manifest(std::string_view raw)
{
    auto parsed = json::parse(raw);
    if (!parsed)
        return parsed.error();
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidManifest, "清单根节点必须是对象", "check");

    ManifestBundle bundle;
    bundle.raw = std::string(raw);
    bundle.info.version = root.find("version") ? root.find("version")->as_string() : "";
    bundle.info.build = root.find("build") ? static_cast<std::int64_t>(root.find("build")->as_u64(0)) : 0;
    bundle.info.signature = root.find("signature") ? root.find("signature")->as_string() : "";
    bundle.info.key_id = root.find("key_id") ? root.find("key_id")->as_string() : "";
    bundle.info.channel = root.find("channel") ? root.find("channel")->as_string() : "";
    fill_release_notes(bundle.info, root);
    fill_platform_filter(bundle.info, root);
    fill_rollout(bundle.info, root);
    bundle.signature_url =
        root.find("signature_url") ? root.find("signature_url")->as_string() : "";

    if (bundle.info.version.empty() || bundle.info.build <= 0)
        return make_error(ErrorCode::InvalidManifest, "清单缺少 version/build", "check");

    const json::Value *artifact = root.find("artifact");
    if (!artifact)
        return make_error(ErrorCode::InvalidManifest, "清单缺少 artifact", "check");
    auto parsed_artifact = parse_artifact(*artifact, "check");
    if (!parsed_artifact)
        return parsed_artifact.error();
    bundle.info.artifact = parsed_artifact.take();

    auto updater = parse_updater(root);
    if (!updater)
        return updater.error();
    if (updater.value())
        bundle.info.updater = std::move(*updater.value());

    return bundle;
}

FileSystemProvider::FileSystemProvider(std::filesystem::path root) : root_(std::move(root)) {}

Result<ManifestBundle> FileSystemProvider::fetch_manifest(std::stop_token token)
{
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "check");

    const std::filesystem::path path = root_ / "manifest.json";
    std::error_code size_ec;
    const auto manifest_status = std::filesystem::symlink_status(path, size_ec);
    if (!size_ec && std::filesystem::is_symlink(manifest_status))
        return make_error(ErrorCode::InvalidManifest, "更新清单不能是符号链接：" + path.string(),
                          "check");
    const auto manifest_size = std::filesystem::file_size(path, size_ec);
    if (size_ec)
        return make_error(ErrorCode::NotFound, "找不到更新清单：" + path.string(), "check");
    if (manifest_size > kMaxManifestBytes)
        return make_error(ErrorCode::InvalidManifest, "更新清单超过大小上限", "check");

    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "找不到更新清单：" + path.string(), "check");

    std::ostringstream buffer;
    buffer << input.rdbuf();
    auto bundle = parse_manifest(buffer.str());
    if (!bundle)
        return bundle.error();

    // 优先使用 detached 签名文件：签名覆盖 manifest.json 的完整原始字节。
    if (!bundle.value().signature_url.empty()) {
        const std::string &signature_url = bundle.value().signature_url;
        if (!is_safe_artifact_url(signature_url))
            return make_error(ErrorCode::InvalidManifest,
                              "signature_url 不是安全的相对路径", "check");
        const std::filesystem::path signature_path = root_ / signature_url;
        std::error_code signature_size_ec;
        const auto signature_status =
            std::filesystem::symlink_status(signature_path, signature_size_ec);
        if (!signature_size_ec && std::filesystem::is_symlink(signature_status))
            return make_error(ErrorCode::InvalidManifest,
                              "清单签名不能是符号链接：" + signature_path.string(), "check");
        const auto signature_size = std::filesystem::file_size(signature_path, signature_size_ec);
        if (signature_size_ec)
            return make_error(ErrorCode::NotFound,
                              "找不到清单签名：" + signature_path.string(), "check");
        if (signature_size > kMaxSignatureBytes)
            return make_error(ErrorCode::InvalidManifest, "清单签名超过大小上限", "check");
        std::ifstream signature_input(signature_path, std::ios::binary);
        if (!signature_input)
            return make_error(ErrorCode::NotFound,
                              "找不到清单签名：" + signature_path.string(), "check");
        std::ostringstream signature_buffer;
        signature_buffer << signature_input.rdbuf();
        std::string signature = signature_buffer.str();
        while (!signature.empty() &&
               std::isspace(static_cast<unsigned char>(signature.back())))
            signature.pop_back();
        if (signature.empty())
            return make_error(ErrorCode::InvalidManifest, "清单签名为空", "check");
        bundle.value().info.signature = std::move(signature);
    }
    return bundle;
}

Result<std::filesystem::path> FileSystemProvider::stage_artifact(
    const Artifact &artifact, const std::filesystem::path &staging_root,
    const ProgressCallback &progress, std::stop_token token)
{
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "stage");

    if (!is_safe_artifact_url(artifact.url))
        return make_error(ErrorCode::InvalidManifest, "artifact.url 不是安全的相对路径", "stage");

    const std::filesystem::path source = root_ / path_from_utf8(artifact.url);
    std::error_code ec;
    if (!std::filesystem::exists(source, ec))
        return make_error(ErrorCode::NotFound, "产物不存在：" + source.string(), "stage");
    // 产物根路径本身不能是符号链接，避免把读取带出 provider 根目录。
    const auto source_status = std::filesystem::symlink_status(source, ec);
    if (ec)
        return make_error(ErrorCode::NotFound, "无法读取产物状态：" + source.string(), "stage");
    if (std::filesystem::is_symlink(source_status))
        return make_error(ErrorCode::InvalidManifest,
                          "产物根路径不能是符号链接：" + source.string(), "stage");

    std::filesystem::create_directories(staging_root, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建 staging 目录失败：" + ec.message(),
                          "stage", false, ec.value());

    if (std::filesystem::is_directory(source, ec)) {
        const auto destination = staging_root / "payload";
        if (std::filesystem::exists(destination, ec)) {
            std::filesystem::remove_all(destination, ec);
            ec.clear();
        }
        auto copied = copy_tree(source, destination);
        if (!copied)
            return copied.error();

        auto digest = sha256_tree(destination);
        if (!digest)
            return digest.error();
        if (digest.value() != artifact.sha256)
            return make_error(ErrorCode::HashMismatch,
                              "产物目录哈希不匹配（期望 " + artifact.sha256 + "，实际 " +
                                  digest.value() + "）",
                              "stage");

        if (progress) {
            const std::uint64_t total = tree_size(destination);
            progress(total, total);
        }
        return destination;
    }

    if (std::filesystem::is_regular_file(source, ec)) {
        const auto destination = staging_root / source.filename();
        std::filesystem::copy_file(source, destination,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec)
            return make_error(ErrorCode::Internal, "复制产物失败：" + ec.message(), "stage", false,
                              ec.value());

        auto digest = sha256_file(destination);
        if (!digest)
            return digest.error();
        if (digest.value() != artifact.sha256)
            return make_error(ErrorCode::HashMismatch,
                              "产物哈希不匹配（期望 " + artifact.sha256 + "，实际 " +
                                  digest.value() + "）",
                              "stage");

        const std::uint64_t size =
            static_cast<std::uint64_t>(std::filesystem::file_size(destination, ec));
        if (artifact.size != 0 && size != artifact.size)
            return make_error(ErrorCode::HashMismatch, "产物大小不匹配", "stage");
        if (progress)
            progress(size, size);

        if (artifact.archive) {
            const std::filesystem::path payload = staging_root / "payload";
            std::filesystem::remove_all(payload, ec);
            if (!artifact.expanded_size)
                return make_error(ErrorCode::InvalidManifest,
                                  "归档缺少 expanded_size", "stage");
            ExtractLimits limits;
            limits.max_total_size = std::min(limits.max_total_size, *artifact.expanded_size);
            auto extracted = extract_archive(destination, payload, limits);
            if (!extracted) {
                std::filesystem::remove(destination, ec);
                return extracted.error();
            }
            if (extracted.value().expanded_size != *artifact.expanded_size) {
                std::filesystem::remove_all(payload, ec);
                std::filesystem::remove(destination, ec);
                return make_error(ErrorCode::HashMismatch,
                                  "归档实际展开大小与 expanded_size 不一致", "stage");
            }
            std::filesystem::remove(destination, ec);
            return payload;
        }
        return destination;
    }

    return make_error(ErrorCode::InvalidManifest, "产物既不是目录也不是普通文件：" +
                                                      source.string(),
                      "stage");
}

} // namespace relayup
