#include "relayup/applier.h"

#include "applier_internal.h"

#include "relayup/isolation.h"

#include "relayup/platform_signature.h"
#include "relayup/process.h"
#include "relayup/provider.h"
#include "relayup/sha256.h"
#include "relayup/verifier.h"

#include <algorithm>
#include <chrono>
#include <thread>
#include <vector>

namespace relayup {
namespace detail {

Result<void> save_state(Journal &journal, const std::filesystem::path &path,
                        std::string_view state)
{
    journal.state = std::string(state);
    return write_journal(journal, path);
}

} // namespace detail

namespace {

using detail::save_state;

// journal 签名绑定：主程序把 check() 验过的签名清单写进 journal。
// 更新器用受信公钥重新验签，并核对版本/build/产物哈希，防止本地篡改这些字段。
// 旧 journal 没有绑定字段时保持兼容。
Result<void> verify_manifest_binding(const Journal &journal, const ApplyOptions &options)
{
    const bool has_raw = !journal.manifest_raw.empty();
    const bool has_signature = !journal.manifest_signature.empty();
    if (!has_raw && !has_signature)
        return {};
    if (has_raw != has_signature)
        return make_error(ErrorCode::InvalidJournal, "journal 清单绑定字段不完整",
                          "journal-signature");

    std::vector<std::string> key_specs = options.manifest_public_keys;
    if (!options.manifest_public_key.empty())
        key_specs.push_back(options.manifest_public_key);
    if (key_specs.empty())
        return make_error(ErrorCode::InvalidJournal,
                          "journal 含签名清单，但更新器未提供可信公钥（--public-key）",
                          "journal-signature");

    auto keyring = make_ed25519_keyring(key_specs);
    if (!keyring)
        return make_error(ErrorCode::InvalidJournal,
                          "journal 公钥非法：" + keyring.error().message,
                          "journal-signature");
    // 声明了 manifest_key_id 时只接受该 id；旧 journal 为空时依次尝试全部可信密钥。
    auto verified = keyring.value().verify_with_key_id(
        journal.manifest_key_id, journal.manifest_raw, journal.manifest_signature);
    if (!verified)
        return make_error(ErrorCode::SignatureInvalid,
                          "journal 绑定的清单验签失败：" + verified.error().message,
                          "journal-signature");

    auto bundle = parse_manifest(journal.manifest_raw);
    if (!bundle)
        return make_error(ErrorCode::InvalidJournal,
                          "journal 绑定的清单无法解析：" + bundle.error().message,
                          "journal-signature");
    // 签名清单若声明了 key_id，必须与 journal 记录的一致，避免跨 key 重放。
    if (!journal.manifest_key_id.empty() && !bundle.value().info.key_id.empty() &&
        journal.manifest_key_id != bundle.value().info.key_id)
        return make_error(ErrorCode::InvalidJournal,
                          "journal 密钥 id 与签名清单不一致", "journal-signature");
    const UpdateInfo &info = bundle.value().info;
    if (info.version != journal.to_version || info.build != journal.to_build)
        return make_error(ErrorCode::InvalidJournal, "journal 版本与签名清单不一致",
                          "journal-signature");

    // 归档产物：清单哈希对应归档；否则对应解包后的目录树哈希。
    const std::string &expected =
        journal.archive_sha256.empty() ? journal.artifact_sha256 : journal.archive_sha256;
    if (info.artifact.sha256 != expected)
        return make_error(ErrorCode::InvalidJournal, "journal 产物哈希与签名清单不一致",
                          "journal-signature");
    return {};
}

} // namespace

namespace detail {

std::filesystem::path resolve_relaunch(const Journal &journal)
{
    const std::filesystem::path exe(journal.relaunch_exe);
    if (exe.is_absolute())
        return exe;
    return std::filesystem::path(journal.install_root) / exe;
}

std::filesystem::path health_path(const Journal &journal)
{
    if (journal.health_file.empty())
        return {};
    const std::filesystem::path path(journal.health_file);
    if (path.is_absolute())
        return path;
    return std::filesystem::path(journal.install_root) / path;
}

} // namespace detail

namespace {

using detail::health_path;
using detail::resolve_relaunch;

// 旧版本的同一可执行文件：备份目录 + relaunch_exe 相对路径。
std::filesystem::path reference_executable(const Journal &journal,
                                           const std::filesystem::path &backup)
{
    const std::filesystem::path exe(journal.relaunch_exe);
    if (exe.empty())
        return {};
    if (!exe.is_absolute())
        return backup / exe;

    std::error_code ec;
    const auto relative = std::filesystem::relative(exe, journal.install_root, ec);
    if (ec || relative.empty() || *relative.begin() == std::filesystem::path(".."))
        return {};
    return backup / relative;
}

PlatformSignatureOptions signature_options_for(const Journal &journal,
                                               const std::filesystem::path &backup,
                                               const ApplyOptions &options)
{
    PlatformSignatureOptions result;
    result.require_identity_match =
        options.require_signing_identity || journal.require_signing_identity;
    result.enabled = options.require_platform_signature ||
                     journal.require_platform_signature || result.require_identity_match;
    result.require_notarization =
        options.require_notarization || journal.require_notarization;
    if (result.require_identity_match)
        result.reference = reference_executable(journal, backup);
    return result;
}

} // namespace

namespace detail {

Result<void> relaunch(const Journal &journal, const ApplyOptions &options)
{
    const auto exe = resolve_relaunch(journal);
    if (!std::filesystem::exists(exe))
        return make_error(ErrorCode::NotFound, "重启目标不存在：" + exe.string(), "apply");
    SpawnCredentials credentials;
    credentials.uid = options.relaunch_uid;
    credentials.gid = options.relaunch_gid;
    credentials.windows_token = options.relaunch_token;
    return spawn_detached(exe, journal.relaunch_args, journal.install_root, credentials).ok()
               ? Result<void>{}
               : Result<void>{make_error(ErrorCode::Internal, "重启程序失败", "apply")};
}

} // namespace detail

namespace {

using detail::relaunch;

Result<void> rollback(Journal &journal, const std::filesystem::path &journal_path,
                      const std::filesystem::path &backup, const ApplyOptions &options)
{
    std::error_code ec;
    const std::filesystem::path install_root(journal.install_root);

    // 新目录可能仍有进程占用；先尝试删除，失败就保留现场并报告。
    std::filesystem::remove_all(install_root, ec);
    if (ec) {
        (void)save_state(journal, journal_path, "rollback_blocked");
        return make_error(ErrorCode::FileLocked,
                          "回滚失败：无法移除新目录（" + ec.message() + "）", "rollback",
                          false, ec.value());
    }

    std::filesystem::rename(backup, install_root, ec);
    if (ec) {
        (void)save_state(journal, journal_path, "rollback_blocked");
        return make_error(ErrorCode::Internal, "回滚失败：无法恢复旧目录（" + ec.message() + "）",
                          "rollback", false, ec.value());
    }

    (void)save_state(journal, journal_path, "rolled_back");
    (void)relaunch(journal, options);
    return make_error(ErrorCode::Internal, "新版本健康检查失败，已回滚旧版本", "rollback");
}

std::filesystem::path backup_candidate(const Journal &journal)
{
    if (!journal.backup_root.empty())
        return journal.backup_root;
    const std::filesystem::path install_root(journal.install_root);
    return install_root.parent_path() /
           (install_root.filename().string() + ".backup-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
}

bool name_starts_with(const std::string &name, std::string_view prefix)
{
    return name.size() >= prefix.size() && name.compare(0, prefix.size(), prefix) == 0;
}

// 保留最近 keep 个备份（按修改时间倒序）；keep<0 全部保留，keep==0 全部删除。
// 备份可能落在安装目录旁（<install>.backup-*）或 work 目录（backup-*），两处都扫。
void cleanup_backups(const Journal &journal, int keep)
{
    if (keep < 0)
        return;

    const std::filesystem::path install_root(journal.install_root);
    std::vector<std::filesystem::path> candidates;
    std::error_code ec;

    auto collect = [&](const std::filesystem::path &parent, const std::string &prefix) {
        if (parent.empty() || prefix.empty())
            return;
        for (std::filesystem::directory_iterator it(parent, ec), end; !ec && it != end;
             it.increment(ec)) {
            std::error_code entry_ec;
            if (!it->is_directory(entry_ec))
                continue;
            const std::string name = it->path().filename().string();
            if (name_starts_with(name, prefix))
                candidates.push_back(it->path());
        }
        ec.clear();
    };

    collect(install_root.parent_path(), install_root.filename().string() + ".backup-");
    if (!journal.backup_root.empty()) {
        const std::filesystem::path backup_parent =
            std::filesystem::path(journal.backup_root).parent_path();
        if (backup_parent != install_root.parent_path())
            collect(backup_parent, "backup-");
    }

    if (static_cast<int>(candidates.size()) <= keep)
        return;

    std::sort(candidates.begin(), candidates.end(), [](const auto &left, const auto &right) {
        std::error_code left_ec;
        std::error_code right_ec;
        return std::filesystem::last_write_time(left, left_ec) >
               std::filesystem::last_write_time(right, right_ec);
    });

    std::error_code remove_ec;
    for (std::size_t i = static_cast<std::size_t>(keep); i < candidates.size(); ++i)
        std::filesystem::remove_all(candidates[i], remove_ec);
}

// 新目录已经在 install_root：启动、等健康文件，失败则回滚。
// reset_health=true 用于崩溃恢复，先删掉可能残留的旧健康文件，避免误判。
Result<void> finish_install(Journal &journal, const std::filesystem::path &journal_path,
                            const std::filesystem::path &backup, const ApplyOptions &options,
                            const PlatformSignatureOptions &signature_options,
                            bool reset_health)
{
    const std::filesystem::path ready = health_path(journal);
    if (reset_health && !ready.empty()) {
        std::error_code ec;
        std::filesystem::remove(ready, ec);
    }

    // 新目录已就位：先校验平台签名，再启动；失败则回滚旧版本。
    if (signature_options.enabled) {
        auto verified =
            verify_platform_signature(resolve_relaunch(journal), signature_options);
        if (!verified) {
            auto rolled = rollback(journal, journal_path, backup, options);
            if (journal.state == "rollback_blocked")
                return rolled.error();
            return verified.error();
        }
    }

    auto started = relaunch(journal, options);
    if (!started)
        return rollback(journal, journal_path, backup, options);

    if (ready.empty()) {
        (void)save_state(journal, journal_path, "committed");
        return {};
    }

    std::error_code ec;
    const auto deadline = std::chrono::steady_clock::now() + options.health_timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (std::filesystem::exists(ready, ec))
            break;
        std::this_thread::sleep_for(options.poll_interval);
    }

    if (!std::filesystem::exists(ready, ec))
        return rollback(journal, journal_path, backup, options);

    (void)save_state(journal, journal_path, "committed");
    return {};
}

// 目录边界：绝对路径、非根目录、特权助手模式不得越出预配置安装根。
Result<void> validate_apply_targets(const Journal &journal, const ApplyOptions &options)
{
    const std::filesystem::path install_root(journal.install_root);
    if (journal.install_root.empty() || !install_root.is_absolute())
        return make_error(ErrorCode::InvalidJournal, "install_root 必须是绝对路径", "apply");
    if (install_root == install_root.root_path())
        return make_error(ErrorCode::InvalidJournal, "拒绝把根目录作为安装目录", "apply");
    // 特权助手/XPC 边界：除目录一致外，还要求启动路径不越出安装目录。
    if (options.enforce_helper_boundary) {
        auto boundary = validate_helper_request(journal, options.expected_install_root);
        if (!boundary)
            return boundary.error();
    }
    if (!options.expected_install_root.empty() &&
        install_root.lexically_normal() !=
            options.expected_install_root.lexically_normal())
        return make_error(ErrorCode::InvalidJournal,
                          "journal install_root 与预期安装目录不一致：" +
                              install_root.string(),
                          "apply");
    return {};
}

// 返回 true 表示崩溃恢复已处理完；false 表示应按正常流程继续。
Result<bool> recover_interrupted(Journal &journal, const std::filesystem::path &journal_path,
                                 const ApplyOptions &options)
{
    // journal 停在 applying/applied，说明上次更新在换目录或健康检查时中断。
    if (journal.state != "applying" && journal.state != "applied")
        return false;

    std::error_code ec;
    const std::filesystem::path install_root(journal.install_root);
    const std::filesystem::path payload =
        std::filesystem::path(journal.staging_root) / "payload";
    const std::filesystem::path backup = backup_candidate(journal);

    if (!std::filesystem::is_directory(install_root)) {
        // 旧目录已移走、新目录还没换入：把 payload 换进来。
        if (std::filesystem::is_directory(backup) &&
            std::filesystem::is_directory(payload)) {
            auto digest = sha256_tree(payload);
            if (!digest)
                return digest.error();
            if (digest.value() != journal.artifact_sha256)
                return make_error(ErrorCode::HashMismatch, "崩溃恢复复核 payload 哈希失败",
                                  "recover");
            std::filesystem::rename(payload, install_root, ec);
            if (ec)
                return make_error(ErrorCode::Internal,
                                  "崩溃恢复：换入新目录失败（" + ec.message() + "）",
                                  "recover", false, ec.value());
        } else {
            return make_error(ErrorCode::Internal,
                              "崩溃恢复失败：安装目录与备份均不可用", "recover");
        }
    }

    // 备份仍在（或状态已是 applied）：安装目录里是新版本，补做启动与健康检查。
    if (std::filesystem::is_directory(backup) || journal.state == "applied") {
        auto finished = finish_install(
            journal, journal_path, backup, options,
            signature_options_for(journal, backup, options), true);
        if (!finished)
            return finished.error();
        cleanup_backups(journal, options.keep_backups);
        return true;
    }
    // applying 且没有备份：崩溃发生在换目录之前，按正常流程继续。
    return false;
}

// 正常提交流程：复核 payload、备份旧目录、换入新目录、启动并做健康检查。
Result<void> commit_install(Journal &journal, const std::filesystem::path &journal_path,
                            const ApplyOptions &options)
{
    const std::filesystem::path install_root(journal.install_root);
    const std::filesystem::path payload =
        std::filesystem::path(journal.staging_root) / "payload";
    std::error_code ec;

    if (!std::filesystem::is_directory(payload))
        return make_error(ErrorCode::NotFound, "payload 不存在：" + payload.string(), "apply");

    auto digest = sha256_tree(payload);
    if (!digest)
        return digest.error();
    if (digest.value() != journal.artifact_sha256)
        return make_error(ErrorCode::HashMismatch, "更新器复核 payload 哈希失败", "apply");

    // 备份目录已存在时追加序号，并把最终路径写回 journal，崩溃恢复才能找到它。
    std::filesystem::path backup = backup_candidate(journal);
    if (std::filesystem::exists(backup, ec)) {
        int index = 1;
        std::filesystem::path candidate = backup;
        while (std::filesystem::exists(candidate, ec))
            candidate = backup.string() + "-" + std::to_string(index++);
        backup = candidate;
    }
    journal.backup_root = backup.string();

    (void)save_state(journal, journal_path, "applying");

    // 运行中的主程序已经退出，这里可以安全改名。
    std::filesystem::rename(install_root, backup, ec);
    if (ec) {
        return make_error(ErrorCode::FileLocked,
                          "无法备份旧安装目录（" + ec.message() + "），可能仍有进程占用",
                          "apply", false, ec.value());
    }

    std::filesystem::rename(payload, install_root, ec);
    if (ec) {
        std::error_code restore_ec;
        std::filesystem::rename(backup, install_root, restore_ec);
        (void)save_state(journal, journal_path, "rolled_back");
        return make_error(ErrorCode::Internal, "替换安装目录失败（" + ec.message() + "）",
                          "apply", false, ec.value());
    }

    (void)save_state(journal, journal_path, "applied");

    auto finished = finish_install(journal, journal_path, backup, options,
                                   signature_options_for(journal, backup, options), false);
    if (!finished)
        return finished;

    cleanup_backups(journal, options.keep_backups);
    return {};
}

} // namespace

Result<void> apply_journal(Journal journal, const std::filesystem::path &journal_path,
                           const ApplyOptions &options)
{
    auto validated = validate_apply_targets(journal, options);
    if (!validated)
        return validated.error();

    auto binding = verify_manifest_binding(journal, options);
    if (!binding)
        return binding.error();

    // 单文件覆盖：Linux 常用，目标是 install_root 下的 relaunch_exe。
    if (journal.install_mode == "file")
        return apply_file_journal(std::move(journal), journal_path, options);

    // 已经提交：重复执行必须幂等，不碰安装目录，只顺带清理旧备份。
    if (journal.state == "committed") {
        cleanup_backups(journal, options.keep_backups);
        return {};
    }

    auto recovered = recover_interrupted(journal, journal_path, options);
    if (!recovered)
        return recovered.error();
    if (recovered.value())
        return {};

    return commit_install(journal, journal_path, options);
}

} // namespace relayup
