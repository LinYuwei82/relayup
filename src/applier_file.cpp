#include "applier_internal.h"

#include "relayup/process.h"
#include "relayup/provider.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <chrono>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace relayup {
namespace {

using detail::health_path;
using detail::relaunch;
using detail::resolve_relaunch;
using detail::save_state;

// 单文件模式的安装目标是 install_root 内的 relaunch_exe。
Result<std::filesystem::path> install_target(const Journal &journal)
{
    const std::filesystem::path root(journal.install_root);
    const std::filesystem::path target = resolve_relaunch(journal);
    if (target.empty())
        return make_error(ErrorCode::InvalidJournal,
                          "单文件更新缺少 relaunch_exe 作为覆盖目标", "apply");

    const auto relative =
        target.lexically_normal().lexically_relative(root.lexically_normal());
    if (relative.empty() || relative == std::filesystem::path(".") || relative.is_absolute())
        return make_error(ErrorCode::InvalidJournal,
                          "单文件覆盖目标必须位于 install_root 内：" + target.string(),
                          "apply");
    for (const auto &part : relative) {
        if (part == "..")
            return make_error(ErrorCode::InvalidJournal,
                              "单文件覆盖目标越出 install_root：" + target.string(), "apply");
    }
    return target;
}

Result<std::filesystem::path> payload_path(const Journal &journal)
{
    if (journal.payload_file.empty() || !is_safe_artifact_url(journal.payload_file))
        return make_error(ErrorCode::InvalidJournal, "journal payload_file 非法", "apply");
    return std::filesystem::path(journal.staging_root) / journal.payload_file;
}

void mark_executable(const std::filesystem::path &path)
{
#ifndef _WIN32
    (void)::chmod(path.c_str(), 0755);
#else
    (void)path;
#endif
}

// 先把新文件复制到目标目录内的临时文件，再 rename 覆盖，避免跨文件系统失败。
Result<void> replace_with(const std::filesystem::path &source,
                          const std::filesystem::path &target)
{
    std::error_code ec;
    if (!target.parent_path().empty())
        std::filesystem::create_directories(target.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建单文件目标目录失败：" + ec.message(), "apply", false, ec.value());

    const std::string suffix =
        std::to_string(current_pid()) + "-" +
        std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count());
    const std::filesystem::path temp =
        target.parent_path() / (target.filename().string() + ".relayup-new-" + suffix);

    std::filesystem::remove(temp, ec);
    ec.clear();
    std::filesystem::copy_file(source, temp, std::filesystem::copy_options::overwrite_existing,
                               ec);
    if (ec) {
        std::filesystem::remove(temp, ec);
        return make_error(ErrorCode::Internal, "写入新文件失败：" + ec.message(), "apply", false,
                          ec.value());
    }
    mark_executable(temp);

#ifdef _WIN32
    std::filesystem::remove(target, ec);
    ec.clear();
#endif
    std::filesystem::rename(temp, target, ec);
    if (ec) {
        std::filesystem::remove(temp, ec);
        return make_error(ErrorCode::Internal, "覆盖单文件失败：" + ec.message(), "apply", false,
                          ec.value());
    }
    return {};
}

Result<bool> backup_target(const std::filesystem::path &target,
                           const std::filesystem::path &backup)
{
    std::error_code ec;
    if (!std::filesystem::exists(target, ec))
        return false;
    if (!std::filesystem::is_regular_file(target, ec))
        return make_error(ErrorCode::InvalidJournal,
                          "单文件覆盖目标不是普通文件：" + target.string(), "apply");

    if (!backup.parent_path().empty())
        std::filesystem::create_directories(backup.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建单文件备份目录失败：" + ec.message(), "apply", false, ec.value());

    std::filesystem::copy_file(target, backup, std::filesystem::copy_options::overwrite_existing,
                               ec);
    if (ec)
        return make_error(ErrorCode::Internal, "备份旧文件失败：" + ec.message(), "apply", false,
                          ec.value());
    return true;
}

std::filesystem::path unique_backup_path(std::filesystem::path base)
{
    std::error_code ec;
    if (!std::filesystem::exists(base, ec))
        return base;
    for (int index = 1;; ++index) {
        const std::filesystem::path candidate = base.string() + "-" + std::to_string(index);
        if (!std::filesystem::exists(candidate, ec))
            return candidate;
    }
}

PlatformSignatureOptions file_signature_options(const Journal &journal,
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
    if (result.require_identity_match && std::filesystem::is_regular_file(backup))
        result.reference = backup;
    return result;
}

Result<void> rollback_file(Journal &journal, const std::filesystem::path &journal_path,
                           const std::filesystem::path &target,
                           const std::filesystem::path &backup, const ApplyOptions &options)
{
    std::error_code ec;
    if (std::filesystem::is_regular_file(backup, ec)) {
        auto restored = replace_with(backup, target);
        if (!restored) {
            (void)save_state(journal, journal_path, "rollback_blocked");
            return make_error(ErrorCode::FileLocked,
                              "回滚失败：无法恢复旧文件（" + restored.error().message + "）",
                              "rollback", false, ec.value());
        }
    } else {
        std::filesystem::remove(target, ec);
        if (ec) {
            (void)save_state(journal, journal_path, "rollback_blocked");
            return make_error(ErrorCode::FileLocked,
                              "回滚失败：无法移除新文件（" + ec.message() + "）", "rollback",
                              false, ec.value());
        }
    }

    (void)save_state(journal, journal_path, "rolled_back");
    (void)relaunch(journal, options);
    return make_error(ErrorCode::Internal, "新版本健康检查失败，已回滚旧版本", "rollback");
}

Result<void> finish_file(Journal &journal, const std::filesystem::path &journal_path,
                         const std::filesystem::path &target,
                         const std::filesystem::path &backup, const ApplyOptions &options,
                         bool reset_health)
{
    const std::filesystem::path ready = health_path(journal);
    std::error_code ec;
    if (reset_health && !ready.empty())
        std::filesystem::remove(ready, ec);

    const PlatformSignatureOptions signature = file_signature_options(journal, backup, options);
    if (signature.enabled) {
        auto verified = verify_platform_signature(target, signature);
        if (!verified) {
            auto rolled = rollback_file(journal, journal_path, target, backup, options);
            if (journal.state == "rollback_blocked")
                return rolled.error();
            return verified.error();
        }
    }

    auto started = relaunch(journal, options);
    if (!started)
        return rollback_file(journal, journal_path, target, backup, options);

    if (ready.empty()) {
        (void)save_state(journal, journal_path, "committed");
        return {};
    }

    const auto deadline = std::chrono::steady_clock::now() + options.health_timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (std::filesystem::exists(ready, ec))
            break;
        std::this_thread::sleep_for(options.poll_interval);
    }
    if (!std::filesystem::exists(ready, ec))
        return rollback_file(journal, journal_path, target, backup, options);

    (void)save_state(journal, journal_path, "committed");
    return {};
}

bool name_starts_with(const std::string &name, std::string_view prefix)
{
    return name.size() >= prefix.size() && name.compare(0, prefix.size(), prefix) == 0;
}

void cleanup_backups(const Journal &journal, int keep)
{
    if (keep < 0)
        return;

    std::vector<std::filesystem::path> candidates;
    std::error_code ec;
    auto collect = [&](const std::filesystem::path &parent, const std::string &prefix) {
        if (parent.empty() || prefix.empty())
            return;
        for (std::filesystem::directory_iterator it(parent, ec), end; !ec && it != end;
             it.increment(ec)) {
            std::error_code entry_ec;
            if (!it->is_regular_file(entry_ec))
                continue;
            if (name_starts_with(it->path().filename().string(), prefix))
                candidates.push_back(it->path());
        }
        ec.clear();
    };

    const std::filesystem::path backup(journal.backup_root);
    collect(backup.parent_path(), "backup-");

    if (static_cast<int>(candidates.size()) <= keep)
        return;

    std::sort(candidates.begin(), candidates.end(), [](const auto &left, const auto &right) {
        std::error_code left_ec;
        std::error_code right_ec;
        return std::filesystem::last_write_time(left, left_ec) >
               std::filesystem::last_write_time(right, right_ec);
    });

    const std::filesystem::path current = backup.lexically_normal();
    std::error_code remove_ec;
    for (std::size_t i = static_cast<std::size_t>(keep); i < candidates.size(); ++i) {
        // keep>0 时永远保留本次 journal 记录的备份，避免时间戳精度导致误删。
        if (keep > 0 && candidates[i].lexically_normal() == current)
            continue;
        std::filesystem::remove(candidates[i], remove_ec);
    }
}

Result<void> commit_file(Journal &journal, const std::filesystem::path &journal_path,
                         const ApplyOptions &options, bool reuse_backup)
{
    auto target = install_target(journal);
    if (!target)
        return target.error();
    auto payload = payload_path(journal);
    if (!payload)
        return payload.error();

    std::error_code ec;
    if (!std::filesystem::is_regular_file(payload.value(), ec))
        return make_error(ErrorCode::NotFound,
                          "单文件 payload 不存在：" + payload.value().string(), "apply");

    auto digest = sha256_file(payload.value());
    if (!digest)
        return digest.error();
    if (digest.value() != journal.artifact_sha256)
        return make_error(ErrorCode::HashMismatch, "更新器复核单文件 payload 哈希失败", "apply");

    if (std::filesystem::exists(target.value(), ec) &&
        !std::filesystem::is_regular_file(target.value(), ec))
        return make_error(ErrorCode::InvalidJournal,
                          "单文件覆盖目标不是普通文件：" + target.value().string(), "apply");

    auto saved = save_state(journal, journal_path, "applying");
    if (!saved)
        return saved.error();

    std::filesystem::path backup(journal.backup_root);
    if (!reuse_backup) {
        backup = unique_backup_path(backup);
        journal.backup_root = backup.string();
        auto backed = backup_target(target.value(), backup);
        if (!backed)
            return backed.error();
    }

    auto installed = replace_with(payload.value(), target.value());
    if (!installed)
        return installed.error();

    saved = save_state(journal, journal_path, "applied");
    if (!saved)
        return saved.error();

    auto finished =
        finish_file(journal, journal_path, target.value(), backup, options, false);
    if (!finished)
        return finished;

    cleanup_backups(journal, options.keep_backups);
    return {};
}

Result<bool> recover_file(Journal &journal, const std::filesystem::path &journal_path,
                          const ApplyOptions &options)
{
    if (journal.state != "applying" && journal.state != "applied")
        return false;

    auto target = install_target(journal);
    if (!target)
        return target.error();

    const std::filesystem::path backup(journal.backup_root);
    std::error_code ec;
    const bool backup_exists = std::filesystem::is_regular_file(backup, ec);

    if (journal.state == "applied") {
        auto finished =
            finish_file(journal, journal_path, target.value(), backup, options, true);
        if (!finished)
            return finished.error();
        cleanup_backups(journal, options.keep_backups);
        return true;
    }

    if (!backup_exists)
        return false;

    bool target_is_new = false;
    if (std::filesystem::is_regular_file(target.value(), ec)) {
        auto digest = sha256_file(target.value());
        target_is_new = digest.ok() && digest.value() == journal.artifact_sha256;
    }
    if (target_is_new) {
        auto finished =
            finish_file(journal, journal_path, target.value(), backup, options, true);
        if (!finished)
            return finished.error();
        cleanup_backups(journal, options.keep_backups);
        return true;
    }

    // 备份已完成但替换未落盘：沿用现有备份继续覆盖。
    auto committed = commit_file(journal, journal_path, options, true);
    if (!committed)
        return committed.error();
    return true;
}

} // namespace

Result<void> apply_file_journal(Journal journal, const std::filesystem::path &journal_path,
                                const ApplyOptions &options)
{
    if (journal.state == "committed") {
        cleanup_backups(journal, options.keep_backups);
        return {};
    }

    auto target = install_target(journal);
    if (!target)
        return target.error();

    auto recovered = recover_file(journal, journal_path, options);
    if (!recovered)
        return recovered.error();
    if (recovered.value())
        return {};

    return commit_file(journal, journal_path, options, false);
}

} // namespace relayup
