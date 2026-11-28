#include "relayup/applier.h"

#include "relayup/process.h"
#include "relayup/sha256.h"

#include <thread>

namespace relayup {
namespace {

Result<void> save_state(Journal &journal, const std::filesystem::path &path,
                        std::string_view state)
{
    journal.state = std::string(state);
    return write_journal(journal, path);
}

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

Result<void> relaunch(const Journal &journal)
{
    const auto exe = resolve_relaunch(journal);
    if (!std::filesystem::exists(exe))
        return make_error(ErrorCode::NotFound, "重启目标不存在：" + exe.string(), "apply");
    return spawn_detached(exe, journal.relaunch_args, journal.install_root).ok()
               ? Result<void>{}
               : Result<void>{make_error(ErrorCode::Internal, "重启程序失败", "apply")};
}

Result<void> rollback(Journal &journal, const std::filesystem::path &journal_path,
                      const std::filesystem::path &backup)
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
    (void)relaunch(journal);
    return make_error(ErrorCode::Internal, "新版本健康检查失败，已回滚旧版本", "rollback");
}

} // namespace

Result<void> apply_journal(Journal journal, const std::filesystem::path &journal_path,
                           const ApplyOptions &options)
{
    const std::filesystem::path install_root(journal.install_root);
    const std::filesystem::path staging_root(journal.staging_root);
    const std::filesystem::path payload = staging_root / "payload";

    if (journal.install_root.empty() || !install_root.is_absolute())
        return make_error(ErrorCode::InvalidJournal, "install_root 必须是绝对路径", "apply");
    if (install_root == install_root.root_path())
        return make_error(ErrorCode::InvalidJournal, "拒绝把根目录作为安装目录", "apply");
    if (!options.expected_install_root.empty() &&
        install_root.lexically_normal() !=
            options.expected_install_root.lexically_normal())
        return make_error(ErrorCode::InvalidJournal,
                          "journal install_root 与预期安装目录不一致：" +
                              install_root.string(),
                          "apply");
    if (!std::filesystem::is_directory(payload))
        return make_error(ErrorCode::NotFound, "payload 不存在：" + payload.string(), "apply");

    auto digest = sha256_tree(payload);
    if (!digest)
        return digest.error();
    if (digest.value() != journal.artifact_sha256)
        return make_error(ErrorCode::HashMismatch, "更新器复核 payload 哈希失败", "apply");

    std::filesystem::path backup(journal.backup_root);
    if (backup.empty()) {
        backup = install_root.parent_path() /
                 (install_root.filename().string() + ".backup-" +
                  std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    }
    std::error_code ec;
    if (std::filesystem::exists(backup, ec)) {
        int index = 1;
        std::filesystem::path candidate = backup;
        while (std::filesystem::exists(candidate, ec))
            candidate = backup.string() + "-" + std::to_string(index++);
        backup = candidate;
    }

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

    auto started = relaunch(journal);
    if (!started) {
        return rollback(journal, journal_path, backup);
    }

    const std::filesystem::path ready = health_path(journal);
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
        return rollback(journal, journal_path, backup);

    (void)save_state(journal, journal_path, "committed");
    return {};
}

} // namespace relayup
