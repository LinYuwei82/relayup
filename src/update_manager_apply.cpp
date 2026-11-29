#include "relayup/update_manager.h"

#include "relayup/isolation.h"
#include "relayup/process.h"

#include <filesystem>
#include <string>
#include <vector>

namespace relayup {
namespace {

std::vector<std::string> manifest_keys(const UpdateOptions &options)
{
    std::vector<std::string> keys = options.manifest_public_keys;
    if (!options.manifest_public_key.empty())
        keys.insert(keys.begin(), options.manifest_public_key);
    return keys;
}

std::vector<std::string> updater_args(const UpdateOptions &options,
                                      const std::filesystem::path &journal_path)
{
    std::vector<std::string> args = {
        "--apply", journal_path.string(),
        "--wait-pid", std::to_string(current_pid()),
        "--work", options.work_root.string(),
        "--lock", (options.work_root / "apply.lock").string(),
    };
    // 把可信安装目录传给更新器，更新器据此拒绝被篡改的 journal。
    if (!options.install_root.empty()) {
        args.push_back("--install-root");
        args.push_back(options.install_root.string());
    }
    if (!options.updater_manifest.empty()) {
        args.push_back("--updater-manifest");
        args.push_back(options.updater_manifest.string());
        args.push_back("--current-updater-version");
        args.push_back(options.updater_version);
        args.push_back("--current-updater-build");
        args.push_back(std::to_string(options.updater_build));
    }
    // journal 绑定校验用的公钥；公钥不是秘密，可安全通过命令行传递。
    // 轮换期间可能同时传入多把，更新器用 --public-key 重复接受。
    for (const auto &key : manifest_keys(options)) {
        if (key.empty())
            continue;
        args.push_back("--public-key");
        args.push_back(key);
    }
    return args;
}

// bootstrapper 复用同一组参数，并额外拿到需要监督的 worker 路径。
std::vector<std::string> bootstrap_args(const UpdateOptions &options,
                                        const std::filesystem::path &journal_path)
{
    std::vector<std::string> args = updater_args(options, journal_path);
    args.push_back("--worker");
    args.push_back(options.updater_exe.string());
    return args;
}

} // namespace

Result<ApplyReceipt> UpdateManager::apply_and_relaunch(const StagedUpdate &staged)
{
    auto begun = begin(UpdateState::HandingOff, {UpdateState::Staged}, "apply");
    if (!begun)
        return begun.error();

    // 提权/沙盒边界：当前进程写不了安装目录时，更新器（子进程）同样写不了。
    // 沙盒应用必须改走 XPC/特权助手；普通应用需要以管理员/root 启动更新器。
    std::error_code privilege_ec;
    if (std::filesystem::exists(options_.install_root, privilege_ec) &&
        !is_directory_writable(options_.install_root)) {
        const auto privilege = classify_install_privilege(options_.install_root);
        finish(UpdateState::Failed);
        if (privilege == InstallPrivilege::BlockedBySandbox) {
            return make_error(ErrorCode::Unsupported,
                              "沙盒应用不能直接写入安装目录，请通过 XPC/特权助手安装："
                                  + options_.install_root.string(),
                              "apply");
        }
        const std::string reason = is_process_elevated()
                                       ? "安装目录不可写（只读或权限不足）："
                                       : "安装目录不可写，请以管理员/root 运行更新器或使用特权助手：";
        return make_error(ErrorCode::PermissionDenied, reason + options_.install_root.string(),
                          "apply");
    }

    if (!std::filesystem::is_regular_file(options_.updater_exe)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound,
                          "更新器不存在：" + options_.updater_exe.string(), "apply");
    }
    // bootstrapper 是可选的稳定监督进程；启用后由它拉起并监督 updater_exe。
    const bool use_bootstrapper = !options_.bootstrap_exe.empty();
    const std::filesystem::path &spawn_exe =
        use_bootstrapper ? options_.bootstrap_exe : options_.updater_exe;
    if (!std::filesystem::is_regular_file(spawn_exe)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound,
                          "更新器/bootstrapper 不存在：" + spawn_exe.string(), "apply");
    }
    if (!std::filesystem::is_regular_file(staged.journal_path)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound, "journal 不存在", "apply");
    }

    auto spawned = spawn_detached(spawn_exe,
                                  use_bootstrapper
                                      ? bootstrap_args(options_, staged.journal_path)
                                      : updater_args(options_, staged.journal_path),
                                  options_.work_root);
    if (!spawned) {
        finish(UpdateState::Failed);
        return spawned.error();
    }

    ApplyReceipt receipt;
    receipt.updater_pid = spawned.value();
    receipt.journal_path = staged.journal_path;
    finish(UpdateState::Exited);
    return receipt;
}

} // namespace relayup
