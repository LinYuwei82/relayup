#include "relayup/update_manager.h"

#include "relayup/isolation.h"
#include "relayup/path_utf8.h"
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
                                      const StagedUpdate &staged)
{
    std::vector<std::string> args = {
        "--apply", path_to_utf8(staged.journal_path),
        "--wait-pid", std::to_string(current_pid()),
        "--work", path_to_utf8(options.work_root),
        "--lock", path_to_utf8(options.work_root / "apply.lock"),
        "--product", options.product,
        "--install-root", path_to_utf8(options.install_root),
        "--payload", path_to_utf8(staged.payload),
        "--relaunch-exe", options.relaunch_exe,
        "--health-timeout-ms", std::to_string(options.health_timeout.count()),
        "--keep-backups", std::to_string(options.keep_backups),
        "--max-payload-bytes", std::to_string(options.max_payload_bytes),
        "--max-payload-files", std::to_string(options.max_payload_files),
    };
    for (const auto &arg : options.relaunch_args) {
        args.push_back("--relaunch-arg");
        args.push_back(arg);
    }
    for (const auto &relative : options.preserved_paths) {
        args.push_back("--preserve");
        args.push_back(relative);
    }
    if (!options.updater_manifest.empty()) {
        args.push_back("--updater-manifest");
        args.push_back(path_to_utf8(options.updater_manifest));
        args.push_back("--current-updater-version");
        args.push_back(options.updater_version);
        args.push_back("--current-updater-build");
        args.push_back(std::to_string(options.updater_build));
    }
    for (const auto &key : manifest_keys(options)) {
        if (key.empty())
            continue;
        args.push_back("--public-key");
        args.push_back(key);
    }
    if (options.require_platform_signature)
        args.push_back("--require-platform-signature");
    if (options.require_notarization)
        args.push_back("--require-notarization");
    if (options.require_signing_identity)
        args.push_back("--require-signing-identity");
    if (options.allow_untrusted_platform_signature)
        args.push_back("--allow-untrusted-platform-signature");
    return args;
}

std::vector<std::string> bootstrap_args(const UpdateOptions &options,
                                        const StagedUpdate &staged)
{
    auto args = updater_args(options, staged);
    args.push_back("--worker");
    args.push_back(path_to_utf8(options.updater_exe));
    return args;
}

} // namespace

Result<ApplyReceipt> UpdateManager::apply_and_relaunch(const StagedUpdate &staged)
{
    auto begun = begin(UpdateState::HandingOff, {UpdateState::Staged}, "apply");
    if (!begun)
        return begun.error();

    // rename 的权限来源是安装根父目录，而不是安装目录自身。
    std::error_code privilege_ec;
    const auto install_parent = options_.install_root.parent_path();
    if (!std::filesystem::is_directory(install_parent, privilege_ec) ||
        !is_directory_writable(install_parent)) {
        finish(UpdateState::Failed);
        if (is_app_sandboxed()) {
            return make_error(ErrorCode::Unsupported,
                              "沙盒应用不能直接执行安装事务，请通过特权助手安装", "apply");
        }
        return make_error(ErrorCode::PermissionDenied,
                          "安装根父目录不可写，请提权或使用特权助手：" +
                              path_to_utf8(install_parent),
                          "apply");
    }
    if (!std::filesystem::is_regular_file(options_.updater_exe)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound,
                          "更新器不存在：" + path_to_utf8(options_.updater_exe), "apply");
    }
    const bool use_bootstrapper = !options_.bootstrap_exe.empty();
    const std::filesystem::path &spawn_exe =
        use_bootstrapper ? options_.bootstrap_exe : options_.updater_exe;
    if (!std::filesystem::is_regular_file(spawn_exe)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound,
                          "更新器/bootstrapper 不存在：" + path_to_utf8(spawn_exe), "apply");
    }
    if (!std::filesystem::is_regular_file(staged.journal_path) ||
        !std::filesystem::exists(staged.payload)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound, "journal 或 payload 不存在", "apply");
    }

    auto spawned = spawn_detached(spawn_exe,
                                  use_bootstrapper ? bootstrap_args(options_, staged)
                                                   : updater_args(options_, staged),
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
