#include "relayup/bootstrap.h"

#include "relayup/applier.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/path_utf8.h"
#include "relayup/process.h"
#include "relayup/self_update.h"
#include "relayup/verifier.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace relayup {
namespace {

void append_log(const std::filesystem::path &work, const std::string &message)
{
    if (work.empty()) return;
    std::error_code ec;
    std::filesystem::create_directories(work, ec);
    std::ofstream output(work / "relayup.log", std::ios::app);
    output << "[boot] " << message << '\n';
}

std::filesystem::path resolve_lock(const BootstrapOptions &options)
{
    return options.lock_path.empty() ? options.work_root / "apply.lock" : options.lock_path;
}
std::filesystem::path resolve_supervisor_lock(const BootstrapOptions &options)
{
    return options.supervisor_lock.empty() ? options.work_root / "supervisor.lock"
                                           : options.supervisor_lock;
}
bool terminal(const std::string &state)
{
    return state == "committed" || state == "rolled_back";
}
std::vector<std::string> manifest_keys(const BootstrapOptions &options)
{
    auto keys = options.manifest_public_keys;
    if (!options.manifest_public_key.empty()) keys.insert(keys.begin(), options.manifest_public_key);
    return keys;
}
ApplyPolicy make_policy(const BootstrapOptions &options)
{
    ApplyPolicy policy;
    policy.product = options.product;
    policy.install_root = options.install_root;
    policy.work_root = options.work_root;
    policy.payload_path = options.payload_path;
    policy.relaunch_exe = options.relaunch_exe;
    policy.relaunch_args = options.relaunch_args;
    policy.preserved_paths = options.preserved_paths;
    policy.manifest_public_key = options.manifest_public_key;
    policy.manifest_public_keys = options.manifest_public_keys;
    policy.require_platform_signature = options.require_platform_signature;
    policy.require_notarization = options.require_notarization;
    policy.require_signing_identity = options.require_signing_identity;
    policy.allow_untrusted_platform_signature = options.allow_untrusted_platform_signature;
    policy.enforce_helper_boundary = options.enforce_helper_boundary;
    policy.health_timeout = options.health_timeout;
    policy.keep_backups = options.keep_backups;
    policy.max_payload_bytes = options.max_payload_bytes;
    policy.max_payload_files = options.max_payload_files;
    return policy;
}
std::vector<std::string> worker_args(const BootstrapOptions &options)
{
    std::vector<std::string> args = {
        "--apply", path_to_utf8(options.journal_path), "--work", path_to_utf8(options.work_root),
        "--lock", path_to_utf8(resolve_lock(options)), "--no-self-update",
        "--product", options.product, "--install-root", path_to_utf8(options.install_root),
        "--payload", path_to_utf8(options.payload_path), "--relaunch-exe", options.relaunch_exe,
        "--health-timeout-ms", std::to_string(options.health_timeout.count()),
        "--keep-backups", std::to_string(options.keep_backups),
        "--max-payload-bytes", std::to_string(options.max_payload_bytes),
        "--max-payload-files", std::to_string(options.max_payload_files)};
    for (const auto &arg : options.relaunch_args) {
        args.push_back("--relaunch-arg"); args.push_back(arg);
    }
    for (const auto &relative : options.preserved_paths) {
        args.push_back("--preserve"); args.push_back(relative);
    }
    for (const auto &key : manifest_keys(options)) {
        args.push_back("--public-key"); args.push_back(key);
    }
    if (options.require_platform_signature) args.push_back("--require-platform-signature");
    if (options.require_notarization) args.push_back("--require-notarization");
    if (options.require_signing_identity) args.push_back("--require-signing-identity");
    if (options.allow_untrusted_platform_signature)
        args.push_back("--allow-untrusted-platform-signature");
    if (options.enforce_helper_boundary) args.push_back("--xpc-helper");
    return args;
}
std::filesystem::path upgrade_worker(const BootstrapOptions &options)
{
    std::filesystem::path worker = options.worker_exe;
    const auto keys = manifest_keys(options);
    if (options.updater_manifest.empty() || keys.empty()) return worker;
    auto keyring = make_ed25519_keyring(keys);
    if (!keyring) return worker;
    auto verifier = std::make_shared<Ed25519Keyring>(keyring.take());
    SelfUpdater self(options.work_root, verifier);
    auto release = self.check(options.updater_manifest, options.updater_build);
    if (!release || !release.value()) return worker;
    auto staged = self.stage(*release.value());
    return staged ? staged.take() : worker;
}
Result<void> wait_parent(const BootstrapOptions &options)
{
    if (!options.wait_pid) return {};
    return wait_for_exit(*options.wait_pid, options.wait_timeout);
}
Result<void> fallback_apply(const BootstrapOptions &options)
{
    auto lock = ScopedLock::acquire_recovering_stale(resolve_lock(options), std::chrono::seconds{5});
    if (!lock) return lock.error();
    auto journal = read_journal(options.journal_path);
    if (!journal) return journal.error();
    if (terminal(journal.value().state)) return {};
    append_log(options.work_root, "fallback apply_journal (state=" + journal.value().state + ")");
    auto applied = apply_journal(journal.take(), options.journal_path, make_policy(options));
    if (!applied) {
        auto after = read_journal(options.journal_path);
        if (after && terminal(after.value().state)) return {};
    }
    return applied;
}

} // namespace

Result<void> run_bootstrap(const BootstrapOptions &options)
{
    if (options.work_root.empty() || options.install_root.empty() || options.product.empty() ||
        options.relaunch_exe.empty())
        return make_error(ErrorCode::Internal, "bootstrap 缺少可信安装策略", "bootstrap");
    auto supervisor = ScopedLock::acquire_recovering_stale(resolve_supervisor_lock(options));
    if (!supervisor)
        return supervisor.error().code == ErrorCode::AlreadyRunning ? Result<void>{}
                                                                   : Result<void>{supervisor.error()};
    if (options.recover_pending)
        return recover_pending_transactions(make_policy(options));
    if (options.journal_path.empty())
        return make_error(ErrorCode::Internal, "bootstrap 缺少 journal", "bootstrap");
    auto journal = read_journal(options.journal_path);
    if (!journal) return journal.error();
    if (terminal(journal.value().state)) return {};
    if (options.recover_only) return fallback_apply(options);
    if (options.worker_exe.empty())
        return make_error(ErrorCode::Internal, "bootstrap 缺少 worker", "bootstrap");
    auto parent = wait_parent(options);
    if (!parent) return parent;

    const std::filesystem::path worker = upgrade_worker(options);
    if (!std::filesystem::is_regular_file(worker))
        return make_error(ErrorCode::NotFound, "worker 不存在：" + worker.string(), "bootstrap");
    const auto timeout = options.apply_timeout.count() > 0 ? options.apply_timeout
                                                           : std::chrono::milliseconds{300000};
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (int attempt = 0; attempt < std::max(1, options.max_attempts); ++attempt) {
        if (std::chrono::steady_clock::now() >= deadline) break;
        {
            auto probe = ScopedLock::acquire_recovering_stale(resolve_lock(options),
                                                              std::chrono::milliseconds{200});
            if (!probe) return probe.error();
        }
        auto spawned = spawn_detached(worker, worker_args(options), options.work_root);
        if (!spawned) break;
        append_log(options.work_root, "worker started, pid=" + std::to_string(spawned.value()));
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        auto waited = wait_for_exit(spawned.value(), remaining.count() > 0 ? remaining
                                                                          : std::chrono::milliseconds{1});
        if (!waited) {
            if (waited.error().code == ErrorCode::Timeout) {
                append_log(options.work_root, "worker timeout; terminating");
                (void)terminate_process(spawned.value()); // 只允许终止 relayup worker。
            } else {
                append_log(options.work_root, "wait worker failed: " + waited.error().message);
            }
        }
        auto latest = read_journal(options.journal_path);
        if (latest && terminal(latest.value().state)) return {};
    }
    return fallback_apply(options);
}

} // namespace relayup
