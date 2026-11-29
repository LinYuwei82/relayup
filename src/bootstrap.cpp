#include "relayup/bootstrap.h"

#include "relayup/applier.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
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
    if (work.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(work, ec);
    std::ofstream output(work / "relayup.log", std::ios::app);
    output << "[boot] " << message << '\n';
}

std::filesystem::path resolve_lock(const BootstrapOptions &options)
{
    if (!options.lock_path.empty())
        return options.lock_path;
    return options.work_root / "apply.lock";
}

std::filesystem::path resolve_supervisor_lock(const BootstrapOptions &options)
{
    if (!options.supervisor_lock.empty())
        return options.supervisor_lock;
    return options.work_root / "supervisor.lock";
}

bool is_terminal_state(const std::string &state)
{
    return state == "committed" || state == "rolled_back";
}

bool needs_manual_recovery(const std::string &state)
{
    return state == "rollback_blocked";
}

std::vector<std::string> manifest_keys(const BootstrapOptions &options)
{
    std::vector<std::string> keys = options.manifest_public_keys;
    if (!options.manifest_public_key.empty())
        keys.insert(keys.begin(), options.manifest_public_key);
    return keys;
}

std::vector<std::string> worker_args(const BootstrapOptions &options)
{
    std::vector<std::string> args = {
        "--apply", options.journal_path.string(),
        "--work", options.work_root.string(),
        "--lock", resolve_lock(options).string(),
        // 自更新统一由 bootstrapper 负责，worker 不再形成第二条进程链。
        "--no-self-update",
    };
    if (!options.install_root.empty()) {
        args.push_back("--install-root");
        args.push_back(options.install_root.string());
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
    if (options.enforce_helper_boundary)
        args.push_back("--xpc-helper");
    return args;
}

// 升级失败不阻断主流程：继续用调用方配置的旧 worker 完成本次更新。
std::filesystem::path upgrade_worker(const BootstrapOptions &options)
{
    std::filesystem::path worker = options.worker_exe;
    const auto keys = manifest_keys(options);
    if (options.updater_manifest.empty() || keys.empty())
        return worker;

    auto keyring = make_ed25519_keyring(keys);
    if (!keyring) {
        append_log(options.work_root,
                   "worker upgrade skipped: invalid public key: " + keyring.error().message);
        return worker;
    }

    auto verifier = std::make_shared<Ed25519Keyring>(keyring.take());
    SelfUpdater self(options.work_root, verifier);
    auto release = self.check(options.updater_manifest, options.updater_build);
    if (!release) {
        append_log(options.work_root,
                   "worker upgrade check failed: " + release.error().message);
        return worker;
    }
    if (!release.value())
        return worker;

    auto staged = self.stage(*release.value());
    if (!staged) {
        append_log(options.work_root,
                   "worker upgrade stage failed: " + staged.error().message);
        return worker;
    }

    append_log(options.work_root,
               "worker upgraded to " + release.value()->version + " at " +
                   staged.value().string());
    return staged.take();
}

// 拉起 worker 前清理上一轮被终止进程遗留的 apply.lock；
// 如果锁仍被活进程持有，说明有另一个 apply 在运行，直接返回错误。
Result<void> clear_stale_apply_lock(const BootstrapOptions &options)
{
    auto probe = ScopedLock::acquire_recovering_stale(resolve_lock(options),
                                                      std::chrono::milliseconds{200});
    if (!probe)
        return probe.error();
    return {};
}

Result<void> wait_for_parent(const BootstrapOptions &options)
{
    if (!options.wait_pid)
        return {};
    auto waited = wait_for_exit(*options.wait_pid, options.wait_timeout);
    if (!waited) {
        append_log(options.work_root, "wait parent failed: " + waited.error().message);
        return waited;
    }
    append_log(options.work_root, "parent exited; start worker");
    return {};
}

} // namespace

Result<void> run_bootstrap(const BootstrapOptions &options)
{
    if (options.work_root.empty() || options.journal_path.empty()
        || options.worker_exe.empty()) {
        return make_error(ErrorCode::Internal,
                          "bootstrapper 缺少 work_root / journal / worker 配置", "bootstrap");
    }

    auto supervisor = ScopedLock::acquire_recovering_stale(resolve_supervisor_lock(options));
    if (!supervisor) {
        if (supervisor.error().code == ErrorCode::AlreadyRunning) {
            // 另一个 bootstrapper 正在监督同一次更新，本次直接退出即可。
            return {};
        }
        return supervisor.error();
    }

    auto journal = read_journal(options.journal_path);
    if (!journal) {
        append_log(options.work_root, "read journal failed: " + journal.error().message);
        return journal.error();
    }
    if (is_terminal_state(journal.value().state))
        return {};
    if (needs_manual_recovery(journal.value().state)) {
        return make_error(ErrorCode::Internal,
                          "journal 处于 rollback_blocked，需要人工恢复安装目录", "bootstrap");
    }

    auto parent = wait_for_parent(options);
    if (!parent)
        return parent;

    const std::filesystem::path worker = upgrade_worker(options);
    if (!std::filesystem::is_regular_file(worker))
        return make_error(ErrorCode::NotFound, "worker 不存在：" + worker.string(), "bootstrap");

    const auto timeout = options.apply_timeout.count() > 0
                             ? options.apply_timeout
                             : std::chrono::milliseconds{300000};
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    const int attempts = std::max(1, options.max_attempts);

    for (int attempt = 0; attempt < attempts; ++attempt) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            break;

        auto ready = clear_stale_apply_lock(options);
        if (!ready) {
            append_log(options.work_root, "apply lock unavailable: " + ready.error().message);
            return ready.error();
        }

        auto spawned = spawn_detached(worker, worker_args(options), options.work_root);
        if (!spawned) {
            append_log(options.work_root, "spawn worker failed: " + spawned.error().message);
            break;
        }
        append_log(options.work_root, "worker started, pid=" + std::to_string(spawned.value()));

        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        auto waited = wait_for_exit(spawned.value(),
                                    remaining.count() > 0 ? remaining
                                                          : std::chrono::milliseconds{1});
        if (!waited) {
            if (waited.error().code == ErrorCode::Timeout) {
                append_log(options.work_root, "worker timeout; terminating");
                (void)terminate_process(spawned.value());
            } else {
                append_log(options.work_root,
                           "wait worker failed: " + waited.error().message);
            }
        }

        auto latest = read_journal(options.journal_path);
        if (latest && is_terminal_state(latest.value().state))
            return {};
        if (latest && needs_manual_recovery(latest.value().state)) {
            return make_error(ErrorCode::Internal,
                              "journal 进入 rollback_blocked，停止自动恢复", "bootstrap");
        }
        append_log(options.work_root,
                   std::string("worker finished without terminal state") +
                       (latest ? " (state=" + latest.value().state + ")" : ""));
    }

    // 兜底：worker 无法完成时由 bootstrapper 在进程内复用 apply_journal 的恢复逻辑。
    auto lock = ScopedLock::acquire_recovering_stale(resolve_lock(options),
                                                     std::chrono::seconds{5});
    if (!lock) {
        append_log(options.work_root, "fallback lock failed: " + lock.error().message);
        return lock.error();
    }

    auto latest = read_journal(options.journal_path);
    if (!latest)
        return latest.error();
    if (is_terminal_state(latest.value().state))
        return {};
    if (needs_manual_recovery(latest.value().state)) {
        return make_error(ErrorCode::Internal,
                          "journal 处于 rollback_blocked，需要人工恢复安装目录", "bootstrap");
    }

    ApplyOptions apply;
    apply.expected_install_root = options.install_root;
    apply.require_platform_signature = options.require_platform_signature;
    apply.require_notarization = options.require_notarization;
    apply.require_signing_identity = options.require_signing_identity;
    apply.manifest_public_key = options.manifest_public_key;
    apply.manifest_public_keys = options.manifest_public_keys;
    apply.enforce_helper_boundary = options.enforce_helper_boundary;

    append_log(options.work_root, "fallback apply_journal (state=" + latest.value().state + ")");
    auto applied = apply_journal(latest.take(), options.journal_path, apply);
    if (!applied) {
        // apply 失败但 journal 已回滚，同样视为没有未完成的更新，避免被反复重启。
        auto after = read_journal(options.journal_path);
        if (after && is_terminal_state(after.value().state))
            return {};
        return applied;
    }
    return {};
}

} // namespace relayup
