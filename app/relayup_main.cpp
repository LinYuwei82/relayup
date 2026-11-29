#include "relayup/applier.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/process.h"
#include "relayup/self_update.h"
#include "relayup/verifier.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace relayup;

struct Args {
    std::filesystem::path journal;
    std::filesystem::path work;
    std::filesystem::path lock;
    std::filesystem::path ack;
    std::filesystem::path abort;
    std::filesystem::path updater_manifest;
    std::string public_key;
    std::filesystem::path install_root;
    std::string current_updater_version;
    int current_updater_build = 0;
    std::optional<std::uint64_t> wait_pid;
    bool no_self_update = false;
    bool require_platform_signature = false;
    bool require_notarization = false;
    bool require_signing_identity = false;
    bool xpc_helper = false;
};

void append_log(const std::filesystem::path &work, const std::string &message)
{
    if (work.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(work, ec);
    std::ofstream output(work / "relayup.log", std::ios::app);
    output << message << '\n';
}

Args parse_args(int argc, char **argv, bool &ok)
{
    Args args;
    ok = true;
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc) {
                ok = false;
                return false;
            }
            out = argv[++i];
            return true;
        };
        std::string value;
        if (flag == "--apply") {
            if (!next(value))
                return args;
            args.journal = value;
        } else if (flag == "--work") {
            if (!next(value))
                return args;
            args.work = value;
        } else if (flag == "--lock") {
            if (!next(value))
                return args;
            args.lock = value;
        } else if (flag == "--ack") {
            if (!next(value))
                return args;
            args.ack = value;
        } else if (flag == "--abort") {
            if (!next(value))
                return args;
            args.abort = value;
        } else if (flag == "--updater-manifest") {
            if (!next(value))
                return args;
            args.updater_manifest = value;
        } else if (flag == "--public-key") {
            if (!next(args.public_key))
                return args;
        } else if (flag == "--install-root") {
            if (!next(value))
                return args;
            args.install_root = value;
        } else if (flag == "--current-updater-version") {
            if (!next(args.current_updater_version))
                return args;
        } else if (flag == "--current-updater-build") {
            if (!next(value))
                return args;
            args.current_updater_build = std::stoi(value);
        } else if (flag == "--wait-pid") {
            if (!next(value))
                return args;
            args.wait_pid = static_cast<std::uint64_t>(std::stoull(value));
        } else if (flag == "--no-self-update") {
            args.no_self_update = true;
        } else if (flag == "--require-platform-signature") {
            args.require_platform_signature = true;
        } else if (flag == "--require-notarization") {
            args.require_notarization = true;
        } else if (flag == "--require-signing-identity") {
            args.require_signing_identity = true;
        } else if (flag == "--xpc-helper") {
            args.xpc_helper = true;
        } else {
            ok = false;
            return args;
        }
    }
    if (args.journal.empty())
        ok = false;
    if (args.work.empty() && !args.journal.empty())
        args.work = args.journal.parent_path();
    if (args.lock.empty() && !args.work.empty())
        args.lock = args.work / "apply.lock";
    return args;
}

} // namespace

int main(int argc, char **argv)
{
    bool ok = false;
    const Args args = parse_args(argc, argv, ok);
    if (!ok) {
        std::cerr << "usage: relayup_updater --apply <journal> [--wait-pid <pid>] "
                     "[--work <dir>] [--lock <dir>] [--ack <file>] [--abort <file>] "
                     "[--updater-manifest <file>] [--public-key <base64>] "
                     "[--install-root <dir>] "
                     "[--current-updater-version <ver>] "
                     "[--current-updater-build <n>] [--no-self-update] "
                     "[--require-platform-signature] [--require-notarization] "
                     "[--require-signing-identity] [--xpc-helper]\n";
        return 2;
    }

    append_log(args.work, "updater start; journal=" + args.journal.string());

    // 先校验 journal，再写 ack：新更新器只有确认自己真的能继续，才让旧更新器退出。
    auto journal = relayup::read_journal(args.journal);
    if (!journal) {
        append_log(args.work, "read journal failed: " + journal.error().message);
        return 5;
    }

    if (!args.abort.empty() && std::filesystem::exists(args.abort)) {
        append_log(args.work, "self-update abort marker found; exit");
        return 0;
    }

    // 自更新交接：新更新器先写 ack，证明自己已成功启动。
    if (!args.ack.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(args.ack.parent_path(), ec);
        std::ofstream ack(args.ack);
        ack << "ready";
    }

    // 新更新器需要等旧更新器释放锁；普通启动不等待。
    const auto lock_wait = args.ack.empty() ? std::chrono::milliseconds{0}
                                            : std::chrono::seconds{30};
    auto lock = relayup::ScopedLock::acquire(args.lock, lock_wait);
    if (!lock) {
        append_log(args.work, "lock failed: " + lock.error().message);
        return 3;
    }

    // 旧更新器已放弃交接：新更新器直接退出，避免双重执行。
    if (!args.abort.empty() && std::filesystem::exists(args.abort)) {
        append_log(args.work, "self-update abort marker found; exit");
        return 0;
    }

    // XPC/特权助手模式：只接受带签名绑定的 journal + 预配置安装根，
    // 避免被沙盒内应用借用助手写入任意目录。
    if (args.xpc_helper) {
        if (args.install_root.empty() || args.public_key.empty()) {
            append_log(args.work,
                       "xpc-helper rejected: missing --install-root or --public-key");
            return 6;
        }
        if (journal.value().manifest_raw.empty()) {
            append_log(args.work,
                       "xpc-helper rejected: journal has no signed manifest binding");
            return 6;
        }
    }

    if (args.wait_pid) {
        auto waited = relayup::wait_for_exit(*args.wait_pid, std::chrono::seconds{60});
        if (!waited) {
            append_log(args.work, "wait pid failed: " + waited.error().message);
            return 4;
        }
        append_log(args.work, "parent exited; continue");
    }

    if (!args.no_self_update && !args.updater_manifest.empty()) {
        // 自更新必须用编译期/部署时固定的 Ed25519 公钥验签；没有公钥就不升级更新器。
        if (args.public_key.empty()) {
            append_log(args.work,
                       "self-update skipped: missing --public-key (never trust unsigned)");
        } else {
            auto parsed_key = relayup::Ed25519Verifier::from_base64(args.public_key);
            if (!parsed_key) {
                append_log(args.work, "self-update skipped: invalid public key: " +
                                          parsed_key.error().message);
            } else {
                auto verifier =
                    std::make_shared<relayup::Ed25519Verifier>(parsed_key.take());
                relayup::SelfUpdater self(args.work, verifier);
                auto release = self.check(args.updater_manifest, args.current_updater_build);
                if (!release) {
                    append_log(args.work,
                               "self-update check failed: " + release.error().message);
                } else if (release.value()) {
                    append_log(args.work, "updater self-update available: " +
                                              release.value()->version);
                    auto staged = self.stage(*release.value());
                    if (!staged) {
                        append_log(args.work,
                                   "self-update stage failed: " + staged.error().message);
                    } else {
                        const std::uint64_t parent =
                            args.wait_pid.value_or(relayup::current_pid());
                        auto handed = self.handoff(staged.value(), args.journal,
                                                   args.install_root, args.lock, parent,
                                                   std::chrono::seconds{10},
                                                   args.public_key);
                        if (handed && handed.value()) {
                            append_log(args.work, "new updater ready; old updater exits");
                            return 0;
                        }
                        append_log(args.work,
                                   "self-update handoff failed; continue with old updater");
                    }
                }
            }
        }
    }

    relayup::ApplyOptions options;
    options.expected_install_root = args.install_root;
    options.require_platform_signature = args.require_platform_signature;
    options.require_notarization = args.require_notarization;
    options.require_signing_identity = args.require_signing_identity;
    options.manifest_public_key = args.public_key;
    options.enforce_helper_boundary = args.xpc_helper;
    auto applied = relayup::apply_journal(journal.take(), args.journal, options);
    if (!applied) {
        append_log(args.work, "apply failed at " + applied.error().stage + ": " +
                                  applied.error().message);
        return 1;
    }

    append_log(args.work, "apply committed");
    return 0;
}
