#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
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
    std::vector<std::string> public_keys;
    std::filesystem::path install_root;
    std::string helper_service;
    std::chrono::milliseconds helper_timeout{120000};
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
            std::string key;
            if (!next(key))
                return args;
            args.public_keys.push_back(std::move(key));
        } else if (flag == "--install-root") {
            if (!next(value))
                return args;
            args.install_root = value;
        } else if (flag == "--helper-service") {
            if (!next(args.helper_service))
                return args;
        } else if (flag == "--helper-timeout-ms") {
            if (!next(value))
                return args;
            args.helper_timeout = std::chrono::milliseconds(std::stoll(value));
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

// XPC/特权助手模式：只接受带签名绑定的 journal + 预配置安装根，
// 避免被沙盒内应用借用助手写入任意目录。
bool validate_xpc_helper(const Args &args, const relayup::Journal &journal)
{
    if (!args.xpc_helper)
        return true;
    if (args.install_root.empty() || args.public_keys.empty()) {
        append_log(args.work, "xpc-helper rejected: missing --install-root or --public-key");
        return false;
    }
    if (journal.manifest_raw.empty()) {
        append_log(args.work, "xpc-helper rejected: journal has no signed manifest binding");
        return false;
    }
    return true;
}

// 自更新交接：新更新器先写 ack，证明自己已成功启动。
void write_ready_marker(const std::filesystem::path &ack)
{
    if (ack.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(ack.parent_path(), ec);
    std::ofstream output(ack);
    output << "ready";
}

// 新更新器需要等旧更新器释放锁；普通启动不等待。
bool wait_for_parent(const Args &args)
{
    if (!args.wait_pid)
        return true;
    auto waited = relayup::wait_for_exit(*args.wait_pid, std::chrono::seconds{60});
    if (!waited) {
        append_log(args.work, "wait pid failed: " + waited.error().message);
        return false;
    }
    append_log(args.work, "parent exited; continue");
    return true;
}

// 返回非空退出码表示 main 应直接返回；nullopt 表示继续执行本次更新。
std::optional<int> run_self_update(const Args &args)
{
    if (args.no_self_update || args.updater_manifest.empty())
        return std::nullopt;

    // 自更新必须用编译期/部署时固定的 Ed25519 公钥验签；没有公钥就不升级更新器。
    if (args.public_keys.empty()) {
        append_log(args.work, "self-update skipped: missing --public-key (never trust unsigned)");
        return std::nullopt;
    }

    auto keyring = relayup::make_ed25519_keyring(args.public_keys);
    if (!keyring) {
        append_log(args.work,
                   "self-update skipped: invalid public key: " + keyring.error().message);
        return std::nullopt;
    }

    auto verifier = std::make_shared<relayup::Ed25519Keyring>(keyring.take());
    relayup::SelfUpdater self(args.work, verifier);
    auto release = self.check(args.updater_manifest, args.current_updater_build);
    if (!release) {
        append_log(args.work, "self-update check failed: " + release.error().message);
        return std::nullopt;
    }
    if (!release.value())
        return std::nullopt;

    append_log(args.work, "updater self-update available: " + release.value()->version);
    auto staged = self.stage(*release.value());
    if (!staged) {
        append_log(args.work, "self-update stage failed: " + staged.error().message);
        return std::nullopt;
    }

    const std::uint64_t parent = args.wait_pid.value_or(relayup::current_pid());
    auto handed = self.handoff(staged.value(), args.journal, args.install_root, args.lock,
                               parent, std::chrono::seconds{10}, args.public_keys);
    if (handed && handed.value()) {
        append_log(args.work, "new updater ready; old updater exits");
        return 0;
    }
    append_log(args.work, "self-update handoff failed; continue with old updater");
    return std::nullopt;
}

int apply_and_log(const Args &args, relayup::Journal journal)
{
    relayup::ApplyOptions options;
    options.expected_install_root = args.install_root;
    options.require_platform_signature = args.require_platform_signature;
    options.require_notarization = args.require_notarization;
    options.require_signing_identity = args.require_signing_identity;
    options.manifest_public_keys = args.public_keys;
    options.enforce_helper_boundary = args.xpc_helper;

    auto applied = relayup::apply_journal(std::move(journal), args.journal, options);
    if (!applied) {
        append_log(args.work, "apply failed at " + applied.error().stage + ": " +
                                  applied.error().message);
        return 1;
    }

    append_log(args.work, "apply committed");
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    bool ok = false;
    const Args args = parse_args(argc, argv, ok);
    if (!ok) {
        std::cerr << "usage: relayup_updater --apply <journal> [--wait-pid <pid>] "
                     "[--work <dir>] [--lock <dir>] [--ack <file>] [--abort <file>] "
                     "[--updater-manifest <file>] [--public-key <base64|id=base64>]... "
                     "[--install-root <dir>] [--helper-service <mach-service>] "
                     "[--helper-timeout-ms <n>] "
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

    write_ready_marker(args.ack);

    // 新更新器需要等旧更新器释放锁；普通启动不等待。
    const auto lock_wait = args.ack.empty() ? std::chrono::milliseconds{0}
                                            : std::chrono::seconds{30};
    // 旧更新器若在上次交接中崩溃，锁目录会残留；清理 pid 已不存在的陈旧锁。
    auto lock = relayup::ScopedLock::acquire_recovering_stale(args.lock, lock_wait);
    if (!lock) {
        append_log(args.work, "lock failed: " + lock.error().message);
        return 3;
    }

    // 旧更新器已放弃交接：新更新器直接退出，避免双重执行。
    if (!args.abort.empty() && std::filesystem::exists(args.abort)) {
        append_log(args.work, "self-update abort marker found; exit");
        return 0;
    }

    if (!validate_xpc_helper(args, journal.value()))
        return 6;

    if (!wait_for_parent(args))
        return 4;

    if (auto code = run_self_update(args))
        return *code;

    // 已安装特权服务时，由助手完成替换：更新器保持普通用户身份，不直接写安装目录。
    if (!args.helper_service.empty()) {
        auto reply = submit_journal_to_helper(args.helper_service, args.journal,
                                              args.helper_timeout);
        if (!reply) {
            append_log(args.work, "helper request failed: " + reply.error().message);
            return 7;
        }
        if (!reply.value().ok) {
            append_log(args.work, "helper rejected update: " + reply.value().code + " " +
                                      reply.value().message);
            return 8;
        }
        append_log(args.work, "helper applied update via " + args.helper_service);
        return 0;
    }

    return apply_and_log(args, journal.take());
}
