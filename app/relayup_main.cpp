#include "relayup/argv_utf8.h"
#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/path_utf8.h"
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
    std::filesystem::path install_root;
    std::filesystem::path payload;
    std::string product;
    std::string relaunch_exe;
    std::vector<std::string> relaunch_args;
    std::vector<std::string> preserved_paths;
    std::vector<std::string> public_keys;
    std::string helper_service;
    std::chrono::milliseconds helper_timeout{120000};
    std::chrono::milliseconds health_timeout{30000};
    std::string current_updater_version;
    std::int64_t current_updater_build = 0;
    int keep_backups = 1;
    std::uint64_t max_payload_bytes = 8ULL * 1024 * 1024 * 1024;
    std::uint64_t max_payload_files = 100000;
    std::optional<std::uint64_t> wait_pid;
    bool no_self_update = false;
    bool require_platform_signature = false;
    bool require_notarization = false;
    bool require_signing_identity = false;
    bool allow_untrusted_platform_signature = false;
    bool xpc_helper = false;
};

void append_log(const std::filesystem::path &work, const std::string &message)
{
    if (work.empty()) return;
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
            if (i + 1 >= argc) { ok = false; return false; }
            out = argv[++i];
            return true;
        };
        auto next_path = [&](std::filesystem::path &out) {
            if (i + 1 >= argc) { ok = false; return false; }
            out = path_from_utf8(argv[++i]);
            return true;
        };
        std::string value;
        if (flag == "--apply") { if (!next_path(args.journal)) return args; }
        else if (flag == "--work") { if (!next_path(args.work)) return args; }
        else if (flag == "--lock") { if (!next_path(args.lock)) return args; }
        else if (flag == "--ack") { if (!next_path(args.ack)) return args; }
        else if (flag == "--abort") { if (!next_path(args.abort)) return args; }
        else if (flag == "--updater-manifest") { if (!next_path(args.updater_manifest)) return args; }
        else if (flag == "--public-key") { if (!next(value)) return args; args.public_keys.push_back(value); }
        else if (flag == "--install-root") { if (!next_path(args.install_root)) return args; }
        else if (flag == "--payload") { if (!next_path(args.payload)) return args; }
        else if (flag == "--product") { if (!next(args.product)) return args; }
        else if (flag == "--relaunch-exe") { if (!next(args.relaunch_exe)) return args; }
        else if (flag == "--relaunch-arg") { if (!next(value)) return args; args.relaunch_args.push_back(value); }
        else if (flag == "--preserve") { if (!next(value)) return args; args.preserved_paths.push_back(value); }
        else if (flag == "--helper-service") { if (!next(args.helper_service)) return args; }
        else if (flag == "--helper-timeout-ms") { if (!next(value)) return args; args.helper_timeout = std::chrono::milliseconds(std::stoll(value)); }
        else if (flag == "--health-timeout-ms") { if (!next(value)) return args; args.health_timeout = std::chrono::milliseconds(std::stoll(value)); }
        else if (flag == "--keep-backups") { if (!next(value)) return args; args.keep_backups = std::stoi(value); }
        else if (flag == "--max-payload-bytes") { if (!next(value)) return args; args.max_payload_bytes = std::stoull(value); }
        else if (flag == "--max-payload-files") { if (!next(value)) return args; args.max_payload_files = std::stoull(value); }
        else if (flag == "--current-updater-version") { if (!next(args.current_updater_version)) return args; }
        else if (flag == "--current-updater-build") { if (!next(value)) return args; args.current_updater_build = std::stoll(value); }
        else if (flag == "--wait-pid") { if (!next(value)) return args; args.wait_pid = std::stoull(value); }
        else if (flag == "--no-self-update") args.no_self_update = true;
        else if (flag == "--require-platform-signature") args.require_platform_signature = true;
        else if (flag == "--require-notarization") args.require_notarization = true;
        else if (flag == "--require-signing-identity") args.require_signing_identity = true;
        else if (flag == "--allow-untrusted-platform-signature")
            args.allow_untrusted_platform_signature = true;
        else if (flag == "--xpc-helper") args.xpc_helper = true;
        else { ok = false; return args; }
    }
    if (args.journal.empty() || args.product.empty() || args.install_root.empty() ||
        args.relaunch_exe.empty() || args.payload.empty())
        ok = false;
    if (args.work.empty() && !args.journal.empty()) args.work = args.journal.parent_path();
    if (args.lock.empty() && !args.work.empty()) args.lock = args.work / "apply.lock";
    return args;
}

ApplyPolicy make_policy(const Args &args)
{
    ApplyPolicy policy;
    policy.product = args.product;
    policy.install_root = args.install_root;
    policy.work_root = args.work;
    policy.payload_path = args.payload;
    policy.relaunch_exe = args.relaunch_exe;
    policy.relaunch_args = args.relaunch_args;
    policy.preserved_paths = args.preserved_paths;
    policy.manifest_public_keys = args.public_keys;
    policy.require_platform_signature = args.require_platform_signature;
    policy.require_notarization = args.require_notarization;
    policy.require_signing_identity = args.require_signing_identity;
    policy.allow_untrusted_platform_signature = args.allow_untrusted_platform_signature;
    policy.enforce_helper_boundary = args.xpc_helper;
    policy.keep_backups = args.keep_backups;
    policy.health_timeout = args.health_timeout;
    policy.max_payload_bytes = args.max_payload_bytes;
    policy.max_payload_files = args.max_payload_files;
    return policy;
}

std::vector<std::string> policy_forward_args(const Args &args)
{
    std::vector<std::string> out = {
        "--product", args.product, "--payload", path_to_utf8(args.payload),
        "--relaunch-exe", args.relaunch_exe,
        "--health-timeout-ms", std::to_string(args.health_timeout.count()),
        "--keep-backups", std::to_string(args.keep_backups),
        "--max-payload-bytes", std::to_string(args.max_payload_bytes),
        "--max-payload-files", std::to_string(args.max_payload_files)};
    for (const auto &arg : args.relaunch_args) {
        out.push_back("--relaunch-arg"); out.push_back(arg);
    }
    for (const auto &relative : args.preserved_paths) {
        out.push_back("--preserve"); out.push_back(relative);
    }
    if (!args.helper_service.empty()) {
        out.push_back("--helper-service"); out.push_back(args.helper_service);
        out.push_back("--helper-timeout-ms"); out.push_back(std::to_string(args.helper_timeout.count()));
    }
    if (args.require_platform_signature) out.push_back("--require-platform-signature");
    if (args.require_notarization) out.push_back("--require-notarization");
    if (args.require_signing_identity) out.push_back("--require-signing-identity");
    if (args.allow_untrusted_platform_signature)
        out.push_back("--allow-untrusted-platform-signature");
    if (args.xpc_helper) out.push_back("--xpc-helper");
    return out;
}

void write_ready_marker(const std::filesystem::path &ack)
{
    if (ack.empty()) return;
    std::error_code ec;
    std::filesystem::create_directories(ack.parent_path(), ec);
    std::ofstream output(ack); output << "ready";
}

bool wait_for_parent(const Args &args)
{
    if (!args.wait_pid) return true;
    auto waited = wait_for_exit(*args.wait_pid, std::chrono::seconds{60});
    if (!waited) { append_log(args.work, "wait pid failed: " + waited.error().message); return false; }
    return true;
}

std::optional<int> run_self_update(const Args &args)
{
    if (args.no_self_update || args.updater_manifest.empty()) return std::nullopt;
    if (args.public_keys.empty()) return std::nullopt;
    auto keyring = make_ed25519_keyring(args.public_keys);
    if (!keyring) return std::nullopt;
    auto verifier = std::make_shared<Ed25519Keyring>(keyring.take());
    SelfUpdater self(args.work, verifier);
    auto release = self.check(args.updater_manifest, args.current_updater_build);
    if (!release || !release.value()) return std::nullopt;
    auto staged = self.stage(*release.value());
    if (!staged) return std::nullopt;
    const std::uint64_t parent = args.wait_pid.value_or(current_pid());
    auto handed = self.handoff(staged.value(), args.journal, args.install_root, args.lock,
                               parent, std::chrono::seconds{10}, args.public_keys,
                               policy_forward_args(args));
    if (handed && handed.value()) return 0;
    return std::nullopt;
}

int apply_and_log(const Args &args, Journal journal)
{
    auto applied = apply_journal(std::move(journal), args.journal, make_policy(args));
    if (!applied) {
        append_log(args.work, "apply failed at " + applied.error().stage + ": " + applied.error().message);
        return 1;
    }
    append_log(args.work, "apply committed");
    return 0;
}

} // namespace

static int real_main(int argc, char **argv)
{
    bool ok = false;
    const Args args = parse_args(argc, argv, ok);
    if (!ok) {
        std::cerr << "usage: relayup_updater --apply <journal> --product <name> "
                     "--install-root <dir> --payload <path> --relaunch-exe <relative> "
                     "[--work <dir>] [--lock <path>] [--public-key <key>]... "
                     "[--relaunch-arg <arg>]... [--preserve <relative>]... "
                     "[--health-timeout-ms <n>] "
                     "[--helper-service <name>] [--wait-pid <pid>]\n";
        return 2;
    }
    auto journal = read_journal(args.journal);
    if (!journal) { append_log(args.work, "read journal failed: " + journal.error().message); return 5; }
    if (!args.abort.empty() && std::filesystem::exists(args.abort)) return 0;
    write_ready_marker(args.ack);
    const auto lock_wait = args.ack.empty() ? std::chrono::milliseconds{0} : std::chrono::seconds{30};
    auto lock = ScopedLock::acquire_recovering_stale(args.lock, lock_wait);
    if (!lock) { append_log(args.work, "lock failed: " + lock.error().message); return 3; }
    if (!args.abort.empty() && std::filesystem::exists(args.abort)) return 0;
    if (!wait_for_parent(args)) return 4;
    if (auto code = run_self_update(args)) return *code;
    if (!args.helper_service.empty()) {
        auto reply = submit_update_to_helper(args.helper_service, journal.value(), args.payload,
                                             args.helper_timeout);
        if (!reply) { append_log(args.work, "helper request failed: " + reply.error().message); return 7; }
        if (!reply.value().ok) { append_log(args.work, "helper rejected: " + reply.value().message); return 8; }
        return 0;
    }
    return apply_and_log(args, journal.take());
}

#if defined(_WIN32)
int wmain(int argc, wchar_t **argv)
{
    auto args = relayup::utf8_args(argc, argv);
    if (!args.ok) {
        std::cerr << "参数不是有效的 UTF-16 序列\n";
        return 2;
    }
    return real_main(args.argc(), args.argv());
}
#else
int main(int argc, char **argv)
{
    return real_main(argc, argv);
}
#endif
