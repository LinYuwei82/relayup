#include "relayup/bootstrap.h"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {
using namespace relayup;
struct Args {
    BootstrapOptions options;
    bool ok = true;
};

Args parse_args(int argc, char **argv)
{
    Args result;
    auto &options = result.options;
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc) { result.ok = false; return false; }
            out = argv[++i]; return true;
        };
        std::string value;
        if (flag == "--apply") { if (!next(value)) break; options.journal_path = value; }
        else if (flag == "--work") { if (!next(value)) break; options.work_root = value; }
        else if (flag == "--lock") { if (!next(value)) break; options.lock_path = value; }
        else if (flag == "--supervisor-lock") { if (!next(value)) break; options.supervisor_lock = value; }
        else if (flag == "--worker") { if (!next(value)) break; options.worker_exe = value; }
        else if (flag == "--install-root") { if (!next(value)) break; options.install_root = value; }
        else if (flag == "--payload") { if (!next(value)) break; options.payload_path = value; }
        else if (flag == "--product") { if (!next(options.product)) break; }
        else if (flag == "--relaunch-exe") { if (!next(options.relaunch_exe)) break; }
        else if (flag == "--relaunch-arg") { if (!next(value)) break; options.relaunch_args.push_back(value); }
        else if (flag == "--public-key") { if (!next(value)) break; options.manifest_public_keys.push_back(value); }
        else if (flag == "--updater-manifest") { if (!next(value)) break; options.updater_manifest = value; }
        else if (flag == "--current-updater-version") { if (!next(options.updater_version)) break; }
        else if (flag == "--current-updater-build") { if (!next(value)) break; options.updater_build = std::stoll(value); }
        else if (flag == "--wait-pid") { if (!next(value)) break; options.wait_pid = std::stoull(value); }
        else if (flag == "--apply-timeout-ms") { if (!next(value)) break; options.apply_timeout = std::chrono::milliseconds{std::stoll(value)}; }
        else if (flag == "--health-timeout-ms") { if (!next(value)) break; options.health_timeout = std::chrono::milliseconds{std::stoll(value)}; }
        else if (flag == "--max-attempts") { if (!next(value)) break; options.max_attempts = std::stoi(value); }
        else if (flag == "--keep-backups") { if (!next(value)) break; options.keep_backups = std::stoi(value); }
        else if (flag == "--max-payload-bytes") { if (!next(value)) break; options.max_payload_bytes = std::stoull(value); }
        else if (flag == "--max-payload-files") { if (!next(value)) break; options.max_payload_files = std::stoull(value); }
        else if (flag == "--require-platform-signature") options.require_platform_signature = true;
        else if (flag == "--require-notarization") options.require_notarization = true;
        else if (flag == "--require-signing-identity") options.require_signing_identity = true;
        else if (flag == "--allow-untrusted-platform-signature")
            options.allow_untrusted_platform_signature = true;
        else if (flag == "--xpc-helper") options.enforce_helper_boundary = true;
        else if (flag == "--recover") options.recover_only = true;
        else if (flag == "--recover-pending") options.recover_pending = true;
        else { result.ok = false; break; }
    }
    if (options.product.empty() || options.install_root.empty() || options.relaunch_exe.empty() ||
        (!options.recover_pending && options.journal_path.empty()) ||
        (!options.recover_pending && !options.recover_only && options.worker_exe.empty()))
        result.ok = false;
    if (options.work_root.empty() && !options.journal_path.empty())
        options.work_root = options.journal_path.parent_path();
    if (options.work_root.empty())
        options.work_root = options.install_root.parent_path() / ".relayup-recovery";
    if (options.lock_path.empty()) options.lock_path = options.work_root / "apply.lock";
    if (options.supervisor_lock.empty()) options.supervisor_lock = options.work_root / "supervisor.lock";
    return result;
}
}

int main(int argc, char **argv)
{
    auto args = parse_args(argc, argv);
    if (!args.ok) {
        std::cerr << "usage: relayup_boot (--apply <journal> [--worker <relayup_app>] [--recover] "
                     "| --recover-pending) --product <name> --install-root <dir> "
                     "--relaunch-exe <relative> [--payload <path>] [--work <dir>] "
                     "[--public-key <key>]... [--health-timeout-ms <n>]\n";
        return 2;
    }
    auto result = run_bootstrap(args.options);
    if (!result) {
        std::cerr << "bootstrap failed at " << result.error().stage << ": "
                  << result.error().message << '\n';
        return 1;
    }
    return 0;
}
