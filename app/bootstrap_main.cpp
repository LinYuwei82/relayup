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
    std::filesystem::path journal;
    std::filesystem::path work;
    std::filesystem::path lock;
    std::filesystem::path supervisor_lock;
    std::filesystem::path worker;
    std::filesystem::path install_root;
    std::filesystem::path updater_manifest;
    std::vector<std::string> public_keys;
    std::string updater_version;
    int updater_build = 0;
    std::optional<std::uint64_t> wait_pid;
    std::chrono::milliseconds apply_timeout{300000};
    int max_attempts = 2;
    bool require_platform_signature = false;
    bool require_notarization = false;
    bool require_signing_identity = false;
    bool xpc_helper = false;
};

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
        } else if (flag == "--supervisor-lock") {
            if (!next(value))
                return args;
            args.supervisor_lock = value;
        } else if (flag == "--worker") {
            if (!next(value))
                return args;
            args.worker = value;
        } else if (flag == "--install-root") {
            if (!next(value))
                return args;
            args.install_root = value;
        } else if (flag == "--public-key") {
            std::string key;
            if (!next(key))
                return args;
            args.public_keys.push_back(std::move(key));
        } else if (flag == "--updater-manifest") {
            if (!next(value))
                return args;
            args.updater_manifest = value;
        } else if (flag == "--current-updater-version") {
            if (!next(args.updater_version))
                return args;
        } else if (flag == "--current-updater-build") {
            if (!next(value))
                return args;
            args.updater_build = std::stoi(value);
        } else if (flag == "--wait-pid") {
            if (!next(value))
                return args;
            args.wait_pid = static_cast<std::uint64_t>(std::stoull(value));
        } else if (flag == "--apply-timeout-ms") {
            if (!next(value))
                return args;
            args.apply_timeout = std::chrono::milliseconds{std::stoll(value)};
        } else if (flag == "--max-attempts") {
            if (!next(value))
                return args;
            args.max_attempts = std::stoi(value);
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
    if (args.journal.empty() || args.worker.empty())
        ok = false;
    if (args.work.empty() && !args.journal.empty())
        args.work = args.journal.parent_path();
    if (args.lock.empty() && !args.work.empty())
        args.lock = args.work / "apply.lock";
    if (args.supervisor_lock.empty() && !args.work.empty())
        args.supervisor_lock = args.work / "supervisor.lock";
    return args;
}

} // namespace

int main(int argc, char **argv)
{
    bool ok = false;
    const Args args = parse_args(argc, argv, ok);
    if (!ok) {
        std::cerr << "usage: relayup_boot --apply <journal> --worker <relayup_app> "
                     "[--work <dir>] [--lock <path>] [--supervisor-lock <path>] "
                     "[--install-root <dir>] [--public-key <base64|id=base64>]... "
                     "[--wait-pid <pid>] "
                     "[--updater-manifest <file>] [--current-updater-version <ver>] "
                     "[--current-updater-build <n>] [--apply-timeout-ms <n>] "
                     "[--max-attempts <n>] [--require-platform-signature] "
                     "[--require-notarization] [--require-signing-identity] [--xpc-helper]\n";
        return 2;
    }

    BootstrapOptions options;
    options.work_root = args.work;
    options.journal_path = args.journal;
    options.install_root = args.install_root;
    options.worker_exe = args.worker;
    options.lock_path = args.lock;
    options.supervisor_lock = args.supervisor_lock;
    options.manifest_public_keys = args.public_keys;
    options.wait_pid = args.wait_pid;
    options.updater_manifest = args.updater_manifest;
    options.updater_version = args.updater_version;
    options.updater_build = args.updater_build;
    options.apply_timeout = args.apply_timeout;
    options.max_attempts = args.max_attempts;
    options.require_platform_signature = args.require_platform_signature;
    options.require_notarization = args.require_notarization;
    options.require_signing_identity = args.require_signing_identity;
    options.enforce_helper_boundary = args.xpc_helper;

    auto result = relayup::run_bootstrap(options);
    if (!result) {
        std::cerr << "bootstrap failed at " << result.error().stage << ": "
                  << result.error().message << '\n';
        return 1;
    }
    return 0;
}
