#include "relayup/argv_utf8.h"
#include "relayup/health.h"
#include "relayup/provider.h"
#include "relayup/http.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"
#include "relayup/path_utf8.h"

#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {

struct Args {
    std::filesystem::path source;
    std::filesystem::path install;
    std::filesystem::path work;
    std::filesystem::path updater;
    std::filesystem::path updater_manifest;
    std::string current_version = "1.0.0";
    std::string relaunch = "MyApp";
    std::string updater_version;
    std::string public_key;
    std::int64_t current_build = 1;
    std::int64_t updater_build = 0;
    bool apply = false;
};

void usage()
{
    std::cout << "usage: relayup_demo --source <dir|https-url> --install <dir> --work <dir> "
                 "--updater <exe> [--current-version 1.0.33] [--current-build 30] "
                 "[--relaunch MyApp] [--updater-manifest <file>] "
                 "[--updater-version 1.0.1] [--updater-build 2] "
                 "[--public-key <base64>] [--apply]\n";
}

bool parse(int argc, char **argv, Args &args)
{
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc)
                return false;
            out = argv[++i];
            return true;
        };
        auto next_path = [&](std::filesystem::path &out) {
            if (i + 1 >= argc)
                return false;
            out = relayup::path_from_utf8(argv[++i]);
            return true;
        };
        std::string value;
        if (flag == "--source") {
            if (!next_path(args.source))
                return false;
        } else if (flag == "--install") {
            if (!next_path(args.install))
                return false;
        } else if (flag == "--work") {
            if (!next_path(args.work))
                return false;
        } else if (flag == "--updater") {
            if (!next_path(args.updater))
                return false;
        } else if (flag == "--updater-manifest") {
            if (!next_path(args.updater_manifest))
                return false;
        } else if (flag == "--current-version") {
            if (!next(args.current_version))
                return false;
        } else if (flag == "--current-build") {
            if (!next(value))
                return false;
            args.current_build = std::stoll(value);
        } else if (flag == "--relaunch") {
            if (!next(args.relaunch))
                return false;
        } else if (flag == "--updater-version") {
            if (!next(args.updater_version))
                return false;
        } else if (flag == "--updater-build") {
            if (!next(value))
                return false;
            args.updater_build = std::stoll(value);
        } else if (flag == "--public-key") {
            if (!next(args.public_key))
                return false;
        } else if (flag == "--apply") {
            args.apply = true;
        } else {
            return false;
        }
    }
    return !args.source.empty() && !args.install.empty() && !args.work.empty() &&
           !args.updater.empty();
}

relayup::UpdateOptions make_options(const Args &args)
{
    relayup::UpdateOptions options;
    options.product = "demo";
    options.work_root = args.work;
    options.install_root = args.install;
    options.updater_exe = args.updater;
    options.relaunch_exe = args.relaunch;
    options.updater_manifest = args.updater_manifest;
    options.updater_version = args.updater_version;
    options.updater_build = args.updater_build;
    // 写 journal 签名绑定，并让更新器带上同一个公钥复核。
    options.manifest_public_key = args.public_key;
    return options;
}

std::shared_ptr<const relayup::SignatureVerifier> make_verifier(const std::string &public_key)
{
    if (public_key.empty()) {
        std::cerr << "missing --public-key; refusing to run without Ed25519 verification\n";
        return nullptr;
    }
    auto ed25519 = relayup::Ed25519Verifier::from_base64(public_key);
    if (!ed25519) {
        std::cerr << "invalid public key: " << ed25519.error().message << '\n';
        return nullptr;
    }
    return std::make_shared<relayup::Ed25519Verifier>(ed25519.take());
}

int stage_and_apply(relayup::UpdateManager &manager, const relayup::CheckResult &checked,
                    bool apply)
{
    const auto &info = checked.info;
    std::cout << "update available: " << info.version << " build " << info.build << '\n';

    auto staged = manager.download_and_stage(
        info, {}, [](std::uint64_t done, std::uint64_t total) {
            std::cout << "  staged " << done << "/" << total << " bytes\n";
        });
    if (!staged) {
        std::cerr << "stage failed: " << staged.error().message << '\n';
        return 1;
    }
    std::cout << "journal: " << staged.value().journal_path << '\n';
    std::cout << "payload: " << staged.value().payload << '\n';

    if (!apply) {
        std::cout << "dry run; pass --apply to hand off to the updater\n";
        return 0;
    }

    auto receipt = manager.apply_and_relaunch(staged.value());
    if (!receipt) {
        std::cerr << "handoff failed: " << receipt.error().message << '\n';
        return 1;
    }
    std::cout << "updater launched pid=" << receipt.value().updater_pid
              << "; this process must exit now\n";
    return 0;
}

std::unique_ptr<relayup::UpdateProvider> make_provider(const Args &args)
{
    const std::string source = relayup::path_to_utf8(args.source);
    if (source.rfind("https://", 0) == 0 || source.rfind("http://", 0) == 0) {
        relayup::HttpProviderOptions http;
        http.manifest_url = source;
        http.cache_root = args.work / "http-cache";
        return std::make_unique<relayup::HttpProvider>(std::move(http));
    }
    return std::make_unique<relayup::FileSystemProvider>(args.source);
}

} // namespace

static int real_main(int argc, char **argv)
{
    Args args;    if (!parse(argc, argv, args)) {
        usage();
        return 2;
    }

    if (relayup::health_handoff_active()) {
        auto ready = relayup::report_update_ready(args.current_build);
        if (!ready) {
            std::cerr << "update health report failed: " << ready.error().message << '\n';
            return 1;
        }
    }

    auto verifier = make_verifier(args.public_key);
    if (!verifier)
        return 2;

    relayup::UpdateManager manager(make_options(args), make_provider(args), verifier);

    auto checked = manager.check(args.current_version, args.current_build);
    if (!checked) {
        std::cerr << "check failed: " << checked.error().message << '\n';
        return 1;
    }
    if (!checked.value().available) {
        std::cout << "already up to date (" << args.current_version << " build "
                  << args.current_build << ")\n";
        return 0;
    }

    return stage_and_apply(manager, checked.value(), args.apply);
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
