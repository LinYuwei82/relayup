#pragma once

#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace relayup {

struct BootstrapOptions {
    std::string product;
    std::filesystem::path work_root;
    std::filesystem::path journal_path;
    std::filesystem::path payload_path;
    std::filesystem::path install_root;
    std::filesystem::path worker_exe;
    std::filesystem::path lock_path;
    std::filesystem::path supervisor_lock;
    std::string relaunch_exe;
    std::vector<std::string> relaunch_args;
    std::vector<std::string> preserved_paths;

    std::string manifest_public_key;
    std::vector<std::string> manifest_public_keys;
    std::optional<std::uint64_t> wait_pid;
    std::filesystem::path updater_manifest;
    std::string updater_version;
    std::int64_t updater_build = 0;

    std::chrono::milliseconds wait_timeout{60000};
    std::chrono::milliseconds apply_timeout{300000};
    std::chrono::milliseconds health_timeout{30000};
    int max_attempts = 2;
    int keep_backups = 1;
    std::uint64_t max_payload_bytes = 8ULL * 1024 * 1024 * 1024;
    std::uint64_t max_payload_files = 100000;

    bool require_platform_signature = false;
    bool require_notarization = false;
    bool require_signing_identity = false;
    bool allow_untrusted_platform_signature = false;
    bool enforce_helper_boundary = false;
    bool recover_only = false;
    bool recover_pending = false;
};

Result<void> run_bootstrap(const BootstrapOptions &options);

} // namespace relayup
