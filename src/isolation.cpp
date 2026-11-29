#include "relayup/isolation.h"

#include "relayup/process.h"

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <string>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace relayup {

namespace {

std::filesystem::path normalize_path(const std::filesystem::path &path)
{
    std::error_code ec;
    auto normalized = std::filesystem::weakly_canonical(path, ec);
    if (ec) {
        ec.clear();
        normalized = path.lexically_normal();
    }
    return normalized;
}

bool same_path(const std::filesystem::path &left, const std::filesystem::path &right)
{
    return normalize_path(left) == normalize_path(right);
}

// child 是否等于 parent 或位于 parent 之下（按路径组件比较，避免前缀误判）。
bool is_within(const std::filesystem::path &child, const std::filesystem::path &parent)
{
    const auto normalized_child = normalize_path(child);
    const auto normalized_parent = normalize_path(parent);
    auto parent_it = normalized_parent.begin();
    for (auto child_it = normalized_child.begin(); child_it != normalized_child.end();
         ++child_it, ++parent_it) {
        if (parent_it == normalized_parent.end())
            return true;
        if (*parent_it != *child_it)
            return false;
    }
    return parent_it == normalized_parent.end();
}

bool is_safe_relative(const std::filesystem::path &path)
{
    const auto normalized = path.lexically_normal();
    if (normalized.empty() || normalized.is_absolute())
        return false;
    for (const auto &part : normalized) {
        if (part == "..")
            return false;
    }
    return true;
}

} // namespace

bool is_app_sandboxed()
{
#ifdef _WIN32
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    DWORD is_app_container = 0;
    DWORD size = 0;
    const bool sandboxed =
        GetTokenInformation(token, TokenIsAppContainer, &is_app_container,
                            sizeof(is_app_container), &size) &&
        is_app_container != 0;
    CloseHandle(token);
    return sandboxed;
#else
    return std::getenv("APP_SANDBOX_CONTAINER_ID") != nullptr;
#endif
}

bool is_process_elevated()
{
#ifdef _WIN32
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const bool elevated =
        GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
        elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
#else
    return ::geteuid() == 0;
#endif
}

bool is_directory_writable(const std::filesystem::path &directory)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(directory, ec) || ec)
        return false;

    const auto suffix = std::to_string(current_pid()) + "-" +
                        std::to_string(std::chrono::steady_clock::now()
                                           .time_since_epoch()
                                           .count());
    const std::filesystem::path probe = directory / (".relayup-write-probe-" + suffix);
    {
        std::ofstream output(probe, std::ios::binary | std::ios::trunc);
        if (!output)
            return false;
        output << "probe";
        if (!output)
            return false;
    }
    std::filesystem::remove(probe, ec);
    return true;
}

InstallPrivilege classify_install_privilege(const std::filesystem::path &install_root)
{
    if (is_directory_writable(install_root))
        return InstallPrivilege::Writable;
    if (is_app_sandboxed())
        return InstallPrivilege::BlockedBySandbox;
    return InstallPrivilege::NeedsElevation;
}

Result<void> validate_helper_request(const Journal &journal,
                                     const std::filesystem::path &expected_install_root)
{
    if (expected_install_root.empty() || !expected_install_root.is_absolute())
        return make_error(ErrorCode::InvalidJournal,
                          "助手模式必须提供绝对路径的预期安装目录", "helper");

    const std::filesystem::path install_root(journal.install_root);
    if (install_root.empty() || !install_root.is_absolute())
        return make_error(ErrorCode::InvalidJournal, "install_root 必须是绝对路径", "helper");
    if (install_root == install_root.root_path())
        return make_error(ErrorCode::InvalidJournal, "拒绝把根目录作为安装目录", "helper");
    if (!same_path(install_root, expected_install_root))
        return make_error(ErrorCode::InvalidJournal,
                          "journal install_root 与助手预配置目录不一致：" +
                              install_root.string(),
                          "helper");

    const std::filesystem::path exe(journal.relaunch_exe);
    if (exe.empty())
        return make_error(ErrorCode::InvalidJournal, "journal 缺少 relaunch_exe", "helper");
    if (exe.is_absolute()) {
        if (!is_within(exe, install_root))
            return make_error(ErrorCode::InvalidJournal,
                              "relaunch_exe 超出安装目录：" + exe.string(), "helper");
    } else if (!is_safe_relative(exe)) {
        return make_error(ErrorCode::InvalidJournal,
                          "relaunch_exe 不是安全的相对路径：" + exe.string(), "helper");
    }

    if (!journal.health_file.empty()) {
        const std::filesystem::path health(journal.health_file);
        if (health.is_absolute()) {
            if (!is_within(health, install_root))
                return make_error(ErrorCode::InvalidJournal,
                                  "health_file 超出安装目录：" + health.string(), "helper");
        } else if (!is_safe_relative(health)) {
            return make_error(ErrorCode::InvalidJournal,
                              "health_file 不是安全的相对路径：" + health.string(), "helper");
        }
    }

    return {};
}

} // namespace relayup
