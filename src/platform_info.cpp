#include "relayup/platform_info.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <sys/utsname.h>

#include <fstream>
#endif

namespace relayup {

namespace {

std::vector<long long> version_parts(std::string_view version)
{
    std::vector<long long> parts;
    long long value = 0;
    bool have_digits = false;
    for (const char c : version) {
        if (c >= '0' && c <= '9') {
            value = value * 10 + (c - '0');
            have_digits = true;
        } else if (c == '.') {
            parts.push_back(have_digits ? value : 0);
            value = 0;
            have_digits = false;
        }
    }
    parts.push_back(have_digits ? value : 0);
    return parts;
}

std::string runtime_os_version()
{
#ifdef _WIN32
    using RtlGetVersionFn = LONG(WINAPI *)(PRTL_OSVERSIONINFOW);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto rtl_get_version =
        ntdll ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"))
              : nullptr;
    if (rtl_get_version) {
        RTL_OSVERSIONINFOW info{};
        info.dwOSVersionInfoSize = sizeof(info);
        if (rtl_get_version(&info) == 0) {
            return std::to_string(info.dwMajorVersion) + "." +
                   std::to_string(info.dwMinorVersion) + "." +
                   std::to_string(info.dwBuildNumber);
        }
    }
    return "";
#elif defined(__APPLE__)
    char buffer[64] = {};
    std::size_t size = sizeof(buffer);
    if (sysctlbyname("kern.osproductversion", buffer, &size, nullptr, 0) == 0)
        return std::string(buffer, strnlen(buffer, size));
    return "";
#elif defined(__linux__)
    // Linux 发行版的版本号比内核版本更适合用于 minimum_os 过滤。
    std::ifstream release("/etc/os-release");
    std::string line;
    while (std::getline(release, line)) {
        constexpr std::string_view key = "VERSION_ID=";
        if (line.rfind(key, 0) != 0)
            continue;
        std::string value = line.substr(key.size());
        if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') &&
            value.back() == value.front())
            value = value.substr(1, value.size() - 2);
        if (!value.empty())
            return value;
    }
    struct utsname info {};
    if (::uname(&info) == 0)
        return info.release;
    return "";
#else
    return "";
#endif
}

std::string runtime_architecture()
{
#if defined(__arm64__) || defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#else
    return "x86_64";
#endif
}

std::string normalize_architecture(std::string value)
{
    for (char &c : value)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (value == "amd64" || value == "x64" || value == "x86-64" || value == "x86_64")
        return "x86_64";
    if (value == "aarch64" || value == "arm64" || value == "arm64e")
        return "arm64";
    return value;
}

} // namespace

const PlatformInfo &current_platform()
{
    static const PlatformInfo info{runtime_os_version(), runtime_architecture()};
    return info;
}

int compare_platform_versions(std::string_view left, std::string_view right)
{
    const auto left_parts = version_parts(left);
    const auto right_parts = version_parts(right);
    const std::size_t count = std::max(left_parts.size(), right_parts.size());
    for (std::size_t i = 0; i < count; ++i) {
        const long long a = i < left_parts.size() ? left_parts[i] : 0;
        const long long b = i < right_parts.size() ? right_parts[i] : 0;
        if (a != b)
            return a < b ? -1 : 1;
    }
    return 0;
}

bool platform_supports(const UpdateInfo &info, std::string *reason)
{
    const PlatformInfo &platform = current_platform();

    if (!info.minimum_os.empty() &&
        compare_platform_versions(platform.os_version, info.minimum_os) < 0) {
        if (reason) {
            *reason = "需要操作系统 " + info.minimum_os + " 或更高，当前为 " +
                      (platform.os_version.empty() ? std::string("未知") : platform.os_version);
        }
        return false;
    }

    if (!info.architectures.empty()) {
        bool matched = false;
        for (const auto &architecture : info.architectures) {
            if (normalize_architecture(architecture) == platform.architecture) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            if (reason) {
                std::string supported;
                for (const auto &architecture : info.architectures) {
                    if (!supported.empty())
                        supported += "/";
                    supported += architecture;
                }
                *reason = "该版本不支持当前架构 " + platform.architecture + "（支持 " +
                          supported + "）";
            }
            return false;
        }
    }

    return true;
}

} // namespace relayup
