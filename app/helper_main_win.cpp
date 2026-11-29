// Windows 一次性提权安装器：带 requireAdministrator manifest，由更新器通过 UAC 拉起。
// 读取受信任的 relayup-helper.json，校验父进程与 journal，再以桌面用户身份重启应用。

#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
#include "relayup/journal.h"
#include "relayup/process.h"

#include <windows.h>
#include <tlhelp32.h>

#include <chrono>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace relayup;

struct Args {
    std::filesystem::path config;
    std::filesystem::path journal;
    std::optional<std::uint64_t> wait_pid;
    std::optional<std::uint64_t> client_pid;
    bool check_only = false;
};

std::filesystem::path executable_path()
{
    std::wstring buffer(32768, L'\0');
    const DWORD length =
        GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    buffer.resize(length);
    return std::filesystem::path(buffer);
}

bool parse_args(int argc, char **argv, Args &args)
{
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc)
                return false;
            out = argv[++i];
            return true;
        };
        std::string value;
        if (flag == "--config") {
            if (!next(value))
                return false;
            args.config = value;
        } else if (flag == "--apply") {
            if (!next(value))
                return false;
            args.journal = value;
        } else if (flag == "--wait-pid") {
            if (!next(value))
                return false;
            args.wait_pid = static_cast<std::uint64_t>(std::stoull(value));
        } else if (flag == "--client-pid") {
            if (!next(value))
                return false;
            args.client_pid = static_cast<std::uint64_t>(std::stoull(value));
        } else if (flag == "--check") {
            args.check_only = true;
        } else {
            return false;
        }
    }
    if (args.config.empty())
        args.config = executable_path().parent_path() / "relayup-helper.json";
    return args.check_only || !args.journal.empty();
}

std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

std::optional<DWORD> parent_pid(DWORD pid)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return std::nullopt;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::optional<DWORD> result;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == pid) {
                result = entry.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return result;
}

std::filesystem::path process_image(DWORD pid)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return {};
    std::wstring buffer(32768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    std::filesystem::path result;
    if (QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
        buffer.resize(size);
        result = std::filesystem::path(buffer);
    }
    CloseHandle(process);
    return result;
}

bool verify_client(const HelperConfig &config, std::optional<std::uint64_t> client_pid)
{
    if (config.client_exe.empty())
        return true;
    // UAC 经由 AppInfo 创建进程，父 PID 不可靠；更新器显式传入 --client-pid。
    const auto pid = client_pid
                         ? std::optional<DWORD>(static_cast<DWORD>(*client_pid))
                         : parent_pid(GetCurrentProcessId());
    if (!pid)
        return false;
    const auto image = process_image(*pid);
    if (image.empty())
        return false;
    return _wcsicmp(image.wstring().c_str(),
                    std::filesystem::path(config.client_exe).wstring().c_str()) == 0;
}

// 通过 shell 窗口找到桌面用户令牌；提权进程不能把高完整性令牌传给 GUI。
HANDLE desktop_user_token()
{
    HWND shell = GetShellWindow();
    if (shell == nullptr)
        return nullptr;
    DWORD pid = 0;
    GetWindowThreadProcessId(shell, &pid);
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return nullptr;
    HANDLE token = nullptr;
    HANDLE primary = nullptr;
    if (OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &token)) {
        (void)DuplicateTokenEx(token, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                               TokenPrimary, &primary);
    }
    if (token != nullptr)
        CloseHandle(token);
    CloseHandle(process);
    return primary;
}

} // namespace

int main(int argc, char **argv)
{
    try {
        Args args;
        if (!parse_args(argc, argv, args)) {
            std::cerr << "usage: relayup_helper --config <relayup-helper.json> "
                         "[--apply <journal> | --check] [--client-pid <pid>] "
                         "[--wait-pid <pid>]\n";
            return 2;
        }

        const std::string text = read_text(args.config);
        if (text.empty()) {
            std::cerr << "无法读取助手配置: " << args.config << '\n';
            return 2;
        }
        auto config = parse_helper_config(text);
        if (!config) {
            std::cerr << "助手配置非法: " << config.error().message << '\n';
            return 2;
        }
        if (args.check_only) {
            std::cout << "helper config ok: " << config.value().install_root << '\n';
            return 0;
        }
        if (config.value().require_signed_client &&
            !verify_client(config.value(), args.client_pid)) {
            std::cerr << "拒绝执行：调用方不是受信任的更新器\n";
            return 6;
        }

        if (args.wait_pid) {
            auto waited = wait_for_exit(*args.wait_pid, std::chrono::seconds{120});
            if (!waited) {
                std::cerr << "等待主程序退出失败: " << waited.error().message << '\n';
                return 4;
            }
        }

        auto journal = read_journal(args.journal);
        if (!journal) {
            std::cerr << "读取 journal 失败: " << journal.error().message << '\n';
            return 5;
        }
        auto boundary = validate_helper_journal(config.value(), journal.value());
        if (!boundary) {
            std::cerr << "journal 边界校验失败: " << boundary.error().message << '\n';
            return 6;
        }

        HANDLE token = desktop_user_token();
        if (token == nullptr) {
            std::cerr << "无法获取桌面用户令牌，拒绝以提权身份重启应用\n";
            return 7;
        }

        ApplyOptions options;
        options.expected_install_root = config.value().install_root;
        options.enforce_helper_boundary = true;
        options.manifest_public_keys = config.value().manifest_public_keys;
        options.require_platform_signature = config.value().require_platform_signature;
        options.require_notarization = config.value().require_notarization;
        options.require_signing_identity = config.value().require_signing_identity;
        options.relaunch_token = token;

        auto applied = apply_journal(journal.take(), args.journal, options);
        CloseHandle(token);
        if (!applied) {
            std::cerr << "apply 失败: " << applied.error().message << '\n';
            return 1;
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "fatal: " << error.what() << '\n';
        return 1;
    }
}
