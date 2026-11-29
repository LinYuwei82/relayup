// Windows 一次性提权安装器：带 requireAdministrator manifest，由更新器通过 UAC 拉起。
// 读取受信任的 relayup-helper.json，校验父进程与 journal，再以桌面用户身份重启应用。

#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
#include "relayup/journal.h"
#include "relayup/platform_signature.h"
#include "relayup/process.h"

#include <windows.h>
#include <tlhelp32.h>

#include <cctype>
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
    std::filesystem::path request;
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
        } else if (flag == "--request") {
            if (!next(value))
                return false;
            args.request = value;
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
    return args.check_only || !args.request.empty();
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

bool same_thumbprint(const std::string &actual, const std::string &expected)
{
    auto normalize = [](const std::string &value) {
        std::string output;
        output.reserve(value.size());
        for (unsigned char ch : value) {
            if (std::isspace(ch) != 0)
                continue;
            output.push_back(static_cast<char>(std::toupper(ch)));
        }
        return output;
    };
    return normalize(actual) == normalize(expected);
}

bool verify_client(const HelperConfig &config, std::optional<std::uint64_t> client_pid)
{
    // 受信任更新器必须显式配置镜像路径；缺配置时无法完成任何身份校验。
    if (config.client_exe.empty()) {
        std::cerr << "拒绝执行：配置缺少 client_exe\n";
        return false;
    }
    // UAC 经由 AppInfo 创建进程，父 PID 不可靠；更新器显式传入 --client-pid。
    const auto pid = client_pid
                         ? std::optional<DWORD>(static_cast<DWORD>(*client_pid))
                         : parent_pid(GetCurrentProcessId());
    if (!pid) {
        std::cerr << "拒绝执行：无法获取更新器 PID\n";
        return false;
    }
    const auto image = process_image(*pid);
    if (image.empty()) {
        std::cerr << "拒绝执行：无法读取更新器镜像路径\n";
        return false;
    }
    if (_wcsicmp(image.wstring().c_str(),
                 std::filesystem::path(config.client_exe).wstring().c_str()) != 0) {
        std::cerr << "拒绝执行：更新器镜像与配置不一致\n";
        return false;
    }

    // 路径可能被替换，必须再验证 Authenticode 签名；WinVerifyTrust 同时
    // 校验证书链与时间戳，保证签名在签名时刻有效。
    PlatformSignatureOptions options;
    options.enabled = true;
    if (auto verified = verify_platform_signature(image, options); !verified) {
        std::cerr << "拒绝执行：更新器签名校验失败：" << verified.error().message << '\n';
        return false;
    }
    if (!config.client_identifier.empty()) {
        auto thumbprint = read_signer_thumbprint(image);
        if (!thumbprint) {
            std::cerr << "拒绝执行：无法读取更新器签名证书指纹\n";
            return false;
        }
        if (!same_thumbprint(thumbprint.value(), config.client_identifier)) {
            std::cerr << "拒绝执行：更新器签名证书与配置不一致\n";
            return false;
        }
    }
    return true;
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
                         "[--request <helper-v2-json> | --check] [--client-pid <pid>] "
                         "[--wait-pid <pid>]\n";
            return 2;
        }

        auto config = read_helper_config(args.config);
        if (!config) {
            std::cerr << "助手配置不可信或非法: " << config.error().message << '\n';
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

        auto request = parse_helper_request(read_text(args.request));
        if (!request) {
            std::cerr << "读取 helper v2 请求失败: " << request.error().message << '\n';
            return 5;
        }
        auto boundary = validate_helper_journal(config.value(), request.value().update);
        if (!boundary) {
            std::cerr << "更新边界校验失败: " << boundary.error().message << '\n';
            return 6;
        }

        HANDLE token = desktop_user_token();
        if (token == nullptr) {
            std::cerr << "无法获取桌面用户令牌，拒绝以提权身份重启应用\n";
            return 7;
        }

        auto policy = helper_policy(config.value());
        policy.relaunch_token = token;
        auto recovered = recover_pending_transactions(policy);
        if (!recovered)
            std::cerr << "pending recovery: " << recovered.error().message << '\n';

        policy.payload_path = request.value().payload_path;
        const auto handoff = policy.work_root /
                             ("journal-" + request.value().update.update_id + ".json");
        auto applied = apply_journal(request.value().update, handoff, policy);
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
