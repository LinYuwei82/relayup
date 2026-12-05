// Windows 特权助手共享工具：可执行路径、日志、客户端身份校验。
// 身份校验规则：更新器必须显式配置镜像路径；缺配置时无法完成任何身份校验。

#include "helper_win_internal.h"

#include "relayup/platform_signature.h"

#include <tlhelp32.h>

#include <atomic>
#include <cctype>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>

using namespace relayup;

namespace relayup_helper_win {

namespace {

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

} // namespace

std::filesystem::path executable_path()
{
    std::wstring buffer(32768, L'\0');
    const DWORD length =
        GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    buffer.resize(length);
    return std::filesystem::path(buffer);
}

void log_line(const std::filesystem::path &work_root, const std::string &message)
{
    std::cerr << "[relayup-helper] " << message << '\n';
    if (work_root.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(work_root, ec);
    std::ofstream output(work_root / "relayup-helper.log", std::ios::app);
    if (!output) {
        // The line above only reaches stderr, and a service run has nowhere to put
        // it: without this marker a carrier that stopped opening reads as "the helper
        // never logged anything". Reported once so a permanently unwritable carrier
        // cannot flood whatever stream the caller redirected.
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true)) {
            std::cerr << "[relayup-helper] cannot append to "
                      << (work_root / "relayup-helper.log").string()
                      << "; runtime log lines are not being persisted\n";
        }
        return;
    }
    const auto now = std::time(nullptr);
    std::tm local{};
    localtime_s(&local, &now);
    output << std::put_time(&local, "%Y-%m-%d %H:%M:%S") << " " << message << '\n';
}

std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

// 宽字符转 UTF-8：逐字符窄化（std::string(wide.begin(), wide.end())）丢的不只是高位字节，
// 非 ASCII 的管道名/SID 会被静默打碎成不可复原的字节串，日志里也就再也对不上真实对象。
std::string narrow_utf8(const std::wstring &text)
{
    if (text.empty())
        return {};
    const int length = static_cast<int>(text.size());
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), length, nullptr, 0, nullptr,
                                         nullptr);
    if (size <= 0)
        return {};
    std::string output(static_cast<std::size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, text.data(), length, output.data(), size, nullptr,
                            nullptr) <= 0)
        return {};
    return output;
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

} // namespace relayup_helper_win
