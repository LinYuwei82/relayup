#include "relayup/process.h"

#include <windows.h>
#include <sddl.h>
#include <userenv.h>

#include <algorithm>
#include <cwchar>
#include <map>
#include <string>
#include <vector>

namespace relayup {
namespace {

std::wstring to_wide(const std::string &text)
{
    if (text.empty())
        return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    std::wstring output(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), output.data(), size);
    return output;
}

std::string to_utf8(const std::wstring &text)
{
    if (text.empty())
        return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
    std::string output(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), output.data(), size,
                        nullptr, nullptr);
    return output;
}

std::wstring quote_arg(const std::wstring &arg)
{
    if (arg.empty())
        return L"\"\"";
    if (arg.find_first_of(L" \t\n\v\"") == std::wstring::npos)
        return arg;

    std::wstring output = L"\"";
    for (auto it = arg.begin();; ++it) {
        unsigned backslashes = 0;
        while (it != arg.end() && *it == L'\\') {
            ++it;
            ++backslashes;
        }
        if (it == arg.end()) {
            output.append(backslashes * 2, L'\\');
            break;
        }
        if (*it == L'"') {
            output.append(backslashes * 2 + 1, L'\\');
            output.push_back(L'"');
        } else {
            output.append(backslashes, L'\\');
            output.push_back(*it);
        }
    }
    output.push_back(L'"');
    return output;
}

struct EnvironmentLess {
    bool operator()(const std::wstring &left, const std::wstring &right) const
    {
        return CompareStringOrdinal(left.c_str(), static_cast<int>(left.size()), right.c_str(),
                                    static_cast<int>(right.size()), TRUE) == CSTR_LESS_THAN;
    }
};
using EnvironmentMap = std::map<std::wstring, std::wstring, EnvironmentLess>;

void parse_environment_block(EnvironmentMap &values, const wchar_t *block)
{
    for (const wchar_t *entry = block; entry && *entry; entry += std::wcslen(entry) + 1) {
        const std::wstring item(entry);
        const std::size_t separator = item.find(L'=', !item.empty() && item.front() == L'=' ? 1 : 0);
        if (separator != std::wstring::npos)
            values[item.substr(0, separator)] = item.substr(separator + 1);
    }
}

Result<std::vector<wchar_t>> make_environment_block(const SpawnEnvironment &overrides,
                                                    void *windows_token)
{
    EnvironmentMap values;
    if (windows_token != nullptr) {
        // 低权限服务账户直接读取桌面用户的注册表环境会得到 ERROR_ACCESS_DENIED；
        // 临时以该用户身份调用 CreateEnvironmentBlock，读取的是用户自己的 hive。
        const bool impersonating = ImpersonateLoggedOnUser(static_cast<HANDLE>(windows_token)) != FALSE;
        wchar_t *raw = nullptr;
        const BOOL loaded =
            CreateEnvironmentBlock(reinterpret_cast<void **>(&raw),
                                   static_cast<HANDLE>(windows_token), FALSE);
        const DWORD error = loaded ? ERROR_SUCCESS : GetLastError();
        if (impersonating) RevertToSelf();
        if (!loaded) {
            return make_error(ErrorCode::Internal,
                              "读取桌面用户环境失败（GetLastError=" + std::to_string(error) + "）",
                              "spawn", false, static_cast<int>(error));
        }
        parse_environment_block(values, raw);
        DestroyEnvironmentBlock(raw);
    } else {
        wchar_t *raw = GetEnvironmentStringsW();
        if (raw == nullptr)
            return make_error(ErrorCode::Internal, "读取进程环境失败", "spawn", false,
                              static_cast<int>(GetLastError()));
        parse_environment_block(values, raw);
        FreeEnvironmentStringsW(raw);
    }
    for (const auto &[name, value] : overrides) {
        if (name.empty() || name.find('=') != std::string::npos ||
            name.find('\0') != std::string::npos || value.find('\0') != std::string::npos)
            return make_error(ErrorCode::InvalidState, "进程环境变量名或值非法", "spawn");
        values[to_wide(name)] = to_wide(value);
    }

    std::vector<wchar_t> block;
    for (const auto &[name, value] : values) {
        block.insert(block.end(), name.begin(), name.end());
        block.push_back(L'=');
        block.insert(block.end(), value.begin(), value.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

Result<std::string> process_start_id(HANDLE process)
{
    FILETIME created{};
    FILETIME exited{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
        return make_error(ErrorCode::Internal, "读取进程启动时间失败", "process", false,
                          static_cast<int>(GetLastError()));
    return std::to_string(created.dwHighDateTime) + ":" + std::to_string(created.dwLowDateTime);
}

Result<std::wstring> token_sid_string(HANDLE token, const char *what)
{
    std::vector<BYTE> buffer(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE);
    DWORD needed = 0;
    if (!GetTokenInformation(token, TokenUser, buffer.data(), static_cast<DWORD>(buffer.size()),
                             &needed))
        return make_error(ErrorCode::Internal,
                          std::string("读取") + what + " SID 失败（GetLastError=" +
                              std::to_string(GetLastError()) + "）",
                          "spawn", false, static_cast<int>(GetLastError()));
    const PSID sid = reinterpret_cast<PTOKEN_USER>(buffer.data())->User.Sid;
    PWSTR text = nullptr;
    if (!ConvertSidToStringSidW(sid, &text))
        return make_error(ErrorCode::Internal,
                          "转换 SID 文本失败（GetLastError=" + std::to_string(GetLastError()) +
                              "）",
                          "spawn", false, static_cast<int>(GetLastError()));
    std::wstring output(text);
    LocalFree(text);
    return output;
}

// 跨用户重启（服务持桌面用户令牌）时，子进程默认 DACL 不授予服务账户任何权限，
// 后续按 PID OpenProcess 查询启动标识/等待退出会被拒绝。显式安全描述符：
// SYSTEM 与被启动用户全权，服务自身仅 终止|同步|受限查询（0x101001）。
Result<std::wstring> child_process_sddl(HANDLE user_token)
{
    HANDLE self_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self_token))
        return make_error(ErrorCode::Internal, "打开服务进程令牌失败", "spawn", false,
                          static_cast<int>(GetLastError()));
    auto self_sid = token_sid_string(self_token, "服务");
    CloseHandle(self_token);
    if (!self_sid)
        return self_sid.error();
    auto user_sid = token_sid_string(user_token, "用户");
    if (!user_sid)
        return user_sid.error();
    return L"D:(A;;GA;;;SY)(A;;GA;;;" + user_sid.value() + L")(A;;0x101001;;;" + self_sid.value() +
           L")";
}

} // namespace

std::uint64_t current_pid()
{
    return static_cast<std::uint64_t>(GetCurrentProcessId());
}

Result<std::string> process_start_id(std::uint64_t pid)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
    if (!process)
        return make_error(ErrorCode::NotFound, "无法打开进程以读取启动标识", "process", false,
                          static_cast<int>(GetLastError()));
    auto result = process_start_id(process);
    CloseHandle(process);
    return result;
}

bool process_matches(std::uint64_t pid, std::string_view start_id)
{
    if (pid == 0 || start_id.empty())
        return false;
    auto actual = process_start_id(pid);
    return actual.ok() && actual.value() == start_id;
}

Result<SpawnedProcess> spawn_detached_ex(const std::filesystem::path &exe,
                                         const std::vector<std::string> &args,
                                         const std::filesystem::path &working_dir,
                                         const SpawnCredentials &credentials,
                                         const SpawnEnvironment &environment)
{
    if (credentials.uid || credentials.gid)
        return make_error(ErrorCode::Unsupported,
                          "Windows 不支持 POSIX uid/gid 重启凭据", "spawn");

    const std::filesystem::path absolute_exe = std::filesystem::absolute(exe);
    if (!std::filesystem::is_regular_file(absolute_exe))
        return make_error(ErrorCode::NotFound, "更新器不存在：" + to_utf8(absolute_exe.wstring()),
                          "spawn");

    // path::string() 在 Windows 返回系统 ANSI（CP936）字节，被当成 UTF-8 解码后中文路径会损坏；
    // 这里直接用宽字符路径，CreateProcessW 才能正确解析非 ASCII 目录。
    std::wstring command_line = quote_arg(absolute_exe.wstring());
    for (const auto &arg : args) {
        command_line.push_back(L' ');
        command_line += quote_arg(to_wide(arg));
    }

    std::vector<wchar_t> environment_block;
    if (!environment.empty()) {
        auto built = make_environment_block(environment, credentials.windows_token);
        if (!built)
            return built.error();
        environment_block = built.take();
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const std::wstring cwd = working_dir.empty() ? std::wstring{} : working_dir.wstring();
    DWORD flags = CREATE_NO_WINDOW;
    void *environment_pointer = nullptr;
    if (!environment_block.empty()) {
        flags |= CREATE_UNICODE_ENVIRONMENT;
        environment_pointer = environment_block.data();
    }

    BOOL created = FALSE;
    DWORD creation_error = ERROR_SUCCESS;
    PSECURITY_DESCRIPTOR security_descriptor = nullptr;
    SECURITY_ATTRIBUTES process_attributes{};
    if (credentials.windows_token != nullptr) {
        auto sddl = child_process_sddl(static_cast<HANDLE>(credentials.windows_token));
        if (!sddl)
            return sddl.error();
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.value().c_str(),
                                                                  SDDL_REVISION_1,
                                                                  &security_descriptor, nullptr)) {
            return make_error(ErrorCode::Internal,
                              "构造子进程安全描述符失败（GetLastError=" +
                                  std::to_string(GetLastError()) + "）",
                              "spawn", false, static_cast<int>(GetLastError()));
        }
        process_attributes.nLength = sizeof(process_attributes);
        process_attributes.lpSecurityDescriptor = security_descriptor;
        process_attributes.bInheritHandle = FALSE;

        // 提权助手用桌面用户令牌重启应用，避免 GUI 继承高完整性级别。
        // 必须用 CreateProcessAsUserW：文档明确 CreateProcessWithTokenW 的子进程始终留在
        // 调用方会话（服务=会话 0），服务上下文实测返回 ERROR_ACCESS_DENIED(5)。
        startup.lpDesktop = const_cast<LPWSTR>(L"winsta0\\Default");
        created = CreateProcessAsUserW(
            static_cast<HANDLE>(credentials.windows_token), absolute_exe.wstring().c_str(),
            command_line.data(), &process_attributes, nullptr, FALSE, flags, environment_pointer,
            cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
        creation_error = created ? ERROR_SUCCESS : GetLastError();
        LocalFree(security_descriptor);
    } else {
        created = CreateProcessW(absolute_exe.wstring().c_str(), command_line.data(), nullptr,
                                 nullptr, FALSE, flags | DETACHED_PROCESS, environment_pointer,
                                 cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
        creation_error = created ? ERROR_SUCCESS : GetLastError();
    }
    if (!created) {
        return make_error(ErrorCode::Internal,
                          "CreateProcess 失败（GetLastError=" + std::to_string(creation_error) +
                              "）",
                          "spawn", false, static_cast<int>(creation_error));
    }

    CloseHandle(process.hThread);
    auto started = process_start_id(process.hProcess);
    if (!started) {
        (void)TerminateProcess(process.hProcess, 1);
        (void)WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hProcess);
        return started.error();
    }
    CloseHandle(process.hProcess);
    return SpawnedProcess{static_cast<std::uint64_t>(process.dwProcessId), started.take()};
}

Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir,
                                     const SpawnCredentials &credentials,
                                     const SpawnEnvironment &environment)
{
    auto spawned = spawn_detached_ex(exe, args, working_dir, credentials, environment);
    if (!spawned)
        return spawned.error();
    return spawned.value().pid;
}

bool is_process_alive(std::uint64_t pid)
{
    HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!process)
        return false;
    const DWORD result = WaitForSingleObject(process, 0);
    CloseHandle(process);
    return result == WAIT_TIMEOUT;
}

Result<void> terminate_process(std::uint64_t pid)
{
    HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE,
                                 static_cast<DWORD>(pid));
    if (!process) {
        const DWORD error = GetLastError();
        if (error == ERROR_INVALID_PARAMETER)
            return {};
        return make_error(ErrorCode::Internal, "OpenProcess 失败", "terminate", false,
                          static_cast<int>(error));
    }

    if (!TerminateProcess(process, 1)) {
        const DWORD error = GetLastError();
        CloseHandle(process);
        return make_error(ErrorCode::Internal, "TerminateProcess 失败", "terminate", false,
                          static_cast<int>(error));
    }

    const DWORD result = WaitForSingleObject(process, 5000);
    CloseHandle(process);
    if (result == WAIT_TIMEOUT)
        return make_error(ErrorCode::Timeout, "等待进程结束超时（pid=" + std::to_string(pid) + "）",
                          "terminate", true);
    return {};
}

Result<void> wait_for_exit(std::uint64_t pid, std::chrono::milliseconds timeout)
{
    HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!process) {
        const DWORD error = GetLastError();
        if (error == ERROR_INVALID_PARAMETER)
            return {};
        return make_error(ErrorCode::Internal, "OpenProcess 失败", "wait", false,
                          static_cast<int>(error));
    }

    const auto clamped = std::max<std::chrono::milliseconds>(timeout,
                                                             std::chrono::milliseconds{0});
    const DWORD wait_ms = static_cast<DWORD>(std::min<std::int64_t>(clamped.count(), INFINITE - 1));
    const DWORD result = WaitForSingleObject(process, wait_ms);
    CloseHandle(process);
    if (result == WAIT_OBJECT_0)
        return {};
    if (result == WAIT_TIMEOUT)
        return make_error(ErrorCode::Timeout,
                          "等待进程退出超时（pid=" + std::to_string(pid) + "）", "wait", true);
    return make_error(ErrorCode::Internal, "WaitForSingleObject 失败", "wait", false,
                      static_cast<int>(GetLastError()));
}

} // namespace relayup
