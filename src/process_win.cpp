#include "relayup/process.h"

#include <windows.h>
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
    if (credentials.windows_token != nullptr) {
        // 提权助手用桌面用户令牌重启应用，避免 GUI 继承高完整性级别。
        created = CreateProcessWithTokenW(
            static_cast<HANDLE>(credentials.windows_token), LOGON_WITH_PROFILE,
            absolute_exe.wstring().c_str(), command_line.data(), flags, environment_pointer,
            cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
    } else {
        created = CreateProcessW(absolute_exe.wstring().c_str(), command_line.data(), nullptr,
                                 nullptr, FALSE, flags | DETACHED_PROCESS, environment_pointer,
                                 cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
    }
    if (!created) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::Internal,
                          "CreateProcess 失败（GetLastError=" + std::to_string(error) + "）",
                          "spawn", false, static_cast<int>(error));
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
