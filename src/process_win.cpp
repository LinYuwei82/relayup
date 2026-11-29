#include "relayup/process.h"

#include <windows.h>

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

std::wstring quote_arg(const std::wstring &arg)
{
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

} // namespace

std::uint64_t current_pid()
{
    return static_cast<std::uint64_t>(GetCurrentProcessId());
}

Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir,
                                     const SpawnCredentials &credentials)
{
    if (credentials.uid || credentials.gid)
        return make_error(ErrorCode::Unsupported,
                          "Windows 不支持 POSIX uid/gid 重启凭据", "spawn");

    const std::filesystem::path absolute_exe = std::filesystem::absolute(exe);
    if (!std::filesystem::is_regular_file(absolute_exe))
        return make_error(ErrorCode::NotFound, "更新器不存在：" + absolute_exe.string(), "spawn");

    std::wstring command_line = quote_arg(to_wide(absolute_exe.string()));
    for (const auto &arg : args) {
        command_line.push_back(L' ');
        command_line += quote_arg(to_wide(arg));
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const std::wstring cwd = working_dir.empty() ? std::wstring{} : to_wide(working_dir.string());

    BOOL created = FALSE;
    if (credentials.windows_token != nullptr) {
        // 提权助手用桌面用户令牌重启应用，避免 GUI 继承高完整性级别。
        created = CreateProcessWithTokenW(
            static_cast<HANDLE>(credentials.windows_token), LOGON_WITH_PROFILE,
            absolute_exe.wstring().c_str(), command_line.data(), CREATE_NO_WINDOW, nullptr,
            cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
    } else {
        created = CreateProcessW(absolute_exe.wstring().c_str(), command_line.data(), nullptr,
                                 nullptr, FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr,
                                 cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
    }
    if (!created) {
        return make_error(ErrorCode::Internal, "CreateProcess 失败", "spawn", false,
                          static_cast<int>(GetLastError()));
    }

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return static_cast<std::uint64_t>(process.dwProcessId);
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
            return {}; // 进程已经不存在
        return make_error(ErrorCode::Internal, "OpenProcess 失败", "wait", false,
                          static_cast<int>(error));
    }

    const DWORD result = WaitForSingleObject(process, static_cast<DWORD>(timeout.count()));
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
