#include "relayup/process.h"

#include "spawn_token_internal.h"

#include <windows.h>
#include <sddl.h>
#include <userenv.h>

#include <algorithm>
#include <cwchar>
#include <iostream>
#include <map>
#include <string>
#include <utility>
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

// 以桌面用户令牌重启应用。用哪条 API 由 helper 自身令牌的特权与所在会话决定
// （docs/win-relaunch-token-privileges.md §2）：两条权 Windows 都不按登录默认启用下发，
// 故先按 §3.6 临时启用再判定——启用成功即可走真机闭环的 CreateProcessAsUserW；
// 只持 SeImpersonate 且在交互会话时改用 CreateProcessWithTokenW；两条都不成立即拒绝，事务照常回滚。
// guard 存活到 CreateProcess* 返回，还原失败按 fail closed 改判本次重启失败。
struct TokenLaunch {
    PROCESS_INFORMATION info{};
    std::string relaunch_api;
    // §3.6 的 acquisition 审计串，由调用方落 relayup.log 作验收证据。
    std::string privilege_audit;
};

Result<TokenLaunch> start_with_user_token(HANDLE user_token, const std::wstring &absolute_exe,
                                          std::wstring &command_line, const std::wstring &cwd,
                                          std::vector<wchar_t> &environment, STARTUPINFOW &startup,
                                          DWORD flags)
{
    auto sddl = child_process_sddl(user_token);
    if (!sddl)
        return sddl.error();

    PSECURITY_DESCRIPTOR child_sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.value().c_str(), SDDL_REVISION_1,
                                                             &child_sd, nullptr)) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::Internal,
                          "构造子进程安全描述符失败（GetLastError=" + std::to_string(error) + "）",
                          "spawn", false, static_cast<int>(error));
    }

    // 部署期授权只让特权"存在于令牌"，启用要自己争取（§3.6）。guard 必须存活到
    // CreateProcess* 返回，且还原结果参与判定。
    auto access = detail::EnabledPrivileges::acquire_for_relaunch();
    if (!access) {
        LocalFree(child_sd);
        return access.error();
    }
    const detail::RelaunchApi api = access.value().capability().api;
    const std::string privilege_audit = "relaunch privilege acquire: " + access.value().audit_text();
    std::cerr << "[relayup] " << privilege_audit << '\n';
    // 选完分支之后的失败必须自带分支身份与 acquisition 现场：只留一句
    // 「CreateProcessWithTokenW 失败（GetLastError=5）」时分不清是副本前置权不足还是 DACL 改写被拒。
    const std::string launch_context =
        std::string(detail::relaunch_api_name(api)) + "；" + privilege_audit;
    auto with_launch_context = [&launch_context](Error error) {
        error.message += "（" + launch_context + "）";
        return error;
    };
    if (api == detail::RelaunchApi::kUnsupported) {
        // 服务上下文走 WithToken 实测返回 ERROR_ACCESS_DENIED(5)，且会话 0 的 GUI 子进程
        // 成为无桌面孤儿；宁可更新显式失败，也不产出"已提交但用户看不见"的状态。
        const std::string reason = access.value().capability().unavailable_message();
        std::cerr << "[relayup] " << reason << '\n';
        LocalFree(child_sd);
        return make_error(ErrorCode::PermissionDenied, reason, "spawn", false,
                          static_cast<int>(ERROR_PRIVILEGE_NOT_HELD));
    }

    HANDLE token = user_token;
    HANDLE duplicate = nullptr;
    if (api == detail::RelaunchApi::kWithToken) {
        auto prepared = detail::duplicate_token_with_default_dacl(user_token, child_sd);
        if (!prepared) {
            LocalFree(child_sd);
            return with_launch_context(prepared.error());
        }
        duplicate = prepared.value();
        token = duplicate;
    }

    // 子进程对象显式安全描述符：跨用户重启后 helper 仍需 OpenProcess 查询启动标识/等待退出。
    // WithToken 的签名没有 lpProcessAttributes，安全主体来自上面写入副本的默认 DACL。
    SECURITY_ATTRIBUTES process_attributes{};
    process_attributes.nLength = sizeof(process_attributes);
    process_attributes.lpSecurityDescriptor = child_sd;
    process_attributes.bInheritHandle = FALSE;

    startup.lpDesktop = const_cast<LPWSTR>(L"winsta0\\Default");
    void *environment_pointer = environment.empty() ? nullptr : environment.data();
    PROCESS_INFORMATION info{};
    BOOL created = FALSE;
    if (api == detail::RelaunchApi::kAsUser) {
        created = CreateProcessAsUserW(token, absolute_exe.c_str(), command_line.data(),
                                       &process_attributes, nullptr, FALSE, flags,
                                       environment_pointer, cwd.empty() ? nullptr : cwd.c_str(),
                                       &startup, &info);
    } else {
        // dwLogonFlags 传 0：用户环境块已由 CreateEnvironmentBlock 读过该用户 hive，
        // 加载 profile 只会额外索取特权并引入 ERROR_LOGON_FAILURE 风险。
        created = CreateProcessWithTokenW(token, 0, absolute_exe.c_str(), command_line.data(), flags,
                                          environment_pointer, cwd.empty() ? nullptr : cwd.c_str(),
                                          &startup, &info);
    }
    const DWORD error = created ? ERROR_SUCCESS : GetLastError();
    if (duplicate != nullptr)
        CloseHandle(duplicate);
    LocalFree(child_sd);

    // 还原失败 fail closed（§3.6 裁定 2）：常驻服务令牌不残留跨会话启动能力。
    // 已起来的子进程按"绝不强杀业务进程"不回收，故可能出现新旧并存，由事务回滚与真人处置。
    const auto restored = access.value().restore();
    if (created && !restored) {
        std::cerr << "[relayup] relaunch privilege restore failed: " << restored.error().message
                  << '\n';
        // 子进程按"绝不强杀业务进程"保留，这里只收回本进程持有的句柄。
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
        return with_launch_context(make_error(
            ErrorCode::PermissionDenied,
            "重启已完成但提权令牌的特权未能还原（" + restored.error().message + "）", "spawn", false,
            restored.error().sys_error));
    }

    if (!created)
        return with_launch_context(make_error(
            ErrorCode::Internal,
            std::string(api == detail::RelaunchApi::kAsUser ? "CreateProcessAsUserW"
                                                            : "CreateProcessWithTokenW") +
                " 失败（GetLastError=" + std::to_string(error) + "）",
            "spawn", false, static_cast<int>(error)));
    return TokenLaunch{info, std::string(detail::relaunch_api_name(api)), privilege_audit};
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
    // 令牌分支一律构造环境块：否则子进程继承 helper 自身（提升）环境，
    // 高权变量泄入 medium IL 应用属原则问题；构造失败即 fail closed。
    if (credentials.windows_token != nullptr || !environment.empty()) {
        auto built = make_environment_block(environment, credentials.windows_token);
        if (!built)
            return built.error();
        environment_block = built.take();
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    std::string relaunch_api;
    const std::wstring cwd = working_dir.empty() ? std::wstring{} : working_dir.wstring();
    DWORD flags = CREATE_NO_WINDOW;
    void *environment_pointer = nullptr;
    if (!environment_block.empty()) {
        flags |= CREATE_UNICODE_ENVIRONMENT;
        environment_pointer = environment_block.data();
    }

    BOOL created = FALSE;
    std::string privilege_audit;
    if (credentials.windows_token != nullptr) {
        // 提权助手用桌面用户令牌重启应用，避免 GUI 继承高完整性级别。
        auto started = start_with_user_token(static_cast<HANDLE>(credentials.windows_token),
                                            absolute_exe.wstring(), command_line, cwd,
                                            environment_block, startup, flags);
        if (!started)
            return started.error();
        process = started.value().info;
        relaunch_api = started.value().relaunch_api;
        privilege_audit = started.value().privilege_audit;
        created = TRUE;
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
    return SpawnedProcess{static_cast<std::uint64_t>(process.dwProcessId), started.take(),
                          std::move(relaunch_api), std::move(privilege_audit)};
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
