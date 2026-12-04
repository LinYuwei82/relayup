#include "spawn_token_internal.h"

#include <string>
#include <vector>

namespace relayup::detail {
namespace {

// 一次性取回令牌特权表，避免逐项查询在会话 0 的服务上下文里反复穿越 LSA。
Result<DWORD> read_token_privileges(HANDLE token, std::vector<BYTE> &buffer)
{
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD needed = 0;
        if (GetTokenInformation(token, TokenPrivileges, buffer.data(),
                                static_cast<DWORD>(buffer.size()), &needed))
            return needed;
        const DWORD error = GetLastError();
        if (error == ERROR_INVALID_HANDLE || error == ERROR_ACCESS_DENIED)
            return make_error(ErrorCode::PermissionDenied,
                              "无法读取令牌特权表（GetLastError=" + std::to_string(error) + "）",
                              "spawn", false, static_cast<int>(error));
        if ((error == ERROR_INSUFFICIENT_BUFFER || error == ERROR_BAD_LENGTH) &&
            needed > static_cast<DWORD>(buffer.size())) {
            buffer.resize(static_cast<std::size_t>(needed));
            continue;
        }
        return make_error(ErrorCode::Internal,
                          "读取令牌特权表失败（GetLastError=" + std::to_string(error) + "）",
                          "spawn", false, static_cast<int>(error));
    }
    return make_error(ErrorCode::Internal, "令牌特权表长度不稳定，无法完成读取", "spawn");
}

} // namespace

Result<PrivilegeState> token_privilege_state(HANDLE token, LPCWSTR name)
{
    if (token == nullptr || token == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::PermissionDenied, "令牌句柄非法，无法判定重启特权", "spawn",
                          false, static_cast<int>(ERROR_INVALID_HANDLE));
    LUID target{};
    if (!LookupPrivilegeValueW(nullptr, name, &target)) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::Internal,
          "查询特权标识失败（GetLastError=" + std::to_string(error) + "）", "spawn", false,
          static_cast<int>(error));
    }

    std::vector<BYTE> buffer(sizeof(TOKEN_PRIVILEGES) + 64 * sizeof(LUID_AND_ATTRIBUTES));
    auto privileges = read_token_privileges(token, buffer);
    if (!privileges)
        return privileges.error();

    const auto *table = reinterpret_cast<const TOKEN_PRIVILEGES *>(buffer.data());
    for (DWORD i = 0; i < table->PrivilegeCount; ++i) {
        const LUID &luid = table->Privileges[i].Luid;
        if (luid.LowPart != target.LowPart || luid.HighPart != target.HighPart)
            continue;
        return (table->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0
                   ? PrivilegeState::kEnabled
                   : PrivilegeState::kDisabled;
    }
    return PrivilegeState::kMissing;
}

Result<bool> token_privilege_enabled(HANDLE token, LPCWSTR name)
{
    auto state = token_privilege_state(token, name);
    if (!state)
        return state.error();
    return state.value() == PrivilegeState::kEnabled;
}

Result<bool> caller_in_interactive_session()
{
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session))
        return false;
    return session != 0;
}

std::string caller_session_label()
{
    DWORD session = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &session))
        return "未知";
    return std::to_string(session);
}

Result<RelaunchCapability> probe_relaunch_capability()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::PermissionDenied,
                          "无法打开本进程令牌以判定重启特权（GetLastError=" +
                              std::to_string(error) + "）",
                          "spawn", false, static_cast<int>(error));
    }
    auto assign_primary = token_privilege_state(token, kAssignPrimaryTokenPrivilege);
    auto impersonate = token_privilege_state(token, kImpersonatePrivilege);
    CloseHandle(token);
    if (!assign_primary)
        return assign_primary.error();
    if (!impersonate)
        return impersonate.error();

    RelaunchCapability capability;
    capability.assign_primary = assign_primary.value();
    capability.impersonate = impersonate.value();
    capability.session_label = caller_session_label();
    auto interactive = caller_in_interactive_session();
    capability.caller_interactive = interactive.ok() && interactive.value();
    capability.api = select_relaunch_api(privilege_is_enabled(capability.assign_primary),
                                         privilege_is_enabled(capability.impersonate),
                                         capability.caller_interactive);
    return capability;
}

Result<HANDLE> duplicate_token_with_default_dacl(HANDLE primary, PSECURITY_DESCRIPTOR child_sd)
{
    if (primary == nullptr || primary == INVALID_HANDLE_VALUE || child_sd == nullptr)
        return make_error(ErrorCode::InvalidState, "复制令牌所需句柄或安全描述符为空", "spawn");

    PACL dacl = nullptr;
    BOOL dacl_present = FALSE;
    BOOL dacl_defaulted = FALSE;
    if (!GetSecurityDescriptorDacl(child_sd, &dacl_present, &dacl, &dacl_defaulted) ||
        !dacl_present || dacl == nullptr)
        return make_error(ErrorCode::Internal, "子进程安全描述符中没有 DACL，无法写入令牌副本",
                          "spawn", false, static_cast<int>(GetLastError()));

    // CreateProcessWithTokenW 要求主令牌；TOKEN_ADJUST_DEFAULT 是本函数改写默认 DACL 的前提，
    // 缺该权时 SetTokenInformation 会失败并按拒绝处理，绝不跳过 DACL 直接启动。
    HANDLE duplicate = nullptr;
    if (!DuplicateTokenEx(primary,
                          TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_DUPLICATE |
                              TOKEN_ADJUST_DEFAULT,
                          nullptr, SecurityImpersonation, TokenPrimary, &duplicate)) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::PermissionDenied,
                          "复制桌面用户令牌失败（GetLastError=" + std::to_string(error) + "）",
                          "spawn", false, static_cast<int>(error));
    }

    TOKEN_DEFAULT_DACL default_dacl{};
    default_dacl.DefaultDacl = dacl;
    if (!SetTokenInformation(duplicate, TokenDefaultDacl, &default_dacl, sizeof(default_dacl))) {
        const DWORD error = GetLastError();
        CloseHandle(duplicate);
        return make_error(ErrorCode::PermissionDenied,
                          "写入令牌副本默认 DACL 失败（GetLastError=" + std::to_string(error) +
                              "）",
                          "spawn", false, static_cast<int>(error));
    }
    return duplicate;
}

} // namespace relayup::detail
