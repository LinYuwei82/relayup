#pragma once

// Windows 重启 API 选择的内部声明。纯判定部分与平台无关，单测可在任意平台穷举；
// WinAPI 探测只在 _WIN32 下实现。选择规则与裁决理由见 docs/win-relaunch-token-privileges.md §2。

#include "relayup/result.h"

#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace relayup::detail {

enum class RelaunchApi {
    kAsUser,      // CreateProcessAsUserW：跨会话重启，需 SeAssignPrimaryToken
    kWithToken,   // CreateProcessWithTokenW：子进程留在调用方会话
    kUnsupported, // 两条路都不成立：拒绝并回滚，不做静默降级
};

enum class PrivilegeState {
    kMissing,  // 特权不在令牌中
    kDisabled, // 特权在令牌中但未启用
    kEnabled,
};

// SeAssignPrimaryToken 已启用即走已真机闭环的 AsUser 路径；否则只有交互会话可用
// WithToken（会话 0 会产出无人可见的孤儿 GUI 进程），两权皆缺同样拒绝。
constexpr RelaunchApi select_relaunch_api(bool assign_primary_enabled, bool impersonate_enabled,
                                          bool caller_interactive) noexcept
{
    if (assign_primary_enabled)
        return RelaunchApi::kAsUser;
    if (!impersonate_enabled)
        return RelaunchApi::kUnsupported;
    return caller_interactive ? RelaunchApi::kWithToken : RelaunchApi::kUnsupported;
}

constexpr bool privilege_is_enabled(PrivilegeState state) noexcept
{
    return state == PrivilegeState::kEnabled;
}

// 写入 <work>/relayup.log 的审计串；验收时缺这行等于该分支未被验证。
inline const char *relaunch_api_name(RelaunchApi api) noexcept
{
    switch (api) {
    case RelaunchApi::kAsUser:
        return "create-process-as-user";
    case RelaunchApi::kWithToken:
        return "create-process-with-token";
    case RelaunchApi::kUnsupported:
        break;
    }
    return "";
}

inline const char *privilege_state_name(PrivilegeState state) noexcept
{
    switch (state) {
    case PrivilegeState::kMissing:
        return "不在令牌";
    case PrivilegeState::kDisabled:
        return "存在但未启用";
    case PrivilegeState::kEnabled:
        break;
    }
    return "已启用";
}

// 拒绝原因必须让真人一眼看出缺哪条特权与当前会话形态。
inline std::string relaunch_api_unavailable_message(PrivilegeState assign_primary,
                                                    PrivilegeState impersonate,
                                                    std::string_view session_label)
{
    std::string message =
        "提权令牌缺少重启桌面应用所需特权（需 SeAssignPrimaryToken，或交互会话中的 "
        "SeImpersonate）；当前：SeAssignPrimaryToken ";
    message += privilege_state_name(assign_primary);
    message += "、SeImpersonate ";
    message += privilege_state_name(impersonate);
    message += "、会话 ";
    message += session_label.empty() ? "未知" : session_label;
    return message;
}

struct RelaunchCapability {
    PrivilegeState assign_primary = PrivilegeState::kMissing;
    PrivilegeState impersonate = PrivilegeState::kMissing;
    bool caller_interactive = false;
    std::string session_label = "未知";
    RelaunchApi api = RelaunchApi::kUnsupported;

    std::string unavailable_message() const
    {
        return relaunch_api_unavailable_message(assign_primary, impersonate, session_label);
    }
};

#ifdef _WIN32

inline constexpr LPCWSTR kAssignPrimaryTokenPrivilege = L"SeAssignPrimaryTokenPrivilege";
inline constexpr LPCWSTR kImpersonatePrivilege = L"SeImpersonatePrivilege";

// 只有 Attributes 含 SE_PRIVILEGE_ENABLED 才算已启用。句柄非法或令牌不可读时报错，
// 不把查询失败误判成"特权不存在"。
Result<PrivilegeState> token_privilege_state(HANDLE token, LPCWSTR name);
Result<bool> token_privilege_enabled(HANDLE token, LPCWSTR name);

// ProcessIdToSessionId 判定当前进程会话；失败按非交互处理（fail closed），不报错。
Result<bool> caller_in_interactive_session();
std::string caller_session_label();

// 探测对象是 helper 自身进程令牌与自身会话，不是被复制的桌面用户令牌。
Result<RelaunchCapability> probe_relaunch_capability();

// WithToken 分支：复制主令牌并只改写副本的默认 DACL，原句柄的描述符不受影响。
// child_sd 必须存活到 CreateProcessWithTokenW 返回之后；副本句柄由调用方 CloseHandle。
Result<HANDLE> duplicate_token_with_default_dacl(HANDLE primary, PSECURITY_DESCRIPTOR child_sd);

#endif

} // namespace relayup::detail
