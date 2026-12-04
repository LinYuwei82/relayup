#pragma once

// Windows 重启 API 选择的内部声明。纯判定部分与平台无关，单测可在任意平台穷举；
// WinAPI 探测只在 _WIN32 下实现。选择规则与裁决理由见 docs/win-relaunch-token-privileges.md §2。

#include "relayup/result.h"

#include <cstdint>
#include <span>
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

// §3.6 acquisition 的逐权记录。before/after 都是令牌属性位实读值（不信 AdjustTokenPrivileges
// 的返回值）；requested 表示本次是否请求启用该权，未请求的权只观测、不改写。
// 纯数据 + 纯文案，不含 WinAPI 类型，便于任意平台穷举断言。
struct PrivilegeAcquisitionEntry {
    PrivilegeState before = PrivilegeState::kMissing;
    PrivilegeState after = PrivilegeState::kMissing;
    bool requested = false;
    bool enabled_by_us = false;
    std::uint32_t last_error = 0;
};

struct PrivilegeAcquisition {
    PrivilegeAcquisitionEntry assign_primary;
    PrivilegeAcquisitionEntry increase_quota;
    PrivilegeAcquisitionEntry impersonate;

    // 任一条由本次启用即需要还原；全为令牌原状时审计串给 adjusted=0。
    bool adjusted() const noexcept
    {
        return assign_primary.enabled_by_us || increase_quota.enabled_by_us ||
               impersonate.enabled_by_us;
    }
};

// 三态文案：区分"未授予"与"已授予但启用失败（GetLastError=N）"——判据 3 的定位全靠这句，
// 退化回布尔等于把取证难度还回去。未请求的权沿用 §2 的两态措辞。
inline std::string privilege_state_label(const PrivilegeAcquisitionEntry &entry)
{
    if (!entry.requested)
        return privilege_state_name(entry.after);
    switch (entry.after) {
    case PrivilegeState::kEnabled:
        return entry.before == PrivilegeState::kDisabled ? "已授予→已启用" : "已启用";
    case PrivilegeState::kDisabled:
        return "已授予但启用失败（GetLastError=" + std::to_string(entry.last_error) + "）";
    case PrivilegeState::kMissing:
        break;
    }
    return "未授予";
}

// 写入 relayup.log 的 acquisition 审计串（relaunch privilege acquire: 之后的部分）。
inline std::string privilege_acquire_audit(const PrivilegeAcquisition &acquisition)
{
    std::string text = "assign_primary=";
    text += privilege_state_label(acquisition.assign_primary);
    text += " increase_quota=";
    text += privilege_state_label(acquisition.increase_quota);
    text += " impersonate=";
    text += privilege_state_label(acquisition.impersonate);
    text += acquisition.adjusted() ? " adjusted=1" : " adjusted=0";
    return text;
}

// 拒绝原因必须让真人一眼看出缺哪条特权与当前会话形态。
inline std::string relaunch_api_unavailable_message(const PrivilegeAcquisition &acquisition,
                                                   std::string_view session_label)
{
    std::string message =
        "提权令牌缺少重启桌面应用所需特权（需 SeAssignPrimaryToken，或交互会话中的 "
        "SeImpersonate）；当前：SeAssignPrimaryToken ";
    message += privilege_state_label(acquisition.assign_primary);
    message += "、SeImpersonate ";
    message += privilege_state_label(acquisition.impersonate);
    message += "、会话 ";
    message += session_label.empty() ? "未知" : std::string(session_label);
    return message;
}

inline std::string relaunch_api_unavailable_message(PrivilegeState assign_primary,
                                                   PrivilegeState impersonate,
                                                   std::string_view session_label)
{
    PrivilegeAcquisition acquisition;
    acquisition.assign_primary.after = assign_primary;
    acquisition.impersonate.after = impersonate;
    return relaunch_api_unavailable_message(acquisition, session_label);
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
inline constexpr LPCWSTR kIncreaseQuotaPrivilege = L"SeIncreaseQuotaPrivilege";

// WithToken 分支里 DuplicateTokenEx 的副本前置权，逐位理由：
// AssignPrimary/Query/Duplicate 是 CreateProcessWithTokenW 的入口要求；AdjustDefault 是本框架
// 写副本默认 DACL 的前提（缺它 SetTokenInformation 就失败）；AdjustSessionId 是实测补位——
// 缺这一位时前四位齐备仍返回 ERROR_ACCESS_DENIED(5)，而官方文档只列前三位。单独加
// QuerySource（0x9B）或再叠 Impersonate/AdjustPrivileges/StandardRightsRequired 都仍是 5。
inline constexpr DWORD kWithTokenDuplicateAccess =
    TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT |
    TOKEN_ADJUST_SESSIONID;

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

// §3.6 acquisition：把"已授予但未启用"的重启特权临时启用，用完还原。
// 只启用、只还原自己动过的权；不在令牌里的权一律不尝试（那属于部署期策略授权）。
class EnabledPrivileges {
public:
    // names 即"请求启用"的集合；三态观测恒为 §2 两条 + SeIncreaseQuota，未请求的权也进审计串。
    // owns_token 为真时本对象负责 CloseHandle，时机在析构完成还原之后——先关句柄就没法还原。
    static Result<EnabledPrivileges> acquire(HANDLE process_token, std::span<const LPCWSTR> names,
                                             bool owns_token);
    // 生产入口：自行打开当前进程令牌，按 §3.6 的集合规则决定启用哪些权
    // （会话 0 不启用 SeImpersonate），返回时 capability() 已是 acquisition 后判定。
    static Result<EnabledPrivileges> acquire_for_relaunch();

    const PrivilegeAcquisition &acquisition() const noexcept { return acquisition_; }
    // 选择逻辑读这份 acquisition 后的判定，替代 §3.1 probe 的只读观测值。
    const RelaunchCapability &capability() const noexcept { return capability_; }
    std::string audit_text() const { return privilege_acquire_audit(acquisition_); }

    // 成功路径必须显式还原并判定返回值（fail closed）；幂等，未动过任何权即返回成功。
    // 还原按启用逆序，逐条写回禁用属性位并重读属性位复核。
    Result<void> restore();

    EnabledPrivileges(EnabledPrivileges &&) noexcept;
    EnabledPrivileges(const EnabledPrivileges &) = delete;
    EnabledPrivileges &operator=(EnabledPrivileges &&) = delete;
    EnabledPrivileges &operator=(const EnabledPrivileges &) = delete;
    // 提前返回路径的兜底还原：此处失败已无判定可改，只在无法还原时留一句 stderr。
    ~EnabledPrivileges();

private:
    EnabledPrivileges() = default;
    // 还原基准是启用前那次属性位观测（启用集合已过滤为"存在但未启用"，故原状态即未启用）。
    struct Restoration {
        LPCWSTR name = nullptr;
        LUID luid{};
        PrivilegeAcquisitionEntry PrivilegeAcquisition::*slot = nullptr;
    };
    static Result<EnabledPrivileges> build(HANDLE process_token, bool owns_token,
                                           std::span<const LPCWSTR> unconditional,
                                           std::span<const LPCWSTR> fallback);
    void close_handle() noexcept;
    void refresh_capability();

    HANDLE token_ = nullptr;
    bool owns_token_ = false;
    std::vector<Restoration> restore_in_order_;
    PrivilegeAcquisition acquisition_{};
    RelaunchCapability capability_{};
};

#endif

} // namespace relayup::detail
