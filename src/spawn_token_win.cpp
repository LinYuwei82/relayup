#include "spawn_token_internal.h"

#include <array>
#include <cwchar>
#include <iostream>
#include <string>
#include <utility>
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

PrivilegeState state_of(const TOKEN_PRIVILEGES *table, const LUID &target) noexcept
{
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

// §3.6 的观测集合恒为三条：判定只用前两条加 SeImpersonate，但 SeIncreaseQuota 决定
// CreateProcessAsUserW 能否建新登录会话，未请求启用的权也要进审计串，真人才能分辨
// "没试"与"试了没成"。
constexpr std::array<LPCWSTR, 3> kObservedPrivileges = {
    kAssignPrimaryTokenPrivilege, kIncreaseQuotaPrivilege, kImpersonatePrivilege};

struct ObservedPrivilege {
    LPCWSTR name = nullptr;
    LUID luid{};
    PrivilegeState state = PrivilegeState::kMissing;
};

Result<std::vector<ObservedPrivilege>> observe_privileges(HANDLE token)
{
    std::vector<ObservedPrivilege> observed;
    observed.reserve(kObservedPrivileges.size());
    for (LPCWSTR name : kObservedPrivileges) {
        LUID luid{};
        if (!LookupPrivilegeValueW(nullptr, name, &luid)) {
            const DWORD error = GetLastError();
            return make_error(ErrorCode::Internal,
                              "查询特权标识失败（GetLastError=" + std::to_string(error) + "）",
                              "spawn", false, static_cast<int>(error));
        }
        observed.push_back(ObservedPrivilege{name, luid, PrivilegeState::kMissing});
    }

    std::vector<BYTE> buffer(sizeof(TOKEN_PRIVILEGES) + 64 * sizeof(LUID_AND_ATTRIBUTES));
    auto needed = read_token_privileges(token, buffer);
    if (!needed)
        return needed.error();
    const auto *table = reinterpret_cast<const TOKEN_PRIVILEGES *>(buffer.data());
    for (auto &item : observed)
        item.state = state_of(table, item.luid);
    return observed;
}

const ObservedPrivilege *find_observed(const std::vector<ObservedPrivilege> &observed, LPCWSTR name)
{
    for (const auto &item : observed) {
        if (std::wcscmp(item.name, name) == 0)
            return &item;
    }
    return nullptr;
}

bool in_set(std::span<const LPCWSTR> names, LPCWSTR name)
{
    for (LPCWSTR candidate : names) {
        if (std::wcscmp(candidate, name) == 0)
            return true;
    }
    return false;
}

// Privileges 是变长尾数组，BufferLength 必须按条数算，sizeof 结构体只覆盖一条。
DWORD privileges_blob_length(DWORD count)
{
    const DWORD extra = count > 1 ? (count - 1) * static_cast<DWORD>(sizeof(LUID_AND_ATTRIBUTES)) : 0;
    return static_cast<DWORD>(sizeof(TOKEN_PRIVILEGES)) + extra;
}

// 返回 GetLastError，不把返回值当结论：ERROR_NOT_ALL_ASSIGNED 是正常的部分成功，
// 调用方一律重读属性位定三态（§5.1）。空集合直接成功，不发系统调用。
DWORD enable_privileges(HANDLE token, const std::vector<ObservedPrivilege> &targets)
{
    if (targets.empty())
        return static_cast<DWORD>(ERROR_SUCCESS);
    std::vector<BYTE> blob(privileges_blob_length(static_cast<DWORD>(targets.size())));
    auto *desired = reinterpret_cast<TOKEN_PRIVILEGES *>(blob.data());
    desired->PrivilegeCount = static_cast<DWORD>(targets.size());
    for (std::size_t i = 0; i < targets.size(); ++i) {
        desired->Privileges[i].Luid = targets[i].luid;
        desired->Privileges[i].Attributes = SE_PRIVILEGE_ENABLED;
    }
    if (!AdjustTokenPrivileges(token, FALSE, desired,
                               privileges_blob_length(static_cast<DWORD>(targets.size())), nullptr,
                               nullptr))
        return GetLastError();
    return GetLastError();
}

// 令牌里的特权名到采集记录槽位；不在观测集合内的名字返回空指针（调用方按编程错误处理）。
PrivilegeAcquisitionEntry PrivilegeAcquisition::*slot_of(LPCWSTR name) noexcept
{
    if (std::wcscmp(name, kAssignPrimaryTokenPrivilege) == 0)
        return &PrivilegeAcquisition::assign_primary;
    if (std::wcscmp(name, kIncreaseQuotaPrivilege) == 0)
        return &PrivilegeAcquisition::increase_quota;
    if (std::wcscmp(name, kImpersonatePrivilege) == 0)
        return &PrivilegeAcquisition::impersonate;
    return nullptr;
}

// 特权名是宽字符常量，转 UTF-8 只为拼进人类可读的还原失败消息。
std::string narrow_privilege_name(LPCWSTR name)
{
    if (name == nullptr)
        return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, name, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1)
        return {};
    std::string text(static_cast<std::size_t>(size - 1), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, name, -1, text.data(), size, nullptr, nullptr) <= 0)
        return {};
    return text;
}

// 探测对象与 acquisition 后状态共用同一套会话/判定组合，避免真机分支与纯函数矩阵漂移。
RelaunchCapability make_capability(PrivilegeState assign_primary, PrivilegeState impersonate)
{
    RelaunchCapability capability;
    capability.assign_primary = assign_primary;
    capability.impersonate = impersonate;
    capability.session_label = caller_session_label();
    auto interactive = caller_in_interactive_session();
    capability.caller_interactive = interactive.ok() && interactive.value();
    capability.api = select_relaunch_api(privilege_is_enabled(capability.assign_primary),
                                         privilege_is_enabled(capability.impersonate),
                                         capability.caller_interactive);
    return capability;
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
                          "查询特权标识失败（GetLastError=" + std::to_string(error) + "）", "spawn",
                          false, static_cast<int>(error));
    }

    std::vector<BYTE> buffer(sizeof(TOKEN_PRIVILEGES) + 64 * sizeof(LUID_AND_ATTRIBUTES));
    auto privileges = read_token_privileges(token, buffer);
    if (!privileges)
        return privileges.error();

    return state_of(reinterpret_cast<const TOKEN_PRIVILEGES *>(buffer.data()), target);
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
    return make_capability(assign_primary.value(), impersonate.value());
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

Result<EnabledPrivileges> EnabledPrivileges::acquire(HANDLE process_token,
                                                     std::span<const LPCWSTR> names, bool owns_token)
{
    return build(process_token, owns_token, names, std::span<const LPCWSTR>{});
}

Result<EnabledPrivileges> EnabledPrivileges::acquire_for_relaunch()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token)) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::PermissionDenied,
                          "无法打开本进程令牌以启用重启特权（GetLastError=" +
                              std::to_string(error) + "）",
                          "spawn", false, static_cast<int>(error));
    }
    // 会话 0 不请求 SeImpersonate（§3.6 裁定 1）：§2 第 3 行本就拒绝会话 0 走 WithToken，
    // 多开一项常驻特权只扩大服务令牌能力面，不改变判定结果。
    const auto interactive = caller_in_interactive_session();
    constexpr std::array<LPCWSTR, 2> as_user_set = {kAssignPrimaryTokenPrivilege,
                                                    kIncreaseQuotaPrivilege};
    constexpr std::array<LPCWSTR, 1> with_token_fallback = {kImpersonatePrivilege};
    const std::span<const LPCWSTR> fallback =
        (interactive.ok() && interactive.value())
            ? std::span<const LPCWSTR>(with_token_fallback)
            : std::span<const LPCWSTR>{};
    return build(token, true, as_user_set, fallback);
}

Result<EnabledPrivileges> EnabledPrivileges::build(HANDLE process_token, bool owns_token,
                                                   std::span<const LPCWSTR> unconditional,
                                                   std::span<const LPCWSTR> fallback)
{
    const auto abort = [&](const Error &error) -> Result<EnabledPrivileges> {
        if (owns_token && process_token != nullptr && process_token != INVALID_HANDLE_VALUE)
            CloseHandle(process_token);
        return error;
    };

    if (process_token == nullptr || process_token == INVALID_HANDLE_VALUE)
        return abort(make_error(ErrorCode::PermissionDenied, "令牌句柄非法，无法启用重启特权",
                                "spawn", false, static_cast<int>(ERROR_INVALID_HANDLE)));
    for (LPCWSTR name : unconditional) {
        if (slot_of(name) == nullptr)
            return abort(make_error(ErrorCode::Internal, "启用集合含未纳入观测的特权名", "spawn"));
    }
    for (LPCWSTR name : fallback) {
        if (slot_of(name) == nullptr)
            return abort(make_error(ErrorCode::Internal, "备用集合含未纳入观测的特权名", "spawn"));
    }

    auto initial = observe_privileges(process_token);
    if (!initial)
        return abort(initial.error());
    std::vector<ObservedPrivilege> current = initial.take();

    EnabledPrivileges guard;
    guard.token_ = process_token;
    guard.owns_token_ = owns_token;
    for (const auto &item : current) {
        auto &entry = guard.acquisition_.*(slot_of(item.name));
        entry.before = entry.after = item.state;
        entry.requested = in_set(unconditional, item.name);
    }

    const auto enable = [&](std::span<const LPCWSTR> names) -> Result<void> {
        std::vector<ObservedPrivilege> targets;
        for (const auto &item : current) {
            if (in_set(names, item.name) && item.state == PrivilegeState::kDisabled)
                targets.push_back(item);
        }
        const DWORD adjust_error = enable_privileges(process_token, targets);
        auto refreshed = observe_privileges(process_token);
        if (!refreshed)
            return refreshed.error();
        current = refreshed.take();
        for (LPCWSTR name : names) {
            const auto *item = find_observed(current, name);
            if (item == nullptr)
                return make_error(ErrorCode::Internal, "刷新后丢失特权观测", "spawn");
            const auto slot = slot_of(name);
            auto &entry = guard.acquisition_.*slot;
            entry.requested = true;
            entry.after = item->state;
            if (entry.before != PrivilegeState::kDisabled)
                continue;
            if (item->state == PrivilegeState::kEnabled) {
                entry.enabled_by_us = true;
                guard.restore_in_order_.push_back(Restoration{name, item->luid, slot});
            } else {
                // 1300(ERROR_NOT_ALL_ASSIGNED) 是批量启用里"这条没成"的正常回报；
                // Adjust 整体被拒时保留真实错误码，两者都由重读属性位定性。
                entry.last_error = adjust_error == static_cast<DWORD>(ERROR_SUCCESS)
                                       ? static_cast<DWORD>(ERROR_NOT_ALL_ASSIGNED)
                                       : adjust_error;
            }
        }
        return Result<void>{};
    };

    // 从这里开始的失败都直接 return：guard 已持有令牌，析构负责"还原 + 关句柄"，
    // 顺序不能反——先关句柄就没法还原了。
    if (const auto step = enable(unconditional); !step)
        return step.error();
    // §3.6 第 2 步：只有 AsUser 仍不成立、且调用方给了备用集合（交互会话）才启用 SeImpersonate。
    if (!fallback.empty() && !privilege_is_enabled(guard.acquisition_.assign_primary.after)) {
        if (const auto step = enable(fallback); !step)
            return step.error();
    }
    guard.refresh_capability();
    return std::move(guard);
}

Result<void> EnabledPrivileges::restore()
{
    for (std::size_t index = restore_in_order_.size(); index > 0; --index) {
        const std::size_t position = index - 1;   // 逆序还原，后启用的先收回
        const Restoration item = restore_in_order_[position];
        std::vector<BYTE> blob(privileges_blob_length(1));
        auto *desired = reinterpret_cast<TOKEN_PRIVILEGES *>(blob.data());
        desired->PrivilegeCount = 1;
        desired->Privileges[0].Luid = item.luid;
        // 启用集合已过滤为"存在但未启用"，故原状态就是置回禁用，不用 SE_PRIVILEGE_REMOVED 摘权。
        desired->Privileges[0].Attributes = 0;
        if (!AdjustTokenPrivileges(token_, FALSE, desired, privileges_blob_length(1), nullptr,
                                   nullptr)) {
            const DWORD error = GetLastError();
            return make_error(ErrorCode::PermissionDenied,
                              "还原重启特权失败（GetLastError=" + std::to_string(error) + "）",
                              "spawn", false, static_cast<int>(error));
        }
        auto state = token_privilege_state(token_, item.name);
        if (!state)
            return state.error();
        if (state.value() != PrivilegeState::kDisabled) {
            return make_error(ErrorCode::PermissionDenied,
                              "重启特权未能置回原状态：" + narrow_privilege_name(item.name) + "=" +
                                  privilege_state_name(state.value()),
                              "spawn", false, static_cast<int>(ERROR_PRIVILEGE_NOT_HELD));
        }
        (acquisition_.*item.slot).enabled_by_us = false;
        restore_in_order_.erase(restore_in_order_.begin() +
                                static_cast<std::ptrdiff_t>(position));
    }
    return Result<void>{};
}

void EnabledPrivileges::refresh_capability()
{
    capability_ = make_capability(acquisition_.assign_primary.after,
                                 acquisition_.impersonate.after);
}

void EnabledPrivileges::close_handle() noexcept
{
    if (owns_token_ && token_ != nullptr && token_ != INVALID_HANDLE_VALUE)
        CloseHandle(token_);
    token_ = nullptr;
    owns_token_ = false;
}

EnabledPrivileges::EnabledPrivileges(EnabledPrivileges &&other) noexcept
    : token_(other.token_), owns_token_(other.owns_token_),
      restore_in_order_(std::move(other.restore_in_order_)), acquisition_(other.acquisition_),
      capability_(other.capability_)
{
    other.token_ = nullptr;
    other.owns_token_ = false;
}

EnabledPrivileges::~EnabledPrivileges()
{
    if (!restore_in_order_.empty()) {
        // 走到这里说明调用方没走成功路径（成功路径必须显式 restore 并判定返回值），
        // 本次动作已以失败收尾，兜底再失败不改变判定，只留一句 stderr。
        const auto restored = restore();
        if (!restored)
            std::cerr << "[relayup] relaunch privilege restore failed: "
                      << restored.error().message << '\n';
    }
    close_handle();
}

} // namespace relayup::detail
