// Windows 重启 API 选择测试（docs/win-relaunch-token-privileges.md §5.1）。
// 纯判定矩阵与拒绝原因串在任意平台执行；令牌探测与副本 DACL 改写断言仅 Windows 编译。
#include "test_support.h"

#include "spawn_token_internal.h"

#include <cstring>
#include <string>
#include <vector>

namespace relayup_tests {
namespace {

using relayup::detail::PrivilegeState;
using relayup::detail::RelaunchApi;
using relayup::detail::select_relaunch_api;

#ifdef _WIN32
// 令牌默认 DACL 的字节快照：TokenDefaultDacl 返回的结构体里是 PACL 指针，
// 只能比较指针指向的 ACL 内容，逐字节比较结构体必然不等。
// 含指针的信息类别不能用"先传 0 取长度"两步法——首次返回长度可能只覆盖结构体本身，
// 第二次调用即失败，快照退化成空。这里按容量起步并凭错误码扩容，且校验 ACL 整体落在缓冲区内。
std::vector<BYTE> copy_token_dacl(HANDLE token)
{
    for (DWORD capacity = 1024; capacity <= 65536; capacity *= 2) {
        std::vector<BYTE> blob(capacity);
        DWORD needed = 0;
        if (!GetTokenInformation(token, TokenDefaultDacl, blob.data(), capacity, &needed)) {
            const DWORD error = GetLastError();
            if (error == ERROR_BAD_LENGTH || error == ERROR_INSUFFICIENT_BUFFER)
                continue;
            return {};
        }
        const PACL dacl = reinterpret_cast<PTOKEN_DEFAULT_DACL>(blob.data())->DefaultDacl;
        if (dacl == nullptr || dacl->AclSize == 0)
            return {};
        const BYTE *begin = reinterpret_cast<const BYTE *>(dacl);
        if (begin < blob.data())
            return {};
        const auto offset = static_cast<std::size_t>(begin - blob.data());
        // 越界判据针对实际缓冲（capacity），不用 Windows 回报的 needed：该值在此信息类别上
        // 可能只覆盖结构体长度，用它会把可用快照误判成空。
        if (offset + dacl->AclSize > blob.size())
            return {};
        std::vector<BYTE> acl(static_cast<std::size_t>(dacl->AclSize));
        std::memcpy(acl.data(), dacl, acl.size());
        return acl;
    }
    return {};
}

DWORD acl_ace_count(const std::vector<BYTE> &acl)
{
    if (acl.empty())
        return 0;
    return reinterpret_cast<PACL>(const_cast<BYTE *>(acl.data()))->AceCount;
}

bool dacl_has_grant(const std::vector<BYTE> &acl, DWORD access_mask, PSID sid)
{
    if (acl.empty())
        return false;
    const PACL dacl = reinterpret_cast<PACL>(const_cast<BYTE *>(acl.data()));
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        LPVOID ace = nullptr;
        if (!GetAce(dacl, i, &ace) || ace == nullptr)
            continue;
        const auto *header = static_cast<PACE_HEADER>(ace);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE)
            continue;
        auto *grant = static_cast<PACCESS_ALLOWED_ACE>(ace);
        if (grant->Mask != access_mask)
            continue;
        const PSID ace_sid = reinterpret_cast<PSID>(&grant->SidStart);
        if (sid == nullptr || EqualSid(ace_sid, sid))
            return true;
    }
    return false;
}

std::wstring sid_text(PSID sid)
{
    PWSTR text = nullptr;
    if (!ConvertSidToStringSidW(sid, &text))
        return {};
    std::wstring result(text);
    LocalFree(text);
    return result;
}
#endif

void check_selection_matrix()
{
    // 第 1 行：SeAssignPrimaryToken 已启用即走已真机闭环的 AsUser 路径，
    // 无论是否同时持 SeImpersonate、无论会话形态如何。
    CHECK(select_relaunch_api(true, true, true) == RelaunchApi::kAsUser);
    CHECK(select_relaunch_api(true, true, false) == RelaunchApi::kAsUser);
    CHECK(select_relaunch_api(true, false, true) == RelaunchApi::kAsUser);
    CHECK(select_relaunch_api(true, false, false) == RelaunchApi::kAsUser);
    // 第 2/3 行：仅 SeImpersonate 时只有交互会话可用 WithToken，会话 0 fail closed。
    CHECK(select_relaunch_api(false, true, true) == RelaunchApi::kWithToken);
    CHECK(select_relaunch_api(false, true, false) == RelaunchApi::kUnsupported);
    // 第 4 行：两权皆缺一律拒绝。
    CHECK(select_relaunch_api(false, false, true) == RelaunchApi::kUnsupported);
    CHECK(select_relaunch_api(false, false, false) == RelaunchApi::kUnsupported);
}

void check_unavailable_message()
{
    const std::string message = relayup::detail::relaunch_api_unavailable_message(
        PrivilegeState::kMissing, PrivilegeState::kEnabled, "0");
    CHECK(message.find("SeAssignPrimaryToken 不在令牌") != std::string::npos);
    CHECK(message.find("SeImpersonate 已启用") != std::string::npos);
    CHECK(message.find("会话 0") != std::string::npos);

    // 存在但未启用必须与"不在令牌"区分：LSA 授权对已存在但未启用的权还能启用。
    const std::string disabled = relayup::detail::relaunch_api_unavailable_message(
        PrivilegeState::kDisabled, PrivilegeState::kMissing, "未知");
    CHECK(disabled.find("SeAssignPrimaryToken 存在但未启用") != std::string::npos);
    CHECK(disabled.find("SeImpersonate 不在令牌") != std::string::npos);
    CHECK(disabled.find("会话 未知") != std::string::npos);

    CHECK(std::string(relayup::detail::relaunch_api_name(RelaunchApi::kAsUser)) ==
          "create-process-as-user");
    CHECK(std::string(relayup::detail::relaunch_api_name(RelaunchApi::kWithToken)) ==
          "create-process-with-token");
    CHECK(std::string(relayup::detail::relaunch_api_name(RelaunchApi::kUnsupported)).empty());
}

#ifdef _WIN32
void check_token_privilege_probe()
{
    HANDLE token = nullptr;
    const BOOL opened = OpenProcessToken(GetCurrentProcess(),
                                         TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY |
                                             TOKEN_ADJUST_DEFAULT,
                                         &token);
    CHECK(opened);
    if (!opened)
        return;

    // 登录令牌必然授予并启用变更通知权。
    auto notify = relayup::detail::token_privilege_enabled(token, L"SeChangeNotifyPrivilege");
    CHECK(notify.ok() && notify.value());

    // 合法特权名但标准令牌中通常没有：判"不存在"而非报错。
    auto tcb = relayup::detail::token_privilege_state(token, L"SeTcbPrivilege");
    CHECK(tcb.ok());

    // 不存在的特权名在标识查询处即报错，不得被误判成"特权不在令牌中"。
    CHECK(!relayup::detail::token_privilege_state(token, L"SeNotAPrivilege").ok());
    // 句柄非法同样报错，而不是静默给出可继续的判定。
    CHECK(!relayup::detail::token_privilege_state(INVALID_HANDLE_VALUE, L"SeImpersonatePrivilege")
               .ok());
    CHECK(!relayup::detail::token_privilege_state(nullptr, L"SeImpersonatePrivilege").ok());

    auto capability = relayup::detail::probe_relaunch_capability();
    CHECK(capability.ok());
    // CI 的 windows-latest 会话形态待实测，故只作日志、不作门禁。
    const auto interactive = relayup::detail::caller_in_interactive_session();
    std::cerr << "relaunch capability: session=" << relayup::detail::caller_session_label()
              << " interactive=" << (interactive.ok() && interactive.value() ? "true" : "false");
    if (capability.ok()) {
        const auto &value = capability.value();
        // 探测结果必须与纯函数矩阵自洽，否则真机分支与单测矩阵会漂移。
        CHECK(value.api == select_relaunch_api(relayup::detail::privilege_is_enabled(value.assign_primary),
                                               relayup::detail::privilege_is_enabled(value.impersonate),
                                               value.caller_interactive));
        if (value.api == RelaunchApi::kUnsupported)
            CHECK(value.unavailable_message().find("SeAssignPrimaryToken") != std::string::npos);
        std::cerr << " assign_primary="
                  << relayup::detail::privilege_state_name(value.assign_primary)
                  << " impersonate=" << relayup::detail::privilege_state_name(value.impersonate)
                  << " api=" << relayup::detail::relaunch_api_name(value.api);
    }
    std::cerr << "\n";
    CloseHandle(token);
}

void check_token_duplicate_dacl()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY |
                              TOKEN_ADJUST_DEFAULT,
                          &token)) {
        CHECK(false);
        return;
    }
    std::vector<BYTE> sid_buffer(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE);
    DWORD sid_needed = 0;
    const BOOL has_sid =
        GetTokenInformation(token, TokenUser, sid_buffer.data(),
                            static_cast<DWORD>(sid_buffer.size()), &sid_needed);
    CHECK(has_sid);
    if (!has_sid) {
        CloseHandle(token);
        return;
    }
    const PSID self_sid = reinterpret_cast<PTOKEN_USER>(sid_buffer.data())->User.Sid;

    const std::wstring sid_text_value = sid_text(self_sid);
    CHECK(!sid_text_value.empty());
    const std::wstring sddl =
        L"D:(A;;GA;;;SY)(A;;GA;;;" + sid_text_value + L")(A;;0x101001;;;" + sid_text_value + L")";
    PSECURITY_DESCRIPTOR child_sd = nullptr;
    const BOOL built = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.c_str(), SDDL_REVISION_1, &child_sd, nullptr);
    CHECK(built && child_sd != nullptr);
    if (!built) {
        CloseHandle(token);
        return;
    }

    const std::vector<BYTE> original = copy_token_dacl(token);
    // 快照为空时后续断言会退化成"空==空"，先固定证明取值本身有效。
    CHECK(!original.empty());
    std::cerr << "原令牌默认 DACL：" << original.size() << " 字节 / ACE "
              << acl_ace_count(original) << "\n";
    auto prepared = relayup::detail::duplicate_token_with_default_dacl(token, child_sd);
    CHECK(prepared.ok());
    if (prepared.ok()) {
        const std::vector<BYTE> copied = copy_token_dacl(prepared.value());
        CHECK(!copied.empty());
        std::cerr << "副本默认 DACL：" << copied.size() << " 字节 / ACE "
                  << acl_ace_count(copied) << "\n";
        // 子进程对象必须授予 helper 自身 终止|同步|受限查询，否则健康侧
        // process_start_id()/transaction_child_alive 在跨用户重启后被拒。
        CHECK(dacl_has_grant(copied, 0x101001, self_sid));
        CHECK(dacl_has_grant(copied, GENERIC_ALL, self_sid));
        CloseHandle(prepared.value());
    }

    // 只改副本：原句柄的默认 DACL 必须逐字节未变。
    const std::vector<BYTE> after = copy_token_dacl(token);
    CHECK(original == after);
    if (original != after) {
        std::cerr << "原令牌默认 DACL 被改写：before=" << original.size()
                  << " after=" << after.size() << "\n";
    }

    // 空参数按拒绝处理，不得返回可用句柄。
    CHECK(!relayup::detail::duplicate_token_with_default_dacl(nullptr, child_sd).ok());
    CHECK(!relayup::detail::duplicate_token_with_default_dacl(token, nullptr).ok());

    LocalFree(child_sd);
    CloseHandle(token);
}
#endif

} // namespace

void test_relaunch_api_selection()
{
    check_selection_matrix();
    check_unavailable_message();
#ifdef _WIN32
    check_token_privilege_probe();
    check_token_duplicate_dacl();
#endif
}

} // namespace relayup_tests
