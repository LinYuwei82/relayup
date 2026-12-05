// Windows 重启 API 选择测试（docs/win-relaunch-token-privileges.md §5.1）。
// 纯判定矩阵与拒绝原因串在任意平台执行；令牌探测与副本 DACL 改写断言仅 Windows 编译。
#include "test_support.h"

#include "relayup/path_utf8.h"

#include "spawn_token_internal.h"

#include <array>
#include <cstring>
#include <string>
#include <utility>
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

// 令牌特权条数：acquire/restore 全程不得新增或摘除权（§5.1"不新增能力"）。
DWORD privilege_count(HANDLE token)
{
    std::vector<BYTE> buffer(sizeof(TOKEN_PRIVILEGES) + 64 * sizeof(LUID_AND_ATTRIBUTES));
    for (int attempt = 0; attempt < 4; ++attempt) {
        DWORD needed = 0;
        if (GetTokenInformation(token, TokenPrivileges, buffer.data(),
                                static_cast<DWORD>(buffer.size()), &needed))
            return reinterpret_cast<const TOKEN_PRIVILEGES *>(buffer.data())->PrivilegeCount;
        const DWORD error = GetLastError();
        if ((error == ERROR_INSUFFICIENT_BUFFER || error == ERROR_BAD_LENGTH) &&
            needed > static_cast<DWORD>(buffer.size())) {
            buffer.resize(static_cast<std::size_t>(needed));
            continue;
        }
        return 0;
    }
    return 0;
}
// 把令牌副本上的一条权压回"存在但未启用"：§3.6 的启用/还原分支要有载体才算真跑过。
bool disable_privilege(HANDLE token, LPCWSTR name)
{
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, name, &luid))
        return false;
    TOKEN_PRIVILEGES desired{};
    desired.PrivilegeCount = 1;
    desired.Privileges[0].Luid = luid;
    desired.Privileges[0].Attributes = 0;
    return AdjustTokenPrivileges(token, FALSE, &desired, static_cast<DWORD>(sizeof(desired)),
                                 nullptr, nullptr) != FALSE;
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

// §3.6 三态文案与审计串：判据 3 靠这几句定位，退化回布尔等于把取证难度还回去。
void check_acquisition_labels()
{
    using relayup::detail::PrivilegeAcquisition;
    using relayup::detail::PrivilegeAcquisitionEntry;
    using relayup::detail::privilege_acquire_audit;
    using relayup::detail::privilege_state_label;

    PrivilegeAcquisitionEntry granted{};
    granted.requested = true;
    granted.enabled_by_us = true;
    granted.before = PrivilegeState::kDisabled;
    granted.after = PrivilegeState::kEnabled;
    CHECK(privilege_state_label(granted) == "已授予→已启用");

    PrivilegeAcquisitionEntry refused{};
    refused.requested = true;
    refused.before = PrivilegeState::kDisabled;
    refused.after = PrivilegeState::kDisabled;
    refused.last_error = 1300;
    CHECK(privilege_state_label(refused) == "已授予但启用失败（GetLastError=1300）");

    PrivilegeAcquisitionEntry absent{};
    absent.requested = true;
    CHECK(privilege_state_label(absent) == "未授予");

    // 已启用（无需改动）与未请求的权走 §2 的两态措辞。
    PrivilegeAcquisitionEntry already{};
    already.requested = true;
    already.before = PrivilegeState::kEnabled;
    already.after = PrivilegeState::kEnabled;
    CHECK(privilege_state_label(already) == "已启用");
    PrivilegeAcquisitionEntry observed_only{};
    observed_only.after = PrivilegeState::kDisabled;
    CHECK(privilege_state_label(observed_only) == "存在但未启用");

    PrivilegeAcquisition acquisition;
    acquisition.assign_primary = granted;
    acquisition.increase_quota = already;
    acquisition.impersonate = absent;
    CHECK(acquisition.adjusted());
    const std::string audit = privilege_acquire_audit(acquisition);
    CHECK(audit == "assign_primary=已授予→已启用 increase_quota=已启用 impersonate=未授予 "
                   "adjusted=1");

    PrivilegeAcquisition untouched;
    untouched.assign_primary = already;
    CHECK(!untouched.adjusted());
    CHECK(privilege_acquire_audit(untouched).find("adjusted=0") != std::string::npos);

    // 拒绝文案同样三态化：启用被拒要带错误码，真人才能区分"没授权"和"授权了启不起来"。
    const std::string rejected = relayup::detail::relaunch_api_unavailable_message(
        acquisition, "0");
    CHECK(rejected.find("SeAssignPrimaryToken 已授予→已启用") != std::string::npos);
    CHECK(rejected.find("SeImpersonate 未授予") != std::string::npos);
    const std::string rejected_refused = [&] {
        PrivilegeAcquisition refused_acquisition;
        refused_acquisition.assign_primary = refused;
        refused_acquisition.impersonate = absent;
        return relayup::detail::relaunch_api_unavailable_message(refused_acquisition, "未知");
    }();
    CHECK(rejected_refused.find("SeAssignPrimaryToken 已授予但启用失败（GetLastError=1300）") !=
          std::string::npos);
    CHECK(rejected_refused.find("SeImpersonate 未授予") != std::string::npos);
}

// 一次性 UAC 在真机上仍恒落 WithToken（12-04 19:25 的复核证伪了"acquisition 后改走 AsUser"的预期：
// 那台机的提升令牌里 SeAssignPrimaryToken 是"不在令牌"，acquisition 无从启用）。单测仍要钉住矩阵之外
// 的形态：只有 SeImpersonate 由本次启用时的还原责任与审计串、交互会话选 WithToken、会话 0 fail closed。
void check_with_token_selection()
{
    using relayup::detail::privilege_acquire_audit;
    using relayup::detail::privilege_is_enabled;
    using relayup::detail::PrivilegeAcquisition;

    PrivilegeAcquisition acquisition;
    acquisition.assign_primary.requested = true;
    acquisition.assign_primary.before = PrivilegeState::kDisabled;
    acquisition.assign_primary.after = PrivilegeState::kDisabled;
    acquisition.assign_primary.last_error = 1300;
    acquisition.impersonate.requested = true;
    acquisition.impersonate.enabled_by_us = true;
    acquisition.impersonate.before = PrivilegeState::kDisabled;
    acquisition.impersonate.after = PrivilegeState::kEnabled;

    // 只动过 SeImpersonate 也算"本次改过令牌"：还原责任不能只挂在 AsUser 那两条权上。
    CHECK(acquisition.adjusted());
    CHECK(privilege_acquire_audit(acquisition) ==
          "assign_primary=已授予但启用失败（GetLastError=1300） increase_quota=不在令牌 "
          "impersonate=已授予→已启用 adjusted=1");

    const bool assign = privilege_is_enabled(acquisition.assign_primary.after);
    const bool impersonate = privilege_is_enabled(acquisition.impersonate.after);
    CHECK(select_relaunch_api(assign, impersonate, true) == RelaunchApi::kWithToken);
    // §3.6 裁定 1 的动机：会话 0 即使把 SeImpersonate 启起来也照样拒绝。
    CHECK(select_relaunch_api(assign, impersonate, false) == RelaunchApi::kUnsupported);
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

// 副本掩码的两道编译期锚点（issue #6）：掩码回退成四位时 `DuplicateTokenEx` 照样成功，失败要到
// `CreateProcessWithTokenW` 才以 `ERROR_ACCESS_DENIED(5)` 暴露，只有编译期断言挡得住。
// `0x18B` 是 §3.3/§8 逐位实测出的**最小充分集**（更大的 `TOKEN_ALL_ACCESS` 也能起，但不是本框架要的），
// 动任何一位都要先回写设计文档。
static_assert((relayup::detail::kWithTokenDuplicateAccess & TOKEN_ADJUST_SESSIONID) != 0,
              "WithToken 副本掩码缺少 TOKEN_ADJUST_SESSIONID（issue #6 根因位）");
static_assert(relayup::detail::kWithTokenDuplicateAccess == 0x18B,
              "WithToken 副本掩码与 §3.3 实测最小充分值 0x18B 不一致");

// 真令牌 + 真启动（§5.1）：正例走生产掩码，断言 `CreateProcessWithTokenW` 真能起来——这是副本掩码
// 唯一可判的形式。负例只摘掉 SESSIONID、其余（含副本默认 DACL）完全相同，按 §5.1 的载体口径**只记日志
// 不作门禁**：这里的启动令牌是本进程自己的副本，与真机那个跨用户桌面令牌不同源，"环境没复现位表"
// 不该把测试判红。非交互会话下 WithToken 本就不该被选中，故整体按 skip 计。
void check_with_token_spawn()
{
    const auto interactive = relayup::detail::caller_in_interactive_session();
    if (!interactive.ok() || !interactive.value()) {
        std::cerr << "with-token spawn: skipped (non-interactive)\n";
        return;
    }

    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY |
                              TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                          &token)) {
        std::cerr << "with-token spawn: skipped (open-token, error " << GetLastError() << ")\n";
        return;
    }
    std::vector<BYTE> sid_buffer(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE);
    DWORD sid_needed = 0;
    const BOOL has_sid =
        GetTokenInformation(token, TokenUser, sid_buffer.data(),
                            static_cast<DWORD>(sid_buffer.size()), &sid_needed);
    if (!has_sid) {
        std::cerr << "with-token spawn: skipped (token-user)\n";
        CloseHandle(token);
        return;
    }
    const PSID self_sid = reinterpret_cast<PTOKEN_USER>(sid_buffer.data())->User.Sid;
    const std::wstring sddl = L"D:(A;;GA;;;" + sid_text(self_sid) + L")";
    PSECURITY_DESCRIPTOR child_sd = nullptr;
    const BOOL built = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.c_str(), SDDL_REVISION_1, &child_sd, nullptr);
    if (!built) {
        std::cerr << "with-token spawn: skipped (security-descriptor)\n";
        CloseHandle(token);
        return;
    }

    const auto spawn_with = [](HANDLE launch_token) -> std::pair<bool, DWORD> {
        wchar_t system_dir[MAX_PATH] = {};
        const UINT length = GetSystemDirectoryW(system_dir, MAX_PATH);
        if (length == 0 || length >= MAX_PATH)
            return {false, static_cast<DWORD>(GetLastError())};
        const std::wstring exe = std::wstring(system_dir) + L"\\cmd.exe";
        const std::wstring line = L"\"" + exe + L"\" /c exit 0";
        std::vector<wchar_t> command_line(line.begin(), line.end());
        command_line.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.lpDesktop = const_cast<LPWSTR>(L"winsta0\\Default");
        PROCESS_INFORMATION info{};
        // 参数形态对齐生产分支 `start_with_user_token`（绝对路径 + 可写命令行缓冲 +
        // `CREATE_NO_WINDOW`）：该 API 没有 lpProcessAttributes，子进程安全只能来自副本默认 DACL；
        // dwLogonFlags 传 0，不索取 profile。
        const BOOL created = CreateProcessWithTokenW(launch_token, 0, exe.c_str(),
                                                    command_line.data(), CREATE_NO_WINDOW, nullptr,
                                                    nullptr, &startup, &info);
        const DWORD error = created ? ERROR_SUCCESS : GetLastError();
        if (created) {
            WaitForSingleObject(info.hProcess, 5000);
            CloseHandle(info.hThread);
            CloseHandle(info.hProcess);
        }
        return {created != FALSE, error};
    };

    bool positive_created = false;
    DWORD positive_error = 0;
    auto prepared = relayup::detail::duplicate_token_with_default_dacl(token, child_sd);
    CHECK(prepared.ok());
    if (prepared.ok()) {
        const auto spawned = spawn_with(prepared.value());
        positive_created = spawned.first;
        positive_error = spawned.second;
        CHECK(spawned.first);
        CloseHandle(prepared.value());
    }

    bool negative_created = true;
    DWORD negative_error = 0;
    if (positive_created) {
        HANDLE reduced = nullptr;
        const BOOL duplicated = DuplicateTokenEx(
            token, relayup::detail::kWithTokenDuplicateAccess & ~TOKEN_ADJUST_SESSIONID, nullptr,
            SecurityImpersonation, TokenPrimary, &reduced);
        CHECK(duplicated);
        if (duplicated) {
            PACL dacl = nullptr;
            BOOL present = FALSE;
            BOOL defaulted = FALSE;
            if (GetSecurityDescriptorDacl(child_sd, &present, &dacl, &defaulted) && present &&
                dacl != nullptr) {
                TOKEN_DEFAULT_DACL default_dacl{};
                default_dacl.DefaultDacl = dacl;
                CHECK(SetTokenInformation(reduced, TokenDefaultDacl, &default_dacl,
                                          sizeof(default_dacl)));
            }
            const auto without_sessionid = spawn_with(reduced);
            negative_created = without_sessionid.first;
            negative_error = without_sessionid.second;
            CloseHandle(reduced);
        }
    }

    std::cerr << "with-token spawn: positive=" << (positive_created ? "ok" : "denied")
              << " positive_gle=" << positive_error
              << " negative(mask-0x100)=" << (negative_created ? "created" : "denied")
              << " negative_gle=" << negative_error << "\n";

    LocalFree(child_sd);
    CloseHandle(token);
}

// §3.6 acquisition 断言（§5.1）：三态可判、还原不变量、不新增能力、观测集合封闭。
// 断言一律重读令牌属性位，不信 AdjustTokenPrivileges 的返回值。
void check_privilege_acquisition()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &token)) {
        // 拿不到 TOKEN_ADJUST_PRIVILEGES 的进程无法验证本分支：显式记 skipped，不计入绿。
        std::cerr << "privilege acquisition: skipped (open-token)\n";
        return;
    }

    constexpr std::array<LPCWSTR, 3> names = {relayup::detail::kAssignPrimaryTokenPrivilege,
                                              relayup::detail::kIncreaseQuotaPrivilege,
                                              relayup::detail::kImpersonatePrivilege};
    std::array<PrivilegeState, 3> baseline{};
    bool readable = true;
    for (std::size_t i = 0; i < names.size(); ++i) {
        auto state = relayup::detail::token_privilege_state(token, names[i]);
        if (!state) {
            readable = false;
            break;
        }
        baseline[i] = state.value();
    }
    CHECK(readable);
    const DWORD count_before = privilege_count(token);
    CHECK(count_before > 0);
    if (!readable || count_before == 0) {
        CloseHandle(token);
        return;
    }

    // 观测集合之外的特权名必须报错：静默忽略等于把"启用集合写错"伪装成"权限不足"。
    constexpr std::array<LPCWSTR, 1> outside = {L"SeChangeNotifyPrivilege"};
    CHECK(!relayup::detail::EnabledPrivileges::acquire(token, outside, false).ok());
    CHECK(privilege_count(token) == count_before);

    constexpr std::array<LPCWSTR, 2> requested = {names[0], names[1]};
    auto guard = relayup::detail::EnabledPrivileges::acquire(token, requested, false);
    CHECK(guard.ok());
    if (!guard) {
        CloseHandle(token);
        return;
    }

    const auto &acquisition = guard.value().acquisition();
    CHECK(acquisition.assign_primary.before == baseline[0]);
    CHECK(acquisition.increase_quota.before == baseline[1]);
    // 未请求的权只观测、不改写，且仍进审计串，真人才能分辨"没试"与"试了没成"。
    CHECK(!acquisition.impersonate.requested);
    CHECK(!acquisition.impersonate.enabled_by_us);
    CHECK(acquisition.impersonate.after == baseline[2]);
    CHECK(acquisition.assign_primary.after != PrivilegeState::kMissing ||
          acquisition.assign_primary.before == PrivilegeState::kMissing);

    const bool has_carrier = acquisition.assign_primary.before == PrivilegeState::kDisabled ||
                             acquisition.increase_quota.before == PrivilegeState::kDisabled;
    CHECK(acquisition.adjusted() ==
          (acquisition.assign_primary.enabled_by_us || acquisition.increase_quota.enabled_by_us));
    if (!has_carrier) {
        // 非提升令牌的载体可能根本不存在（§5.1），此时启用/还原只能由真机判据覆盖。
        std::cerr << "privilege acquisition: skipped carrier (assign="
                  << relayup::detail::privilege_state_name(baseline[0])
                  << " quota=" << relayup::detail::privilege_state_name(baseline[1]) << ")\n";
    } else {
        CHECK(guard.value().audit_text().find("adjusted=1") != std::string::npos);
        // 判定必须建立在 acquisition 后状态上，否则真机分支与 §5.1 矩阵会漂移。
        CHECK(guard.value().capability().api ==
              select_relaunch_api(relayup::detail::privilege_is_enabled(acquisition.assign_primary.after),
                                  relayup::detail::privilege_is_enabled(acquisition.impersonate.after),
                                  guard.value().capability().caller_interactive));
        if (acquisition.assign_primary.enabled_by_us)
            CHECK(guard.value().capability().api == RelaunchApi::kAsUser);
    }

    const auto restored = guard.value().restore();
    CHECK(restored.ok());
    bool back_to_baseline = true;
    for (std::size_t i = 0; i < names.size(); ++i) {
        auto state = relayup::detail::token_privilege_state(token, names[i]);
        if (!state || state.value() != baseline[i])
            back_to_baseline = false;
    }
    CHECK(back_to_baseline);
    // 幂等：还原完成后再次调用不得报错或留下待还原项。
    CHECK(guard.value().restore().ok());
    CHECK(!guard.value().acquisition().adjusted());
    CHECK(privilege_count(token) == count_before);

    std::cerr << "privilege acquisition: carrier=" << (has_carrier ? "yes" : "skipped")
              << " count=" << count_before << "/" << privilege_count(token) << "\n";
    CloseHandle(token);
}
// WithToken 的 acquisition 覆盖：真机一次性 UAC 的提升令牌里 assign 常常"不在令牌"，WithToken 就是
// 默认分支（issue #6）；但 CI 的 ctest 上下文按 §5.1 只给非交互判定，启用→判定→还原不会被自然跑一遍，
// 只能在进程令牌的副本上把 SeImpersonate 压回未启用（人为造出载体），让这三步也被实际执行。
// 本用例不触 CreateProcessWithTokenW，副本掩码够不够用归 check_with_token_spawn 判。
void check_with_token_carrier()
{
    constexpr LPCWSTR impersonate_name = relayup::detail::kImpersonatePrivilege;

    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token)) {
        std::cerr << "with-token carrier: skipped (open-token)\n";
        return;
    }
    auto primary_before = relayup::detail::token_privilege_state(token, impersonate_name);
    HANDLE copy = nullptr;
    // TokenPrimary 副本：AdjustTokenPrivileges 的行为与生产路径（进程主令牌）一致；
    // 句柄只活在本用例内，真实令牌不受改写。
    const BOOL duplicated = DuplicateTokenEx(token, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, nullptr,
                                             SecurityImpersonation, TokenPrimary, &copy);
    CloseHandle(token);
    if (!duplicated || copy == nullptr) {
        std::cerr << "with-token carrier: skipped (duplicate, error " << GetLastError() << ")\n";
        return;
    }

    const DWORD count_before = privilege_count(copy);
    CHECK(count_before > 0);
    if (count_before == 0) {
        CloseHandle(copy);
        return;
    }

    auto pressed = relayup::detail::token_privilege_state(copy, impersonate_name);
    if (pressed.ok() && pressed.value() == PrivilegeState::kEnabled) {
        CHECK(disable_privilege(copy, impersonate_name));
        pressed = relayup::detail::token_privilege_state(copy, impersonate_name);
    }
    CHECK(pressed.ok());
    if (!pressed) {
        CloseHandle(copy);
        return;
    }

    constexpr std::array<LPCWSTR, 1> names = {impersonate_name};
    auto guard = relayup::detail::EnabledPrivileges::acquire(copy, names, false);
    CHECK(guard.ok());
    if (!guard) {
        CloseHandle(copy);
        return;
    }
    const auto &acquisition = guard.value().acquisition();
    const auto &capability = guard.value().capability();
    // 请求集合只含 SeImpersonate：另两条权必须仍是"只观测、未改写"。
    CHECK(acquisition.impersonate.requested);
    CHECK(!acquisition.assign_primary.requested);
    CHECK(!acquisition.increase_quota.requested);
    CHECK(acquisition.impersonate.before == pressed.value());
    CHECK(acquisition.adjusted() == acquisition.impersonate.enabled_by_us);

    const bool carrier = acquisition.impersonate.enabled_by_us;
    if (carrier) {
        CHECK(acquisition.impersonate.after == PrivilegeState::kEnabled);
        // 判定必须消费 acquisition 之后的位，否则 WithToken 分支与 §5.1 矩阵会脱钩。
        CHECK(capability.impersonate == acquisition.impersonate.after);
        CHECK(capability.assign_primary == acquisition.assign_primary.after);
        CHECK(guard.value().audit_text().find("impersonate=已授予→已启用") != std::string::npos);
        const bool assign = relayup::detail::privilege_is_enabled(capability.assign_primary);
        CHECK(select_relaunch_api(assign, true, true) ==
              (assign ? RelaunchApi::kAsUser : RelaunchApi::kWithToken));
        if (!assign)
            CHECK(capability.api == (capability.caller_interactive ? RelaunchApi::kWithToken
                                                                  : RelaunchApi::kUnsupported));
    } else {
        // 令牌里没有 SeImpersonate：acquisition 不得报错，也只可能没动过任何权。
        CHECK(acquisition.impersonate.after == PrivilegeState::kMissing ||
              acquisition.impersonate.before == PrivilegeState::kEnabled);
        CHECK(!acquisition.adjusted());
    }

    const auto restored = guard.value().restore();
    CHECK(restored.ok());
    auto after_restore = relayup::detail::token_privilege_state(copy, impersonate_name);
    CHECK(after_restore.ok());
    // 还原终点是启用前那次观测：载体用例里那就是"存在但未启用"。
    if (after_restore && carrier)
        CHECK(after_restore.value() == PrivilegeState::kDisabled);
    CHECK(guard.value().restore().ok());
    CHECK(!guard.value().acquisition().adjusted());
    const DWORD count_after = privilege_count(copy);
    CHECK(count_after == count_before);

    std::cerr << "with-token carrier: " << (carrier ? "exercised" : "none (no carrier)")
              << " session=" << (capability.caller_interactive ? "interactive" : "non-interactive")
              << " count=" << count_before << "/" << count_after << "\n";
    CloseHandle(copy);

    // 副本动作不外溢：真实进程令牌的 SeImpersonate 仍是用例开始前的样子。
    HANDLE recheck = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &recheck)) {
        auto primary_after = relayup::detail::token_privilege_state(recheck, impersonate_name);
        if (primary_before && primary_after)
            CHECK(primary_before.value() == primary_after.value());
        CloseHandle(recheck);
    }
}

// 跨进程 argv 边界：被修的边是"入口拿到什么编码"，同进程调 parse_args 证不到它，
// 必须真起 relayup_app 子进程。选 relayup_app 是因为它把 --work 直接落成日志文件，
// 断言点＝CJK 目录里出现 relayup.log，等价于"子进程按 UTF-8 解出了这个参数"。
void check_argv_utf8_across_process()
{
    const auto root = make_temp("argv-utf8");
    const std::string cjk = "\xe4\xb8\xad\xe6\x96\x87\xe7\x9b\xae\xe5\xbd\x95"; // 中文目录
    const auto work = relayup::path_from_utf8(cjk);
    const std::filesystem::path updater = test_executable_dir() / L"relayup_app.exe";
    CHECK(std::filesystem::exists(updater));
    if (!std::filesystem::exists(updater)) {
        remove_tree(root);
        return;
    }
    const std::vector<std::string> args = {
        "--apply", relayup::path_to_utf8(root / L"absent.journal.json"),
        "--product", "argv-utf8",
        "--install-root", relayup::path_to_utf8(root / L"install"),
        "--payload", relayup::path_to_utf8(root / L"absent.zip"),
        "--relaunch-exe", "MyApp.exe",
        "--work", relayup::path_to_utf8(root / work)};
    auto spawned = relayup::spawn_detached_ex(updater, args);
    CHECK(spawned.ok());
    if (!spawned.ok()) {
        std::cerr << "启动 relayup_app 失败：" << spawned.error().message << "\n";
        remove_tree(root);
        return;
    }
    (void)relayup::wait_for_exit(spawned.value().pid, std::chrono::seconds{30});
    // journal 读不到 → 更新器把原因写进 --work 指向的目录；目录名只能由 UTF-8 解出才命中。
    const auto log = read_text(root / work / L"relayup.log");
    if (log.find("read journal failed") == std::string::npos)
        std::cerr << "argv 边界日志缺失或未落 CJK 目录，实际内容：" << log << "\n";
    CHECK(log.find("read journal failed") != std::string::npos);
    // 反向锚：窄串若按码页解释，子进程会去建另一个名字的工作目录（'?' 在 Win32 里还非法），
    // 因此 root 下只允许存在那一个 CJK 目录。
    int created = 0;
    for (const auto &entry : std::filesystem::directory_iterator(root)) {
        if (entry.is_directory())
            ++created;
    }
    CHECK(created == 1);
    remove_tree(root);
}
#endif

} // namespace

void test_relaunch_api_selection()
{
    check_selection_matrix();
    check_unavailable_message();
    check_acquisition_labels();
    check_with_token_selection();
#ifdef _WIN32
    check_token_privilege_probe();
    check_token_duplicate_dacl();
    check_with_token_spawn();
    check_privilege_acquisition();
    check_with_token_carrier();
    check_argv_utf8_across_process();
#endif
}

} // namespace relayup_tests
