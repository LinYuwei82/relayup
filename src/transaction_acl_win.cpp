// Windows 事务落地文件访问权的 WinAPI 侧（docs/win-transaction-file-acl.md §4）。
// 纯判定（选哪些项、审计串）在 transaction_acl_internal.h，本文件只做 DACL 的读取、
// 显式重放与重读复核；因此这些调用整体只在 _WIN32 下编译，mac 本机不参与。

#include "transaction_acl_internal.h"

#include "relayup/path_utf8.h"

#include <aclapi.h>
#include <sddl.h>

#include <string>
#include <vector>

namespace relayup::detail {
namespace {

// AddAccess*AceEx 的单条预算：ACE 头 + 掩码 + SID。WIN32_LEAN_AND_MEAN 不提供
// SECURITY_MAX_SID_SIZE，这里按最大结构加余量；装不下必须报错，不能靠越界写入侥幸成功。
constexpr DWORD kEntryBudget = static_cast<DWORD>(sizeof(ACCESS_ALLOWED_ACE)) + 256;

std::string narrow_wide(LPCWSTR text)
{
    if (text == nullptr)
        return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1)
        return {};
    std::string out(static_cast<std::size_t>(size - 1), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), size, nullptr, nullptr) <= 0)
        return {};
    return out;
}

std::string sid_to_text_raw(PSID sid)
{
    if (sid == nullptr)
        return {};
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(sid, &text))
        return {};
    std::string out = narrow_wide(text);
    LocalFree(text);
    return out;
}

std::string sid_to_text(ACCESS_ALLOWED_ACE *ace)
{
    // SidStart 即 SID 的首字节；SDK 惯例是把字段地址当作 PSID（helper_config_file.cpp 同法）。
    return sid_to_text_raw(reinterpret_cast<PSID>(&ace->SidStart));
}

Error dacl_error(DWORD error, std::string_view reason, std::string_view path_text)
{
    std::string message(reason);
    message += path_text;
    message += "（GetLastError=";
    message += std::to_string(error);
    message += "）";
    return make_error(ErrorCode::PermissionDenied, std::move(message), "materialize", false,
                      static_cast<int>(error));
}

// GetNamedSecurityInfoW 无论在哪个分支返回都必须释放它分配的自相对安全描述符。
struct DescriptorGuard {
    PSECURITY_DESCRIPTOR value = nullptr;
    DescriptorGuard() = default;
    DescriptorGuard(const DescriptorGuard &) = delete;
    DescriptorGuard &operator=(const DescriptorGuard &) = delete;
    ~DescriptorGuard()
    {
        if (value != nullptr)
            LocalFree(value);
    }
};

} // namespace

Result<std::vector<AclEntry>> read_file_dacl(const std::filesystem::path &path, bool &absent)
{
    absent = false;
    const std::string shown = path_to_utf8(path);
    DescriptorGuard descriptor;
    PACL dacl = nullptr;
    const DWORD status = GetNamedSecurityInfoW(path.wstring().c_str(), SE_FILE_OBJECT,
                                              DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl,
                                              nullptr, &descriptor.value);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
        absent = true;
        return std::vector<AclEntry>{};
    }
    if (status != ERROR_SUCCESS)
        return dacl_error(status, "读取访问权表失败：", shown);

    // NULL DACL＝全授予、SE_DACL_DEFAULTED＝系统代拟：两者都不是部署期设定的形状，
    // 照抄或跳过都是把猜测写进结论，按"无法定型"拒绝，让换入回滚、旧版继续可启动。
    if (dacl == nullptr || descriptor.value == nullptr)
        return dacl_error(static_cast<DWORD>(ERROR_INVALID_SECURITY_DESCR),
                          "访问权表不是可复制的形状（空 DACL）：", shown);
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(descriptor.value, &control, &revision))
        return dacl_error(GetLastError(), "读取安全描述符控件失败：", shown);
    if ((control & SE_DACL_DEFAULTED) != 0)
        return dacl_error(static_cast<DWORD>(ERROR_INVALID_SECURITY_DESCR),
                          "访问权表为系统默认值，不可作为来源：", shown);

    ACL_SIZE_INFORMATION size{};
    if (!GetAclInformation(dacl, &size, sizeof(size), AclSizeInformation))
        return dacl_error(GetLastError(), "解析访问权表失败：", shown);

    std::vector<AclEntry> entries;
    entries.reserve(size.AceCount);
    for (DWORD index = 0; index < size.AceCount; ++index) {
        void *raw = nullptr;
        if (!GetAce(dacl, index, &raw) || raw == nullptr)
            return dacl_error(static_cast<DWORD>(ERROR_INVALID_ACL), "读取访问权条目失败：", shown);
        const auto *header = static_cast<const ACE_HEADER *>(raw);
        AclEntry entry;
        entry.type = header->AceType;
        entry.flags = header->AceFlags;
        // 只投影允许/拒绝两类：对象型与审计型的掩码、SID 偏移都不同，猜不得；
        // 交给 select_replay_entries 按不可重放过滤掉并计入审计的条目差。
        if (entry.type == kAceTypeAllowed || entry.type == kAceTypeDenied) {
            auto *ace = static_cast<ACCESS_ALLOWED_ACE *>(raw);
            entry.access_mask = ace->Mask;
            entry.sid = sid_to_text(ace);
            if (entry.sid.empty())
                return dacl_error(GetLastError(), "转换访问权账户标识失败：", shown);
        } else {
            entry.access_mask = 0;
        }
        entries.push_back(entry);
    }
    return entries;
}

Result<void> write_file_dacl(const std::filesystem::path &path, std::span<const AclEntry> entries)
{
    const std::string shown = path_to_utf8(path);
    if (entries.empty())
        return make_error(ErrorCode::InvalidState, "没有可落地的访问权条目：" + shown,
                          "materialize");

    // 条目数由 select_replay_entries 截断到 kMaxReplayEntries，预算换算不会溢出 DWORD。
    const DWORD room = static_cast<DWORD>(sizeof(ACL)) +
                       kEntryBudget * static_cast<DWORD>(entries.size());
    std::vector<BYTE> buffer(room, 0);
    auto *acl = reinterpret_cast<PACL>(buffer.data());
    if (!InitializeAcl(acl, room, ACL_REVISION))
        return dacl_error(GetLastError(), "初始化事务访问权表失败：", shown);

    for (const AclEntry &entry : entries) {
        PSID sid = nullptr;
        // SID 文本恒为纯 ASCII，A 版接口没有编码歧义，省一次宽字符副本。
        if (!ConvertStringSidToSidA(entry.sid.c_str(), &sid) || sid == nullptr)
            return make_error(ErrorCode::InvalidState,
                              "事务访问权条目的账户标识无法解析：" + entry.sid + " -> " + shown,
                              "materialize");
        const BOOL added = entry.type == kAceTypeAllowed
                               ? AddAccessAllowedAceEx(acl, ACL_REVISION, entry.flags,
                                                       entry.access_mask, sid)
                               : AddAccessDeniedAceEx(acl, ACL_REVISION, entry.flags,
                                                      entry.access_mask, sid);
        const DWORD error = added ? static_cast<DWORD>(ERROR_SUCCESS) : GetLastError();
        LocalFree(sid);
        if (!added)
            return dacl_error(error, "组装事务访问权失败（超出预算或被拒）：", shown);
    }

    // SetNamedSecurityInfoW 的首参是 [in, out] PWSTR（非 const），不能像读取那样传
    // wstring().c_str()：MSVC 直接 C2664。具名副本同时避免临时串在调用中被析构。
    std::wstring target_text = path.wstring();
    const DWORD status = SetNamedSecurityInfoW(target_text.data(), SE_FILE_OBJECT,
                                              DACL_SECURITY_INFORMATION, nullptr, nullptr, acl,
                                              nullptr);
    if (status != ERROR_SUCCESS)
        return dacl_error(status, "写入事务落地访问权失败：", shown);

    // 重读复核：显式条目数不得少于写入数。系统会另附父目录的继承项，故只比显式部分。
    // 复核不过一律拒绝——落地权没定部就交给重启 API，正是本缺陷的原始形态。
    bool absent = false;
    auto back = read_file_dacl(path, absent);
    if (!back)
        return back.error();
    if (absent)
        return make_error(ErrorCode::PermissionDenied, "写入后无法读回事务落地访问权：" + shown,
                          "materialize");
    std::size_t explicit_count = 0;
    for (const AclEntry &entry : back.value()) {
        if ((entry.flags & kAceFlagInherited) == 0)
            ++explicit_count;
    }
    if (explicit_count < entries.size())
        return make_error(ErrorCode::PermissionDenied,
                          "事务落地访问权复核不符（期望显式条目 " + std::to_string(entries.size()) +
                              "，实得 " + std::to_string(explicit_count) + "）：" + shown,
                          "materialize");
    return {};
}

Result<AclStaging> stage_transaction_dacl(const std::filesystem::path &target,
                                          const std::filesystem::path &baseline,
                                          bool target_is_directory)
{
    const std::string baseline_text = path_to_utf8(baseline);
    std::string source = "install-root";
    bool absent = false;
    auto entries = read_file_dacl(baseline, absent);
    if (!entries)
        return entries.error();
    std::vector<AclEntry> shaped = absent ? std::vector<AclEntry>{} : entries.take();

    // 首次安装没有旧安装根可复制：取它将落到的父目录，那正是人工装在同一位置所得的形状。
    if (absent) {
        source = "parent";
        bool parent_absent = false;
        auto parent = read_file_dacl(baseline.parent_path(), parent_absent);
        if (!parent)
            return parent.error();
        if (parent_absent)
            return make_error(ErrorCode::NotFound,
                              "安装根与其父目录都不存在，无法为换入实体定型：" + baseline_text,
                              "materialize");
        shaped = parent.take();
    }

    const std::size_t total = shaped.size();
    const auto replay = select_replay_entries(shaped, target_is_directory);
    if (replay.empty())
        return make_error(ErrorCode::PermissionDenied,
                          "来源访问权没有可重放的条目（来源 " + source + "，读到 " +
                              std::to_string(total) + " 条）：" + baseline_text,
                          "materialize");

    auto written = write_file_dacl(target, replay);
    if (!written)
        return written.error();

    AclStaging staging;
    staging.audit = transaction_acl_audit(source, replay, shaped);
    return staging;
}

} // namespace relayup::detail
