#pragma once

// 事务落地文件访问权放置的内部声明。纯判定部分（哪些来源 ACE 该显式重放到新载体、审计串）
// 与平台无关，单测可在任意平台穷举；WinAPI 读写只在 _WIN32 下实现。
// 设计、根因链与判据见 docs/win-transaction-file-acl.md（§1 根因、§3-E 方案、§5 判据）。

#include "relayup/result.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// windows.h 必须在命名空间之外包含（与 spawn_token_internal.h 同形）：放进来会让 SDK 类型
// 全部落进 relayup::detail，包含方的全局 HANDLE / MoveFileExW 随即变成未声明。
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

// 来源 DACL 里一条 ACE 的平台无关投影：只保留重放所需字段，不携带 owner/SACL/完整性标签。
// sid 用文本形式，纯函数与单测因此不需要任何 Windows 类型。
struct AclEntry {
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
    std::uint32_t access_mask = 0;
    std::string sid;
};

// ACE 类型与标志位（数值取自 Win32 头，纯数值故可在任意平台断言）。
inline constexpr std::uint8_t kAceTypeAllowed = 0x00;
inline constexpr std::uint8_t kAceTypeDenied = 0x01;
inline constexpr std::uint8_t kAceFlagObjectInherit = 0x01;
inline constexpr std::uint8_t kAceFlagContainerInherit = 0x02;
inline constexpr std::uint8_t kAceFlagInherited = 0x10;
// 审计用的已知形状：BUILTIN\Users 与 icacls 对目录的 RX（0x1200a9＝READ_CONTROL|SYNCHRONIZE|
// LIST|READ_EA|TRAVERSE|READ_ATTRIBUTES）。仅用于打诊断位，不充当"能否启动"的契约——
// 判据 2 二分轮实测 0x200a9 仍 ERROR_ACCESS_DENIED，掩码到位≠可重启。
inline constexpr const char *kUsersGroupSid = "S-1-5-32-545";
inline constexpr std::size_t kMaxReplayEntries = 64;

// 只重放允许/拒绝两类，且**连继承项一起**按显式身份重放（2026-12-05 真机探针后修订，见 §4 第 1 点）：
// 写入是整份 DACL 替换，而换入用同卷 rename 不重算继承，所以凡未重放的项都等于被删——
// 若只抄显式项，纯继承形状的载体（真机实测 `C:\Program Files\Git`、临时安装根均 explicit=0）
// 会连 SYSTEM/Administrators 一起丢掉；安装根的"有效形状"就是它当前那份含继承项的列表。
// 继承项落地时剥掉 INHERITED_ACE（成为显式项），OI/CI 仍按目标类型保留。
// 对象型 ACE（带 ObjectType/InheritedObjectType 负载）与审计型的掩码、SID 偏移都不同，猜不得。
constexpr bool acl_entry_replayable(const AclEntry &entry) noexcept
{
    return (entry.type == kAceTypeAllowed || entry.type == kAceTypeDenied) && !entry.sid.empty();
}

// 新载体上这些项以显式身份写入，OS 自己重算继承标记，故剥掉 INHERITED_ACE。
// 目标是文件时继承位全部无效（icacls 对文件带 (OI)(CI) 会整条丢弃），必须清零。
constexpr std::uint8_t
acl_entry_explicit_flags(std::uint8_t flags, bool target_is_directory) noexcept
{
    if (!target_is_directory)
        return 0;
    return static_cast<std::uint8_t>(flags & ~kAceFlagInherited);
}

// 写入后的等价判据：剥继承位之后四元组全同的两条项，系统只会留下一条。
inline bool acl_entry_same(const AclEntry &left, const AclEntry &right) noexcept
{
    return left.type == right.type && left.flags == right.flags &&
           left.access_mask == right.access_mask && left.sid == right.sid;
}

// 挑选重放集合：保持来源顺序（deny 次序敏感），剥继承位，跳过不可重放项，合并重复项，截断到上限。
// 重复项必须去重：第二次更新时来源安装根的 DACL 已含"显式项 + 父目录传播的同形项"（真机 2026-12-05
// 判据 A 实测 4 显式 + 3 继承，且那 3 条与暂存父目录的传播项同形），整份抄写会得到带重复的 7 条，
// 而 SetNamedSecurityInfoW 只落 4 条显式，write_file_dacl 的显式条目数复核于是永不成立——
// 同一安装根的第二次更新会被自己的复核 fail closed，落地权本身却是对的。
inline std::vector<AclEntry> select_replay_entries(std::span<const AclEntry> source,
                                                  bool target_is_directory)
{
    std::vector<AclEntry> replay;
    replay.reserve(source.size() < kMaxReplayEntries ? source.size() : kMaxReplayEntries);
    for (const AclEntry &entry : source) {
        if (replay.size() >= kMaxReplayEntries)
            break;
        if (!acl_entry_replayable(entry))
            continue;
        AclEntry staged = entry;
        staged.flags = acl_entry_explicit_flags(entry.flags, target_is_directory);
        if (std::any_of(replay.begin(), replay.end(),
                        [&staged](const AclEntry &kept) { return acl_entry_same(kept, staged); }))
            continue;
        replay.push_back(staged);
    }
    return replay;
}

// 按顺序取首条命中 Users 的允许项掩码；首条命中是拒绝项则视为"未授予"。
// 这是 DACL 形状观测，不是启动可行性判定（见上方 kUsersGroupSid 注释）。
inline std::optional<std::uint32_t> users_allow_mask(std::span<const AclEntry> entries)
{
    for (const AclEntry &entry : entries) {
        if (entry.sid != kUsersGroupSid)
            continue;
        if (entry.type == kAceTypeDenied)
            return std::nullopt;
        return entry.access_mask;
    }
    return std::nullopt;
}

inline std::string access_mask_label(std::optional<std::uint32_t> mask)
{
    if (!mask)
        return "absent";
    constexpr char digits[] = "0123456789abcdef";
    std::string text = "0x";
    for (int shift = 28; shift >= 0; shift -= 4)
        text.push_back(digits[(*mask >> static_cast<unsigned>(shift)) & 0xFu]);
    return text;
}

// relayup.log 审计串（transaction acl staged: 之后的部分）。缺这行等于该分支未被验证，
// 故失败态也必须成行——格式与姊妹文档 §3.5/§3.6 的重启审计行同规则。
// `inherit=` 是来源里的继承项数：它把"这份显式集是从部署期策略抄来的"与"从祖先冻下来的"
// 两种形状显式分开（真机两种都存在，见 §4 第 1 点），不得混同计数。
inline std::string transaction_acl_audit(std::string_view source, std::span<const AclEntry> replay,
                                         std::span<const AclEntry> origin)
{
    std::size_t inherited = 0;
    for (const AclEntry &entry : origin) {
        if ((entry.flags & kAceFlagInherited) != 0)
            ++inherited;
    }
    std::string text = "source=";
    text += source.empty() ? "unknown" : std::string(source);
    text += " users=";
    text += access_mask_label(users_allow_mask(replay));
    text += " entries=" + std::to_string(replay.size()) + "/" + std::to_string(origin.size());
    text += " inherit=" + std::to_string(inherited);
    return text;
}

#ifdef _WIN32
// 数值常量与 SDK 定义逐位对齐：单测在 mac 上断言的是这些数字，真机走的是 SDK 名字，
// 两侧一旦漂移必须编译期失败，不能留到真机才看出重放集合选错。
static_assert(kAceTypeAllowed == ACCESS_ALLOWED_ACE_TYPE);
static_assert(kAceTypeDenied == ACCESS_DENIED_ACE_TYPE);
static_assert(kAceFlagObjectInherit == OBJECT_INHERIT_ACE);
static_assert(kAceFlagContainerInherit == CONTAINER_INHERIT_ACE);
static_assert(kAceFlagInherited == INHERITED_ACE);

struct AclStaging {
    std::string audit;
};

// 把"来源应然的访问权"显式落到 helper 自己创建的暂存实体上（新载体在 work_root 下，
// 同卷重命名保留其安全描述符、不按新父重算继承，故必须在换入前落定）。
// baseline 为安装根：存在时以其 DACL 为形状来源（source=install-root），不存在时取其父
// （source=parent）。两者都取不到有效形状即 fail closed，不留给重启 API 抛 ERROR_ACCESS_DENIED。
// target_is_directory 决定继承位是否保留（file 模式的目标是文件，继承位必须清零）。
Result<AclStaging> stage_transaction_dacl(const std::filesystem::path &target,
                                          const std::filesystem::path &baseline,
                                          bool target_is_directory);

// 单条 DACL 读取：仅取文件对象的 DACL_SECURITY_INFORMATION。来源不存在返回空集合而非错误
// （调用方据此回落父目录）；读到但不可解析才报错。
Result<std::vector<AclEntry>> read_file_dacl(const std::filesystem::path &path, bool &absent);

// 写显式 DACL 并重读复核（条目数不得少于写入数，否则按 fail closed 处理）。
Result<void> write_file_dacl(const std::filesystem::path &path, std::span<const AclEntry> entries);

#endif

} // namespace relayup::detail
