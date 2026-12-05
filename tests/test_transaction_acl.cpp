// 事务落地文件访问权重放的纯判定测试（docs/win-transaction-file-acl.md §5「单测」）。
// 只断言平台无关的选取/整形/审计逻辑；真实 DACL 读写与换入后的启动位由 Windows 真机剧本取证。
#include "test_support.h"

#include "transaction_acl_internal.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace relayup_tests {
namespace {

using relayup::detail::AclEntry;
using relayup::detail::kAceFlagContainerInherit;
using relayup::detail::kAceFlagInherited;
using relayup::detail::kAceFlagObjectInherit;
using relayup::detail::kAceTypeAllowed;
using relayup::detail::kAceTypeDenied;
using relayup::detail::kMaxReplayEntries;
using relayup::detail::kUsersGroupSid;
using relayup::detail::access_mask_label;
using relayup::detail::select_replay_entries;
using relayup::detail::transaction_acl_audit;
using relayup::detail::users_allow_mask;

AclEntry ace(std::uint8_t type, std::uint8_t flags, std::uint32_t mask, std::string sid)
{
    AclEntry entry;
    entry.type = type;
    entry.flags = flags;
    entry.access_mask = mask;
    entry.sid = std::move(sid);
    return entry;
}

// 真机 install-acl.txt 的形状（helper 部署）：deny 在前、SYSTEM 显式、Users 为部署期显式授予
// （无 (I) 标记），另有一条从父目录继承下来的项。继承项同样要重放——见 check_inherited_entries_replayed。
std::vector<AclEntry> install_root_shape()
{
    return {
        ace(kAceTypeDenied, kAceFlagObjectInherit | kAceFlagContainerInherit, 0x2u, "S-1-5-32-546"),
        ace(kAceTypeAllowed, kAceFlagContainerInherit, 0x1f01ffu, "S-1-5-18"),
        ace(kAceTypeAllowed, kAceFlagObjectInherit | kAceFlagContainerInherit, 0x1200a9u,
            kUsersGroupSid),
        ace(kAceTypeAllowed,
            kAceFlagObjectInherit | kAceFlagContainerInherit | kAceFlagInherited, 0x1f01ffu,
            "S-1-5-32-544"),
    };
}

// 真机 icacls 实测的另一支（2026-12-05 探针）：C:\Program Files\Git 与临时安装根全是纯继承，
// explicit=0；换入若只抄显式项就会把这份 DACL 清空，故该支必须整份重放。
std::vector<AclEntry> inherited_only_shape()
{
    return {
        ace(kAceTypeAllowed,
            kAceFlagObjectInherit | kAceFlagContainerInherit | kAceFlagInherited, 0x1f01ffu,
            "S-1-5-18"),
        ace(kAceTypeAllowed,
            kAceFlagObjectInherit | kAceFlagContainerInherit | kAceFlagInherited, 0x1200a9u,
            kUsersGroupSid),
    };
}

void check_inherited_entries_replayed_as_explicit()
{
    const std::vector<AclEntry> source = install_root_shape();
    const auto replay = select_replay_entries(source, true);
    // 写入是整份 DACL 替换 + 同卷 rename 不重算继承，故未重放的项等于被删除：继承项必须一起抄，
    // 只剥 INHERITED_ACE（它们在新位置是显式项），OI/CI 保留。
    CHECK(replay.size() == 4);
    CHECK(replay[0].type == kAceTypeDenied);
    CHECK(replay[1].sid == "S-1-5-18");
    CHECK(replay[2].sid == std::string(kUsersGroupSid));
    CHECK(replay[3].sid == "S-1-5-32-544");
    for (const auto &entry : replay)
        CHECK((entry.flags & kAceFlagInherited) == 0);
    // 非继承的 OI/CI 是"应然形状"的一部分，重放时必须保留。
    CHECK((replay[2].flags & (kAceFlagObjectInherit | kAceFlagContainerInherit)) ==
          (kAceFlagObjectInherit | kAceFlagContainerInherit));
    CHECK(replay[2].access_mask == 0x1200a9u);
    // 来源里唯一的继承项同样保留 OI/CI（它在旧位置就是这样向下传的，落地后要能继续传给新子项）。
    CHECK((replay[3].flags & (kAceFlagObjectInherit | kAceFlagContainerInherit)) ==
          (kAceFlagObjectInherit | kAceFlagContainerInherit));
}

void check_file_target_clears_inherit_flags()
{
    const std::vector<AclEntry> source = install_root_shape();
    const auto replay = select_replay_entries(source, false);
    // file 模式换入的是单个可执行文件：继承位在文件上无意义，icacls 会整条丢弃，必须清零。
    CHECK(replay.size() == 4);
    for (const auto &entry : replay) {
        CHECK(entry.flags == 0);
        CHECK(entry.access_mask != 0u);
    }
}

void check_unprojectable_entries_skipped()
{
    std::vector<AclEntry> source;
    source.push_back(ace(kAceTypeAllowed, 0, 0x1200a9u, kUsersGroupSid));
    // 对象型 ACE（0x05/0x06）与系统审计型（0x02/0x03）不投影：掩码与 SID 偏移不同，猜不得。
    source.push_back(ace(0x05, 0, 0x1200a9u, "S-1-5-32-545"));
    source.push_back(ace(0x02, 0, 0x1200a9u, "S-1-5-32-545"));
    // SID 转换失败（读取侧留空）同样不重放。
    source.push_back(ace(kAceTypeAllowed, 0, 0x1200a9u, ""));
    const auto replay = select_replay_entries(source, true);
    CHECK(replay.size() == 1);
    CHECK(replay[0].sid == std::string(kUsersGroupSid));
}

void check_replay_truncated_to_budget()
{
    std::vector<AclEntry> source;
    for (std::size_t index = 0; index < kMaxReplayEntries + 8; ++index)
        source.push_back(ace(kAceTypeAllowed, 0, 0x1200a9u, "S-1-5-21-" + std::to_string(index)));
    const auto replay = select_replay_entries(source, true);
    CHECK(replay.size() == kMaxReplayEntries);
    CHECK(replay.front().sid == "S-1-5-21-0");
    CHECK(replay.back().sid == "S-1-5-21-" + std::to_string(kMaxReplayEntries - 1));
}

void check_users_allow_mask_observation()
{
    const std::vector<AclEntry> root = install_root_shape();
    const auto granted = users_allow_mask(root);
    CHECK(granted.has_value());
    const std::string granted_label = access_mask_label(granted);
    CHECK(granted_label == "0x001200a9");
    CHECK(!users_allow_mask(std::vector<AclEntry>{}).has_value());
    CHECK(!users_allow_mask(std::vector<AclEntry>{ace(kAceTypeAllowed, 0, 0x1200a9u, "S-1-5-19")})
               .has_value());
    // 首条命中是拒绝项＝该 SID 实际拿不到读执行位，按"未授予"记账而非掩码值。
    CHECK(!users_allow_mask(std::vector<AclEntry>{
              ace(kAceTypeDenied, 0, 0x1200a9u, kUsersGroupSid),
              ace(kAceTypeAllowed, 0, 0x1200a9u, kUsersGroupSid)})
               .has_value());

    // 掩码位观测不承担"能否启动"的判据：判据 2 二分轮里 0x200a9（RX 去掉 SYNCHRONIZE）
    // 与 0x1200a9 都是"有 RX 位"，前者仍然 ERROR_ACCESS_DENIED。审计串必须把差异显式出来。
    const std::string narrow_label = access_mask_label(std::optional<std::uint32_t>{0x200a9u});
    CHECK(narrow_label != granted_label);
    CHECK(narrow_label == "0x000200a9");
    const std::string absent_label = access_mask_label(std::nullopt);
    CHECK(absent_label == "absent");
}

void check_inherited_only_source_replays()
{
    // 真机探针事实：C:\Program Files\Git 与临时安装根的 DACL explicit=0、全部继承。
    // 这类来源必须整份重放（否则替换 DACL 会把 SYSTEM/Administrators 一起删掉），
    // 且审计里 users= 有值、inherit= 与 entries 的分母把"纯继承"这一支显式出来。
    const std::vector<AclEntry> source = inherited_only_shape();
    const auto replay = select_replay_entries(source, true);
    CHECK(replay.size() == 2);
    CHECK(replay[1].sid == std::string(kUsersGroupSid));
    const std::string text = transaction_acl_audit("install-root", replay, source);
    const std::string expected = "source=install-root users=0x001200a9 entries=2/2 inherit=2";
    CHECK(text == expected);
    // 掩码为 0 的项（非允许/拒绝类型或 SID 不可读）仍然不进重放集，全空即 fail closed。
    std::vector<AclEntry> unusable;
    unusable.push_back(ace(0x05, kAceFlagInherited, 0x1200a9u, kUsersGroupSid));
    CHECK(select_replay_entries(unusable, true).empty());
    CHECK(transaction_acl_audit("install-root", std::vector<AclEntry>{}, unusable) ==
          "source=install-root users=absent entries=0/1 inherit=1");
}

// 真机 2026-12-05 判据 A 第二轮的现场形状：安装根已被第一次换入定型，DACL 里
// 4 条显式 + 3 条从暂存父目录继承下来的同形项（剥掉继承位后与显式项四元组全同）。
std::vector<AclEntry> second_update_shape()
{
    constexpr std::uint8_t explicit_bits = kAceFlagObjectInherit | kAceFlagContainerInherit;
    constexpr std::uint8_t inherited_bits = explicit_bits | kAceFlagInherited;
    return {
        ace(kAceTypeAllowed, explicit_bits, 0x1200a9u, kUsersGroupSid),
        ace(kAceTypeAllowed, explicit_bits, 0x1301bfu, "S-1-5-21-1"),
        ace(kAceTypeAllowed, explicit_bits, 0x1f01ffu, "S-1-5-18"),
        ace(kAceTypeAllowed, explicit_bits, 0x1f01ffu, "S-1-5-32-544"),
        ace(kAceTypeAllowed, inherited_bits, 0x1f01ffu, "S-1-5-18"),
        ace(kAceTypeAllowed, inherited_bits, 0x1f01ffu, "S-1-5-32-544"),
        ace(kAceTypeAllowed, inherited_bits, 0x1301bfu, "S-1-5-21-1"),
    };
}

void check_duplicate_entries_replay_once()
{
    // 第二次更新是常规路径，不是边角：重复项若照抄，write_file_dacl 的显式条目数复核
    // （explicit_count >= entries.size()）永不成立，同一安装根的每次后续更新都自我 fail closed。
    const std::vector<AclEntry> source = second_update_shape();
    const auto replay = select_replay_entries(source, true);
    CHECK(replay.size() == 4);
    CHECK(replay[0].sid == std::string(kUsersGroupSid));
    CHECK(replay[0].access_mask == 0x1200a9u);
    CHECK(replay[2].sid == "S-1-5-18");
    CHECK(replay[3].sid == "S-1-5-32-544");
    for (const auto &entry : replay)
        CHECK((entry.flags & kAceFlagInherited) == 0);
    // 输出去重后的集合必须两两不同——这正是"能落几条就写几条"的不变量。
    for (std::size_t i = 0; i < replay.size(); ++i) {
        for (std::size_t j = i + 1; j < replay.size(); ++j)
            CHECK(!relayup::detail::acl_entry_same(replay[i], replay[j]));
    }
    // file 模式把继承位全清，同形项因此更容易相撞：Users 的显式项与继承项只剩掩码相同的一条。
    const auto as_file = select_replay_entries(second_update_shape(), false);
    CHECK(as_file.size() == 4);
    std::vector<AclEntry> users_twice;
    users_twice.push_back(ace(kAceTypeAllowed, kAceFlagObjectInherit, 0x1200a9u, kUsersGroupSid));
    users_twice.push_back(
        ace(kAceTypeAllowed, kAceFlagObjectInherit | kAceFlagInherited, 0x1200a9u, kUsersGroupSid));
    CHECK(select_replay_entries(users_twice, false).size() == 1);
    // 掩码或类型不同就不算重复：allow 与 deny 同 SID 同掩码必须都留下（deny 次序敏感）。
    std::vector<AclEntry> paired;
    paired.push_back(ace(kAceTypeDenied, 0, 0x1200a9u, kUsersGroupSid));
    paired.push_back(ace(kAceTypeAllowed, 0, 0x1200a9u, kUsersGroupSid));
    CHECK(select_replay_entries(paired, true).size() == 2);
    // 审计把这一支显式出来：读到 7 条、重放 4 条、来源里 3 条继承。
    CHECK(transaction_acl_audit("install-root", replay, source) ==
          "source=install-root users=0x001200a9 entries=4/7 inherit=3");
}

void check_audit_line()
{
    const std::vector<AclEntry> source = install_root_shape();
    const auto replay = select_replay_entries(source, true);
    const std::string text = transaction_acl_audit("install-root", replay, source);
    const std::string expected =
        "source=install-root users=0x001200a9 entries=4/4 inherit=1";
    CHECK(text == expected);

    // helper 部署形状（install-helper.ps1 用 /inheritance:r 后只写显式项）：inherit=0，
    // 与上一行对照就是判据 0 要在真机日志里区分的两支。
    std::vector<AclEntry> explicit_only;
    explicit_only.push_back(ace(kAceTypeAllowed, kAceFlagContainerInherit, 0x1f01ffu, "S-1-5-18"));
    explicit_only.push_back(
        ace(kAceTypeAllowed, kAceFlagObjectInherit | kAceFlagContainerInherit, 0x1200a9u,
            kUsersGroupSid));
    const auto explicit_replay = select_replay_entries(explicit_only, true);
    CHECK(transaction_acl_audit("install-root", explicit_replay, explicit_only) ==
          "source=install-root users=0x001200a9 entries=2/2 inherit=0");

    // file 模式：条目全显式、继承位清零，Users 仍在掩码里。
    const auto file_replay = select_replay_entries(source, false);
    const std::string file_text = transaction_acl_audit("parent", file_replay, source);
    const std::string file_expected = "source=parent users=0x001200a9 entries=4/4 inherit=1";
    CHECK(file_text == file_expected);

    // 来源无可重放项时 entries=0/0、users=absent：调用方据此 fail closed，不当成成功。
    const std::vector<AclEntry> empty;
    const std::string empty_text = transaction_acl_audit("install-root", empty, empty);
    const std::string empty_expected = "source=install-root users=absent entries=0/0 inherit=0";
    CHECK(empty_text == empty_expected);
}

} // namespace

void test_transaction_acl_replay()
{
    check_inherited_entries_replayed_as_explicit();
    check_file_target_clears_inherit_flags();
    check_unprojectable_entries_skipped();
    check_replay_truncated_to_budget();
    check_users_allow_mask_observation();
    check_inherited_only_source_replays();
    check_duplicate_entries_replay_once();
    check_audit_line();
}

} // namespace relayup_tests
