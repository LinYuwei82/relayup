#pragma once

#include "relayup/journal.h"
#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace relayup {

// 唯一可信安装策略。更新器与 bootstrap 原样转发；特权助手只从 root/
// Administrator 所有的 HelperConfig 构造，不从请求接受任何执行路径。
struct ApplyPolicy {
    std::string product;
    std::filesystem::path install_root;
    std::filesystem::path work_root;
    std::filesystem::path staging_root;
    std::filesystem::path payload_path;
    std::optional<std::filesystem::path> transaction_root;

    // 必须为 install_root 内的安全相对路径。
    std::string relaunch_exe;
    std::vector<std::string> relaunch_args;
    // 宿主声明"安装根内这些相对路径是数据，换入后必须仍是换入前的那份"。
    // 与 relaunch_exe 复用同一条相对路径校验，另加 reparse point 拒绝。
    // 搬运以 journal 里的登记集为准（journal 是崩溃恢复的唯一权威）：
    // 这里只是入口声明与校验，tree 模式专用，file 模式带非空清单会被拒。
    std::vector<std::string> preserved_paths;

    std::string manifest_public_key;
    std::vector<std::string> manifest_public_keys;
    bool require_platform_signature = false;
    bool require_notarization = false;
    // macOS：公证 CDHash 清单路径（root 安装，来自公证 Accepted 的发布产物）。
    std::filesystem::path notarized_cdhashes;
    bool require_signing_identity = false;
    // 降级模式：平台签名未签名/不受信时只记录不拒绝；默认 false 保持严格。
    bool allow_untrusted_platform_signature = false;
    bool enforce_helper_boundary = false;
    // Windows：助手服务账户 SID。提权助手做边界校验时把它视为可信写入者，
    // 这样标准安装（按设计给服务账户授写权限）在 UAC 一次性提权路径下也能
    // 通过。为空时只信任 Administrators/SYSTEM/TrustedInstaller。
    std::string service_account_sid;

    int keep_backups = 1;
    std::chrono::milliseconds health_timeout{30000};
    std::chrono::milliseconds poll_interval{50};
    std::uint64_t max_payload_bytes = 8ULL * 1024 * 1024 * 1024;
    std::uint64_t max_payload_files = 100000;

    std::optional<std::uint32_t> relaunch_uid;
    std::optional<std::uint32_t> relaunch_gid;
    void *relaunch_token = nullptr;
};

std::filesystem::path transaction_root_for(const ApplyPolicy &policy,
                                           std::string_view update_id);
Result<void> validate_apply_policy(const ApplyPolicy &policy);

// 执行或继续同一个 v2 事务。外部 handoff journal 与安装卷内事务 journal
// 互为镜像，恢复时使用 revision 较新的实体。
Result<void> apply_journal(Journal journal, const std::filesystem::path &journal_path,
                           const ApplyPolicy &policy);

// 扫描安装目录旁的本产品事务，继续所有尚未进入终态的事务。
Result<void> recover_pending_transactions(const ApplyPolicy &policy);

} // namespace relayup
