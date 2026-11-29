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

struct ApplyOptions {
    std::chrono::milliseconds health_timeout{30000};
    std::chrono::milliseconds poll_interval{100};
    // 非空时要求 journal.install_root 必须与之一致，防止被篡改的 journal
    // 把更新写到任意目录。调用方从可信配置传入。
    std::filesystem::path expected_install_root;
    // 保留的旧版本备份数量：默认 1；<0 全部保留；0 全部删除。
    int keep_backups = 1;
    // 强制平台签名校验（与 journal 中的声明取或），在换目录后、重启前执行。
    bool require_platform_signature = false;
    bool require_notarization = false;
    // 强制新包签名身份与备份中的旧版本一致。
    bool require_signing_identity = false;
    // journal 绑定的签名清单公钥（base64）。journal 含绑定时必须提供，
    // 由更新器重新验签并核对版本/build/产物哈希。
    std::string manifest_public_key;
    // 多公钥轮换：每项为 "id=base64" 或 "base64"（"!" 前缀表示已吊销）。
    // 与 manifest_public_key 合并使用；journal.manifest_key_id 非空时只接受该 id。
    std::vector<std::string> manifest_public_keys;
    // 特权助手/XPC 模式：要求 install_root 与 expected_install_root 一致，
    // 且 relaunch_exe / health_file 不越出安装目录。由 --xpc-helper 开启。
    bool enforce_helper_boundary = false;
    // 特权服务以 root 运行时，用这组 uid/gid 重启应用；为空表示沿用当前身份。
    std::optional<std::uint32_t> relaunch_uid;
    std::optional<std::uint32_t> relaunch_gid;
    // 仅 Windows：借用的桌面用户主令牌（HANDLE），用于降权重启应用。
    void *relaunch_token = nullptr;
};

// 更新器侧执行：校验 payload → 备份旧目录 → 原子换目录 → 启动新程序
// → 等待 health_file → 提交；失败则回滚并重启旧程序。
//
// 前置条件：主程序已经退出；install_root 与 staging_root 在同一文件系统。
Result<void> apply_journal(Journal journal, const std::filesystem::path &journal_path,
                           const ApplyOptions &options = {});

} // namespace relayup
