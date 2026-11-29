#pragma once

#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace relayup {

// 稳定 bootstrapper 的运行参数。
// bootstrapper 位于安装目录之外、自身不参与自更新，只负责：
//   等主程序退出 → 可选升级 worker → 拉起并监督 worker
//   → worker 失败/超时时在进程内用 apply_journal 兜底恢复。
struct BootstrapOptions {
    std::filesystem::path work_root;
    std::filesystem::path journal_path;
    std::filesystem::path install_root; // 可为空；作为 apply 的受信安装目录
    std::filesystem::path worker_exe;   // 可替换的 relayup_app
    // 为空时使用 work_root/apply.lock 与 work_root/supervisor.lock。
    std::filesystem::path lock_path;
    std::filesystem::path supervisor_lock;

    // journal 签名绑定复核与 worker 自更新验签使用的公钥。
    std::string manifest_public_key;
    // 轮换期间的多公钥（"id=base64" 或 "base64"）；与 manifest_public_key 合并使用。
    std::vector<std::string> manifest_public_keys;
    // 主程序 PID；设置后先等它退出再开始 apply。
    std::optional<std::uint64_t> wait_pid;

    // 可选：bootstrapper 负责把 worker 升级到该清单声明的版本。
    std::filesystem::path updater_manifest;
    std::string updater_version;
    int updater_build = 0;

    std::chrono::milliseconds wait_timeout{60000};
    // 单次 bootstrapper 运行的 apply 总预算，包含重试与健康检查。
    std::chrono::milliseconds apply_timeout{300000};
    int max_attempts = 2;

    // 与 apply_journal 的强制策略保持一致；journal 自身声明的策略仍会生效。
    bool require_platform_signature = false;
    bool require_notarization = false;
    bool require_signing_identity = false;
    bool enforce_helper_boundary = false;
};

// 返回成功表示 journal 已进入 committed / rolled_back 终态。
Result<void> run_bootstrap(const BootstrapOptions &options);

} // namespace relayup
