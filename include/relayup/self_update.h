#pragma once

#include "relayup/provider.h"
#include "relayup/result.h"
#include "relayup/verifier.h"

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

struct UpdaterRelease {
    std::string version;
    std::int64_t build = 0;
    Artifact artifact;
    std::string manifest_signature;
    // 清单声明的签名密钥 id（可选）。
    std::string key_id;
    std::filesystem::path source_dir;
};

// 更新器清单 version 串的形状边界：^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$。
// 首字符限字母数字，排除 "."/".." 与以 '-' 开头的参数样式。它只用于日志与
// --current-updater-version 上报；落盘路径由 build 数值决定，不吃这个串。
bool is_safe_updater_version(std::string_view version);

// 更新器自更新：
//   旧更新器：校验新更新器 -> 落到 work/relayup-<build>/ -> 启动新更新器 -> 等 ack -> 退出
//   新更新器：先写 ack，再等旧更新器释放锁，然后继续执行同一个 journal
//
// 失败保护：
//   - 旧更新器等不到 ack 时写 abort 文件并继续用旧逻辑更新主程序；
//   - 新更新器拿到锁后发现 abort 文件，直接退出，避免双重执行；
//   - 新一轮更新器带 --no-self-update，避免自更新循环。
class SelfUpdater {
public:
    SelfUpdater(std::filesystem::path work_root,
                std::shared_ptr<const SignatureVerifier> verifier);

    Result<std::optional<UpdaterRelease>> check(const std::filesystem::path &manifest_path,
                                                std::int64_t current_build,
                                                std::stop_token token = {});

    Result<std::filesystem::path> stage(const UpdaterRelease &release,
                                        std::stop_token token = {});

    // 返回 true 表示新更新器已就绪，调用方应立刻退出。
    // 返回 false 表示交接失败，调用方继续用当前更新器执行。
    Result<bool> handoff(const std::filesystem::path &staged_exe,
                         const std::filesystem::path &journal_path,
                         const std::filesystem::path &install_root,
                         const std::filesystem::path &lock_dir, std::uint64_t parent_pid,
                         std::chrono::milliseconds ack_timeout,
                         const std::vector<std::string> &manifest_public_keys = {},
                         const std::vector<std::string> &trusted_policy_args = {});

private:
    std::filesystem::path work_root_;
    std::shared_ptr<const SignatureVerifier> verifier_;
};

} // namespace relayup
