#pragma once

#include "relayup/journal.h"
#include "relayup/provider.h"
#include "relayup/result.h"
#include "relayup/verifier.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

struct UpdateOptions {
    std::string product;
    std::filesystem::path work_root;   // staging / journal / lock
    // 防降级状态文件；为空时使用 work_root/update-state.json。
    // work_root 与 state_file 都为空时 check() 返回 Internal，不会静默关闭防降级。
    std::filesystem::path state_file;
    std::filesystem::path install_root;
    std::filesystem::path updater_exe;
    // 可选：稳定 bootstrapper。设置后 apply_and_relaunch 拉起它，
    // 由 bootstrapper 监督 updater_exe 并在失败时兜底 apply。
    // bootstrapper 应位于安装目录之外且自身不参与自更新。
    std::filesystem::path bootstrap_exe;
    std::string relaunch_exe;          // install_root 内的安全相对路径
    std::vector<std::string> relaunch_args;
    // 安装根内需跨换入保留的相对路径，随 stage 写进 journal 并由更新器搬运。
    // 空清单＝现有行为；file 模式带非空清单会在 stage 被拒（见 ApplyPolicy 注释）。
    std::vector<std::string> preserved_paths;
    std::chrono::milliseconds health_timeout{30000};
    int keep_backups = 1;
    std::uint64_t max_payload_bytes = 8ULL * 1024 * 1024 * 1024;
    std::uint64_t max_payload_files = 100000;

    // 渠道过滤：非空时只接受同渠道或未声明渠道的清单。
    std::string channel;
    // 灰度分桶用的设备标识；为空时自动生成并持久化到 work_root/device-id。
    std::string device_id;

    // 平台签名：写入 journal，更新器在替换安装目录后校验 relaunch_exe。
    bool require_platform_signature = false;
    bool require_notarization = false;
    // 要求新包签名身份与当前安装一致（macOS Identifier/Team，Windows 证书指纹）。
    bool require_signing_identity = false;
    // 降级模式：平台签名未签名/不受信时只记录不拒绝；默认 false 保持严格。
    bool allow_untrusted_platform_signature = false;

    // 用于更新器复核 journal 绑定的清单公钥（base64，32 字节）。
    // 必须与创建 verifier 的公钥一致；非空时把 check() 验过的签名清单写进 journal，
    // 并让更新器带上 --public-key；更新器缺少公钥或验签失败会拒绝执行。
    std::string manifest_public_key;
    // 多公钥轮换：每项为 "id=base64" 或 "base64"（"!" 前缀表示已吊销）。
    // 非空时同样启用 journal 绑定，并把每一项传给更新器。
    // manifest_public_key 仍可继续使用，会作为额外的一项参与复核。
    std::vector<std::string> manifest_public_keys;

    // 可选：更新器自更新清单。主程序只负责传路径，是否更新由更新器决定。
    std::filesystem::path updater_manifest;
    std::string updater_version;
    std::int64_t updater_build = 0;
};

// 是否配置了用于 journal 绑定的可信公钥（单 key 或多 key）。
bool has_manifest_keys(const UpdateOptions &options);

struct CheckResult {
    bool available = false;
    UpdateInfo info;
    // available=false 时的可读原因（渠道/灰度/跳过/平台不满足/线上版本低于本地）；
    // 已是最新（本地与线上相等）时为空。
    std::string unavailable_reason;
};

struct StagedUpdate {
    UpdateInfo info;
    std::filesystem::path staging_root;
    std::filesystem::path payload;
    Journal journal;
    std::filesystem::path journal_path;
};

struct ApplyReceipt {
    // 配置 bootstrap_exe 时返回 bootstrapper 的 PID，否则为更新器 PID。
    std::uint64_t updater_pid = 0;
    std::filesystem::path journal_path;
};

// 主程序侧逻辑状态。同步 API 下这些状态是运行时强制校验的，
// 不再只是文档约定；具体转换见 docs/state-machine.md。
enum class UpdateState {
    Idle,
    Checking,
    UpToDate,
    Available,
    Staging,
    Verifying,
    Staged,
    HandingOff,
    Exited,
    Failed,
    Cancelled,
    Closed,
};

const char *to_string(UpdateState state);

bool is_newer_version(std::string_view candidate_version, std::int64_t candidate_build,
                      std::string_view current_version, std::int64_t current_build);

namespace detail {

// 灰度分桶纯函数：sha256("<device_id>|<version>|<build>") 前 8 位 hex 解析成 u32 再 % 100。
// 生产路径只经由 check() 的灰度门槛调用；单独导出是为了让测试读取 relayup-rs 维护的
// 共享向量逐条比对，锁死两端分桶算法一致。不承诺 ABI 稳定。
int rollout_bucket(std::string_view device_id, std::string_view version, std::int64_t build);

} // namespace detail

class UpdateManager {
public:
    UpdateManager(UpdateOptions options, std::unique_ptr<UpdateProvider> provider,
                  std::shared_ptr<const SignatureVerifier> verifier);
    ~UpdateManager();

    UpdateManager(const UpdateManager &) = delete;
    UpdateManager &operator=(const UpdateManager &) = delete;

    UpdateState state() const;

    Result<CheckResult> check(std::string_view current_version, std::int64_t current_build,
                              std::stop_token token = {});

    // 跳过指定 build：跨进程持久化，之后 check() 遇到同一 build 返回 UpToDate；
    // 更高 build 仍然可见。防降级基线不受影响。
    Result<void> skip(std::int64_t build, std::string_view version = {});

    Result<StagedUpdate> download_and_stage(const UpdateInfo &info,
                                            std::stop_token token = {},
                                            const ProgressCallback &progress = {});

    // 终止式：成功返回代表更新器已拉起，调用方必须立刻退出进程。
    Result<ApplyReceipt> apply_and_relaunch(const StagedUpdate &staged);

    // 幂等；析构函数会兜底调用。
    void shutdown() noexcept;

private:
    Result<void> begin(UpdateState next, std::initializer_list<UpdateState> allowed,
                       std::string_view stage);
    void finish(UpdateState next) noexcept;

    // 文件级增量：复制旧安装目录、替换/删除文件（支持二进制补丁）并校验目标目录树哈希。
    Result<std::filesystem::path> stage_delta(const UpdateInfo &info, const DeltaInfo &delta,
                                              const std::filesystem::path &staging_root,
                                              const ProgressCallback &progress,
                                              std::stop_token token);

    UpdateOptions options_;
    std::unique_ptr<UpdateProvider> provider_;
    std::shared_ptr<const SignatureVerifier> verifier_;
    std::atomic_bool shutting_down_{false};
    mutable std::mutex state_mutex_;
    UpdateState state_ = UpdateState::Idle;
    // check() 传入的当前 build，增量更新用它判断 base_build 是否匹配。
    std::int64_t current_build_ = 0;
    // check() 传入的当前版本，写入 journal 的 from_version 供回滚排障。
    std::string current_version_;
    // 最近一次验签通过的清单，用于写 journal 签名绑定。
    std::string manifest_raw_;
    std::string manifest_signature_;
    std::string manifest_key_id_;
    std::string checked_version_;
    std::int64_t checked_build_ = 0;
    bool have_manifest_binding_ = false;
};

} // namespace relayup
