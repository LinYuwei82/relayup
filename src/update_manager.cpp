#include "relayup/path_utf8.h"
#include "relayup/update_manager.h"

#include "update_state.h"

#include "relayup/platform_info.h"
#include "relayup/random.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>

namespace relayup {

using detail::read_downgrade_state;
using detail::state_file_path;
using detail::write_downgrade_state;

bool has_manifest_keys(const UpdateOptions &options)
{
    return !options.manifest_public_key.empty() || !options.manifest_public_keys.empty();
}

namespace detail {

// 同一设备访问同一版本必须落进同一桶；用 sha256(device|version|build) 取前 8 位 hex。
// 放在 detail 并对外声明，测试才能拿 relayup-rs 的共享向量逐条比对。
int rollout_bucket(std::string_view device_id, std::string_view version, std::int64_t build)
{
    const std::string key =
        std::string(device_id) + "|" + std::string(version) + "|" + std::to_string(build);
    const std::string digest = sha256_hex(key);
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(digest.data(), digest.data() + 8, value, 16);
    if (parsed.ec != std::errc{})
        return 0;
    return static_cast<int>(value % 100);
}

} // namespace detail

namespace {

std::vector<int> version_parts(std::string_view version)
{
    std::vector<int> parts;
    std::size_t begin = 0;
    while (begin <= version.size()) {
        const std::size_t end = version.find('.', begin);
        const std::string_view piece =
            version.substr(begin, end == std::string_view::npos ? std::string_view::npos
                                                                : end - begin);
        int value = 0;
        const auto result = std::from_chars(piece.data(), piece.data() + piece.size(), value);
        parts.push_back(result.ec == std::errc{} ? value : 0);
        if (end == std::string_view::npos)
            break;
        begin = end + 1;
    }
    return parts;
}


int compare_versions(std::string_view left, std::string_view right)
{
    auto a = version_parts(left);
    auto b = version_parts(right);
    const std::size_t count = std::max(a.size(), b.size());
    a.resize(count, 0);
    b.resize(count, 0);
    for (std::size_t i = 0; i < count; ++i) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

// 线上清单严格低于本地：版本号更低，或版本号相同但 build 更低。
// 与「相等」分开判断，便于给出可区分的下线原因（撤版场景）。
bool is_older_version(std::string_view candidate_version, std::int64_t candidate_build,
                      std::string_view current_version, std::int64_t current_build)
{
    const int compared = compare_versions(candidate_version, current_version);
    if (compared != 0)
        return compared < 0;
    return candidate_build < current_build;
}

std::string trim_ascii(std::string text)
{
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])))
        ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])))
        --end;
    return text.substr(begin, end - begin);
}

// 灰度分桶需要一个跨进程稳定的设备标识：优先用配置，其次 work_root/device-id，
// 都没有时用系统 CSPRNG 生成并原子写入。
Result<std::string> resolve_device_id(const UpdateOptions &options)
{
    if (!options.device_id.empty())
        return options.device_id;
    if (options.work_root.empty())
        return make_error(ErrorCode::Internal, "未配置 work_root，无法持久化 device id",
                          "check");

    const std::filesystem::path path = options.work_root / "device-id";
    std::ifstream input(path, std::ios::binary);
    if (input) {
        std::ostringstream buffer;
        buffer << input.rdbuf();
        const std::string value = trim_ascii(buffer.str());
        if (!value.empty())
            return value;
    }

    const std::string generated = random_hex(16);
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建 device id 目录失败：" + ec.message(), "check", false, ec.value());

    const std::filesystem::path temp = path_with_suffix(path, ".tmp");
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied,
                              "无法写入 device id：" + temp.string(), "check");
        output << generated << '\n';
        if (!output)
            return make_error(ErrorCode::DiskFull, "写入 device id 失败：" + temp.string(),
                              "check");
    }

    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temp, path, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "保存 device id 失败：" + ec.message(), "check",
                          false, ec.value());
    return generated;
}

struct VerifiedManifest {
    UpdateInfo info;
    std::string raw;
    std::string signature;
    std::string key_id;
};

// 拉取清单并验签；只有验签通过才把 raw/signature 交给调用方做 journal 绑定。
Result<VerifiedManifest> fetch_verified_manifest(UpdateProvider &provider,
                                                 const SignatureVerifier &verifier,
                                                 std::stop_token token)
{
    auto bundle = provider.fetch_manifest(token);
    if (!bundle)
        return bundle.error();
    auto verified = verifier.verify_with_key_id(bundle.value().info.key_id,
                                                bundle.value().raw,
                                                bundle.value().info.signature);
    if (!verified)
        return verified.error();

    VerifiedManifest manifest;
    manifest.raw = bundle.value().raw;
    manifest.signature = bundle.value().info.signature;
    manifest.key_id = verified.take();
    if (manifest.key_id.empty())
        manifest.key_id = bundle.value().info.key_id;
    manifest.info = bundle.take().info;
    return manifest;
}

// 防降级：已见最高 build 取“本地状态”和“当前版本”的较大值。
// 只拒绝“比当前新、但比已见最高旧”的重放；低于等于当前版本仍按 UpToDate 处理。
Result<detail::DowngradeState> record_seen_build(const std::filesystem::path &state_path,
                                                 std::int64_t current_build,
                                                 std::string_view current_version,
                                                 const UpdateInfo &info)
{
    auto state = read_downgrade_state(state_path);
    if (!state)
        return state.error();

    const std::int64_t highest_seen = std::max(state.value().highest_build, current_build);
    if (info.build > current_build && info.build < highest_seen) {
        return make_error(ErrorCode::DowngradeRejected,
                          "拒绝降级：清单 build " + std::to_string(info.build) +
                              " 低于已见最高 build " + std::to_string(highest_seen),
                          "check");
    }

    if (info.build > state.value().highest_build) {
        auto saved = write_downgrade_state(state_path, info.build, info.version,
                                           state.value().skipped_build,
                                           state.value().skipped_version);
        if (!saved)
            return saved.error();
    } else if (state.value().highest_build < current_build) {
        // 首次运行或状态丢失：用当前版本建立基线，避免之后被回放到旧 build。
        auto saved = write_downgrade_state(state_path, current_build, current_version,
                                           state.value().skipped_build,
                                           state.value().skipped_version);
        if (!saved)
            return saved.error();
    }
    return state.take();
}

// 渠道只影响“本次是否下发”，签名与防降级已在调用前完成。
void apply_channel_gate(const UpdateOptions &options, CheckResult &result)
{
    if (!result.available)
        return;
    const bool channel_allowed = options.channel.empty() || result.info.channel.empty() ||
                                 result.info.channel == options.channel;
    if (!channel_allowed) {
        result.available = false;
        result.unavailable_reason = "该版本不在当前渠道（" + options.channel + "）";
    }
}

// 灰度：同一设备访问同一版本必须落进同一桶。
Result<void> apply_rollout_gate(const UpdateOptions &options, CheckResult &result)
{
    if (!result.available || result.info.rollout >= 100)
        return {};

    auto device_id = resolve_device_id(options);
    if (!device_id)
        return device_id.error();
    if (detail::rollout_bucket(device_id.value(), result.info.version, result.info.build) >=
        result.info.rollout) {
        result.available = false;
        result.unavailable_reason = "未进入本版本的灰度范围";
    }
    return {};
}

// 用户主动跳过的是“这一个 build”；清单出现更高 build 时照常提示。
void apply_skip_gate(const detail::DowngradeState &state, CheckResult &result)
{
    if (result.available && state.skipped_build > 0 &&
        result.info.build == state.skipped_build) {
        result.available = false;
        result.unavailable_reason = "已跳过该版本";
    }
}

// 最低系统版本 / 架构过滤：不满足时静默不下发，但给出原因。
void apply_platform_gate(CheckResult &result)
{
    if (!result.available)
        return;
    std::string reason;
    if (!platform_supports(result.info, &reason)) {
        result.available = false;
        result.unavailable_reason = reason;
    }
}

} // namespace

bool is_newer_version(std::string_view candidate_version, std::int64_t candidate_build,
                      std::string_view current_version, std::int64_t current_build)
{
    const int compared = compare_versions(candidate_version, current_version);
    if (compared != 0)
        return compared > 0;
    return candidate_build > current_build;
}

const char *to_string(UpdateState state)
{
    switch (state) {
    case UpdateState::Idle: return "Idle";
    case UpdateState::Checking: return "Checking";
    case UpdateState::UpToDate: return "UpToDate";
    case UpdateState::Available: return "Available";
    case UpdateState::Staging: return "Staging";
    case UpdateState::Verifying: return "Verifying";
    case UpdateState::Staged: return "Staged";
    case UpdateState::HandingOff: return "HandingOff";
    case UpdateState::Exited: return "Exited";
    case UpdateState::Failed: return "Failed";
    case UpdateState::Cancelled: return "Cancelled";
    case UpdateState::Closed: return "Closed";
    }
    return "Unknown";
}

UpdateManager::UpdateManager(UpdateOptions options, std::unique_ptr<UpdateProvider> provider,
                             std::shared_ptr<const SignatureVerifier> verifier)
    : options_(std::move(options)), provider_(std::move(provider)),
      verifier_(std::move(verifier))
{
}

UpdateManager::~UpdateManager()
{
    shutdown();
}

UpdateState UpdateManager::state() const
{
    std::lock_guard<std::mutex> lock(state_mutex_);
    return state_;
}

Result<void> UpdateManager::begin(UpdateState next, std::initializer_list<UpdateState> allowed,
                                  std::string_view stage)
{
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (state_ == UpdateState::Closed ||
        shutting_down_.load(std::memory_order_acquire)) {
        return make_error(ErrorCode::Cancelled, "UpdateManager 已关闭", std::string(stage));
    }

    bool allowed_state = false;
    for (const UpdateState candidate : allowed) {
        if (candidate == state_) {
            allowed_state = true;
            break;
        }
    }
    if (!allowed_state) {
        return make_error(ErrorCode::InvalidState,
                          std::string("当前状态 ") + to_string(state_) + " 不允许执行该操作",
                          std::string(stage));
    }

    state_ = next;
    return {};
}

void UpdateManager::finish(UpdateState next) noexcept
{
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (state_ != UpdateState::Closed)
        state_ = next;
}

void UpdateManager::shutdown() noexcept
{
    // 骨架里没有后台线程；保留这个屏障，接入异步下载时在这里
    // 停止接收新任务 -> request_stop -> join -> 释放资源。
    shutting_down_.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(state_mutex_);
    state_ = UpdateState::Closed;
}

// 多基线：按当前 build 精确选择增量；清单解析阶段已保证 base_build 不重复。
Result<CheckResult> UpdateManager::check(std::string_view current_version, std::int64_t current_build,
                                         std::stop_token token){
    auto begun = begin(UpdateState::Checking,
                       {UpdateState::Idle, UpdateState::UpToDate, UpdateState::Available,
                        UpdateState::Failed, UpdateState::Cancelled},
                       "check");
    if (!begun)
        return begun.error();

    if (token.stop_requested()) {
        finish(UpdateState::Cancelled);
        return make_error(ErrorCode::Cancelled, "已取消", "check");
    }
    current_build_ = current_build;
    current_version_ = std::string(current_version);
    have_manifest_binding_ = false;
    if (!provider_ || !verifier_) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::Internal, "provider/verifier 未初始化", "check");
    }

    auto manifest = fetch_verified_manifest(*provider_, *verifier_, token);
    if (!manifest) {
        finish(manifest.error().code == ErrorCode::Cancelled ? UpdateState::Cancelled
                                                             : UpdateState::Failed);
        return manifest.error();
    }

    CheckResult result;
    // 先保存验签通过的原始清单，字段随后会移交给 result/绑定状态。
    manifest_raw_ = std::move(manifest.value().raw);
    manifest_signature_ = std::move(manifest.value().signature);
    manifest_key_id_ = std::move(manifest.value().key_id);
    result.info = std::move(manifest.value().info);
    checked_version_ = result.info.version;
    checked_build_ = result.info.build;
    have_manifest_binding_ = true;
    result.available = is_newer_version(result.info.version, result.info.build,
                                        current_version, current_build);

    // 撤版语义：客户端永不降级。线上清单低于本地时与「已是最新」区分开，
    // 给出独立原因，供日志与界面展示；相等时保持原因为空（即已是最新）。
    if (!result.available &&
        is_older_version(result.info.version, result.info.build, current_version,
                         current_build)) {
        result.unavailable_reason =
            "线上版本低于本地（线上 " + result.info.version + " build " +
            std::to_string(result.info.build) + " < 本地 " + std::string(current_version) +
            " build " + std::to_string(current_build) + "），客户端不降级；" +
            "如需撤版请发布更高 build 的版本";
    }

    const std::filesystem::path state_path = state_file_path(options_);
    auto state = record_seen_build(state_path, current_build, current_version, result.info);
    if (!state) {
        finish(UpdateState::Failed);
        return state.error();
    }

    apply_channel_gate(options_, result);
    auto rollout = apply_rollout_gate(options_, result);
    if (!rollout) {
        finish(UpdateState::Failed);
        return rollout.error();
    }
    apply_skip_gate(state.value(), result);
    apply_platform_gate(result);

    finish(result.available ? UpdateState::Available : UpdateState::UpToDate);
    return result;
}

Result<void> UpdateManager::skip(std::int64_t build, std::string_view version)
{
    auto begun = begin(UpdateState::UpToDate,
                       {UpdateState::Idle, UpdateState::UpToDate, UpdateState::Available,
                        UpdateState::Failed, UpdateState::Cancelled},
                       "skip");
    if (!begun)
        return begun.error();

    if (build <= 0) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::InvalidManifest, "跳过版本 build 必须为正整数", "skip");
    }

    const std::filesystem::path state_path = state_file_path(options_);
    auto state = read_downgrade_state(state_path);
    if (!state) {
        finish(UpdateState::Failed);
        return state.error();
    }

    auto saved = write_downgrade_state(state_path, state.value().highest_build,
                                       state.value().highest_version, build, version);
    if (!saved) {
        finish(UpdateState::Failed);
        return saved.error();
    }

    finish(UpdateState::UpToDate);
    return {};
}


} // namespace relayup
