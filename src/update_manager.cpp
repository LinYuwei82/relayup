#include "relayup/update_manager.h"

#include "relayup/binary_delta.h"
#include "relayup/isolation.h"
#include "relayup/mini_json.h"
#include "relayup/platform_info.h"
#include "relayup/process.h"
#include "relayup/random.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>

namespace relayup {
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

std::uint64_t tree_size_bytes(const std::filesystem::path &root)
{
    std::uint64_t total = 0;
    std::error_code ec;
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_regular_file(ec))
            total += static_cast<std::uint64_t>(it->file_size(ec));
    }
    return total;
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

std::vector<std::string> updater_args(const UpdateOptions &options,
                                      const std::filesystem::path &journal_path)
{
    std::vector<std::string> args = {
        "--apply", journal_path.string(),
        "--wait-pid", std::to_string(current_pid()),
        "--work", options.work_root.string(),
        "--lock", (options.work_root / "apply.lock").string(),
    };
    // 把可信安装目录传给更新器，更新器据此拒绝被篡改的 journal。
    if (!options.install_root.empty()) {
        args.push_back("--install-root");
        args.push_back(options.install_root.string());
    }
    if (!options.updater_manifest.empty()) {
        args.push_back("--updater-manifest");
        args.push_back(options.updater_manifest.string());
        args.push_back("--current-updater-version");
        args.push_back(options.updater_version);
        args.push_back("--current-updater-build");
        args.push_back(std::to_string(options.updater_build));
    }
    // journal 绑定校验用的公钥；公钥不是秘密，可安全通过命令行传递。
    if (!options.manifest_public_key.empty()) {
        args.push_back("--public-key");
        args.push_back(options.manifest_public_key);
    }
    return args;
}

// 防降级状态：记录已见过的最高 build，以及用户主动跳过的 build。
// 文件放在 work_root 下，跨进程保留。
struct DowngradeState {
    int highest_build = 0;
    std::string highest_version;
    int skipped_build = 0;
    std::string skipped_version;
};

std::filesystem::path state_file_path(const UpdateOptions &options)
{
    if (!options.state_file.empty())
        return options.state_file;
    if (!options.work_root.empty())
        return options.work_root / "update-state.json";
    return {};
}

Result<DowngradeState> read_downgrade_state(const std::filesystem::path &path)
{
    // 无法持久化时宁可报错，也不静默关闭防降级。
    if (path.empty())
        return make_error(ErrorCode::Internal,
                          "未配置 work_root/state_file，无法执行防降级检查", "check");

    std::error_code ec;
    if (!std::filesystem::exists(path, ec))
        return DowngradeState{};

    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::PermissionDenied,
                          "无法读取防降级状态：" + path.string(), "check");
    std::ostringstream buffer;
    buffer << input.rdbuf();

    auto parsed = json::parse(buffer.str());
    if (!parsed)
        return make_error(ErrorCode::Internal, "防降级状态文件损坏：" + path.string(), "check");
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::Internal, "防降级状态文件格式非法：" + path.string(),
                          "check");

    DowngradeState state;
    state.highest_build =
        root.find("highest_build") ? static_cast<int>(root.find("highest_build")->as_u64(0)) : 0;
    state.highest_version =
        root.find("highest_version") ? root.find("highest_version")->as_string() : "";
    state.skipped_build =
        root.find("skipped_build") ? static_cast<int>(root.find("skipped_build")->as_u64(0)) : 0;
    state.skipped_version =
        root.find("skipped_version") ? root.find("skipped_version")->as_string() : "";
    return state;
}

Result<void> write_downgrade_state(const std::filesystem::path &path, int build,
                                   std::string_view version, int skipped_build = 0,
                                   std::string_view skipped_version = {})
{
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建防降级状态目录失败：" + ec.message(), "check", false, ec.value());

    json::Value root = json::Value::make_object();
    root.set("highest_build", json::Value::make_number(build));
    root.set("highest_version", json::Value::make_string(std::string(version)));
    if (skipped_build > 0) {
        root.set("skipped_build", json::Value::make_number(skipped_build));
        root.set("skipped_version", json::Value::make_string(std::string(skipped_version)));
    }

    const std::filesystem::path temp = path.string() + ".tmp";
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied,
                              "无法写入防降级状态：" + temp.string(), "check");
        output << json::dump(root, 2);
        if (!output)
            return make_error(ErrorCode::Internal, "写入防降级状态失败：" + temp.string(),
                              "check");
    }

    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temp, path, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "替换防降级状态失败：" + ec.message(), "check",
                          false, ec.value());
    return {};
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

    const std::filesystem::path temp = path.string() + ".tmp";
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

// 同一设备访问同一版本必须落进同一桶；用 sha256(device|version|build) 取前 32 位。
int rollout_bucket(std::string_view device_id, const UpdateInfo &info)
{
    const std::string key =
        std::string(device_id) + "|" + info.version + "|" + std::to_string(info.build);
    const std::string digest = sha256_hex(key);
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(digest.data(), digest.data() + 8, value, 16);
    if (parsed.ec != std::errc{})
        return 0;
    return static_cast<int>(value % 100);
}

// 增量更新的基础：把旧安装目录整棵复制到 payload，拒绝符号链接。
Result<void> copy_tree_no_links(const std::filesystem::path &source,
                                const std::filesystem::path &destination)
{
    std::error_code ec;
    std::filesystem::create_directories(destination, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建增量目标目录失败：" + ec.message(),
                          "delta", false, ec.value());

    for (std::filesystem::recursive_directory_iterator it(source, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_symlink(ec))
            return make_error(ErrorCode::InvalidManifest,
                              "旧安装目录中不允许符号链接：" + it->path().string(), "delta");
        const auto relative = std::filesystem::relative(it->path(), source, ec);
        if (ec)
            return make_error(ErrorCode::Internal, "计算增量相对路径失败", "delta");
        const auto target = destination / relative;
        if (it->is_directory(ec)) {
            std::filesystem::create_directories(target, ec);
            if (ec)
                return make_error(ErrorCode::PermissionDenied,
                                  "创建增量目录失败：" + ec.message(), "delta", false,
                                  ec.value());
        } else if (it->is_regular_file(ec)) {
            if (!target.parent_path().empty())
                std::filesystem::create_directories(target.parent_path(), ec);
            std::filesystem::copy_file(it->path(), target,
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (ec)
                return make_error(ErrorCode::Internal, "复制增量文件失败：" + ec.message(),
                                  "delta", false, ec.value());
        }
    }
    if (ec)
        return make_error(ErrorCode::Internal, "遍历旧安装目录失败：" + ec.message(), "delta",
                          false, ec.value());
    return {};
}

} // namespace

bool is_newer_version(std::string_view candidate_version, int candidate_build,
                      std::string_view current_version, int current_build)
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
const DeltaInfo *select_delta(const Artifact &artifact, int current_build)
{
    for (const auto &delta : artifact.deltas) {
        if (delta.base_build == current_build)
            return &delta;
    }
    return nullptr;
}

Result<CheckResult> UpdateManager::check(std::string_view current_version, int current_build,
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
    have_manifest_binding_ = false;
    if (!provider_ || !verifier_) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::Internal, "provider/verifier 未初始化", "check");
    }

    auto bundle = provider_->fetch_manifest(token);
    if (!bundle) {
        finish(bundle.error().code == ErrorCode::Cancelled ? UpdateState::Cancelled
                                                           : UpdateState::Failed);
        return bundle.error();
    }

    auto verified = verifier_->verify(bundle.value().raw, bundle.value().info.signature);
    if (!verified) {
        finish(UpdateState::Failed);
        return verified.error();
    }

    CheckResult result;
    // 先保存验签通过的原始清单，bundle.take() 之后这些字段就失效了。
    const std::string binding_raw = bundle.value().raw;
    const std::string binding_signature = bundle.value().info.signature;
    result.info = bundle.take().info;
    manifest_raw_ = binding_raw;
    manifest_signature_ = binding_signature;
    checked_version_ = result.info.version;
    checked_build_ = result.info.build;
    have_manifest_binding_ = true;
    result.available = is_newer_version(result.info.version, result.info.build,
                                        current_version, current_build);

    // 防降级：已见最高 build 取“本地状态”和“当前版本”的较大值。
    // 只拒绝“比当前新、但比已见最高旧”的重放；低于等于当前版本仍按 UpToDate 处理。
    const std::filesystem::path state_path = state_file_path(options_);
    auto state = read_downgrade_state(state_path);
    if (!state) {
        finish(UpdateState::Failed);
        return state.error();
    }
    const int highest_seen = std::max(state.value().highest_build, current_build);
    if (result.info.build > current_build && result.info.build < highest_seen) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::DowngradeRejected,
                          "拒绝降级：清单 build " + std::to_string(result.info.build) +
                              " 低于已见最高 build " + std::to_string(highest_seen),
                          "check");
    }

    if (result.info.build > state.value().highest_build) {
        auto saved = write_downgrade_state(state_path, result.info.build, result.info.version,
                                           state.value().skipped_build,
                                           state.value().skipped_version);
        if (!saved) {
            finish(UpdateState::Failed);
            return saved.error();
        }
    } else if (state.value().highest_build < current_build) {
        // 首次运行或状态丢失：用当前版本建立基线，避免之后被回放到旧 build。
        auto saved = write_downgrade_state(state_path, current_build, current_version,
                                           state.value().skipped_build,
                                           state.value().skipped_version);
        if (!saved) {
            finish(UpdateState::Failed);
            return saved.error();
        }
    }

    // 渠道与灰度：只影响“本次是否下发”，签名与防降级已在上方完成。
    const bool channel_allowed = options_.channel.empty() || result.info.channel.empty() ||
                                 result.info.channel == options_.channel;
    if (result.available && !channel_allowed) {
        result.available = false;
        result.unavailable_reason = "该版本不在当前渠道（" + options_.channel + "）";
    }

    if (result.available && result.info.rollout < 100) {
        auto device_id = resolve_device_id(options_);
        if (!device_id) {
            finish(UpdateState::Failed);
            return device_id.error();
        }
        if (rollout_bucket(device_id.value(), result.info) >= result.info.rollout) {
            result.available = false;
            result.unavailable_reason = "未进入本版本的灰度范围";
        }
    }

    // 用户主动跳过的是“这一个 build”；清单出现更高 build 时照常提示。
    if (result.available && state.value().skipped_build > 0 &&
        result.info.build == state.value().skipped_build) {
        result.available = false;
        result.unavailable_reason = "已跳过该版本";
    }

    // 最低系统版本 / 架构过滤：不满足时静默不下发，但给出原因。
    if (result.available) {
        std::string reason;
        if (!platform_supports(result.info, &reason)) {
            result.available = false;
            result.unavailable_reason = reason;
        }
    }

    finish(result.available ? UpdateState::Available : UpdateState::UpToDate);
    return result;
}

Result<void> UpdateManager::skip(int build, std::string_view version)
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

Result<StagedUpdate> UpdateManager::download_and_stage(const UpdateInfo &info,
                                                       std::stop_token token,
                                                       const ProgressCallback &progress)
{
    auto begun = begin(UpdateState::Staging, {UpdateState::Available}, "download");
    if (!begun)
        return begun.error();

    if (token.stop_requested()) {
        finish(UpdateState::Cancelled);
        return make_error(ErrorCode::Cancelled, "已取消", "download");
    }
    if (!provider_ || !verifier_) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::Internal, "provider/verifier 未初始化", "download");
    }

    if (!info.artifact.signature.empty()) {
        auto artifact_verified = verifier_->verify(info.artifact.sha256, info.artifact.signature);
        if (!artifact_verified) {
            finish(UpdateState::Failed);
            return artifact_verified.error();
        }
    }

    std::error_code ec;
    const std::filesystem::path staging_root =
        options_.work_root / ("stage-" + info.version);
    std::filesystem::remove_all(staging_root, ec);
    ec.clear();

    // 增量：只有当前 build 命中某个基线、且旧安装目录存在时才可用。
    const DeltaInfo *delta =
        current_build_ > 0 && std::filesystem::is_directory(options_.install_root, ec)
            ? select_delta(info.artifact, current_build_)
            : nullptr;
    ec.clear();

    Result<std::filesystem::path> staged =
        make_error(ErrorCode::InvalidManifest, "没有可用的产物", "download");
    if (delta) {
        staged = stage_delta(info, *delta, staging_root, progress, token);
    } else if (!info.artifact.url.empty()) {
        staged = provider_->stage_artifact(info.artifact, staging_root, progress, token);
    } else {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::InvalidManifest,
                          "增量基线不匹配，且清单没有提供完整产物", "download");
    }
    if (!staged) {
        finish(staged.error().code == ErrorCode::Cancelled ? UpdateState::Cancelled
                                                           : UpdateState::Failed);
        return staged.error();
    }
    auto verifying = begin(UpdateState::Verifying, {UpdateState::Staging}, "verify");
    if (!verifying)
        return verifying.error();

    if (!std::filesystem::is_directory(staged.value(), ec)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::InvalidManifest,
                          "产物必须是目录；归档请在清单中声明 archive=true", "verify");
    }
    auto tree_hash = sha256_tree(staged.value());
    if (!tree_hash) {
        finish(UpdateState::Failed);
        return tree_hash.error();
    }

    Journal journal;
    journal.product = options_.product;
    journal.install_root = options_.install_root.string();
    journal.staging_root = staging_root.string();
    journal.backup_root =
        (options_.work_root / ("backup-" + info.version)).string();
    journal.from_version = "";
    journal.from_build = 0;
    journal.to_version = info.version;
    journal.to_build = info.build;
    journal.artifact_sha256 = tree_hash.value();
    journal.artifact_size = tree_size_bytes(staged.value());
    journal.archive_sha256 = info.artifact.archive ? info.artifact.sha256 : "";
    journal.archive_size = info.artifact.archive ? info.artifact.size : 0;
    journal.relaunch_exe = options_.relaunch_exe;
    journal.relaunch_args = options_.relaunch_args;
    journal.health_file = options_.health_file;
    journal.require_platform_signature = options_.require_platform_signature;
    journal.require_notarization = options_.require_notarization;
    journal.require_signing_identity = options_.require_signing_identity;
    // 只有配置了公钥、且 info 确实来自最近一次验签的清单时才写绑定。
    if (!options_.manifest_public_key.empty() && have_manifest_binding_ &&
        info.version == checked_version_ && info.build == checked_build_) {
        journal.manifest_raw = manifest_raw_;
        journal.manifest_signature = manifest_signature_;
    }
    journal.state = "prepared";

    const std::filesystem::path journal_path =
        options_.work_root / ("journal-" + info.version + ".json");
    auto written = write_journal(journal, journal_path);
    if (!written) {
        finish(UpdateState::Failed);
        return written.error();
    }

    StagedUpdate update;
    update.info = info;
    update.staging_root = staging_root;
    update.payload = staged.take();
    update.journal = std::move(journal);
    update.journal_path = journal_path;
    finish(UpdateState::Staged);
    return update;
}

Result<std::filesystem::path> UpdateManager::stage_delta(
    const UpdateInfo &info, const DeltaInfo &delta, const std::filesystem::path &staging_root,
    const ProgressCallback &progress, std::stop_token token)
{
    const std::filesystem::path payload = staging_root / "payload";
    std::error_code ec;
    std::filesystem::create_directories(staging_root, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建增量 staging 目录失败：" + ec.message(), "delta", false,
                          ec.value());
    std::filesystem::remove_all(payload, ec);
    ec.clear();

    // 1. 以旧安装目录为基础生成完整的新目录树。
    auto copied = copy_tree_no_links(options_.install_root, payload);
    if (!copied)
        return copied.error();

    // 2. 逐文件下载到独立临时目录，校验后覆盖 payload 中的目标路径。
    const std::filesystem::path download_root = staging_root / "delta-files";
    std::filesystem::remove_all(download_root, ec);
    for (std::size_t index = 0; index < delta.files.size(); ++index) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", "delta");

        const DeltaFile &file = delta.files[index];
        if (!is_safe_artifact_url(file.path))
            return make_error(ErrorCode::InvalidManifest,
                              "delta 文件路径不安全：" + file.path, "delta");

        Artifact file_artifact;
        file_artifact.url = file.url;
        file_artifact.size = file.size;
        file_artifact.sha256 = file.sha256;

        auto staged_file = provider_->stage_artifact(
            file_artifact, download_root / std::to_string(index), progress, token);
        if (!staged_file)
            return staged_file.error();
        if (!std::filesystem::is_regular_file(staged_file.value(), ec))
            return make_error(ErrorCode::InvalidManifest,
                              "delta 文件不是普通文件：" + file.path, "delta");

        const std::filesystem::path target = payload / file.path;
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied,
                              "创建增量文件目录失败：" + ec.message(), "delta", false,
                              ec.value());

        if (file.base_sha256.empty()) {
            std::filesystem::copy_file(staged_file.value(), target,
                                       std::filesystem::copy_options::overwrite_existing, ec);
            if (ec)
                return make_error(ErrorCode::Internal, "写入增量文件失败：" + ec.message(),
                                  "delta", false, ec.value());
            continue;
        }

        // 二进制补丁：旧文件必须与清单声明的基线哈希一致。
        if (!std::filesystem::is_regular_file(target, ec))
            return make_error(ErrorCode::HashMismatch,
                              "增量补丁缺少基线文件：" + file.path, "delta");
        auto base_hash = sha256_file(target);
        if (!base_hash)
            return base_hash.error();
        if (base_hash.value() != file.base_sha256)
            return make_error(ErrorCode::HashMismatch,
                              "增量补丁的基线文件哈希不匹配：" + file.path, "delta");

        const std::filesystem::path patched = download_root / std::to_string(index) / "patched";
        auto applied = apply_binary_patch(target, staged_file.value(), patched);
        if (!applied)
            return applied.error();

        auto result_hash = sha256_file(patched);
        if (!result_hash)
            return result_hash.error();
        if (result_hash.value() != file.result_sha256)
            return make_error(ErrorCode::HashMismatch,
                              "增量补丁结果哈希不匹配：" + file.path, "delta");
        if (file.result_size != 0) {
            const auto actual_size =
                static_cast<std::uint64_t>(std::filesystem::file_size(patched, ec));
            if (ec || actual_size != file.result_size)
                return make_error(ErrorCode::HashMismatch,
                                  "增量补丁结果大小不匹配：" + file.path, "delta");
        }

        std::filesystem::copy_file(patched, target,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec)
            return make_error(ErrorCode::Internal, "写入补丁结果失败：" + ec.message(),
                              "delta", false, ec.value());
        std::filesystem::remove(patched, ec);
        ec.clear();
    }
    std::filesystem::remove_all(download_root, ec);

    // 3. 删除清单声明移除的路径。
    for (const auto &path : delta.deletes) {
        if (!is_safe_artifact_url(path))
            return make_error(ErrorCode::InvalidManifest,
                              "delta 删除路径不安全：" + path, "delta");
        std::filesystem::remove_all(payload / path, ec);
        ec.clear();
    }

    // 4. 结果目录树必须与清单声明的目标哈希一致。
    auto digest = sha256_tree(payload);
    if (!digest)
        return digest.error();
    if (digest.value() != info.artifact.sha256)
        return make_error(ErrorCode::HashMismatch,
                          "增量更新后的目录哈希不匹配（期望 " + info.artifact.sha256 +
                              "，实际 " + digest.value() + "）",
                          "delta");
    return payload;
}

Result<ApplyReceipt> UpdateManager::apply_and_relaunch(const StagedUpdate &staged)
{
    auto begun = begin(UpdateState::HandingOff, {UpdateState::Staged}, "apply");
    if (!begun)
        return begun.error();

    // 提权/沙盒边界：当前进程写不了安装目录时，更新器（子进程）同样写不了。
    // 沙盒应用必须改走 XPC/特权助手；普通应用需要以管理员/root 启动更新器。
    std::error_code privilege_ec;
    if (std::filesystem::exists(options_.install_root, privilege_ec) &&
        !is_directory_writable(options_.install_root)) {
        const auto privilege = classify_install_privilege(options_.install_root);
        finish(UpdateState::Failed);
        if (privilege == InstallPrivilege::BlockedBySandbox) {
            return make_error(ErrorCode::Unsupported,
                              "沙盒应用不能直接写入安装目录，请通过 XPC/特权助手安装："
                                  + options_.install_root.string(),
                              "apply");
        }
        const std::string reason = is_process_elevated()
                                       ? "安装目录不可写（只读或权限不足）："
                                       : "安装目录不可写，请以管理员/root 运行更新器或使用特权助手：";
        return make_error(ErrorCode::PermissionDenied, reason + options_.install_root.string(),
                          "apply");
    }

    if (!std::filesystem::is_regular_file(options_.updater_exe)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound,
                          "更新器不存在：" + options_.updater_exe.string(), "apply");
    }
    if (!std::filesystem::is_regular_file(staged.journal_path)) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::NotFound, "journal 不存在", "apply");
    }

    auto spawned = spawn_detached(options_.updater_exe,
                                  updater_args(options_, staged.journal_path),
                                  options_.work_root);
    if (!spawned) {
        finish(UpdateState::Failed);
        return spawned.error();
    }

    ApplyReceipt receipt;
    receipt.updater_pid = spawned.value();
    receipt.journal_path = staged.journal_path;
    finish(UpdateState::Exited);
    return receipt;
}

} // namespace relayup
