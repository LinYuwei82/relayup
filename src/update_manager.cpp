#include "relayup/update_manager.h"

#include "relayup/process.h"

#include <algorithm>
#include <charconv>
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
    if (!options.updater_manifest.empty()) {
        args.push_back("--updater-manifest");
        args.push_back(options.updater_manifest.string());
        args.push_back("--current-updater-version");
        args.push_back(options.updater_version);
        args.push_back("--current-updater-build");
        args.push_back(std::to_string(options.updater_build));
    }
    return args;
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

void UpdateManager::shutdown() noexcept
{
    // 骨架里没有后台线程；保留这个屏障，接入异步下载时在这里
    // 停止接收新任务 -> request_stop -> join -> 释放资源。
    shutting_down_.store(true, std::memory_order_release);
}

Result<CheckResult> UpdateManager::check(std::string_view current_version, int current_build,
                                         std::stop_token token)
{
    if (shutting_down_.load(std::memory_order_acquire))
        return make_error(ErrorCode::Cancelled, "UpdateManager 已关闭", "check");
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "check");
    if (!provider_ || !verifier_)
        return make_error(ErrorCode::Internal, "provider/verifier 未初始化", "check");

    auto bundle = provider_->fetch_manifest(token);
    if (!bundle)
        return bundle.error();

    auto verified = verifier_->verify(bundle.value().raw, bundle.value().info.signature);
    if (!verified)
        return verified.error();

    CheckResult result;
    result.info = bundle.take().info;
    result.available = is_newer_version(result.info.version, result.info.build,
                                        current_version, current_build);
    return result;
}

Result<StagedUpdate> UpdateManager::download_and_stage(const UpdateInfo &info,
                                                       std::stop_token token,
                                                       const ProgressCallback &progress)
{
    if (shutting_down_.load(std::memory_order_acquire))
        return make_error(ErrorCode::Cancelled, "UpdateManager 已关闭", "download");
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "download");
    if (!provider_ || !verifier_)
        return make_error(ErrorCode::Internal, "provider/verifier 未初始化", "download");

    if (!info.artifact.signature.empty()) {
        auto artifact_verified = verifier_->verify(info.artifact.sha256, info.artifact.signature);
        if (!artifact_verified)
            return artifact_verified.error();
    }

    std::error_code ec;
    const std::filesystem::path staging_root =
        options_.work_root / ("stage-" + info.version);
    std::filesystem::remove_all(staging_root, ec);
    ec.clear();

    auto staged = provider_->stage_artifact(info.artifact, staging_root, progress, token);
    if (!staged)
        return staged.error();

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
    journal.artifact_sha256 = info.artifact.sha256;
    journal.artifact_size = info.artifact.size;
    journal.relaunch_exe = options_.relaunch_exe;
    journal.relaunch_args = options_.relaunch_args;
    journal.health_file = options_.health_file;
    journal.state = "prepared";

    const std::filesystem::path journal_path =
        options_.work_root / ("journal-" + info.version + ".json");
    auto written = write_journal(journal, journal_path);
    if (!written)
        return written.error();

    StagedUpdate update;
    update.info = info;
    update.staging_root = staging_root;
    update.payload = staged.take();
    update.journal = std::move(journal);
    update.journal_path = journal_path;
    return update;
}

Result<ApplyReceipt> UpdateManager::apply_and_relaunch(const StagedUpdate &staged)
{
    if (shutting_down_.load(std::memory_order_acquire))
        return make_error(ErrorCode::Cancelled, "UpdateManager 已关闭", "apply");
    if (!std::filesystem::is_regular_file(options_.updater_exe))
        return make_error(ErrorCode::NotFound,
                          "更新器不存在：" + options_.updater_exe.string(), "apply");
    if (!std::filesystem::is_regular_file(staged.journal_path))
        return make_error(ErrorCode::NotFound, "journal 不存在", "apply");

    auto spawned = spawn_detached(options_.updater_exe,
                                  updater_args(options_, staged.journal_path),
                                  options_.work_root);
    if (!spawned)
        return spawned.error();

    ApplyReceipt receipt;
    receipt.updater_pid = spawned.value();
    receipt.journal_path = staged.journal_path;
    return receipt;
}

} // namespace relayup
