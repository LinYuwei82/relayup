#include "relayup/update_manager.h"

#include "relayup/binary_delta.h"
#include "relayup/sha256.h"

#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

namespace relayup {
namespace {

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

const DeltaInfo *select_delta(const Artifact &artifact, int current_build)
{
    for (const auto &delta : artifact.deltas) {
        if (delta.base_build == current_build)
            return &delta;
    }
    return nullptr;
}

} // namespace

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

} // namespace relayup
