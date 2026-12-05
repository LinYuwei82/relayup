#include "relayup/update_manager.h"

#include "fs_links.h"
#include "relayup/binary_delta.h"
#include "relayup/path_utf8.h"
#include "relayup/random.h"
#include "relayup/sha256.h"

#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

namespace relayup {
namespace {

Result<void> copy_delta_base_tree(const std::filesystem::path &source,
                                  const std::filesystem::path &destination)
{
    std::error_code ec;
    std::filesystem::create_directories(destination, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建增量目标目录失败：" + ec.message(),
                          "delta", false, ec.value());

    for (std::filesystem::recursive_directory_iterator it(source, ec), end; !ec && it != end;
         it.increment(ec)) {
        const bool is_link = it->is_symlink(ec);
        std::filesystem::path relative =
            is_link ? it->path().lexically_relative(source)
                    : std::filesystem::relative(it->path(), source, ec);
        if (relative.empty() || (!is_link && ec))
            return make_error(ErrorCode::Internal, "计算增量相对路径失败", "delta");
        const auto target = destination / relative;
        if (is_link) {
            auto copied = detail::copy_symlink(it->path(), target, relative, "delta");
            if (!copied)
                return copied.error();
        } else if (it->is_directory(ec)) {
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

const DeltaInfo *select_delta(const Artifact &artifact, std::int64_t current_build)
{
    for (const auto &delta : artifact.deltas) {
        if (delta.base_build == current_build)
            return &delta;
    }
    return nullptr;
}

// 增量：只有当前 build 命中某个基线、且旧安装目录存在时才可用。
const DeltaInfo *select_delta_for_install(const Artifact &artifact, std::int64_t current_build,
                                          const std::filesystem::path &install_root)
{
    std::error_code ec;
    if (current_build <= 0 || !std::filesystem::is_directory(install_root, ec))
        return nullptr;
    return select_delta(artifact, current_build);
}

// 产物签名是可选的；有签名就必须先验过。
Result<void> verify_artifact_signature(const SignatureVerifier &verifier,
                                       const Artifact &artifact)
{
    if (artifact.signature.empty())
        return {};
    auto verified = verifier.verify(artifact.sha256, artifact.signature);
    if (!verified)
        return verified.error();
    return {};
}

// staging 每次从空目录开始，避免上次失败残留影响哈希。
std::filesystem::path prepare_staging_root(const std::filesystem::path &work_root,
                                           std::string_view version)
{
    std::error_code ec;
    const std::filesystem::path root = work_root / ("stage-" + std::string(version));
    std::filesystem::remove_all(root, ec);
    return root;
}

struct StagedPayload {
    std::string sha256;
    std::uint64_t size = 0;
    bool is_file = false;
};

// 目录产物走整目录替换；普通文件产物走单文件覆盖（Linux 常用）。
Result<StagedPayload> inspect_staged_payload(const std::filesystem::path &payload,
                                             const UpdateOptions &options)
{
    std::error_code ec;
    StagedPayload result;
    if (std::filesystem::is_directory(payload, ec)) {
        auto digest = sha256_tree(payload);
        if (!digest)
            return digest.error();
        result.sha256 = digest.take();
        result.size = tree_size_bytes(payload);
        return result;
    }
    if (std::filesystem::is_regular_file(payload, ec)) {
        if (options.relaunch_exe.empty())
            return make_error(ErrorCode::InvalidManifest,
                              "单文件产物必须配置 relaunch_exe 作为覆盖目标", "verify");
        // 逐文件覆盖没有"换入后仍是旧内容"的落点；静默忽略比判红更糟。
        if (!options.preserved_paths.empty())
            return make_error(ErrorCode::InvalidState,
                              "单文件产物没有整根换入，保留清单无处安放", "verify");
        auto digest = sha256_file(payload);
        if (!digest)
            return digest.error();
        result.sha256 = digest.take();
        result.size = static_cast<std::uint64_t>(std::filesystem::file_size(payload, ec));
        if (ec)
            return make_error(ErrorCode::Internal, "读取产物大小失败：" + ec.message(), "verify");
        result.is_file = true;
        return result;
    }
    return make_error(ErrorCode::InvalidManifest,
                      "产物必须是目录或普通文件；归档请在清单中声明 archive=true", "verify");
}

// 只有来自最近一次验签清单的 info 才允许写入 journal 绑定。
struct ManifestBinding {
    bool present = false;
    std::string raw;
    std::string signature;
    std::string key_id;
};

Journal build_journal(const UpdateOptions &options, const UpdateInfo &info,
                      const std::filesystem::path &staging_root,
                      const std::filesystem::path &payload, const StagedPayload &payload_info,
                      const ManifestBinding &binding, std::string_view from_version,
                      std::int64_t from_build)
{
    Journal journal;
    journal.product = options.product;
    journal.from_version = std::string(from_version);
    journal.from_build = from_build;
    journal.to_version = info.version;
    journal.to_build = info.build;
    journal.artifact_sha256 = payload_info.sha256;
    journal.artifact_size = payload_info.size;
    journal.install_mode = payload_info.is_file ? "file" : "tree";
    journal.payload_file = payload_info.is_file ? path_to_utf8(payload.filename()) : "";
    // 申请集随 journal 落盘（自述与重入进度）；授权面在 ApplyPolicy/HelperConfig 里，
    // 越权条目由 open_transaction 判红。归一后序列化字节稳定。
    journal.preserved_paths = normalize_preserved(options.preserved_paths);
    journal.archive_sha256 = info.artifact.archive ? info.artifact.sha256 : "";
    journal.archive_size = info.artifact.archive ? info.artifact.size : 0;
    journal.archive_expanded_size = info.artifact.expanded_size;
    journal.manifest_raw = binding.raw;
    journal.manifest_signature = binding.signature;
    journal.manifest_key_id = binding.key_id;
    journal.update_id = derive_update_id(journal.product, journal.manifest_raw,
                                         journal.manifest_signature);
    journal.health_nonce = random_hex(16);
    journal.state = "prepared";
    return journal;
}

Result<StagedUpdate> finalize_staged(const UpdateOptions &options, const UpdateInfo &info,
                                     std::filesystem::path staging_root,
                                     std::filesystem::path payload, Journal journal)
{
    const std::filesystem::path journal_path =
        options.work_root / ("journal-" + journal.update_id + ".json");
    auto written = write_journal(journal, journal_path);
    if (!written)
        return written.error();

    StagedUpdate update;
    update.info = info;
    update.staging_root = std::move(staging_root);
    update.payload = std::move(payload);
    update.journal = std::move(journal);
    update.journal_path = journal_path;
    return update;
}

// 单文件下载：路径安全、产物是普通文件；哈希由 Provider 校验。
Result<std::filesystem::path> download_delta_file(const DeltaFile &file, std::size_t index,
                                                  const std::filesystem::path &download_root,
                                                  UpdateProvider &provider,
                                                  const ProgressCallback &progress,
                                                  std::stop_token token)
{
    if (!is_safe_artifact_url(file.path))
        return make_error(ErrorCode::InvalidManifest, "delta 文件路径不安全：" + file.path,
                          "delta");

    Artifact artifact;
    artifact.url = file.url;
    artifact.size = file.size;
    artifact.sha256 = file.sha256;

    auto staged = provider.stage_artifact(artifact, download_root / std::to_string(index),
                                          progress, token);
    if (!staged)
        return staged.error();

    std::error_code ec;
    if (!std::filesystem::is_regular_file(staged.value(), ec) ||
        std::filesystem::is_symlink(staged.value(), ec))
        return make_error(ErrorCode::InvalidManifest,
                          "delta 文件不是普通文件：" + file.path, "delta");
    return staged.take();
}

// 二进制补丁要求旧文件哈希等于清单基线，结果哈希/大小等于清单目标。
Result<void> install_patched_file(const DeltaFile &file, const std::filesystem::path &staged_file,
                                  const std::filesystem::path &target,
                                  const std::filesystem::path &download_root, std::size_t index)
{
    std::error_code ec;
    const auto target_status = std::filesystem::symlink_status(target, ec);
    if (ec || !std::filesystem::is_regular_file(target_status) ||
        std::filesystem::is_symlink(target_status))
        return make_error(ErrorCode::HashMismatch, "增量补丁缺少基线文件：" + file.path,
                          "delta");
    auto base_hash = sha256_file(target);
    if (!base_hash)
        return base_hash.error();
    if (base_hash.value() != file.base_sha256)
        return make_error(ErrorCode::HashMismatch,
                          "增量补丁的基线文件哈希不匹配：" + file.path, "delta");

    const std::filesystem::path patched = download_root / std::to_string(index) / "patched";
    auto applied = apply_binary_patch(target, staged_file, patched);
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

    std::filesystem::copy_file(patched, target, std::filesystem::copy_options::overwrite_existing,
                               ec);
    if (ec)
        return make_error(ErrorCode::Internal, "写入补丁结果失败：" + ec.message(), "delta",
                          false, ec.value());
    std::filesystem::remove(patched, ec);
    return {};
}

// 覆盖 payload 中的目标路径：完整文件直接复制，补丁文件先应用再复制。
Result<void> install_delta_file(const DeltaFile &file, const std::filesystem::path &staged_file,
                                const std::filesystem::path &payload,
                                const std::filesystem::path &download_root, std::size_t index)
{
    std::error_code ec;
    // 清单里的路径是 UTF-8 字节；隐式转换成 filesystem::path 会在 Windows 上
    // 按 ANSI 代码页解释，含中文的目标路径会写成乱码文件。
    const std::filesystem::path relative = path_from_utf8(file.path);
    auto safe_parent = detail::ensure_no_symlink_parent(payload, relative, "delta");
    if (!safe_parent)
        return safe_parent.error();
    const std::filesystem::path target = payload / relative;
    // 目标本身是链接时先移除，避免 copy_file 顺着链接写到 payload 之外。
    const auto existing = std::filesystem::symlink_status(target, ec);
    if (!ec && std::filesystem::is_symlink(existing)) {
        std::filesystem::remove(target, ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied,
                              "移除增量旧链接失败：" + ec.message(), "delta", false, ec.value());
    }
    std::filesystem::create_directories(target.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建增量文件目录失败：" + ec.message(), "delta", false, ec.value());

    if (!file.base_sha256.empty())
        return install_patched_file(file, staged_file, target, download_root, index);

    std::filesystem::copy_file(staged_file, target,
                               std::filesystem::copy_options::overwrite_existing, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "写入增量文件失败：" + ec.message(), "delta",
                          false, ec.value());
    return {};
}

Result<void> apply_delta_deletes(const std::vector<std::string> &deletes,
                                 const std::filesystem::path &payload)
{
    std::error_code ec;
    for (const auto &path : deletes) {
        if (!is_safe_artifact_url(path))
            return make_error(ErrorCode::InvalidManifest, "delta 删除路径不安全：" + path,
                              "delta");
        const std::filesystem::path relative = path_from_utf8(path);
        auto safe_parent = detail::ensure_no_symlink_parent(payload, relative, "delta");
        if (!safe_parent)
            return safe_parent.error();
        std::filesystem::remove_all(payload / relative, ec);
        ec.clear();
    }
    return {};
}

// 结果目录树必须与清单声明的目标哈希一致。
Result<void> verify_delta_payload(const std::filesystem::path &payload,
                                  std::string_view expected)
{
    auto digest = sha256_tree(payload);
    if (!digest)
        return digest.error();
    if (digest.value() != expected)
        return make_error(ErrorCode::HashMismatch,
                          "增量更新后的目录哈希不匹配（期望 " + std::string(expected) +
                              "，实际 " + digest.value() + "）",
                          "delta");
    return {};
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

    auto artifact_verified = verify_artifact_signature(*verifier_, info.artifact);
    if (!artifact_verified) {
        finish(UpdateState::Failed);
        return artifact_verified.error();
    }

    const std::filesystem::path staging_root =
        prepare_staging_root(options_.work_root, info.version);
    const DeltaInfo *delta =
        select_delta_for_install(info.artifact, current_build_, options_.install_root);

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
        // 增量下载/校验失败时回退完整产物：清掉增量留下的半成品，整树重新落到 staging。
        if (delta && !info.artifact.url.empty() &&
            staged.error().code != ErrorCode::Cancelled) {
            std::error_code cleanup_ec;
            std::filesystem::remove_all(staging_root, cleanup_ec);
            std::filesystem::create_directories(staging_root, cleanup_ec);
            if (!cleanup_ec)
                staged = provider_->stage_artifact(info.artifact, staging_root, progress, token);
        }
    }
    if (!staged) {
        finish(staged.error().code == ErrorCode::Cancelled ? UpdateState::Cancelled
                                                           : UpdateState::Failed);
        return staged.error();
    }
    auto verifying = begin(UpdateState::Verifying, {UpdateState::Staging}, "verify");
    if (!verifying)
        return verifying.error();

    auto payload_info = inspect_staged_payload(staged.value(), options_);
    if (!payload_info) {
        finish(UpdateState::Failed);
        return payload_info.error();
    }

    // 只有 info 确实来自最近一次验签清单时才允许交接。
    ManifestBinding binding;
    if (have_manifest_binding_ && info.version == checked_version_ &&
        info.build == checked_build_) {
        binding.present = true;
        binding.raw = manifest_raw_;
        binding.signature = manifest_signature_;
        binding.key_id = manifest_key_id_;
    }
    if (!binding.present || binding.raw.empty() || binding.signature.empty()) {
        finish(UpdateState::Failed);
        return make_error(ErrorCode::SignatureInvalid,
                          "拒绝交接未经签名清单绑定的更新", "verify");
    }

    Journal journal = build_journal(options_, info, staging_root, staged.value(),
                                    payload_info.value(), binding, current_version_,
                                    current_build_);
    auto update = finalize_staged(options_, info, staging_root, staged.take(),
                                  std::move(journal));
    if (!update) {
        finish(UpdateState::Failed);
        return update.error();
    }
    finish(UpdateState::Staged);
    return update.take();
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
    auto copied = copy_delta_base_tree(options_.install_root, payload);
    if (!copied)
        return copied.error();

    // 2. 逐文件下载到独立临时目录，校验后覆盖 payload 中的目标路径。
    const std::filesystem::path download_root = staging_root / "delta-files";
    std::filesystem::remove_all(download_root, ec);
    for (std::size_t index = 0; index < delta.files.size(); ++index) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", "delta");

        const DeltaFile &file = delta.files[index];
        auto staged_file =
            download_delta_file(file, index, download_root, *provider_, progress, token);
        if (!staged_file)
            return staged_file.error();
        auto installed =
            install_delta_file(file, staged_file.value(), payload, download_root, index);
        if (!installed)
            return installed.error();
    }
    std::filesystem::remove_all(download_root, ec);

    // 3. 删除清单声明移除的路径。
    auto deleted = apply_delta_deletes(delta.deletes, payload);
    if (!deleted)
        return deleted.error();

    // 4. 结果目录树必须与清单声明的目标哈希一致。归档增量用 tree_sha256，普通增量用 sha256。
    const std::string &target_tree =
        info.artifact.tree_sha256.empty() ? info.artifact.sha256 : info.artifact.tree_sha256;
    auto verified = verify_delta_payload(payload, target_tree);
    if (!verified)
        return verified.error();
    return payload;
}

} // namespace relayup
