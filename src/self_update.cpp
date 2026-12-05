#include "relayup/self_update.h"

#include "relayup/envelope.h"
#include "relayup/mini_json.h"
#include "relayup/path_utf8.h"
#include "relayup/process.h"
#include "relayup/sha256.h"

#include <fstream>
#include <sstream>
#include <string_view>
#include <thread>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace relayup {
namespace {

std::string read_all(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}


std::filesystem::path executable_name(std::int64_t build)
{
#ifdef _WIN32
    return std::filesystem::path("relayup-" + std::to_string(build) + ".exe");
#else
    return std::filesystem::path("relayup-" + std::to_string(build));
#endif
}

} // namespace

bool is_safe_updater_version(std::string_view version)
{
    if (version.empty() || version.size() > 64)
        return false;
    const auto first = version.front();
    const bool head_ok = (first >= '0' && first <= '9') || (first >= 'A' && first <= 'Z') ||
                         (first >= 'a' && first <= 'z');
    if (!head_ok)
        return false;
    for (const char ch : version) {
        const bool ok = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= 'a' && ch <= 'z') || ch == '.' || ch == '_' || ch == '+' ||
                        ch == '-';
        if (!ok)
            return false;
    }
    return true;
}

SelfUpdater::SelfUpdater(std::filesystem::path work_root,
                         std::shared_ptr<const SignatureVerifier> verifier)
    : work_root_(std::move(work_root)), verifier_(std::move(verifier))
{
}

Result<std::optional<UpdaterRelease>> SelfUpdater::check(
    const std::filesystem::path &manifest_path, std::int64_t current_build, std::stop_token token)
{
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "self-update-check");
    if (!verifier_)
        return make_error(ErrorCode::Internal, "verifier 未初始化", "self-update-check");

    std::error_code size_ec;
    const auto manifest_size = std::filesystem::file_size(manifest_path, size_ec);
    if (size_ec)
        return make_error(ErrorCode::NotFound,
                          "找不到更新器清单：" + path_to_utf8(manifest_path),
                          "self-update-check");
    if (manifest_size > kMaxEnvelopeBytes)
        return make_error(ErrorCode::InvalidManifest, "更新器清单信封超过大小上限",
                          "self-update-check");
    const std::string text = read_all(manifest_path);

    // v3：更新器清单是统一信封；验签域是解码后的 payload 原始字节。
    auto envelope = parse_envelope(text);
    if (!envelope)
        return envelope.error();
    auto parsed = json::parse(envelope.value().payload);
    if (!parsed)
        return parsed.error();
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidManifest, "更新器清单根节点必须是对象",
                          "self-update-check");

    UpdaterRelease release;
    release.version = root.find("version") ? root.find("version")->as_string() : "";
    release.build = root.find("build") ? static_cast<std::int64_t>(root.find("build")->as_u64(0)) : 0;
    release.manifest_signature = envelope.value().signature_b64;
    release.key_id = envelope.value().key_id;
    release.source_dir = manifest_path.parent_path();

    if (release.version.empty() || release.build <= 0)
        return make_error(ErrorCode::InvalidManifest, "更新器清单缺少 version/build",
                          "self-update-check");
    // 不回报清单原文：version 是用户可控串，含换行的值会污染 relayup.log。
    if (!is_safe_updater_version(release.version))
        return make_error(ErrorCode::InvalidManifest,
                          "更新器清单 version 形状非法（首字符须字母数字，仅限 [0-9A-Za-z._+-]，≤64）",
                          "self-update-check");

    const json::Value *artifact = root.find("artifact");
    if (!artifact || !artifact->is_object())
        return make_error(ErrorCode::InvalidManifest, "更新器清单缺少 artifact",
                          "self-update-check");

    release.artifact.url = artifact->find("url") ? artifact->find("url")->as_string() : "";
    release.artifact.sha256 =
        artifact->find("sha256") ? artifact->find("sha256")->as_string() : "";
    release.artifact.signature =
        artifact->find("signature") ? artifact->find("signature")->as_string() : "";
    release.artifact.size = artifact->find("size") ? artifact->find("size")->as_u64(0) : 0;

    if (release.artifact.url.empty() || !is_sha256_hex(release.artifact.sha256))
        return make_error(ErrorCode::InvalidManifest, "更新器 artifact 缺少 url 或 SHA-256 非法",
                          "self-update-check");
    if (!is_safe_artifact_url(release.artifact.url))
        return make_error(ErrorCode::InvalidManifest, "更新器 artifact.url 不是安全的相对路径",
                          "self-update-check");

    auto verified = verifier_->verify_with_key_id(release.key_id, envelope.value().payload,
                                                  release.manifest_signature);
    if (!verified)
        return verified.error();

    if (release.build <= current_build)
        return std::optional<UpdaterRelease>{};
    return std::optional<UpdaterRelease>{std::move(release)};
}

Result<std::filesystem::path> SelfUpdater::stage(const UpdaterRelease &release,
                                                 std::stop_token token)
{
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "self-update-stage");
    if (!verifier_)
        return make_error(ErrorCode::Internal, "verifier 未初始化", "self-update-stage");

    if (!is_safe_artifact_url(release.artifact.url))
        return make_error(ErrorCode::InvalidManifest, "更新器 artifact.url 不是安全的相对路径",
                          "self-update-stage");
    // check 已拦过一次；调用方可绕过 check 直接构造 release，落盘原语前再钉一道。
    if (!is_safe_updater_version(release.version) || release.build <= 0)
        return make_error(ErrorCode::InvalidManifest, "更新器清单 version/build 形状非法",
                          "self-update-stage");

    const std::filesystem::path source = release.source_dir / release.artifact.url;
    if (!std::filesystem::is_regular_file(source))
        return make_error(ErrorCode::NotFound, "更新器产物不存在：" + path_to_utf8(source),
                          "self-update-stage");

    // 落点与映像名只吃 build 数值：清单 version 是用户可控串，不参与路径拼接。
    const std::filesystem::path directory =
        work_root_ / ("relayup-" + std::to_string(release.build));
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建更新器目录失败：" + ec.message(),
                          "self-update-stage", false, ec.value());

    const std::filesystem::path destination = directory / executable_name(release.build);
    std::filesystem::copy_file(source, destination,
                               std::filesystem::copy_options::overwrite_existing, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "复制更新器失败：" + ec.message(),
                          "self-update-stage", false, ec.value());

    auto digest = sha256_file(destination);
    if (!digest)
        return digest.error();
    if (digest.value() != release.artifact.sha256)
        return make_error(ErrorCode::HashMismatch, "更新器哈希不匹配", "self-update-stage");

    if (release.artifact.size != 0) {
        const std::uint64_t size =
            static_cast<std::uint64_t>(std::filesystem::file_size(destination, ec));
        if (size != release.artifact.size)
            return make_error(ErrorCode::HashMismatch, "更新器大小不匹配", "self-update-stage");
    }

    if (!release.artifact.signature.empty()) {
        const std::string bytes = read_all(destination);
        auto verified =
            verifier_->verify_with_key_id(release.key_id, bytes, release.artifact.signature);
        if (!verified)
            return verified.error();
    }

#ifndef _WIN32
    ::chmod(destination.c_str(), 0755);
#endif
    return destination;
}

Result<bool> SelfUpdater::handoff(const std::filesystem::path &staged_exe,
                                  const std::filesystem::path &journal_path,
                                  const std::filesystem::path &install_root,
                                  const std::filesystem::path &lock_dir,
                                  std::uint64_t parent_pid,
                                  std::chrono::milliseconds ack_timeout,
                                  const std::vector<std::string> &manifest_public_keys,
                                  const std::vector<std::string> &trusted_policy_args)
{
    const std::string unique = std::to_string(parent_pid) + "-" +
                               std::to_string(std::chrono::steady_clock::now()
                                                  .time_since_epoch()
                                                  .count());
    const std::filesystem::path ack = work_root_ / ("self-update-" + unique + ".ack");
    const std::filesystem::path abort = work_root_ / ("self-update-" + unique + ".abort");

    std::error_code ec;
    std::filesystem::remove(ack, ec);
    std::filesystem::remove(abort, ec);

    std::vector<std::string> args = {
        "--apply", path_to_utf8(journal_path),
        "--wait-pid", std::to_string(parent_pid),
        "--work", path_to_utf8(work_root_),
        "--lock", path_to_utf8(lock_dir),
        "--ack", path_to_utf8(ack),
        "--abort", path_to_utf8(abort),
        "--no-self-update",
    };
    // 新更新器同样必须带受信安装目录，防止旧 journal 被替换后写到别处。
    if (!install_root.empty()) {
        args.push_back("--install-root");
        args.push_back(path_to_utf8(install_root));
    }
    // journal 绑定校验用的公钥必须继续传给新更新器，否则交接后会拒绝执行。
    for (const auto &key : manifest_public_keys) {
        if (key.empty())
            continue;
        args.push_back("--public-key");
        args.push_back(key);
    }

    args.insert(args.end(), trusted_policy_args.begin(), trusted_policy_args.end());
    auto spawned = spawn_detached(staged_exe, args, work_root_);
    if (!spawned)
        return spawned.error();

    const auto deadline = std::chrono::steady_clock::now() + ack_timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (std::filesystem::exists(ack, ec))
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    // 新更新器没有就绪：通知它放弃，旧更新器继续执行。
    {
        std::ofstream marker(abort);
        marker << "abort";
    }
    return false;
}

} // namespace relayup
