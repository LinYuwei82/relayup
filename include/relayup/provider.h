#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

// Provider 契约：
// - fetch_manifest 返回清单原始字节和解析结果；验签由 UpdateManager 负责。
// - stage_artifact 必须把产物放到 staging_root，并校验 size/SHA-256；
//   目录产物统一落到 staging_root/payload。
// - 两个方法都必须响应 stop_token，且不抛出异常。
// - FileSystemProvider 的 artifact.url 是 provider 根目录下的相对路径；
//   HttpProvider 允许绝对 URL 或相对 manifest URL。

bool is_safe_artifact_url(std::string_view url);
bool is_sha256_hex(std::string_view value);

// 清单与签名在任何验签之前就会被读取和解析，因此必须限制大小；
// 这两个上限同时用于 HTTP 响应体和本地文件。
inline constexpr std::uint64_t kMaxManifestBytes = 8ull * 1024 * 1024;
inline constexpr std::uint64_t kMaxSignatureBytes = 64ull * 1024;
// v3 统一信封是 JSON + base64（约 4/3 膨胀），文本尺寸上限单独放宽。
inline constexpr std::uint64_t kMaxEnvelopeBytes = 16ull * 1024 * 1024;

struct DeltaFile {
    std::string path; // 相对 install_root 的目标路径
    std::string url;  // 下载地址，解析规则与 Artifact::url 一致
    std::uint64_t size = 0;
    std::string sha256;
    // 二进制补丁模式：base_sha256 非空表示 url 是补丁，而不是完整文件。
    // 只有旧文件哈希等于 base_sha256 时才应用；应用结果必须匹配 result_sha256。
    std::string base_sha256;
    std::string result_sha256;
    std::uint64_t result_size = 0;
};

// 文件级增量：以 base_build 对应的安装目录为基础，替换/新增 files 并删除 deletes，
// 结果目录树哈希必须等于 Artifact::sha256。base_build 不匹配时回退全量 Artifact。
struct DeltaInfo {
    std::int64_t base_build = 0;
    std::vector<DeltaFile> files;
    std::vector<std::string> deletes;
};

struct Artifact {
    std::string url; // 文件系统 Provider 下是相对路径；HTTP 下可为绝对 URL
    // 备用地址：主 URL 失败（网络/HTTP/哈希）时按顺序尝试。
    // 与 url 同样的解析规则；FileSystemProvider 忽略该字段。
    std::vector<std::string> mirrors;
    std::uint64_t size = 0;
    std::string sha256;
    std::string signature;
    bool archive = false; // true: 下载/复制后解包，staging 结果为目录
    // archive=true 且声明 deltas 时：解包后的目标目录树哈希；sha256 仍是归档文件哈希。
    // 非归档增量沿用 sha256 作为目标目录树哈希。
    std::string tree_sha256;
    // archive=true 时必须由签名清单声明；解包实际普通文件总字节必须精确匹配。
    std::optional<std::uint64_t> expanded_size;
    // 可选的文件级/二进制增量；支持多个基线，按 base_build 精确匹配。
    // sha256 始终是目标目录树哈希。
    std::vector<DeltaInfo> deltas;
};

struct UpdaterInfo {
    std::string version;
    std::int64_t build = 0;
    Artifact artifact;
};

struct UpdateInfo {
    std::string version;
    std::int64_t build = 0;
    // 更新说明：纯文本/HTML 片段，以及可选的详情页链接。
    std::string release_notes;
    std::string release_notes_url;
    // 平台过滤：最低系统版本（如 macOS 14.5 / Windows 10.0.22621），
    // 以及支持的架构列表（x86_64/arm64，空表示不限）。
    std::string minimum_os;
    std::vector<std::string> architectures;
    // 渠道（如 stable/beta）；为空表示对所有渠道可见。
    std::string channel;
    // 灰度百分比 0-100；100 表示全量。按 device_id + version + build 稳定分桶。
    int rollout = 100;
    Artifact artifact;
    std::optional<UpdaterInfo> updater;
    std::string signature; // 信封携带的 base64 签名，覆盖清单原始字节
    // 签名密钥 id（可选）：声明后验签只接受同 id 的可信公钥。
    std::string key_id;
};

struct ManifestBundle {
    std::string raw;  // 签名覆盖的清单原始字节（信封 payload 解码结果）
    UpdateInfo info;  // info.signature / info.key_id 由信封解析填入
};

// 解析 payload 内的清单 JSON。payload 不得携带 signature / signature_url 字段：
// 签名只存在于信封层，二者是不同的字节域。
Result<ManifestBundle> parse_manifest(std::string_view raw);

// 解析 v3 统一信封：校验规范 base64，解码 payload，再解析清单并绑定签名。
Result<ManifestBundle> parse_manifest_envelope(std::string_view envelope_text);

using ProgressCallback = std::function<void(std::uint64_t done, std::uint64_t total)>;

class UpdateProvider {
public:
    virtual ~UpdateProvider() = default;

    virtual Result<ManifestBundle> fetch_manifest(std::stop_token token) = 0;

    // 把产物复制/下载到 staging_root，并校验哈希。
    // 目录产物会复制为 staging_root/payload；文件产物保留原文件名。
    virtual Result<std::filesystem::path> stage_artifact(
        const Artifact &artifact, const std::filesystem::path &staging_root,
        const ProgressCallback &progress, std::stop_token token) = 0;
};

// 从本地目录读取 manifest.json 和产物，便于 demo / 单测 / 内网文件共享。
class FileSystemProvider final : public UpdateProvider {
public:
    explicit FileSystemProvider(std::filesystem::path root);

    Result<ManifestBundle> fetch_manifest(std::stop_token token) override;
    Result<std::filesystem::path> stage_artifact(const Artifact &artifact,
                                                 const std::filesystem::path &staging_root,
                                                 const ProgressCallback &progress,
                                                 std::stop_token token) override;

private:
    std::filesystem::path root_;
};

} // namespace relayup
