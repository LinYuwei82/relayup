#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace relayup {

struct Artifact {
    std::string url; // 相对 provider 根目录；禁止绝对路径
    std::uint64_t size = 0;
    std::string sha256;
    std::string signature;
};

struct UpdaterInfo {
    std::string version;
    int build = 0;
    Artifact artifact;
};

struct UpdateInfo {
    std::string version;
    int build = 0;
    Artifact artifact;
    std::optional<UpdaterInfo> updater;
    std::string signature; // 覆盖清单原始字节
};

struct ManifestBundle {
    std::string raw;
    UpdateInfo info;
};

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
