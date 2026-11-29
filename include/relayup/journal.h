#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace relayup {

// 主程序写给更新器的自包含交接文件。
// 更新器只接受 journal 路径，并且自己重新校验产物哈希/签名。
struct Journal {
    int schema = 1;
    std::string product;

    std::string install_root;
    std::string staging_root; // 其下必须有 payload/
    std::string backup_root;

    std::string from_version;
    int from_build = 0;
    std::string to_version;
    int to_build = 0;

    std::string artifact_sha256; // tree: 目录树哈希；file: 单文件 SHA-256
    std::uint64_t artifact_size = 0;
    std::string archive_sha256; // 可选的原始归档哈希
    std::uint64_t archive_size = 0;

    // 安装形态：tree=整目录替换；file=单文件覆盖。
    // file 模式下 payload_file 是 staging_root 下的产物文件名，
    // 更新器用它覆盖 install_root 中的 relaunch_exe。
    std::string install_mode = "tree";
    std::string payload_file;

    std::string relaunch_exe; // 绝对路径，或相对 install_root
    std::vector<std::string> relaunch_args;
    std::string health_file; // 新程序启动成功后写入的标记文件

    // 平台签名策略：更新器在换目录后、重启前校验 relaunch_exe。
    bool require_platform_signature = false;
    bool require_notarization = false;
    // 要求新包签名身份与备份中的旧版本一致。
    bool require_signing_identity = false;

    // journal 签名绑定：主程序把 check() 验过的清单原始字节与签名写进来，
    // 更新器用 --public-key 再验一次，并核对版本/build/产物哈希。
    // 为空表示旧 journal，不做绑定校验。
    std::string manifest_raw;
    std::string manifest_signature;
    // 验签命中的密钥 id；更新器据此只接受同一把密钥（或旧 journal 为空时试全部）。
    std::string manifest_key_id;

    std::string state = "prepared"; // prepared/applying/applied/committed/rolled_back
};

Result<Journal> parse_journal(std::string_view json_text);
std::string serialize_journal(const Journal &journal);

Result<void> write_journal(const Journal &journal, const std::filesystem::path &path);
Result<Journal> read_journal(const std::filesystem::path &path);

} // namespace relayup
