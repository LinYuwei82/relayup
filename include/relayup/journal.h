#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace relayup {

inline constexpr int kJournalSchemaVersion = 3;

// v3 交接只描述已签名的更新和恢复状态。安装路径、启动参数和权限全部来自
// 调用方的 ApplyPolicy / HelperConfig，journal 不再是本地执行授权。
// schema 3 相对 2 的唯一变化：清单原始字节以 manifest_payload_b64（规范 base64）
// 落盘，杜绝把任意 JSON 字节直接塞进字符串字段带来的转义歧义。
struct Journal {
    int schema = kJournalSchemaVersion;
    std::string product;
    std::string update_id;

    std::string from_version;
    std::int64_t from_build = 0;
    std::string to_version;
    std::int64_t to_build = 0;

    std::string artifact_sha256;
    std::uint64_t artifact_size = 0;
    std::string archive_sha256;
    std::uint64_t archive_size = 0;
    std::optional<std::uint64_t> archive_expanded_size;

    std::string install_mode = "tree"; // tree / file
    std::string payload_file;

    std::string manifest_raw;
    std::string manifest_signature;
    std::string manifest_key_id;

    std::string state = "prepared";
    std::uint64_t revision = 0;
    std::string health_nonce;
    std::uint64_t child_pid = 0;
    std::string child_start_id;
    bool health_passed = false;
    std::uint32_t recovery_count = 0;

    // 平台签名审计：模式 + 结果 + Windows WinVerifyTrust 码，便于按批次区分。
    std::string platform_signature_mode;   // disabled / strict / log_only
    std::string platform_signature_status; // verified / unsigned / untrusted / expired / revoked / invalid / unsupported / not_checked
    std::string platform_signature_code;   // 如 0x800B0100
    std::string platform_signature_reason;
};

// update_id = SHA256(domain || len(product) || product || len(manifest) ||
//                    manifest || len(signature) || signature)，长度均为 64 位大端。
std::string derive_update_id(std::string_view product, std::string_view manifest_raw,
                             std::string_view manifest_signature);
Result<void> validate_journal_identity(const Journal &journal);

Result<Journal> parse_journal(std::string_view json_text);
std::string serialize_journal(const Journal &journal);
Result<void> write_journal(const Journal &journal, const std::filesystem::path &path);
Result<Journal> read_journal(const std::filesystem::path &path);

} // namespace relayup
