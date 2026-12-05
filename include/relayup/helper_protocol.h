#pragma once

#include "relayup/applier.h"
#include "relayup/journal.h"
#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

inline constexpr int kHelperProtocolVersion = 4;

struct HelperConfig {
    std::string product;
    std::filesystem::path install_root;
    std::filesystem::path work_root;
    std::string relaunch_exe;
    std::vector<std::string> relaunch_args;
    // 服务模式保留清单上限：journal 只能申请本清单之内的相对路径（0.5.0）。
    std::vector<std::string> preserved_paths;
    std::vector<std::string> manifest_public_keys;
    std::string service_name = "com.relayup.helper";
    bool require_signed_client = true;
    // macOS: bundle identifier；Windows: 允许的客户端签名证书 SHA-1 指纹
    // （大写十六进制）。为空时只校验 Authenticode 签名有效性，不固定证书。
    std::string client_identifier;
    std::string client_team_id;
    std::string client_exe;
    // Windows 服务模式：命名管道 DACL 允许的客户端 SID（管理员组始终允许）。
    // 为空表示只允许管理员组连接。
    std::string pipe_allowed_sid;
    // Windows：助手运行账户 SID。提权助手边界校验把它当作可信写入者，
    // 避免标准安装的服务账户 ACL 在 UAC 路径下被误判。
    std::string service_account_sid;
    bool require_platform_signature = false;
    bool require_notarization = false;
    // macOS：公证 CDHash 清单绝对路径（root 安装）。
    std::string notarized_cdhashes;
    bool require_signing_identity = false;
    bool allow_untrusted_platform_signature = false;
    int keep_backups = 1;
    std::chrono::milliseconds health_timeout{30000};
    std::uint64_t max_payload_bytes = 8ULL * 1024 * 1024 * 1024;
    std::uint64_t max_payload_files = 100000;
    std::optional<std::uint32_t> relaunch_uid;
    std::optional<std::uint32_t> relaunch_gid;
};

struct HelperRequest {
    Journal update;
    std::filesystem::path payload_path;
};

struct HelperReply {
    bool ok = false;
    std::string code;
    std::string message;
};

Result<void> validate_helper_config(const HelperConfig &config);
Result<HelperConfig> parse_helper_config(std::string_view json_text);
// 以 no-follow 方式读取并校验特权配置文件的所有者与 DACL/权限位。
Result<HelperConfig> read_helper_config(const std::filesystem::path &path);
Result<void> validate_helper_directory(const std::filesystem::path &path,
                                       std::string_view trusted_sid = {});
std::string helper_config_json(const HelperConfig &config);
ApplyPolicy helper_policy(const HelperConfig &config);

Result<HelperRequest> parse_helper_request(std::string_view json_text);
std::string helper_request_json(const Journal &update,
                                const std::filesystem::path &payload_path);
std::string helper_reply_json(const HelperReply &reply);
Result<HelperReply> parse_helper_reply(std::string_view json_text);
Result<void> validate_helper_journal(const HelperConfig &config, const Journal &journal);

Result<HelperReply> submit_update_to_helper(
    std::string_view service_name, const Journal &update,
    const std::filesystem::path &payload_path,
    std::chrono::milliseconds timeout = std::chrono::seconds{120});

} // namespace relayup
