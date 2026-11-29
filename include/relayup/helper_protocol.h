#pragma once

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

// 特权助手协议版本。XPC / Windows 命名管道 / Linux socket 共用同一份 JSON。
inline constexpr int kHelperProtocolVersion = 1;

// 助手启动时由安装脚本/服务配置注入的可信参数，绝不从请求里读取。
struct HelperConfig {
    std::filesystem::path install_root;
    std::vector<std::string> manifest_public_keys;
    std::string service_name = "com.relayup.helper";
    // 只接受指定签名身份的客户端；require_signed_client=false 仅用于开发调试。
    bool require_signed_client = true;
    std::string client_identifier;
    std::string client_team_id;
    bool require_platform_signature = false;
    bool require_notarization = false;
    bool require_signing_identity = false;
    // 助手以 root 运行时，以该用户身份重启应用；为空表示沿用当前身份。
    std::optional<std::uint32_t> relaunch_uid;
    std::optional<std::uint32_t> relaunch_gid;
};

struct HelperRequest {
    std::filesystem::path journal_path;
};

struct HelperReply {
    bool ok = false;
    std::string code;
    std::string message;
};

// 启动前自检：安装根必须是绝对路径且不是根目录，至少一把可信公钥；
// 要求校验客户端签名时，client_identifier 不能为空。
Result<void> validate_helper_config(const HelperConfig &config);

Result<HelperRequest> parse_helper_request(std::string_view json_text);
std::string helper_request_json(const std::filesystem::path &journal_path);
std::string helper_reply_json(const HelperReply &reply);
Result<HelperReply> parse_helper_reply(std::string_view json_text);

// apply 前复核：journal 必须有签名清单绑定，install_root 与启动路径不得越界。
Result<void> validate_helper_journal(const HelperConfig &config, const Journal &journal);

// 更新器侧：把 journal 路径提交给已安装的特权服务。
// macOS 走 XPC；其他平台返回 Unsupported（Windows/Linux 由各自服务实现）。
Result<HelperReply> submit_journal_to_helper(
    std::string_view service_name, const std::filesystem::path &journal_path,
    std::chrono::milliseconds timeout = std::chrono::seconds{120});

} // namespace relayup
