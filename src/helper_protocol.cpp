#include "relayup/helper_protocol.h"

#include "relayup/mini_json.h"
#include "relayup/path_utf8.h"
#include "relayup/verifier.h"

namespace relayup {
namespace {
std::string member_string(const json::Value &object, std::string_view member)
{
    const auto *value = object.find(member);
    return value ? value->as_string() : std::string{};
}

bool valid_sid_text(const std::string &sid)
{
    return sid.empty() ||
           (sid.rfind("S-1-", 0) == 0 && sid.size() <= 184 &&
            sid.find_first_not_of("S-0123456789-") == std::string::npos);
}
}

Result<void> validate_helper_config(const HelperConfig &config)
{
    if (config.product.empty() || config.install_root.empty() ||
        !config.install_root.is_absolute())
        return make_error(ErrorCode::InvalidState, "助手必须配置 product 和绝对安装根", "helper");
    if (config.install_root == config.install_root.root_path())
        return make_error(ErrorCode::InvalidState, "拒绝把根目录作为安装根", "helper");
    if (!config.work_root.empty() && !config.work_root.is_absolute())
        return make_error(ErrorCode::InvalidState, "助手 work_root 必须是绝对路径", "helper");
    const auto relaunch = path_from_utf8(config.relaunch_exe);
    if (relaunch.empty() || relaunch.is_absolute() || relaunch.lexically_normal() != relaunch)
        return make_error(ErrorCode::InvalidState, "助手 relaunch_exe 必须是安全相对路径", "helper");
    for (const auto &part : relaunch) {
        if (part == ".." || part == ".")
            return make_error(ErrorCode::InvalidState, "助手 relaunch_exe 越界", "helper");
    }
    // 保留清单上限是运维写的配置，形状与 journal 侧同源；在这里拒，装错的配置在
    // helper --check 就红，而不是等用户点更新时才发现整条链判红。错误只报下标不回显原文。
    for (std::size_t i = 0; i < config.preserved_paths.size(); ++i) {
        if (!is_safe_preserved_relative(config.preserved_paths[i]))
            return make_error(ErrorCode::InvalidState,
                              "助手保留清单第 " + std::to_string(i) +
                                  " 项必须是安装根内的安全相对路径",
                              "helper");
    }
    if (config.service_name.empty())
        return make_error(ErrorCode::InvalidState, "特权助手缺少服务名", "helper");
    if (config.manifest_public_keys.empty())
        return make_error(ErrorCode::InvalidState, "特权助手至少需要一把可信公钥", "helper");
    auto keyring = make_ed25519_keyring(config.manifest_public_keys);
    if (!keyring)
        return make_error(ErrorCode::InvalidState, "助手公钥非法：" + keyring.error().message,
                          "helper");
    if (config.require_signed_client && config.client_identifier.empty() && config.client_exe.empty())
        return make_error(ErrorCode::InvalidState, "助手未配置客户端身份", "helper");
    if (!config.client_exe.empty() && !std::filesystem::path(config.client_exe).is_absolute())
        return make_error(ErrorCode::InvalidState, "client_exe 必须是绝对路径", "helper");
    if (!valid_sid_text(config.pipe_allowed_sid))
        return make_error(ErrorCode::InvalidState, "pipe_allowed_sid 不是合法 SID", "helper");
    if (!valid_sid_text(config.service_account_sid))
        return make_error(ErrorCode::InvalidState, "service_account_sid 不是合法 SID", "helper");
    if (config.health_timeout.count() <= 0 || config.max_payload_bytes == 0 ||
        config.max_payload_files == 0)
        return make_error(ErrorCode::InvalidState, "助手超时或资源上限非法", "helper");
    return {};
}

Result<HelperConfig> parse_helper_config(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed || !parsed.value().is_object())
        return make_error(ErrorCode::InvalidState, "助手配置不是 JSON 对象", "helper");
    const auto &root = parsed.value();
    HelperConfig config;
    config.product = member_string(root, "product");
    config.install_root = path_from_utf8(member_string(root, "install_root"));
    config.work_root = path_from_utf8(member_string(root, "work_root"));
    config.relaunch_exe = member_string(root, "relaunch_exe");
    config.service_name = member_string(root, "service_name").empty()
                              ? "com.relayup.helper" : member_string(root, "service_name");
    config.client_identifier = member_string(root, "client_identifier");
    config.client_team_id = member_string(root, "client_team_id");
    config.client_exe = member_string(root, "client_exe");
    config.pipe_allowed_sid = member_string(root, "pipe_allowed_sid");
    config.service_account_sid = member_string(root, "service_account_sid");
    if (const auto *v = root.find("require_signed_client")) config.require_signed_client = v->as_bool(true);
    if (const auto *v = root.find("require_platform_signature")) config.require_platform_signature = v->as_bool(false);
    if (const auto *v = root.find("require_notarization")) config.require_notarization = v->as_bool(false);
    config.notarized_cdhashes = member_string(root, "notarized_cdhashes");
    if (const auto *v = root.find("require_signing_identity")) config.require_signing_identity = v->as_bool(false);
    if (const auto *v = root.find("allow_untrusted_platform_signature"))
        config.allow_untrusted_platform_signature = v->as_bool(false);
    if (const auto *v = root.find("keep_backups"))
        config.keep_backups = static_cast<int>(v->as_number(1));
    if (const auto *v = root.find("health_timeout_ms")) config.health_timeout = std::chrono::milliseconds(v->as_u64(30000));
    if (const auto *v = root.find("max_payload_bytes")) config.max_payload_bytes = v->as_u64(config.max_payload_bytes);
    if (const auto *v = root.find("max_payload_files")) config.max_payload_files = v->as_u64(config.max_payload_files);
    if (const auto *keys = root.find("public_keys"); keys && keys->is_array()) {
        for (const auto &key : keys->children)
            if (key.is_string()) config.manifest_public_keys.push_back(key.string);
    }
    // relaunch_args 与保留清单同一条严判线：静默跳过非字符串项会让转发给重启进程的
    // 参数比运维写下的少，而重启侧的失败点在 journal 提交之后，归因极难。显式 null 等同缺键。
    if (const auto *args = root.find("relaunch_args");
        args && args->type != json::Value::Type::Null) {
        if (!args->is_array())
            return make_error(ErrorCode::InvalidState, "助手 relaunch_args 必须是数组", "helper");
        for (std::size_t i = 0; i < args->children.size(); ++i) {
            if (!args->children[i].is_string())
                return make_error(ErrorCode::InvalidState,
                                  "助手 relaunch_args 第 " + std::to_string(i) + " 项不是字符串",
                                  "helper");
            config.relaunch_args.push_back(args->children[i].string);
        }
    }
    // 上限键的形状要严判：脚本侧序列化退化成标量或混进非字符串项时，宽松解析会把上限
    // 静默丢成空——运维以为授权面写好了，实际整条保留链在用户点更新时才判红。这里红在
    // helper --check（Linux 在写任何系统文件之前跑临时配置，Windows 写完受保护配置后立刻跑），
    // 而不是留到运行期。显式 null 等同缺键（空上限），只有"写了但不是数组"才是形状失真。
    if (const auto *preserved = root.find("preserved_paths");
        preserved && preserved->type != json::Value::Type::Null) {
        if (!preserved->is_array())
            return make_error(ErrorCode::InvalidState, "助手 preserved_paths 必须是数组", "helper");
        for (std::size_t i = 0; i < preserved->children.size(); ++i) {
            if (!preserved->children[i].is_string())
                return make_error(ErrorCode::InvalidState,
                                  "助手保留清单第 " + std::to_string(i) + " 项不是字符串", "helper");
            config.preserved_paths.push_back(preserved->children[i].string);
        }
    }
    constexpr std::uint64_t missing = static_cast<std::uint64_t>(-1);
    if (const auto *v = root.find("relaunch_uid"); v && v->as_u64(missing) != missing)
        config.relaunch_uid = static_cast<std::uint32_t>(v->as_u64());
    if (const auto *v = root.find("relaunch_gid"); v && v->as_u64(missing) != missing)
        config.relaunch_gid = static_cast<std::uint32_t>(v->as_u64());
    auto valid = validate_helper_config(config);
    if (!valid) return valid.error();
    return config;
}

std::string helper_config_json(const HelperConfig &config)
{
    json::Value root = json::Value::make_object();
    root.set("product", json::Value::make_string(config.product));
    root.set("install_root", json::Value::make_string(path_to_utf8(config.install_root)));
    root.set("work_root", json::Value::make_string(path_to_utf8(config.work_root)));
    root.set("relaunch_exe", json::Value::make_string(config.relaunch_exe));
    root.set("service_name", json::Value::make_string(config.service_name));
    root.set("client_identifier", json::Value::make_string(config.client_identifier));
    root.set("client_team_id", json::Value::make_string(config.client_team_id));
    root.set("client_exe", json::Value::make_string(config.client_exe));
    root.set("pipe_allowed_sid", json::Value::make_string(config.pipe_allowed_sid));
    root.set("service_account_sid", json::Value::make_string(config.service_account_sid));
    root.set("require_signed_client", json::Value::make_bool(config.require_signed_client));
    root.set("require_platform_signature", json::Value::make_bool(config.require_platform_signature));
    root.set("require_notarization", json::Value::make_bool(config.require_notarization));
    root.set("notarized_cdhashes", json::Value::make_string(config.notarized_cdhashes));
    root.set("require_signing_identity", json::Value::make_bool(config.require_signing_identity));
    root.set("allow_untrusted_platform_signature",
             json::Value::make_bool(config.allow_untrusted_platform_signature));
    root.set("keep_backups", json::Value::make_number(config.keep_backups));
    root.set("health_timeout_ms", json::Value::make_number(static_cast<double>(config.health_timeout.count())));
    root.set("max_payload_bytes", json::Value::make_number(static_cast<double>(config.max_payload_bytes)));
    root.set("max_payload_files", json::Value::make_number(static_cast<double>(config.max_payload_files)));
    json::Value keys = json::Value::make_array();
    for (const auto &key : config.manifest_public_keys) keys.children.push_back(json::Value::make_string(key));
    root.set("public_keys", std::move(keys));
    json::Value args = json::Value::make_array();
    for (const auto &arg : config.relaunch_args) args.children.push_back(json::Value::make_string(arg));
    root.set("relaunch_args", std::move(args));
    json::Value preserved = json::Value::make_array();
    for (const auto &entry : config.preserved_paths)
        preserved.children.push_back(json::Value::make_string(entry));
    root.set("preserved_paths", std::move(preserved));
    if (config.relaunch_uid) root.set("relaunch_uid", json::Value::make_number(*config.relaunch_uid));
    if (config.relaunch_gid) root.set("relaunch_gid", json::Value::make_number(*config.relaunch_gid));
    return json::dump(root, 0);
}

ApplyPolicy helper_policy(const HelperConfig &config)
{
    ApplyPolicy policy;
    policy.product = config.product;
    policy.install_root = config.install_root;
    policy.work_root = config.work_root.empty()
                           ? config.install_root.parent_path() / ".relayup-helper" : config.work_root;
    policy.relaunch_exe = config.relaunch_exe;
    policy.relaunch_args = config.relaunch_args;
    // 服务模式的保留清单上限：进策略即进授权面，journal 只能申请其子集。
    policy.preserved_paths = normalize_preserved(config.preserved_paths);
    policy.manifest_public_keys = config.manifest_public_keys;
    policy.require_platform_signature = config.require_platform_signature;
    policy.require_notarization = config.require_notarization;
    policy.notarized_cdhashes = config.notarized_cdhashes;
    policy.require_signing_identity = config.require_signing_identity;
    policy.allow_untrusted_platform_signature = config.allow_untrusted_platform_signature;
    policy.enforce_helper_boundary = true;
    policy.service_account_sid = config.service_account_sid;
    policy.keep_backups = config.keep_backups;
    policy.health_timeout = config.health_timeout;
    policy.max_payload_bytes = config.max_payload_bytes;
    policy.max_payload_files = config.max_payload_files;
    policy.relaunch_uid = config.relaunch_uid;
    policy.relaunch_gid = config.relaunch_gid;
    return policy;
}

Result<HelperRequest> parse_helper_request(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed || !parsed.value().is_object())
        return make_error(ErrorCode::InvalidState, "助手请求不是 JSON 对象", "helper");
    const auto &root = parsed.value();
    const auto *protocol = root.find("relayup");
    if (!protocol || protocol->as_u64(0) != kHelperProtocolVersion)
        return make_error(ErrorCode::Unsupported, "助手协议版本不匹配", "helper");
    if (member_string(root, "action") != "apply")
        return make_error(ErrorCode::InvalidState, "助手只接受 apply 动作", "helper");
    const auto *update = root.find("update");
    if (!update || !update->is_object())
        return make_error(ErrorCode::InvalidJournal, "助手请求缺少 update 对象", "helper");
    auto journal = parse_journal(json::dump(*update));
    if (!journal) return journal.error();
    const std::filesystem::path payload = path_from_utf8(member_string(root, "payload"));
    if (payload.empty() || !payload.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload 引用必须是绝对路径", "helper");
    HelperRequest request{journal.take(), payload.lexically_normal()};
    return request;
}

std::string helper_request_json(const Journal &update, const std::filesystem::path &payload_path)
{
    json::Value root = json::Value::make_object();
    root.set("relayup", json::Value::make_number(kHelperProtocolVersion));
    root.set("action", json::Value::make_string("apply"));
    auto journal = json::parse(serialize_journal(update));
    root.set("update", journal.value());
    root.set("payload", json::Value::make_string(path_to_utf8(payload_path)));
    return json::dump(root, 0);
}

std::string helper_reply_json(const HelperReply &reply)
{
    json::Value root = json::Value::make_object();
    root.set("relayup", json::Value::make_number(kHelperProtocolVersion));
    root.set("ok", json::Value::make_bool(reply.ok));
    root.set("code", json::Value::make_string(reply.code));
    root.set("message", json::Value::make_string(reply.message));
    return json::dump(root, 0);
}

Result<HelperReply> parse_helper_reply(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed || !parsed.value().is_object())
        return make_error(ErrorCode::Internal, "助手响应不是 JSON 对象", "helper");
    const auto &root = parsed.value();
    const auto *protocol = root.find("relayup");
    if (!protocol || protocol->as_u64(0) != kHelperProtocolVersion)
        return make_error(ErrorCode::Unsupported, "助手响应协议版本不匹配", "helper");
    HelperReply reply;
    if (const auto *ok = root.find("ok")) reply.ok = ok->as_bool(false);
    reply.code = member_string(root, "code");
    reply.message = member_string(root, "message");
    return reply;
}

Result<void> validate_helper_journal(const HelperConfig &config, const Journal &journal)
{
    auto valid = validate_helper_config(config);
    if (!valid) return valid.error();
    auto identity = validate_journal_identity(journal);
    if (!identity) return identity.error();
    if (journal.product != config.product)
        return make_error(ErrorCode::InvalidJournal, "更新 product 与助手配置不一致", "helper");
    return {};
}

} // namespace relayup
