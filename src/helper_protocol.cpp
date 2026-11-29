#include "relayup/helper_protocol.h"

#include "relayup/isolation.h"
#include "relayup/mini_json.h"
#include "relayup/verifier.h"

#include <utility>

namespace relayup {

namespace {

std::string member_string(const json::Value &object, std::string_view member)
{
    const json::Value *value = object.find(member);
    return value ? value->as_string() : std::string{};
}

} // namespace

Result<void> validate_helper_config(const HelperConfig &config)
{
    if (config.install_root.empty() || !config.install_root.is_absolute())
        return make_error(ErrorCode::InvalidState,
                          "特权助手必须配置绝对路径的安装根", "helper");
    if (config.install_root == config.install_root.root_path())
        return make_error(ErrorCode::InvalidState, "拒绝把根目录作为安装根", "helper");
    if (config.service_name.empty())
        return make_error(ErrorCode::InvalidState, "特权助手缺少服务名", "helper");
    if (config.manifest_public_keys.empty())
        return make_error(ErrorCode::InvalidState,
                          "特权助手至少需要一把可信清单公钥", "helper");

    auto keyring = make_ed25519_keyring(config.manifest_public_keys);
    if (!keyring)
        return make_error(ErrorCode::InvalidState,
                          "特权助手公钥配置非法：" + keyring.error().message, "helper");

    if (config.require_signed_client && config.client_identifier.empty() &&
        config.client_exe.empty()) {
        return make_error(ErrorCode::InvalidState,
                          "助手要求校验客户端，但未配置 client identifier / client_exe",
                          "helper");
    }
    if (!config.client_exe.empty() && !std::filesystem::path(config.client_exe).is_absolute())
        return make_error(ErrorCode::InvalidState, "client_exe 必须是绝对路径", "helper");
    return {};
}

Result<HelperConfig> parse_helper_config(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed)
        return make_error(ErrorCode::InvalidState, "助手配置不是合法 JSON", "helper");
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidState, "助手配置必须是 JSON 对象", "helper");

    HelperConfig config;
    config.install_root = member_string(root, "install_root");
    config.service_name = member_string(root, "service_name");
    if (config.service_name.empty())
        config.service_name = "com.relayup.helper";
    config.client_identifier = member_string(root, "client_identifier");
    config.client_team_id = member_string(root, "client_team_id");
    config.client_exe = member_string(root, "client_exe");
    config.require_signed_client = root.find("require_signed_client")
                                       ? root.find("require_signed_client")->as_bool(true)
                                       : true;
    config.require_platform_signature =
        root.find("require_platform_signature")
            ? root.find("require_platform_signature")->as_bool(false)
            : false;
    config.require_notarization = root.find("require_notarization")
                                      ? root.find("require_notarization")->as_bool(false)
                                      : false;
    config.require_signing_identity =
        root.find("require_signing_identity")
            ? root.find("require_signing_identity")->as_bool(false)
            : false;

    if (const json::Value *keys = root.find("public_keys"); keys && keys->is_array()) {
        for (const auto &key : keys->children) {
            if (key.is_string())
                config.manifest_public_keys.push_back(key.string);
        }
    }

    constexpr std::uint64_t kMissing = static_cast<std::uint64_t>(-1);
    if (const json::Value *uid = root.find("relaunch_uid"); uid && uid->as_u64(kMissing) != kMissing)
        config.relaunch_uid = static_cast<std::uint32_t>(uid->as_u64());
    if (const json::Value *gid = root.find("relaunch_gid"); gid && gid->as_u64(kMissing) != kMissing)
        config.relaunch_gid = static_cast<std::uint32_t>(gid->as_u64());

    auto valid = validate_helper_config(config);
    if (!valid)
        return valid.error();
    return config;
}

std::string helper_config_json(const HelperConfig &config)
{
    json::Value root = json::Value::make_object();
    root.set("install_root", json::Value::make_string(config.install_root.string()));
    root.set("service_name", json::Value::make_string(config.service_name));
    root.set("client_identifier", json::Value::make_string(config.client_identifier));
    root.set("client_team_id", json::Value::make_string(config.client_team_id));
    root.set("client_exe", json::Value::make_string(config.client_exe));
    root.set("require_signed_client", json::Value::make_bool(config.require_signed_client));
    root.set("require_platform_signature",
             json::Value::make_bool(config.require_platform_signature));
    root.set("require_notarization", json::Value::make_bool(config.require_notarization));
    root.set("require_signing_identity",
             json::Value::make_bool(config.require_signing_identity));

    json::Value keys = json::Value::make_array();
    for (const auto &key : config.manifest_public_keys)
        keys.children.push_back(json::Value::make_string(key));
    root.set("public_keys", std::move(keys));

    if (config.relaunch_uid)
        root.set("relaunch_uid",
                 json::Value::make_number(static_cast<double>(*config.relaunch_uid)));
    if (config.relaunch_gid)
        root.set("relaunch_gid",
                 json::Value::make_number(static_cast<double>(*config.relaunch_gid)));
    return json::dump(root, 0);
}

Result<HelperRequest> parse_helper_request(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed)
        return make_error(ErrorCode::InvalidState, "助手请求不是合法 JSON", "helper");
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidState, "助手请求必须是 JSON 对象", "helper");

    const json::Value *protocol = root.find("relayup");
    if (!protocol || protocol->as_u64(0) != static_cast<std::uint64_t>(kHelperProtocolVersion)) {
        return make_error(ErrorCode::InvalidState, "助手协议版本不匹配", "helper");
    }
    if (member_string(root, "action") != "apply")
        return make_error(ErrorCode::InvalidState, "助手只接受 apply 动作", "helper");

    const std::string journal = member_string(root, "journal");
    if (journal.empty())
        return make_error(ErrorCode::InvalidState, "助手请求缺少 journal 路径", "helper");
    const std::filesystem::path path(journal);
    if (!path.is_absolute())
        return make_error(ErrorCode::InvalidState, "journal 必须是绝对路径", "helper");
    if (path == path.root_path())
        return make_error(ErrorCode::InvalidState, "journal 不能是根目录", "helper");

    HelperRequest request;
    request.journal_path = path.lexically_normal();
    return request;
}

std::string helper_request_json(const std::filesystem::path &journal_path)
{
    json::Value root = json::Value::make_object();
    root.set("relayup", json::Value::make_number(kHelperProtocolVersion));
    root.set("action", json::Value::make_string("apply"));
    root.set("journal", json::Value::make_string(journal_path.string()));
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
    if (!parsed)
        return make_error(ErrorCode::Internal, "助手响应不是合法 JSON", "helper");
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::Internal, "助手响应必须是 JSON 对象", "helper");

    const json::Value *protocol = root.find("relayup");
    if (!protocol || protocol->as_u64(0) != static_cast<std::uint64_t>(kHelperProtocolVersion))
        return make_error(ErrorCode::Internal, "助手响应协议版本不匹配", "helper");

    HelperReply reply;
    const json::Value *ok = root.find("ok");
    reply.ok = ok && ok->as_bool(false);
    reply.code = member_string(root, "code");
    reply.message = member_string(root, "message");
    return reply;
}

Result<void> validate_helper_journal(const HelperConfig &config, const Journal &journal)
{
    auto valid_config = validate_helper_config(config);
    if (!valid_config)
        return valid_config;

    // 特权服务绝不能执行没有签名清单绑定的旧 journal。
    if (journal.manifest_raw.empty() || journal.manifest_signature.empty()) {
        return make_error(ErrorCode::InvalidJournal,
                          "特权助手拒绝没有签名清单绑定的 journal", "helper");
    }
    return validate_helper_request(journal, config.install_root);
}

} // namespace relayup
