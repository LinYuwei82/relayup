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

    if (config.require_signed_client && config.client_identifier.empty())
        return make_error(ErrorCode::InvalidState,
                          "助手要求校验客户端签名，但未配置 client identifier", "helper");
    return {};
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
