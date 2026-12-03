#include "relayup/envelope.h"

#include "relayup/base64.h"
#include "relayup/mini_json.h"
#include "relayup/provider.h"

#include <vector>

namespace relayup {
namespace {

std::string strip_whitespace(std::string_view text)
{
    std::string cleaned;
    cleaned.reserve(text.size());
    for (const char c : text) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
            continue;
        cleaned.push_back(c);
    }
    return cleaned;
}

// base64_decode 允许填充位残留非零比特；重新编码后与去空白输入比对，
// 即可拒绝一切非规范拼写，保证 update_id 等下游哈希输入的表示唯一。
Result<std::string> canonical_base64(std::string_view text, std::string_view stage,
                                     std::size_t max_bytes)
{
    auto decoded = base64_decode(text);
    if (!decoded)
        return decoded.error();
    if (decoded.value().size() > max_bytes)
        return make_error(ErrorCode::InvalidManifest, "base64 内容超出大小上限", std::string(stage));
    const std::string bytes(reinterpret_cast<const char *>(decoded.value().data()),
                            decoded.value().size());
    auto reencoded = base64_encode(bytes);
    if (!reencoded)
        return reencoded.error();
    if (reencoded.value() != strip_whitespace(text))
        return make_error(ErrorCode::InvalidManifest, "不是规范 base64", std::string(stage));
    return bytes;
}

} // namespace

Result<Envelope> parse_envelope(std::string_view text)
{
    auto parsed = json::parse(text);
    if (!parsed)
        return parsed.error();
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidManifest, "信封不是 JSON 对象", "envelope");
    const auto *version = root.find("relayup");
    if (!version)
        return make_error(ErrorCode::Unsupported,
                          "不是 v3 统一信封（缺少 relayup 字段，feed 应发布 seal 生成的信封而非裸清单）",
                          "envelope");
    if (version->as_u64(0) != static_cast<std::uint64_t>(kEnvelopeVersion))
        return make_error(ErrorCode::Unsupported, "信封版本不匹配", "envelope");

    const auto *payload_b64 = root.find("payload_b64");
    const auto *signature_b64 = root.find("signature_b64");
    if (!payload_b64 || !payload_b64->is_string() || payload_b64->string.empty())
        return make_error(ErrorCode::InvalidManifest, "信封缺少 payload_b64", "envelope");
    if (!signature_b64 || !signature_b64->is_string() || signature_b64->string.empty())
        return make_error(ErrorCode::InvalidManifest, "信封缺少 signature_b64", "envelope");
    const auto *key = root.find("key_id");
    if (key && !key->is_string())
        return make_error(ErrorCode::InvalidManifest, "信封 key_id 不是字符串", "envelope");

    auto payload = canonical_base64(payload_b64->string, "envelope", kMaxManifestBytes);
    if (!payload)
        return payload.error();
    auto signature = canonical_base64(signature_b64->string, "envelope", kMaxSignatureBytes);
    if (!signature)
        return signature.error();
    if (signature.value().size() != 64)
        return make_error(ErrorCode::SignatureInvalid, "签名不是 64 字节 Ed25519", "envelope");

    auto signature_text = base64_encode(signature.value());
    if (!signature_text)
        return signature_text.error();

    Envelope envelope;
    envelope.payload = payload.take();
    envelope.signature_b64 = signature_text.take();
    envelope.key_id = key ? key->string : std::string{};
    return envelope;
}

Result<std::string> serialize_envelope(std::string_view payload, std::string_view signature_b64,
                                       std::string_view key_id)
{
    auto signature = canonical_base64(signature_b64, "envelope", kMaxSignatureBytes);
    if (!signature)
        return signature.error();
    if (signature.value().size() != 64)
        return make_error(ErrorCode::SignatureInvalid, "签名不是 64 字节 Ed25519", "envelope");
    auto payload_b64 = base64_encode(payload);
    if (!payload_b64)
        return payload_b64.error();
    auto signature_text = base64_encode(signature.value());
    if (!signature_text)
        return signature_text.error();

    json::Value root = json::Value::make_object();
    root.set("relayup", json::Value::make_number(kEnvelopeVersion));
    root.set("payload_b64", json::Value::make_string(payload_b64.take()));
    root.set("signature_b64", json::Value::make_string(signature_text.take()));
    if (!key_id.empty())
        root.set("key_id", json::Value::make_string(std::string(key_id)));
    return json::dump(root, 2);
}

} // namespace relayup
