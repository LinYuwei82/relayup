#include "relayup/verifier.h"

#include "relayup/base64.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <string>
#include <vector>

extern "C" {
#include "tweetnacl.h"
}

namespace relayup {
namespace {

Result<std::array<unsigned char, 32>> decode_public_key(std::string_view base64_text,
                                                        std::string_view stage)
{
    auto decoded = base64_decode(base64_text);
    if (!decoded)
        return decoded.error();
    if (decoded.value().size() != 32)
        return make_error(ErrorCode::SignatureInvalid, "Ed25519 公钥必须是 32 字节",
                          std::string(stage));

    std::array<unsigned char, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = decoded.value()[i];
    return key;
}

Result<void> verify_bytes(const std::array<unsigned char, 32> &public_key,
                          std::string_view message, std::string_view signature_base64)
{
    auto decoded = base64_decode(signature_base64);
    if (!decoded)
        return decoded.error();
    if (decoded.value().size() != 64)
        return make_error(ErrorCode::SignatureInvalid,
                          "Ed25519 签名必须是 64 字节", "verify");

    std::vector<unsigned char> signed_message;
    signed_message.reserve(64 + message.size());
    signed_message.insert(signed_message.end(), decoded.value().begin(), decoded.value().end());
    signed_message.insert(signed_message.end(), message.begin(), message.end());

    // crypto_sign_open 会把整个 signed message 拷进 m，因此 m 按 smlen 分配。
    std::vector<unsigned char> plain(signed_message.size());
    unsigned long long plain_size = 0;
    if (crypto_sign_open(plain.data(), &plain_size, signed_message.data(),
                         static_cast<unsigned long long>(signed_message.size()),
                         public_key.data())
        != 0) {
        return make_error(ErrorCode::SignatureInvalid,
                          "Ed25519 签名验证失败（公钥不匹配或内容被改动）", "verify");
    }
    return {};
}

std::string trim_space(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' ||
                             text.back() == '\n' || text.back() == '\r'))
        text.remove_suffix(1);
    return std::string(text);
}

} // namespace

Result<Ed25519PublicKey> parse_ed25519_public_key(std::string_view spec)
{
    while (!spec.empty() && (spec.front() == ' ' || spec.front() == '\t'))
        spec.remove_prefix(1);
    while (!spec.empty() && (spec.back() == ' ' || spec.back() == '\t' ||
                             spec.back() == '\n' || spec.back() == '\r'))
        spec.remove_suffix(1);
    if (spec.empty())
        return make_error(ErrorCode::SignatureInvalid, "公钥规格为空", "verify");

    Ed25519PublicKey key;
    if (spec.front() == '!') {
        key.revoked = true;
        spec.remove_prefix(1);
    }

    const std::size_t equal = spec.find('=');
    std::string_view key_base64 = spec;
    if (equal != std::string_view::npos) {
        // base64 自身的尾部填充也是 '='；只有其后还有非 '=' 内容时才视为 id 分隔符。
        const std::string_view tail = spec.substr(equal + 1);
        bool tail_is_padding = true;
        for (const char c : tail) {
            if (c != '=') {
                tail_is_padding = false;
                break;
            }
        }
        if (!tail_is_padding) {
            key.id = trim_space(spec.substr(0, equal));
            key_base64 = tail;
            if (key.id.empty())
                return make_error(ErrorCode::SignatureInvalid, "公钥 key id 不能为空",
                                  "verify");
        }
    }

    auto decoded = decode_public_key(key_base64, "verify");
    if (!decoded)
        return decoded.error();
    key.public_key = decoded.take();
    return key;
}

std::string ed25519_key_id(const std::array<unsigned char, 32> &public_key)
{
    const std::string digest = sha256_hex(std::string_view(
        reinterpret_cast<const char *>(public_key.data()), public_key.size()));
    return digest.substr(0, 32);
}

Ed25519Verifier::Ed25519Verifier(std::array<unsigned char, 32> public_key, std::string key_id)
    : public_key_(public_key), key_id_(std::move(key_id))
{
}

Result<Ed25519Verifier> Ed25519Verifier::from_base64(std::string_view public_key_base64)
{
    auto decoded = decode_public_key(public_key_base64, "verify");
    if (!decoded)
        return decoded.error();
    return Ed25519Verifier(decoded.take());
}

Result<void> Ed25519Verifier::verify(std::string_view message,
                                     std::string_view signature_base64) const
{
    return verify_bytes(public_key_, message, signature_base64);
}

Result<std::string> Ed25519Verifier::verify_with_key_id(
    std::string_view declared_key_id, std::string_view message,
    std::string_view signature_base64) const
{
    if (!declared_key_id.empty() && declared_key_id != key_id_)
        return make_error(ErrorCode::SignatureInvalid,
                          "清单声明的签名密钥 id 不在可信列表中：" +
                              std::string(declared_key_id),
                          "verify");
    auto verified = verify(message, signature_base64);
    if (!verified)
        return verified.error();
    return key_id_;
}

Result<Ed25519Keyring> Ed25519Keyring::from_specs(const std::vector<std::string> &specs)
{
    std::vector<Ed25519PublicKey> keys;
    keys.reserve(specs.size());
    for (const auto &spec : specs) {
        auto parsed = parse_ed25519_public_key(spec);
        if (!parsed)
            return parsed.error();
        keys.push_back(parsed.take());
    }
    return from_keys(std::move(keys));
}

Result<Ed25519Keyring> Ed25519Keyring::from_keys(std::vector<Ed25519PublicKey> keys)
{
    Ed25519Keyring ring;
    for (auto &key : keys) {
        auto added = ring.add(std::move(key));
        if (!added)
            return added.error();
    }
    return ring;
}

Result<void> Ed25519Keyring::add(Ed25519PublicKey key)
{
    if (!key.id.empty()) {
        for (const auto &existing : keys_) {
            if (existing.id == key.id)
                return make_error(ErrorCode::SignatureInvalid,
                                  "重复的签名密钥 id：" + key.id, "verify");
        }
    }
    keys_.push_back(std::move(key));
    return {};
}

Result<void> Ed25519Keyring::verify(std::string_view message,
                                    std::string_view signature_base64) const
{
    auto identified = verify_with_key_id({}, message, signature_base64);
    if (!identified)
        return identified.error();
    return {};
}

Result<std::string> Ed25519Keyring::verify_with_key_id(
    std::string_view declared_key_id, std::string_view message,
    std::string_view signature_base64) const
{
    if (!declared_key_id.empty()) {
        const auto found = std::find_if(keys_.begin(), keys_.end(),
                                        [&](const Ed25519PublicKey &key) {
                                            return key.id == declared_key_id;
                                        });
        if (found == keys_.end())
            return make_error(ErrorCode::SignatureInvalid,
                              "清单声明的签名密钥 id 不在可信列表中：" +
                                  std::string(declared_key_id),
                              "verify");
        if (found->revoked)
            return make_error(ErrorCode::SignatureInvalid,
                              "签名密钥已吊销：" + std::string(declared_key_id), "verify");
        auto verified = verify_bytes(found->public_key, message, signature_base64);
        if (!verified)
            return verified.error();
        return found->id;
    }

    // 旧清单没有 key_id：轮换期间依次尝试所有仍有效的密钥。
    bool any_active = false;
    for (const auto &key : keys_) {
        if (key.revoked)
            continue;
        any_active = true;
        if (verify_bytes(key.public_key, message, signature_base64).ok())
            return key.id;
    }
    if (!any_active)
        return make_error(ErrorCode::SignatureInvalid, "所有可信签名密钥都已吊销", "verify");
    return make_error(ErrorCode::SignatureInvalid,
                      "清单签名与任何可信公钥都不匹配", "verify");
}

Result<Ed25519Keyring> make_ed25519_keyring(const std::vector<std::string> &specs)
{
    if (specs.empty())
        return make_error(ErrorCode::SignatureInvalid, "没有配置任何可信公钥", "verify");
    return Ed25519Keyring::from_specs(specs);
}

} // namespace relayup
