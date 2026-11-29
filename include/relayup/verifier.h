#pragma once

#include "relayup/result.h"

#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

// 只依赖抽象，不绑定 OpenSSL / TweetNaCl。
// 真实项目应把 Ed25519 公钥编译进更新器和主程序，绝不从清单里动态取公钥。
class SignatureVerifier {
public:
    virtual ~SignatureVerifier() = default;

    // message: 清单或产物的原始字节；signature: base64 文本。
    virtual Result<void> verify(std::string_view message,
                                std::string_view signature_base64) const = 0;

    // 验证并返回实际使用的密钥 id（密钥没有 id 时返回空字符串）。
    // declared_key_id 非空时表示调用方要求只接受该 id 的密钥；
    // 默认实现忽略该约束，仅用于兼容旧的自定义 verifier。
    virtual Result<std::string> verify_with_key_id(std::string_view declared_key_id,
                                                   std::string_view message,
                                                   std::string_view signature_base64) const
    {
        (void)declared_key_id;
        auto verified = verify(message, signature_base64);
        if (!verified)
            return verified.error();
        return std::string{};
    }
};

// 可信 Ed25519 公钥。id 用于清单 key_id 精确匹配；revoked 表示只用于诊断，
// 不再接受该密钥签出的任何内容。
struct Ed25519PublicKey {
    std::string id;
    std::array<unsigned char, 32> public_key{};
    bool revoked = false;
};

// 解析 "id=base64" 或 "base64"；前缀 "!" 表示该密钥已吊销（"!id=base64"）。
// 不带 id 的形式用于兼容旧部署。
Result<Ed25519PublicKey> parse_ed25519_public_key(std::string_view spec);

// 公钥指纹：SHA-256(32 字节公钥) 的前 32 个十六进制字符，适合作为 key id。
std::string ed25519_key_id(const std::array<unsigned char, 32> &public_key);

// TweetNaCl Ed25519 验签。签名覆盖的是调用方传入的原始字节，
// 不做 JSON 规范化；发布端必须对完全相同的字节签名。
class Ed25519Verifier final : public SignatureVerifier {
public:
    explicit Ed25519Verifier(std::array<unsigned char, 32> public_key,
                             std::string key_id = {});

    // 公钥为 32 字节的 base64。
    static Result<Ed25519Verifier> from_base64(std::string_view public_key_base64);

    Result<void> verify(std::string_view message,
                        std::string_view signature_base64) const override;

    // 声明了 key_id 时必须与自身 id 一致，否则按未知密钥拒绝。
    Result<std::string> verify_with_key_id(std::string_view declared_key_id,
                                           std::string_view message,
                                           std::string_view signature_base64) const override;

    const std::string &key_id() const { return key_id_; }
    const std::array<unsigned char, 32> &public_key() const { return public_key_; }

private:
    std::array<unsigned char, 32> public_key_{};
    std::string key_id_;
};

// 多公钥：轮换期间同时信任新旧密钥。
// - 清单声明 key_id：只允许该 id，且必须存在、未吊销；
// - 清单未声明 key_id：依次尝试所有未吊销密钥（旧清单兼容）。
class Ed25519Keyring final : public SignatureVerifier {
public:
    Ed25519Keyring() = default;

    // specs 每项为 "id=base64" 或 "base64"；重复的非空 id 会被拒绝。
    static Result<Ed25519Keyring> from_specs(const std::vector<std::string> &specs);
    static Result<Ed25519Keyring> from_keys(std::vector<Ed25519PublicKey> keys);

    Result<void> add(Ed25519PublicKey key);

    Result<void> verify(std::string_view message,
                        std::string_view signature_base64) const override;

    // 返回命中密钥的 id；声明 id 不存在或已吊销时返回 SignatureInvalid。
    Result<std::string> verify_with_key_id(std::string_view declared_key_id,
                                           std::string_view message,
                                           std::string_view signature_base64) const override;

    bool empty() const { return keys_.empty(); }
    std::size_t size() const { return keys_.size(); }
    const std::vector<Ed25519PublicKey> &keys() const { return keys_; }

private:
    std::vector<Ed25519PublicKey> keys_;
};

// 将 "id=base64" 规格列表构造为 keyring；列表为空返回错误。
Result<Ed25519Keyring> make_ed25519_keyring(const std::vector<std::string> &specs);

// 安全默认值：没有接入真实验签时直接拒绝，避免“骨架能跑就等于安全”。
class RejectingVerifier final : public SignatureVerifier {
public:
    Result<void> verify(std::string_view, std::string_view) const override
    {
        return make_error(ErrorCode::SignatureInvalid, "未接入 Ed25519 验签，已拒绝更新",
                          "verify");
    }
};

} // namespace relayup
