#pragma once

#include "relayup/result.h"

#include <array>
#include <string_view>

namespace relayup {

// 只依赖抽象，不绑定 OpenSSL / TweetNaCl。
// 真实项目应把 Ed25519 公钥编译进更新器和主程序，绝不从清单里动态取公钥。
class SignatureVerifier {
public:
    virtual ~SignatureVerifier() = default;

    // message: 清单或产物的原始字节；signature: base64 文本。
    virtual Result<void> verify(std::string_view message,
                                std::string_view signature_base64) const = 0;
};

// TweetNaCl Ed25519 验签。签名覆盖的是调用方传入的原始字节，
// 不做 JSON 规范化；发布端必须对完全相同的字节签名。
class Ed25519Verifier final : public SignatureVerifier {
public:
    explicit Ed25519Verifier(std::array<unsigned char, 32> public_key);

    // 公钥为 32 字节的 base64。
    static Result<Ed25519Verifier> from_base64(std::string_view public_key_base64);

    Result<void> verify(std::string_view message,
                        std::string_view signature_base64) const override;

private:
    std::array<unsigned char, 32> public_key_{};
};

// 安全默认值：没有接入真实验签时直接拒绝，避免“骨架能跑就等于安全”。
class RejectingVerifier final : public SignatureVerifier {
public:
    Result<void> verify(std::string_view, std::string_view) const override
    {
        return make_error(ErrorCode::SignatureInvalid, "未接入 Ed25519 验签，已拒绝更新",
                          "verify");
    }
};

// 仅用于骨架 demo / 单测。签名固定为 "test-signature"。
class TestSignatureVerifier final : public SignatureVerifier {
public:
    Result<void> verify(std::string_view, std::string_view signature) const override
    {
        if (signature == "test-signature")
            return {};
        return make_error(ErrorCode::SignatureInvalid, "测试验签失败", "verify");
    }
};

} // namespace relayup
