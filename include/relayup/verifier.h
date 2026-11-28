#pragma once

#include "relayup/result.h"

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
