#include "relayup/verifier.h"

#include "relayup/base64.h"

#include <string>
#include <vector>

extern "C" {
#include "tweetnacl.h"
}

namespace relayup {

Ed25519Verifier::Ed25519Verifier(std::array<unsigned char, 32> public_key)
    : public_key_(public_key)
{
}

Result<Ed25519Verifier> Ed25519Verifier::from_base64(std::string_view public_key_base64)
{
    auto decoded = base64_decode(public_key_base64);
    if (!decoded)
        return decoded.error();
    if (decoded.value().size() != 32)
        return make_error(ErrorCode::SignatureInvalid, "Ed25519 公钥必须是 32 字节", "verify");

    std::array<unsigned char, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = decoded.value()[i];
    return Ed25519Verifier(key);
}

Result<void> Ed25519Verifier::verify(std::string_view message,
                                     std::string_view signature_base64) const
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
                         public_key_.data())
        != 0) {
        return make_error(ErrorCode::SignatureInvalid,
                          "Ed25519 签名验证失败（公钥不匹配或内容被改动）", "verify");
    }
    return {};
}

} // namespace relayup
