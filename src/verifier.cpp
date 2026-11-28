#include "relayup/verifier.h"

#include <cstdlib>
#include <string>
#include <vector>

extern "C" {
#include "tweetnacl.h"
}

namespace relayup {
namespace {

int base64_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

Result<std::vector<unsigned char>> base64_decode(std::string_view text)
{
    std::string cleaned;
    for (const char c : text) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
            continue;
        cleaned.push_back(c);
    }
    if (cleaned.empty() || cleaned.size() % 4 != 0)
        return make_error(ErrorCode::SignatureInvalid, "签名不是合法 base64", "verify");

    std::vector<unsigned char> output;
    output.reserve(cleaned.size() / 4 * 3);
    for (std::size_t i = 0; i < cleaned.size(); i += 4) {
        const char c0 = cleaned[i];
        const char c1 = cleaned[i + 1];
        const char c2 = cleaned[i + 2];
        const char c3 = cleaned[i + 3];
        if (c0 == '=' || c1 == '=')
            return make_error(ErrorCode::SignatureInvalid, "签名 base64 填充非法", "verify");

        const int v0 = base64_value(c0);
        const int v1 = base64_value(c1);
        const int v2 = c2 == '=' ? 0 : base64_value(c2);
        const int v3 = c3 == '=' ? 0 : base64_value(c3);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0)
            return make_error(ErrorCode::SignatureInvalid, "签名 base64 含非法字符", "verify");

        output.push_back(static_cast<unsigned char>((v0 << 2) | (v1 >> 4)));
        if (c2 != '=')
            output.push_back(static_cast<unsigned char>(((v1 & 0x0f) << 4) | (v2 >> 2)));
        if (c3 != '=')
            output.push_back(static_cast<unsigned char>(((v2 & 0x03) << 6) | v3));
        if ((c2 == '=' || c3 == '=') && i + 4 != cleaned.size())
            return make_error(ErrorCode::SignatureInvalid, "签名 base64 填充位置非法", "verify");
    }
    return output;
}

} // namespace

// TweetNaCl 只在生成密钥时调用 randombytes；本框架只验签。
extern "C" void randombytes(unsigned char *, unsigned long long)
{
    std::abort();
}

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
