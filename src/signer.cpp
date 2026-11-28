#include "relayup/signer.h"

#include "relayup/base64.h"

#include <vector>

extern "C" {
#include "tweetnacl.h"
}

namespace relayup {

std::string Ed25519KeyPair::public_key_base64() const
{
    return base64_encode(std::string_view(
                             reinterpret_cast<const char *>(public_key.data()),
                             public_key.size()))
        .value();
}

std::string Ed25519KeyPair::secret_key_base64() const
{
    return base64_encode(std::string_view(
                             reinterpret_cast<const char *>(secret_key.data()),
                             secret_key.size()))
        .value();
}

Result<Ed25519KeyPair> generate_ed25519_keypair()
{
    Ed25519KeyPair key;
    crypto_sign_keypair(key.public_key.data(), key.secret_key.data());
    return key;
}

Result<Ed25519KeyPair> ed25519_keypair_from_secret_base64(std::string_view secret_base64)
{
    auto decoded = base64_decode(secret_base64);
    if (!decoded)
        return decoded.error();
    if (decoded.value().size() != 64)
        return make_error(ErrorCode::InvalidManifest,
                          "Ed25519 私钥必须是 64 字节", "signer");

    Ed25519KeyPair key;
    for (std::size_t i = 0; i < key.secret_key.size(); ++i)
        key.secret_key[i] = decoded.value()[i];
    // TweetNaCl 的 64 字节私钥后 32 字节就是公钥，直接复用，避免再次推导。
    for (std::size_t i = 0; i < key.public_key.size(); ++i)
        key.public_key[i] = key.secret_key[32 + i];
    return key;
}

Result<std::string> ed25519_sign(const Ed25519KeyPair &key, std::string_view message)
{
    std::vector<unsigned char> signed_message(64 + message.size());
    unsigned long long signed_size = 0;
    crypto_sign(signed_message.data(), &signed_size,
                reinterpret_cast<const unsigned char *>(message.data()),
                static_cast<unsigned long long>(message.size()), key.secret_key.data());
    if (signed_size < 64)
        return make_error(ErrorCode::Internal, "Ed25519 签名失败", "signer");
    return base64_encode(std::string_view(
        reinterpret_cast<const char *>(signed_message.data()), 64));
}

} // namespace relayup
