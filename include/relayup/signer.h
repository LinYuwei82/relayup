#pragma once

#include "relayup/result.h"

#include <array>
#include <string>
#include <string_view>

namespace relayup {

// Ed25519 密钥对。public_key 32 字节，secret_key 为 TweetNaCl 的 64 字节格式
// （前 32 字节 seed，后 32 字节公钥）。
struct Ed25519KeyPair {
    std::array<unsigned char, 32> public_key{};
    std::array<unsigned char, 64> secret_key{};

    std::string public_key_base64() const;
    std::string secret_key_base64() const;
};

Result<Ed25519KeyPair> generate_ed25519_keypair();
Result<Ed25519KeyPair> ed25519_keypair_from_secret_base64(std::string_view secret_base64);

// 对原始字节签名，返回 64 字节签名的 base64。签名不做任何规范化。
Result<std::string> ed25519_sign(const Ed25519KeyPair &key, std::string_view message);

} // namespace relayup
