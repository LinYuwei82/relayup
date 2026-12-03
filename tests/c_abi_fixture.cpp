// 为纯 C ABI 冒烟测试准备离线 feed：生成 Ed25519 密钥、payload 目录、
// 签名清单位于 <root>/feed，公钥写入 <root>/public_key.txt。
#include "relayup/envelope.h"
#include "relayup/sha256.h"
#include "relayup/signer.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

bool write_file(const std::filesystem::path &path, const std::string &text)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
    return static_cast<bool>(output);
}

} // namespace

int main(int argc, char **argv)
{
    if (argc != 2) {
        std::cerr << "usage: relayup_c_abi_fixture <root>\n";
        return 2;
    }
    const std::filesystem::path root = argv[1];
    std::error_code ec;
    std::filesystem::remove_all(root, ec);

    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    std::filesystem::create_directories(payload, ec);
    std::filesystem::create_directories(install, ec);
    if (ec) {
        std::cerr << "create fixture directories failed: " << ec.message() << "\n";
        return 1;
    }
    if (!write_file(payload / "app.txt", "v2\n") || !write_file(install / "app.txt", "v1\n")) {
        std::cerr << "write fixture files failed\n";
        return 1;
    }

    auto tree_hash = relayup::sha256_tree(payload);
    if (!tree_hash.ok()) {
        std::cerr << "hash payload failed: " << tree_hash.error().message << "\n";
        return 1;
    }
    auto key = relayup::generate_ed25519_keypair();
    if (!key.ok()) {
        std::cerr << "generate key failed: " << key.error().message << "\n";
        return 1;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    if (!signature.ok()) {
        std::cerr << "sign manifest failed: " << signature.error().message << "\n";
        return 1;
    }
    auto envelope = relayup::serialize_envelope(manifest, signature.value());
    if (!envelope.ok()) {
        std::cerr << "seal manifest failed: " << envelope.error().message << "\n";
        return 1;
    }
    if (!write_file(feed / "manifest.json", envelope.value() + "\n") ||
        !write_file(root / "public_key.txt", key.value().public_key_base64() + "\n")) {
        std::cerr << "write fixture output failed\n";
        return 1;
    }
    return 0;
}
