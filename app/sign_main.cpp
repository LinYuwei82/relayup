#include "relayup/signer.h"
#include "relayup/verifier.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

std::string trim(std::string text)
{
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' ||
                             text.back() == ' ' || text.back() == '\t'))
        text.pop_back();
    return text;
}

int usage()
{
    std::cerr << "usage:\n"
                 "  relayup_sign keygen [--out <prefix>]\n"
                 "  relayup_sign sign --key <secret-file> --input <file> [--output <file>]\n"
                 "  relayup_sign verify --public-key <base64> --input <file> "
                 "--signature <file>\n";
    return 2;
}

bool write_text(const std::filesystem::path &path, const std::string &text)
{
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
    return static_cast<bool>(output);
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 2)
        return usage();
    const std::string command = argv[1];

    if (command == "keygen") {
        std::filesystem::path prefix = "relayup-signing-key";
        for (int i = 2; i < argc; ++i) {
            const std::string flag = argv[i];
            if (flag == "--out" && i + 1 < argc)
                prefix = argv[++i];
            else
                return usage();
        }
        auto key = relayup::generate_ed25519_keypair();
        if (!key)
            return 1;
        const std::filesystem::path public_path = prefix.string() + ".public";
        const std::filesystem::path secret_path = prefix.string() + ".secret";
        if (!write_text(public_path, key.value().public_key_base64() + "\n") ||
            !write_text(secret_path, key.value().secret_key_base64() + "\n")) {
            std::cerr << "failed to write key files\n";
            return 1;
        }
        std::cout << "public_key=" << key.value().public_key_base64() << "\n";
        std::cout << "public_file=" << public_path.string() << "\n";
        std::cout << "secret_file=" << secret_path.string() << "\n";
        return 0;
    }

    std::filesystem::path key_path;
    std::filesystem::path input_path;
    std::filesystem::path output_path;
    std::string public_key;
    std::filesystem::path signature_path;

    for (int i = 2; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::filesystem::path &out) {
            if (i + 1 >= argc)
                return false;
            out = argv[++i];
            return true;
        };
        if (flag == "--key") {
            if (!next(key_path))
                return usage();
        } else if (flag == "--input") {
            if (!next(input_path))
                return usage();
        } else if (flag == "--output") {
            if (!next(output_path))
                return usage();
        } else if (flag == "--signature") {
            if (!next(signature_path))
                return usage();
        } else if (flag == "--public-key") {
            if (i + 1 >= argc)
                return usage();
            public_key = argv[++i];
        } else {
            return usage();
        }
    }

    if (input_path.empty())
        return usage();
    const std::string message = read_text(input_path);

    if (command == "sign") {
        if (key_path.empty())
            return usage();
        auto key = relayup::ed25519_keypair_from_secret_base64(trim(read_text(key_path)));
        if (!key) {
            std::cerr << "invalid secret key: " << key.error().message << "\n";
            return 1;
        }
        auto signature = relayup::ed25519_sign(key.value(), message);
        if (!signature) {
            std::cerr << "sign failed: " << signature.error().message << "\n";
            return 1;
        }
        if (output_path.empty()) {
            std::cout << signature.value() << "\n";
        } else if (!write_text(output_path, signature.value() + "\n")) {
            std::cerr << "failed to write signature\n";
            return 1;
        }
        return 0;
    }

    if (command == "verify") {
        if (public_key.empty() || signature_path.empty())
            return usage();
        auto verifier = relayup::Ed25519Verifier::from_base64(public_key);
        if (!verifier) {
            std::cerr << "invalid public key: " << verifier.error().message << "\n";
            return 1;
        }
        auto verified =
            verifier.value().verify(message, trim(read_text(signature_path)));
        if (!verified) {
            std::cerr << "signature invalid: " << verified.error().message << "\n";
            return 1;
        }
        std::cout << "signature ok\n";
        return 0;
    }

    return usage();
}
