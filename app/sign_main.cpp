#include "relayup/argv_utf8.h"
#include "relayup/envelope.h"
#include "relayup/signer.h"
#include "relayup/path_utf8.h"
#include "relayup/verifier.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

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
                 "  relayup_sign keygen [--out <prefix>] [--id <key-id>]\n"
                 "  relayup_sign keyid --public-key <base64>\n"
                 "  relayup_sign sign --key <secret-file> --input <file> [--output <file>]\n"
                 "  relayup_sign verify --public-key <base64> --input <file> "
                 "--signature <file>\n"
                 "  relayup_sign seal --key <secret-file> --input <payload-file> "
                 "[--key-id <id>] [--output <envelope-file>]\n";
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

// 私钥在创建时就限制为 0600，避免先生成再 chmod 的窗口。
// Windows 没有 POSIX 权限位，文件继承父目录 ACL，发布机应限制密钥目录的访问。
bool write_secret_text(const std::filesystem::path &path, const std::string &text)
{
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path());
#ifdef _WIN32
    const int fd = _wopen(path.c_str(), _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY,
                          _S_IREAD | _S_IWRITE);
#else
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
#endif
    if (fd < 0)
        return false;
#ifndef _WIN32
    // 覆盖已有文件时同样收紧权限。
    if (::fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        ::close(fd);
        return false;
    }
#endif
    std::size_t offset = 0;
    while (offset < text.size()) {
#ifdef _WIN32
        const int written = _write(fd, text.data() + offset,
                                   static_cast<unsigned>(text.size() - offset));
#else
        const ssize_t written = ::write(fd, text.data() + offset, text.size() - offset);
#endif
        if (written <= 0) {
#ifdef _WIN32
            _close(fd);
#else
            ::close(fd);
#endif
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
#ifdef _WIN32
    return _close(fd) == 0;
#else
    return ::close(fd) == 0;
#endif
}

int keygen_command(int argc, char **argv)
{
    std::filesystem::path prefix = "relayup-signing-key";
    std::string key_id;
    for (int i = 2; i < argc; ++i) {
        const std::string flag = argv[i];
        if (flag == "--out" && i + 1 < argc)
            prefix = relayup::path_from_utf8(argv[++i]);
        else if (flag == "--id" && i + 1 < argc)
            key_id = argv[++i];
        else
            return usage();
    }

    auto key = relayup::generate_ed25519_keypair();
    if (!key)
        return 1;
    const std::filesystem::path public_path = relayup::path_with_suffix(prefix, ".public");
    const std::filesystem::path secret_path = relayup::path_with_suffix(prefix, ".secret");
    if (!write_text(public_path, key.value().public_key_base64() + "\n") ||
        !write_secret_text(secret_path, key.value().secret_key_base64() + "\n")) {
        std::cerr << "failed to write key files\n";
        return 1;
    }
    const std::string fingerprint = relayup::ed25519_key_id(key.value().public_key);
    std::cout << "public_key=" << key.value().public_key_base64() << "\n";
    std::cout << "key_id=" << (key_id.empty() ? fingerprint : key_id) << "\n";
    // 直接可作为 --public-key 的规格；轮换时配合旧密钥一起下发。
    std::cout << "public_key_spec=" << (key_id.empty() ? fingerprint : key_id) << "="
              << key.value().public_key_base64() << "\n";
    std::cout << "public_file=" << relayup::path_to_utf8(public_path) << "\n";
    std::cout << "secret_file=" << relayup::path_to_utf8(secret_path) << "\n";
    return 0;
}

struct SignArgs {
    std::filesystem::path key_path;
    std::filesystem::path input_path;
    std::filesystem::path output_path;
    std::string public_key;
    std::filesystem::path signature_path;
    std::string key_id;
};

bool parse_sign_args(int argc, char **argv, SignArgs &args)
{
    for (int i = 2; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::filesystem::path &out) {
            if (i + 1 >= argc)
                return false;
            out = relayup::path_from_utf8(argv[++i]);
            return true;
        };
        if (flag == "--key") {
            if (!next(args.key_path))
                return false;
        } else if (flag == "--input") {
            if (!next(args.input_path))
                return false;
        } else if (flag == "--output") {
            if (!next(args.output_path))
                return false;
        } else if (flag == "--signature") {
            if (!next(args.signature_path))
                return false;
        } else if (flag == "--public-key") {
            if (i + 1 >= argc)
                return false;
            args.public_key = argv[++i];
        } else if (flag == "--key-id") {
            if (i + 1 >= argc)
                return false;
            args.key_id = argv[++i];
        } else {
            return false;
        }
    }
    return true;
}

int sign_command(const SignArgs &args)
{
    if (args.key_path.empty())
        return usage();

    const std::string message = read_text(args.input_path);
    auto key = relayup::ed25519_keypair_from_secret_base64(trim(read_text(args.key_path)));
    if (!key) {
        std::cerr << "invalid secret key: " << key.error().message << "\n";
        return 1;
    }
    auto signature = relayup::ed25519_sign(key.value(), message);
    if (!signature) {
        std::cerr << "sign failed: " << signature.error().message << "\n";
        return 1;
    }
    if (args.output_path.empty()) {
        std::cout << signature.value() << "\n";
    } else if (!write_text(args.output_path, signature.value() + "\n")) {
        std::cerr << "failed to write signature\n";
        return 1;
    }
    return 0;
}

int seal_command(const SignArgs &args)
{
    if (args.key_path.empty() || args.input_path.empty())
        return usage();

    const std::string payload = read_text(args.input_path);
    auto key = relayup::ed25519_keypair_from_secret_base64(trim(read_text(args.key_path)));
    if (!key) {
        std::cerr << "invalid secret key: " << key.error().message << "\n";
        return 1;
    }
    auto signature = relayup::ed25519_sign(key.value(), payload);
    if (!signature) {
        std::cerr << "sign failed: " << signature.error().message << "\n";
        return 1;
    }
    // key_id 仅在显式 --key-id 时写入。缺省不声明 = 验签接受任一可信公钥，
    // 与旧签名清单语义一致；需要按 id 绑定时由调用方显式指定。
    auto envelope = relayup::serialize_envelope(payload, signature.value(), args.key_id);
    if (!envelope) {
        std::cerr << "seal failed: " << envelope.error().message << "\n";
        return 1;
    }
    if (args.output_path.empty()) {
        std::cout << envelope.value() << "\n";
    } else if (!write_text(args.output_path, envelope.value() + "\n")) {
        std::cerr << "failed to write envelope\n";
        return 1;
    }
    return 0;
}

int verify_command(const SignArgs &args)
{
    if (args.public_key.empty() || args.signature_path.empty())
        return usage();

    const std::string message = read_text(args.input_path);
    auto verifier = relayup::Ed25519Verifier::from_base64(args.public_key);
    if (!verifier) {
        std::cerr << "invalid public key: " << verifier.error().message << "\n";
        return 1;
    }
    auto verified = verifier.value().verify(message, trim(read_text(args.signature_path)));
    if (!verified) {
        std::cerr << "signature invalid: " << verified.error().message << "\n";
        return 1;
    }
    std::cout << "signature ok\n";
    return 0;
}

int keyid_command(const SignArgs &args)
{
    if (!args.public_key.empty()) {
        auto verifier = relayup::Ed25519Verifier::from_base64(args.public_key);
        if (!verifier) {
            std::cerr << "invalid public key: " << verifier.error().message << "\n";
            return 1;
        }
        std::cout << relayup::ed25519_key_id(verifier.value().public_key()) << "\n";
        return 0;
    }
    if (!args.key_path.empty()) {
        auto key =
            relayup::ed25519_keypair_from_secret_base64(trim(read_text(args.key_path)));
        if (!key) {
            std::cerr << "invalid secret key: " << key.error().message << "\n";
            return 1;
        }
        std::cout << relayup::ed25519_key_id(key.value().public_key) << "\n";
        return 0;
    }
    return usage();
}

} // namespace

static int real_main(int argc, char **argv)
{
    if (argc < 2)
        return usage();
    const std::string command = argv[1];
    if (command == "keygen")
        return keygen_command(argc, argv);
    if (command != "sign" && command != "verify" && command != "keyid" && command != "seal")
        return usage();

    SignArgs args;
    if (!parse_sign_args(argc, argv, args))
        return usage();
    if (command == "keyid")
        return keyid_command(args);
    if (command == "seal")
        return seal_command(args);
    if (args.input_path.empty())
        return usage();
    return command == "sign" ? sign_command(args) : verify_command(args);
}

#if defined(_WIN32)
int wmain(int argc, wchar_t **argv)
{
    auto args = relayup::utf8_args(argc, argv);
    if (!args.ok) {
        std::cerr << "参数不是有效的 UTF-16 序列\n";
        return 2;
    }
    return real_main(args.argc(), args.argv());
}
#else
int main(int argc, char **argv)
{
    return real_main(argc, argv);
}
#endif
