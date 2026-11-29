// Linux 特权助手：systemd 以 root 启动，监听 Unix domain socket。
// 协议与 macOS/Windows 相同：4 字节大端长度 + helper_request_json，回复同样带长度前缀。

#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
#include "relayup/journal.h"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace relayup;

constexpr std::uint32_t kMaxMessage = 1024 * 1024;

struct Args {
    std::filesystem::path config;
    std::optional<std::filesystem::path> socket_path;
    bool check_only = false;
};

std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

bool parse_args(int argc, char **argv, Args &args)
{
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc)
                return false;
            out = argv[++i];
            return true;
        };
        std::string value;
        if (flag == "--config") {
            if (!next(value))
                return false;
            args.config = value;
        } else if (flag == "--socket") {
            if (!next(value))
                return false;
            args.socket_path = std::filesystem::path(value);
        } else if (flag == "--check") {
            args.check_only = true;
        } else {
            return false;
        }
    }
    if (args.config.empty())
        args.config = "/etc/relayup/helper.json";
    return true;
}

bool read_full(int fd, void *buffer, std::size_t size)
{
    auto *data = static_cast<unsigned char *>(buffer);
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t got = ::read(fd, data + offset, size - offset);
        if (got == 0)
            return false;
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        offset += static_cast<std::size_t>(got);
    }
    return true;
}

bool write_full(int fd, const void *buffer, std::size_t size)
{
    const auto *data = static_cast<const unsigned char *>(buffer);
    std::size_t offset = 0;
    while (offset < size) {
        const ssize_t sent = ::write(fd, data + offset, size - offset);
        if (sent < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        offset += static_cast<std::size_t>(sent);
    }
    return true;
}

bool peer_allowed(int fd, const HelperConfig &config, std::string &reason)
{
    struct ucred credentials {};
    socklen_t length = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0) {
        reason = "无法读取客户端凭据";
        return false;
    }
    if (credentials.uid == 0)
        return true;
    if (config.relaunch_uid && credentials.uid == *config.relaunch_uid)
        return true;
    reason = "客户端 uid " + std::to_string(credentials.uid) + " 不被允许";
    return false;
}

void handle_client(int fd, const HelperConfig &config)
{
    HelperReply reply;
    std::string reason;
    if (!peer_allowed(fd, config, reason)) {
        reply.code = "PermissionDenied";
        reply.message = reason;
    } else {
        std::uint32_t network_size = 0;
        if (!read_full(fd, &network_size, sizeof(network_size))) {
            reply.code = "InvalidState";
            reply.message = "请求缺少长度前缀";
        } else {
            const std::uint32_t size = ntohl(network_size);
            if (size < 2 || size > kMaxMessage) {
                reply.code = "InvalidState";
                reply.message = "请求长度非法";
            } else {
                std::string payload(size, '\0');
                if (!read_full(fd, payload.data(), size)) {
                    reply.code = "InvalidState";
                    reply.message = "请求被截断";
                } else {
                    auto request = parse_helper_request(payload);
                    if (!request) {
                        reply.code = to_string(request.error().code);
                        reply.message = request.error().message;
                    } else {
                        auto journal = read_journal(request.value().journal_path);
                        if (!journal) {
                            reply.code = to_string(journal.error().code);
                            reply.message = journal.error().message;
                        } else {
                            auto boundary =
                                validate_helper_journal(config, journal.value());
                            if (!boundary) {
                                reply.code = to_string(boundary.error().code);
                                reply.message = boundary.error().message;
                            } else {
                                ApplyOptions options;
                                options.expected_install_root = config.install_root;
                                options.enforce_helper_boundary = true;
                                options.manifest_public_keys =
                                    config.manifest_public_keys;
                                options.require_platform_signature =
                                    config.require_platform_signature;
                                options.require_notarization = config.require_notarization;
                                options.require_signing_identity =
                                    config.require_signing_identity;
                                options.relaunch_uid = config.relaunch_uid;
                                options.relaunch_gid = config.relaunch_gid;
                                auto applied = apply_journal(
                                    journal.take(), request.value().journal_path,
                                    options);
                                if (!applied) {
                                    reply.code = to_string(applied.error().code);
                                    reply.message = applied.error().message;
                                } else {
                                    reply.ok = true;
                                    reply.code = "None";
                                    reply.message = "applied";
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    const std::string text = helper_reply_json(reply);
    const std::uint32_t network_size = htonl(static_cast<std::uint32_t>(text.size()));
    (void)write_full(fd, &network_size, sizeof(network_size));
    (void)write_full(fd, text.data(), text.size());
    std::cerr << (reply.ok ? "[relayup-helper] apply committed\n"
                           : "[relayup-helper] rejected: " + reply.message + "\n");
}

int serve(const HelperConfig &config, const std::filesystem::path &socket_path)
{
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        std::cerr << "socket 创建失败: " << std::strerror(errno) << '\n';
        return 1;
    }

    std::error_code ec;
    if (std::filesystem::exists(socket_path, ec)) {
        if (!std::filesystem::is_socket(socket_path, ec)) {
            std::cerr << "拒绝覆盖非 socket 文件: " << socket_path << '\n';
            ::close(fd);
            return 1;
        }
        std::filesystem::remove(socket_path, ec);
    }
    std::filesystem::create_directories(socket_path.parent_path(), ec);

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socket_path.string().size() >= sizeof(address.sun_path)) {
        std::cerr << "socket 路径过长: " << socket_path << '\n';
        ::close(fd);
        return 1;
    }
    std::strncpy(address.sun_path, socket_path.c_str(), sizeof(address.sun_path) - 1);

    if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        std::cerr << "bind 失败: " << std::strerror(errno) << '\n';
        ::close(fd);
        return 1;
    }
    ::chmod(socket_path.c_str(), 0660);
    if (config.relaunch_gid)
        (void)::chown(socket_path.c_str(), 0, static_cast<gid_t>(*config.relaunch_gid));
    if (::listen(fd, 16) != 0) {
        std::cerr << "listen 失败: " << std::strerror(errno) << '\n';
        ::close(fd);
        return 1;
    }

    std::cerr << "[relayup-helper] listening on " << socket_path << " for "
              << config.install_root << '\n';
    for (;;) {
        const int client = ::accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (errno == EINTR)
                continue;
            std::cerr << "accept 失败: " << std::strerror(errno) << '\n';
            continue;
        }
        handle_client(client, config);
        ::close(client);
    }
}

} // namespace

int main(int argc, char **argv)
{
    try {
        Args args;
        if (!parse_args(argc, argv, args)) {
            std::cerr << "usage: relayup_helper --config <path> [--socket <path>] [--check]\n";
            return 2;
        }

        const std::string text = read_text(args.config);
        if (text.empty()) {
            std::cerr << "无法读取助手配置: " << args.config << '\n';
            return 2;
        }
        auto config = parse_helper_config(text);
        if (!config) {
            std::cerr << "助手配置非法: " << config.error().message << '\n';
            return 2;
        }

        const std::filesystem::path socket_path =
            args.socket_path ? *args.socket_path
                             : std::filesystem::path(config.value().service_name);
        if (!socket_path.is_absolute()) {
            std::cerr << "Linux 服务名必须是绝对 socket 路径: " << socket_path << '\n';
            return 2;
        }
        if (args.check_only) {
            std::cout << "helper config ok: " << config.value().install_root << " -> "
                      << socket_path << '\n';
            return 0;
        }
        if (::geteuid() != 0) {
            std::cerr << "特权助手必须以 root 运行\n";
            return 1;
        }
        return serve(config.value(), socket_path);
    } catch (const std::exception &error) {
        std::cerr << "fatal: " << error.what() << '\n';
        return 1;
    }
}
