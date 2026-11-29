#include "relayup/helper_protocol.h"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

namespace relayup {

namespace {

constexpr std::uint32_t kMaxMessage = 1024 * 1024;

bool wait_fd(int fd, short events, std::chrono::steady_clock::time_point deadline)
{
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   deadline - std::chrono::steady_clock::now())
                                   .count();
        if (remaining <= 0)
            return false;
        pollfd polled{fd, events, 0};
        const int ready = ::poll(&polled, 1, static_cast<int>(remaining));
        if (ready > 0)
            return (polled.revents & events) != 0 || (polled.revents & (POLLERR | POLLHUP)) != 0;
        if (ready == 0)
            return false;
        if (errno != EINTR)
            return false;
    }
}

bool write_all(int fd, const void *buffer, std::size_t size,
               std::chrono::steady_clock::time_point deadline)
{
    const auto *data = static_cast<const unsigned char *>(buffer);
    std::size_t offset = 0;
    while (offset < size) {
        if (!wait_fd(fd, POLLOUT, deadline))
            return false;
        const ssize_t sent = ::send(fd, data + offset, size - offset, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return false;
        }
        offset += static_cast<std::size_t>(sent);
    }
    return true;
}

bool read_all(int fd, void *buffer, std::size_t size,
              std::chrono::steady_clock::time_point deadline)
{
    auto *data = static_cast<unsigned char *>(buffer);
    std::size_t offset = 0;
    while (offset < size) {
        if (!wait_fd(fd, POLLIN, deadline))
            return false;
        const ssize_t got = ::recv(fd, data + offset, size - offset, 0);
        if (got == 0)
            return false;
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return false;
        }
        offset += static_cast<std::size_t>(got);
    }
    return true;
}

} // namespace

Result<HelperReply> submit_update_to_helper(std::string_view socket_path,
                                            const Journal &update,
                                            const std::filesystem::path &payload_path,
                                            std::chrono::milliseconds timeout)
{
    const std::filesystem::path path(socket_path);
    if (path.empty() || !path.is_absolute())
        return make_error(ErrorCode::InvalidState,
                          "Linux 需要绝对的 helper socket 路径", "helper-client");
    if (payload_path.empty() || !payload_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload 必须是绝对路径", "helper-client");
    auto identity = validate_journal_identity(update);
    if (!identity)
        return identity.error();

    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.string().size() >= sizeof(address.sun_path))
        return make_error(ErrorCode::InvalidState, "helper socket 路径过长", "helper-client");
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return make_error(ErrorCode::Network, "无法创建 Unix socket", "helper-client");
    if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        const int error = errno;
        ::close(fd);
        return make_error(ErrorCode::Network,
                          "连接特权服务失败：" + std::string(std::strerror(error)),
                          "helper-client");
    }

    const auto deadline =
        std::chrono::steady_clock::now() + std::max(timeout, std::chrono::milliseconds{0});
    const std::string payload = helper_request_json(update, payload_path);
    const std::uint32_t network_size = htonl(static_cast<std::uint32_t>(payload.size()));

    Result<HelperReply> result =
        make_error(ErrorCode::Internal, "特权服务请求未完成", "helper-client");
    if (!write_all(fd, &network_size, sizeof(network_size), deadline) ||
        !write_all(fd, payload.data(), payload.size(), deadline)) {
        result = make_error(ErrorCode::Timeout, "向特权服务发送请求失败或超时", "helper-client");
    } else {
        std::uint32_t reply_size = 0;
        if (!read_all(fd, &reply_size, sizeof(reply_size), deadline)) {
            result = make_error(ErrorCode::Timeout, "等待特权服务响应失败或超时",
                                "helper-client");
        } else {
            const std::uint32_t size = ntohl(reply_size);
            if (size < 2 || size > kMaxMessage) {
                result = make_error(ErrorCode::Network, "特权服务响应长度非法",
                                    "helper-client");
            } else {
                std::string text(size, '\0');
                if (!read_all(fd, text.data(), size, deadline)) {
                    result = make_error(ErrorCode::Timeout, "特权服务响应被截断",
                                        "helper-client");
                } else {
                    result = parse_helper_reply(text);
                }
            }
        }
    }

    ::close(fd);
    return result;
}

} // namespace relayup
