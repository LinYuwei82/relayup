#include "relayup/health.h"

#include "fault.h"
#include "health_internal.h"
#include "relayup/mini_json.h"
#include "relayup/process.h"
#include "relayup/sha256.h"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/ucred.h>
#endif

namespace relayup {
namespace {

constexpr std::uint32_t kMaxFrame = 16 * 1024;

std::string env(const char *name)
{
    const char *value = std::getenv(name);
    return value ? value : "";
}

bool wait_fd(int fd, short events, std::chrono::steady_clock::time_point deadline)
{
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0)
            return false;
        pollfd item{fd, events, 0};
        const int ready = ::poll(&item, 1, static_cast<int>(std::min<std::int64_t>(left, 1000)));
        if (ready > 0)
            return (item.revents & events) || (item.revents & (POLLERR | POLLHUP));
        if (ready < 0 && errno != EINTR)
            return false;
    }
}

bool read_full(int fd, void *data, std::size_t size,
               std::chrono::steady_clock::time_point deadline)
{
    auto *out = static_cast<unsigned char *>(data);
    std::size_t done = 0;
    while (done < size) {
        if (!wait_fd(fd, POLLIN, deadline))
            return false;
        const ssize_t got = ::read(fd, out + done, size - done);
        if (got == 0)
            return false;
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return false;
        }
        done += static_cast<std::size_t>(got);
    }
    return true;
}

bool write_full(int fd, const void *data, std::size_t size,
                std::chrono::steady_clock::time_point deadline)
{
    const auto *in = static_cast<const unsigned char *>(data);
    std::size_t done = 0;
    while (done < size) {
        if (!wait_fd(fd, POLLOUT, deadline))
            return false;
        const ssize_t sent = ::send(fd, in + done, size - done, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return false;
        }
        done += static_cast<std::size_t>(sent);
    }
    return true;
}

Result<std::string> read_frame(int fd, std::chrono::steady_clock::time_point deadline)
{
    std::uint32_t network = 0;
    if (!read_full(fd, &network, sizeof(network), deadline))
        return make_error(ErrorCode::Network, "健康帧 EOF 或被截断", "health");
    const std::uint32_t size = ntohl(network);
    if (size < 2 || size > kMaxFrame)
        return make_error(ErrorCode::InvalidState, "健康帧长度非法", "health");
    std::string text(size, '\0');
    if (!read_full(fd, text.data(), size, deadline))
        return make_error(ErrorCode::Network, "健康帧正文被截断", "health");
    return text;
}

Result<void> write_frame(int fd, const std::string &text,
                         std::chrono::steady_clock::time_point deadline)
{
    if (text.size() > kMaxFrame)
        return make_error(ErrorCode::InvalidState, "健康帧过大", "health");
    const std::uint32_t network = htonl(static_cast<std::uint32_t>(text.size()));
    if (!write_full(fd, &network, sizeof(network), deadline) ||
        !write_full(fd, text.data(), text.size(), deadline))
        return make_error(ErrorCode::Network, "健康帧发送失败", "health");
    return {};
}

sockaddr_un endpoint_address(const std::string &endpoint)
{
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, endpoint.c_str(), sizeof(address.sun_path) - 1);
    return address;
}

Result<std::uint64_t> peer_pid(int fd)
{
#ifdef __linux__
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0)
        return make_error(ErrorCode::PermissionDenied, "无法读取健康对端 PID", "health");
    return static_cast<std::uint64_t>(credentials.pid);
#elif defined(__APPLE__)
    pid_t pid = 0;
    socklen_t size = sizeof(pid);
    if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) != 0)
        return make_error(ErrorCode::PermissionDenied, "无法读取健康对端 PID", "health");
    return static_cast<std::uint64_t>(pid);
#else
    return make_error(ErrorCode::Unsupported, "平台不支持健康对端身份", "health");
#endif
}

Result<void> report(std::string_view action, std::int64_t build, std::string_view reason,
                    std::chrono::milliseconds timeout)
{
    if (!health_handoff_active())
        return make_error(ErrorCode::InvalidState, "当前进程不是更新健康交接子进程", "health-client");
    const std::string endpoint = env("RELAYUP_HEALTH_ENDPOINT");
    const std::string update = env("RELAYUP_UPDATE_ID");
    const std::string nonce = env("RELAYUP_HEALTH_NONCE");
    if (endpoint.size() >= sizeof(sockaddr_un::sun_path))
        return make_error(ErrorCode::InvalidState, "健康 socket 路径过长", "health-client");
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    const sockaddr_un address = endpoint_address(endpoint);
    const std::string request =
        detail::health_message(action, update, nonce, build, current_pid(), reason);

    // supervisor 可能在连接、校验或 ack 任一阶段重启；网络中断后使用同一身份重连。
    while (std::chrono::steady_clock::now() < deadline) {
        int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0)
            ::fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (fd < 0 || ::connect(fd, reinterpret_cast<const sockaddr *>(&address),
                               sizeof(address)) != 0) {
            if (fd >= 0)
                ::close(fd);
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            continue;
        }

        auto sent = write_frame(fd, request, deadline);
        if (!sent) {
            ::close(fd);
            continue;
        }
        auto reply = read_frame(fd, deadline);
        ::close(fd);
        if (!reply) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            continue;
        }
        auto parsed = json::parse(reply.value());
        if (!parsed || !parsed.value().is_object())
            return make_error(ErrorCode::InvalidState, "健康 ack 非法", "health-client");
        const auto &root = parsed.value();
        const auto *protocol = root.find("relayup");
        const auto *ack_update = root.find("update_id");
        const auto *ack_nonce = root.find("nonce");
        const auto *ack_action = root.find("action");
        if (!protocol || protocol->as_u64(0) != kHealthProtocolVersion || !ack_update ||
            ack_update->as_string() != update || !ack_nonce || ack_nonce->as_string() != nonce ||
            !ack_action || ack_action->as_string() != "ack")
            return make_error(ErrorCode::SignatureInvalid, "健康 ack 身份不匹配", "health-client");
        return {};
    }
    return make_error(ErrorCode::Timeout, "等待更新健康服务或 ack 超时", "health-client", true);
}

} // namespace

std::string health_endpoint_for(std::string_view update_id, std::string_view nonce,
                                const std::filesystem::path &)
{
    std::string identity(update_id);
    identity.push_back('\0');
    identity.append(nonce);
    // 事务路径可能远超 sun_path；短目录按 supervisor uid 和随机 nonce 隔离。
    // Linux root helper 启用 PrivateTmp，降权应用必须经共享的 /run 访问端点。
    std::filesystem::path base = "/tmp";
#ifdef __linux__
    if (::geteuid() == 0)
        base = "/run/relayup";
#endif
    return (base /
            ("relayup-" + std::to_string(static_cast<unsigned long long>(::geteuid())) + "-" +
             sha256_hex(identity)) / "health.sock")
        .string();
}

Result<void> report_update_ready(std::int64_t build, std::chrono::milliseconds timeout)
{
    return report("ready", build, {}, timeout);
}

Result<void> report_update_failure(std::int64_t build, std::string_view reason,
                                   std::chrono::milliseconds timeout)
{
    return report("failure", build, reason, timeout);
}

namespace detail {

Result<HealthReport> wait_for_health_report(const HealthWaitOptions &options,
                                            std::chrono::milliseconds timeout)
{
    const std::string endpoint =
        health_endpoint_for(options.update_id, options.nonce, options.transaction_root);
    if (endpoint.size() >= sizeof(sockaddr_un::sun_path))
        return make_error(ErrorCode::InvalidState, "健康 socket 路径过长", "health");
    const std::filesystem::path socket_dir = std::filesystem::path(endpoint).parent_path();
    const uid_t peer_uid = static_cast<uid_t>(options.child_uid.value_or(::geteuid()));
    const gid_t peer_gid = static_cast<gid_t>(options.child_gid.value_or(::getegid()));
    struct stat directory_status {};
    if (::lstat(socket_dir.c_str(), &directory_status) == 0) {
        if (!S_ISDIR(directory_status.st_mode) ||
            (directory_status.st_uid != ::geteuid() && directory_status.st_uid != peer_uid))
            return make_error(ErrorCode::PermissionDenied, "健康 socket 目录身份非法", "health");
    } else if (errno == ENOENT) {
        std::error_code ec;
        std::filesystem::create_directories(socket_dir, ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied, "创建健康 socket 目录失败", "health",
                              false, ec.value());
    } else {
        return make_error(ErrorCode::PermissionDenied, "检查健康 socket 目录失败", "health", false,
                          errno);
    }
    if (::chown(socket_dir.c_str(), peer_uid, peer_gid) != 0 ||
        ::chmod(socket_dir.c_str(), 0700) != 0) {
        const int error = errno;
        (void)::rmdir(socket_dir.c_str());
        return make_error(ErrorCode::PermissionDenied, "保护健康 socket 目录失败", "health", false,
                          error);
    }
    struct stat socket_status {};
    if (::lstat(endpoint.c_str(), &socket_status) == 0) {
        if (!S_ISSOCK(socket_status.st_mode))
            return make_error(ErrorCode::PermissionDenied, "健康端点不是 Unix socket", "health");
        if (::unlink(endpoint.c_str()) != 0)
            return make_error(ErrorCode::PermissionDenied, "清理陈旧健康 socket 失败", "health",
                              false, errno);
    } else if (errno != ENOENT) {
        return make_error(ErrorCode::PermissionDenied, "检查健康 socket 失败", "health", false,
                          errno);
    }

    const int server = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (server >= 0)
        ::fcntl(server, F_SETFD, FD_CLOEXEC);
    if (server < 0)
        return make_error(ErrorCode::Internal, "创建健康 socket 失败", "health", false, errno);
    auto cleanup = [&]() {
        (void)::unlink(endpoint.c_str());
        (void)::rmdir(socket_dir.c_str());
    };
    const sockaddr_un address = endpoint_address(endpoint);
    if (::bind(server, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 ||
        ::chown(endpoint.c_str(), peer_uid, peer_gid) != 0 ||
        ::chmod(endpoint.c_str(), 0600) != 0 || ::listen(server, 4) != 0) {
        const int error = errno;
        ::close(server);
        cleanup();
        return make_error(ErrorCode::PermissionDenied, "监听健康 socket 失败", "health", false,
                          error);
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    int client = -1;
    while (std::chrono::steady_clock::now() < deadline) {
        if (!wait_fd(server, POLLIN, std::min(deadline, std::chrono::steady_clock::now() +
                                                               std::chrono::milliseconds(100)))) {
            // 连接未就绪且新程序已崩溃/提前退出：立即回滚，而不是等满
            // health_timeout。先轮询连接可避免把「已发报告后退出」误判为失败。
            if (options.child_pid != 0 && !is_process_alive(options.child_pid)) {
                ::close(server);
                cleanup();
                return make_error(ErrorCode::InvalidState, "新程序在健康报告前退出", "health",
                                  false);
            }
            continue;
        }
        client = ::accept(server, nullptr, nullptr);
        if (client >= 0) {
            ::fcntl(client, F_SETFD, FD_CLOEXEC);
            break;
        }
        if (errno != EINTR) {
            ::close(server);
            cleanup();
            return make_error(ErrorCode::Network, "接受健康连接失败", "health", false, errno);
        }
    }
    ::close(server);
    if (client < 0) {
        cleanup();
        return make_error(ErrorCode::Timeout, "等待新程序健康报告超时", "health", true);
    }

    auto fail = [&](Error error) -> Result<HealthReport> {
        ::close(client);
        cleanup();
        return error;
    };
    auto reject = [&](Error error) -> Result<HealthReport> {
        (void)write_frame(client,
                          health_message("reject", options.update_id, options.nonce, options.build,
                                         current_pid()),
                          deadline);
        return fail(error);
    };
    auto identity = peer_pid(client);
    if (!identity)
        return fail(identity.error());
    if (options.child_pid != 0 && identity.value() != options.child_pid)
        return fail(make_error(ErrorCode::PermissionDenied, "健康报告不是来自本次子进程", "health"));
    auto start = process_start_id(identity.value());
    if (!start)
        return fail(start.error());
    if (options.child_pid != 0 && !options.child_start_id.empty() &&
        start.value() != options.child_start_id)
        return fail(make_error(ErrorCode::PermissionDenied, "健康子进程启动标识不匹配", "health"));

    auto frame = read_frame(client, deadline);
    if (!frame)
        return fail(frame.error());
    auto parsed = json::parse(frame.value());
    if (!parsed || !parsed.value().is_object())
        return fail(make_error(ErrorCode::InvalidState, "健康消息不是 JSON 对象", "health"));
    const auto &root = parsed.value();
    const auto *protocol = root.find("relayup");
    const auto *update = root.find("update_id");
    const auto *nonce = root.find("nonce");
    const auto *build = root.find("build");
    const auto *pid = root.find("pid");
    const auto *action = root.find("action");
    if (!protocol || protocol->as_u64(0) != kHealthProtocolVersion || !update ||
        update->as_string() != options.update_id || !nonce ||
        nonce->as_string() != options.nonce || !build ||
        static_cast<std::int64_t>(build->as_u64(0)) != options.build || !pid ||
        pid->as_u64(0) != identity.value())
        return reject(make_error(ErrorCode::SignatureInvalid, "健康消息绑定校验失败", "health"));
    if (!action || (action->as_string() != "ready" && action->as_string() != "failure"))
        return reject(make_error(ErrorCode::InvalidState, "未知健康动作", "health"));

    const bool ready = action->as_string() == "ready";
    if (ready && options.on_ready) {
        auto persisted = options.on_ready();
        if (!persisted)
            return fail(persisted.error());
    }
    if (auto injected = fail_point("health_ack"); !injected)
        return fail(injected.error());
    crash_point("health_ack");
    auto acked = write_frame(client,
                             health_message("ack", options.update_id, options.nonce,
                                            options.build, current_pid()),
                             deadline);
    if (!acked)
        return fail(acked.error());
    ::close(client);
    cleanup();

    HealthReport report;
    report.ready = ready;
    report.pid = identity.value();
    report.start_id = start.value();
    if (const auto *reason = root.find("reason"))
        report.reason = reason->as_string();
    return report;
}

} // namespace detail
} // namespace relayup
