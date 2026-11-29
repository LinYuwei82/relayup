#include "relayup/process.h"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/event.h>
#include <sys/sysctl.h>
#endif
#if defined(__linux__)
#include <poll.h>
#include <sys/syscall.h>
#endif

namespace relayup {
namespace {

bool reap_child_if_exited(pid_t pid, bool &is_child)
{
    int status = 0;
    const pid_t result = ::waitpid(pid, &status, WNOHANG);
    if (result == pid) {
        is_child = true;
        return true;
    }
    if (result == 0) {
        is_child = true;
        return false;
    }
    is_child = false;
    return false;
}

void close_unrelated_descriptors()
{
#if defined(__linux__) && defined(SYS_close_range)
    if (::syscall(SYS_close_range, 3U, ~0U, 0) == 0)
        return;
#endif
    const long maximum = ::sysconf(_SC_OPEN_MAX);
    const long limit = maximum > 0 ? std::min(maximum, 65536L) : 1024L;
    for (int fd = 3; fd < limit; ++fd)
        ::close(fd);
}

} // namespace

std::uint64_t current_pid()
{
    return static_cast<std::uint64_t>(::getpid());
}

Result<std::string> process_start_id(std::uint64_t pid)
{
#if defined(__APPLE__)
    kinfo_proc info{};
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, static_cast<int>(pid)};
    std::size_t size = sizeof(info);
    if (::sysctl(mib, 4, &info, &size, nullptr, 0) != 0)
        return make_error(ErrorCode::NotFound, "无法读取进程启动标识", "process", false, errno);
    const auto &started = info.kp_proc.p_starttime;
    return std::to_string(started.tv_sec) + ":" + std::to_string(started.tv_usec);
#elif defined(__linux__)
    std::ifstream input("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    if (!std::getline(input, line))
        return make_error(ErrorCode::NotFound, "无法读取 /proc 进程启动标识", "process");
    const std::size_t end = line.rfind(')');
    if (end == std::string::npos || end + 2 >= line.size())
        return make_error(ErrorCode::Internal, "进程 stat 格式非法", "process");
    std::istringstream fields(line.substr(end + 2));
    std::string value;
    // ')' 后第一个字段是总字段 3，starttime 是总字段 22。
    for (int field = 3; field <= 22; ++field) {
        if (!(fields >> value))
            return make_error(ErrorCode::Internal, "进程 stat 缺少 starttime", "process");
    }
    return value;
#else
    return make_error(ErrorCode::Unsupported, "平台不支持进程启动标识", "process");
#endif
}

bool process_matches(std::uint64_t pid, std::string_view start_id)
{
    if (pid == 0 || start_id.empty() || !is_process_alive(pid))
        return false;
    auto actual = process_start_id(pid);
    return actual.ok() && actual.value() == start_id;
}

Result<SpawnedProcess> spawn_detached_ex(const std::filesystem::path &exe,
                                         const std::vector<std::string> &args,
                                         const std::filesystem::path &working_dir,
                                         const SpawnCredentials &credentials,
                                         const SpawnEnvironment &environment)
{
    const std::filesystem::path absolute_exe = std::filesystem::absolute(exe);
    if (!std::filesystem::is_regular_file(absolute_exe))
        return make_error(ErrorCode::NotFound, "启动目标不存在：" + absolute_exe.string(), "spawn");

    const pid_t pid = ::fork();
    if (pid < 0)
        return make_error(ErrorCode::Internal, "fork 失败", "spawn", false, errno);
    if (pid == 0) {
        ::setsid();
        if (!working_dir.empty())
            (void)::chdir(working_dir.c_str());
        if (credentials.gid && ::setgid(static_cast<gid_t>(*credentials.gid)) != 0)
            ::_exit(126);
        if (credentials.uid && ::setuid(static_cast<uid_t>(*credentials.uid)) != 0)
            ::_exit(126);
        for (const auto &[name, value] : environment)
            ::setenv(name.c_str(), value.c_str(), 1);
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)::dup2(devnull, STDIN_FILENO);
            (void)::dup2(devnull, STDOUT_FILENO);
            (void)::dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                ::close(devnull);
        }
        close_unrelated_descriptors();

        std::vector<std::string> storage;
        storage.reserve(args.size() + 1);
        storage.push_back(absolute_exe.string());
        storage.insert(storage.end(), args.begin(), args.end());
        std::vector<char *> argv;
        argv.reserve(storage.size() + 1);
        for (auto &item : storage)
            argv.push_back(item.data());
        argv.push_back(nullptr);
        ::execv(absolute_exe.c_str(), argv.data());
        ::_exit(127);
    }

    SpawnedProcess process{static_cast<std::uint64_t>(pid), {}};
    for (int attempt = 0; attempt < 20; ++attempt) {
        auto started = process_start_id(process.pid);
        if (started) {
            process.start_id = started.take();
            return process;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    (void)terminate_process(process.pid);
    return make_error(ErrorCode::Internal, "无法确定新进程启动标识", "spawn");
}

Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir,
                                     const SpawnCredentials &credentials,
                                     const SpawnEnvironment &environment)
{
    auto spawned = spawn_detached_ex(exe, args, working_dir, credentials, environment);
    if (!spawned)
        return spawned.error();
    return spawned.value().pid;
}

bool is_process_alive(std::uint64_t pid)
{
    bool is_child = false;
    if (reap_child_if_exited(static_cast<pid_t>(pid), is_child))
        return false;
    if (is_child)
        return true;
    if (::kill(static_cast<pid_t>(pid), 0) == 0)
        return true;
    return errno == EPERM;
}

Result<void> terminate_process(std::uint64_t pid)
{
    if (::kill(static_cast<pid_t>(pid), SIGKILL) != 0 && errno != ESRCH)
        return make_error(ErrorCode::Internal, "kill 失败", "terminate", false, errno);
    auto waited = wait_for_exit(pid, std::chrono::seconds{5});
    if (waited)
        return {};
    return make_error(ErrorCode::Timeout, "等待进程结束超时（pid=" + std::to_string(pid) + "）",
                      "terminate", true);
}

Result<void> wait_for_exit(std::uint64_t pid, std::chrono::milliseconds timeout)
{
    if (timeout.count() <= 0) {
        return is_process_alive(pid)
                   ? Result<void>{make_error(ErrorCode::Timeout,
                                             "等待进程退出超时（pid=" + std::to_string(pid) + "）",
                                             "wait", true)}
                   : Result<void>{};
    }
#if defined(__linux__) && defined(SYS_pidfd_open)
    const int pidfd = static_cast<int>(::syscall(SYS_pidfd_open, static_cast<pid_t>(pid), 0));
    if (pidfd >= 0) {
        pollfd polled{pidfd, POLLIN, 0};
        int ready = 0;
        do {
            ready = ::poll(&polled, 1, static_cast<int>(timeout.count()));
        } while (ready < 0 && errno == EINTR);
        ::close(pidfd);
        if (ready > 0)
            return {};
        if (ready == 0)
            return make_error(ErrorCode::Timeout,
                              "等待进程退出超时（pid=" + std::to_string(pid) + "）", "wait",
                              true);
    } else if (errno == ESRCH) {
        return {};
    }
#endif
#if defined(__APPLE__)
    const int queue = ::kqueue();
    if (queue >= 0) {
        struct kevent change {};
        EV_SET(&change, static_cast<uintptr_t>(pid), EVFILT_PROC,
               EV_ADD | EV_ENABLE | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
        if (::kevent(queue, &change, 1, nullptr, 0, nullptr) == 0) {
            struct kevent event {};
            struct timespec budget {};
            budget.tv_sec = static_cast<time_t>(timeout.count() / 1000);
            budget.tv_nsec = static_cast<long>((timeout.count() % 1000) * 1000000);
            int ready = 0;
            do {
                ready = ::kevent(queue, nullptr, 0, &event, 1, &budget);
            } while (ready < 0 && errno == EINTR);
            const int error = ready < 0 ? errno : 0;
            ::close(queue);
            if (ready > 0)
                return {};
            if (ready == 0)
                return make_error(ErrorCode::Timeout,
                                  "等待进程退出超时（pid=" + std::to_string(pid) + "）", "wait",
                                  true);
            if (error == ESRCH)
                return {};
        } else {
            const int error = errno;
            ::close(queue);
            if (error == ESRCH)
                return {};
        }
    }
#endif
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (!is_process_alive(pid))
            return {};
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return make_error(ErrorCode::Timeout,
                      "等待进程退出超时（pid=" + std::to_string(pid) + "）", "wait", true);
}

} // namespace relayup
