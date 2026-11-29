#include "relayup/process.h"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/event.h>
#endif
#if defined(__linux__)
#include <poll.h>
#include <sys/syscall.h>
#endif

namespace relayup {
namespace {

// bootstrapper 拉起的是自己的子进程：退出后会变成僵尸，kill(pid,0) 仍返回成功。
// 先在非阻塞 waitpid 里收尸；不是子进程时再退回 kill 探测。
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

} // namespace

std::uint64_t current_pid()
{
    return static_cast<std::uint64_t>(::getpid());
}

Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir,
                                     const SpawnCredentials &credentials)
{
    const std::filesystem::path absolute_exe = std::filesystem::absolute(exe);
    if (!std::filesystem::is_regular_file(absolute_exe))
        return make_error(ErrorCode::NotFound, "更新器不存在：" + absolute_exe.string(), "spawn");

    const pid_t pid = ::fork();
    if (pid < 0)
        return make_error(ErrorCode::Internal, "fork 失败", "spawn", false, errno);

    if (pid == 0) {
        ::setsid();

        if (!working_dir.empty())
            (void)::chdir(working_dir.c_str());

        // 特权助手是 root：重启用户应用前先降权，避免以 root 身份运行 GUI。
        if (credentials.gid && ::setgid(static_cast<gid_t>(*credentials.gid)) != 0)
            ::_exit(126);
        if (credentials.uid && ::setuid(static_cast<uid_t>(*credentials.uid)) != 0)
            ::_exit(126);

        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)::dup2(devnull, STDIN_FILENO);
            (void)::dup2(devnull, STDOUT_FILENO);
            (void)::dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                ::close(devnull);
        }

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

    return static_cast<std::uint64_t>(pid);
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
    // Linux 5.3+：pidfd 可被 poll，进程退出时立即可读，无需轮询。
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
        // poll 失败（如不支持）时退回轮询。
    } else if (errno == ESRCH) {
        return {};
    }
#endif

#if defined(__APPLE__)
    // macOS：kqueue 的 EVFILT_PROC/NOTE_EXIT 在进程退出时唤醒，兼容非子进程。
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
                                  "等待进程退出超时（pid=" + std::to_string(pid) + "）",
                                  "wait", true);
            if (error == ESRCH)
                return {};
            // 其他错误退回轮询。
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
