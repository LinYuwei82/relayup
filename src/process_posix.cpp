#include "relayup/process.h"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <thread>
#include <unistd.h>

namespace relayup {

std::uint64_t current_pid()
{
    return static_cast<std::uint64_t>(::getpid());
}

Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir)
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

Result<void> wait_for_exit(std::uint64_t pid, std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (::kill(static_cast<pid_t>(pid), 0) != 0) {
            if (errno == ESRCH)
                return {};
            if (errno != EPERM)
                return make_error(ErrorCode::Internal, "检测进程状态失败", "wait", false, errno);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return make_error(ErrorCode::Timeout,
                      "等待进程退出超时（pid=" + std::to_string(pid) + "）", "wait", true);
}

} // namespace relayup
