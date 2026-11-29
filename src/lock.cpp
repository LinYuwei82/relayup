#include "relayup/lock.h"

#include "relayup/process.h"

#include <cstdint>
#include <fstream>
#include <thread>

namespace relayup {

Result<ScopedLock> ScopedLock::acquire(const std::filesystem::path &directory,
                                       std::chrono::milliseconds wait)
{
    const auto deadline = std::chrono::steady_clock::now() + wait;
    for (;;) {
        std::error_code ec;
        if (std::filesystem::create_directory(directory, ec)) {
            ScopedLock lock;
            lock.directory_ = directory;
            lock.held_ = true;
            std::ofstream pid_file(directory / "pid");
            pid_file << current_pid();
            return lock;
        }
        if (ec && ec != std::errc::file_exists)
            return make_error(ErrorCode::PermissionDenied,
                              "创建更新锁失败：" + ec.message(), "lock", false, ec.value());
        if (std::chrono::steady_clock::now() >= deadline)
            return make_error(ErrorCode::AlreadyRunning,
                              "已有更新器在运行：" + directory.string(), "lock");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

Result<ScopedLock> ScopedLock::acquire_recovering_stale(const std::filesystem::path &directory,
                                                        std::chrono::milliseconds wait)
{
    auto first = acquire(directory, wait);
    if (first)
        return first;
    if (first.error().code != ErrorCode::AlreadyRunning)
        return first;

    std::uint64_t pid = 0;
    {
        std::ifstream pid_file(directory / "pid");
        pid_file >> pid;
    }
    if (pid != 0 && is_process_alive(pid))
        return first;

    std::error_code ec;
    std::filesystem::remove_all(directory, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "清理陈旧更新锁失败：" + ec.message(), "lock", false, ec.value());
    return acquire(directory, wait);
}

ScopedLock::~ScopedLock()
{
    if (!held_)
        return;
    std::error_code ec;
    std::filesystem::remove_all(directory_, ec);
}

ScopedLock::ScopedLock(ScopedLock &&other) noexcept
    : directory_(std::move(other.directory_)), held_(other.held_)
{
    other.held_ = false;
}

ScopedLock &ScopedLock::operator=(ScopedLock &&other) noexcept
{
    if (this == &other)
        return *this;
    if (held_) {
        std::error_code ec;
        std::filesystem::remove_all(directory_, ec);
    }
    directory_ = std::move(other.directory_);
    held_ = other.held_;
    other.held_ = false;
    return *this;
}

} // namespace relayup
