#include "relayup/lock.h"

#include "relayup/process.h"

#include <fstream>
#include <string>
#include <thread>

#if defined(_WIN32)
#include <windows.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace relayup {

namespace {

// 兼容旧版“目录锁”：目录存在且 pid 仍存活时视为有人持锁；
// pid 缺失或进程已退出则清理，交给内核文件锁重新建立。
bool clear_legacy_directory(const std::filesystem::path &path)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(path, ec))
        return false;

    std::uint64_t pid = 0;
    {
        std::ifstream pid_file(path / "pid");
        pid_file >> pid;
    }
    if (pid != 0 && is_process_alive(pid))
        return false;

    std::filesystem::remove_all(path, ec);
    return !ec;
}

bool legacy_directory_held(const std::filesystem::path &path)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(path, ec))
        return false;
    std::uint64_t pid = 0;
    {
        std::ifstream pid_file(path / "pid");
        pid_file >> pid;
    }
    return pid != 0 && is_process_alive(pid);
}

void write_pid(std::intptr_t handle)
{
    const std::string text = std::to_string(current_pid()) + "\n";
#if defined(_WIN32)
    HANDLE file = reinterpret_cast<HANDLE>(handle);
    (void)SetFilePointer(file, 0, nullptr, FILE_BEGIN);
    (void)SetEndOfFile(file);
    DWORD written = 0;
    (void)WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
#else
    const int fd = static_cast<int>(handle);
    (void)::ftruncate(fd, 0);
    (void)::pwrite(fd, text.data(), text.size(), 0);
#endif
}

} // namespace

Result<ScopedLock> ScopedLock::acquire(const std::filesystem::path &path,
                                       std::chrono::milliseconds wait)
{
    if (legacy_directory_held(path))
        return make_error(ErrorCode::AlreadyRunning, "已有更新器在运行：" + path.string(), "lock");

    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);

    const auto deadline = std::chrono::steady_clock::now() + wait;
    for (;;) {
#if defined(_WIN32)
        const HANDLE handle = CreateFileW(path.wstring().c_str(), GENERIC_READ | GENERIC_WRITE,
                                          0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle != INVALID_HANDLE_VALUE) {
            ScopedLock lock;
            lock.path_ = path;
            lock.handle_ = reinterpret_cast<std::intptr_t>(handle);
            lock.held_ = true;
            write_pid(lock.handle_);
            return lock;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION) {
            return make_error(ErrorCode::PermissionDenied,
                              "创建更新锁失败（错误 " + std::to_string(error) + "）", "lock",
                              false, static_cast<int>(error));
        }
#else
        const int fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
        if (fd < 0) {
            if (errno == EISDIR)
                return make_error(ErrorCode::AlreadyRunning,
                                  "已有更新器在运行：" + path.string(), "lock");
            return make_error(ErrorCode::PermissionDenied,
                              "创建更新锁失败：" + std::string(std::strerror(errno)), "lock",
                              false, errno);
        }
        if (::flock(fd, LOCK_EX | LOCK_NB) == 0) {
            ScopedLock lock;
            lock.path_ = path;
            lock.handle_ = fd;
            lock.held_ = true;
            write_pid(lock.handle_);
            return lock;
        }
        const int error = errno;
        ::close(fd);
        if (error != EWOULDBLOCK && error != EAGAIN && error != EINTR) {
            return make_error(ErrorCode::PermissionDenied,
                              "更新锁加锁失败：" + std::string(std::strerror(error)), "lock",
                              false, error);
        }
#endif
        if (std::chrono::steady_clock::now() >= deadline)
            return make_error(ErrorCode::AlreadyRunning,
                              "已有更新器在运行：" + path.string(), "lock");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

Result<ScopedLock> ScopedLock::acquire_recovering_stale(const std::filesystem::path &path,
                                                        std::chrono::milliseconds wait)
{
    (void)clear_legacy_directory(path);
    return acquire(path, wait);
}

void ScopedLock::release() noexcept
{
    if (!held_)
        return;
#if defined(_WIN32)
    (void)CloseHandle(reinterpret_cast<HANDLE>(handle_));
#else
    (void)::flock(static_cast<int>(handle_), LOCK_UN);
    (void)::close(static_cast<int>(handle_));
#endif
    handle_ = -1;
    held_ = false;
}

ScopedLock::~ScopedLock()
{
    release();
}

ScopedLock::ScopedLock(ScopedLock &&other) noexcept
    : path_(std::move(other.path_)), handle_(other.handle_), held_(other.held_)
{
    other.handle_ = -1;
    other.held_ = false;
}

ScopedLock &ScopedLock::operator=(ScopedLock &&other) noexcept
{
    if (this == &other)
        return *this;
    release();
    path_ = std::move(other.path_);
    handle_ = other.handle_;
    held_ = other.held_;
    other.handle_ = -1;
    other.held_ = false;
    return *this;
}

} // namespace relayup
