#pragma once

#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>

namespace relayup {

// 跨平台单实例锁：POSIX 用 flock，Windows 用独占句柄（FILE_SHARE_NONE）。
// 进程退出/崩溃时内核自动释放，不再依赖目录存在性或 PID 存活探测。
class ScopedLock {
public:
    static Result<ScopedLock> acquire(const std::filesystem::path &path,
                                      std::chrono::milliseconds wait = std::chrono::milliseconds{0});

    // 保留旧接口：内核锁天然处理陈旧锁，等价于 acquire。
    static Result<ScopedLock> acquire_recovering_stale(
        const std::filesystem::path &path,
        std::chrono::milliseconds wait = std::chrono::milliseconds{0});

    ScopedLock() = default;
    ~ScopedLock();
    ScopedLock(const ScopedLock &) = delete;
    ScopedLock &operator=(const ScopedLock &) = delete;
    ScopedLock(ScopedLock &&other) noexcept;
    ScopedLock &operator=(ScopedLock &&other) noexcept;

    bool held() const { return held_; }

private:
    void release() noexcept;

    std::filesystem::path path_;
    // POSIX 为 fd，Windows 为 HANDLE；-1 表示未持有。
    std::intptr_t handle_ = -1;
    bool held_ = false;
};

} // namespace relayup
