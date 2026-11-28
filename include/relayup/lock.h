#pragma once

#include "relayup/result.h"

#include <chrono>
#include <filesystem>

namespace relayup {

// 用“原子创建目录”实现的单实例锁。
// 旧更新器持锁直到退出；新更新器在切换自更新时会等待这把锁。
class ScopedLock {
public:
    static Result<ScopedLock> acquire(const std::filesystem::path &directory,
                                      std::chrono::milliseconds wait = std::chrono::milliseconds{0});

    ScopedLock() = default;
    ~ScopedLock();
    ScopedLock(const ScopedLock &) = delete;
    ScopedLock &operator=(const ScopedLock &) = delete;
    ScopedLock(ScopedLock &&other) noexcept;
    ScopedLock &operator=(ScopedLock &&other) noexcept;

    bool held() const { return held_; }

private:
    std::filesystem::path directory_;
    bool held_ = false;
};

} // namespace relayup
