#pragma once

#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <random>
#include <stop_token>
#include <thread>

namespace relayup {

// 自动检查策略：按 interval 周期触发，叠加 ±jitter 抖动避免全量客户端同时打 CDN。
struct AutoCheckOptions {
    std::chrono::milliseconds interval = std::chrono::hours{24};
    std::chrono::milliseconds jitter = std::chrono::minutes{30};
    // 启动后立刻检查一次（Sparkle 的默认行为），而不是等一个完整周期。
    bool check_on_start = true;
};

// 后台定时器只负责“何时检查”，具体检查逻辑由回调实现（通常是 UpdateManager::check）。
// 回调在后台线程执行，必须自行捕获异常；Scheduler 也会兜底吞掉异常避免线程退出。
class AutoCheckScheduler {
public:
    using Callback = std::function<void()>;

    AutoCheckScheduler(AutoCheckOptions options, Callback callback);
    ~AutoCheckScheduler();

    AutoCheckScheduler(const AutoCheckScheduler &) = delete;
    AutoCheckScheduler &operator=(const AutoCheckScheduler &) = delete;

    // 幂等；未启动时 stop() 无副作用。
    void start();
    void stop() noexcept;
    bool running() const;

    // 立即触发一次检查（例如用户点击“检查更新”）；不改变已排定的下一次时间。
    void trigger();

private:
    void run(std::stop_token token);
    std::chrono::milliseconds next_delay();

    AutoCheckOptions options_;
    Callback callback_;
    std::jthread worker_;
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    bool stopping_ = false;
    bool trigger_pending_ = false;
    bool running_ = false;
    std::minstd_rand rng_;
};

} // namespace relayup
