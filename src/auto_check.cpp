#include "relayup/auto_check.h"

#include <algorithm>
#include <exception>
#include <utility>

namespace relayup {

AutoCheckScheduler::AutoCheckScheduler(AutoCheckOptions options, Callback callback)
    : options_(options), callback_(std::move(callback)), rng_(std::random_device{}())
{
    if (options_.interval.count() < 1)
        options_.interval = std::chrono::milliseconds{1};
    if (options_.jitter.count() < 0)
        options_.jitter = std::chrono::milliseconds{0};
}

AutoCheckScheduler::~AutoCheckScheduler()
{
    stop();
}

void AutoCheckScheduler::start()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (running_)
        return;
    stopping_ = false;
    running_ = true;
    worker_ = std::jthread([this](std::stop_token token) { run(token); });
}

void AutoCheckScheduler::stop() noexcept
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_ && !worker_.joinable())
            return;
        stopping_ = true;
        running_ = false;
    }
    wake_.notify_all();
    worker_.request_stop();
    if (worker_.joinable())
        worker_.join();
}

bool AutoCheckScheduler::running() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return running_;
}

void AutoCheckScheduler::trigger()
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_)
            return;
        trigger_pending_ = true;
    }
    wake_.notify_one();
}

std::chrono::milliseconds AutoCheckScheduler::next_delay()
{
    std::lock_guard<std::mutex> lock(mutex_);
    const long long jitter = options_.jitter.count();
    long long delta = 0;
    if (jitter > 0) {
        std::uniform_int_distribution<long long> distribution(-jitter, jitter);
        delta = distribution(rng_);
    }
    const long long total = options_.interval.count() + delta;
    return std::chrono::milliseconds{std::max<long long>(1, total)};
}

void AutoCheckScheduler::run(std::stop_token token)
{
    if (options_.check_on_start && !token.stop_requested()) {
        try {
            callback_();
        } catch (...) {
            // 回调异常不能终止定时线程。
        }
    }

    while (!token.stop_requested()) {
        const auto delay = next_delay();
        {
            std::unique_lock<std::mutex> lock(mutex_);
            wake_.wait_for(lock, delay, [&] {
                return stopping_ || trigger_pending_ || token.stop_requested();
            });
            if (stopping_ || token.stop_requested())
                break;
            trigger_pending_ = false;
        }

        try {
            callback_();
        } catch (...) {
            // 同上：单次失败不影响后续周期。
        }
    }
}

} // namespace relayup
