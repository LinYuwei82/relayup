#pragma once

#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>

namespace relayup {

inline constexpr int kHealthProtocolVersion = 2;

bool health_handoff_active();
std::string health_endpoint_for(std::string_view update_id, std::string_view nonce,
                                const std::filesystem::path &transaction_root);

// 新进程在 UI/主循环真正可用后调用。函数收到 supervisor 的匹配 ack 才返回成功；
// 失败时宿主必须在提供服务前退出。
Result<void> report_update_ready(std::int64_t build,
                                 std::chrono::milliseconds timeout = std::chrono::seconds{5});
Result<void> report_update_failure(std::int64_t build, std::string_view reason,
                                   std::chrono::milliseconds timeout = std::chrono::seconds{5});

namespace detail {
struct HealthWaitOptions {
    std::string update_id;
    std::string nonce;
    std::int64_t build = 0;
    std::uint64_t child_pid = 0;
    std::string child_start_id;
    std::optional<std::uint32_t> child_uid;
    std::optional<std::uint32_t> child_gid;
    void *child_token = nullptr;
    std::filesystem::path transaction_root;
    // 在 ready ack 前持久化 health_passed，消除 supervisor 崩溃窗口。
    std::function<Result<void>()> on_ready;
};
struct HealthReport {
    bool ready = false;
    std::uint64_t pid = 0;
    std::string start_id;
    std::string reason;
};
Result<HealthReport> wait_for_health_report(const HealthWaitOptions &options,
                                            std::chrono::milliseconds timeout);
} // namespace detail

} // namespace relayup
