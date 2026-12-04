#pragma once

#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

std::uint64_t current_pid();

// 特权助手以 root 运行、但需要以登录用户身份重启应用时使用。
// uid/gid 为空表示沿用当前进程身份；POSIX 在 exec 前 setgid/setuid。
struct SpawnCredentials {
    std::optional<std::uint32_t> uid;
    std::optional<std::uint32_t> gid;
    // 仅 Windows：客户端主令牌句柄，用 CreateProcessAsUserW 跨会话以桌面用户身份重启
    // （要求服务账户持 SeAssignPrimaryToken/SeImpersonate/SeIncreaseQuota；
    // CreateProcessWithTokenW 只会把子进程放进服务自己的会话 0，不可用）。
    void *windows_token = nullptr;
};

using SpawnEnvironment = std::vector<std::pair<std::string, std::string>>;

struct SpawnedProcess {
    std::uint64_t pid = 0;
    std::string start_id;
};

// 启动一个脱离父进程的进程，并返回 PID + 启动标识，避免恢复时误认复用 PID。
Result<SpawnedProcess> spawn_detached_ex(const std::filesystem::path &exe,
                                         const std::vector<std::string> &args,
                                         const std::filesystem::path &working_dir = {},
                                         const SpawnCredentials &credentials = {},
                                         const SpawnEnvironment &environment = {});
Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir = {},
                                     const SpawnCredentials &credentials = {},
                                     const SpawnEnvironment &environment = {});

Result<std::string> process_start_id(std::uint64_t pid);
bool process_matches(std::uint64_t pid, std::string_view start_id);

// 等待目标进程退出。POSIX 骨架用 kill(pid,0) 轮询；生产环境建议改用
// 匿名管道 EOF、pidfd 或（Windows）OpenProcess(SYNCHRONIZE)。
Result<void> wait_for_exit(std::uint64_t pid, std::chrono::milliseconds timeout);

// 进程是否仍然存在。仅用于清理陈旧锁等场景，PID 可能被系统复用。
bool is_process_alive(std::uint64_t pid);

// 强制结束进程；进程已经消失时视为成功。
Result<void> terminate_process(std::uint64_t pid);

} // namespace relayup
