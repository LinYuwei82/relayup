#pragma once

#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace relayup {

std::uint64_t current_pid();

// 启动一个脱离父进程的更新器。父进程随后应尽快退出。
Result<std::uint64_t> spawn_detached(const std::filesystem::path &exe,
                                     const std::vector<std::string> &args,
                                     const std::filesystem::path &working_dir = {});

// 等待目标进程退出。POSIX 骨架用 kill(pid,0) 轮询；生产环境建议改用
// 匿名管道 EOF、pidfd 或（Windows）OpenProcess(SYNCHRONIZE)。
Result<void> wait_for_exit(std::uint64_t pid, std::chrono::milliseconds timeout);

// 进程是否仍然存在。仅用于清理陈旧锁等场景，PID 可能被系统复用。
bool is_process_alive(std::uint64_t pid);

// 强制结束进程；进程已经消失时视为成功。
Result<void> terminate_process(std::uint64_t pid);

} // namespace relayup
