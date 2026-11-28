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

} // namespace relayup
