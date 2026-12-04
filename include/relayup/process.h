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
    // 仅 Windows：桌面用户的主令牌句柄，用于以该用户身份重启应用。重启 API 由本进程
    // （特权助手）自身令牌的特权与所在会话决定，选择规则与理由见
    // docs/win-relaunch-token-privileges.md §2：
    //   持 SeAssignPrimaryToken → CreateProcessAsUserW（跨会话，服务模式走这条）；
    //   否则在交互会话用 CreateProcessWithTokenW（一次性 UAC 路径；子进程留在调用方会话，
    //   故服务/会话 0 不可用）；两者皆不成立则拒绝并回滚，不做静默降级。
    // 判定读的是"启用之后"的属性位：Windows 不把 SeAssignPrimaryToken/SeIncreaseQuota 作为
    // 登录默认启用的权下发，部署期授权只让权"存在于令牌"，启用由本函数在重启前后临时完成并还原
    // （§3.6）；还原失败按 fail closed 处理，本次重启判失败。
    void *windows_token = nullptr;
};

using SpawnEnvironment = std::vector<std::pair<std::string, std::string>>;

struct SpawnedProcess {
    std::uint64_t pid = 0;
    std::string start_id;
    // 仅 Windows 的令牌重启分支填充实际使用的 API 名（create-process-as-user /
    // create-process-with-token），供调用方写入工作目录日志作验收证据；其余路径为空。
    std::string relaunch_api;
    // 仅 Windows 的令牌重启分支填充：§3.6 特权启用（acquisition）后的审计串尾段，
    // 由调用方在 relaunch api= 之前落同一份日志。缺这行等于 acquisition 分支未被验证。
    std::string relaunch_privilege_audit;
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
