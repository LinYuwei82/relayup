#pragma once

#include "relayup/journal.h"
#include "relayup/result.h"

#include <filesystem>

namespace relayup {

// 沙盒检测：macOS 看 APP_SANDBOX_CONTAINER_ID，Windows 看 TokenIsAppContainer。
bool is_app_sandboxed();

// 当前进程是否已提权（POSIX: euid==0，Windows: TokenElevation）。
bool is_process_elevated();

// 通过写入探针判断目录是否可写；目录不存在返回 false。
bool is_directory_writable(const std::filesystem::path &directory);

enum class InstallPrivilege {
    Writable,          // 当前进程可直接写安装目录
    NeedsElevation,    // 非沙盒但不可写：需要管理员/root 或特权助手
    BlockedBySandbox,  // 沙盒进程不能直接写，必须走 XPC/特权助手
};

// 仅对已存在的安装目录有意义；不存在的目录无法探测权限。
InstallPrivilege classify_install_privilege(const std::filesystem::path &install_root);

// XPC/特权助手侧的请求边界校验（更新器 --xpc-helper 模式使用）：
// - install_root 必须与助手预配置的安装根一致；
// - relaunch_exe 必须位于 install_root 内，相对路径不得包含 ".."；
// - health_file 为绝对路径时同样必须位于 install_root 内。
// journal 的签名绑定由 apply_journal 单独复核。
Result<void> validate_helper_request(const Journal &journal,
                                     const std::filesystem::path &expected_install_root);

} // namespace relayup
