// Windows 特权助手内部共享声明：仅 helper_main_win.cpp 与 helper_win_*.cpp 使用。
// 拆分约定：
//   helper_win_common.cpp  进程/日志/客户端身份校验等共享工具
//   helper_win_pipe.cpp    命名管道服务（服务模式与控制台 --serve 共用）
//   helper_win_service.cpp SCM 服务外壳与控制台 --serve 外壳
//   helper_main_win.cpp    参数解析、一次性 UAC 安装流程与入口
// 业务校验（journal 边界、Ed25519）仍由 helper 协议层完成；外壳只负责生命周期与 IPC。

#pragma once

#ifndef _WIN32
#error "helper_win_* 仅在 Windows 上编译"
#endif

#include "relayup/helper_protocol.h"

#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace relayup_helper_win {

std::filesystem::path executable_path();

void log_line(const std::filesystem::path &work_root, const std::string &message);

std::string read_text(const std::filesystem::path &path);

// 宽字符 -> UTF-8（日志与控制台输出用），替代逐字符窄化。
std::string narrow_utf8(const std::wstring &text);

// 受信任更新器校验：镜像路径比对 + 平台签名 + 可选证书指纹。一次性 UAC 模式使用。
bool verify_client(const relayup::HelperConfig &config, std::optional<std::uint64_t> client_pid);

// 管道服务名 -> \\.\pipe\ 前缀的完整路径。
std::wstring pipe_path(const relayup::HelperConfig &config);

// 命名管道服务器：循环接受连接并执行 apply；stop_event 触发后退出。
int run_pipe_server(const relayup::HelperConfig &config, HANDLE stop_event);

// SCM 服务外壳：--service 模式入口。
int run_service(const wchar_t *name);

// 控制台外壳：--serve 模式入口（Ctrl+C/关闭窗口触发停止）。
int run_serve(const relayup::HelperConfig &config);

} // namespace relayup_helper_win
