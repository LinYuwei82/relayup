// Windows 特权助手外壳：SCM 服务模式（--service）与控制台 --serve 模式。
// 两种外壳都复用 helper_win_pipe.cpp 的命名管道服务器；本文件只负责
// 生命周期（服务状态上报、停止事件、控制台 Ctrl+C 处理）。

#include "helper_win_internal.h"

#include "relayup/path_utf8.h"

#include <atomic>
#include <iostream>
#include <thread>

using namespace relayup;

namespace relayup_helper_win {

namespace {

// ---------------------------------------------------------------- SCM 服务外壳

HANDLE g_stop_event = nullptr;
SERVICE_STATUS_HANDLE g_status_handle = nullptr;
SERVICE_STATUS g_status{};

void report_status(DWORD state, DWORD win32_exit = NO_ERROR, DWORD wait_hint = 0)
{
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32_exit;
    g_status.dwWaitHint = wait_hint;
    g_status.dwControlsAccepted =
        state == SERVICE_RUNNING ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    if (g_status_handle != nullptr)
        SetServiceStatus(g_status_handle, &g_status);
}

DWORD WINAPI service_control(DWORD control, DWORD, void *, void *)
{
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        report_status(SERVICE_STOP_PENDING, NO_ERROR, 10000);
        if (g_stop_event != nullptr)
            SetEvent(g_stop_event);
    } else if (control == SERVICE_CONTROL_INTERROGATE) {
        report_status(g_status.dwCurrentState);
    }
    return NO_ERROR;
}

std::filesystem::path service_config_path(DWORD argc, LPWSTR *argv)
{
    for (DWORD i = 1; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], L"--config") == 0)
            return std::filesystem::path(argv[i + 1]);
    }
    return executable_path().parent_path() / "relayup-helper.json";
}

std::wstring service_name_from_args(DWORD argc, LPWSTR *argv)
{
    for (DWORD i = 1; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], L"--service-name") == 0)
            return argv[i + 1];
    }
    return L"relayup-helper";
}

void WINAPI service_main(DWORD argc, LPWSTR *argv)
{
    const std::wstring service_name = service_name_from_args(argc, argv);
    g_status_handle = RegisterServiceCtrlHandlerExW(service_name.c_str(), service_control, nullptr);
    if (g_status_handle == nullptr)
        return;
    report_status(SERVICE_START_PENDING, NO_ERROR, 15000);

    g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const auto config_path = service_config_path(argc, argv);
    auto config = read_helper_config(config_path);
    if (!config) {
        log_line({}, "服务配置不可信: " + config.error().message);
        report_status(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, 0);
        return;
    }
    if (config.value().pipe_allowed_sid.empty())
        log_line(config.value().work_root, "warning: pipe_allowed_sid 为空，仅管理员可连接");
    log_line(config.value().work_root, "service starting: " + relayup::path_to_utf8(config_path));

    std::atomic<bool> done{false};
    std::thread worker([&] {
        const int code = run_pipe_server(config.value(), g_stop_event);
        if (code != 0)
            log_line(config.value().work_root, "pipe server exited with " + std::to_string(code));
        done = true;
    });

    report_status(SERVICE_RUNNING);
    WaitForSingleObject(g_stop_event, INFINITE);
    report_status(SERVICE_STOP_PENDING, NO_ERROR, 10000);
    if (worker.joinable())
        worker.join();
    report_status(SERVICE_STOPPED);
    CloseHandle(g_stop_event);
    g_stop_event = nullptr;
    (void)done;
}

int run_service_impl(const wchar_t *name)
{
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(name), service_main},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        std::cerr << "StartServiceCtrlDispatcher 失败（错误 " << GetLastError()
                  << "）；服务模式下必须由 SCM 启动\n";
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------- 控制台 --serve

HANDLE g_console_stop = nullptr;

BOOL WINAPI console_control(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        if (g_console_stop != nullptr)
            SetEvent(g_console_stop);
        return TRUE;
    }
    return FALSE;
}

int run_serve_impl(const HelperConfig &config)
{
    g_console_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(console_control, TRUE);
    const int code = run_pipe_server(config, g_console_stop);
    CloseHandle(g_console_stop);
    g_console_stop = nullptr;
    return code;
}

} // namespace

int run_service(const wchar_t *name)
{
    return run_service_impl(name);
}

int run_serve(const HelperConfig &config)
{
    return run_serve_impl(config);
}

} // namespace relayup_helper_win
