#include "relayup/helper_protocol.h"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <string>

namespace relayup {

namespace {

std::wstring quote(const std::wstring &value)
{
    return L"\"" + value + L"\"";
}

} // namespace

Result<HelperReply> submit_journal_to_helper(std::string_view helper_exe,
                                             const std::filesystem::path &journal_path,
                                             std::chrono::milliseconds timeout)
{
    const std::filesystem::path helper(helper_exe);
    if (helper.empty() || !helper.is_absolute())
        return make_error(ErrorCode::InvalidState,
                          "Windows 需要 relayup_helper.exe 的绝对路径", "helper-client");
    if (!std::filesystem::is_regular_file(helper))
        return make_error(ErrorCode::NotFound,
                          "特权安装器不存在：" + helper.string(), "helper-client");
    if (journal_path.empty() || !journal_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "journal 必须是绝对路径", "helper-client");

    const auto config = helper.parent_path() / "relayup-helper.json";
    if (!std::filesystem::is_regular_file(config))
        return make_error(ErrorCode::NotFound,
                          "缺少助手配置：" + config.string(), "helper-client");

    const std::wstring helper_path = helper.wstring();
    const std::wstring parameters =
        L"--config " + quote(config.wstring()) + L" --client-pid " +
        std::to_wstring(GetCurrentProcessId()) + L" --apply " +
        quote(journal_path.wstring());

    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = L"runas";
    info.lpFile = helper_path.c_str();
    info.lpParameters = parameters.c_str();
    info.nShow = SW_HIDE;

    if (!ShellExecuteExW(&info)) {
        const DWORD error = GetLastError();
        if (error == ERROR_CANCELLED)
            return make_error(ErrorCode::Cancelled, "用户取消了 UAC 提权", "helper-client");
        return make_error(ErrorCode::PermissionDenied,
                          "无法启动提权安装器（错误 " + std::to_string(error) + "）",
                          "helper-client", false, static_cast<int>(error));
    }
    if (info.hProcess == nullptr)
        return make_error(ErrorCode::Internal, "提权安装器未返回进程句柄", "helper-client");

    const auto wait_ms =
        static_cast<DWORD>(std::max<std::chrono::milliseconds>(timeout,
                                                               std::chrono::milliseconds{0})
                               .count());
    const DWORD waited = WaitForSingleObject(info.hProcess, wait_ms);
    DWORD exit_code = 0;
    (void)GetExitCodeProcess(info.hProcess, &exit_code);
    CloseHandle(info.hProcess);

    if (waited != WAIT_OBJECT_0) {
        return make_error(ErrorCode::Timeout,
                          "等待提权安装器超时；安装器可能仍在后台完成更新", "helper-client");
    }

    HelperReply reply;
    reply.ok = exit_code == 0;
    reply.code = reply.ok ? "None" : "Internal";
    reply.message = reply.ok ? "applied"
                             : "提权安装器退出码 " + std::to_string(exit_code);
    return reply;
}

} // namespace relayup
