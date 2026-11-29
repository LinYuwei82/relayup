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

Result<void> write_request(const std::filesystem::path &path, const std::string &text)
{
    HANDLE file = CreateFileW(path.wstring().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::Internal, "创建 helper v2 请求失败", "helper-client", false,
                          static_cast<int>(GetLastError()));
    std::size_t written = 0;
    while (written < text.size()) {
        DWORD chunk = 0;
        if (!WriteFile(file, text.data() + written,
                       static_cast<DWORD>(text.size() - written), &chunk, nullptr) || chunk == 0) {
            const DWORD error = GetLastError();
            CloseHandle(file);
            std::filesystem::remove(path);
            return make_error(ErrorCode::Internal, "写入 helper v2 请求失败", "helper-client",
                              false, static_cast<int>(error));
        }
        written += chunk;
    }
    const BOOL flushed = FlushFileBuffers(file);
    const DWORD error = flushed ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!flushed) {
        std::filesystem::remove(path);
        return make_error(ErrorCode::Internal, "持久化 helper v2 请求失败", "helper-client", false,
                          static_cast<int>(error));
    }
    return {};
}

} // namespace

Result<HelperReply> submit_update_to_helper(std::string_view helper_exe,
                                            const Journal &update,
                                            const std::filesystem::path &payload_path,
                                            std::chrono::milliseconds timeout)
{
    const std::filesystem::path helper(helper_exe);
    if (helper.empty() || !helper.is_absolute())
        return make_error(ErrorCode::InvalidState,
                          "Windows 需要 relayup_helper.exe 的绝对路径", "helper-client");
    if (!std::filesystem::is_regular_file(helper))
        return make_error(ErrorCode::NotFound,
                          "特权安装器不存在：" + helper.string(), "helper-client");
    if (payload_path.empty() || !payload_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload 必须是绝对路径", "helper-client");
    auto identity = validate_journal_identity(update);
    if (!identity)
        return identity.error();

    const auto config = helper.parent_path() / "relayup-helper.json";
    if (!std::filesystem::is_regular_file(config))
        return make_error(ErrorCode::NotFound,
                          "缺少助手配置：" + config.string(), "helper-client");

    const auto request_path = std::filesystem::temp_directory_path() /
                              ("relayup-request-" + update.update_id + "-" +
                               std::to_string(GetCurrentProcessId()) + "-" +
                               std::to_string(GetCurrentThreadId()) + "-" +
                               std::to_string(GetTickCount64()) + ".json");
    const std::string request = helper_request_json(update, payload_path);
    if (request.size() > 1024 * 1024)
        return make_error(ErrorCode::InvalidState, "helper v2 请求过大", "helper-client");
    auto written = write_request(request_path, request);
    if (!written)
        return written.error();

    const std::wstring helper_path = helper.wstring();
    const std::wstring parameters =
        L"--config " + quote(config.wstring()) + L" --client-pid " +
        std::to_wstring(GetCurrentProcessId()) + L" --request " + quote(request_path.wstring());

    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = L"runas";
    info.lpFile = helper_path.c_str();
    info.lpParameters = parameters.c_str();
    info.nShow = SW_HIDE;

    if (!ShellExecuteExW(&info)) {
        const DWORD error = GetLastError();
        std::filesystem::remove(request_path);
        if (error == ERROR_CANCELLED)
            return make_error(ErrorCode::Cancelled, "用户取消了 UAC 提权", "helper-client");
        return make_error(ErrorCode::PermissionDenied,
                          "无法启动提权安装器（错误 " + std::to_string(error) + "）",
                          "helper-client", false, static_cast<int>(error));
    }
    if (info.hProcess == nullptr) {
        std::filesystem::remove(request_path);
        return make_error(ErrorCode::Internal, "提权安装器未返回进程句柄", "helper-client");
    }

    const auto clamped = std::max<std::chrono::milliseconds>(timeout,
                                                             std::chrono::milliseconds{0});
    const DWORD wait_ms = static_cast<DWORD>(std::min<std::int64_t>(clamped.count(), INFINITE - 1));
    const DWORD waited = WaitForSingleObject(info.hProcess, wait_ms);
    DWORD exit_code = 0;
    if (waited == WAIT_OBJECT_0)
        (void)GetExitCodeProcess(info.hProcess, &exit_code);
    CloseHandle(info.hProcess);

    if (waited != WAIT_OBJECT_0) {
        // 安装器仍可能正在读取请求或执行更新，不能在超时后删除该文件。
        return make_error(ErrorCode::Timeout,
                          "等待提权安装器超时；安装器可能仍在后台完成更新", "helper-client");
    }
    std::filesystem::remove(request_path);

    HelperReply reply;
    reply.ok = exit_code == 0;
    if (reply.ok) {
        reply.code = "None";
        reply.message = "applied";
    } else {
        reply.code = exit_code == 6 ? "PermissionDenied"
                                    : (exit_code == 5 ? "InvalidJournal" : "Internal");
        reply.message = "提权安装器退出码 " + std::to_string(exit_code);
    }
    return reply;
}

} // namespace relayup
