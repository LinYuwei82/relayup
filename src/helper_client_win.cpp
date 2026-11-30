#include "relayup/path_utf8.h"
#include "relayup/helper_protocol.h"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace relayup {

namespace {

constexpr std::uint32_t kMaxMessage = 1024 * 1024;

std::wstring quote(const std::wstring &value)
{
    return L"\"" + value + L"\"";
}

std::uint32_t to_network(std::uint32_t value)
{
    return ((value & 0x000000FFu) << 24) | ((value & 0x0000FF00u) << 8) |
           ((value & 0x00FF0000u) >> 8) | ((value & 0xFF000000u) >> 24);
}

std::uint32_t from_network(std::uint32_t value)
{
    return to_network(value);
}

bool is_pipe_target(std::string_view target)
{
    if (target.rfind("\\\\.\\pipe\\", 0) == 0)
        return true;
    return target.find('\\') == std::string::npos &&
           target.find('/') == std::string::npos &&
           target.find(':') == std::string::npos;
}

std::wstring pipe_path(std::string_view name)
{
    std::wstring wide(name.begin(), name.end());
    if (wide.rfind(L"\\\\.\\pipe\\", 0) == 0)
        return wide;
    return L"\\\\.\\pipe\\" + wide;
}

DWORD remaining_ms(std::chrono::steady_clock::time_point deadline)
{
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    return left.count() <= 0 ? 0 : static_cast<DWORD>(left.count());
}

bool pipe_read_exact(HANDLE pipe, void *buffer, DWORD size,
                     std::chrono::steady_clock::time_point deadline)
{
    auto *data = static_cast<unsigned char *>(buffer);
    DWORD offset = 0;
    while (offset < size) {
        OVERLAPPED overlapped{};
        overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (overlapped.hEvent == nullptr)
            return false;
        DWORD got = 0;
        const BOOL ok = ReadFile(pipe, data + offset, size - offset, &got, &overlapped);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            const DWORD wait = remaining_ms(deadline);
            if (wait == 0 || WaitForSingleObject(overlapped.hEvent, wait) != WAIT_OBJECT_0 ||
                !GetOverlappedResult(pipe, &overlapped, &got, FALSE)) {
                CancelIoEx(pipe, &overlapped);
                CloseHandle(overlapped.hEvent);
                return false;
            }
        } else if (!ok) {
            CloseHandle(overlapped.hEvent);
            return false;
        }
        CloseHandle(overlapped.hEvent);
        if (got == 0)
            return false;
        offset += got;
    }
    return true;
}

bool pipe_write_all(HANDLE pipe, const void *buffer, DWORD size,
                    std::chrono::steady_clock::time_point deadline)
{
    const auto *data = static_cast<const unsigned char *>(buffer);
    DWORD offset = 0;
    while (offset < size) {
        OVERLAPPED overlapped{};
        overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (overlapped.hEvent == nullptr)
            return false;
        DWORD sent = 0;
        const BOOL ok = WriteFile(pipe, data + offset, size - offset, &sent, &overlapped);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            const DWORD wait = remaining_ms(deadline);
            if (wait == 0 || WaitForSingleObject(overlapped.hEvent, wait) != WAIT_OBJECT_0 ||
                !GetOverlappedResult(pipe, &overlapped, &sent, FALSE)) {
                CancelIoEx(pipe, &overlapped);
                CloseHandle(overlapped.hEvent);
                return false;
            }
        } else if (!ok) {
            CloseHandle(overlapped.hEvent);
            return false;
        }
        CloseHandle(overlapped.hEvent);
        if (sent == 0)
            return false;
        offset += sent;
    }
    return true;
}

Result<HelperReply> submit_via_pipe(std::string_view pipe_name, const std::string &request,
                                    std::chrono::milliseconds timeout)
{
    const std::wstring path = pipe_path(pipe_name);
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (;;) {
        pipe = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe != INVALID_HANDLE_VALUE)
            break;
        const DWORD error = GetLastError();
        if (error == ERROR_PIPE_BUSY && remaining_ms(deadline) > 0) {
            (void)WaitNamedPipeW(path.c_str(), std::min<DWORD>(remaining_ms(deadline), 200));
            continue;
        }
        if (error == ERROR_ACCESS_DENIED)
            return make_error(ErrorCode::PermissionDenied,
                              "命名管道拒绝访问：当前账户不在允许列表", "helper-client", false,
                              static_cast<int>(error));
        return make_error(ErrorCode::NotFound,
                          "无法连接 relayup helper 服务（错误 " + std::to_string(error) + "）",
                          "helper-client", false, static_cast<int>(error));
    }

    DWORD mode = PIPE_READMODE_MESSAGE;
    (void)SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);

    std::uint32_t frame = to_network(static_cast<std::uint32_t>(request.size()));
    bool ok = pipe_write_all(pipe, &frame, sizeof(frame), deadline) &&
              pipe_write_all(pipe, request.data(), static_cast<DWORD>(request.size()), deadline);
    std::uint32_t reply_frame = 0;
    ok = ok && pipe_read_exact(pipe, &reply_frame, sizeof(reply_frame), deadline);
    const std::uint32_t reply_size = from_network(reply_frame);
    if (ok && (reply_size < 2 || reply_size > kMaxMessage)) {
        CloseHandle(pipe);
        return make_error(ErrorCode::InvalidState, "helper 回复长度非法", "helper-client");
    }
    std::string reply_text;
    if (ok) {
        reply_text.assign(reply_size, '\0');
        ok = pipe_read_exact(pipe, reply_text.data(), reply_size, deadline);
    }
    CloseHandle(pipe);
    if (!ok)
        return make_error(ErrorCode::Timeout, "等待 relayup helper 回复超时", "helper-client");
    return parse_helper_reply(reply_text);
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
    if (payload_path.empty() || !payload_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload 必须是绝对路径", "helper-client");
    auto identity = validate_journal_identity(update);
    if (!identity)
        return identity.error();

    if (is_pipe_target(helper_exe)) {
        const std::string request = helper_request_json(update, payload_path);
        if (request.size() > kMaxMessage)
            return make_error(ErrorCode::InvalidState, "helper v2 请求过大", "helper-client");
        const auto clamped = std::max<std::chrono::milliseconds>(timeout,
                                                                 std::chrono::milliseconds{1});
        return submit_via_pipe(helper_exe, request, clamped);
    }

    const std::filesystem::path helper(helper_exe);
    if (helper.empty() || !helper.is_absolute())
        return make_error(ErrorCode::InvalidState,
                          "Windows 需要 relayup_helper.exe 的绝对路径", "helper-client");
    if (!std::filesystem::is_regular_file(helper))
        return make_error(ErrorCode::NotFound,
                          "特权安装器不存在：" + path_to_utf8(helper), "helper-client");

    const auto config = helper.parent_path() / "relayup-helper.json";
    if (!std::filesystem::is_regular_file(config))
        return make_error(ErrorCode::NotFound,
                          "缺少助手配置：" + path_to_utf8(config), "helper-client");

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
