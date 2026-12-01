#include "relayup/health.h"

#include "fault.h"
#include "health_internal.h"
#include "relayup/mini_json.h"
#include "relayup/process.h"
#include "relayup/sha256.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

namespace relayup {
namespace {

constexpr std::uint32_t kMaxFrame = 16 * 1024;
using Deadline = std::chrono::steady_clock::time_point;

std::string env(const char *name)
{
    const char *value = std::getenv(name);
    return value ? value : "";
}

std::wstring to_wide(const std::string &text)
{
    if (text.empty())
        return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0)
        return {};
    std::wstring output(static_cast<std::size_t>(size), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                             static_cast<int>(text.size()), output.data(), size))
        return {};
    return output;
}

DWORD remaining_ms(Deadline deadline)
{
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                          deadline - std::chrono::steady_clock::now())
                          .count();
    if (left <= 0)
        return 0;
    return static_cast<DWORD>(std::min<std::int64_t>(left, INFINITE - 1));
}

bool complete_io(HANDLE pipe, OVERLAPPED &overlapped, DWORD &transferred, Deadline deadline)
{
    const DWORD budget = remaining_ms(deadline);
    if (budget == 0 || WaitForSingleObject(overlapped.hEvent, budget) != WAIT_OBJECT_0) {
        (void)CancelIoEx(pipe, &overlapped);
        return false;
    }
    return GetOverlappedResult(pipe, &overlapped, &transferred, FALSE) != FALSE;
}

// 健康等待期间判断子进程是否仍存活。OpenProcess 失败且不是「进程不存在」时
// 视为存活：宁可等满 health_timeout，也不把权限受限的存活进程误判为退出。
bool health_child_alive(std::uint64_t pid)
{
    HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!process)
        return GetLastError() != ERROR_INVALID_PARAMETER;
    const DWORD state = WaitForSingleObject(process, 0);
    CloseHandle(process);
    return state == WAIT_TIMEOUT;
}

bool read_full(HANDLE pipe, void *data, std::size_t size, Deadline deadline)
{
    auto *out = static_cast<unsigned char *>(data);
    std::size_t done = 0;
    while (done < size) {
        OVERLAPPED overlapped{};
        overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (overlapped.hEvent == nullptr)
            return false;
        DWORD got = 0;
        BOOL ok = ReadFile(pipe, out + done, static_cast<DWORD>(size - done), &got, &overlapped);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = complete_io(pipe, overlapped, got, deadline);
        CloseHandle(overlapped.hEvent);
        if (!ok || got == 0)
            return false;
        done += got;
    }
    return true;
}

bool write_full(HANDLE pipe, const void *data, std::size_t size, Deadline deadline)
{
    const auto *in = static_cast<const unsigned char *>(data);
    std::size_t done = 0;
    while (done < size) {
        OVERLAPPED overlapped{};
        overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (overlapped.hEvent == nullptr)
            return false;
        DWORD sent = 0;
        BOOL ok = WriteFile(pipe, in + done, static_cast<DWORD>(size - done), &sent, &overlapped);
        if (!ok && GetLastError() == ERROR_IO_PENDING)
            ok = complete_io(pipe, overlapped, sent, deadline);
        CloseHandle(overlapped.hEvent);
        if (!ok || sent == 0)
            return false;
        done += sent;
    }
    return true;
}

Result<std::string> read_frame(HANDLE pipe, Deadline deadline)
{
    unsigned char prefix[4]{};
    if (!read_full(pipe, prefix, sizeof(prefix), deadline))
        return make_error(ErrorCode::Network, "健康帧 EOF 或被截断", "health");
    const std::uint32_t size = (static_cast<std::uint32_t>(prefix[0]) << 24) |
                               (static_cast<std::uint32_t>(prefix[1]) << 16) |
                               (static_cast<std::uint32_t>(prefix[2]) << 8) | prefix[3];
    if (size < 2 || size > kMaxFrame)
        return make_error(ErrorCode::InvalidState, "健康帧长度非法", "health");
    std::string text(size, '\0');
    if (!read_full(pipe, text.data(), size, deadline))
        return make_error(ErrorCode::Network, "健康帧正文被截断", "health");
    return text;
}

Result<void> write_frame(HANDLE pipe, const std::string &text, Deadline deadline)
{
    if (text.size() > kMaxFrame)
        return make_error(ErrorCode::InvalidState, "健康帧过大", "health");
    const std::uint32_t size = static_cast<std::uint32_t>(text.size());
    const unsigned char prefix[4]{static_cast<unsigned char>(size >> 24),
                                  static_cast<unsigned char>(size >> 16),
                                  static_cast<unsigned char>(size >> 8),
                                  static_cast<unsigned char>(size)};
    if (!write_full(pipe, prefix, sizeof(prefix), deadline) ||
        !write_full(pipe, text.data(), text.size(), deadline))
        return make_error(ErrorCode::Network, "健康帧发送失败", "health");
    return {};
}

Result<std::wstring> token_user_sid(HANDLE token)
{
    DWORD size = 0;
    (void)GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0)
        return make_error(ErrorCode::PermissionDenied, "读取令牌用户大小失败", "health", false,
                          static_cast<int>(GetLastError()));
    std::vector<unsigned char> storage(size);
    if (!GetTokenInformation(token, TokenUser, storage.data(), size, &size))
        return make_error(ErrorCode::PermissionDenied, "读取令牌用户失败", "health", false,
                          static_cast<int>(GetLastError()));
    const auto *token_user = reinterpret_cast<const TOKEN_USER *>(storage.data());
    wchar_t *text = nullptr;
    if (!ConvertSidToStringSidW(token_user->User.Sid, &text))
        return make_error(ErrorCode::PermissionDenied, "转换用户 SID 失败", "health", false,
                          static_cast<int>(GetLastError()));
    std::wstring result(text);
    LocalFree(text);
    return result;
}

Result<std::wstring> current_user_sid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return make_error(ErrorCode::PermissionDenied, "打开 supervisor 令牌失败", "health",
                          false, static_cast<int>(GetLastError()));
    auto sid = token_user_sid(token);
    CloseHandle(token);
    return sid;
}

Result<PSECURITY_DESCRIPTOR> pipe_security_descriptor(HANDLE child_token)
{
    auto current = current_user_sid();
    if (!current)
        return current.error();
    std::wstring sddl = L"D:P(A;;GA;;;";
    sddl += current.value();
    sddl += L")";
    if (child_token != nullptr) {
        auto child = token_user_sid(child_token);
        if (!child)
            return child.error();
        if (child.value() != current.value()) {
            sddl += L"(A;;GA;;;";
            sddl += child.value();
            sddl += L")";
        }
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        return make_error(ErrorCode::PermissionDenied, "创建健康管道 ACL 失败", "health", false,
                          static_cast<int>(GetLastError()));
    return descriptor;
}

Result<void> report(std::string_view action, std::int64_t build, std::string_view reason,
                    std::chrono::milliseconds timeout)
{
    if (!health_handoff_active())
        return make_error(ErrorCode::InvalidState, "当前进程不是更新健康交接子进程", "health-client");
    const std::string endpoint = env("RELAYUP_HEALTH_ENDPOINT");
    const std::string update = env("RELAYUP_UPDATE_ID");
    const std::string nonce = env("RELAYUP_HEALTH_NONCE");
    const std::wstring pipe_name = to_wide(endpoint);
    if (pipe_name.empty())
        return make_error(ErrorCode::InvalidState, "健康命名管道端点非法", "health-client");
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    const std::string request =
        detail::health_message(action, update, nonce, build, current_pid(), reason);

    while (std::chrono::steady_clock::now() < deadline) {
        const DWORD wait = std::min<DWORD>(remaining_ms(deadline), 100);
        (void)WaitNamedPipeW(pipe_name.c_str(), wait);
        HANDLE pipe = CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                  OPEN_EXISTING,
                                  FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
                                      SECURITY_IDENTIFICATION,
                                  nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_ACCESS_DENIED)
                return make_error(ErrorCode::PermissionDenied, "健康管道 ACL 拒绝当前应用",
                                  "health-client");
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            continue;
        }

        auto sent = write_frame(pipe, request, deadline);
        if (!sent) {
            CloseHandle(pipe);
            continue;
        }
        auto reply = read_frame(pipe, deadline);
        CloseHandle(pipe);
        if (!reply) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            continue;
        }
        auto parsed = json::parse(reply.value());
        if (!parsed || !parsed.value().is_object())
            return make_error(ErrorCode::InvalidState, "健康 ack 非法", "health-client");
        const auto &root = parsed.value();
        const auto *protocol = root.find("relayup");
        const auto *ack_update = root.find("update_id");
        const auto *ack_nonce = root.find("nonce");
        const auto *ack_action = root.find("action");
        if (!protocol || protocol->as_u64(0) != kHealthProtocolVersion || !ack_update ||
            ack_update->as_string() != update || !ack_nonce || ack_nonce->as_string() != nonce ||
            !ack_action || ack_action->as_string() != "ack")
            return make_error(ErrorCode::SignatureInvalid, "健康 ack 身份不匹配", "health-client");
        return {};
    }
    return make_error(ErrorCode::Timeout, "等待更新健康服务或 ack 超时", "health-client", true);
}

} // namespace

std::string health_endpoint_for(std::string_view update_id, std::string_view nonce,
                                const std::filesystem::path &)
{
    std::string identity(update_id);
    identity.push_back('\0');
    identity.append(nonce);
    return "\\\\.\\pipe\\relayup-" + sha256_hex(identity);
}

Result<void> report_update_ready(std::int64_t build, std::chrono::milliseconds timeout)
{
    return report("ready", build, {}, timeout);
}

Result<void> report_update_failure(std::int64_t build, std::string_view reason,
                                   std::chrono::milliseconds timeout)
{
    return report("failure", build, reason, timeout);
}

namespace detail {

Result<HealthReport> wait_for_health_report(const HealthWaitOptions &options,
                                            std::chrono::milliseconds timeout)
{
    const std::string endpoint =
        health_endpoint_for(options.update_id, options.nonce, options.transaction_root);
    const std::wstring pipe_name = to_wide(endpoint);
    if (pipe_name.empty())
        return make_error(ErrorCode::InvalidState, "健康命名管道端点非法", "health");
    auto descriptor = pipe_security_descriptor(static_cast<HANDLE>(options.child_token));
    if (!descriptor)
        return descriptor.error();
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.lpSecurityDescriptor = descriptor.value();
    HANDLE pipe = CreateNamedPipeW(pipe_name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                                       PIPE_REJECT_REMOTE_CLIENTS,
                                   1, kMaxFrame + 4, kMaxFrame + 4, 0, &security);
    const DWORD create_error = pipe == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    LocalFree(descriptor.value());
    if (pipe == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::PermissionDenied, "创建健康命名管道失败", "health", false,
                          static_cast<int>(create_error));

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    OVERLAPPED connected{};
    connected.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (connected.hEvent == nullptr) {
        CloseHandle(pipe);
        return make_error(ErrorCode::Internal, "创建健康管道事件失败", "health", false,
                          static_cast<int>(GetLastError()));
    }
    BOOL accepted = ConnectNamedPipe(pipe, &connected);
    bool child_exited = false;
    if (!accepted) {
        const DWORD error = GetLastError();
        if (error == ERROR_PIPE_CONNECTED) {
            accepted = TRUE;
        } else if (error == ERROR_IO_PENDING) {
            for (;;) {
                const DWORD budget = remaining_ms(deadline);
                if (budget == 0)
                    break;
                const DWORD slice = std::min<DWORD>(budget, 100);
                const DWORD state = WaitForSingleObject(connected.hEvent, slice);
                if (state == WAIT_OBJECT_0) {
                    DWORD transferred = 0;
                    accepted = GetOverlappedResult(pipe, &connected, &transferred, FALSE) != FALSE;
                    break;
                }
                // 新程序崩溃/提前退出时立即回滚，而不是等满 health_timeout。
                if (options.child_pid != 0 && !health_child_alive(options.child_pid)) {
                    // 最后再看一眼事件：进程可能在「已连接/已发报告」后才退出。
                    if (WaitForSingleObject(connected.hEvent, 0) == WAIT_OBJECT_0) {
                        DWORD transferred = 0;
                        accepted =
                            GetOverlappedResult(pipe, &connected, &transferred, FALSE) != FALSE;
                        break;
                    }
                    child_exited = true;
                    (void)CancelIoEx(pipe, &connected);
                    break;
                }
            }
        }
    }
    CloseHandle(connected.hEvent);
    if (child_exited) {
        CloseHandle(pipe);
        return make_error(ErrorCode::InvalidState, "新程序在健康报告前退出", "health", false);
    }
    if (!accepted) {
        CloseHandle(pipe);
        return make_error(ErrorCode::Timeout, "等待新程序健康报告超时", "health", true);
    }

    auto fail = [&](Error error) -> Result<HealthReport> {
        CloseHandle(pipe);
        return error;
    };
    auto reject = [&](Error error) -> Result<HealthReport> {
        (void)write_frame(pipe,
                          health_message("reject", options.update_id, options.nonce, options.build,
                                         current_pid()),
                          deadline);
        return fail(error);
    };

    DWORD client_pid = 0;
    if (!GetNamedPipeClientProcessId(pipe, &client_pid))
        return fail(make_error(ErrorCode::PermissionDenied, "无法读取健康对端 PID", "health",
                               false, static_cast<int>(GetLastError())));
    if (options.child_pid != 0 && options.child_pid != client_pid)
        return fail(make_error(ErrorCode::PermissionDenied, "健康报告不是来自本次子进程", "health"));
    auto start = process_start_id(client_pid);
    if (!start)
        return fail(start.error());
    if (options.child_pid != 0 && !options.child_start_id.empty() &&
        start.value() != options.child_start_id)
        return fail(make_error(ErrorCode::PermissionDenied, "健康子进程启动标识不匹配", "health"));

    auto frame = read_frame(pipe, deadline);
    if (!frame)
        return fail(frame.error());
    auto parsed = json::parse(frame.value());
    if (!parsed || !parsed.value().is_object())
        return reject(make_error(ErrorCode::InvalidState, "健康消息不是 JSON 对象", "health"));
    const auto &root = parsed.value();
    const auto *protocol = root.find("relayup");
    const auto *update = root.find("update_id");
    const auto *nonce = root.find("nonce");
    const auto *build = root.find("build");
    const auto *pid = root.find("pid");
    const auto *action = root.find("action");
    if (!protocol || protocol->as_u64(0) != kHealthProtocolVersion || !update ||
        update->as_string() != options.update_id || !nonce ||
        nonce->as_string() != options.nonce || !build ||
        static_cast<int>(build->as_u64(0)) != options.build || !pid ||
        pid->as_u64(0) != client_pid)
        return reject(make_error(ErrorCode::SignatureInvalid, "健康消息绑定校验失败", "health"));
    if (!action || (action->as_string() != "ready" && action->as_string() != "failure"))
        return reject(make_error(ErrorCode::InvalidState, "未知健康动作", "health"));

    const bool ready = action->as_string() == "ready";
    if (ready && options.on_ready) {
        auto persisted = options.on_ready();
        if (!persisted)
            return fail(persisted.error());
    }
    if (auto injected = fail_point("health_ack"); !injected)
        return fail(injected.error());
    crash_point("health_ack");
    auto acked = write_frame(pipe,
                             health_message("ack", options.update_id, options.nonce, options.build,
                                            current_pid()),
                             deadline);
    if (!acked)
        return fail(acked.error());
    (void)FlushFileBuffers(pipe);
    CloseHandle(pipe);

    HealthReport report;
    report.ready = ready;
    report.pid = client_pid;
    report.start_id = start.take();
    if (const auto *reason = root.find("reason"))
        report.reason = reason->as_string();
    return report;
}

} // namespace detail
} // namespace relayup
