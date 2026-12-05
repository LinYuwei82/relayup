// Windows 特权助手命名管道服务：服务模式与控制台 --serve 共用。
// 通过带 ACL 的命名管道接收 helper v2 请求，用连接方令牌以桌面用户身份重启应用。
// 请求的业务校验（journal 边界、Ed25519）由 helper 协议层完成。

#include "helper_win_internal.h"

#include "relayup/applier.h"
#include "relayup/path_utf8.h"

#include <sddl.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace relayup;

namespace relayup_helper_win {

namespace {

constexpr std::uint32_t kMaxMessage = 1024 * 1024;

std::uint32_t from_network(std::uint32_t value)
{
    return ((value & 0x000000FFu) << 24) | ((value & 0x0000FF00u) << 8) |
           ((value & 0x00FF0000u) >> 8) | ((value & 0xFF000000u) >> 24);
}

std::uint32_t to_network(std::uint32_t value)
{
    return from_network(value);
}

std::string sid_of_token(HANDLE token)
{
    DWORD size = 0;
    (void)GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0)
        return {};
    std::vector<unsigned char> buffer(size);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), size, &size))
        return {};
    const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &text))
        return {};
    const std::wstring wide(text);
    LocalFree(text);
    return narrow_utf8(wide);
}

// 从命名管道连接方获取主令牌：服务因此能以客户端桌面用户身份重启新版本。
// 需要服务账户具备 SeImpersonate / SeAssignPrimaryToken / SeIncreaseQuota。
HANDLE pipe_client_token(HANDLE pipe, const HelperConfig &config, std::string &reason)
{
    if (!ImpersonateNamedPipeClient(pipe)) {
        reason = "无法模拟管道客户端（错误 " + std::to_string(GetLastError()) + "）";
        return nullptr;
    }
    HANDLE thread_token = nullptr;
    const BOOL opened = OpenThreadToken(GetCurrentThread(),
                                        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
                                        TRUE, &thread_token);
    if (!opened) {
        reason = "无法读取客户端令牌（错误 " + std::to_string(GetLastError()) + "）";
        RevertToSelf();
        return nullptr;
    }
    RevertToSelf();

    const std::string sid = sid_of_token(thread_token);
    if (!config.pipe_allowed_sid.empty() && sid != config.pipe_allowed_sid) {
        reason = "客户端 SID " + sid + " 不被允许";
        CloseHandle(thread_token);
        return nullptr;
    }

    HANDLE primary = nullptr;
    if (!DuplicateTokenEx(thread_token, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                          TokenPrimary, &primary)) {
        reason = "无法复制客户端令牌（错误 " + std::to_string(GetLastError()) + "）";
    }
    CloseHandle(thread_token);
    return primary;
}

HelperReply apply_from_client(const HelperConfig &config, std::string_view payload,
                              HANDLE relaunch_token)
{
    HelperReply reply;
    auto request = parse_helper_request(payload);
    if (!request) {
        reply.code = to_string(request.error().code);
        reply.message = request.error().message;
        return reply;
    }
    auto boundary = validate_helper_journal(config, request.value().update);
    if (!boundary) {
        reply.code = to_string(boundary.error().code);
        reply.message = boundary.error().message;
        return reply;
    }
    auto policy = helper_policy(config);
    policy.payload_path = request.value().payload_path;
    policy.relaunch_token = relaunch_token;
    const auto handoff = policy.work_root /
                         ("journal-" + request.value().update.update_id + ".json");
    auto applied = apply_journal(request.value().update, handoff, policy);
    if (!applied) {
        reply.code = to_string(applied.error().code);
        reply.message = applied.error().message;
        return reply;
    }
    reply.ok = true;
    reply.code = "None";
    reply.message = "applied";
    return reply;
}

bool read_exact(HANDLE pipe, HANDLE stop_event, void *buffer, DWORD size)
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
            HANDLE waits[2] = {stop_event, overlapped.hEvent};
            const DWORD waited = WaitForMultipleObjects(2, waits, FALSE, 30000);
            if (waited == WAIT_OBJECT_0) {
                CancelIoEx(pipe, &overlapped);
                CloseHandle(overlapped.hEvent);
                return false;
            }
            if (waited != WAIT_OBJECT_0 + 1 ||
                !GetOverlappedResult(pipe, &overlapped, &got, FALSE)) {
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

bool write_all(HANDLE pipe, const void *buffer, DWORD size)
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
            if (WaitForSingleObject(overlapped.hEvent, 30000) != WAIT_OBJECT_0 ||
                !GetOverlappedResult(pipe, &overlapped, &sent, FALSE)) {
                CloseHandle(overlapped.hEvent);
                return false;
            }
        } else if (!ok) {
            CloseHandle(overlapped.hEvent);
            return false;
        }
        if (sent == 0)
            return false;
        offset += sent;
    }
    return true;
}

void handle_pipe_client(HANDLE pipe, HANDLE stop_event, const HelperConfig &config)
{
    std::uint32_t network_size = 0;
    HelperReply reply;
    if (!read_exact(pipe, stop_event, &network_size, sizeof(network_size))) {
        return;
    }
    const std::uint32_t size = from_network(network_size);
    if (size < 2 || size > kMaxMessage) {
        reply.code = "InvalidState";
        reply.message = "请求长度非法";
    } else {
        std::string payload(size, '\0');
        if (!read_exact(pipe, stop_event, payload.data(), size)) {
            reply.code = "InvalidState";
            reply.message = "请求被截断";
        } else {
            std::string reason;
            HANDLE token = pipe_client_token(pipe, config, reason);
            if (token == nullptr) {
                reply.code = "PermissionDenied";
                reply.message = reason;
                log_line(config.work_root, "rejected pipe client: " + reason);
            } else {
                reply = apply_from_client(config, payload, token);
                CloseHandle(token);
                log_line(config.work_root,
                         reply.ok ? "apply committed via pipe"
                                  : "apply failed via pipe: " + reply.message);
            }
        }
    }

    const std::string text = helper_reply_json(reply);
    const std::uint32_t reply_size = to_network(static_cast<std::uint32_t>(text.size()));
    (void)write_all(pipe, &reply_size, sizeof(reply_size));
    (void)write_all(pipe, text.data(), static_cast<DWORD>(text.size()));
}

bool make_pipe_security(const HelperConfig &config, SECURITY_ATTRIBUTES &attributes,
                        PSECURITY_DESCRIPTOR &descriptor)
{
    std::string sddl = "D:(A;;GA;;;BA)";
    if (!config.pipe_allowed_sid.empty())
        sddl += "(A;;GA;;;" + config.pipe_allowed_sid + ")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        log_line(config.work_root,
                 "管道安全描述符构造失败（错误 " + std::to_string(GetLastError()) + "）");
        return false;
    }
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    attributes.bInheritHandle = FALSE;
    return true;
}

} // namespace

std::wstring pipe_path(const HelperConfig &config)
{
    std::wstring name(config.service_name.begin(), config.service_name.end());
    if (name.rfind(L"\\\\.\\pipe\\", 0) == 0)
        return name;
    return L"\\\\.\\pipe\\" + name;
}

int run_pipe_server(const HelperConfig &config, HANDLE stop_event)
{
    auto recovered = recover_pending_transactions(helper_policy(config));
    if (!recovered)
        log_line(config.work_root, "pending recovery: " + recovered.error().message);

    const std::wstring path = pipe_path(config);
    log_line(config.work_root, "listening on " + narrow_utf8(path) +
                                   " for " + relayup::path_to_utf8(config.install_root));
    for (;;) {
        if (WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0)
            break;

        SECURITY_ATTRIBUTES attributes{};
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!make_pipe_security(config, attributes, descriptor))
            return 1;

        HANDLE pipe = CreateNamedPipeW(
            path.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 4,
            kMaxMessage, kMaxMessage, 0, &attributes);
        LocalFree(descriptor);
        if (pipe == INVALID_HANDLE_VALUE) {
            log_line(config.work_root,
                     "创建命名管道失败（错误 " + std::to_string(GetLastError()) + "）");
            return 1;
        }

        OVERLAPPED overlapped{};
        overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (overlapped.hEvent == nullptr) {
            CloseHandle(pipe);
            return 1;
        }
        BOOL connected = ConnectNamedPipe(pipe, &overlapped);
        DWORD error = connected ? ERROR_SUCCESS : GetLastError();
        if (!connected && error == ERROR_IO_PENDING) {
            HANDLE waits[2] = {stop_event, overlapped.hEvent};
            const DWORD waited = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (waited == WAIT_OBJECT_0) {
                CancelIoEx(pipe, &overlapped);
                CloseHandle(overlapped.hEvent);
                CloseHandle(pipe);
                break;
            }
            DWORD transferred = 0;
            if (waited != WAIT_OBJECT_0 + 1 ||
                !GetOverlappedResult(pipe, &overlapped, &transferred, FALSE)) {
                CloseHandle(overlapped.hEvent);
                CloseHandle(pipe);
                continue;
            }
        } else if (!connected && error != ERROR_PIPE_CONNECTED) {
            CloseHandle(overlapped.hEvent);
            CloseHandle(pipe);
            continue;
        }
        CloseHandle(overlapped.hEvent);

        handle_pipe_client(pipe, stop_event, config);
        // FlushFileBuffers 会等待客户端读走已写入的回复；否则紧随其后的
        // DisconnectNamedPipe 可能丢弃仍在管道缓冲区中的回复正文。
        (void)FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    log_line(config.work_root, "pipe server stopped");
    return 0;
}

} // namespace relayup_helper_win
