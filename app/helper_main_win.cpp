// Windows 特权助手：既可作为 SCM 服务常驻（服务优先），也可保留一次性 UAC 模式。
// 服务模式通过带 ACL 的命名管道接收 helper v2 请求，用连接方令牌以桌面用户身份重启应用。
// 业务校验（journal 边界、Ed25519）仍由 helper 协议层完成；服务外壳只负责生命周期与 IPC。

#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
#include "relayup/journal.h"
#include "relayup/platform_signature.h"
#include "relayup/process.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <tlhelp32.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace relayup;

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

struct Args {
    std::filesystem::path config;
    std::filesystem::path request;
    std::optional<std::uint64_t> wait_pid;
    std::optional<std::uint64_t> client_pid;
    std::wstring service_name = L"relayup-helper";
    std::string pipe_name;
    bool check_only = false;
    bool service = false;
    bool serve = false;
    bool pipe_check = false;
};

std::filesystem::path executable_path()
{
    std::wstring buffer(32768, L'\0');
    const DWORD length =
        GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    buffer.resize(length);
    return std::filesystem::path(buffer);
}

void log_line(const std::filesystem::path &work_root, const std::string &message)
{
    std::cerr << "[relayup-helper] " << message << '\n';
    if (work_root.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(work_root, ec);
    std::ofstream output(work_root / "relayup-helper.log", std::ios::app);
    if (output) {
        const auto now = std::time(nullptr);
        std::tm local{};
        localtime_s(&local, &now);
        output << std::put_time(&local, "%Y-%m-%d %H:%M:%S") << " " << message << '\n';
    }
}

bool parse_args(int argc, char **argv, Args &args)
{
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc)
                return false;
            out = argv[++i];
            return true;
        };
        std::string value;
        if (flag == "--config") {
            if (!next(value))
                return false;
            args.config = value;
        } else if (flag == "--request") {
            if (!next(value))
                return false;
            args.request = value;
        } else if (flag == "--wait-pid") {
            if (!next(value))
                return false;
            args.wait_pid = static_cast<std::uint64_t>(std::stoull(value));
        } else if (flag == "--client-pid") {
            if (!next(value))
                return false;
            args.client_pid = static_cast<std::uint64_t>(std::stoull(value));
        } else if (flag == "--service") {
            args.service = true;
        } else if (flag == "--serve") {
            args.serve = true;
        } else if (flag == "--check") {
            args.check_only = true;
        } else if (flag == "--service-name") {
            if (!next(value))
                return false;
            args.service_name.assign(value.begin(), value.end());
        } else if (flag == "--pipe") {
            if (!next(value))
                return false;
            args.pipe_name = value;
        } else if (flag == "--pipe-check") {
            if (!next(value))
                return false;
            args.pipe_check = true;
            args.pipe_name = value;
        } else {
            return false;
        }
    }
    if (args.config.empty())
        args.config = executable_path().parent_path() / "relayup-helper.json";
    return args.check_only || args.service || args.serve || args.pipe_check ||
           !args.request.empty();
}

std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

std::optional<DWORD> parent_pid(DWORD pid)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return std::nullopt;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::optional<DWORD> result;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == pid) {
                result = entry.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return result;
}

std::filesystem::path process_image(DWORD pid)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return {};
    std::wstring buffer(32768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    std::filesystem::path result;
    if (QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
        buffer.resize(size);
        result = std::filesystem::path(buffer);
    }
    CloseHandle(process);
    return result;
}

bool same_thumbprint(const std::string &actual, const std::string &expected)
{
    auto normalize = [](const std::string &value) {
        std::string output;
        output.reserve(value.size());
        for (unsigned char ch : value) {
            if (std::isspace(ch) != 0)
                continue;
            output.push_back(static_cast<char>(std::toupper(ch)));
        }
        return output;
    };
    return normalize(actual) == normalize(expected);
}

bool verify_client(const HelperConfig &config, std::optional<std::uint64_t> client_pid)
{
    // 受信任更新器必须显式配置镜像路径；缺配置时无法完成任何身份校验。
    if (config.client_exe.empty()) {
        std::cerr << "拒绝执行：配置缺少 client_exe\n";
        return false;
    }
    // UAC 经由 AppInfo 创建进程，父 PID 不可靠；更新器显式传入 --client-pid。
    const auto pid = client_pid
                         ? std::optional<DWORD>(static_cast<DWORD>(*client_pid))
                         : parent_pid(GetCurrentProcessId());
    if (!pid) {
        std::cerr << "拒绝执行：无法获取更新器 PID\n";
        return false;
    }
    const auto image = process_image(*pid);
    if (image.empty()) {
        std::cerr << "拒绝执行：无法读取更新器镜像路径\n";
        return false;
    }
    if (_wcsicmp(image.wstring().c_str(),
                 std::filesystem::path(config.client_exe).wstring().c_str()) != 0) {
        std::cerr << "拒绝执行：更新器镜像与配置不一致\n";
        return false;
    }

    PlatformSignatureOptions options;
    options.enabled = true;
    if (auto verified = verify_platform_signature(image, options); !verified) {
        std::cerr << "拒绝执行：更新器签名校验失败：" << verified.error().message << '\n';
        return false;
    }
    if (!config.client_identifier.empty()) {
        auto thumbprint = read_signer_thumbprint(image);
        if (!thumbprint) {
            std::cerr << "拒绝执行：无法读取更新器签名证书指纹\n";
            return false;
        }
        if (!same_thumbprint(thumbprint.value(), config.client_identifier)) {
            std::cerr << "拒绝执行：更新器签名证书与配置不一致\n";
            return false;
        }
    }
    return true;
}

// 通过 shell 窗口找到桌面用户令牌；提权进程不能把高完整性令牌传给 GUI。
HANDLE desktop_user_token()
{
    HWND shell = GetShellWindow();
    if (shell == nullptr)
        return nullptr;
    DWORD pid = 0;
    GetWindowThreadProcessId(shell, &pid);
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return nullptr;
    HANDLE token = nullptr;
    HANDLE primary = nullptr;
    if (OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &token)) {
        (void)DuplicateTokenEx(token, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                               TokenPrimary, &primary);
    }
    if (token != nullptr)
        CloseHandle(token);
    CloseHandle(process);
    return primary;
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
    return std::string(wide.begin(), wide.end());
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
        CloseHandle(overlapped.hEvent);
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

std::wstring pipe_path(const HelperConfig &config)
{
    std::wstring name(config.service_name.begin(), config.service_name.end());
    if (name.rfind(L"\\\\.\\pipe\\", 0) == 0)
        return name;
    return L"\\\\.\\pipe\\" + name;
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

int run_pipe_server(const HelperConfig &config, HANDLE stop_event)
{
    auto recovered = recover_pending_transactions(helper_policy(config));
    if (!recovered)
        log_line(config.work_root, "pending recovery: " + recovered.error().message);

    const std::wstring path = pipe_path(config);
    log_line(config.work_root, "listening on " + std::string(path.begin(), path.end()) +
                                   " for " + config.install_root.string());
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
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    log_line(config.work_root, "pipe server stopped");
    return 0;
}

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
    log_line(config.value().work_root, "service starting: " + config_path.string());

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

int run_service(const wchar_t *name)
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

int run_serve(const HelperConfig &config)
{
    g_console_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(console_control, TRUE);
    const int code = run_pipe_server(config, g_console_stop);
    CloseHandle(g_console_stop);
    g_console_stop = nullptr;
    return code;
}

} // namespace

int main(int argc, char **argv)
{
    try {
        Args args;
        if (!parse_args(argc, argv, args)) {
            std::cerr << "usage: relayup_helper --config <relayup-helper.json> "
                         "[--service | --serve | --pipe-check <name> | "
                         "--request <helper-v2-json> | --check] "
                         "[--service-name <name>] [--client-pid <pid>] [--wait-pid <pid>]\n";
            return 2;
        }

        auto config = read_helper_config(args.config);
        if (!config) {
            std::cerr << "助手配置不可信或非法: " << config.error().message << '\n';
            return 2;
        }
        if (!args.pipe_name.empty())
            config.value().service_name = args.pipe_name;
        if (args.check_only) {
            std::cout << "helper config ok: " << config.value().install_root << " -> "
                      << config.value().service_name << '\n';
            return 0;
        }
        if (args.pipe_check) {
            const std::wstring path = pipe_path(config.value());
            HANDLE pipe = INVALID_HANDLE_VALUE;
            for (int attempt = 0; attempt < 20; ++attempt) {
                pipe = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
                if (pipe != INVALID_HANDLE_VALUE)
                    break;
                if (GetLastError() != ERROR_PIPE_BUSY)
                    break;
                (void)WaitNamedPipeW(path.c_str(), 500);
            }
            if (pipe == INVALID_HANDLE_VALUE) {
                std::cerr << "pipe check failed (error " << GetLastError() << ")\n";
                return 1;
            }
            CloseHandle(pipe);
            std::cout << "pipe ok: " << std::string(path.begin(), path.end()) << '\n';
            return 0;
        }
        if (args.service)
            return run_service(args.service_name.c_str());
        if (args.serve) {
            if (config.value().pipe_allowed_sid.empty())
                log_line(config.value().work_root,
                         "warning: pipe_allowed_sid 为空，仅管理员可连接");
            return run_serve(config.value());
        }

        if (config.value().require_signed_client &&
            !verify_client(config.value(), args.client_pid)) {
            std::cerr << "拒绝执行：调用方不是受信任的更新器\n";
            return 6;
        }

        if (args.wait_pid) {
            auto waited = wait_for_exit(*args.wait_pid, std::chrono::seconds{120});
            if (!waited) {
                std::cerr << "等待主程序退出失败: " << waited.error().message << '\n';
                return 4;
            }
        }

        auto request = parse_helper_request(read_text(args.request));
        if (!request) {
            std::cerr << "读取 helper v2 请求失败: " << request.error().message << '\n';
            return 5;
        }
        auto boundary = validate_helper_journal(config.value(), request.value().update);
        if (!boundary) {
            std::cerr << "更新边界校验失败: " << boundary.error().message << '\n';
            return 6;
        }

        HANDLE token = desktop_user_token();
        if (token == nullptr) {
            std::cerr << "无法获取桌面用户令牌，拒绝以提权身份重启应用\n";
            return 7;
        }

        auto policy = helper_policy(config.value());
        policy.relaunch_token = token;
        auto recovered = recover_pending_transactions(policy);
        if (!recovered)
            std::cerr << "pending recovery: " << recovered.error().message << '\n';

        policy.payload_path = request.value().payload_path;
        const auto handoff = policy.work_root /
                             ("journal-" + request.value().update.update_id + ".json");
        auto applied = apply_journal(request.value().update, handoff, policy);
        CloseHandle(token);
        if (!applied) {
            std::cerr << "apply 失败: " << applied.error().message << '\n';
            return 1;
        }
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "fatal: " << error.what() << '\n';
        return 1;
    }
}
