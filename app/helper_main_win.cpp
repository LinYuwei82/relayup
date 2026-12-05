// Windows 特权助手入口：参数解析、服务/管道检查、一次性 UAC 安装流程。
// 服务优先：同一二进制可由 SCM 以专用低权账户启动（--service / --serve）；
// 一次性 UAC 模式由客户端显式 runas，用桌面用户令牌重启应用。
// 业务校验（journal 边界、Ed25519）仍由 helper 协议层完成。

#include "helper_win_internal.h"

#include "relayup/argv_utf8.h"
#include "relayup/applier.h"
#include "relayup/path_utf8.h"
#include "relayup/process.h"

#include <chrono>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

using namespace relayup;
using namespace relayup_helper_win;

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
        auto next_path = [&](std::filesystem::path &out) {
            if (i + 1 >= argc)
                return false;
            out = path_from_utf8(argv[++i]);
            return true;
        };
        std::string value;
        if (flag == "--config") {
            if (!next_path(args.config))
                return false;
        } else if (flag == "--request") {
            if (!next_path(args.request))
                return false;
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
        // 显式掩码而非 MAXIMUM_ALLOWED：两条重启 API 的前置条件在源头固定且可审计
        // （AssignPrimary/Query 供 CreateProcessAsUserW，AdjustDefault 供令牌副本改写默认
        // DACL，Impersonate/Duplicate 供再复制）。缺权时复制即失败并按拒绝处理。
        const DWORD access = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY |
                             TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_IMPERSONATE;
        if (!DuplicateTokenEx(token, access, nullptr, SecurityImpersonation, TokenPrimary,
                              &primary))
            std::cerr << "复制桌面用户令牌失败（GetLastError=" << GetLastError() << "）\n";
    } else {
        std::cerr << "打开 shell 进程令牌失败（GetLastError=" << GetLastError() << "）\n";
    }
    if (token != nullptr)
        CloseHandle(token);
    CloseHandle(process);
    return primary;
}

} // namespace

static int real_main(int argc, char **argv)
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
            std::cout << "pipe ok: " << narrow_utf8(path) << '\n';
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

#if defined(_WIN32)
int wmain(int argc, wchar_t **argv)
{
    auto args = relayup::utf8_args(argc, argv);
    if (!args.ok) {
        std::cerr << "参数不是有效的 UTF-16 序列\n";
        return 2;
    }
    return real_main(args.argc(), args.argv());
}
#else
int main(int argc, char **argv)
{
    return real_main(argc, argv);
}
#endif
