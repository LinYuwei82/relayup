#include "relayup/platform_signature.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <softpub.h>
#include <wintrust.h>

#include <string>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <string>
#include <vector>
#endif

namespace relayup {

#ifdef _WIN32

Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options)
{
    if (!options.enabled)
        return {};
    if (!std::filesystem::is_regular_file(target))
        return make_error(ErrorCode::NotFound,
                          "平台签名校验目标不存在：" + target.string(), "platform-signature");

    // WinVerifyTrust 需要可写路径；用 wstring 避免中文路径被截断。
    const std::wstring path = target.wstring();

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = ::WinVerifyTrust(nullptr, &policy, &data);

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)::WinVerifyTrust(nullptr, &policy, &data);

    if (status == ERROR_SUCCESS)
        return {};
    return make_error(ErrorCode::SignatureInvalid,
                      "平台签名校验失败（WinVerifyTrust 0x" +
                          std::to_string(static_cast<unsigned long>(status)) + "）",
                      "platform-signature");
}

#else // macOS

namespace {

Result<void> run_tool(const std::string &exe, const std::vector<std::string> &args,
                      std::string_view stage)
{
    if (!std::filesystem::is_regular_file(exe))
        return make_error(ErrorCode::NotFound, "找不到系统工具：" + exe, std::string(stage));

    const pid_t pid = ::fork();
    if (pid < 0)
        return make_error(ErrorCode::Internal, "fork 失败", std::string(stage), false, errno);

    if (pid == 0) {
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)::dup2(devnull, STDIN_FILENO);
            (void)::dup2(devnull, STDOUT_FILENO);
            (void)::dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                ::close(devnull);
        }
        std::vector<char *> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char *>(exe.c_str()));
        for (const auto &arg : args)
            argv.push_back(const_cast<char *>(arg.c_str()));
        argv.push_back(nullptr);
        ::execv(exe.c_str(), argv.data());
        ::_exit(127);
    }

    int status = 0;
    pid_t reaped = -1;
    do {
        reaped = ::waitpid(pid, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    if (reaped != pid)
        return make_error(ErrorCode::Internal, "等待签名校验进程失败", std::string(stage),
                          false, errno);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return {};

    return make_error(ErrorCode::SignatureInvalid,
                      "平台签名校验失败：" + std::string(stage), std::string(stage));
}

} // namespace

Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options)
{
    if (!options.enabled)
        return {};
    if (!std::filesystem::is_regular_file(target))
        return make_error(ErrorCode::NotFound,
                          "平台签名校验目标不存在：" + target.string(), "platform-signature");

    auto codesign = run_tool("/usr/bin/codesign",
                             {"--verify", "--deep", "--strict", target.string()},
                             "platform-signature");
    if (!codesign)
        return codesign;

    if (options.require_notarization) {
        auto notarized = run_tool("/usr/sbin/spctl",
                                  {"--assess", "--type", "execute", target.string()},
                                  "platform-notarization");
        if (!notarized)
            return notarized;
    }
    return {};
}

#endif

} // namespace relayup
