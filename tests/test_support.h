#pragma once
#include "relayup/applier.h"
#include "relayup/archive.h"
#include "relayup/auto_check.h"
#include "relayup/base64.h"
#include "relayup/binary_delta.h"
#include "relayup/ffi.h"
#include "relayup/helper_protocol.h"
#include "relayup/http.h"
#include "relayup/isolation.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/mini_json.h"
#include "relayup/platform_info.h"
#include "relayup/platform_signature.h"
#include "relayup/process.h"
#include "relayup/self_update.h"
#include "relayup/sha256.h"
#include "relayup/signer.h"
#include "relayup/ui.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"
#include "relayup/webview_ui.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace relayup_tests {

inline int failures = 0;

#define CHECK(condition)                                                                   \
    do {                                                                                   \
        if (!(condition)) {                                                                \
            std::cerr << __FILE__ << ":" << __LINE__ << " CHECK failed: " #condition "\n"; \
            ++failures;                                                                    \
        }                                                                                  \
    } while (false)

inline std::filesystem::path make_temp(const std::string &name)
{
    const auto path = std::filesystem::temp_directory_path() /
                      ("updater-test-" + std::to_string(relayup::current_pid()) + "-" + name);
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
    return path;
}

inline void remove_tree(const std::filesystem::path &path)
{
    // 测试里可能有刚派生的进程仍占用目录；清理失败不应让整个测试进程崩溃。
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

inline void write_text(const std::filesystem::path &path, const std::string &text)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
}

inline std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

inline bool make_zip(const std::filesystem::path &source_file, const std::filesystem::path &archive)
{
    std::filesystem::create_directories(archive.parent_path());
#ifdef _WIN32
    const std::string command = "tar.exe -a -cf \"" + archive.string() + "\" -C \"" +
                                source_file.parent_path().string() + "\" \"" +
                                source_file.filename().string() + "\"";
#elif defined(__APPLE__)
    const std::string command = "/usr/bin/ditto -c -k --norsrc \"" + source_file.string() +
                                "\" \"" + archive.string() + "\"";
#else
    const std::string command = "zip -q -j \"" + archive.string() + "\" \"" +
                                source_file.string() + "\"";
#endif
    return std::system(command.c_str()) == 0;
}

inline std::string lower_ascii(std::string value)
{
    for (char &c : value)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}

inline std::filesystem::path noop_executable()
{
#ifdef _WIN32
    return "C:\\Windows\\System32\\cmd.exe";
#else
    return "/usr/bin/true";
#endif
}

inline std::vector<std::string> noop_args()
{
#ifdef _WIN32
    return {"/c", "exit"};
#else
    return {};
#endif
}

inline std::string request_header(const relayup::HttpRequest &request, std::string_view name)
{
    for (const auto &header : request.headers) {
        if (lower_ascii(header.name) == lower_ascii(std::string(name)))
            return header.value;
    }
    return {};
}

inline std::uint64_t range_start(std::string_view value)
{
    constexpr std::string_view prefix = "bytes=";
    if (!value.starts_with(prefix))
        return 0;
    value.remove_prefix(prefix.size());
    const std::size_t dash = value.find('-');
    if (dash == std::string_view::npos)
        return 0;
    std::uint64_t start = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + dash, start);
    return parsed.ec == std::errc{} ? start : 0;
}

#ifdef _WIN32
using SocketHandle = SOCKET;

inline bool ensure_sockets()
{
    static const bool ready = [] {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ready;
}

inline bool socket_valid(SocketHandle handle)
{
    return handle != INVALID_SOCKET;
}

inline void close_socket(SocketHandle handle)
{
    ::closesocket(handle);
}
#else
using SocketHandle = int;

inline bool ensure_sockets()
{
    return true;
}

inline bool socket_valid(SocketHandle handle)
{
    return handle >= 0;
}

inline void close_socket(SocketHandle handle)
{
    ::close(handle);
}
#endif

inline bool port_is_open(int port)
{
    if (!ensure_sockets())
        return false;
    const SocketHandle handle = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (!socket_valid(handle))
        return false;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(port));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const bool connected =
        ::connect(handle, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0;
    close_socket(handle);
    return connected;
}

inline int pick_free_port()
{
    if (!ensure_sockets())
        return 0;
    const SocketHandle handle = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (!socket_valid(handle))
        return 0;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (::bind(handle, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
        close_socket(handle);
        return 0;
    }
#ifdef _WIN32
    int length = sizeof(address);
#else
    socklen_t length = sizeof(address);
#endif
    if (::getsockname(handle, reinterpret_cast<sockaddr *>(&address), &length) != 0) {
        close_socket(handle);
        return 0;
    }
    const int port = ntohs(address.sin_port);
    close_socket(handle);
    return port;
}

inline std::filesystem::path find_on_path(const std::string &name)
{
    const char *path_env = std::getenv("PATH");
    if (!path_env)
        return {};
#ifdef _WIN32
    constexpr char separator = ';';
    const std::vector<std::string> candidates = {name + ".exe"};
#else
    constexpr char separator = ':';
    const std::vector<std::string> candidates = {name};
#endif
    const std::string value(path_env);
    std::size_t start = 0;
    while (start <= value.size()) {
        const std::size_t end = value.find(separator, start);
        std::string directory =
            value.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (directory.size() >= 2 && directory.front() == '"' && directory.back() == '"')
            directory = directory.substr(1, directory.size() - 2);
        for (const auto &candidate : candidates) {
            std::error_code ec;
            const auto path = std::filesystem::path(directory) / candidate;
            if (std::filesystem::is_regular_file(path, ec))
                return path;
        }
        if (end == std::string::npos)
            break;
        start = end + 1;
    }
    return {};
}

inline void terminate_process(std::uint64_t pid)
{
#ifdef _WIN32
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, static_cast<DWORD>(pid));
    if (process) {
        TerminateProcess(process, 1);
        CloseHandle(process);
    }
#else
    ::kill(static_cast<pid_t>(pid), SIGTERM);
#endif
}

inline bool generate_self_signed_certificate(const std::filesystem::path &openssl,
                                      const std::filesystem::path &certificate,
                                      const std::filesystem::path &key)
{
    const std::vector<std::string> args = {
        "req",  "-x509",  "-newkey", "rsa:2048", "-sha256", "-nodes",
        "-keyout", key.string(), "-out", certificate.string(), "-days", "1",
        "-subj", "/CN=localhost"};
    auto spawned = relayup::spawn_detached(openssl, args);
    if (!spawned)
        return false;
#ifdef _WIN32
    return relayup::wait_for_exit(spawned.value(), std::chrono::seconds(30)).ok();
#else
    int status = 0;
    const pid_t reaped = ::waitpid(static_cast<pid_t>(spawned.value()), &status, 0);
    return reaped == static_cast<pid_t>(spawned.value()) && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
#endif
}

// 仅用于状态机等与签名无关的单测；生产路径一律使用 Ed25519Verifier。
class TestSignatureVerifier final : public relayup::SignatureVerifier {
public:
    relayup::Result<void> verify(std::string_view, std::string_view signature) const override
    {
        if (signature == "test-signature")
            return {};
        return relayup::make_error(relayup::ErrorCode::SignatureInvalid, "测试验签失败",
                                   "verify");
    }
};

// 各测试文件导出的用例（由 test_main.cpp 统一调度）。
void test_sha256();
void test_json();
void test_journal();
void test_version_compare();
void test_lock();
void test_apply_commit();
void test_apply_rollback();
void test_manager_state_machine();
void test_missing_manifest();
void test_ed25519();
void test_ed25519_signing();
void test_manifest_detached_signature();
void test_downgrade_protection();
void test_release_notes();
void test_skip_version();
void test_auto_check();
void test_update_flow();
void test_installer_protocol();
void test_installer_flow();
void test_helper_protocol();
void test_archive_extraction();
void test_manager_archive_journal();
void test_http_provider();
void test_multi_cdn();
void test_channel_rollout();
void test_delta_update();
void test_binary_delta_patch();
void test_multi_baseline_delta();
void test_platform_filter();
void test_isolation_boundaries();
void test_journal_manifest_binding();
void test_key_rotation();
void test_ffi();
void test_ffi_skip_and_notes();
void test_ffi_missing_manifest();
void test_platform_signature();
void test_apply_platform_signature_rollback();
void test_resume_after_interruption();
void test_self_signed_certificate_rejected();
void test_self_update_ed25519();
void test_apply_install_root_guard();
void test_apply_committed_idempotent();
void test_apply_crash_recovery();
void test_backup_cleanup();
void test_bootstrap_fallback_apply();
void test_bootstrap_recovers_after_backup();
void test_bootstrap_terminates_hanging_worker();
void test_bootstrap_recovers_stale_locks();
void test_manager_single_file_stage();
void test_apply_single_file_commit();
void test_apply_single_file_rollback();

} // namespace relayup_tests
