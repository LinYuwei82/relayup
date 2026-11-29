#include "relayup/applier.h"
#include "relayup/archive.h"
#include "relayup/auto_check.h"
#include "relayup/base64.h"
#include "relayup/binary_delta.h"
#include "relayup/ffi.h"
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

namespace {

int failures = 0;

#define CHECK(condition)                                                                   \
    do {                                                                                   \
        if (!(condition)) {                                                                \
            std::cerr << __FILE__ << ":" << __LINE__ << " CHECK failed: " #condition "\n"; \
            ++failures;                                                                    \
        }                                                                                  \
    } while (false)

std::filesystem::path make_temp(const std::string &name)
{
    const auto path = std::filesystem::temp_directory_path() /
                      ("updater-test-" + std::to_string(relayup::current_pid()) + "-" + name);
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
    return path;
}

void remove_tree(const std::filesystem::path &path)
{
    // 测试里可能有刚派生的进程仍占用目录；清理失败不应让整个测试进程崩溃。
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

void write_text(const std::filesystem::path &path, const std::string &text)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
}

std::string read_text(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

bool make_zip(const std::filesystem::path &source_file, const std::filesystem::path &archive)
{
    std::filesystem::create_directories(archive.parent_path());
#ifdef _WIN32
    const std::string command = "tar.exe -a -cf \"" + archive.string() + "\" -C \"" +
                                source_file.parent_path().string() + "\" \"" +
                                source_file.filename().string() + "\"";
#else
    const std::string command = "/usr/bin/ditto -c -k --norsrc \"" + source_file.string() +
                                "\" \"" + archive.string() + "\"";
#endif
    return std::system(command.c_str()) == 0;
}

std::string lower_ascii(std::string value)
{
    for (char &c : value)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}

std::filesystem::path noop_executable()
{
#ifdef _WIN32
    return "C:\\Windows\\System32\\cmd.exe";
#else
    return "/usr/bin/true";
#endif
}

std::vector<std::string> noop_args()
{
#ifdef _WIN32
    return {"/c", "exit"};
#else
    return {};
#endif
}

std::string request_header(const relayup::HttpRequest &request, std::string_view name)
{
    for (const auto &header : request.headers) {
        if (lower_ascii(header.name) == lower_ascii(std::string(name)))
            return header.value;
    }
    return {};
}

std::uint64_t range_start(std::string_view value)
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

bool ensure_sockets()
{
    static const bool ready = [] {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ready;
}

bool socket_valid(SocketHandle handle)
{
    return handle != INVALID_SOCKET;
}

void close_socket(SocketHandle handle)
{
    ::closesocket(handle);
}
#else
using SocketHandle = int;

bool ensure_sockets()
{
    return true;
}

bool socket_valid(SocketHandle handle)
{
    return handle >= 0;
}

void close_socket(SocketHandle handle)
{
    ::close(handle);
}
#endif

bool port_is_open(int port)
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

int pick_free_port()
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

std::filesystem::path find_on_path(const std::string &name)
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

void terminate_process(std::uint64_t pid)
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

bool generate_self_signed_certificate(const std::filesystem::path &openssl,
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

class FakeHttpTransport final : public relayup::HttpTransport {
public:
    struct Resource {
        std::string body;
        std::string etag{"\"v1\""};
        std::string last_modified{"Wed, 01 Jan 2025 00:00:00 GMT"};
        bool chunked = true;
    };

    std::map<std::string, Resource, std::less<>> resources;
    std::vector<relayup::HttpRequest> requests;
    std::uint64_t chunk_size = 0;
    bool force_416_once = false;
    bool fail_first = false;
    // >0：再成功返回 N 次后失败；0：下一次直接失败。用于模拟下载中途断网。
    int fail_after_chunks = -1;

    relayup::Result<relayup::HttpResponse> perform(
        const relayup::HttpRequest &request, std::stop_token token) override
    {
        requests.push_back(request);
        if (token.stop_requested())
            return relayup::make_error(relayup::ErrorCode::Cancelled, "已取消", "http");
        if (fail_after_chunks == 0)
            return relayup::make_error(relayup::ErrorCode::Network, "模拟下载中断", "http",
                                       true);
        if (fail_after_chunks > 0)
            --fail_after_chunks;
        if (fail_first) {
            fail_first = false;
            return relayup::make_error(relayup::ErrorCode::Network, "模拟网络错误", "http",
                                       true);
        }

        auto found = resources.find(request.url);
        if (found == resources.end())
            return relayup::make_error(relayup::ErrorCode::NotFound, "没有资源", "http");

        const Resource &resource = found->second;
        const std::uint64_t total = resource.body.size();
        relayup::HttpResponse response;
        response.final_url = request.url;
        response.headers.push_back({"ETag", resource.etag});
        response.headers.push_back({"Last-Modified", resource.last_modified});

        if (force_416_once) {
            force_416_once = false;
            response.status_code = 416;
            response.headers.push_back({"Content-Range", "bytes */" + std::to_string(total)});
            return response;
        }

        const std::string range = request_header(request, "Range");
        const bool has_range = !range.empty();
        const std::uint64_t start = has_range ? range_start(range) : 0;
        if (start > total) {
            response.status_code = 416;
            response.headers.push_back({"Content-Range", "bytes */" + std::to_string(total)});
            return response;
        }

        const bool partial = has_range || (resource.chunked && chunk_size > 0);
        std::uint64_t end = total;
        if (partial && chunk_size > 0)
            end = std::min(total, start + chunk_size);

        response.status_code = partial ? 206 : 200;
        if (partial) {
            response.headers.push_back(
                {"Content-Range", "bytes " + std::to_string(start) + "-" +
                                      std::to_string(end == 0 ? 0 : end - 1) + "/" +
                                      std::to_string(total)});
        }
        const std::string_view slice(resource.body.data() + start, end - start);
        response.headers.push_back({"Content-Length", std::to_string(slice.size())});

        if (request.output_path.empty()) {
            response.body = std::string(slice);
            response.bytes = response.body.size();
        } else {
            std::ofstream output(request.output_path, std::ios::binary | std::ios::trunc);
            output.write(slice.data(), static_cast<std::streamsize>(slice.size()));
            if (!output)
                return relayup::make_error(relayup::ErrorCode::DiskFull, "写入失败", "http");
            response.bytes = slice.size();
        }
        if (request.progress)
            request.progress(response.bytes, total);
        return response;
    }
};

void test_sha256()
{
    CHECK(relayup::sha256_hex("") ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(relayup::sha256_hex("abc") ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    const auto root = make_temp("sha-tree");
    write_text(root / "b.txt", "b");
    write_text(root / "a.txt", "a");
    auto first = relayup::sha256_tree(root);
    auto second = relayup::sha256_tree(root);
    CHECK(first.ok());
    CHECK(second.ok());
    CHECK(first.value() == second.value());

    write_text(root / "a.txt", "changed");
    auto third = relayup::sha256_tree(root);
    CHECK(third.ok());
    CHECK(third.value() != first.value());
    remove_tree(root);
}

void test_json()
{
    const std::string text = R"({"version":"1.1.0","build":31,"sig":"test-signature","list":["a",true,2]})";
    auto parsed = relayup::json::parse(text);
    CHECK(parsed.ok());
    if (!parsed.ok())
        return;
    const auto &root = parsed.value();
    CHECK(root.is_object());
    CHECK(root.find("version") && root.find("version")->as_string() == "1.1.0");
    CHECK(root.find("build") && root.find("build")->as_u64() == 31);
    CHECK(root.find("list") && root.find("list")->is_array());
    CHECK(root.find("list") && root.find("list")->children.size() == 3);
    CHECK(root.find("missing") == nullptr);

    const std::string dumped = relayup::json::dump(root);
    auto reparsed = relayup::json::parse(dumped);
    CHECK(reparsed.ok());
    CHECK(reparsed.ok() && reparsed.value().find("sig")->as_string() == "test-signature");
}

void test_journal()
{
    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = "/tmp/demo/install";
    journal.staging_root = "/tmp/demo/stage-1.1.0";
    journal.backup_root = "/tmp/demo/backup";
    journal.from_version = "1.0.33";
    journal.from_build = 30;
    journal.to_version = "1.1.0";
    journal.to_build = 31;
    journal.artifact_sha256 = "abc";
    journal.artifact_size = 42;
    journal.relaunch_exe = "MyApp";
    journal.relaunch_args = {"--updated", "1.1.0"};
    journal.health_file = "update-health";
    journal.require_platform_signature = true;
    journal.require_signing_identity = true;
    journal.state = "prepared";

    auto parsed = relayup::parse_journal(relayup::serialize_journal(journal));
    CHECK(parsed.ok());
    if (!parsed.ok())
        return;
    CHECK(parsed.value().to_version == "1.1.0");
    CHECK(parsed.value().to_build == 31);
    CHECK(parsed.value().relaunch_args.size() == 2);
    CHECK(parsed.value().relaunch_args[1] == "1.1.0");
    CHECK(parsed.value().health_file == "update-health");
    CHECK(parsed.value().require_platform_signature);
    CHECK(parsed.value().require_signing_identity);
    CHECK(!parsed.value().require_notarization);

    const auto bad = relayup::parse_journal(R"({"version":"1.1.0"})");
    CHECK(!bad.ok());
}

void test_version_compare()
{
    using relayup::is_newer_version;
    CHECK(is_newer_version("1.1.0", 0, "1.0.9", 99));
    CHECK(!is_newer_version("1.0.33", 30, "1.0.33", 30));
    CHECK(is_newer_version("1.0.33", 31, "1.0.33", 30));
    CHECK(!is_newer_version("1.0.32", 40, "1.0.33", 30));
    CHECK(is_newer_version("1.0.33.1", 0, "1.0.33", 30));
}

void test_lock()
{
    const auto dir = make_temp("lock");
    {
        auto first = relayup::ScopedLock::acquire(dir / "apply.lock");
        CHECK(first.ok());
        auto second = relayup::ScopedLock::acquire(dir / "apply.lock");
        CHECK(!second.ok());
        CHECK(!second.ok() && second.error().code == relayup::ErrorCode::AlreadyRunning);
    }
    auto again = relayup::ScopedLock::acquire(dir / "apply.lock");
    CHECK(again.ok());
    std::filesystem::remove_all(dir);
}

void test_apply_commit()
{
    const auto root = make_temp("apply-commit");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto payload = staging / "payload";
    std::filesystem::create_directories(install);
    write_text(install / "old.txt", "old");
    write_text(payload / "new.txt", "new");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup").string();
    journal.to_version = "1.1.0";
    journal.to_build = 31;
    journal.artifact_sha256 = tree_hash.value();
    journal.relaunch_exe = noop_executable().string();
    journal.relaunch_args = noop_args();
    journal.health_file = (root / "health").string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());
    write_text(root / "health", "ok");

    relayup::ApplyOptions options;
    options.health_timeout = std::chrono::milliseconds(500);
    options.poll_interval = std::chrono::milliseconds(10);
    options.expected_install_root = install;
    auto applied = relayup::apply_journal(journal, journal_path, options);
    if (!applied.ok())
        std::cerr << "apply error: " << applied.error().message << " stage="
                  << applied.error().stage << "\n";
    CHECK(applied.ok());
    CHECK(std::filesystem::exists(install / "new.txt"));
    CHECK(!std::filesystem::exists(install / "old.txt"));
    CHECK(std::filesystem::exists(root / "backup" / "old.txt"));

    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok());
    CHECK(reread.ok() && reread.value().state == "committed");
    remove_tree(root);
}

void test_apply_rollback()
{
    const auto root = make_temp("apply-rollback");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto payload = staging / "payload";
    std::filesystem::create_directories(install);
    write_text(install / "old.txt", "old");
    write_text(payload / "new.txt", "new");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup").string();
    journal.to_version = "1.1.0";
    journal.to_build = 31;
    journal.artifact_sha256 = tree_hash.value();
    journal.relaunch_exe = noop_executable().string();
    journal.relaunch_args = noop_args();
    journal.health_file = (root / "never-health").string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());

    relayup::ApplyOptions options;
    options.health_timeout = std::chrono::milliseconds(150);
    options.poll_interval = std::chrono::milliseconds(10);
    auto applied = relayup::apply_journal(journal, journal_path, options);
    CHECK(!applied.ok());
    CHECK(std::filesystem::exists(install / "old.txt"));
    CHECK(!std::filesystem::exists(install / "new.txt"));

    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok());
    CHECK(reread.ok() && reread.value().state == "rolled_back");
    remove_tree(root);
}

void test_manager_state_machine()
{
    const auto root = make_temp("manager-state");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(payload / "new.txt", "new");
    std::filesystem::create_directories(install);
    write_text(install / "old.txt", "old");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() +
        R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", manifest);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();
    options.health_file = "update-health";

    auto verifier = std::make_shared<TestSignatureVerifier>();
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    CHECK(manager.state() == relayup::UpdateState::Idle);

    relayup::UpdateInfo dummy;
    auto early_download = manager.download_and_stage(dummy);
    CHECK(!early_download.ok());
    CHECK(!early_download.ok() &&
          early_download.error().code == relayup::ErrorCode::InvalidState);
    CHECK(manager.state() == relayup::UpdateState::Idle);

    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);
    CHECK(manager.state() == relayup::UpdateState::Available);

    auto staged = manager.download_and_stage(checked.value().info);
    CHECK(staged.ok());
    CHECK(manager.state() == relayup::UpdateState::Staged);

    auto recheck = manager.check("1.0.0", 1);
    CHECK(!recheck.ok());
    CHECK(!recheck.ok() && recheck.error().code == relayup::ErrorCode::InvalidState);

    auto receipt = manager.apply_and_relaunch(staged.value());
    CHECK(receipt.ok());
    CHECK(manager.state() == relayup::UpdateState::Exited);
#ifdef _WIN32
    // POSIX 下该子进程尚未被 waitpid 回收，kill(pid,0) 会看到僵尸；只在 Windows 等句柄。
    if (receipt.ok())
        (void)relayup::wait_for_exit(receipt.value().updater_pid,
                                     std::chrono::milliseconds(5000));
#endif

    manager.shutdown();
    CHECK(manager.state() == relayup::UpdateState::Closed);
    auto after_close = manager.check("1.0.0", 1);
    CHECK(!after_close.ok());
    CHECK(!after_close.ok() && after_close.error().code == relayup::ErrorCode::Cancelled);

    relayup::UpdateManager manager2(options,
                                    std::make_unique<relayup::FileSystemProvider>(feed),
                                    verifier);
    relayup::StagedUpdate empty;
    auto early_apply = manager2.apply_and_relaunch(empty);
    CHECK(!early_apply.ok());
    CHECK(!early_apply.ok() && early_apply.error().code == relayup::ErrorCode::InvalidState);

    CHECK(relayup::is_safe_artifact_url("payload/sub"));
    CHECK(!relayup::is_safe_artifact_url("../payload"));
    CHECK(!relayup::is_safe_artifact_url("/payload"));
    CHECK(!relayup::is_safe_artifact_url(""));
    CHECK(relayup::is_sha256_hex(std::string(64, 'a')));
    CHECK(!relayup::is_sha256_hex(std::string(63, 'a')));
    CHECK(!relayup::is_sha256_hex(std::string(64, 'A')));

    remove_tree(root);
}

void test_ed25519()
{
    // RFC 8032 test vector 1（空消息）。
    constexpr std::string_view public_key =
        "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    constexpr std::string_view signature =
        "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw==";

    auto verifier = relayup::Ed25519Verifier::from_base64(public_key);
    CHECK(verifier.ok());
    if (verifier.ok()) {
        auto valid = verifier.value().verify("", signature);
        CHECK(valid.ok());
        auto tampered = verifier.value().verify("x", signature);
        CHECK(!tampered.ok());
        CHECK(!tampered.ok() &&
              tampered.error().code == relayup::ErrorCode::SignatureInvalid);
    }

    auto bad_key = relayup::Ed25519Verifier::from_base64("dG9vLXNob3J0");
    CHECK(!bad_key.ok());
}

void test_ed25519_signing()
{
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok())
        return;

    auto signature = relayup::ed25519_sign(key.value(), "hello relayup");
    CHECK(signature.ok());
    if (!signature.ok())
        return;

    auto verifier = relayup::Ed25519Verifier::from_base64(key.value().public_key_base64());
    CHECK(verifier.ok());
    if (verifier.ok()) {
        CHECK(verifier.value().verify("hello relayup", signature.value()).ok());
        CHECK(!verifier.value().verify("hello relayup!", signature.value()).ok());
    }

    // 私钥可还原出同一公钥；Ed25519 是确定性签名，结果必须完全一致。
    auto restored =
        relayup::ed25519_keypair_from_secret_base64(key.value().secret_key_base64());
    CHECK(restored.ok());
    if (restored.ok()) {
        CHECK(restored.value().public_key_base64() == key.value().public_key_base64());
        auto again = relayup::ed25519_sign(restored.value(), "hello relayup");
        CHECK(again.ok());
        CHECK(again.ok() && again.value() == signature.value());
    }

    auto encoded = relayup::base64_encode("relayup");
    CHECK(encoded.ok());
    if (encoded.ok()) {
        CHECK(encoded.value() == "cmVsYXl1cA==");
        auto decoded = relayup::base64_decode(encoded.value());
        CHECK(decoded.ok());
        CHECK(decoded.ok() &&
              std::string(decoded.value().begin(), decoded.value().end()) == "relayup");
    }
}

void test_manifest_detached_signature()
{
    const auto root = make_temp("manifest-detached");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    write_text(payload / "new.txt", "new");
    write_text(install / "old.txt", "old");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature_url":"manifest.sig","artifact":{)"
        R"("url":"payload","size":0,"sha256":")" + tree_hash.value() + R"("}})";
    write_text(feed / "manifest.json", manifest);
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    if (!signature.ok()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.sig", signature.value() + "\n");

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();
    options.health_file = "health";

    auto verifier =
        std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);

    // 改动清单但保留旧签名：必须验签失败。
    write_text(feed / "manifest.json", manifest + " ");
    auto tampered = manager.check("1.0.0", 1);
    CHECK(!tampered.ok());
    CHECK(!tampered.ok() &&
          tampered.error().code == relayup::ErrorCode::SignatureInvalid);

    // 签名文件缺失：必须拒绝，而不是回退到空签名。
    write_text(feed / "manifest.json", manifest);
    std::filesystem::remove(feed / "manifest.sig");
    auto missing = manager.check("1.0.0", 1);
    CHECK(!missing.ok());
    CHECK(!missing.ok() && missing.error().code == relayup::ErrorCode::NotFound);

    remove_tree(root);
}

void test_downgrade_protection()
{
    const auto root = make_temp("downgrade-protection");
    const auto feed = root / "feed";
    const auto work = root / "work";

    auto write_manifest = [&](int build) {
        write_text(feed / "manifest.json",
                   R"({"version":"1.2.0","build":)" + std::to_string(build) +
                       R"(,"signature":"test-signature","artifact":{)"
                       R"("url":"payload","size":0,"sha256":")" +
                       std::string(64, 'a') + R"(","signature":"test-signature"}})");
    };

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = std::make_shared<TestSignatureVerifier>();
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };

    // 首次看到 build 30：接受并持久化。
    write_manifest(30);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 回放到 build 25：高于当前 20，但低于已见最高 30，必须拒绝。
    write_manifest(25);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::DowngradeRejected);
    }

    // 更高 build 35：接受并刷新状态。
    write_manifest(35);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 回放到 32：仍低于最新已见 35，拒绝。
    write_manifest(32);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::DowngradeRejected);
    }

    // 当前版本已经更高时，旧清单只算 UpToDate，不当作降级攻击。
    write_manifest(10);
    {
        auto manager = make_manager();
        auto checked = manager->check("9.0.0", 100);
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
    }

    // 状态文件损坏：fail closed，不能静默放行。
    write_text(work / "update-state.json", "not json");
    write_manifest(40);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::Internal);
    }

    remove_tree(root);
}

void test_release_notes()
{
    const std::string manifest =
        R"({"version":"1.2.0","build":7,"signature":"sig",)"
        R"("release_notes":"修复崩溃并提升启动速度",)"
        R"("release_notes_url":"https://example.com/notes/1.2.0",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    auto parsed = relayup::parse_manifest(manifest);
    CHECK(parsed.ok());
    CHECK(parsed.ok() && parsed.value().info.release_notes == "修复崩溃并提升启动速度");
    CHECK(parsed.ok() && parsed.value().info.release_notes_url ==
                              "https://example.com/notes/1.2.0");

    // notes 是 release_notes 的别名。
    const std::string alias =
        R"({"version":"1.2.0","build":7,"signature":"sig","notes":"仅修复文本别名",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    auto aliased = relayup::parse_manifest(alias);
    CHECK(aliased.ok());
    CHECK(aliased.ok() && aliased.value().info.release_notes == "仅修复文本别名");

    relayup::UpdateInfo info;
    info.version = "1.2.0";
    info.build = 7;
    info.release_notes = "修复崩溃";
    info.release_notes_url = "https://example.com/notes";
    const std::string summary = relayup::format_release_notes(info);
    CHECK(summary.find("1.2.0") != std::string::npos);
    CHECK(summary.find("修复崩溃") != std::string::npos);
    CHECK(summary.find("https://example.com/notes") != std::string::npos);
}

void test_skip_version()
{
    const auto root = make_temp("skip-version");
    const auto feed = root / "feed";
    const auto work = root / "work";
    const auto install = root / "install";
    std::filesystem::create_directories(install);

    auto write_manifest = [&](int build) {
        write_text(feed / "manifest.json",
                   R"({"version":"1.2.0","build":)" + std::to_string(build) +
                       R"(,"signature":"test-signature","artifact":{)"
                       R"("url":"payload","size":0,"sha256":")" +
                       std::string(64, 'a') + R"(","signature":"test-signature"}})");
    };

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = std::make_shared<TestSignatureVerifier>();
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };

    write_manifest(30);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        CHECK(manager->skip(30, "1.2.0").ok());
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }

    // 跳过状态跨进程保留：同一 build 不再提示，且防降级基线仍是 30。
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }
    CHECK(read_text(work / "update-state.json").find("skipped_build") != std::string::npos);

    // 更高的 build 不受跳过影响。
    write_manifest(31);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 跳过后仍拒绝重放低于已见最高 build 的版本。
    write_manifest(25);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::DowngradeRejected);
    }

    // 非法 build：fail closed，状态回到 Failed。
    {
        auto manager = make_manager();
        auto skipped = manager->skip(0);
        CHECK(!skipped.ok());
        CHECK(!skipped.ok() && skipped.error().code == relayup::ErrorCode::InvalidManifest);
    }

    remove_tree(root);
}

void test_auto_check()
{
    std::atomic<int> calls{0};
    relayup::AutoCheckOptions options;
    options.interval = std::chrono::milliseconds{20};
    options.jitter = std::chrono::milliseconds{0};
    options.check_on_start = true;

    relayup::AutoCheckScheduler scheduler(options, [&] { calls.fetch_add(1); });
    scheduler.start();
    CHECK(scheduler.running());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (calls.load() < 2 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    CHECK(calls.load() >= 2);

    scheduler.stop();
    CHECK(!scheduler.running());
    const int after_stop = calls.load();
    std::this_thread::sleep_for(std::chrono::milliseconds{60});
    CHECK(calls.load() == after_stop);

    // trigger 立即检查，不等待完整周期。
    std::atomic<int> triggered{0};
    options.interval = std::chrono::seconds{30};
    options.check_on_start = false;
    relayup::AutoCheckScheduler manual(options, [&] { triggered.fetch_add(1); });
    manual.start();
    manual.trigger();
    const auto trigger_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (triggered.load() < 1 && std::chrono::steady_clock::now() < trigger_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    CHECK(triggered.load() >= 1);
    manual.stop();
}

void test_update_flow()
{
    const auto root = make_temp("update-flow");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(payload / "new.txt", "new");
    std::filesystem::create_directories(install);
    write_text(install / "old.txt", "old");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature",)"
        R"("release_notes":"修复崩溃",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", manifest);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = std::make_shared<TestSignatureVerifier>();
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };
    auto prompt_with = [](relayup::UpdatePromptChoice choice) {
        return [choice](const relayup::CheckResult &checked) {
            CHECK(checked.info.release_notes == "修复崩溃");
            return choice;
        };
    };

    // 稍后：保持 Available，不持久化跳过。
    {
        auto manager = make_manager();
        auto flow = relayup::run_update_flow(*manager, "1.0.0", 1,
                                             prompt_with(relayup::UpdatePromptChoice::Later));
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::Deferred);
        CHECK(flow.ok() && !flow.value().staged.has_value());
        CHECK(manager->state() == relayup::UpdateState::Available);
    }

    // 安装：完成下载/校验，产物落到 staging。
    {
        auto manager = make_manager();
        auto flow = relayup::run_update_flow(*manager, "1.0.0", 1,
                                             prompt_with(relayup::UpdatePromptChoice::Install));
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::Staged);
        CHECK(flow.ok() && flow.value().staged.has_value());
        if (flow.ok() && flow.value().staged)
            CHECK(std::filesystem::exists(flow.value().staged->payload / "new.txt"));
    }

    // 跳过：持久化 skipped_build，流程进入 UpToDate。
    {
        auto manager = make_manager();
        auto flow = relayup::run_update_flow(*manager, "1.0.0", 1,
                                             prompt_with(relayup::UpdatePromptChoice::Skip));
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::Skipped);
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }

    // 再次检查：跳过的 build 不再弹窗。
    {
        auto manager = make_manager();
        bool prompted = false;
        auto flow = relayup::run_update_flow(
            *manager, "1.0.0", 1,
            [&](const relayup::CheckResult &) {
                prompted = true;
                return relayup::UpdatePromptChoice::Install;
            });
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::UpToDate);
        CHECK(!prompted);
    }

    remove_tree(root);
}

void test_archive_extraction()
{
    const auto root = make_temp("archive");
    const std::string content = "archived-content";
    write_text(root / "app.bin", content);
    const auto archive = root / "app.zip";
    CHECK(make_zip(root / "app.bin", archive));

    const auto dest = root / "extract";
    auto extracted = relayup::extract_archive(archive, dest);
    CHECK(extracted.ok());
    CHECK(extracted.ok() && read_text(dest / "app.bin") == content);

    remove_tree(root);
}

void test_manager_archive_journal()
{
    const auto root = make_temp("manager-archive");
    const std::string content = "archived-app";
    const auto source_root = root / "feed";
    const auto payload_file = root / "app.bin";
    write_text(payload_file, content);
    const auto archive = source_root / "app.zip";
    CHECK(make_zip(payload_file, archive));

    auto archive_hash = relayup::sha256_file(archive);
    CHECK(archive_hash.ok());
    const std::uint64_t archive_size =
        static_cast<std::uint64_t>(std::filesystem::file_size(archive));
    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
        R"("url":"app.zip","size":)" + std::to_string(archive_size) +
        R"(,"sha256":")" + archive_hash.value() +
        R"(","signature":"test-signature","archive":true}})";
    write_text(source_root / "manifest.json", manifest);

    std::filesystem::create_directories(root / "install");
    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();
    options.health_file = "health";

    auto verifier = std::make_shared<TestSignatureVerifier>();
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(source_root),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    if (checked.ok()) {
        auto staged = manager.download_and_stage(checked.value().info);
        CHECK(staged.ok());
        if (staged.ok()) {
            CHECK(staged.value().payload.filename() == "payload");
            CHECK(read_text(staged.value().payload / "app.bin") == content);
            CHECK(staged.value().journal.archive_sha256 == archive_hash.value());
            CHECK(staged.value().journal.archive_size == archive_size);
            auto tree_hash = relayup::sha256_tree(staged.value().payload);
            CHECK(tree_hash.ok());
            CHECK(tree_hash.ok() &&
                  staged.value().journal.artifact_sha256 == tree_hash.value());
        }
    }

    remove_tree(root);
}

void test_http_provider()
{
    const auto root = make_temp("http-provider");
    const std::string body = "0123456789";
    const std::string artifact_hash = relayup::sha256_hex(body);
    const std::string manifest_url = "https://example.com/manifest.json";
    const std::string artifact_url = "https://example.com/pkg.bin";
    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
        R"("url":"pkg.bin","size":10,"sha256":")" +
        artifact_hash +
        R"(","signature":"test-signature"}})";

    auto make_fake = [&] {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport::Resource manifest_resource;
        manifest_resource.body = manifest;
        manifest_resource.chunked = false;
        fake->resources[manifest_url] = manifest_resource;
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        return fake;
    };

    // 完整下载 + 清单解析
    {
        auto fake = make_fake();
        FakeHttpTransport *raw = fake.get();
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-full";
        options.max_attempts = 2;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        CHECK(bundle.ok() && bundle.value().info.version == "1.1.0");
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-full", {}, {});
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value()) == body);
        }
        CHECK(raw->requests.size() >= 2);
    }

    // HTTP 归档：下载 zip 后解包为 payload
    {
        const std::string archived = "http-archived-app";
        const auto payload_file = root / "http-app.bin";
        write_text(payload_file, archived);
        const auto archive = root / "http-app.zip";
        CHECK(make_zip(payload_file, archive));
        const std::string archive_bytes = read_text(archive);
        auto archive_hash = relayup::sha256_file(archive);
        CHECK(archive_hash.ok());
        const std::uint64_t archive_size = archive_bytes.size();
        const std::string archive_url = "https://example.com/pkg.zip";
        const std::string archive_manifest =
            R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
            R"("url":"pkg.zip","size":)" + std::to_string(archive_size) +
            R"(,"sha256":")" + archive_hash.value() +
            R"(","signature":"test-signature","archive":true}})";

        auto fake = std::make_unique<FakeHttpTransport>();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{archive_manifest, "\"m\"", "date", false};
        fake->resources[archive_url] = FakeHttpTransport::Resource{archive_bytes};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-archive";
        relayup::HttpProvider provider(options, std::move(fake));
        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-archive", {}, {});
            CHECK(staged.ok());
            CHECK(staged.ok() && staged.value().filename() == "payload");
            CHECK(staged.ok() && read_text(staged.value() / "http-app.bin") == archived);
        }
    }

    // detached 签名：签名资源由 signature_url 指向，内容覆盖 manifest 原始字节
    {
        const std::string detached_manifest =
            R"({"version":"1.2.0","build":3,"signature_url":"manifest.sig","artifact":{)"
            R"("url":"pkg.bin","size":10,"sha256":")" + artifact_hash +
            R"(","signature":"ignored"}})";
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{detached_manifest, "\"m\"", "date", false};
        fake->resources["https://example.com/manifest.sig"] =
            FakeHttpTransport::Resource{"c2lnbmF0dXJl\n"};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-detached";
        options.extra_headers = {{"Authorization", "Bearer test-token"},
                                 {"X-Client", "relayup"}};
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        CHECK(bundle.ok() && bundle.value().info.signature == "c2lnbmF0dXJl");
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-detached", {}, {});
            CHECK(staged.ok());
        }

        bool saw_signature_request = false;
        bool saw_artifact_request = false;
        for (const auto &request : raw->requests) {
            // 附加头必须出现在清单、签名、产物三类请求里。
            CHECK(request_header(request, "Authorization") == "Bearer test-token");
            CHECK(request_header(request, "X-Client") == "relayup");
            if (request.url == "https://example.com/manifest.sig")
                saw_signature_request = true;
            if (request.url == artifact_url)
                saw_artifact_request = true;
        }
        CHECK(saw_signature_request);
        CHECK(saw_artifact_request);
        CHECK(raw->requests.size() >= 3);
    }

    // 206 分块续传：manifest + 3 段 range
    {
        auto fake = make_fake();
        FakeHttpTransport *raw = fake.get();
        fake->chunk_size = 4;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-resume";
        options.max_attempts = 2;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-resume", {}, {});
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value()) == body);
        }

        bool saw_4 = false;
        bool saw_8 = false;
        for (const auto &request : raw->requests) {
            if (request_header(request, "Range") == "bytes=4-")
                saw_4 = true;
            if (request_header(request, "Range") == "bytes=8-")
                saw_8 = true;
        }
        CHECK(saw_4);
        CHECK(saw_8);
    }

    // 416 后清空 .part 并从头重试
    {
        auto fake = make_fake();
        FakeHttpTransport *raw = fake.get();
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-416";
        options.max_attempts = 2;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        raw->force_416_once = true;
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-416", {}, {});
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value()) == body);
        }
    }

    // 哈希不匹配
    {
        auto fake = make_fake();
        fake->resources[artifact_url].body = "wrongwrong";
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-bad-hash";
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-bad-hash", {}, {});
            CHECK(!staged.ok());
            CHECK(!staged.ok() &&
                  staged.error().code == relayup::ErrorCode::HashMismatch);
        }
    }

    // 默认拒绝 http
    {
        auto fake = make_fake();
        FakeHttpTransport *raw = fake.get();
        relayup::HttpProviderOptions options;
        options.manifest_url = "http://example.com/manifest.json";
        options.cache_root = root / "cache-http";
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok());
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Network);
        CHECK(raw->requests.empty());
    }

    // 本地测试允许 http://127.0.0.1
    {
        auto fake = make_fake();
        fake->resources["http://127.0.0.1/manifest.json"] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        relayup::HttpProviderOptions options;
        options.manifest_url = "http://127.0.0.1/manifest.json";
        options.cache_root = root / "cache-local";
        options.tls.allow_insecure_localhost = true;
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
    }

    // 网络错误重试
    {
        auto fake = make_fake();
        FakeHttpTransport *raw = fake.get();
        fake->fail_first = true;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-retry";
        options.max_attempts = 2;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        CHECK(raw->requests.size() == 2);
    }

    remove_tree(root);
}

void test_multi_cdn()
{
    const auto root = make_temp("multi-cdn");
    const std::string body = "0123456789";
    const std::string artifact_hash = relayup::sha256_hex(body);
    const std::string manifest_url = "https://example.com/manifest.json";
    const std::string artifact_url = "https://example.com/pkg.bin";
    const std::string mirror_url = "https://mirror.example.com/pkg.bin";

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
        R"("url":"pkg.bin","size":10,"sha256":")" +
        artifact_hash + R"(","signature":"test-signature","mirrors":[")" + mirror_url +
        R"("]}})";

    // 清单解析：mirrors 与 urls 都按顺序进入 Artifact::mirrors。
    {
        auto parsed = relayup::parse_manifest(manifest);
        CHECK(parsed.ok());
        CHECK(parsed.ok() && parsed.value().info.artifact.mirrors.size() == 1);
        CHECK(parsed.ok() && parsed.value().info.artifact.mirrors[0] == mirror_url);

        auto parsed_urls = relayup::parse_manifest(
            R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
            R"("url":"pkg.bin","urls":["https://a/pkg.bin","https://b/pkg.bin"],)"
            R"("size":10,"sha256":")" +
            artifact_hash + R"("}})");
        CHECK(parsed_urls.ok());
        CHECK(parsed_urls.ok() && parsed_urls.value().info.artifact.mirrors.size() == 2);
    }

    // 主 URL 哈希不对：自动切到镜像。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{"wrongwrong"};
        fake->resources[mirror_url] = FakeHttpTransport::Resource{body};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-mirror";
        options.max_attempts = 1;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-mirror", {}, {});
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value()) == body);
        }
        bool saw_primary = false;
        bool saw_mirror = false;
        for (const auto &request : raw->requests) {
            if (request.url == artifact_url)
                saw_primary = true;
            if (request.url == mirror_url)
                saw_mirror = true;
        }
        CHECK(saw_primary);
        CHECK(saw_mirror);
    }

    // 主 URL 正常时不应当请求镜像。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        fake->resources[mirror_url] = FakeHttpTransport::Resource{body};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-primary";
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-primary", {}, {});
            CHECK(staged.ok());
        }
        bool saw_mirror = false;
        for (const auto &request : raw->requests) {
            if (request.url == mirror_url)
                saw_mirror = true;
        }
        CHECK(!saw_mirror);
    }

    // 清单主地址不可用：回退到备用清单地址，并以其为相对产物基址。
    {
        const std::string backup_manifest_url = "https://cdn2.example.com/feed/manifest.json";
        const std::string backup_manifest =
            R"({"version":"1.2.0","build":3,"signature":"test-signature","artifact":{)"
            R"("url":"payload.bin","size":10,"sha256":")" +
            artifact_hash + R"(","signature":"test-signature"}})";

        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[backup_manifest_url] =
            FakeHttpTransport::Resource{backup_manifest, "\"m2\"", "date", false};
        fake->resources["https://cdn2.example.com/feed/payload.bin"] =
            FakeHttpTransport::Resource{body};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url; // 没有资源 -> NotFound
        options.manifest_urls = {backup_manifest_url};
        options.cache_root = root / "cache-failover";
        options.max_attempts = 1;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        CHECK(bundle.ok() && bundle.value().info.version == "1.2.0");
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-failover", {}, {});
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value()) == body);
        }
        CHECK(!raw->requests.empty() && raw->requests.front().url == manifest_url);
    }

    // 所有地址都失败：返回最后一个错误，不假装成功。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{"wrongwrong"};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-all-fail";
        options.max_attempts = 1;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-all-fail", {}, {});
            CHECK(!staged.ok());
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::NotFound);
        }
    }

    remove_tree(root);
}

void test_channel_rollout()
{
    const auto root = make_temp("channel-rollout");

    auto check_case = [&](const std::string &name, int build, const std::string &extra,
                          const std::string &channel, const std::string &device_id,
                          bool expect_available) {
        const auto case_root = root / name;
        const auto feed = case_root / "feed";
        const std::string manifest =
            R"({"version":"1.1.0","build":)" + std::to_string(build) +
            R"(,"signature":"test-signature",)" + extra + R"("artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", manifest);

        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = case_root / "work";
        options.install_root = case_root / "install";
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        options.channel = channel;
        options.device_id = device_id;

        auto verifier = std::make_shared<TestSignatureVerifier>();
        relayup::UpdateManager manager(options,
                                       std::make_unique<relayup::FileSystemProvider>(feed),
                                       verifier);
        auto checked = manager.check("1.0.0", 1);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available == expect_available);
        return case_root;
    };

    // rollout 支持数字与 {"percentage": n} 两种写法。
    {
        auto parsed = relayup::parse_manifest(
            R"({"version":"1.1.0","build":2,"channel":"beta","rollout":25,)"
            R"("signature":"test-signature","artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})");
        CHECK(parsed.ok());
        CHECK(parsed.ok() && parsed.value().info.channel == "beta");
        CHECK(parsed.ok() && parsed.value().info.rollout == 25);

        auto object = relayup::parse_manifest(
            R"({"version":"1.1.0","build":2,"rollout":{"percentage":0},)"
            R"("signature":"test-signature","artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})");
        CHECK(object.ok());
        CHECK(object.ok() && object.value().info.rollout == 0);
    }

    // 渠道：不匹配不下发；未配置渠道或清单未声明渠道时都放行。
    check_case("channel-mismatch", 2, R"("channel":"beta",)", "stable", "dev-1", false);
    check_case("channel-match", 2, R"("channel":"beta",)", "beta", "dev-1", true);
    check_case("channel-unset", 2, R"("channel":"beta",)", "", "dev-1", true);
    check_case("channel-absent", 2, "", "beta", "dev-1", true);

    // 灰度：0% 不下发，100% 全量，对象写法等价。
    const auto zero = check_case("rollout-zero", 2, R"("channel":"beta","rollout":0,)",
                                 "beta", "dev-1", false);
    CHECK(!std::filesystem::exists(zero / "work" / "device-id"));
    check_case("rollout-full", 2, R"("channel":"beta","rollout":100,)", "beta", "dev-1",
               true);
    check_case("rollout-object-zero", 2,
               R"("channel":"beta","rollout":{"percentage":0},)", "beta", "dev-1", false);

    // device_id 为空时生成并持久化；重复检查必须稳定命中同一个桶。
    {
        const auto case_root = root / "device-persist";
        const auto feed = case_root / "feed";
        const std::string manifest =
            R"({"version":"1.1.0","build":2,"channel":"beta","rollout":50,)"
            R"("signature":"test-signature","artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", manifest);

        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = case_root / "work";
        options.install_root = case_root / "install";
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        options.channel = "beta";

        auto verifier = std::make_shared<TestSignatureVerifier>();
        auto make_manager = [&] {
            return std::make_unique<relayup::UpdateManager>(
                options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
        };

        auto first = make_manager()->check("1.0.0", 1);
        CHECK(first.ok());
        const std::string device_id = read_text(options.work_root / "device-id");
        CHECK(!device_id.empty());

        auto second = make_manager()->check("1.0.0", 1);
        CHECK(second.ok());
        CHECK(first.ok() && second.ok() &&
              first.value().available == second.value().available);
        CHECK(read_text(options.work_root / "device-id") == device_id);
    }

    remove_tree(root);
}

void test_delta_update()
{
    const auto root = make_temp("delta");
    const auto feed = root / "feed";
    const auto install = root / "install";

    // 旧安装目录：app 旧内容、保留 keep、待删除 gone。
    write_text(install / "app.txt", "old");
    write_text(install / "keep.txt", "keep");
    write_text(install / "gone.txt", "gone");

    // 目标目录树 = 完整产物；增量执行后必须与它的哈希一致。
    const auto full = feed / "payload";
    write_text(full / "app.txt", "new");
    write_text(full / "keep.txt", "keep");
    write_text(full / "added.txt", "added");
    auto target_hash = relayup::sha256_tree(full);
    CHECK(target_hash.ok());

    // 增量文件。
    write_text(feed / "delta" / "app.txt", "new");
    write_text(feed / "delta" / "added.txt", "added");
    const std::string app_hash = relayup::sha256_hex("new");
    const std::string added_hash = relayup::sha256_hex("added");

    auto artifact_json = [&](const std::string &url, int base_build) {
        return R"("artifact":{)" R"("url":")" + url +
               R"(","size":0,"sha256":")" + target_hash.value() +
               R"(","signature":"test-signature","delta":{)"
               R"("base_build":)" + std::to_string(base_build) + R"(,"files":[)"
               R"({"path":"app.txt","url":"delta/app.txt","size":3,"sha256":")" +
               app_hash + R"("},)"
               R"({"path":"added.txt","url":"delta/added.txt","size":5,"sha256":")" +
               added_hash + R"("}],"deletes":["gone.txt"]}})";
    };

    auto make_options = [&](const std::string &name) {
        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = root / name;
        options.install_root = install;
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        options.health_file = "health";
        return options;
    };

    // 1. base_build 匹配：只下载增量文件，结果为完整目标树。
    {
        write_text(feed / "manifest.json",
                   R"({"version":"1.3.0","build":3,"signature":"test-signature",)" +
                       artifact_json("payload", 2) + "}");
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-delta"),
            std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        auto checked = manager->check("1.2.0", 2);
        if (!checked.ok())
            std::cerr << "delta check error: " << checked.error().message << "\n";
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.txt") == "new");
            CHECK(staged.ok() && read_text(staged.value().payload / "added.txt") == "added");
            CHECK(staged.ok() && read_text(staged.value().payload / "keep.txt") == "keep");
            CHECK(staged.ok() &&
                  !std::filesystem::exists(staged.value().payload / "gone.txt"));
            CHECK(staged.ok() &&
                  staged.value().journal.artifact_sha256 == target_hash.value());
        }
    }

    // 2. base_build 不匹配：回退全量产物。
    {
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-fallback"),
            std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        auto checked = manager->check("1.2.0", 1);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.txt") == "new");
            CHECK(staged.ok() && read_text(staged.value().payload / "added.txt") == "added");
            CHECK(staged.ok() &&
                  !std::filesystem::exists(staged.value().payload / "gone.txt"));
        }
    }

    // 3. 只有增量、没有全量回退且基线不匹配：必须失败。
    {
        const auto feed2 = root / "feed-delta-only";
        write_text(feed2 / "manifest.json",
                   R"({"version":"1.4.0","build":4,"signature":"test-signature",)" +
                       artifact_json("", 2) + "}");
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-no-fallback"),
            std::make_unique<relayup::FileSystemProvider>(feed2),
            std::make_shared<TestSignatureVerifier>());
        auto checked = manager->check("1.2.0", 1);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(!staged.ok());
            CHECK(!staged.ok() &&
                  staged.error().code == relayup::ErrorCode::InvalidManifest);
        }
    }

    remove_tree(root);
}

void test_binary_delta_patch()
{
    const auto root = make_temp("binary-delta");
    std::string old_bytes;
    for (int i = 0; i < 20000; ++i)
        old_bytes.push_back(static_cast<char>((i * 31 + i / 7) % 251));
    std::string new_bytes = old_bytes;
    new_bytes.replace(5000, 300, std::string(300, 'Z'));
    new_bytes.insert(12000, "INSERTED-BLOCK");

    write_text(root / "old.bin", old_bytes);
    write_text(root / "new.bin", new_bytes);

    relayup::DeltaPatchStats stats;
    auto created = relayup::create_binary_patch(root / "old.bin", root / "new.bin",
                                                root / "app.rdp", &stats);
    CHECK(created.ok());
    CHECK(stats.op_count > 0);
    CHECK(stats.copied_bytes > 0);
    CHECK(stats.literal_bytes > 0);
    CHECK(stats.patch_bytes < new_bytes.size());

    auto applied =
        relayup::apply_binary_patch(root / "old.bin", root / "app.rdp", root / "out.bin");
    CHECK(applied.ok());
    CHECK(read_text(root / "out.bin") == new_bytes);

    // 旧文件不对：结果哈希必然不匹配，且不应留下输出。
    write_text(root / "wrong.bin", old_bytes.substr(1) + "x");
    auto wrong = relayup::apply_binary_patch(root / "wrong.bin", root / "app.rdp",
                                             root / "wrong-out.bin");
    CHECK(!wrong.ok());
    CHECK(!std::filesystem::exists(root / "wrong-out.bin"));

    // 损坏补丁：拒绝应用。
    std::string corrupted = read_text(root / "app.rdp");
    corrupted[corrupted.size() / 2] ^= 0x5a;
    write_text(root / "bad.rdp", corrupted);
    auto bad =
        relayup::apply_binary_patch(root / "old.bin", root / "bad.rdp", root / "bad-out.bin");
    CHECK(!bad.ok());
    CHECK(bad.ok() || bad.error().code == relayup::ErrorCode::InvalidPatch ||
          bad.error().code == relayup::ErrorCode::HashMismatch);
    CHECK(!std::filesystem::exists(root / "bad-out.bin"));

    // 空旧文件退化为纯 insert。
    write_text(root / "empty.bin", "");
    write_text(root / "small.bin", "hello relayup");
    CHECK(relayup::create_binary_patch(root / "empty.bin", root / "small.bin",
                                       root / "small.rdp")
              .ok());
    CHECK(relayup::apply_binary_patch(root / "empty.bin", root / "small.rdp",
                                      root / "small.out")
              .ok());
    CHECK(read_text(root / "small.out") == "hello relayup");

    remove_tree(root);
}

void test_multi_baseline_delta()
{
    const auto root = make_temp("multi-baseline");
    const auto feed = root / "feed";
    const auto target = root / "target";
    const auto old10 = root / "old10";
    const auto old9 = root / "old9";

    auto make_blob = [](int seed, std::size_t size) {
        std::string blob;
        blob.reserve(size);
        for (std::size_t i = 0; i < size; ++i)
            blob.push_back(static_cast<char>('a' + (seed + i * 7 + i / 13) % 26));
        return blob;
    };

    const std::string blob10 = make_blob(10, 20000);
    const std::string blob9 = make_blob(9, 20000);
    std::string new_blob = blob10;
    new_blob.replace(4000, 500, std::string(500, 'Q'));
    new_blob.insert(9000, "NEW-SECTION");

    write_text(target / "app.bin", new_blob);
    write_text(target / "keep.txt", "keep");
    write_text(target / "added.txt", "added");
    write_text(old10 / "app.bin", blob10);
    write_text(old10 / "keep.txt", "keep");
    write_text(old9 / "app.bin", blob9);
    write_text(old9 / "keep.txt", "keep");
    write_text(feed / "files" / "added.txt", "added");

    auto target_hash = relayup::sha256_tree(target);
    CHECK(target_hash.ok());

    relayup::DeltaPatchStats stats10;
    relayup::DeltaPatchStats stats9;
    CHECK(relayup::create_binary_patch(old10 / "app.bin", target / "app.bin",
                                       feed / "patches" / "app-10.rdp", &stats10)
              .ok());
    CHECK(relayup::create_binary_patch(old9 / "app.bin", target / "app.bin",
                                       feed / "patches" / "app-9.rdp", &stats9)
              .ok());

    auto patch_hash10 = relayup::sha256_file(feed / "patches" / "app-10.rdp");
    auto patch_hash9 = relayup::sha256_file(feed / "patches" / "app-9.rdp");
    auto base_hash10 = relayup::sha256_file(old10 / "app.bin");
    auto base_hash9 = relayup::sha256_file(old9 / "app.bin");
    auto result_hash = relayup::sha256_file(target / "app.bin");
    auto added_hash = relayup::sha256_file(target / "added.txt");
    CHECK(patch_hash10.ok() && patch_hash9.ok() && base_hash10.ok() && base_hash9.ok() &&
          result_hash.ok() && added_hash.ok());
    if (!target_hash.ok() || !patch_hash10.ok() || !patch_hash9.ok() || !base_hash10.ok() ||
        !base_hash9.ok() || !result_hash.ok() || !added_hash.ok()) {
        remove_tree(root);
        return;
    }

    const std::string added_entry =
        R"({"path":"added.txt","url":"files/added.txt","size":5,"sha256":")" +
        added_hash.value() + R"("})";
    auto patch_entry = [&](const char *url, const std::string &patch_sha,
                           const std::string &base_sha) {
        return R"({"path":"app.bin","url":")" + std::string(url) + R"(","size":)" +
               std::to_string(std::filesystem::file_size(feed / url)) +
               R"(,"sha256":")" + patch_sha + R"(","base_sha256":")" + base_sha +
               R"(","result_sha256":")" + result_hash.value() + R"(","result_size":)" +
               std::to_string(std::filesystem::file_size(target / "app.bin")) + "}";
    };

    const std::string manifest =
        R"({"version":"1.2.0","build":11,"signature":"test-signature","artifact":{)"
        R"("sha256":")" + target_hash.value() + R"(","signature":"test-signature",)"
        R"("deltas":[{"base_build":9,"files":[)" +
        patch_entry("patches/app-9.rdp", patch_hash9.value(), base_hash9.value()) + "," +
        added_entry + R"(]},{"base_build":10,"files":[)" +
        patch_entry("patches/app-10.rdp", patch_hash10.value(), base_hash10.value()) + "," +
        added_entry + R"(]}]}})";
    write_text(feed / "manifest.json", manifest);

    auto make_options = [&](const std::string &name,
                            const std::filesystem::path &install_root) {
        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = root / name;
        options.install_root = install_root;
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        return options;
    };

    // 基线 10：选中 base_build=10 的补丁。
    {
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work10", old10), std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        auto checked = manager->check("1.1.0", 10);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.bin") == new_blob);
            CHECK(staged.ok() &&
                  read_text(staged.value().payload / "added.txt") == "added");
            CHECK(staged.ok() &&
                  staged.value().journal.artifact_sha256 == target_hash.value());
        }
    }

    // 基线 9：同一清单里另一条 delta 生效。
    {
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work9", old9), std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        auto checked = manager->check("1.0.0", 9);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.bin") == new_blob);
        }
    }

    // 基线内容被篡改：补丁基线哈希不匹配，必须失败。
    {
        const auto bad10 = root / "bad10";
        write_text(bad10 / "app.bin", "tampered");
        write_text(bad10 / "keep.txt", "keep");
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-bad", bad10), std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        auto checked = manager->check("1.1.0", 10);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(!staged.ok());
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::HashMismatch);
            CHECK(manager->state() == relayup::UpdateState::Failed);
        }
    }

    // 重复 base_build 的清单必须被拒绝。
    {
        const std::string duplicate =
            R"({"version":"1.2.0","build":11,"signature":"sig","artifact":{)"
            R"("sha256":")" + std::string(64, 'a') + R"(","deltas":[)"
            R"({"base_build":10,"files":[{"path":"app.bin","url":"p","size":1,"sha256":")" +
            std::string(64, 'b') +
            R"("}]},{"base_build":10,"files":[{"path":"app.bin","url":"p","size":1,"sha256":")" +
            std::string(64, 'b') + R"("}]}]}})";
        auto parsed = relayup::parse_manifest(duplicate);
        CHECK(!parsed.ok());
        CHECK(!parsed.ok() && parsed.error().code == relayup::ErrorCode::InvalidManifest);
    }

    // 补丁条目缺少 result_sha256：清单解析失败。
    {
        const std::string missing =
            R"({"version":"1.2.0","build":11,"signature":"sig","artifact":{)"
            R"("sha256":")" + std::string(64, 'a') +
            R"(","delta":{"base_build":10,"files":[)"
            R"({"path":"app.bin","url":"p","size":1,"sha256":")" + std::string(64, 'b') +
            R"(","base_sha256":")" + std::string(64, 'c') + R"("}]}}})";
        auto parsed = relayup::parse_manifest(missing);
        CHECK(!parsed.ok());
        CHECK(!parsed.ok() && parsed.error().code == relayup::ErrorCode::InvalidManifest);
    }

    remove_tree(root);
}

void test_platform_filter()
{
    const auto &platform = relayup::current_platform();
    CHECK(!platform.os_version.empty());
    CHECK(platform.architecture == "x86_64" || platform.architecture == "arm64");

    CHECK(relayup::compare_platform_versions("14.5", "14.4") > 0);
    CHECK(relayup::compare_platform_versions("14", "14.0") == 0);
    CHECK(relayup::compare_platform_versions("10.0.19041", "10.0.22621") < 0);
    CHECK(relayup::compare_platform_versions("9.9", "10.0") < 0);
    CHECK(relayup::compare_platform_versions("abc", "0") == 0);

    // 清单字段解析（含 Sparkle 风格别名）。
    const std::string manifest =
        R"({"version":"2.0.0","build":2,"signature":"sig",)"
        R"("minimum_system_version":"13.0","supported_architectures":["arm64","amd64"],)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"(", "signature":"sig"}})";
    auto parsed = relayup::parse_manifest(manifest);
    CHECK(parsed.ok());
    CHECK(parsed.ok() && parsed.value().info.minimum_os == "13.0");
    CHECK(parsed.ok() && parsed.value().info.architectures.size() == 2);

    const auto root = make_temp("platform-filter");
    const auto feed = root / "feed";
    const auto work = root / "work";
    const auto install = root / "install";
    std::filesystem::create_directories(install);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto write_manifest = [&](const std::string &extra) {
        write_text(feed / "manifest.json",
                   R"({"version":"2.0.0","build":2,"signature":"test-signature",)" + extra +
                       R"("artifact":{"url":"payload","size":0,"sha256":")" +
                       std::string(64, 'a') + R"(","signature":"test-signature"}})");
    };
    auto check = [&] {
        relayup::UpdateManager manager(
            options, std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        return manager.check("1.0.0", 1);
    };

    // 最低系统版本高于当前：不下发，并说明原因。
    write_manifest(R"("minimum_os":"999.0",)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(checked.ok() && !checked.value().unavailable_reason.empty());
    }

    // 低于当前系统版本：正常下发。
    write_manifest(R"("minimum_os":"1.0",)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 架构不匹配：不下发。
    write_manifest(R"("architectures":["definitely-not-real"],)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(checked.ok() && checked.value().unavailable_reason.find("架构") !=
                                  std::string::npos);
    }

    // 架构匹配（别名 amd64 也应被归一化）：正常下发。
    const std::string matching_arch =
        platform.architecture == "arm64" ? "arm64" : "amd64";
    write_manifest(R"("architectures":[")" + matching_arch + R"("],)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    remove_tree(root);
}

void test_isolation_boundaries()
{
    const auto root = make_temp("isolation");

    // 测试进程不是沙盒应用；探针能识别可写/不存在目录。
    const bool sandboxed = relayup::is_app_sandboxed();
    CHECK(!sandboxed);
    CHECK(relayup::is_directory_writable(root));
    CHECK(!relayup::is_directory_writable(root / "missing"));
    CHECK(relayup::classify_install_privilege(root) ==
          relayup::InstallPrivilege::Writable);
    if (!sandboxed) {
        CHECK(relayup::classify_install_privilege(root / "missing") ==
              relayup::InstallPrivilege::NeedsElevation);
    }

    const auto install = root / "install";
    write_text(install / "MyApp", "stub");
    relayup::Journal journal;
    journal.install_root = install.string();
    journal.relaunch_exe = "MyApp";
    journal.health_file = "update-health";

    CHECK(relayup::validate_helper_request(journal, install).ok());
    CHECK(!relayup::validate_helper_request(journal, root / "other").ok());
    CHECK(!relayup::validate_helper_request(journal, {}).ok());

    // relaunch_exe 绝对路径越出安装目录：拒绝。
    journal.relaunch_exe = (root / "outside" / "evil").string();
    auto outside = relayup::validate_helper_request(journal, install);
    CHECK(!outside.ok());
    CHECK(!outside.ok() && outside.error().code == relayup::ErrorCode::InvalidJournal);

    // 安装目录内的绝对路径：允许。
    journal.relaunch_exe = (install / "bin" / "MyApp").string();
    CHECK(relayup::validate_helper_request(journal, install).ok());

    // 相对路径包含 ".."：拒绝。
    journal.relaunch_exe = "../evil";
    CHECK(!relayup::validate_helper_request(journal, install).ok());

    // health_file 同样受安装目录约束。
    journal.relaunch_exe = "MyApp";
    journal.health_file = (root / "outside-health").string();
    CHECK(!relayup::validate_helper_request(journal, install).ok());
    journal.health_file = "update-health";
    CHECK(relayup::validate_helper_request(journal, install).ok());

    // apply_journal 的助手模式在换目录前就拒绝越界 journal。
    {
        relayup::Journal boundary_journal;
        boundary_journal.product = "test";
        boundary_journal.install_root = install.string();
        boundary_journal.staging_root = (root / "staging").string();
        boundary_journal.relaunch_exe = noop_executable().string();
        relayup::ApplyOptions options;
        options.expected_install_root = install;
        options.enforce_helper_boundary = true;
        auto applied =
            relayup::apply_journal(boundary_journal, root / "journal.json", options);
        CHECK(!applied.ok());
        CHECK(!applied.ok() &&
              applied.error().code == relayup::ErrorCode::InvalidJournal);
    }

    remove_tree(root);
}

void test_journal_manifest_binding()
{
    const auto root = make_temp("journal-binding");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(payload / "new.txt", "new");
    write_text(install / "old.txt", "old");

    auto tree_hash = relayup::sha256_tree(payload);
    auto key = relayup::generate_ed25519_keypair();
    CHECK(tree_hash.ok());
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature_url":"manifest.sig","artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    write_text(feed / "manifest.json", manifest);
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    if (!signature.ok()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.sig", signature.value() + "\n");

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = noop_executable().string();
    options.health_file = (root / "health").string();
    options.manifest_public_key = key.value().public_key_base64();

    auto verifier = std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);
    if (!checked.ok()) {
        remove_tree(root);
        return;
    }

    auto staged = manager.download_and_stage(checked.value().info);
    CHECK(staged.ok());
    if (!staged.ok()) {
        remove_tree(root);
        return;
    }

    // journal 必须携带验签通过的清单原始字节与签名。
    CHECK(!staged.value().journal.manifest_raw.empty());
    CHECK(staged.value().journal.manifest_raw == manifest);
    CHECK(!staged.value().journal.manifest_signature.empty());

    relayup::ApplyOptions apply;
    apply.health_timeout = std::chrono::milliseconds(500);
    apply.poll_interval = std::chrono::milliseconds(10);

    // 1. 有绑定但更新器没有公钥：fail closed。
    auto no_key = relayup::apply_journal(staged.value().journal, staged.value().journal_path,
                                         apply);
    CHECK(!no_key.ok());
    CHECK(!no_key.ok() && no_key.error().code == relayup::ErrorCode::InvalidJournal);
    CHECK(std::filesystem::exists(install / "old.txt"));

    apply.manifest_public_key = key.value().public_key_base64();

    // 2. 改动清单原始字节：验签失败。
    {
        auto tampered = staged.value().journal;
        tampered.manifest_raw += " ";
        auto result = relayup::apply_journal(tampered, staged.value().journal_path, apply);
        CHECK(!result.ok());
        CHECK(!result.ok() && result.error().code == relayup::ErrorCode::SignatureInvalid);
    }

    // 3. 改动 journal 版本：与签名清单不一致。
    {
        auto tampered = staged.value().journal;
        tampered.to_version = "9.9.9";
        auto result = relayup::apply_journal(tampered, staged.value().journal_path, apply);
        CHECK(!result.ok());
        CHECK(!result.ok() && result.error().code == relayup::ErrorCode::InvalidJournal);
    }

    // 4. 改动 journal 产物哈希：与签名清单不一致。
    {
        auto tampered = staged.value().journal;
        tampered.artifact_sha256 = std::string(64, '0');
        auto result = relayup::apply_journal(tampered, staged.value().journal_path, apply);
        CHECK(!result.ok());
        CHECK(!result.ok() && result.error().code == relayup::ErrorCode::InvalidJournal);
    }

    // 5. 用另一把公钥：验签失败。
    {
        auto other_key = relayup::generate_ed25519_keypair();
        CHECK(other_key.ok());
        if (other_key.ok()) {
            auto wrong = apply;
            wrong.manifest_public_key = other_key.value().public_key_base64();
            auto result =
                relayup::apply_journal(staged.value().journal, staged.value().journal_path, wrong);
            CHECK(!result.ok());
            CHECK(!result.ok() &&
                  result.error().code == relayup::ErrorCode::SignatureInvalid);
        }
    }

    // 6. 正确的公钥：正常提交。
    write_text(root / "health", "ok");
    auto applied = relayup::apply_journal(staged.value().journal, staged.value().journal_path,
                                          apply);
    if (!applied.ok())
        std::cerr << "journal binding apply error: " << applied.error().message << "\n";
    CHECK(applied.ok());
    CHECK(std::filesystem::exists(install / "new.txt"));
    CHECK(!std::filesystem::exists(install / "old.txt"));

    remove_tree(root);
}

void test_ffi()
{
    const auto root = make_temp("ffi");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    write_text(payload / "app.txt", "v2");
    write_text(install / "app.txt", "v1");

    auto tree_hash = relayup::sha256_tree(payload);
    auto key = relayup::generate_ed25519_keypair();
    CHECK(tree_hash.ok());
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature_url":"manifest.sig","artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    write_text(feed / "manifest.json", manifest);
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    if (!signature.ok()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.sig", signature.value());

    const std::string feed_root = feed.string();
    const std::string work = (root / "work").string();
    const std::string install_root = install.string();
    const std::string updater = noop_executable().string();
    const std::string health = (root / "health").string();
    const std::string public_key = key.value().public_key_base64();

    relayup_options options{};
    options.abi_version = RELAYUP_ABI_VERSION;
    options.struct_size = sizeof(options);
    options.product = "ffi";
    options.work_root = work.c_str();
    options.install_root = install_root.c_str();
    options.updater_exe = updater.c_str();
    options.relaunch_exe = updater.c_str();
    options.health_file = health.c_str();

    relayup_provider_options provider{};
    provider.abi_version = RELAYUP_ABI_VERSION;
    provider.struct_size = sizeof(provider);
    provider.kind = RELAYUP_PROVIDER_FILESYSTEM;
    provider.root = feed_root.c_str();

    relayup_error error{};
    relayup_manager *manager =
        relayup_manager_create(&options, &provider, public_key.c_str(), &error);
    CHECK(manager != nullptr);
    if (!manager) {
        std::cerr << "ffi create error: " << (error.message ? error.message : "") << "\n";
        relayup_error_free(&error);
        remove_tree(root);
        return;
    }

    relayup_check_result checked{};
    CHECK(relayup_manager_check(manager, "1.0.0", 1, &checked, &error) ==
          RELAYUP_ERROR_NONE);
    CHECK(checked.available == 1);
    CHECK(checked.version && std::string(checked.version) == "1.1.0");
    CHECK(checked.build == 2);
    relayup_check_result_free(&checked);

    int progress_calls = 0;
    const auto progress = [](std::uint64_t, std::uint64_t, void *user) {
        ++*static_cast<int *>(user);
    };
    CHECK(relayup_manager_download_and_stage(manager, progress, &progress_calls, &error) ==
          RELAYUP_ERROR_NONE);
    CHECK(progress_calls > 0);
    CHECK(std::string(relayup_manager_journal_path(manager)).size() > 0);
    CHECK(relayup_manager_state(manager) == RELAYUP_STATE_STAGED);

    write_text(health, "ok");
    std::uint64_t pid = 0;
    CHECK(relayup_manager_apply_and_relaunch(manager, &pid, &error) == RELAYUP_ERROR_NONE);
    CHECK(pid != 0);
    CHECK(relayup_manager_state(manager) == RELAYUP_STATE_EXITED);
#ifdef _WIN32
    CHECK(relayup::wait_for_exit(pid, std::chrono::seconds(5)).ok());
#endif
    relayup_manager_destroy(manager);

    // 更新器本身由 noop 代替，替换动作由 applier 单测覆盖；这里只验证 ABI 流程。

    // 空公钥必须 fail closed。
    relayup_error create_error{};
    CHECK(relayup_manager_create(&options, &provider, "", &create_error) == nullptr);
    CHECK(create_error.code == RELAYUP_ERROR_INVALID_MANIFEST);
    relayup_error_free(&create_error);

    remove_tree(root);
}

void test_platform_signature()
{
    const auto root = make_temp("platform-signature");
    const auto plain = root / "plain.txt";
    write_text(plain, "not signed");

    // 默认关闭：不做平台校验。
    CHECK(relayup::verify_platform_signature(plain, {}).ok());

    relayup::PlatformSignatureOptions enabled;
    enabled.enabled = true;
    auto unsigned_result = relayup::verify_platform_signature(plain, enabled);
    CHECK(!unsigned_result.ok());
    CHECK(!unsigned_result.ok() &&
          unsigned_result.error().code == relayup::ErrorCode::SignatureInvalid);

#ifdef __APPLE__
    // 用系统二进制做 ad-hoc 签名，验证成功路径；公证评估对 ad-hoc 必须失败。
    const std::filesystem::path system_binary =
        std::filesystem::exists("/usr/bin/true") ? "/usr/bin/true" : "/bin/true";
    if (std::filesystem::is_regular_file(system_binary) &&
        std::filesystem::is_regular_file("/usr/bin/codesign")) {
        const auto signed_copy = root / "signed-true";
        std::error_code ec;
        std::filesystem::copy_file(system_binary, signed_copy,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        const std::string command = "/usr/bin/codesign --force --sign - \"" +
                                    signed_copy.string() + "\" >/dev/null 2>&1";
        CHECK(std::system(command.c_str()) == 0);

        auto verified = relayup::verify_platform_signature(signed_copy, enabled);
        CHECK(verified.ok());

        relayup::PlatformSignatureOptions notarized;
        notarized.enabled = true;
        notarized.require_notarization = true;
        CHECK(!relayup::verify_platform_signature(signed_copy, notarized).ok());

        // 身份一致性：同一 Identifier 的 ad-hoc 副本通过，不同 Identifier 失败。
        const auto reference = root / "signed-reference";
        const auto same = root / "signed-same";
        const auto other = root / "signed-other";
        std::filesystem::copy_file(system_binary, reference,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::copy_file(system_binary, same,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::copy_file(system_binary, other,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        auto sign_with = [&](const std::filesystem::path &path, const std::string &identifier) {
            const std::string command = "/usr/bin/codesign --force --sign - --identifier " +
                                        identifier + " \"" + path.string() +
                                        "\" >/dev/null 2>&1";
            return std::system(command.c_str()) == 0;
        };
        CHECK(sign_with(reference, "com.relayup.identity"));
        CHECK(sign_with(same, "com.relayup.identity"));
        CHECK(sign_with(other, "com.relayup.other"));

        relayup::PlatformSignatureOptions identity;
        identity.enabled = true;
        identity.require_identity_match = true;
        identity.reference = reference;
        CHECK(relayup::verify_platform_signature(same, identity).ok());
        CHECK(!relayup::verify_platform_signature(other, identity).ok());
        CHECK(!relayup::verify_platform_signature(plain, identity).ok());

        auto missing_reference = identity;
        missing_reference.reference = root / "does-not-exist";
        CHECK(!relayup::verify_platform_signature(same, missing_reference).ok());
    }
#elif defined(_WIN32)
    relayup::PlatformSignatureOptions identity;
    identity.enabled = true;
    identity.require_identity_match = true;
    identity.reference = plain; // 未签名文件无法提取签名身份，必须失败
    auto identity_result = relayup::verify_platform_signature(plain, identity);
    CHECK(!identity_result.ok());
    CHECK(!identity_result.ok() &&
          identity_result.error().code == relayup::ErrorCode::SignatureInvalid);
#endif

    remove_tree(root);
}

void test_apply_platform_signature_rollback()
{
    const auto root = make_temp("apply-platform-signature");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto payload = staging / "payload";
    write_text(install / "old.txt", "old");
    write_text(payload / "new.txt", "new");
    write_text(payload / "unsigned-app", "not a signed binary");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup").string();
    journal.to_version = "1.1.0";
    journal.to_build = 31;
    journal.artifact_sha256 = tree_hash.value();
    journal.relaunch_exe = "unsigned-app";
    journal.require_platform_signature = true;
    journal.require_signing_identity = true;
    journal.health_file = (root / "health").string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());
    write_text(root / "health", "ok");

    relayup::ApplyOptions options;
    options.health_timeout = std::chrono::milliseconds(200);
    options.poll_interval = std::chrono::milliseconds(10);
    auto applied = relayup::apply_journal(journal, journal_path, options);
    CHECK(!applied.ok());
    CHECK(!applied.ok() &&
          applied.error().code == relayup::ErrorCode::SignatureInvalid);
    CHECK(std::filesystem::exists(install / "old.txt"));
    CHECK(!std::filesystem::exists(install / "new.txt"));

    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok());
    CHECK(reread.ok() && reread.value().state == "rolled_back");
    remove_tree(root);
}

void test_resume_after_interruption()
{
    const auto root = make_temp("http-resume-interrupt");
    const std::string body = "0123456789";
    const std::string artifact_url = "https://example.com/pkg.bin";

    relayup::Artifact artifact;
    artifact.url = "pkg.bin";
    artifact.size = body.size();
    artifact.sha256 = relayup::sha256_hex(body);
    artifact.signature = "test-signature";

    // 第一次：收到 4 字节后连接中断，返回失败但保留 .part/.meta。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        fake->chunk_size = 4;
        fake->fail_after_chunks = 1;

        relayup::HttpProviderOptions options;
        options.manifest_url = "https://example.com/manifest.json";
        options.cache_root = root / "cache";
        options.max_attempts = 1;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto staged = provider.stage_artifact(artifact, root / "stage", {}, {});
        CHECK(!staged.ok());
        CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::Network);
    }

    std::filesystem::path part;
    for (const auto &entry : std::filesystem::directory_iterator(root / "cache")) {
        if (entry.path().extension() == ".part")
            part = entry.path();
    }
    CHECK(!part.empty());
    if (!part.empty())
        CHECK(std::filesystem::file_size(part) == 4);

    // 第二次：模拟进程重启，用新的 provider 从 .part 继续，必须带 Range: bytes=4-。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        fake->chunk_size = 4;

        relayup::HttpProviderOptions options;
        options.manifest_url = "https://example.com/manifest.json";
        options.cache_root = root / "cache";
        options.max_attempts = 2;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto staged = provider.stage_artifact(artifact, root / "stage-resume", {}, {});
        CHECK(staged.ok());
        CHECK(staged.ok() && read_text(staged.value()) == body);

        bool saw_resume = false;
        for (const auto &request : raw->requests) {
            if (request_header(request, "Range") == "bytes=4-")
                saw_resume = true;
        }
        CHECK(saw_resume);
    }

    remove_tree(root);
}

void test_self_signed_certificate_rejected()
{
    const auto openssl = find_on_path("openssl");
    if (openssl.empty()) {
        std::cout << "skip self-signed test: openssl not found\n";
        return;
    }

    const auto root = make_temp("tls-self-signed");
    const auto certificate = root / "cert.pem";
    const auto key = root / "key.pem";
    if (!generate_self_signed_certificate(openssl, certificate, key)) {
        std::cout << "skip self-signed test: certificate generation failed\n";
        remove_tree(root);
        return;
    }

    const int port = pick_free_port();
    CHECK(port > 0);
    if (port <= 0) {
        remove_tree(root);
        return;
    }

    auto server = relayup::spawn_detached(
        openssl,
        {"s_server", "-accept", "127.0.0.1:" + std::to_string(port), "-cert",
         certificate.string(), "-key", key.string(), "-www", "-quiet"},
        root);
    CHECK(server.ok());
    if (!server.ok()) {
        remove_tree(root);
        return;
    }

    bool ready = false;
    for (int attempt = 0; attempt < 100 && !ready; ++attempt) {
        ready = port_is_open(port);
        if (!ready)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(ready);

    if (ready) {
        relayup::HttpProviderOptions options;
        options.manifest_url = "https://127.0.0.1:" + std::to_string(port) + "/manifest.json";
        options.cache_root = root / "cache";
        options.max_attempts = 1;
        options.connect_timeout = std::chrono::seconds(2);
        options.request_timeout = std::chrono::seconds(2);
        relayup::HttpProvider provider(options, nullptr);

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok());
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Network);
    }

    terminate_process(server.value());
#ifdef _WIN32
    (void)relayup::wait_for_exit(server.value(), std::chrono::milliseconds(3000));
#else
    ::waitpid(static_cast<pid_t>(server.value()), nullptr, 0);
#endif

    std::error_code ec;
    std::filesystem::remove_all(root, ec);
}

void test_self_update_ed25519()
{
    const auto root = make_temp("self-update-ed25519");
    const auto work = root / "work";
    const auto feed = root / "feed";
    std::filesystem::create_directories(work);

    const std::string artifact_bytes = "new-updater-binary";
    write_text(feed / "relayup-1.2.0", artifact_bytes);

    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.2.0","build":5,"signature_url":"manifest.sig","artifact":{)"
        R"("url":"relayup-1.2.0","size":)" + std::to_string(artifact_bytes.size()) +
        R"(,"sha256":")" + relayup::sha256_hex(artifact_bytes) + R"("}})";
    write_text(feed / "manifest.json", manifest);
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    if (!signature.ok()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.sig", signature.value() + "\n");

    auto verifier = std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::SelfUpdater self(work, verifier);

    auto release = self.check(feed / "manifest.json", 4);
    CHECK(release.ok());
    CHECK(release.ok() && release.value().has_value());
    if (!release.ok() || !release.value()) {
        remove_tree(root);
        return;
    }

    auto staged = self.stage(*release.value());
    CHECK(staged.ok());
    CHECK(staged.ok() && std::filesystem::exists(staged.value()));

    // 已是最新版本：不返回升级。
    auto up_to_date = self.check(feed / "manifest.json", 5);
    CHECK(up_to_date.ok());
    CHECK(up_to_date.ok() && !up_to_date.value().has_value());

    // 篡改清单但保留旧签名：必须验签失败。
    write_text(feed / "manifest.json", manifest + " ");
    auto tampered = self.check(feed / "manifest.json", 4);
    CHECK(!tampered.ok());
    CHECK(!tampered.ok() && tampered.error().code == relayup::ErrorCode::SignatureInvalid);

    // 篡改产物：stage 阶段必须哈希校验失败。
    write_text(feed / "manifest.json", manifest);
    write_text(feed / "relayup-1.2.0", "tampered-binary");
    auto tampered_stage = self.stage(*release.value());
    CHECK(!tampered_stage.ok());
    CHECK(!tampered_stage.ok() &&
          tampered_stage.error().code == relayup::ErrorCode::HashMismatch);

    remove_tree(root);
}

void test_apply_install_root_guard()
{
    const auto root = make_temp("apply-guard");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto payload = staging / "payload";
    write_text(install / "old.txt", "old");
    write_text(payload / "new.txt", "new");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup").string();
    journal.to_version = "1.1.0";
    journal.to_build = 31;
    journal.artifact_sha256 = tree_hash.value();
    journal.relaunch_exe = noop_executable().string();
    journal.relaunch_args = noop_args();
    journal.health_file = (root / "health").string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());

    // 预期安装目录不匹配：必须在动任何文件之前拒绝。
    relayup::ApplyOptions options;
    options.expected_install_root = root / "somewhere-else";
    options.health_timeout = std::chrono::milliseconds(200);
    options.poll_interval = std::chrono::milliseconds(10);
    auto rejected = relayup::apply_journal(journal, journal_path, options);
    CHECK(!rejected.ok());
    CHECK(!rejected.ok() && rejected.error().code == relayup::ErrorCode::InvalidJournal);
    CHECK(std::filesystem::exists(install / "old.txt"));
    CHECK(!std::filesystem::exists(install / "new.txt"));
    CHECK(std::filesystem::exists(payload / "new.txt"));
    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok() && reread.value().state == "prepared");

    // 一致时正常提交。
    options.expected_install_root = install;
    write_text(root / "health", "ok");
    auto applied = relayup::apply_journal(journal, journal_path, options);
    CHECK(applied.ok());
    CHECK(applied.ok() && std::filesystem::exists(install / "new.txt"));

    remove_tree(root);
}

void test_apply_committed_idempotent()
{
    const auto root = make_temp("apply-idempotent");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto payload = staging / "payload";
    write_text(install / "old.txt", "old");
    write_text(payload / "new.txt", "new");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup").string();
    journal.to_version = "1.1.0";
    journal.artifact_sha256 = tree_hash.value();
    journal.relaunch_exe = noop_executable().string();
    journal.relaunch_args = noop_args();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());

    relayup::ApplyOptions options;
    CHECK(relayup::apply_journal(journal, journal_path, options).ok());
    CHECK(std::filesystem::exists(install / "new.txt"));

    // 提交后再次执行必须幂等：安装目录保持原样，不再要求 payload 存在。
    write_text(install / "marker.txt", "keep");
    auto persisted = relayup::read_journal(journal_path);
    CHECK(persisted.ok() && persisted.value().state == "committed");
    auto again = relayup::apply_journal(persisted.take(), journal_path, options);
    CHECK(again.ok());
    CHECK(std::filesystem::exists(install / "new.txt"));
    CHECK(std::filesystem::exists(install / "marker.txt"));
    CHECK(!std::filesystem::exists(payload));
    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok() && reread.value().state == "committed");

    remove_tree(root);
}

void test_apply_crash_recovery()
{
    // applied：新目录已就位、备份是旧目录、payload 已消失，补做启动并提交。
    {
        const auto root = make_temp("apply-recover-commit");
        const auto install = root / "install";
        const auto backup = root / "install.backup-old";
        write_text(install / "new.txt", "new");
        write_text(backup / "old.txt", "old");

        relayup::Journal journal;
        journal.product = "demo";
        journal.install_root = install.string();
        journal.staging_root = (root / "staging").string();
        journal.backup_root = backup.string();
        journal.to_version = "1.1.0";
        journal.artifact_sha256 = std::string(64, '0');
        journal.relaunch_exe = noop_executable().string();
        journal.relaunch_args = noop_args();
        journal.state = "applied";

        const auto journal_path = root / "journal.json";
        CHECK(relayup::write_journal(journal, journal_path).ok());

        relayup::ApplyOptions options;
        auto recovered = relayup::apply_journal(journal, journal_path, options);
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(install / "new.txt"));
        CHECK(std::filesystem::exists(backup / "old.txt"));
        auto reread = relayup::read_journal(journal_path);
        CHECK(reread.ok() && reread.value().state == "committed");
        remove_tree(root);
    }

    // applied 但重启失败：必须自动回滚旧目录。
    {
        const auto root = make_temp("apply-recover-rollback");
        const auto install = root / "install";
        const auto backup = root / "install.backup-old";
        write_text(install / "new.txt", "new");
        write_text(backup / "old.txt", "old");

        relayup::Journal journal;
        journal.product = "demo";
        journal.install_root = install.string();
        journal.staging_root = (root / "staging").string();
        journal.backup_root = backup.string();
        journal.to_version = "1.1.0";
        journal.artifact_sha256 = std::string(64, '0');
        journal.relaunch_exe = (root / "missing-exe").string();
        journal.relaunch_args = noop_args();
        journal.state = "applied";

        const auto journal_path = root / "journal.json";
        CHECK(relayup::write_journal(journal, journal_path).ok());

        relayup::ApplyOptions options;
        auto recovered = relayup::apply_journal(journal, journal_path, options);
        CHECK(!recovered.ok());
        CHECK(std::filesystem::exists(install / "old.txt"));
        CHECK(!std::filesystem::exists(install / "new.txt"));
        auto reread = relayup::read_journal(journal_path);
        CHECK(reread.ok() && reread.value().state == "rolled_back");
        remove_tree(root);
    }

    // applying 且旧目录已移走、新目录尚未换入：把 payload 换进来再提交。
    {
        const auto root = make_temp("apply-recover-swap");
        const auto install = root / "install";
        const auto backup = root / "install.backup-old";
        const auto payload = root / "staging" / "payload";
        write_text(backup / "old.txt", "old");
        write_text(payload / "new.txt", "new");

        auto tree_hash = relayup::sha256_tree(payload);
        CHECK(tree_hash.ok());
        if (!tree_hash.ok()) {
            remove_tree(root);
            return;
        }

        relayup::Journal journal;
        journal.product = "demo";
        journal.install_root = install.string();
        journal.staging_root = (root / "staging").string();
        journal.backup_root = backup.string();
        journal.to_version = "1.1.0";
        journal.artifact_sha256 = tree_hash.value();
        journal.relaunch_exe = noop_executable().string();
        journal.relaunch_args = noop_args();
        journal.state = "applying";

        const auto journal_path = root / "journal.json";
        CHECK(relayup::write_journal(journal, journal_path).ok());

        relayup::ApplyOptions options;
        auto recovered = relayup::apply_journal(journal, journal_path, options);
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(install / "new.txt"));
        CHECK(!std::filesystem::exists(payload));
        auto reread = relayup::read_journal(journal_path);
        CHECK(reread.ok() && reread.value().state == "committed");
        remove_tree(root);
    }
}

void test_backup_cleanup()
{
    auto make_case = [](const std::string &name, int keep) {
        const auto root = make_temp("backup-cleanup-" + name);
        const auto install = root / "install";
        write_text(install / "new.txt", "new");

        std::vector<std::filesystem::path> backups;
        for (int i = 0; i < 3; ++i) {
            const auto backup = root / ("install.backup-" + std::to_string(i));
            write_text(backup / "old.txt", std::to_string(i));
            std::error_code ec;
            std::filesystem::last_write_time(
                backup,
                std::filesystem::file_time_type::clock::now() -
                    std::chrono::seconds(30 - i * 10),
                ec);
            backups.push_back(backup);
        }

        relayup::Journal journal;
        journal.product = "demo";
        journal.install_root = install.string();
        journal.staging_root = (root / "staging").string();
        journal.backup_root = backups.back().string();
        journal.to_version = "1.1.0";
        journal.state = "committed";

        const auto journal_path = root / "journal.json";
        CHECK(relayup::write_journal(journal, journal_path).ok());

        relayup::ApplyOptions options;
        options.keep_backups = keep;
        CHECK(relayup::apply_journal(journal, journal_path, options).ok());
        return root;
    };

    // keep=1：只保留最新的一个（按修改时间）。
    {
        const auto root = make_case("keep1", 1);
        CHECK(std::filesystem::exists(root / "install.backup-2"));
        CHECK(!std::filesystem::exists(root / "install.backup-1"));
        CHECK(!std::filesystem::exists(root / "install.backup-0"));
        remove_tree(root);
    }
    // keep=0：全部删除。
    {
        const auto root = make_case("keep0", 0);
        CHECK(!std::filesystem::exists(root / "install.backup-2"));
        CHECK(!std::filesystem::exists(root / "install.backup-1"));
        CHECK(!std::filesystem::exists(root / "install.backup-0"));
        remove_tree(root);
    }
    // keep<0：全部保留。
    {
        const auto root = make_case("keepall", -1);
        CHECK(std::filesystem::exists(root / "install.backup-2"));
        CHECK(std::filesystem::exists(root / "install.backup-1"));
        CHECK(std::filesystem::exists(root / "install.backup-0"));
        remove_tree(root);
    }
}

} // namespace

int main()
{
    try {
        test_sha256();
        test_json();
        test_journal();
        test_version_compare();
        test_ed25519();
        test_ed25519_signing();
        test_manifest_detached_signature();
        test_downgrade_protection();
        test_release_notes();
        test_skip_version();
        test_auto_check();
        test_update_flow();
        test_self_update_ed25519();
        test_apply_install_root_guard();
        test_apply_committed_idempotent();
        test_apply_crash_recovery();
        test_backup_cleanup();
        test_lock();
        test_apply_commit();
        test_apply_rollback();
        test_manager_state_machine();
        test_archive_extraction();
        test_manager_archive_journal();
        test_http_provider();
        test_multi_cdn();
        test_channel_rollout();
        test_delta_update();
        test_binary_delta_patch();
        test_multi_baseline_delta();
        test_platform_filter();
        test_isolation_boundaries();
        test_journal_manifest_binding();
        test_ffi();
        test_platform_signature();
        test_apply_platform_signature_rollback();
        test_resume_after_interruption();
        test_self_signed_certificate_rejected();
    } catch (const std::exception &error) {
        std::cerr << "unhandled exception: " << error.what() << "\n";
        return 99;
    } catch (...) {
        std::cerr << "unhandled non-standard exception\n";
        return 98;
    }

    if (failures == 0) {
        std::cout << "all updater tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
