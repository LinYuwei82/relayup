#pragma once
#include "relayup/applier.h"
#include "relayup/archive.h"
#include "relayup/auto_check.h"
#include "relayup/base64.h"
#include "relayup/binary_delta.h"
#include "relayup/envelope.h"
#include "relayup/ffi.h"
#include "relayup/helper_protocol.h"
#include "relayup/health.h"
#include "relayup/http.h"
#include "relayup/isolation.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/mini_json.h"
#include "relayup/platform_info.h"
#include "relayup/platform_signature.h"
#include "relayup/process.h"
#include "relayup/random.h"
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
#include <aclapi.h>
#include <sddl.h>
#include <ws2tcpip.h>
// rpcndr.h 会定义 small/interface 等宏，测试代码里用到了 small 变量名。
#ifdef small
#undef small
#endif
#ifdef interface
#undef interface
#endif
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace relayup_tests {

inline int failures = 0;

// 各测试域拆分为独立二进制（core/http/archive/apply）后的公共入口：
// 固定 umask、兜底异常报告与统一的通过/失败输出。
inline int run_test_suite(const char *suite_name, void (*body)())
{
#if !defined(_WIN32)
    // 特权目录/配置校验要求禁止组写入；固定 umask，避免 umask 002 的环境
    // 让临时目录与文件默认带组写权限。
    ::umask(022);
#endif
    try {
        body();
    } catch (const std::exception &error) {
        std::cerr << "unhandled exception: " << error.what() << "\n";
        return 99;
    } catch (...) {
        std::cerr << "unhandled non-standard exception\n";
        return 98;
    }
    if (failures == 0) {
        std::cout << "all " << suite_name << " tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}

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

#ifdef _WIN32
// helper 信任规则在提权与非提权会话下要求不同：
//   提权：配置/目录必须属于 Administrators 或 SYSTEM；
//   非提权：必须属于当前用户，且不得存在其他 SID 的写 ACE。
// 测试临时目录继承的 ACL 往往含 CREATOR OWNER/Users 写权限，必须按会话类型收紧。
inline std::string current_user_sid_string()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return {};
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> buffer(size);
    std::string result;
    if (size != 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
        const auto *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
        LPWSTR text = nullptr;
        if (ConvertSidToStringSidW(const_cast<PSID>(user->User.Sid), &text)) {
            for (const wchar_t *p = text; *p != L'\0'; ++p)
                result.push_back(static_cast<char>(*p));
            LocalFree(text);
        }
    }
    CloseHandle(token);
    return result;
}

inline bool make_test_protected(const std::filesystem::path &path, bool directory)
{
    const bool elevated = relayup::is_process_elevated();
    if (elevated) {
        const std::string owner =
            "icacls \"" + path.string() + "\" /setowner *S-1-5-32-544 >NUL 2>&1";
        if (std::system(owner.c_str()) != 0)
            return false;
    }
    // 不用 icacls /grant:r：它只替换指定 SID 的显式 ACE，托管 runner 上文件自带的
    // 显式 runneradmin ACE 会保留下来，触发“允许非特权 SID 写入”校验失败。
    // 这里直接整表替换 DACL，保证只留下可信 SID。
    HANDLE file = CreateFileW(path.wstring().c_str(), WRITE_DAC | READ_CONTROL,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT |
                                  (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),
                              nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    std::vector<unsigned char> storage(sizeof(ACL) +
                                       3 * (sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE));
    auto *acl = reinterpret_cast<PACL>(storage.data());
    bool ok = InitializeAcl(acl, static_cast<DWORD>(storage.size()), ACL_REVISION) != FALSE;
    const DWORD inherit = directory ? (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE) : 0;
    PSID admin = nullptr;
    PSID system = nullptr;
    PSID self = nullptr;
    if (ok && elevated) {
        ok = ConvertStringSidToSidW(L"S-1-5-32-544", &admin) &&
             ConvertStringSidToSidW(L"S-1-5-18", &system) &&
             AddAccessAllowedAceEx(acl, ACL_REVISION, inherit, FILE_ALL_ACCESS, admin) &&
             AddAccessAllowedAceEx(acl, ACL_REVISION, inherit, FILE_ALL_ACCESS, system);
    } else if (ok) {
        const std::string sid_text = current_user_sid_string();
        const std::wstring sid_wide(sid_text.begin(), sid_text.end());
        ok = !sid_text.empty() && ConvertStringSidToSidW(sid_wide.c_str(), &self) &&
             AddAccessAllowedAceEx(acl, ACL_REVISION, inherit, FILE_ALL_ACCESS, self);
    }
    if (ok)
        ok = SetSecurityInfo(file, SE_FILE_OBJECT,
                             DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                             nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
    if (self)
        LocalFree(self);
    if (system)
        LocalFree(system);
    if (admin)
        LocalFree(admin);
    CloseHandle(file);
    return ok;
}
#endif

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

struct TestArchiveEntry {
    std::string path;
    std::string data;
    std::string link;
    char type = '0';
    std::uint16_t mode = 0; // 0 表示按 type 使用默认权限
};

bool make_zip_entries(const std::filesystem::path &archive,
                      const std::vector<TestArchiveEntry> &entries, bool deflate = false);
bool make_tar_entries(const std::filesystem::path &archive,
                      const std::vector<TestArchiveEntry> &entries, bool gzip = false);

inline bool make_zip(const std::filesystem::path &source_file, const std::filesystem::path &archive)
{
    return make_zip_entries(archive,
                            {{source_file.filename().string(), read_text(source_file), "", '0'}});
}

inline std::string lower_ascii(std::string value)
{
    for (char &c : value)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}

#ifdef _WIN32
// 跨卷用例需要与 %TEMP% 不同的固定盘；没有当前会话可写的其他卷时返回空路径，
// 由调用方跳过（CI 的单一系统卷环境）。
inline std::filesystem::path make_temp_on_other_volume(const std::string &name)
{
    wchar_t buffer[MAX_PATH];
    const DWORD length = GetTempPathW(MAX_PATH, buffer);
    if (length == 0)
        return {};
    const std::string temp_drive =
        lower_ascii(std::filesystem::path(buffer).root_name().string());
    for (wchar_t letter = L'D'; letter <= L'Z'; ++letter) {
        const std::wstring root{letter, L':', L'\\'};
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED)
            continue;
        const std::filesystem::path volume(root);
        if (lower_ascii(volume.root_name().string()) == temp_drive)
            continue;
        std::error_code ec;
        const auto candidate = volume / ("relayup-test-" +
                                         std::to_string(relayup::current_pid()) + "-" + name);
        std::filesystem::remove_all(candidate, ec);
        std::filesystem::create_directories(candidate, ec);
        if (ec)
            continue;
        std::ofstream probe(candidate / "probe", std::ios::binary);
        if (!probe) {
            std::filesystem::remove_all(candidate, ec);
            continue;
        }
        probe.close();
        std::filesystem::remove(candidate / "probe", ec);
        return candidate;
    }
    return {};
}
#endif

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

inline void set_test_env(const char *name, const std::string &value)
{
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}

inline void clear_test_env(const char *name)
{
#ifdef _WIN32
    _putenv_s(name, "");
#else
    unsetenv(name);
#endif
}

inline std::string fake_relaunch_name()
{
#ifdef _WIN32
    return "app.exe";
#else
    return "app";
#endif
}

#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#else
#include <unistd.h>
#endif

inline std::filesystem::path test_executable_dir()
{
#ifdef _WIN32
    wchar_t buffer[32768];
    const DWORD length = GetModuleFileNameW(nullptr, buffer, static_cast<DWORD>(std::size(buffer)));
    if (length == 0 || length >= std::size(buffer))
        return {};
    return std::filesystem::path(std::wstring(buffer, length)).parent_path();
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::string buffer(size, '\0');
    if (_NSGetExecutablePath(buffer.data(), &size) != 0)
        return {};
    return std::filesystem::path(buffer.c_str()).parent_path();
#else
    return std::filesystem::read_symlink("/proc/self/exe").parent_path();
#endif
}

inline std::string fake_worker_name()
{
#ifdef _WIN32
    return "relayup_fake_worker.exe";
#else
    return "relayup_fake_worker";
#endif
}

// 假 worker 与测试可执行文件同目录；不在编译期把路径写进命令行宏，
// 否则中文构建目录会被按 ANSI 编码固化，运行期找不到文件。
inline std::filesystem::path fake_worker_source()
{
    return test_executable_dir() / fake_worker_name();
}

inline void copy_fake_worker(const std::filesystem::path &target)
{
    std::filesystem::create_directories(target.parent_path());
    std::error_code ec;
    std::filesystem::copy_file(fake_worker_source(), target,
                               std::filesystem::copy_options::overwrite_existing, ec);
    CHECK(!ec);
#ifndef _WIN32
    std::filesystem::permissions(target, std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::add, ec);
#endif
}

struct TestJournalBinding {
    relayup::Ed25519KeyPair key;
    relayup::Journal journal;
};

// 把未签名的清单 payload 封进 v3 统一信封，返回信封文本。
// 只有显式传入 key_id 时才声明；缺省不声明 = 验签接受任一可信公钥。
inline std::string make_sealed_manifest(const std::string &payload,
                                        const relayup::Ed25519KeyPair &key,
                                        std::string key_id = {})
{
    auto signature = relayup::ed25519_sign(key, payload);
    CHECK(signature.ok());
    if (!signature.ok())
        return {};
    auto envelope = relayup::serialize_envelope(payload, signature.value(), key_id);
    CHECK(envelope.ok());
    return envelope.ok() ? envelope.take() : std::string{};
}

// v3 feed 夹具：一把签名密钥，以及与之配对（携带同一 key_id）的验签器。
// 信封声明 key_id 后，UpdateManager 只接受同 id 的可信公钥，所以测试里
// 生成 feed 与构造 verifier 必须共用同一把密钥。
inline relayup::Ed25519KeyPair make_feed_key()
{
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (key.ok())
        return key.take();
    return {};
}

// 可信公钥规格 "key_id=base64"：供显式传入 key_id 的 seal 用例（如密钥轮换）
// 构造 ApplyPolicy / UpdateOptions / HelperConfig 的 manifest_public_key(s)。
inline std::string make_feed_key_spec(const relayup::Ed25519KeyPair &key)
{
    return relayup::ed25519_key_id(key.public_key) + "=" + key.public_key_base64();
}

// 清单域严格走真实 Ed25519 验签（信封签名不可能是占位串）；产物签名在纯流程
// 用例里仍允许 "test-signature" 占位，其他情况回落到真实验签。
// 缺省不给验签器配 key_id：信封也不声明，于是 journal.manifest_key_id 为空，
// 后续 apply/bootstrap 继续用裸 base64 公钥即可；需要密钥 pinning 的用例显式
// 传 with_key_id=true 并配套 make_feed_key_spec。
class FeedVerifier final : public relayup::SignatureVerifier {
public:
    explicit FeedVerifier(const relayup::Ed25519KeyPair &key, bool with_key_id = false)
        : inner_(key.public_key, with_key_id ? relayup::ed25519_key_id(key.public_key)
                                             : std::string{})
    {
    }

    relayup::Result<void> verify(std::string_view message,
                                 std::string_view signature) const override
    {
        if (signature == "test-signature")
            return {};
        return inner_.verify(message, signature);
    }

    relayup::Result<std::string> verify_with_key_id(std::string_view declared_key_id,
                                                    std::string_view message,
                                                    std::string_view signature) const override
    {
        return inner_.verify_with_key_id(declared_key_id, message, signature);
    }

private:
    relayup::Ed25519Verifier inner_;
};

inline std::shared_ptr<FeedVerifier> make_feed_verifier(const relayup::Ed25519KeyPair &key)
{
    return std::make_shared<FeedVerifier>(key);
}

inline TestJournalBinding make_test_journal(std::string product, const std::string &artifact_hash,
                                            std::int64_t build = 2)
{
    TestJournalBinding binding;
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok())
        return binding;
    binding.key = key.value();
    auto &journal = binding.journal;
    journal.product = std::move(product);
    journal.to_version = "2.0.0";
    journal.to_build = build;
    journal.artifact_sha256 = artifact_hash;
    journal.manifest_raw = std::string(R"({"version":"2.0.0","build":)") +
                           std::to_string(build) + R"(,"artifact":{)" +
                           R"("url":"payload","size":0,"sha256":")" + artifact_hash + R"("}})";
    auto signature = relayup::ed25519_sign(binding.key, journal.manifest_raw);
    CHECK(signature.ok());
    if (signature.ok())
        journal.manifest_signature = signature.value();
    journal.update_id = relayup::derive_update_id(journal.product, journal.manifest_raw,
                                                  journal.manifest_signature);
    journal.health_nonce = relayup::random_hex(16);
    return binding;
}

struct ApplyFixture {
    std::filesystem::path root;
    std::filesystem::path work;
    std::filesystem::path install;
    std::filesystem::path staging;
    std::filesystem::path payload;
    std::filesystem::path journal_path;
    TestJournalBinding binding;
    relayup::ApplyPolicy policy;
};

inline ApplyFixture make_apply_fixture(const std::string &name, bool single_file = false)
{
    ApplyFixture fixture;
    fixture.root = make_temp(name);
    fixture.work = fixture.root / "work";
    fixture.install = fixture.root / "install";
    fixture.staging = fixture.root / "staging";
    fixture.payload = single_file ? fixture.staging / "new-app" : fixture.staging / "payload";
    const auto app = fixture.install / fake_relaunch_name();
    copy_fake_worker(app);
    if (single_file) {
        write_text(fixture.install / "old.txt", "old");
        copy_fake_worker(fixture.payload);
    } else {
        write_text(fixture.install / "old.txt", "old");
        copy_fake_worker(fixture.payload / fake_relaunch_name());
        write_text(fixture.payload / "new.txt", "new");
    }
    auto digest = single_file ? relayup::sha256_file(fixture.payload)
                              : relayup::sha256_tree(fixture.payload);
    CHECK(digest.ok());
    fixture.binding = make_test_journal("demo", digest.ok() ? digest.value() : std::string(64, '0'));
    auto &journal = fixture.binding.journal;
    if (single_file) {
        journal.install_mode = "file";
        journal.payload_file = "new-app";
        journal.artifact_size = std::filesystem::file_size(fixture.payload);
    }
    fixture.journal_path = fixture.work / "journal.json";
    CHECK(relayup::write_journal(journal, fixture.journal_path).ok());
    fixture.policy.product = journal.product;
    fixture.policy.install_root = fixture.install;
    fixture.policy.work_root = fixture.work;
    fixture.policy.staging_root = fixture.staging;
    fixture.policy.payload_path = fixture.payload;
    fixture.policy.relaunch_exe = fake_relaunch_name();
    fixture.policy.manifest_public_key = fixture.binding.key.public_key_base64();
    fixture.policy.health_timeout = std::chrono::seconds{5};
    fixture.policy.poll_interval = std::chrono::milliseconds{10};
    return fixture;
}

inline relayup::ApplyPolicy make_test_policy(const relayup::UpdateOptions &options,
                                             const std::filesystem::path &payload)
{
    relayup::ApplyPolicy policy;
    policy.product = options.product;
    policy.install_root = options.install_root;
    policy.work_root = options.work_root;
    policy.payload_path = payload;
    policy.relaunch_exe = options.relaunch_exe;
    policy.relaunch_args = options.relaunch_args;
    policy.preserved_paths = options.preserved_paths;
    policy.manifest_public_key = options.manifest_public_key;
    policy.manifest_public_keys = options.manifest_public_keys;
    policy.require_platform_signature = options.require_platform_signature;
    policy.require_notarization = options.require_notarization;
    policy.require_signing_identity = options.require_signing_identity;
    policy.health_timeout = std::chrono::seconds{5};
    return policy;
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
void test_manifest_envelope_signature();
void test_downgrade_protection();
void test_revocation_semantics();
void test_release_notes();
void test_skip_version();
void test_auto_check();
void test_update_flow();
void test_installer_protocol();
void test_installer_flow();
void test_helper_protocol();
void test_archive_extraction();
void test_archive_preserves_executable_bit();
void test_archive_security();
void test_manager_archive_journal();
void test_http_provider();
void test_http_delta_support();
void test_multi_cdn();
void test_channel_rollout();
void test_rollout_bucket_vectors();
void test_tree_hash_vectors();
void test_protocol_vectors();
void test_delta_update();
void test_delta_unicode_paths();
void test_binary_delta_patch();
void test_delta_streaming();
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
void test_proxy_config();
void test_spki_pinning();
void test_self_update_ed25519();
void test_self_update_version_shape();
void test_apply_install_root_guard();
void test_relaunch_exe_utf8();
void test_apply_layout_gate();
void test_apply_preserve_gate();
void test_apply_preserve_carry();
void test_apply_landed_data_probe();
void test_apply_committed_idempotent();
void test_apply_downgrade_rejected();
void test_transaction_root_placement();
void test_recover_continues_after_corrupt_transaction();
void test_apply_preserves_safe_symlinks();
void test_apply_crash_recovery();
void test_health_failure_matrix();
void test_health_supervisor_reconnect();
void test_backup_cleanup();
void test_apply_fault_points();
void test_apply_crash_points();
void test_apply_materialize_permissions();
void test_apply_cross_volume();
void test_apply_non_ascii_install_root();
void test_apply_locked_install_file();
void test_bootstrap_fallback_apply();
void test_bootstrap_recovers_after_backup();
void test_bootstrap_terminates_hanging_worker();
void test_bootstrap_recovers_stale_locks();
void test_manager_handoff_policy();
void test_manager_single_file_stage();
void test_apply_single_file_commit();
void test_apply_single_file_rollback();
void test_relaunch_api_selection();
void test_transaction_acl_replay();

} // namespace relayup_tests
