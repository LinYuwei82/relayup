#include "relayup/applier.h"
#include "relayup/archive.h"
#include "relayup/http.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/mini_json.h"
#include "relayup/process.h"
#include "relayup/sha256.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"

#include <algorithm>
#include <charconv>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>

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

    relayup::Result<relayup::HttpResponse> perform(
        const relayup::HttpRequest &request, std::stop_token token) override
    {
        requests.push_back(request);
        if (token.stop_requested())
            return relayup::make_error(relayup::ErrorCode::Cancelled, "已取消", "http");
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
    std::filesystem::remove_all(root);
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
    std::filesystem::remove_all(root);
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
    std::filesystem::remove_all(root);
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

    auto verifier = std::make_shared<relayup::TestSignatureVerifier>();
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

    std::filesystem::remove_all(root);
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

    std::filesystem::remove_all(root);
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

    auto verifier = std::make_shared<relayup::TestSignatureVerifier>();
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

    std::filesystem::remove_all(root);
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

    std::filesystem::remove_all(root);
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
        test_lock();
        test_apply_commit();
        test_apply_rollback();
        test_manager_state_machine();
        test_archive_extraction();
        test_manager_archive_journal();
        test_http_provider();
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
