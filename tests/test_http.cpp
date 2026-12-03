#include "test_support.h"
#include "fake_http.h"

#include "http_security.h"

#include <map>

namespace relayup_tests {

namespace {

bool run_tool(const std::filesystem::path &exe, const std::vector<std::string> &args)
{
    auto spawned = relayup::spawn_detached(exe, args);
    if (!spawned)
        return false;
    return relayup::wait_for_exit(spawned.value(), std::chrono::seconds(30)).ok();
}

std::vector<unsigned char> decode_hex(const std::string &hex)
{
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        const int high = digit(hex[i]);
        const int low = digit(hex[i + 1]);
        if (high < 0 || low < 0)
            return {};
        out.push_back(static_cast<unsigned char>((high << 4) | low));
    }
    return out;
}

void clear_proxy_environment()
{
    for (const char *name : {"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
                             "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"})
        clear_test_env(name);
}

} // namespace

void test_http_provider()
{
    const auto root = make_temp("http-provider");
    const std::string body = "0123456789";
    const std::string artifact_hash = relayup::sha256_hex(body);
    const std::string manifest_url = "https://example.com/manifest.json";
    const std::string artifact_url = "https://example.com/pkg.bin";
    const auto feed_key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"pkg.bin","size":10,"sha256":")" +
        artifact_hash +
        R"(","signature":"test-signature"}})";
    // v3：HTTP 清单响应体就是统一信封（签名内联，不再有 signature_url 资源）。
    const std::string manifest = make_sealed_manifest(manifest_payload, feed_key);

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
        const std::string archive_manifest_payload =
            R"({"version":"1.1.0","build":2,"artifact":{)"
            R"("url":"pkg.zip","size":)" + std::to_string(archive_size) +
            R"(,"sha256":")" + archive_hash.value() +
            R"(","signature":"test-signature","archive":true,"expanded_size":)" +
            std::to_string(archived.size()) + "}}";
        const std::string archive_manifest =
            make_sealed_manifest(archive_manifest_payload, feed_key);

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

    // v3 统一信封：签名内联在响应体里，覆盖 payload 原始字节；不再有 signature_url。
    {
        const std::string inline_payload =
            R"({"version":"1.2.0","build":3,"artifact":{)"
            R"("url":"pkg.bin","size":10,"sha256":")" + artifact_hash +
            R"(","signature":"ignored"}})";
        const std::string inline_envelope =
            make_sealed_manifest(inline_payload, feed_key, "k-inline");
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{inline_envelope, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};

        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-envelope";
        options.extra_headers = {{"Authorization", "Bearer test-token"},
                                 {"X-Client", "relayup"}};
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        CHECK(bundle.ok() && bundle.value().raw == inline_payload);
        CHECK(bundle.ok() && bundle.value().info.key_id == "k-inline");
        relayup::Ed25519Verifier verifier(feed_key.public_key, "k-inline");
        CHECK(bundle.ok() &&
              verifier.verify_with_key_id(bundle.value().info.key_id, bundle.value().raw,
                                          bundle.value().info.signature)
                  .ok());
        if (bundle.ok()) {
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-envelope", {}, {});
            CHECK(staged.ok());
        }

        bool saw_signature_request = false;
        bool saw_artifact_request = false;
        for (const auto &request : raw->requests) {
            // 附加头必须出现在清单、产物两类请求里。
            CHECK(request_header(request, "Authorization") == "Bearer test-token");
            CHECK(request_header(request, "X-Client") == "relayup");
            if (request.url == "https://example.com/manifest.sig")
                saw_signature_request = true;
            if (request.url == artifact_url)
                saw_artifact_request = true;
        }
        // 统一信封下不存在独立的签名请求。
        CHECK(!saw_signature_request);
        CHECK(saw_artifact_request);
        CHECK(raw->requests.size() >= 2);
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

    // 清单响应体超过上限：必须在解析/验签前拒绝
    {
        auto fake = make_fake();
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-large-manifest";
        options.max_manifest_bytes = 16;
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok());
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::InvalidManifest);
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

    const auto feed_key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"pkg.bin","size":10,"sha256":")" +
        artifact_hash + R"(","signature":"test-signature","mirrors":[")" + mirror_url +
        R"("]}})";
    const std::string manifest = make_sealed_manifest(manifest_payload, feed_key);

    // 清单 payload 解析：mirrors 与 urls 都按顺序进入 Artifact::mirrors。
    {
        auto parsed = relayup::parse_manifest(manifest_payload);
        CHECK(parsed.ok());
        CHECK(parsed.ok() && parsed.value().info.artifact.mirrors.size() == 1);
        CHECK(parsed.ok() && parsed.value().info.artifact.mirrors[0] == mirror_url);

        auto parsed_urls = relayup::parse_manifest(
            R"({"version":"1.1.0","build":2,"artifact":{)"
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
        const std::string backup_manifest_payload =
            R"({"version":"1.2.0","build":3,"artifact":{)"
            R"("url":"payload.bin","size":10,"sha256":")" +
            artifact_hash + R"(","signature":"test-signature"}})";
        const std::string backup_manifest =
            make_sealed_manifest(backup_manifest_payload, feed_key);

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

    // 传输层把「短于 Content-Length 的响应」当成功返回：每轮虽有字节推进，
    // 也必须计一次失败并退避，不能无退避地反复请求直到 10 万次上限。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-short-body";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(20);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            // 清单下载成功后再让产物响应变成短包，避免影响清单解析；
            // 去掉镜像，专注验证主地址短包时的失败与退避。
            raw->chunk_size = 4;
            raw->short_body_bytes = 1;
            auto artifact = bundle.value().info.artifact;
            artifact.mirrors.clear();
            const auto started = std::chrono::steady_clock::now();
            auto staged = provider.stage_artifact(artifact, root / "stage-short-body", {}, {});
            const auto elapsed = std::chrono::steady_clock::now() - started;
            CHECK(!staged.ok());
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::Network);

            std::size_t artifact_requests = 0;
            for (const auto &request : raw->requests) {
                if (request.url == artifact_url)
                    ++artifact_requests;
            }
            CHECK(artifact_requests == 3);
            // 20ms + 40ms 两次退避；无退避时总耗时会明显低于该下界。
            CHECK(elapsed >= std::chrono::milliseconds(55));
        }
    }

    // 重试分类只看传输层写入的 Error::retryable：
    // 证书错误不可重试，瞬时网络错误与可重试状态码按 max_attempts 重试。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->failure_mode = FakeHttpTransport::FailureMode::Certificate;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-cert-error";
        options.max_attempts = 4;
        options.retry_delay = std::chrono::milliseconds(300);
        relayup::HttpProvider provider(options, std::move(fake));

        const auto started = std::chrono::steady_clock::now();
        auto bundle = provider.fetch_manifest({});
        const auto elapsed = std::chrono::steady_clock::now() - started;
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Security);
        CHECK(!bundle.ok() && !bundle.error().retryable);
        // 证书错误是确定性失败：只发一次请求，不发生退避等待。
        CHECK(raw->requests.size() == 1);
        CHECK(elapsed < std::chrono::milliseconds(250));
    }

    // 产物下载路径同样按 Security 处理：同一 URL 只发一次请求，不进入退避循环。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-stage-cert-error";
        options.max_attempts = 4;
        options.retry_delay = std::chrono::milliseconds(300);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            raw->failure_mode = FakeHttpTransport::FailureMode::Certificate;
            auto artifact = bundle.value().info.artifact;
            artifact.mirrors.clear();
            const auto started = std::chrono::steady_clock::now();
            auto staged = provider.stage_artifact(artifact, root / "stage-cert-error", {}, {});
            const auto elapsed = std::chrono::steady_clock::now() - started;
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::Security);
            std::size_t artifact_requests = 0;
            for (const auto &request : raw->requests) {
                if (request.url == artifact_url)
                    ++artifact_requests;
            }
            CHECK(artifact_requests == 1);
            CHECK(elapsed < std::chrono::milliseconds(250));
        }
    }

    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->failure_mode = FakeHttpTransport::FailureMode::TransientNetwork;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-transient-error";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Network);
        CHECK(raw->requests.size() == 3);
    }

    // 瞬时网络错误仍走原有的 4 次 / 指数退避（1ms、2ms、4ms 缩放）。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->failure_mode = FakeHttpTransport::FailureMode::TransientNetwork;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-transient-4";
        options.max_attempts = 4;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        const auto started = std::chrono::steady_clock::now();
        auto bundle = provider.fetch_manifest({});
        const auto elapsed = std::chrono::steady_clock::now() - started;
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Network);
        CHECK(raw->requests.size() == 4);
        CHECK(elapsed >= std::chrono::milliseconds(6));
    }

    // 恰好用到最后一次尝试时成功，不应被误判为「重试次数耗尽」。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->transient_failures = 2;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-last-attempt-success";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        CHECK(raw->requests.size() == 3);
    }

    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->forced_status = 429;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-status-429";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::HttpStatus);
        CHECK(raw->requests.size() == 3);
    }

    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->forced_status = 503;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-status-503";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::HttpStatus);
        CHECK(raw->requests.size() == 3);
    }

    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->forced_status = 404;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-status-404";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::HttpStatus);
        CHECK(raw->requests.size() == 1);
    }

    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-cancelled";
        relayup::HttpProvider provider(options, std::move(fake));
        std::stop_source source;
        source.request_stop();

        auto bundle = provider.fetch_manifest(source.get_token());
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Cancelled);
        CHECK(raw->requests.empty());
    }

    // 产物下载同样只按 retryable 判定：证书错误不重试，但会按序走完有限镜像列表。
    {
        const std::string mirror2_url = "https://mirror2.example.com/pkg.bin";
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        fake->resources[mirror_url] = FakeHttpTransport::Resource{body};
        fake->resources[mirror2_url] = FakeHttpTransport::Resource{body};
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-download-cert";
        options.max_attempts = 3;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            raw->failure_mode = FakeHttpTransport::FailureMode::Certificate;
            auto artifact = bundle.value().info.artifact;
            artifact.mirrors.push_back(mirror2_url);
            auto staged = provider.stage_artifact(artifact, root / "stage-download-cert", {}, {});
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::Security);

            std::size_t artifact_requests = 0;
            std::size_t mirror_requests = 0;
            std::size_t mirror2_requests = 0;
            for (const auto &request : raw->requests) {
                if (request.url == artifact_url)
                    ++artifact_requests;
                if (request.url == mirror_url)
                    ++mirror_requests;
                if (request.url == mirror2_url)
                    ++mirror2_requests;
            }
            CHECK(artifact_requests == 1);
            CHECK(mirror_requests == 1);
            CHECK(mirror2_requests == 1);
        }
    }

    // 非法 pin 配置：构造后立即失败，不发起任何请求，不静默退回系统证书校验。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-invalid-pin";
        options.spki_pins = {"not-a-valid-pin"};
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Unsupported);
        CHECK(raw->requests.empty());
    }

    // pin 不匹配：独立错误码、不可重试，并且不再尝试备用清单地址（不静默降级）。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources["https://backup.example.com/manifest.json"] =
            FakeHttpTransport::Resource{manifest, "\"m2\"", "date", false};
        fake->failure_mode = FakeHttpTransport::FailureMode::PinMismatch;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.manifest_urls = {"https://backup.example.com/manifest.json"};
        options.cache_root = root / "cache-pin-manifest";
        options.max_attempts = 4;
        options.retry_delay = std::chrono::milliseconds(200);
        relayup::HttpProvider provider(options, std::move(fake));

        const auto started = std::chrono::steady_clock::now();
        auto bundle = provider.fetch_manifest({});
        const auto elapsed = std::chrono::steady_clock::now() - started;
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::PinMismatch);
        CHECK(!bundle.ok() && !bundle.error().retryable);
        CHECK(raw->requests.size() == 1);
        CHECK(elapsed < std::chrono::milliseconds(150));
    }

    // 产物下载的 pin 不匹配同样不换镜像，直接把安全错误交给调用方。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources[artifact_url] = FakeHttpTransport::Resource{body};
        fake->resources[mirror_url] = FakeHttpTransport::Resource{body};
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.cache_root = root / "cache-pin-artifact";
        options.max_attempts = 4;
        options.retry_delay = std::chrono::milliseconds(200);
        relayup::HttpProvider provider(options, std::move(fake));

        auto bundle = provider.fetch_manifest({});
        CHECK(bundle.ok());
        if (bundle.ok()) {
            raw->failure_mode = FakeHttpTransport::FailureMode::PinMismatch;
            const auto started = std::chrono::steady_clock::now();
            auto staged = provider.stage_artifact(bundle.value().info.artifact,
                                                  root / "stage-pin-artifact", {}, {});
            const auto elapsed = std::chrono::steady_clock::now() - started;
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::PinMismatch);
            std::size_t artifact_requests = 0;
            std::size_t mirror_requests = 0;
            for (const auto &request : raw->requests) {
                if (request.url == artifact_url)
                    ++artifact_requests;
                if (request.url == mirror_url)
                    ++mirror_requests;
            }
            CHECK(artifact_requests == 1);
            CHECK(mirror_requests == 0);
            CHECK(elapsed < std::chrono::milliseconds(150));
        }
    }

    // 代理要求认证（407）：独立错误码、不重试、不尝试备用清单地址。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest, "\"m\"", "date", false};
        fake->resources["https://backup.example.com/manifest.json"] =
            FakeHttpTransport::Resource{manifest, "\"m2\"", "date", false};
        fake->forced_status = 407;
        relayup::HttpProviderOptions options;
        options.manifest_url = manifest_url;
        options.manifest_urls = {"https://backup.example.com/manifest.json"};
        options.cache_root = root / "cache-proxy-407";
        options.max_attempts = 4;
        options.retry_delay = std::chrono::milliseconds(200);
        relayup::HttpProvider provider(options, std::move(fake));

        const auto started = std::chrono::steady_clock::now();
        auto bundle = provider.fetch_manifest({});
        const auto elapsed = std::chrono::steady_clock::now() - started;
        CHECK(!bundle.ok() &&
              bundle.error().code == relayup::ErrorCode::ProxyAuthRequired);
        CHECK(!bundle.ok() && !bundle.error().retryable);
        CHECK(raw->requests.size() == 1);
        CHECK(elapsed < std::chrono::milliseconds(150));
    }

    remove_tree(root);
}

// 代理解析：显式字段、环境变量、NO_PROXY 与系统代理回退。
void test_proxy_config()
{
    using relayup::ErrorCode;
    using relayup::ProxyConfig;
    using relayup::http_detail::ProxyKind;
    using relayup::http_detail::no_proxy_matches;
    using relayup::http_detail::resolve_proxy_route;

    std::map<std::string, std::string> saved;
    for (const char *name : {"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
                             "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"}) {
        const char *value = std::getenv(name);
        if (value)
            saved[name] = value;
    }
    clear_proxy_environment();

    // Explicit：http/https 按目标 scheme 选择，未配置时直连。
    {
        ProxyConfig config;
        config.mode = ProxyConfig::Mode::Explicit;
        config.http_proxy = "http://proxy.local:8080";
        config.https_proxy = "http://secure-proxy.local:8443";

        auto http = resolve_proxy_route(config, "http://example.com/manifest.json");
        CHECK(http.ok());
        CHECK(http.ok() && http.value().kind == ProxyKind::Explicit);
        CHECK(http.ok() && http.value().host == "proxy.local");
        CHECK(http.ok() && http.value().port == 8080);
        CHECK(http.ok() && http.value().authority == "proxy.local:8080");
        CHECK(http.ok() && http.value().url == "http://proxy.local:8080");

        auto https = resolve_proxy_route(config, "https://example.com/manifest.json");
        CHECK(https.ok());
        CHECK(https.ok() && https.value().host == "secure-proxy.local");
        CHECK(https.ok() && https.value().port == 8443);

        ProxyConfig only_https;
        only_https.mode = ProxyConfig::Mode::Explicit;
        only_https.https_proxy = "http://secure-proxy.local:8443";
        auto direct = resolve_proxy_route(only_https, "http://example.com/x");
        CHECK(direct.ok() && direct.value().kind == ProxyKind::Direct);
    }

    // Direct 强制直连，即使配置了代理。
    {
        ProxyConfig config;
        config.mode = ProxyConfig::Mode::Direct;
        config.http_proxy = "http://proxy.local:8080";
        auto route = resolve_proxy_route(config, "http://example.com/x");
        CHECK(route.ok() && route.value().kind == ProxyKind::Direct);
    }

    // 凭据从 URL 中解析并做百分号解码；url 字段不包含凭据。
    {
        ProxyConfig config;
        config.mode = ProxyConfig::Mode::Explicit;
        config.http_proxy = "http://user%40name:p%3Ass@proxy.local:3128";
        auto route = resolve_proxy_route(config, "http://example.com/x");
        CHECK(route.ok());
        CHECK(route.ok() && route.value().username == "user@name");
        CHECK(route.ok() && route.value().password == "p:ss");
        CHECK(route.ok() && route.value().url == "http://proxy.local:3128");
    }

    // NO_PROXY：精确主机、后缀、端口、通配符与 IPv4/IPv6 字面量。
    CHECK(no_proxy_matches("example.com", "example.com", 443));
    CHECK(no_proxy_matches("example.com", "api.example.com", 443));
    CHECK(!no_proxy_matches("example.com", "notexample.com", 443));
    CHECK(no_proxy_matches(".example.com", "api.example.com", 443));
    CHECK(no_proxy_matches("*.example.com", "api.example.com", 443));
    CHECK(no_proxy_matches("example.com:8443", "example.com", 8443));
    CHECK(!no_proxy_matches("example.com:8443", "example.com", 443));
    CHECK(no_proxy_matches("*", "anything.example", 443));
    CHECK(no_proxy_matches("127.0.0.1,localhost", "localhost", 80));
    CHECK(no_proxy_matches("[::1]:8443", "::1", 8443));

    {
        ProxyConfig config;
        config.mode = ProxyConfig::Mode::Explicit;
        config.http_proxy = "http://proxy.local:8080";
        config.no_proxy = "example.com";
        auto route = resolve_proxy_route(config, "http://api.example.com/x");
        CHECK(route.ok() && route.value().kind == ProxyKind::Direct);
    }

    // Auto：显式字段 > 环境变量；小写优先；HTTPS 走 HTTPS_PROXY/ALL_PROXY。
    set_test_env("HTTP_PROXY", "http://env-proxy:8888");
    set_test_env("NO_PROXY", "127.0.0.1");
    {
        ProxyConfig config;
        auto route = resolve_proxy_route(config, "http://example.com/x");
        CHECK(route.ok() && route.value().kind == ProxyKind::Explicit);
        CHECK(route.ok() && route.value().host == "env-proxy");

        auto local = resolve_proxy_route(config, "http://127.0.0.1/x");
        CHECK(local.ok() && local.value().kind == ProxyKind::Direct);
    }
    set_test_env("http_proxy", "http://lower:9999");
    {
        auto route = resolve_proxy_route(ProxyConfig{}, "http://example.com/x");
        CHECK(route.ok() && route.value().host == "lower");
    }
    clear_test_env("HTTPS_PROXY");
    clear_test_env("https_proxy");
    set_test_env("ALL_PROXY", "http://all:7777");
    {
        auto route = resolve_proxy_route(ProxyConfig{}, "https://example.com/x");
        CHECK(route.ok() && route.value().host == "all");
    }

    // Auto 且没有显式/环境代理：默认回退系统代理；关闭后直连。
    clear_proxy_environment();
    {
        auto route = resolve_proxy_route(ProxyConfig{}, "https://example.com/x");
        CHECK(route.ok() && route.value().kind == ProxyKind::System);

        ProxyConfig direct;
        direct.use_system_proxy = false;
        auto direct_route = resolve_proxy_route(direct, "https://example.com/x");
        CHECK(direct_route.ok() && direct_route.value().kind == ProxyKind::Direct);
    }

    // 非法代理配置必须显式失败，不能静默直连。
    {
        ProxyConfig config;
        config.mode = ProxyConfig::Mode::Explicit;
        config.http_proxy = "socks5://proxy.local:1080";
        auto route = resolve_proxy_route(config, "http://example.com/x");
        CHECK(!route.ok() && route.error().code == ErrorCode::Unsupported);
    }

    for (const auto &[name, value] : saved)
        set_test_env(name.c_str(), value);
    for (const char *name : {"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
                             "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"}) {
        if (saved.find(name) == saved.end())
            clear_test_env(name);
    }
}

// SPKI pin：用 openssl 独立提取 SPKI 作为基准，验证解析、哈希与多 pin 语义。
void test_spki_pinning()
{
    const auto openssl = find_on_path("openssl");
    if (openssl.empty()) {
        std::cout << "skip spki test: openssl not found\n";
        return;
    }

    const auto root = make_temp("spki-pinning");
    const auto certificate = root / "cert.pem";
    const auto key = root / "key.pem";
    if (!generate_self_signed_certificate(openssl, certificate, key)) {
        remove_tree(root);
        return;
    }

    const auto certificate_der = root / "cert.der";
    const auto public_pem = root / "pub.pem";
    const auto spki_der = root / "spki.der";
    if (!run_tool(openssl, {"x509", "-in", certificate.string(), "-outform", "DER",
                            "-out", certificate_der.string()}) ||
        !run_tool(openssl, {"x509", "-in", certificate.string(), "-pubkey", "-noout",
                            "-out", public_pem.string()}) ||
        !run_tool(openssl, {"pkey", "-pubin", "-in", public_pem.string(), "-outform",
                            "DER", "-out", spki_der.string()})) {
        remove_tree(root);
        return;
    }

    const std::string cert_bytes = read_text(certificate_der);
    const std::string spki_bytes = read_text(spki_der);
    auto extracted = relayup::http_detail::extract_spki_der(cert_bytes);
    CHECK(extracted.ok());
    CHECK(extracted.ok() && extracted.value() == spki_bytes);

    auto pin = relayup::http_detail::certificate_spki_pin(cert_bytes);
    CHECK(pin.ok());

    const std::string digest_hex = relayup::sha256_hex(spki_bytes);
    const auto digest = decode_hex(digest_hex);
    CHECK(digest.size() == 32);
    auto expected = relayup::base64_encode(std::string_view(
        reinterpret_cast<const char *>(digest.data()), digest.size()));
    CHECK(expected.ok());
    CHECK(pin.ok() && expected.ok() && pin.value() == expected.value());

    CHECK(pin.ok() &&
          relayup::http_detail::verify_spki_pins(cert_bytes, {pin.value()}).ok());
    // 多 pin：轮换期旧 pin 失效、新 pin 命中仍然通过。
    CHECK(pin.ok() && relayup::http_detail::verify_spki_pins(
                          cert_bytes, {std::string(43, 'A'), pin.value()}).ok());
    // 64 位 hex 形式等价于 base64；curl 风格的 sha256// 前缀也可直接使用。
    CHECK(relayup::http_detail::verify_spki_pins(cert_bytes, {digest_hex}).ok());
    CHECK(pin.ok() && relayup::http_detail::verify_spki_pins(
                          cert_bytes, {"sha256//" + pin.value()}).ok());

    auto mismatch =
        relayup::http_detail::verify_spki_pins(cert_bytes, {std::string(43, 'A')});
    CHECK(!mismatch.ok() && mismatch.error().code == relayup::ErrorCode::PinMismatch);

    auto invalid =
        relayup::http_detail::verify_spki_pins(cert_bytes, {"not-a-valid-pin"});
    CHECK(!invalid.ok() && invalid.error().code == relayup::ErrorCode::Unsupported);

    remove_tree(root);
}

// HTTPS 增量：命中时只拉增量文件；增量校验失败时回退完整产物。
void test_http_delta_support()
{
    const auto root = make_temp("http-delta");
    const auto install = root / "install";
    write_text(install / "app.txt", "old");
    write_text(install / "keep.txt", "keep");
    write_text(install / "gone.txt", "gone");

    const auto target = root / "target";
    write_text(target / "app.txt", "new");
    write_text(target / "keep.txt", "keep");
    write_text(target / "added.txt", "added");
    auto target_hash = relayup::sha256_tree(target);
    CHECK(target_hash.ok());

    const auto archive = root / "payload.zip";
    CHECK(make_zip_entries(archive,
                           {{"app.txt", "new", "", '0'},
                            {"keep.txt", "keep", "", '0'},
                            {"added.txt", "added", "", '0'}}));
    auto archive_hash = relayup::sha256_file(archive);
    CHECK(archive_hash.ok());
    const std::string archive_bytes = read_text(archive);
    const std::uint64_t archive_size = archive_bytes.size();
    const std::uint64_t expanded_size = 3 + 4 + 5;

    const std::string manifest_url = "https://example.com/manifest.json";
    const std::string delta_app_url = "https://example.com/delta/app.txt";
    const std::string delta_added_url = "https://example.com/delta/added.txt";
    const std::string payload_url = "https://example.com/payload.zip";
    const std::string app_hash = relayup::sha256_hex("new");
    const std::string added_hash = relayup::sha256_hex("added");

    const auto feed_key = make_feed_key();
    auto manifest_json = [&](const std::string &delta_app_sha) {
        const std::string payload =
            R"({"version":"1.3.0","build":3,"artifact":{)"
            R"("url":"payload.zip","size":)" +
            std::to_string(archive_size) + R"(,"sha256":")" + archive_hash.value() +
            R"(","signature":"test-signature","archive":true,"expanded_size":)" +
            std::to_string(expanded_size) + R"(,"tree_sha256":")" + target_hash.value() +
            R"(","delta":{"base_build":2,"files":[)"
            R"({"path":"app.txt","url":"delta/app.txt","size":3,"sha256":")" +
            delta_app_sha + R"("},)"
            R"({"path":"added.txt","url":"delta/added.txt","size":5,"sha256":")" +
            added_hash + R"("}],"deletes":["gone.txt"]}}})";
        return make_sealed_manifest(payload, feed_key);
    };

    auto make_options = [&](const std::string &name) {
        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = root / name;
        options.install_root = install;
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        return options;
    };

    // 1. 增量命中：只请求两个增量文件，不请求完整产物。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] =
            FakeHttpTransport::Resource{manifest_json(app_hash), "\"m\"", "date", false};
        fake->resources[delta_app_url] = FakeHttpTransport::Resource{"new"};
        fake->resources[delta_added_url] = FakeHttpTransport::Resource{"added"};
        fake->resources[payload_url] = FakeHttpTransport::Resource{archive_bytes};

        relayup::HttpProviderOptions http_options;
        http_options.manifest_url = manifest_url;
        http_options.cache_root = root / "cache-http-delta";
        http_options.max_attempts = 1;
        http_options.retry_delay = std::chrono::milliseconds(1);

        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-http-delta"),
            std::make_unique<relayup::HttpProvider>(http_options, std::move(fake)),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.2.0", 2);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            if (staged.ok()) {
                CHECK(read_text(staged.value().payload / "app.txt") == "new");
                CHECK(read_text(staged.value().payload / "added.txt") == "added");
                CHECK(read_text(staged.value().payload / "keep.txt") == "keep");
                CHECK(!std::filesystem::exists(staged.value().payload / "gone.txt"));
                CHECK(staged.value().journal.artifact_sha256 == target_hash.value());
            }
        }

        bool saw_full = false;
        bool saw_delta = false;
        for (const auto &request : raw->requests) {
            if (request.url == payload_url)
                saw_full = true;
            if (request.url == delta_app_url)
                saw_delta = true;
        }
        CHECK(saw_delta);
        CHECK(!saw_full);
    }

    // 2. 增量文件校验失败：回退完整产物并成功。
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[manifest_url] = FakeHttpTransport::Resource{
            manifest_json(std::string(64, '0')), "\"m2\"", "date", false};
        fake->resources[delta_app_url] = FakeHttpTransport::Resource{"new"};
        fake->resources[delta_added_url] = FakeHttpTransport::Resource{"added"};
        fake->resources[payload_url] = FakeHttpTransport::Resource{archive_bytes};

        relayup::HttpProviderOptions http_options;
        http_options.manifest_url = manifest_url;
        http_options.cache_root = root / "cache-http-fallback";
        http_options.max_attempts = 1;
        http_options.retry_delay = std::chrono::milliseconds(1);

        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-http-fallback"),
            std::make_unique<relayup::HttpProvider>(http_options, std::move(fake)),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.2.0", 2);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            if (staged.ok()) {
                CHECK(read_text(staged.value().payload / "app.txt") == "new");
                CHECK(read_text(staged.value().payload / "added.txt") == "added");
                CHECK(!std::filesystem::exists(staged.value().payload / "gone.txt"));
                CHECK(staged.value().journal.artifact_sha256 == target_hash.value());
            }
        }

        bool saw_full = false;
        bool saw_delta = false;
        for (const auto &request : raw->requests) {
            if (request.url == payload_url)
                saw_full = true;
            if (request.url == delta_app_url)
                saw_delta = true;
        }
        CHECK(saw_delta);
        CHECK(saw_full);
    }

    remove_tree(root);
}

} // namespace relayup_tests
