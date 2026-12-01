#include "test_support.h"
#include "fake_http.h"

namespace relayup_tests {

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
            R"(","signature":"test-signature","archive":true,"expanded_size":)" +
            std::to_string(archived.size()) + "}}";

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

    auto manifest_json = [&](const std::string &delta_app_sha) {
        return R"({"version":"1.3.0","build":3,"signature":"test-signature","artifact":{)"
               R"("url":"payload.zip","size":)" +
               std::to_string(archive_size) + R"(,"sha256":")" + archive_hash.value() +
               R"(","signature":"test-signature","archive":true,"expanded_size":)" +
               std::to_string(expanded_size) + R"(,"tree_sha256":")" + target_hash.value() +
               R"(","delta":{"base_build":2,"files":[)"
               R"({"path":"app.txt","url":"delta/app.txt","size":3,"sha256":")" +
               delta_app_sha + R"("},)"
               R"({"path":"added.txt","url":"delta/added.txt","size":5,"sha256":")" +
               added_hash + R"("}],"deletes":["gone.txt"]}}})";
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
            std::make_shared<TestSignatureVerifier>());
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
            std::make_shared<TestSignatureVerifier>());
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
