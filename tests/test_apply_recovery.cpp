#include "test_support.h"
#include "fake_http.h"

namespace relayup_tests {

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


void test_manager_single_file_stage()
{
    const auto root = make_temp("single-file-stage");
    const auto feed = root / "feed";
    const auto install = root / "install";
    const std::string content = "single-binary-payload";
    write_text(feed / "app.bin", content);
    std::filesystem::create_directories(install);
    write_text(install / "app", "old");

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature","artifact":{)"
        R"("url":"app.bin","size":)" + std::to_string(content.size()) +
        R"(,"sha256":")" + relayup::sha256_hex(content) +
        R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", manifest);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = "app";

    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   std::make_shared<TestSignatureVerifier>());
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    if (!checked.ok()) {
        remove_tree(root);
        return;
    }

    auto staged = manager.download_and_stage(checked.value().info);
    CHECK(staged.ok());
    if (staged.ok()) {
        CHECK(std::filesystem::is_regular_file(staged.value().payload));
        CHECK(read_text(staged.value().payload) == content);
        CHECK(staged.value().journal.install_mode == "file");
        CHECK(staged.value().journal.payload_file == "app.bin");
        CHECK(staged.value().journal.artifact_sha256 == relayup::sha256_hex(content));
        CHECK(staged.value().journal.artifact_size == content.size());
    }
    remove_tree(root);
}

#if !defined(_WIN32)
void test_apply_single_file_commit()
{
    const auto root = make_temp("apply-single-file");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto health = root / "health";
    const std::string old_content = "#!/bin/sh\nexit 0\n";
    write_text(install / "app", old_content);
    std::error_code ec;
    std::filesystem::permissions(install / "app", std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::add, ec);
    CHECK(!ec);

    const std::string new_content = "#!/bin/sh\ntouch '" + health.string() + "'\n";
    write_text(staging / "app.new", new_content);
    auto hash = relayup::sha256_file(staging / "app.new");
    CHECK(hash.ok());
    if (!hash.ok()) {
        remove_tree(root);
        return;
    }

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup-single").string();
    journal.to_version = "1.1.0";
    journal.to_build = 2;
    journal.artifact_sha256 = hash.value();
    journal.artifact_size = new_content.size();
    journal.install_mode = "file";
    journal.payload_file = "app.new";
    journal.relaunch_exe = "app";
    journal.health_file = health.string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());

    relayup::ApplyOptions options;
    options.health_timeout = std::chrono::seconds(10);
    options.poll_interval = std::chrono::milliseconds(20);
    auto applied = relayup::apply_journal(journal, journal_path, options);
    CHECK(applied.ok());
    CHECK(read_text(install / "app") == new_content);
    CHECK(std::filesystem::exists(health));
    CHECK(std::filesystem::exists(root / "backup-single"));
    CHECK(read_text(root / "backup-single") == old_content);

    std::error_code status_ec;
    const auto status = std::filesystem::status(install / "app", status_ec);
    CHECK(!status_ec &&
          (status.permissions() & std::filesystem::perms::owner_exec) !=
              std::filesystem::perms::none);

    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok() && reread.value().state == "committed");
    remove_tree(root);
}

void test_apply_single_file_rollback()
{
    const auto root = make_temp("apply-single-file-rollback");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto old_marker = root / "old-ran";
    const auto health = root / "health";
    const std::string old_content = "#!/bin/sh\ntouch '" + old_marker.string() + "'\n";
    write_text(install / "app", old_content);
    std::error_code ec;
    std::filesystem::permissions(install / "app", std::filesystem::perms::owner_all,
                                 std::filesystem::perm_options::add, ec);
    CHECK(!ec);

    const std::string new_content = "#!/bin/sh\nexit 0\n";
    write_text(staging / "app.new", new_content);
    auto hash = relayup::sha256_file(staging / "app.new");
    CHECK(hash.ok());
    if (!hash.ok()) {
        remove_tree(root);
        return;
    }

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup-single").string();
    journal.to_version = "1.1.0";
    journal.to_build = 2;
    journal.artifact_sha256 = hash.value();
    journal.artifact_size = new_content.size();
    journal.install_mode = "file";
    journal.payload_file = "app.new";
    journal.relaunch_exe = "app";
    journal.health_file = health.string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());

    relayup::ApplyOptions options;
    options.health_timeout = std::chrono::milliseconds(300);
    options.poll_interval = std::chrono::milliseconds(20);
    auto applied = relayup::apply_journal(journal, journal_path, options);
    CHECK(!applied.ok());
    CHECK(!applied.ok() && applied.error().code == relayup::ErrorCode::Internal);
    CHECK(read_text(install / "app") == old_content);
    // 回滚后重启旧版本是异步的，等它写出标记。
    for (int attempt = 0; attempt < 100 && !std::filesystem::exists(old_marker); ++attempt)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(std::filesystem::exists(old_marker));
    CHECK(std::filesystem::exists(root / "backup-single"));
    CHECK(read_text(root / "backup-single") == old_content);

    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok() && reread.value().state == "rolled_back");
    remove_tree(root);
}
#endif

} // namespace relayup_tests
