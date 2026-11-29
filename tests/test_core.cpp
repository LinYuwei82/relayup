#include "test_support.h"

namespace relayup_tests {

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
    journal.install_mode = "file";
    journal.payload_file = "MyApp.bin";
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
    CHECK(parsed.value().install_mode == "file");
    CHECK(parsed.value().payload_file == "MyApp.bin");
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
    {
        auto again = relayup::ScopedLock::acquire(dir / "apply.lock");
        CHECK(again.ok());
    }
    std::filesystem::remove_all(dir);

    // 等待自身退出应超时（kqueue/pidfd 路径），而不是立即返回。
    CHECK(!relayup::wait_for_exit(relayup::current_pid(), std::chrono::milliseconds{100}).ok());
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


} // namespace relayup_tests
