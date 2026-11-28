#include "relayup/applier.h"
#include "relayup/journal.h"
#include "relayup/lock.h"
#include "relayup/mini_json.h"
#include "relayup/process.h"
#include "relayup/sha256.h"
#include "relayup/update_manager.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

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
    journal.relaunch_exe = "/usr/bin/true";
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
    journal.relaunch_exe = "/usr/bin/true";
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
#ifdef _WIN32
    options.updater_exe = "C:\\Windows\\System32\\cmd.exe";
#else
    options.updater_exe = "/usr/bin/true";
#endif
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

} // namespace

int main()
{
    test_sha256();
    test_json();
    test_journal();
    test_version_compare();
    test_lock();
    test_apply_commit();
    test_apply_rollback();
    test_manager_state_machine();

    if (failures == 0) {
        std::cout << "all updater tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
