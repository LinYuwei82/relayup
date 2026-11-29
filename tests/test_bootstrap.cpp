#include "test_support.h"

#include "relayup/bootstrap.h"

#include <cstdlib>

#ifndef RELAYUP_FAKE_WORKER
#define RELAYUP_FAKE_WORKER ""
#endif

namespace relayup_tests {
namespace {

std::filesystem::path fake_worker_path()
{
    return std::filesystem::path(RELAYUP_FAKE_WORKER);
}

void set_fake_mode(const char *mode)
{
#ifdef _WIN32
    _putenv_s("RELAYUP_FAKE_MODE", mode);
#else
    setenv("RELAYUP_FAKE_MODE", mode, 1);
#endif
}

void clear_fake_mode()
{
#ifdef _WIN32
    _putenv_s("RELAYUP_FAKE_MODE", "");
#else
    unsetenv("RELAYUP_FAKE_MODE");
#endif
}

struct Fixture {
    std::filesystem::path root;
    std::filesystem::path work;
    std::filesystem::path install;
    std::filesystem::path staging;
    std::filesystem::path payload;
    std::filesystem::path journal_path;
};

Fixture make_fixture(const std::string &name)
{
    Fixture fixture;
    fixture.root = make_temp("bootstrap-" + name);
    fixture.work = fixture.root / "work";
    fixture.install = fixture.root / "install";
    fixture.staging = fixture.work / "stage-2.0.0";
    fixture.payload = fixture.staging / "payload";

    std::filesystem::create_directories(fixture.install);
    write_text(fixture.install / "old.txt", "old");
    std::filesystem::create_directories(fixture.payload);
    write_text(fixture.payload / "new.txt", "new");

    auto digest = relayup::sha256_tree(fixture.payload);
    CHECK(digest.ok());

    relayup::Journal journal;
    journal.product = "bootstrap-test";
    journal.install_root = fixture.install.string();
    journal.staging_root = fixture.staging.string();
    journal.backup_root = (fixture.root / "install.backup-test").string();
    journal.to_version = "2.0.0";
    journal.to_build = 2;
    journal.artifact_sha256 = digest.ok() ? digest.value() : "";
    journal.relaunch_exe = fake_worker_path().string();
    journal.health_file = "";
    journal.state = "prepared";

    fixture.journal_path = fixture.work / "journal-2.0.0.json";
    auto written = relayup::write_journal(journal, fixture.journal_path);
    CHECK(written.ok());
    return fixture;
}

relayup::BootstrapOptions bootstrap_options(const Fixture &fixture,
                                            std::chrono::milliseconds timeout,
                                            int attempts)
{
    relayup::BootstrapOptions options;
    options.work_root = fixture.work;
    options.journal_path = fixture.journal_path;
    options.install_root = fixture.install;
    options.worker_exe = fake_worker_path();
    options.apply_timeout = timeout;
    options.max_attempts = attempts;
    return options;
}

bool committed(const Fixture &fixture)
{
    auto journal = relayup::read_journal(fixture.journal_path);
    return journal.ok() && journal.value().state == "committed";
}

} // namespace

void test_bootstrap_fallback_apply()
{
    if (fake_worker_path().empty()) {
        std::cout << "skip bootstrap test: fake worker path not configured\n";
        return;
    }

    const auto fixture = make_fixture("fallback");
    set_fake_mode("noop");
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{3000}, 1));
    clear_fake_mode();

    CHECK(result.ok());
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    CHECK(!std::filesystem::exists(fixture.install / "old.txt"));
    CHECK(committed(fixture));
    const auto log = read_text(fixture.work / "relayup.log");
    CHECK(log.find("fallback apply_journal") != std::string::npos);
    remove_tree(fixture.root);
}

void test_bootstrap_recovers_after_backup()
{
    if (fake_worker_path().empty()) {
        std::cout << "skip bootstrap test: fake worker path not configured\n";
        return;
    }

    const auto fixture = make_fixture("recover");
    set_fake_mode("crash-after-backup");
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{3000}, 1));
    clear_fake_mode();

    CHECK(result.ok());
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    CHECK(committed(fixture));
    const auto log = read_text(fixture.work / "relayup.log");
    CHECK(log.find("fallback apply_journal") != std::string::npos);
    remove_tree(fixture.root);
}

void test_bootstrap_terminates_hanging_worker()
{
    if (fake_worker_path().empty()) {
        std::cout << "skip bootstrap test: fake worker path not configured\n";
        return;
    }

    const auto fixture = make_fixture("hang");
    set_fake_mode("hang");
    const auto started = std::chrono::steady_clock::now();
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{600}, 1));
    clear_fake_mode();
    const auto elapsed = std::chrono::steady_clock::now() - started;

    CHECK(result.ok());
    CHECK(elapsed < std::chrono::seconds{10});
    CHECK(committed(fixture));
    const auto log = read_text(fixture.work / "relayup.log");
    CHECK(log.find("worker timeout") != std::string::npos);
    remove_tree(fixture.root);
}

void test_bootstrap_recovers_stale_locks()
{
    if (fake_worker_path().empty()) {
        std::cout << "skip bootstrap test: fake worker path not configured\n";
        return;
    }

    const auto fixture = make_fixture("stale-lock");
    const auto apply_lock = fixture.work / "apply.lock";
    const auto supervisor_lock = fixture.work / "supervisor.lock";
    std::filesystem::create_directories(apply_lock);
    std::filesystem::create_directories(supervisor_lock);
    write_text(apply_lock / "pid", "99999999");
    write_text(supervisor_lock / "pid", "99999999");

    set_fake_mode("noop");
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{3000}, 1));
    clear_fake_mode();

    CHECK(result.ok());
    CHECK(committed(fixture));
    // 旧目录锁被清理，替换为可跨进程持有的锁文件；锁文件保留以避免 unlink 竞争。
    CHECK(!std::filesystem::is_directory(apply_lock));
    CHECK(!std::filesystem::is_directory(supervisor_lock));
    CHECK(std::filesystem::is_regular_file(apply_lock));
    CHECK(std::filesystem::is_regular_file(supervisor_lock));
    remove_tree(fixture.root);
}

} // namespace relayup_tests
