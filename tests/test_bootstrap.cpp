#include "test_support.h"
#include "relayup/bootstrap.h"

namespace relayup_tests {
namespace {
relayup::BootstrapOptions bootstrap_options(const ApplyFixture &fixture,
                                            std::chrono::milliseconds timeout, int attempts)
{
    relayup::BootstrapOptions options;
    options.product = fixture.policy.product;
    options.work_root = fixture.work;
    options.journal_path = fixture.journal_path;
    options.payload_path = fixture.payload;
    options.install_root = fixture.install;
#ifdef RELAYUP_FAKE_WORKER
    options.worker_exe = RELAYUP_FAKE_WORKER;
#endif
    options.relaunch_exe = fixture.policy.relaunch_exe;
    options.manifest_public_key = fixture.policy.manifest_public_key;
    options.apply_timeout = timeout;
    options.health_timeout = std::chrono::seconds{5};
    options.max_attempts = attempts;
    return options;
}
bool committed(const ApplyFixture &fixture)
{
    auto journal = relayup::read_journal(fixture.journal_path);
    return journal.ok() && journal.value().state == "committed";
}
}

void test_bootstrap_fallback_apply()
{
    auto fixture = make_apply_fixture("bootstrap-fallback");
    set_test_env("RELAYUP_FAKE_MODE", "noop");
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{4000}, 1));
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(result.ok());
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    CHECK(committed(fixture));
    CHECK(read_text(fixture.work / "relayup.log").find("fallback apply_journal") != std::string::npos);
    remove_tree(fixture.root);
}

void test_bootstrap_recovers_after_backup()
{
    auto fixture = make_apply_fixture("bootstrap-recover");
    const auto transaction = relayup::transaction_root_for(fixture.policy,
                                                           fixture.binding.journal.update_id);
    std::filesystem::create_directories(transaction / "journal");
    std::error_code ec;
    std::filesystem::rename(fixture.install, transaction / "old", ec);
    std::filesystem::rename(fixture.payload, fixture.install, ec);
    fixture.binding.journal.state = "applied";
    CHECK(relayup::write_journal(fixture.binding.journal, fixture.journal_path).ok());
    set_test_env("RELAYUP_FAKE_MODE", "crash");
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{4000}, 1));
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(result.ok());
    CHECK(committed(fixture));
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    remove_tree(fixture.root);
}

void test_bootstrap_terminates_hanging_worker()
{
    auto fixture = make_apply_fixture("bootstrap-hang");
    set_test_env("RELAYUP_FAKE_MODE", "worker-hang");
    const auto started = std::chrono::steady_clock::now();
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{600}, 1));
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(result.ok());
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds{10});
    CHECK(committed(fixture));
    CHECK(read_text(fixture.work / "relayup.log").find("worker timeout") != std::string::npos);
    remove_tree(fixture.root);
}

void test_bootstrap_recovers_stale_locks()
{
    auto fixture = make_apply_fixture("bootstrap-stale-lock");
    const auto apply_lock = fixture.work / "apply.lock";
    const auto supervisor_lock = fixture.work / "supervisor.lock";
    std::filesystem::create_directories(apply_lock);
    std::filesystem::create_directories(supervisor_lock);
    write_text(apply_lock / "pid", "99999999");
    write_text(supervisor_lock / "pid", "99999999");
    set_test_env("RELAYUP_FAKE_MODE", "noop");
    auto result = relayup::run_bootstrap(bootstrap_options(
        fixture, std::chrono::milliseconds{4000}, 1));
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(result.ok());
    CHECK(committed(fixture));
    CHECK(!std::filesystem::is_directory(apply_lock));
    CHECK(!std::filesystem::is_directory(supervisor_lock));
    CHECK(std::filesystem::is_regular_file(apply_lock));
    CHECK(std::filesystem::is_regular_file(supervisor_lock));
    remove_tree(fixture.root);
}

} // namespace relayup_tests
