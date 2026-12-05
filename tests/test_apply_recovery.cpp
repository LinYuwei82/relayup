#include "test_support.h"

#include "relayup/path_utf8.h"

#include "transaction.h"

#include "fake_http.h"

namespace relayup_tests {

namespace {

// 生产逻辑在业务进程仍存活时把回滚停在 rollback_pending，且不会强杀进程。
// 测试需要等子进程退出后重试恢复入口，不能假设 apply_journal 返回时回滚已完成。
bool settle_rollback(ApplyFixture &fixture, std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        auto journal = relayup::read_journal(fixture.journal_path);
        if (!journal.ok())
            return false;
        const auto &value = journal.value();
        if (value.state == "rolled_back" || value.state == "committed")
            return true;
        if (value.state != "rollback_pending")
            return false;
        if (value.child_pid != 0 &&
            relayup::process_matches(value.child_pid, value.child_start_id)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        relayup::apply_journal(value, fixture.journal_path, fixture.policy);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

} // namespace

void test_resume_after_interruption()
{
    const auto root = make_temp("http-resume-interrupt");
    const std::string body = "0123456789";
    const std::string url = "https://example.com/pkg.bin";
    relayup::Artifact artifact;
    artifact.url = "pkg.bin"; artifact.size = body.size();
    artifact.sha256 = relayup::sha256_hex(body); artifact.signature = "test-signature";
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        fake->resources[url] = FakeHttpTransport::Resource{body};
        fake->chunk_size = 4; fake->fail_after_chunks = 1;
        relayup::HttpProviderOptions options;
        options.manifest_url = "https://example.com/manifest.json";
        options.cache_root = root / "cache"; options.max_attempts = 1;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));
        auto staged = provider.stage_artifact(artifact, root / "stage", {}, {});
        CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::Network);
    }
    std::filesystem::path part;
    for (const auto &entry : std::filesystem::directory_iterator(root / "cache"))
        if (entry.path().extension() == ".part") part = entry.path();
    CHECK(!part.empty());
    if (!part.empty()) CHECK(std::filesystem::file_size(part) == 4);
    {
        auto fake = std::make_unique<FakeHttpTransport>();
        FakeHttpTransport *raw = fake.get();
        fake->resources[url] = FakeHttpTransport::Resource{body}; fake->chunk_size = 4;
        relayup::HttpProviderOptions options;
        options.manifest_url = "https://example.com/manifest.json";
        options.cache_root = root / "cache"; options.max_attempts = 2;
        options.retry_delay = std::chrono::milliseconds(1);
        relayup::HttpProvider provider(options, std::move(fake));
        auto staged = provider.stage_artifact(artifact, root / "stage-resume", {}, {});
        CHECK(staged.ok());
        if (staged.ok()) CHECK(read_text(staged.value()) == body);
        bool resumed = false;
        for (const auto &request : raw->requests)
            if (request_header(request, "Range") == "bytes=4-") resumed = true;
        CHECK(resumed);
    }
    remove_tree(root);
}

void test_self_signed_certificate_rejected()
{
    const auto openssl = find_on_path("openssl");
    if (openssl.empty()) { std::cout << "skip self-signed test: openssl not found\n"; return; }
    const auto root = make_temp("tls-self-signed");
    const auto cert = root / "cert.pem";
    const auto key = root / "key.pem";
    if (!generate_self_signed_certificate(openssl, cert, key)) { remove_tree(root); return; }
    const int port = pick_free_port();
    CHECK(port > 0);
    if (port <= 0) { remove_tree(root); return; }
    auto server = relayup::spawn_detached(openssl,
        {"s_server", "-accept", "127.0.0.1:" + std::to_string(port), "-cert", cert.string(),
         "-key", key.string(), "-www", "-quiet"}, root);
    CHECK(server.ok());
    if (!server.ok()) { remove_tree(root); return; }
    bool ready = false;
    for (int i = 0; i < 100 && !ready; ++i) {
        ready = port_is_open(port);
        if (!ready) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(ready);
    if (ready) {
        relayup::HttpProviderOptions options;
        options.manifest_url = "https://127.0.0.1:" + std::to_string(port) + "/manifest.json";
        options.cache_root = root / "cache"; options.max_attempts = 1;
        options.connect_timeout = std::chrono::seconds(2);
        options.request_timeout = std::chrono::seconds(2);
        // 本地自签证书测试必须直连，避免开发机/CI 上的代理环境变量改变失败路径。
        options.proxy.mode = relayup::ProxyConfig::Mode::Direct;
        relayup::HttpProvider provider(options, nullptr);
        auto bundle = provider.fetch_manifest({});
        CHECK(!bundle.ok() && bundle.error().code == relayup::ErrorCode::Security);
        CHECK(!bundle.ok() && !bundle.error().retryable);
    }
    terminate_process(server.value());
#ifdef _WIN32
    (void)relayup::wait_for_exit(server.value(), std::chrono::milliseconds(3000));
#else
    ::waitpid(static_cast<pid_t>(server.value()), nullptr, 0);
#endif
    remove_tree(root);
}

void test_apply_install_root_guard()
{
    auto fixture = make_apply_fixture("apply-guard");
    auto bad_policy = fixture.policy;
    bad_policy.relaunch_exe = "../outside";
    auto rejected = relayup::apply_journal(fixture.binding.journal, fixture.journal_path, bad_policy);
    CHECK(!rejected.ok());
    CHECK(std::filesystem::exists(fixture.install / "old.txt"));
    CHECK(std::filesystem::exists(fixture.payload / "new.txt"));

    // 即使攻击者向 handoff JSON 注入旧执行路径，v2 也在任何写入前拒绝。
    auto text = relayup::json::parse(read_text(fixture.journal_path));
    CHECK(text.ok());
    text.value().set("install_root", relayup::json::Value::make_string("/tmp/evil"));
    write_text(fixture.root / "tampered.json", relayup::json::dump(text.value()));
    auto tampered = relayup::read_journal(fixture.root / "tampered.json");
    CHECK(!tampered.ok() && tampered.error().code == relayup::ErrorCode::InvalidJournal);
    CHECK(std::filesystem::exists(fixture.install / "old.txt"));

    fixture.policy.enforce_helper_boundary = true;
#ifdef _WIN32
    CHECK(make_test_protected(fixture.root, true));
#endif
    auto guarded = relayup::validate_apply_policy(fixture.policy);
    if (!guarded.ok()) {
        std::cerr << "validate_apply_policy 失败：" << guarded.error().message
                  << "（sys_error=" << guarded.error().sys_error << "）\n";
#ifdef _WIN32
        std::system(("icacls \"" + fixture.root.string() + "\" >> \"" +
                     (std::filesystem::temp_directory_path() / "acl-dump.txt").string() +
                     "\" 2>&1")
                        .c_str());
#endif
    }
    CHECK(guarded.ok());
#ifndef _WIN32
    std::error_code ec;
    std::filesystem::permissions(fixture.root, std::filesystem::perms::group_write,
                                 std::filesystem::perm_options::add, ec);
    CHECK(!ec);
    CHECK(!relayup::validate_apply_policy(fixture.policy).ok());
    std::filesystem::permissions(fixture.root, std::filesystem::perms::group_write,
                                 std::filesystem::perm_options::remove, ec);
    CHECK(relayup::validate_apply_policy(fixture.policy).ok());

    const auto transaction = relayup::transaction_root_for(fixture.policy,
                                                           fixture.binding.journal.update_id);
    std::filesystem::create_directories(fixture.root / "redirected");
    std::filesystem::create_directory_symlink(fixture.root / "redirected", transaction, ec);
    CHECK(!ec);
    if (!ec) {
        auto rejected = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                               fixture.policy);
        CHECK(!rejected.ok());
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
    }
#endif
    remove_tree(fixture.root);
}

// relaunch_exe 承载 UTF-8 字节（仓库约定：std::string 一律 UTF-8，path 才是权威表示）。
// Windows 上按码页建 path 时，中文段在 CP1252 下折叠成 '?'，而 '?' 不是合法文件名字符，
// 于是换入后的执行目标与备份目标都指向另一条名字，重启校验与 exec 落在不存在的路上。
void test_relaunch_exe_utf8()
{
    const auto root = make_temp("relaunch-exe-utf8");
    const std::string relative = "\xe4\xb8\xad\xe6\x96\x87/app.exe"; // 中文/app.exe
    const auto rel = relayup::path_from_utf8(relative);
    relayup::detail::InstallTransaction transaction;
    transaction.policy.product = "demo";
    transaction.policy.install_root = root / "install";
    transaction.policy.relaunch_exe = relative;
    transaction.old_path = root / "transaction" / "old";
    CHECK(relayup::detail::transaction_executable(transaction) ==
          transaction.policy.install_root / rel);
    CHECK(relayup::detail::transaction_backup_executable(transaction) ==
          transaction.old_path / rel);

    // 真实形要在盘上找得到：反向锚是码页形根本落不了盘。
    std::error_code ec;
    std::filesystem::create_directories(transaction.policy.install_root, ec);
    CHECK(!ec);
    std::filesystem::create_directories(
        transaction.policy.install_root / rel.parent_path(), ec);
    CHECK(!ec);
    write_text(transaction.policy.install_root / rel, "exe");
    CHECK(std::filesystem::exists(relayup::detail::transaction_executable(transaction)));
    // 校验侧同源：非 ASCII 的 relaunch_exe 不得因解码差异被判非法。
    const auto validated = relayup::validate_apply_policy(transaction.policy);
    CHECK(validated.ok());
    remove_tree(root);
}

void test_apply_committed_idempotent()
{
    auto fixture = make_apply_fixture("apply-idempotent");
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    CHECK(relayup::apply_journal(fixture.binding.journal, fixture.journal_path, fixture.policy).ok());
    write_text(fixture.install / "marker.txt", "keep");
    remove_tree(fixture.payload);
    auto persisted = relayup::read_journal(fixture.journal_path);
    CHECK(persisted.ok() && persisted.value().state == "committed");
    auto again = relayup::apply_journal(persisted.take(), fixture.journal_path, fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(again.ok());
    CHECK(std::filesystem::exists(fixture.install / "marker.txt"));
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    remove_tree(fixture.root);
}

void prepare_applied(ApplyFixture &fixture, const std::string &state, bool new_in_install)
{
    const auto transaction = relayup::transaction_root_for(fixture.policy,
                                                           fixture.binding.journal.update_id);
    std::filesystem::create_directories(transaction / "journal");
    std::error_code ec;
    if (new_in_install) {
        std::filesystem::rename(fixture.install, transaction / "old", ec);
        CHECK(!ec);
        std::filesystem::rename(fixture.payload, fixture.install, ec);
        CHECK(!ec);
    } else {
        std::filesystem::rename(fixture.install, transaction / "old", ec);
        CHECK(!ec);
        std::filesystem::rename(fixture.payload, transaction / "new", ec);
        CHECK(!ec);
    }
    fixture.binding.journal.state = state;
    CHECK(relayup::write_journal(fixture.binding.journal, fixture.journal_path).ok());
}

void test_apply_crash_recovery()
{
    {
        auto fixture = make_apply_fixture("apply-recover-commit");
        prepare_applied(fixture, "applied", true);
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        remove_tree(fixture.root);
    }
    {
        auto fixture = make_apply_fixture("apply-recover-rollback");
        prepare_applied(fixture, "applied", true);
        fixture.policy.health_timeout = std::chrono::milliseconds{300};
        set_test_env("RELAYUP_FAKE_MODE", "early-exit");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(!recovered.ok());
        CHECK(settle_rollback(fixture, std::chrono::seconds(5)));
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "rolled_back");
        remove_tree(fixture.root);
    }
    {
        auto fixture = make_apply_fixture("apply-recover-swap");
        prepare_applied(fixture, "applying", false);
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        remove_tree(fixture.root);
    }
    // copy 故障不触碰旧安装；清除故障后可从 materializing 继续。
    {
        auto fixture = make_apply_fixture("apply-fault-copy");
        set_test_env("RELAYUP_TEST_FAIL_POINT", "copy");
        auto failed = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_TEST_FAIL_POINT");
        CHECK(!failed.ok());
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok());
        auto recovered = relayup::apply_journal(journal.take(), fixture.journal_path, fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        remove_tree(fixture.root);
    }
    // rename 故障发生在首次备份前，回滚不得误删当前旧目录。
    {
        auto fixture = make_apply_fixture("apply-fault-rename");
        set_test_env("RELAYUP_TEST_FAIL_POINT", "rename");
        auto failed = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_TEST_FAIL_POINT");
        CHECK(!failed.ok());
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "rolled_back");
        remove_tree(fixture.root);
    }
}

void test_health_failure_matrix()
{
    for (const std::string mode : {"wrong-nonce", "wrong-build", "failure", "eof"}) {
        auto fixture = make_apply_fixture("health-" + mode);
        fixture.policy.health_timeout = std::chrono::milliseconds{300};
        set_test_env("RELAYUP_FAKE_MODE", mode);
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(!applied.ok());
        CHECK(settle_rollback(fixture, std::chrono::seconds(5)));
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "rolled_back");
        remove_tree(fixture.root);
    }

    // 超时且业务进程不退出时保留可重试回滚；测试进程显式清理该业务进程。
    {
        auto fixture = make_apply_fixture("health-timeout-pending");
        fixture.policy.health_timeout = std::chrono::milliseconds{200};
        set_test_env("RELAYUP_FAKE_MODE", "hang");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(!applied.ok());
        auto pending = relayup::read_journal(fixture.journal_path);
        CHECK(pending.ok() && pending.value().state == "rollback_pending");
        if (pending.ok()) {
            CHECK(relayup::process_matches(pending.value().child_pid,
                                           pending.value().child_start_id));
            CHECK(relayup::terminate_process(pending.value().child_pid).ok());
            auto recovered = relayup::apply_journal(pending.take(), fixture.journal_path,
                                                    fixture.policy);
            CHECK(!recovered.ok());
        }
        CHECK(settle_rollback(fixture, std::chrono::seconds(5)));
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "rolled_back");
        remove_tree(fixture.root);
    }

    // supervisor 在 ready ack 后崩溃：已持久化的 health_passed 直接提交，不重复启动。
    {
        auto fixture = make_apply_fixture("health-passed-commit");
        prepare_applied(fixture, "health_wait", true);
        fixture.binding.journal.health_passed = true;
        CHECK(relayup::write_journal(fixture.binding.journal, fixture.journal_path).ok());
        auto committed = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        CHECK(committed.ok());
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        remove_tree(fixture.root);
    }
}

void test_health_supervisor_reconnect()
{
#ifndef _WIN32
    auto fixture = make_apply_fixture("health-supervisor-reconnect");
    const auto endpoint = relayup::health_endpoint_for(fixture.binding.journal.update_id,
                                                       fixture.binding.journal.health_nonce,
                                                       fixture.root);
#ifdef __linux__
    const std::string expected_base = ::geteuid() == 0 ? "/run/relayup/" : "/tmp/";
    CHECK(endpoint.rfind(expected_base, 0) == 0);
#else
    CHECK(endpoint.rfind("/tmp/", 0) == 0);
#endif
    relayup::SpawnEnvironment environment{{"RELAYUP_HEALTH_ENDPOINT", endpoint},
                                          {"RELAYUP_UPDATE_ID", fixture.binding.journal.update_id},
                                          {"RELAYUP_HEALTH_NONCE",
                                           fixture.binding.journal.health_nonce},
                                          {"RELAYUP_FAKE_MODE", "ready"}};
    auto child = relayup::spawn_detached_ex(fixture.install / fixture.policy.relaunch_exe, {},
                                            fixture.install, {}, environment);
    CHECK(child.ok());
    if (!child.ok()) {
        remove_tree(fixture.root);
        return;
    }

    relayup::detail::HealthWaitOptions options;
    options.update_id = fixture.binding.journal.update_id;
    options.nonce = fixture.binding.journal.health_nonce;
    options.build = fixture.binding.journal.to_build;
    options.child_pid = child.value().pid;
    options.child_start_id = child.value().start_id;
    options.transaction_root = fixture.root;
    const auto persisted = fixture.root / "health-passed";

    const pid_t supervisor = ::fork();
    CHECK(supervisor >= 0);
    if (supervisor == 0) {
        (void)::setenv("RELAYUP_TEST_CRASH_POINT", "health_ack", 1);
        options.on_ready = [&]() -> relayup::Result<void> {
            write_text(persisted, "passed");
            return {};
        };
        auto report = relayup::detail::wait_for_health_report(options, std::chrono::seconds{5});
        (void)report;
        ::_Exit(91);
    }
    if (supervisor > 0) {
        int status = 0;
        CHECK(::waitpid(supervisor, &status, 0) == supervisor);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 90);
        CHECK(std::filesystem::exists(persisted));

        options.on_ready = {};
        auto report = relayup::detail::wait_for_health_report(options, std::chrono::seconds{5});
        CHECK(report.ok() && report.value().ready);
        CHECK(relayup::wait_for_exit(child.value().pid, std::chrono::seconds{2}).ok());
    } else {
        CHECK(relayup::terminate_process(child.value().pid).ok());
    }
    remove_tree(fixture.root);
#endif
}

void test_apply_fault_points()
{
    // journal 刷盘失败：尚未写入任何事务状态，安装目录必须保持原样，重试可继续。
    {
        auto fixture = make_apply_fixture("apply-fault-journal-flush");
        set_test_env("RELAYUP_TEST_FAIL_POINT", "journal_flush");
        auto failed = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_TEST_FAIL_POINT");
        CHECK(!failed.ok());
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        CHECK(!std::filesystem::exists(fixture.install / "new.txt"));
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        remove_tree(fixture.root);
    }
    // 启动新进程失败：旧版恢复并进入 rolled_back；占用解除后重试同一更新必须真正执行，
    // 不能被上一次尝试的终态静默吞掉。
    {
        auto fixture = make_apply_fixture("apply-fault-spawn");
        set_test_env("RELAYUP_TEST_FAIL_POINT", "spawn");
        auto failed = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_TEST_FAIL_POINT");
        CHECK(!failed.ok());
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        CHECK(!std::filesystem::exists(fixture.install / "new.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "rolled_back");
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto retried = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(retried.ok());
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        auto committed = relayup::read_journal(fixture.journal_path);
        CHECK(committed.ok() && committed.value().state == "committed");
        remove_tree(fixture.root);
    }
}

#ifndef _WIN32
namespace {

// 子进程在命中崩溃点时立即 _Exit(90)；父进程随后走正常恢复入口。
int crash_apply_in_child(ApplyFixture &fixture, const char *point)
{
    const pid_t child = ::fork();
    if (child < 0)
        return -1;
    if (child > 0) {
        int status = 0;
        if (::waitpid(child, &status, 0) != child)
            return -1;
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
    (void)::setenv("RELAYUP_TEST_CRASH_POINT", point, 1);
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto ignored = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    (void)ignored;
    ::_Exit(91);
}

} // namespace
#endif

#ifndef _WIN32
namespace {

struct UmaskGuard {
    explicit UmaskGuard(mode_t mask) : previous_(::umask(mask)) {}
    ~UmaskGuard() { ::umask(previous_); }
    UmaskGuard(const UmaskGuard &) = delete;
    UmaskGuard &operator=(const UmaskGuard &) = delete;

  private:
    mode_t previous_;
};

} // namespace
#endif

void test_apply_materialize_permissions()
{
#ifndef _WIN32
    // root helper 常带 UMask=0077；物化结果必须让降权进程可以进入目录并执行应用。
    UmaskGuard guard(0077);
    auto fixture = make_apply_fixture("apply-umask-permissions");
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(applied.ok());
    struct stat info {};
    CHECK(::stat(fixture.install.c_str(), &info) == 0);
    CHECK((info.st_mode & 0005) == 0005);
    CHECK(::stat((fixture.install / fake_relaunch_name()).c_str(), &info) == 0);
    CHECK((info.st_mode & 0001) == 0001);
    CHECK(::stat((fixture.install / "new.txt").c_str(), &info) == 0);
    CHECK((info.st_mode & 0004) == 0004);
    CHECK((info.st_mode & 0011) == 0);
    remove_tree(fixture.root);
#endif
}

void test_apply_crash_points()
{
#ifndef _WIN32
    // 物化中途崩溃：事务停在 materializing，旧安装未受影响；恢复必须重新复制并完成换入。
    {
        auto fixture = make_apply_fixture("apply-crash-copy");
        CHECK(crash_apply_in_child(fixture, "copy") == 90);
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        remove_tree(fixture.root);
    }
    // 事务 journal 首次刷盘后、rename 前崩溃：只留下 .tmp，恢复按原状态重新开始。
    {
        auto fixture = make_apply_fixture("apply-crash-journal-flush");
        CHECK(crash_apply_in_child(fixture, "journal_flush") == 90);
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                                fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        remove_tree(fixture.root);
    }
#endif
}

#ifdef _WIN32
void test_apply_cross_volume()
{
    auto other = make_temp_on_other_volume("apply-cross-volume");
    if (other.empty()) {
        std::cout << "skip cross-volume test: no writable non-system volume\n";
        return;
    }
    // 安装事务落在另一卷，payload 仍在本机临时卷：物化必须跨卷复制，
    // 换入与回滚只在安装卷内 rename。
    auto run = [&](const std::string &mode, bool expect_commit, const std::string &name) {
        auto fixture = make_apply_fixture(name);
        std::error_code ec;
        const auto install = other / name / "install";
        std::filesystem::create_directories(install.parent_path(), ec);
        CHECK(!ec);
        if (ec) {
            remove_tree(fixture.root);
            return;
        }
        std::filesystem::copy(fixture.install, install,
                              std::filesystem::copy_options::recursive |
                                  std::filesystem::copy_options::overwrite_existing,
                              ec);
        CHECK(!ec);
        if (ec) {
            remove_tree(fixture.root);
            return;
        }
        remove_tree(fixture.install);
        fixture.install = install;
        fixture.policy.install_root = install;
        if (!expect_commit)
            fixture.policy.health_timeout = std::chrono::milliseconds{300};
        set_test_env("RELAYUP_FAKE_MODE", mode);
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok() == expect_commit);
        if (expect_commit) {
            CHECK(read_text(install / "new.txt") == "new");
        } else {
            CHECK(settle_rollback(fixture, std::chrono::seconds(5)));
            CHECK(std::filesystem::exists(install / "old.txt"));
            CHECK(!std::filesystem::exists(install / "new.txt"));
        }
        remove_tree(fixture.root);
    };
    run("ready", true, "cross-volume-commit");
    run("early-exit", false, "cross-volume-rollback");
    remove_tree(other);
}

void test_apply_non_ascii_install_root()
{
    // 中文安装根回归：若把 path::string() 的 CP936 字节当 UTF-8 解码，CreateProcessW 会因
    // 路径乱码失败。提交（拉起新程序）与回滚（拉起旧程序）两条拉起路径都要覆盖。
    const auto run = [](const std::string &mode, bool expect_commit, const std::string &name) {
        auto fixture = make_apply_fixture(name);
        const auto install = fixture.root / L"\u5B89\u88C5\u76EE\u5F55";
        std::error_code ec;
        std::filesystem::create_directories(install, ec);
        CHECK(!ec);
        if (ec) {
            remove_tree(fixture.root);
            return;
        }
        std::filesystem::copy(fixture.install, install,
                              std::filesystem::copy_options::recursive |
                                  std::filesystem::copy_options::overwrite_existing,
                              ec);
        CHECK(!ec);
        if (ec) {
            remove_tree(fixture.root);
            return;
        }
        remove_tree(fixture.install);
        fixture.install = install;
        fixture.policy.install_root = install;
        if (!expect_commit)
            fixture.policy.health_timeout = std::chrono::milliseconds{300};
        set_test_env("RELAYUP_FAKE_MODE", mode);
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        if (!applied.ok())
            std::cerr << "中文安装根 apply 失败（" << name << "）：" << applied.error().message
                      << "（sys_error=" << applied.error().sys_error << "）\n";
        CHECK(applied.ok() == expect_commit);
        if (expect_commit) {
            CHECK(read_text(install / "new.txt") == "new");
        } else {
            CHECK(settle_rollback(fixture, std::chrono::seconds(5)));
            CHECK(std::filesystem::exists(install / "old.txt"));
            CHECK(!std::filesystem::exists(install / "new.txt"));
        }
        remove_tree(fixture.root);
    };
    run("ready", true, "non-ascii-install-commit");
    run("early-exit", false, "non-ascii-install-rollback");
}

void test_apply_locked_install_file()
{
    auto fixture = make_apply_fixture("apply-locked");
    const auto locked = fixture.install / "old.txt";
    // 只允许其他进程读取：rename 需要 DELETE 权限，能稳定阻塞换入且不影响测试读回内容。
    HANDLE handle = CreateFileW(locked.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(handle != INVALID_HANDLE_VALUE);
    if (handle == INVALID_HANDLE_VALUE) {
        remove_tree(fixture.root);
        return;
    }
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto blocked = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(!blocked.ok());
    CHECK(blocked.error().code == relayup::ErrorCode::FileLocked);
    CHECK(read_text(locked) == "old");
    CHECK(!std::filesystem::exists(fixture.install / "new.txt"));
    auto after_failure = relayup::read_journal(fixture.journal_path);
    CHECK(after_failure.ok() && after_failure.value().state == "rolled_back");
    CloseHandle(handle);

    // 占用解除后重试同一更新必须真正执行，而不是把旧终态当作本次结果。
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto retried = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(retried.ok());
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    auto journal = relayup::read_journal(fixture.journal_path);
    CHECK(journal.ok() && journal.value().state == "committed");
    remove_tree(fixture.root);
}
#endif

void test_backup_cleanup()
{
    for (const int keep : {0, 1, -1}) {
        auto fixture = make_apply_fixture("backup-cleanup-" + std::to_string(keep));
        fixture.policy.keep_backups = keep;
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok());
        const auto old = relayup::transaction_root_for(fixture.policy,
                                                       fixture.binding.journal.update_id) / "old";
        CHECK(std::filesystem::exists(old) == (keep != 0));
        remove_tree(fixture.root);
    }
}

// #5 门禁：安装根之内的工作区/暂存区会被整根改名搬走，必须在策略校验就拒。
// 反向（安装根在 work_root 内）是宿主自愿选择，不在拒绝范围，故也要证它绿。
void test_apply_layout_gate()
{
    {
        auto fixture = make_apply_fixture("layout-gate-work-inside");
        fixture.policy.work_root = fixture.install / "work";
        auto gated = relayup::validate_apply_policy(fixture.policy);
        if (gated.ok())
            std::cerr << "work_root 在安装根内未被拒绝\n";
        CHECK(!gated.ok());
        CHECK(!gated.ok() && gated.error().code == relayup::ErrorCode::InvalidState);
        // 消息要带两个路径的 UTF-8 原文，否则宿主不知道自己指的是哪一对。
        CHECK(!gated.ok() && gated.error().message.find("work_root") != std::string::npos);
        CHECK(!gated.ok() && gated.error().message.find(relayup::path_to_utf8(fixture.install)) !=
                                 std::string::npos);
        // 光校验不够：真实 apply 入口同样必须拒，且不留半成品。
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        CHECK(!applied.ok());
        remove_tree(fixture.root);
    }
    {
        auto fixture = make_apply_fixture("layout-gate-staging-equal");
        // 同一目录算违规：它一样会被 rename 进 old/。
        fixture.policy.staging_root = fixture.install;
        auto gated = relayup::validate_apply_policy(fixture.policy);
        CHECK(!gated.ok());
        CHECK(!gated.ok() && gated.error().message.find("staging_root") != std::string::npos);
        remove_tree(fixture.root);
    }
    {
        auto fixture = make_apply_fixture("layout-gate-staging-inside");
        fixture.policy.staging_root = fixture.install / "nested" / "staging";
        CHECK(!relayup::validate_apply_policy(fixture.policy).ok());
        remove_tree(fixture.root);
    }
    {
        // 反向：安装根在 work_root 之内是宿主自愿，不得误伤。
        auto fixture = make_apply_fixture("layout-gate-parent-work");
        fixture.policy.work_root = fixture.root / "outer";
        fixture.policy.install_root = fixture.policy.work_root / "install";
        fixture.policy.staging_root = fixture.root / "staging";
        std::filesystem::create_directories(fixture.policy.install_root);
        write_text(fixture.policy.install_root / fake_relaunch_name(), "worker");
        copy_fake_worker(fixture.policy.install_root / fake_relaunch_name());
        auto gated = relayup::validate_apply_policy(fixture.policy);
        if (!gated.ok())
            std::cerr << "反向布置被误拒：" << gated.error().message << "\n";
        CHECK(gated.ok());
        remove_tree(fixture.root);
    }
    {
        // 前缀同形不是包含：string().find() 会在这里误判，lexically_relative 不会。
        auto fixture = make_apply_fixture("layout-gate-prefix");
        fixture.policy.work_root = fixture.root / "install-sibling" / "work";
        std::filesystem::create_directories(fixture.policy.work_root);
        auto gated = relayup::validate_apply_policy(fixture.policy);
        if (!gated.ok())
            std::cerr << "安装根同名前缀的兄弟目录被误拒：" << gated.error().message << "\n";
        CHECK(gated.ok());
        remove_tree(fixture.root);
    }
}

void test_apply_preserve_gate()
{
    {
        // 越界项必须拒，且错误只报下标：条目是宿主可控串，回显原文会把换行带进日志。
        auto fixture = make_apply_fixture("preserve-gate-escape");
        fixture.policy.preserved_paths = {"data/app.db", "../outside\napp.db"};
        auto gated = relayup::validate_apply_policy(fixture.policy);
        if (gated.ok())
            std::cerr << "保留清单越界项未被拒绝\n";
        CHECK(!gated.ok());
        CHECK(!gated.ok() && gated.error().code == relayup::ErrorCode::InvalidState);
        CHECK(!gated.ok() && gated.error().message.find("第 1 项") != std::string::npos);
        CHECK(!gated.ok() && gated.error().message.find('\n') == std::string::npos);
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        CHECK(!applied.ok());
        remove_tree(fixture.root);
    }
    {
        // 绝对路径与空项同属形状非法；带换行的合法形状名不在这里判，交给搬运落点。
        // 绝对形必须在每个平台都被拒：Windows 的原生 is_absolute 把无盘符的 /var 判成
        // "相对当前盘"，POSIX 的原生判定看不出 C:\ 与 \\server\ 是绝对路径——两侧各漏一半。
        auto fixture = make_apply_fixture("preserve-gate-absolute");
        fixture.policy.preserved_paths = {"/var/lib/app.db"};
        CHECK(!relayup::validate_apply_policy(fixture.policy).ok());
        fixture.policy.preserved_paths = {"C:\\Windows\\app.db"};
        CHECK(!relayup::validate_apply_policy(fixture.policy).ok());
        fixture.policy.preserved_paths = {"\\\\server\\share\\app.db"};
        CHECK(!relayup::validate_apply_policy(fixture.policy).ok());
        fixture.policy.preserved_paths = {""};
        auto empty = relayup::validate_apply_policy(fixture.policy);
        CHECK(!empty.ok());
        CHECK(!empty.ok() && empty.error().message.find("第 0 项") != std::string::npos);
        remove_tree(fixture.root);
    }
#ifndef _WIN32
    {
        // 链接项会穿链接：搬运必须落在真实目录树里。
        auto fixture = make_apply_fixture("preserve-gate-link");
        std::error_code ec;
        write_text(fixture.root / "elsewhere.db", "secret");
        std::filesystem::create_symlink(fixture.root / "elsewhere.db", fixture.install / "app.db",
                                        ec);
        if (ec)
            std::cerr << "符号链接构造失败：" << ec.message() << "\n";
        fixture.policy.preserved_paths = {"app.db"};
        auto gated = relayup::validate_apply_policy(fixture.policy);
        CHECK(!ec);
        CHECK(!gated.ok());
        CHECK(!gated.ok() && gated.error().message.find("reparse") != std::string::npos);
        remove_tree(fixture.root);
    }
#endif
    {
        // 合法项（含尚未生成的宿主数据）不得误拒：首装时保留项本就不存在。
        auto fixture = make_apply_fixture("preserve-gate-ok");
        std::filesystem::create_directories(fixture.install / "data");
        write_text(fixture.install / "data" / "app.db", "old");
        fixture.policy.preserved_paths = {"data/app.db", "data/future.json"};
        auto gated = relayup::validate_apply_policy(fixture.policy);
        if (!gated.ok())
            std::cerr << "合法保留项被误拒：" << gated.error().message << "\n";
        CHECK(gated.ok());
        // 空清单＝与 HEAD 完全同形，不进任何校验分支。
        fixture.policy.preserved_paths.clear();
        CHECK(relayup::validate_apply_policy(fixture.policy).ok());
        remove_tree(fixture.root);
    }
}

namespace {

// 保留清单夹具：old 侧数据与包内同名项必须在 journal 摘要定稿之前建好——
// materialize 的哈希比对先于搬运，摘要定稿后再加文件会让用例红在错误的地方。
// 以 "/" 结尾的条目按目录建（old 侧放 keep.txt，包内在同目录放另一个文件），
// 覆盖整目录搬运与"包内同名让位"两条分支；尾部分隔符只作构造标记，
// 进 journal/policy 前一律剥掉——安全相对路径要求规范形。
ApplyFixture make_preserved_fixture(const std::string &name,
                                    const std::vector<std::string> &entries,
                                    const std::vector<std::string> &authorized)
{
    auto strip = [](std::string value) {
        while (value.size() > 1 && value.back() == '/')
            value.pop_back();
        return value;
    };
    std::vector<std::string> registered;
    for (const auto &entry : authorized)
        registered.push_back(strip(entry));
    auto fixture = make_apply_fixture(name);
    std::error_code ec;
    for (const auto &entry : entries) {
        const bool as_directory = entry.size() > 1 && entry.back() == '/';
        const auto rel = relayup::path_from_utf8(strip(entry));
        if (as_directory) {
            std::filesystem::create_directories(fixture.install / rel, ec);
            std::filesystem::create_directories(fixture.payload / rel, ec);
            write_text(fixture.install / rel / "keep.txt", "old-data");
            write_text(fixture.payload / rel / "added.txt", "package-data");
            continue;
        }
        std::filesystem::create_directories((fixture.install / rel).parent_path(), ec);
        std::filesystem::create_directories((fixture.payload / rel).parent_path(), ec);
        write_text(fixture.install / rel, "old-data");
        write_text(fixture.payload / rel, "package-data");
    }
    auto digest = relayup::sha256_tree(fixture.payload);
    CHECK(digest.ok());
    fixture.binding = make_test_journal("demo", digest.ok() ? digest.take() : std::string(64, '0'));
    auto &journal = fixture.binding.journal;
    journal.preserved_paths = relayup::normalize_preserved(registered);
    CHECK(relayup::write_journal(journal, fixture.journal_path).ok());
    fixture.policy.preserved_paths = registered;
    fixture.policy.manifest_public_key = fixture.binding.key.public_key_base64();
    return fixture;
}

} // namespace

// #5 搬运本体：换入后保留项是旧内容而非包内容；两个崩溃窗口重入幂等；
// 越权条目在任何挪动之前判红；缺失项只记不判红。
void test_apply_preserve_carry()
{
    {
        // 正题：包内同名条目让位给旧数据，未登记条目照常换入。
        auto fixture = make_preserved_fixture("preserve-carry",
                                             {"data/app.db", "settings/config.ini"},
                                             {"data/app.db", "settings/config.ini"});
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        if (!applied.ok())
            std::cerr << "保留搬运失败：" << applied.error().message
                      << " stage=" << applied.error().stage << "\n";
        CHECK(applied.ok());
        CHECK(read_text(fixture.install / "data/app.db") == "old-data");
        CHECK(read_text(fixture.install / "settings/config.ini") == "old-data");
        CHECK(read_text(fixture.install / "new.txt") == "new");
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        CHECK(journal.ok() && journal.value().preserved_carried.size() == 2);
        const auto transaction = relayup::transaction_root_for(
            fixture.policy, fixture.binding.journal.update_id);
        // committed 之后 old 侧原件已摘除，备份树其余部分照旧保留；暂名不残留。
        CHECK(!std::filesystem::exists(transaction / "old" / "data/app.db"));
        CHECK(std::filesystem::exists(transaction / "old" / "old.txt"));
        CHECK(!std::filesystem::exists(transaction / "new"));
        CHECK(!std::filesystem::exists(fixture.install / "data/app.db.relayup-preserved"));
        // 已提交事务重入：不再做任何搬运动作，结果保持不变。
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto again = relayup::apply_journal(journal.take(), fixture.journal_path, fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(again.ok());
        CHECK(read_text(fixture.install / "data/app.db") == "old-data");
        remove_tree(fixture.root);
    }
    {
        // 整目录保留：old 侧目录整体搬过去，包内在同目录里加的文件随旧根一起让位。
        auto fixture = make_preserved_fixture("preserve-carry-dir", {"data/cache/"}, {"data/cache/"});
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok());
        CHECK(read_text(fixture.install / "data/cache/keep.txt") == "old-data");
        CHECK(!std::filesystem::exists(fixture.install / "data/cache/added.txt"));
        remove_tree(fixture.root);
    }
    {
        // 越权条目：journal 是自述不是授权，policy 未登记即在任何挪动之前判红。
        auto fixture = make_preserved_fixture("preserve-unauthorized", {"data/app.db"},
                                             {"data/app.db"});
        fixture.policy.preserved_paths = {"other.cfg"};
        auto rejected = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                              fixture.policy);
        CHECK(!rejected.ok());
        CHECK(!rejected.ok() && rejected.error().code == relayup::ErrorCode::InvalidJournal);
        CHECK(!rejected.ok() && rejected.error().message.find("第 0 项") != std::string::npos);
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        CHECK(read_text(fixture.install / "data/app.db") == "old-data");
        CHECK(std::filesystem::exists(fixture.payload / "new.txt"));
        remove_tree(fixture.root);
    }
    {
        // 保留项不存在：首装或数据尚未生成，只记一行，不判红也不记 carried。
        auto fixture = make_preserved_fixture("preserve-missing", {}, {"data/gone.db"});
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok());
        CHECK(!std::filesystem::exists(fixture.install / "data/gone.db"));
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        CHECK(journal.ok() && journal.value().preserved_carried.empty());
        CHECK(read_text(fixture.work / "relayup.log").find("preserved missing: data/gone.db") !=
              std::string::npos);
        remove_tree(fixture.root);
    }
#ifndef _WIN32
    {
        // copy 段之后、rename 之前崩溃：carried 已落盘，old 侧原件仍在，重入补齐第二段。
        auto fixture = make_preserved_fixture("preserve-crash-copy", {"data/app.db"}, {"data/app.db"});
        CHECK(crash_apply_in_child(fixture, "preserve-copy") == 90);
        const auto transaction = relayup::transaction_root_for(
            fixture.policy, fixture.binding.journal.update_id);
        auto crashed = relayup::read_journal(fixture.journal_path);
        CHECK(crashed.ok() && crashed.value().state == "applying");
        CHECK(crashed.ok() && crashed.value().preserved_carried.size() == 1);
        CHECK(std::filesystem::exists(transaction / "new" / "data/app.db.relayup-preserved"));
        CHECK(read_text(transaction / "old" / "data/app.db") == "old-data");
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                               fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(recovered.ok());
        CHECK(read_text(fixture.install / "data/app.db") == "old-data");
        CHECK(read_text(fixture.install / "new.txt") == "new");
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        CHECK(!std::filesystem::exists(transaction / "old" / "data/app.db"));
        remove_tree(fixture.root);
    }
    {
        // committed 已落盘、原件未删的窗口：重入只做清理，不再搬运也不改写 journal。
        auto fixture = make_preserved_fixture("preserve-crash-commit", {"data/app.db"},
                                             {"data/app.db"});
        CHECK(crash_apply_in_child(fixture, "commit") == 90);
        const auto transaction = relayup::transaction_root_for(
            fixture.policy, fixture.binding.journal.update_id);
        auto committed = relayup::read_journal(fixture.journal_path);
        CHECK(committed.ok() && committed.value().state == "committed");
        CHECK(committed.ok() && committed.value().preserved_carried.size() == 1);
        CHECK(read_text(transaction / "old" / "data/app.db") == "old-data");
        CHECK(read_text(fixture.install / "data/app.db") == "old-data");
        const auto revision = committed.ok() ? committed.value().revision : 0;
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto again = relayup::apply_journal(committed.take(), fixture.journal_path, fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(again.ok());
        CHECK(!std::filesystem::exists(transaction / "old" / "data/app.db"));
        auto after = relayup::read_journal(fixture.journal_path);
        CHECK(after.ok() && after.value().revision == revision);
        remove_tree(fixture.root);
    }
    {
        // 已 carried 但 new 侧两个载体都被清掉：进度不可信，从 old 侧重搬（§3.6 第 3 条）。
        // 少这一条就会把"装上包内容"伪装成"保留成功"。
        auto fixture = make_preserved_fixture("preserve-recarry", {"data/app.db"}, {"data/app.db"});
        CHECK(crash_apply_in_child(fixture, "preserve-copy") == 90);
        const auto transaction = relayup::transaction_root_for(
            fixture.policy, fixture.binding.journal.update_id);
        std::error_code ec;
        std::filesystem::remove(transaction / "new" / "data/app.db.relayup-preserved", ec);
        CHECK(!ec);
        std::filesystem::remove(transaction / "new" / "data/app.db", ec);
        CHECK(!ec);
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto recovered = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                               fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        if (!recovered.ok())
            std::cerr << "重搬失败：" << recovered.error().message
                      << " stage=" << recovered.error().stage << "\n";
        CHECK(recovered.ok());
        CHECK(read_text(fixture.install / "data/app.db") == "old-data");
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "committed");
        CHECK(journal.ok() && journal.value().preserved_carried.size() == 1);
        CHECK(read_text(fixture.work / "relayup.log").find("preserved re-carry: data/app.db") !=
              std::string::npos);
        remove_tree(fixture.root);
    }
    {
        // 重搬也无源可依（old 侧原件同样丢失）：判红，不静默换入包内容。
        auto fixture = make_preserved_fixture("preserve-recarry-lost", {"data/app.db"},
                                             {"data/app.db"});
        CHECK(crash_apply_in_child(fixture, "preserve-copy") == 90);
        const auto transaction = relayup::transaction_root_for(
            fixture.policy, fixture.binding.journal.update_id);
        std::error_code ec;
        std::filesystem::remove(transaction / "new" / "data/app.db.relayup-preserved", ec);
        std::filesystem::remove(transaction / "new" / "data/app.db", ec);
        std::filesystem::remove(transaction / "old" / "data/app.db", ec);
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto failed = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                            fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(!failed.ok());
        CHECK(!failed.ok() && failed.error().message.find("均已丢失") != std::string::npos);
        auto journal = relayup::read_journal(fixture.journal_path);
        CHECK(journal.ok() && journal.value().state == "rolled_back");
        // 回滚＝old 树整体改回：包内容没换入，old 侧其余项照旧在位。
        CHECK(!std::filesystem::exists(fixture.install / "data/app.db"));
        CHECK(std::filesystem::exists(fixture.install / "old.txt"));
        remove_tree(fixture.root);
    }
#endif
}

// #5 可观测：换入前的一行疑似数据计数（只记不搬）与备份删除失败行。
void test_apply_landed_data_probe()
{
    {
        auto fixture = make_apply_fixture("landed-probe-hit");
        write_text(fixture.install / "app.db", "db");
        write_text(fixture.install / "state.json", "{}");
        write_text(fixture.install / "settings.INI", "k=1"); // 大小写不敏感
        write_text(fixture.install / "notes.txt", "not counted");
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok());
        const auto log = read_text(fixture.work / "relayup.log");
        const auto line = log.find("landed tree data probe:");
        if (line == std::string::npos)
            std::cerr << "缺少换入前数据探测行，日志：" << log << "\n";
        CHECK(line != std::string::npos);
        // 命中三项，且 .txt 不计入（后缀表按设计只覆盖疑似数据形状）。
        CHECK(line != std::string::npos &&
              log.find("files=3 capped=0", line) != std::string::npos);
        // 只记不搬：探测本身不得改变换入结果，旧根仍在 old/ 而不是被就地清走。
        CHECK(std::filesystem::exists(fixture.install / "new.txt"));
        remove_tree(fixture.root);
    }
    {
        // 无命中也要成行：缺行与计数为零是两回事，后者才是"扫过了但没有"。
        auto fixture = make_apply_fixture("landed-probe-zero");
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok());
        const auto log = read_text(fixture.work / "relayup.log");
        CHECK(log.find("landed tree data probe: files=0 capped=0") != std::string::npos);
        remove_tree(fixture.root);
    }
#ifndef _WIN32
    {
        // 备份删不干净时必须留一行：过去 remove_entity 吞掉 error_code，堆积无人知晓。
        // 触发方式是在旧安装根里放一个不可 unlink 子项的目录（缺写权），换入后它随
        // 旧根一起进 old/，keep_backups=0 的清理就会在 remove_all 里拿到 EACCES。
        auto fixture = make_apply_fixture("landed-remove-failed");
        fixture.policy.keep_backups = 0;
        const auto locked = fixture.install / "locked";
        write_text(locked / "hold.txt", "hold");
        std::error_code ec;
        std::filesystem::permissions(locked, std::filesystem::perms::owner_write,
                                    std::filesystem::perm_options::remove, ec);
        CHECK(!ec);
        set_test_env("RELAYUP_FAKE_MODE", "ready");
        auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                             fixture.policy);
        clear_test_env("RELAYUP_FAKE_MODE");
        CHECK(applied.ok());
        const auto old = relayup::transaction_root_for(fixture.policy,
                                                      fixture.binding.journal.update_id) / "old";
        const auto log = read_text(fixture.work / "relayup.log");
        const auto failed = log.find("entity remove failed:");
        if (failed == std::string::npos)
            std::cerr << "缺少删除失败行，日志：" << log << "\n";
        CHECK(failed != std::string::npos);
        CHECK(failed != std::string::npos &&
              log.find(relayup::path_to_utf8(old), failed) != std::string::npos);
        // 可观测不改判：清理失败既不回滚也不报错，旧根仍留在原地等下一轮。
        CHECK(std::filesystem::exists(old));
        std::filesystem::permissions(old / "locked", std::filesystem::perms::owner_write,
                                    std::filesystem::perm_options::add, ec);
        remove_tree(fixture.root);
    }
#endif
}

void test_manager_single_file_stage()
{
    const auto root = make_temp("single-file-stage");
    const auto feed = root / "feed";
    const auto install = root / "install";
    const std::string content = "single-binary-payload";
    write_text(feed / "app.bin", content);
    write_text(install / "app", "old");
    const auto feed_key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"app.bin","size":)" + std::to_string(content.size()) +
        R"(,"sha256":")" + relayup::sha256_hex(content) + R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", make_sealed_manifest(manifest_payload, feed_key));
    relayup::UpdateOptions options;
    options.product = "test"; options.work_root = root / "work";
    options.install_root = install; options.updater_exe = noop_executable();
    options.relaunch_exe = "app";
    relayup::UpdateManager manager(options, std::make_unique<relayup::FileSystemProvider>(feed),
                                   make_feed_verifier(feed_key));
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    if (!checked.ok()) { remove_tree(root); return; }
    auto staged = manager.download_and_stage(checked.value().info);
    CHECK(staged.ok());
    if (staged.ok()) {
        CHECK(read_text(staged.value().payload) == content);
        CHECK(staged.value().journal.install_mode == "file");
        CHECK(staged.value().journal.payload_file == "app.bin");
        CHECK(staged.value().journal.update_id.size() == 64);
        CHECK(!staged.value().journal.manifest_signature.empty());
        // journal 落盘的是信封解出的 payload，而不是信封本身。
        CHECK(staged.value().journal.manifest_raw == manifest_payload);
    }
    remove_tree(root);
}

void test_apply_downgrade_rejected()
{
    auto fixture = make_apply_fixture("apply-downgrade");
    // 首次更新时 applied-build.json 不存在，必须按首次记录处理而不是 fail closed。
    CHECK(!std::filesystem::exists(fixture.work / "applied-build.json"));
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    CHECK(relayup::apply_journal(fixture.binding.journal, fixture.journal_path, fixture.policy).ok());
    clear_test_env("RELAYUP_FAKE_MODE");

    const auto state_path = fixture.work / "applied-build.json";
    CHECK(std::filesystem::exists(state_path));
    auto state = relayup::json::parse(read_text(state_path));
    CHECK(state.ok() && state.value().find("build") &&
          state.value().find("build")->as_u64() == 2);
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));

    const auto old_payload = fixture.root / "old-payload";
    copy_fake_worker(old_payload / fake_relaunch_name());
    write_text(old_payload / "old-version.txt", "old");
    auto old_digest = relayup::sha256_tree(old_payload);
    CHECK(old_digest.ok());
    auto old_binding = make_test_journal("demo", old_digest.value(), 1);
    const auto old_journal_path = fixture.work / "journal-old.json";
    CHECK(relayup::write_journal(old_binding.journal, old_journal_path).ok());

    auto old_policy = fixture.policy;
    old_policy.payload_path = old_payload;
    old_policy.manifest_public_key = old_binding.key.public_key_base64();
    auto rejected =
        relayup::apply_journal(old_binding.journal, old_journal_path, old_policy);
    CHECK(!rejected.ok());
    CHECK(!rejected.ok() && rejected.error().code == relayup::ErrorCode::DowngradeRejected);
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    CHECK(!std::filesystem::exists(fixture.install / "old-version.txt"));
    remove_tree(fixture.root);
}

void test_transaction_root_placement()
{
    auto fixture = make_apply_fixture("txn-placement");
    const auto &id = fixture.binding.journal.update_id;
    // work_root 与安装根同卷：事务目录放 work_root 下，而不是安装根旁。
    const auto under_work = relayup::transaction_root_for(fixture.policy, id);
    CHECK(under_work.parent_path() == fixture.work);
    CHECK(under_work.filename().string().starts_with(".relayup-"));
    // 无 work_root：回退到安装根旁。
    auto no_work = fixture.policy;
    no_work.work_root.clear();
    CHECK(relayup::transaction_root_for(no_work, id).parent_path() ==
          fixture.install.parent_path());
    // 显式 transaction_root 放宽为同卷即可（不再要求紧邻安装根）。
    auto override_policy = fixture.policy;
    override_policy.transaction_root = fixture.root / "deep" / "transactions";
    CHECK(relayup::validate_apply_policy(override_policy).ok());
    // 相对路径仍被拒绝。
    auto bad = override_policy;
    bad.transaction_root = std::filesystem::path("relative") / "txn";
    CHECK(!relayup::validate_apply_policy(bad).ok());
    // 事务目录实际创建位置与 placement 一致（apply 全链路在新位置可恢复）。
    CHECK(under_work != relayup::transaction_root_for(no_work, id));
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    CHECK(relayup::apply_journal(fixture.binding.journal, fixture.journal_path, fixture.policy)
              .ok());
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    remove_tree(fixture.root);
}

void test_recover_continues_after_corrupt_transaction()
{
    auto fixture = make_apply_fixture("recover-corrupt");
    const auto bad_root = relayup::transaction_root_for(fixture.policy, std::string(64, '0'));
    std::filesystem::create_directories(bad_root / "journal");
    write_text(bad_root / "journal" / "journal.json", "{broken json");

    const auto good_root = relayup::transaction_root_for(
        fixture.policy, fixture.binding.journal.update_id);
    std::filesystem::create_directories(good_root / "journal");
    CHECK(relayup::write_journal(fixture.binding.journal,
                                 good_root / "journal" / "journal.json")
              .ok());

    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto recovered = relayup::recover_pending_transactions(fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    // 损坏事务返回错误，但不能阻止后续正常事务恢复。
    CHECK(!recovered.ok());
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    CHECK(std::filesystem::exists(fixture.work / "applied-build.json"));
    remove_tree(fixture.root);
}

#ifndef _WIN32
void test_apply_preserves_safe_symlinks()
{
    auto fixture = make_apply_fixture("apply-safe-symlink");
    std::error_code ec;
    std::filesystem::create_symlink("new.txt", fixture.payload / "new-link", ec);
    CHECK(!ec);
    auto digest = relayup::sha256_tree(fixture.payload);
    CHECK(digest.ok());
    auto binding = make_test_journal("demo", digest.value());
    fixture.binding = binding;
    fixture.journal_path = fixture.work / "journal-symlink.json";
    CHECK(relayup::write_journal(binding.journal, fixture.journal_path).ok());
    fixture.policy.manifest_public_key = binding.key.public_key_base64();

    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto applied =
        relayup::apply_journal(binding.journal, fixture.journal_path, fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(applied.ok());
    CHECK(std::filesystem::is_symlink(fixture.install / "new-link"));
    CHECK(read_text(fixture.install / "new-link") == "new");
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    remove_tree(fixture.root);
}

void test_apply_single_file_commit()
{
    auto fixture = make_apply_fixture("apply-single-file", true);
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(applied.ok());
    CHECK(std::filesystem::is_regular_file(fixture.install / fake_relaunch_name()));
    const auto transaction = relayup::transaction_root_for(fixture.policy,
                                                           fixture.binding.journal.update_id);
    CHECK(std::filesystem::is_regular_file(transaction / "old"));
    auto journal = relayup::read_journal(fixture.journal_path);
    CHECK(journal.ok() && journal.value().state == "committed");
    remove_tree(fixture.root);
}

void test_apply_single_file_rollback()
{
    auto fixture = make_apply_fixture("apply-single-file-rollback", true);
    fixture.policy.health_timeout = std::chrono::milliseconds{300};
    set_test_env("RELAYUP_FAKE_MODE", "early-exit");
    auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(!applied.ok());
    CHECK(std::filesystem::is_regular_file(fixture.install / fake_relaunch_name()));
    auto journal = relayup::read_journal(fixture.journal_path);
    CHECK(journal.ok() && journal.value().state == "rolled_back");
    remove_tree(fixture.root);
}
#endif

} // namespace relayup_tests
