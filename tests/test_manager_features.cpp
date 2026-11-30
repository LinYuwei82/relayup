#include "test_support.h"

namespace relayup_tests {

void test_release_notes()
{
    const std::string manifest =
        R"({"version":"1.2.0","build":7,"signature":"sig",)"
        R"("release_notes":"修复崩溃并提升启动速度",)"
        R"("release_notes_url":"https://example.com/notes/1.2.0",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    auto parsed = relayup::parse_manifest(manifest);
    CHECK(parsed.ok());
    CHECK(parsed.ok() && parsed.value().info.release_notes == "修复崩溃并提升启动速度");
    CHECK(parsed.ok() && parsed.value().info.release_notes_url ==
                              "https://example.com/notes/1.2.0");

    // notes 是 release_notes 的别名。
    const std::string alias =
        R"({"version":"1.2.0","build":7,"signature":"sig","notes":"仅修复文本别名",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    auto aliased = relayup::parse_manifest(alias);
    CHECK(aliased.ok());
    CHECK(aliased.ok() && aliased.value().info.release_notes == "仅修复文本别名");

    relayup::UpdateInfo info;
    info.version = "1.2.0";
    info.build = 7;
    info.release_notes = "修复崩溃";
    info.release_notes_url = "https://example.com/notes";
    const std::string summary = relayup::format_release_notes(info);
    CHECK(summary.find("1.2.0") != std::string::npos);
    CHECK(summary.find("修复崩溃") != std::string::npos);
    CHECK(summary.find("https://example.com/notes") != std::string::npos);
}

void test_skip_version()
{
    const auto root = make_temp("skip-version");
    const auto feed = root / "feed";
    const auto work = root / "work";
    const auto install = root / "install";
    std::filesystem::create_directories(install);

    auto write_manifest = [&](int build) {
        write_text(feed / "manifest.json",
                   R"({"version":"1.2.0","build":)" + std::to_string(build) +
                       R"(,"signature":"test-signature","artifact":{)"
                       R"("url":"payload","size":0,"sha256":")" +
                       std::string(64, 'a') + R"(","signature":"test-signature"}})");
    };

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = std::make_shared<TestSignatureVerifier>();
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };

    write_manifest(30);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        CHECK(manager->skip(30, "1.2.0").ok());
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }

    // 跳过状态跨进程保留：同一 build 不再提示，且防降级基线仍是 30。
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }
    CHECK(read_text(work / "update-state.json").find("skipped_build") != std::string::npos);

    // 更高的 build 不受跳过影响。
    write_manifest(31);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 跳过后仍拒绝重放低于已见最高 build 的版本。
    write_manifest(25);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::DowngradeRejected);
    }

    // 非法 build：fail closed，状态回到 Failed。
    {
        auto manager = make_manager();
        auto skipped = manager->skip(0);
        CHECK(!skipped.ok());
        CHECK(!skipped.ok() && skipped.error().code == relayup::ErrorCode::InvalidManifest);
    }

    remove_tree(root);
}

void test_auto_check()
{
    std::atomic<int> calls{0};
    relayup::AutoCheckOptions options;
    options.interval = std::chrono::milliseconds{20};
    options.jitter = std::chrono::milliseconds{0};
    options.check_on_start = true;

    relayup::AutoCheckScheduler scheduler(options, [&] { calls.fetch_add(1); });
    scheduler.start();
    CHECK(scheduler.running());

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (calls.load() < 2 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    CHECK(calls.load() >= 2);

    scheduler.stop();
    CHECK(!scheduler.running());
    const int after_stop = calls.load();
    std::this_thread::sleep_for(std::chrono::milliseconds{60});
    CHECK(calls.load() == after_stop);

    // trigger 立即检查，不等待完整周期。
    std::atomic<int> triggered{0};
    options.interval = std::chrono::seconds{30};
    options.check_on_start = false;
    relayup::AutoCheckScheduler manual(options, [&] { triggered.fetch_add(1); });
    manual.start();
    manual.trigger();
    const auto trigger_deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (triggered.load() < 1 && std::chrono::steady_clock::now() < trigger_deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    CHECK(triggered.load() >= 1);
    manual.stop();
}

void test_update_flow()
{
    const auto root = make_temp("update-flow");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(payload / "new.txt", "new");
    std::filesystem::create_directories(install);
    write_text(install / "old.txt", "old");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature":"test-signature",)"
        R"("release_notes":"修复崩溃",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", manifest);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = std::make_shared<TestSignatureVerifier>();
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };
    auto prompt_with = [](relayup::UpdatePromptChoice choice) {
        return [choice](const relayup::CheckResult &checked) {
            CHECK(checked.info.release_notes == "修复崩溃");
            return choice;
        };
    };

    // 稍后：保持 Available，不持久化跳过。
    {
        auto manager = make_manager();
        auto flow = relayup::run_update_flow(*manager, "1.0.0", 1,
                                             prompt_with(relayup::UpdatePromptChoice::Later));
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::Deferred);
        CHECK(flow.ok() && !flow.value().staged.has_value());
        CHECK(manager->state() == relayup::UpdateState::Available);
    }

    // 安装：完成下载/校验，产物落到 staging。
    {
        auto manager = make_manager();
        auto flow = relayup::run_update_flow(*manager, "1.0.0", 1,
                                             prompt_with(relayup::UpdatePromptChoice::Install));
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::Staged);
        CHECK(flow.ok() && flow.value().staged.has_value());
        if (flow.ok() && flow.value().staged)
            CHECK(std::filesystem::exists(flow.value().staged->payload / "new.txt"));
    }

    // 跳过：持久化 skipped_build，流程进入 UpToDate。
    {
        auto manager = make_manager();
        auto flow = relayup::run_update_flow(*manager, "1.0.0", 1,
                                             prompt_with(relayup::UpdatePromptChoice::Skip));
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::Skipped);
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }

    // 再次检查：跳过的 build 不再弹窗。
    {
        auto manager = make_manager();
        bool prompted = false;
        auto flow = relayup::run_update_flow(
            *manager, "1.0.0", 1,
            [&](const relayup::CheckResult &) {
                prompted = true;
                return relayup::UpdatePromptChoice::Install;
            });
        CHECK(flow.ok());
        CHECK(flow.ok() && flow.value().outcome == relayup::UpdateFlowOutcome::UpToDate);
        CHECK(!prompted);
    }

    remove_tree(root);
}

void test_channel_rollout()
{
    const auto root = make_temp("channel-rollout");

    auto check_case = [&](const std::string &name, int build, const std::string &extra,
                          const std::string &channel, const std::string &device_id,
                          bool expect_available) {
        const auto case_root = root / name;
        const auto feed = case_root / "feed";
        const std::string manifest =
            R"({"version":"1.1.0","build":)" + std::to_string(build) +
            R"(,"signature":"test-signature",)" + extra + R"("artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", manifest);

        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = case_root / "work";
        options.install_root = case_root / "install";
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        options.channel = channel;
        options.device_id = device_id;

        auto verifier = std::make_shared<TestSignatureVerifier>();
        relayup::UpdateManager manager(options,
                                       std::make_unique<relayup::FileSystemProvider>(feed),
                                       verifier);
        auto checked = manager.check("1.0.0", 1);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available == expect_available);
        return case_root;
    };

    // rollout 支持数字与 {"percentage": n} 两种写法。
    {
        auto parsed = relayup::parse_manifest(
            R"({"version":"1.1.0","build":2,"channel":"beta","rollout":25,)"
            R"("signature":"test-signature","artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})");
        CHECK(parsed.ok());
        CHECK(parsed.ok() && parsed.value().info.channel == "beta");
        CHECK(parsed.ok() && parsed.value().info.rollout == 25);

        auto object = relayup::parse_manifest(
            R"({"version":"1.1.0","build":2,"rollout":{"percentage":0},)"
            R"("signature":"test-signature","artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})");
        CHECK(object.ok());
        CHECK(object.ok() && object.value().info.rollout == 0);
    }

    // 渠道：不匹配不下发；未配置渠道或清单未声明渠道时都放行。
    check_case("channel-mismatch", 2, R"("channel":"beta",)", "stable", "dev-1", false);
    check_case("channel-match", 2, R"("channel":"beta",)", "beta", "dev-1", true);
    check_case("channel-unset", 2, R"("channel":"beta",)", "", "dev-1", true);
    check_case("channel-absent", 2, "", "beta", "dev-1", true);

    // 灰度：0% 不下发，100% 全量，对象写法等价。
    const auto zero = check_case("rollout-zero", 2, R"("channel":"beta","rollout":0,)",
                                 "beta", "dev-1", false);
    CHECK(!std::filesystem::exists(zero / "work" / "device-id"));
    check_case("rollout-full", 2, R"("channel":"beta","rollout":100,)", "beta", "dev-1",
               true);
    check_case("rollout-object-zero", 2,
               R"("channel":"beta","rollout":{"percentage":0},)", "beta", "dev-1", false);

    // device_id 为空时生成并持久化；重复检查必须稳定命中同一个桶。
    {
        const auto case_root = root / "device-persist";
        const auto feed = case_root / "feed";
        const std::string manifest =
            R"({"version":"1.1.0","build":2,"channel":"beta","rollout":50,)"
            R"("signature":"test-signature","artifact":{)"
            R"("url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", manifest);

        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = case_root / "work";
        options.install_root = case_root / "install";
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        options.channel = "beta";

        auto verifier = std::make_shared<TestSignatureVerifier>();
        auto make_manager = [&] {
            return std::make_unique<relayup::UpdateManager>(
                options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
        };

        auto first = make_manager()->check("1.0.0", 1);
        CHECK(first.ok());
        const std::string device_id = read_text(options.work_root / "device-id");
        CHECK(!device_id.empty());

        auto second = make_manager()->check("1.0.0", 1);
        CHECK(second.ok());
        CHECK(first.ok() && second.ok() &&
              first.value().available == second.value().available);
        CHECK(read_text(options.work_root / "device-id") == device_id);
    }

    remove_tree(root);
}

// relayup-rs 维护的共享向量（device_id|version|build → bucket）：
// C++ 侧消费同一份 JSON 逐条比对，任一实现改动都会让两端测试同时红。
void test_rollout_bucket_vectors()
{
    std::vector<std::filesystem::path> candidates;
    const char *from_env = std::getenv("RELAYUP_ROLLOUT_VECTORS");
    const bool env_set = from_env != nullptr && *from_env != '\0';
    if (env_set)
        candidates.emplace_back(from_env);
#ifdef RELAYUP_ROLLOUT_VECTORS
    candidates.emplace_back(RELAYUP_ROLLOUT_VECTORS);
#endif
    // 从仓库根目录直接运行测试二进制时的相对路径兜底。
    candidates.emplace_back("relayup-rs/crates/relayup-core/tests/vectors/rollout_buckets.json");
    candidates.emplace_back(
        "../relayup-rs/crates/relayup-core/tests/vectors/rollout_buckets.json");

    std::filesystem::path vectors_path;
    for (const auto &candidate : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(candidate, ec)) {
            vectors_path = candidate;
            break;
        }
    }
    if (vectors_path.empty()) {
        if (env_set) {
            std::cerr << "RELAYUP_ROLLOUT_VECTORS 指向的向量文件不存在: " << from_env << "\n";
            CHECK(false);
        } else {
            std::cerr << "[skip] 未找到 relayup-rs 的 rollout 共享向量，跳过跨实现一致性校验\n";
        }
        return;
    }

    auto parsed = relayup::json::parse(read_text(vectors_path));
    CHECK(parsed.ok());
    if (!parsed.ok())
        return;
    const relayup::json::Value *vectors = parsed.value().find("vectors");
    CHECK(vectors != nullptr && vectors->is_array());
    if (vectors == nullptr || !vectors->is_array())
        return;
    CHECK(!vectors->children.empty());

    int compared = 0;
    for (const auto &vector : vectors->children) {
        const relayup::json::Value *device = vector.find("device_id");
        const relayup::json::Value *version = vector.find("version");
        const relayup::json::Value *build = vector.find("build");
        const relayup::json::Value *bucket = vector.find("bucket");
        CHECK(device != nullptr && version != nullptr && build != nullptr &&
              bucket != nullptr);
        if (device == nullptr || version == nullptr || build == nullptr || bucket == nullptr)
            continue;
        const int expected = static_cast<int>(bucket->as_u64());
        const int actual = relayup::detail::rollout_bucket(
            device->as_string(), version->as_string(), static_cast<int>(build->as_u64()));
        if (actual != expected) {
            std::cerr << "rollout bucket 不一致: " << device->as_string() << "|"
                      << version->as_string() << "|" << build->as_u64() << " 期望 "
                      << expected << " 实际 " << actual << "\n";
        }
        CHECK(actual == expected);
        ++compared;
    }
    // 每条向量都必须被真正比对，避免字段缺失时静默少跑。
    CHECK(compared == static_cast<int>(vectors->children.size()));
}


} // namespace relayup_tests
