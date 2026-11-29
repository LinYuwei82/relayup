#include "test_support.h"

namespace relayup_tests {

void test_missing_manifest()
{
    const auto root = make_temp("missing-manifest");
    const auto feed = root / "feed";
    std::filesystem::create_directories(feed);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    relayup::UpdateManager manager(options, std::make_unique<relayup::FileSystemProvider>(feed),
                                   std::make_shared<TestSignatureVerifier>());
    auto checked = manager.check("1.0.0", 1);
    CHECK(!checked.ok());
    CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::NotFound);
    CHECK(manager.state() == relayup::UpdateState::Failed);

    remove_tree(root);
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

    auto verifier = std::make_shared<TestSignatureVerifier>();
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

    remove_tree(root);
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

void test_ed25519_signing()
{
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok())
        return;

    auto signature = relayup::ed25519_sign(key.value(), "hello relayup");
    CHECK(signature.ok());
    if (!signature.ok())
        return;

    auto verifier = relayup::Ed25519Verifier::from_base64(key.value().public_key_base64());
    CHECK(verifier.ok());
    if (verifier.ok()) {
        CHECK(verifier.value().verify("hello relayup", signature.value()).ok());
        CHECK(!verifier.value().verify("hello relayup!", signature.value()).ok());
    }

    // 私钥可还原出同一公钥；Ed25519 是确定性签名，结果必须完全一致。
    auto restored =
        relayup::ed25519_keypair_from_secret_base64(key.value().secret_key_base64());
    CHECK(restored.ok());
    if (restored.ok()) {
        CHECK(restored.value().public_key_base64() == key.value().public_key_base64());
        auto again = relayup::ed25519_sign(restored.value(), "hello relayup");
        CHECK(again.ok());
        CHECK(again.ok() && again.value() == signature.value());
    }

    auto encoded = relayup::base64_encode("relayup");
    CHECK(encoded.ok());
    if (encoded.ok()) {
        CHECK(encoded.value() == "cmVsYXl1cA==");
        auto decoded = relayup::base64_decode(encoded.value());
        CHECK(decoded.ok());
        CHECK(decoded.ok() &&
              std::string(decoded.value().begin(), decoded.value().end()) == "relayup");
    }
}

void test_manifest_detached_signature()
{
    const auto root = make_temp("manifest-detached");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    write_text(payload / "new.txt", "new");
    write_text(install / "old.txt", "old");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"signature_url":"manifest.sig","artifact":{)"
        R"("url":"payload","size":0,"sha256":")" + tree_hash.value() + R"("}})";
    write_text(feed / "manifest.json", manifest);
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    if (!signature.ok()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.sig", signature.value() + "\n");

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();
    options.health_file = "health";

    auto verifier =
        std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);

    // 改动清单但保留旧签名：必须验签失败。
    write_text(feed / "manifest.json", manifest + " ");
    auto tampered = manager.check("1.0.0", 1);
    CHECK(!tampered.ok());
    CHECK(!tampered.ok() &&
          tampered.error().code == relayup::ErrorCode::SignatureInvalid);

    // 签名文件缺失：必须拒绝，而不是回退到空签名。
    write_text(feed / "manifest.json", manifest);
    std::filesystem::remove(feed / "manifest.sig");
    auto missing = manager.check("1.0.0", 1);
    CHECK(!missing.ok());
    CHECK(!missing.ok() && missing.error().code == relayup::ErrorCode::NotFound);

    remove_tree(root);
}

void test_downgrade_protection()
{
    const auto root = make_temp("downgrade-protection");
    const auto feed = root / "feed";
    const auto work = root / "work";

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
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = std::make_shared<TestSignatureVerifier>();
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };

    // 首次看到 build 30：接受并持久化。
    write_manifest(30);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 回放到 build 25：高于当前 20，但低于已见最高 30，必须拒绝。
    write_manifest(25);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::DowngradeRejected);
    }

    // 更高 build 35：接受并刷新状态。
    write_manifest(35);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 回放到 32：仍低于最新已见 35，拒绝。
    write_manifest(32);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::DowngradeRejected);
    }

    // 当前版本已经更高时，旧清单只算 UpToDate，不当作降级攻击。
    write_manifest(10);
    {
        auto manager = make_manager();
        auto checked = manager->check("9.0.0", 100);
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
    }

    // 状态文件损坏：fail closed，不能静默放行。
    write_text(work / "update-state.json", "not json");
    write_manifest(40);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.1.0", 20);
        CHECK(!checked.ok());
        CHECK(!checked.ok() && checked.error().code == relayup::ErrorCode::Internal);
    }

    remove_tree(root);
}


} // namespace relayup_tests
