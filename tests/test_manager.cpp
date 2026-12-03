#include "relayup/path_utf8.h"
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
    const auto key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() +
        R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", make_sealed_manifest(manifest_payload, key));

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = make_feed_verifier(key);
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
    // journal 必须记录来源版本，供回滚排障；此前恒为空/0。
    CHECK(staged.ok() && staged.value().journal.from_version == "1.0.0");
    CHECK(staged.ok() && staged.value().journal.from_build == 1);
    CHECK(staged.ok() && staged.value().journal.to_build == checked.value().info.build);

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

void test_manager_handoff_policy()
{
    const auto root = make_temp("manager-handoff-policy");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    write_text(payload / "new.txt", "new");
    write_text(install / "old.txt", "old");
    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }
    const auto key = make_feed_key();
    const std::string manifest_payload =
        std::string(R"({"version":"1.1.0","build":2,"artifact":{)") +
        R"("url":"payload","size":0,"sha256":")" + tree_hash.value() +
        R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", make_sealed_manifest(manifest_payload, key));

    relayup::UpdateOptions options;
    options.product = "handoff-test";
    options.work_root = root / "work";
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.bootstrap_exe = fake_worker_source();
    options.relaunch_exe = "app";
    options.relaunch_args = {"--updated", "two words"};
    options.health_timeout = std::chrono::milliseconds{12345};
    options.keep_backups = -1;
    options.max_payload_bytes = 987654;
    options.max_payload_files = 4321;
    options.manifest_public_keys = {"rotation=test-public-key"};
    options.updater_manifest = root / "updater.json";
    options.updater_version = "1.0.0";
    options.updater_build = 7;
    options.require_platform_signature = true;
    options.require_notarization = true;
    options.require_signing_identity = true;

    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   make_feed_verifier(key));
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    if (!checked.ok()) {
        remove_tree(root);
        return;
    }
    auto staged = manager.download_and_stage(checked.value().info);
    CHECK(staged.ok());
    if (!staged.ok()) {
        remove_tree(root);
        return;
    }

    const auto args_file = root / "handoff-args";
    set_test_env("RELAYUP_TEST_ARGS_FILE", relayup::path_to_utf8(args_file));
    auto receipt = manager.apply_and_relaunch(staged.value());
    clear_test_env("RELAYUP_TEST_ARGS_FILE");
    CHECK(receipt.ok());
    if (receipt.ok())
        CHECK(relayup::wait_for_exit(receipt.value().updater_pid,
                                     std::chrono::seconds{5}).ok());
    const std::string args = read_text(args_file);
    auto has_pair = [&](std::string_view flag, const std::string &value) {
        return args.find(std::string(flag) + "\n" + value + "\n") != std::string::npos;
    };
    CHECK(has_pair("--health-timeout-ms", "12345"));
    CHECK(has_pair("--keep-backups", "-1"));
    CHECK(has_pair("--max-payload-bytes", "987654"));
    CHECK(has_pair("--max-payload-files", "4321"));
    CHECK(has_pair("--relaunch-exe", "app"));
    CHECK(has_pair("--relaunch-arg", "two words"));
    CHECK(has_pair("--public-key", "rotation=test-public-key"));
    CHECK(has_pair("--updater-manifest", relayup::path_to_utf8(options.updater_manifest)));
    CHECK(has_pair("--current-updater-version", "1.0.0"));
    CHECK(has_pair("--current-updater-build", "7"));
    CHECK(has_pair("--worker", relayup::path_to_utf8(options.updater_exe)));
    CHECK(args.find("--require-platform-signature\n") != std::string::npos);
    CHECK(args.find("--require-notarization\n") != std::string::npos);
    CHECK(args.find("--require-signing-identity\n") != std::string::npos);

    // 缺失的安装根父目录必须在 handoff 前失败，不能先拉起更新器。
    auto blocked_options = options;
    blocked_options.work_root = root / "blocked-work";
    blocked_options.install_root = root / "missing-parent" / "install";
    relayup::UpdateManager blocked(blocked_options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   make_feed_verifier(key));
    auto blocked_check = blocked.check("1.0.0", 1);
    CHECK(blocked_check.ok());
    if (!blocked_check.ok()) {
        remove_tree(root);
        return;
    }
    auto blocked_stage = blocked.download_and_stage(blocked_check.value().info);
    CHECK(blocked_stage.ok());
    if (blocked_stage.ok()) {
        auto blocked_apply = blocked.apply_and_relaunch(blocked_stage.value());
        CHECK(!blocked_apply.ok());
        CHECK(!blocked_apply.ok() &&
              blocked_apply.error().code == relayup::ErrorCode::PermissionDenied);
        CHECK(blocked.state() == relayup::UpdateState::Failed);
    }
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

void test_manifest_envelope_signature()
{
    const auto root = make_temp("manifest-envelope");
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

    // v3：清单 payload 不再携带 signature/signature_url，签名只存在于信封层。
    const std::string manifest =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"payload","size":0,"sha256":")" + tree_hash.value() + R"("}})";
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    const std::string envelope = make_sealed_manifest(manifest, key.value());
    if (!signature.ok() || envelope.empty()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.json", envelope + "\n");

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = make_feed_verifier(key.value());
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);

    // 信封解析层：签名从信封绑定到 ManifestBundle；未声明 key_id 时保持为空。
    auto bundle = relayup::parse_manifest_envelope(envelope);
    CHECK(bundle.ok());
    CHECK(bundle.ok() && bundle.value().raw == manifest);
    CHECK(bundle.ok() && bundle.value().info.signature == signature.value());
    CHECK(bundle.ok() && bundle.value().info.key_id.empty());

    // 显式声明 key_id：解析后原样带上，验签只接受同 id 的可信公钥。
    const std::string key_id = relayup::ed25519_key_id(key.value().public_key);
    const std::string pinned = make_sealed_manifest(manifest, key.value(), key_id);
    auto pinned_bundle = relayup::parse_manifest_envelope(pinned);
    CHECK(pinned_bundle.ok());
    CHECK(pinned_bundle.ok() && pinned_bundle.value().info.key_id == key_id);
    CHECK(pinned_bundle.ok() && pinned_bundle.value().info.signature == signature.value());
    CHECK(relayup::Ed25519Verifier(key.value().public_key, key_id)
              .verify_with_key_id(key_id, manifest, signature.value())
              .ok());
    CHECK(!relayup::Ed25519Verifier(key.value().public_key, "other-key")
               .verify_with_key_id(key_id, manifest, signature.value())
               .ok());

    // 裸清单（旧 v2 形态）不再是合法信封：必须拒绝，绝不回退到分离签名文件。
    write_text(feed / "manifest.json", manifest);
    auto detached = manager.check("1.0.0", 1);
    CHECK(!detached.ok());
    write_text(feed / "manifest.json", envelope + "\n");

    // 改动 payload 但保留旧签名：必须验签失败。
    const std::string other =
        R"({"version":"1.1.0","build":3,"artifact":{)"
        R"("url":"payload","size":0,"sha256":")" + tree_hash.value() + R"("}})";
    auto tampered_bundle = relayup::parse_manifest(other);
    CHECK(tampered_bundle.ok());
    auto tampered_envelope = relayup::json::parse(envelope);
    CHECK(tampered_envelope.ok());
    std::string tampered_text = envelope;
    if (tampered_envelope.ok() && tampered_bundle.ok()) {
        auto encoded = relayup::base64_encode(other);
        CHECK(encoded.ok());
        if (encoded.ok()) {
            tampered_envelope.value().set(
                "payload_b64", relayup::json::Value::make_string(encoded.take()));
            tampered_text = relayup::json::dump(tampered_envelope.value());
        }
    }
    write_text(feed / "manifest.json", tampered_text);
    auto tampered = manager.check("1.0.0", 1);
    CHECK(!tampered.ok());
    CHECK(!tampered.ok() &&
          tampered.error().code == relayup::ErrorCode::SignatureInvalid);

    // 缺少 signature_b64：必须拒绝，而不是回退到空签名。
    auto no_signature = relayup::json::parse(envelope);
    CHECK(no_signature.ok());
    if (no_signature.ok()) {
        no_signature.value().set("signature_b64", relayup::json::Value::make_string(""));
        write_text(feed / "manifest.json", relayup::json::dump(no_signature.value()));
        auto missing = manager.check("1.0.0", 1);
        CHECK(!missing.ok());
    }

    // 非规范 base64（填充位残留）：拒绝，杜绝同一份 payload 的多种拼写。
    CHECK(!relayup::parse_envelope(R"({"relayup":1,"payload_b64":"QB==",)"
                                   R"("signature_b64":")" + signature.value() + R"("})")
               .ok());
    // 签名不是 64 字节：拒绝。
    CHECK(!relayup::parse_envelope(R"({"relayup":1,"payload_b64":"QQ==",)"
                                   R"("signature_b64":"AAAA"})")
               .ok());
    // 信封版本必须匹配。
    CHECK(!relayup::parse_envelope(R"({"relayup":2,"payload_b64":"QQ==",)"
                                   R"("signature_b64":")" + signature.value() + R"("})")
               .ok());

    remove_tree(root);
}

void test_downgrade_protection()
{
    const auto root = make_temp("downgrade-protection");
    const auto feed = root / "feed";
    const auto work = root / "work";

    const auto feed_key = make_feed_key();
    auto write_manifest = [&](int build) {
        const std::string payload =
            R"({"version":"1.2.0","build":)" + std::to_string(build) +
            R"(,"artifact":{"url":"payload","size":0,"sha256":")" +
            std::string(64, 'a') + R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", make_sealed_manifest(payload, feed_key));
    };

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = make_feed_verifier(feed_key);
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

// 撤版语义：客户端永不降级；线上低于本地要给独立原因，
// 「已是最新」不降级但原因为空；线上更高（即使树哈希不同）照常下发并触发下载。
void test_revocation_semantics()
{
    const auto root = make_temp("revocation-semantics");
    const auto feed = root / "feed";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(install / "app.txt", "current");
    write_text(feed / "payload" / "app.txt", "next");

    auto tree_hash = relayup::sha256_tree(feed / "payload");
    CHECK(tree_hash.ok());

    const auto feed_key = make_feed_key();
    auto write_manifest = [&](const std::string &version, int build) {
        const std::string payload =
            R"({"version":")" + version + R"(","build":)" + std::to_string(build) +
            R"(,"artifact":{"url":"payload","size":0,"sha256":")" +
            tree_hash.value() + R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", make_sealed_manifest(payload, feed_key));
    };

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = make_feed_verifier(feed_key);
    auto make_manager = [&] {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(feed), verifier);
    };

    // 1) 本地高于线上：不降级，原因可区分，且状态不是 Available、无法触发下载。
    write_manifest("1.0.0", 10);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.2.0", 30);
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(checked.ok() &&
              checked.value().unavailable_reason.find("线上版本低于本地") !=
                  std::string::npos);
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
        auto staged = manager->download_and_stage(checked.value().info);
        CHECK(!staged.ok());
        CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::InvalidState);
    }

    // 2) 本地与线上相等：已是最新，原因保持为空（与撤版场景区分）。
    write_manifest("1.2.0", 30);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.2.0", 30);
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(checked.ok() && checked.value().unavailable_reason.empty());
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
        auto staged = manager->download_and_stage(checked.value().info);
        CHECK(!staged.ok());
        CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::InvalidState);
    }

    // 3) 线上更高但树哈希不同：照常下发并真正触发下载/暂存。
    write_manifest("1.3.0", 31);
    {
        auto manager = make_manager();
        auto checked = manager->check("1.2.0", 30);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        CHECK(checked.ok() && checked.value().unavailable_reason.empty());
        CHECK(manager->state() == relayup::UpdateState::Available);
        auto staged = manager->download_and_stage(checked.value().info);
        CHECK(staged.ok());
        CHECK(manager->state() == relayup::UpdateState::Staged);
        CHECK(staged.ok() && read_text(staged.value().payload / "app.txt") == "next");
    }

    remove_tree(root);
}


} // namespace relayup_tests
