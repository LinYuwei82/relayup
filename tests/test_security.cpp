#include "test_support.h"

#include "relayup/path_utf8.h"

#include <cstddef>

namespace relayup_tests {

void test_journal_manifest_binding()
{
    const auto root = make_temp("journal-binding");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(payload / "new.txt", "new");
    write_text(install / "old.txt", "old");
    copy_fake_worker(payload / fake_relaunch_name());
    copy_fake_worker(install / fake_relaunch_name());

    auto tree_hash = relayup::sha256_tree(payload);
    auto key = relayup::generate_ed25519_keypair();
    CHECK(tree_hash.ok());
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    const std::string envelope = make_sealed_manifest(manifest, key.value());
    if (!signature.ok() || envelope.empty()) {
        remove_tree(root);
        return;
    }
    // v3：manifest.json 就是统一信封，签名域是 payload 原始字节。
    write_text(feed / "manifest.json", envelope + "\n");

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = fake_relaunch_name();
    options.manifest_public_key = key.value().public_key_base64();

    auto verifier = std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);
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

    // journal 必须携带验签通过的清单原始字节与签名。
    CHECK(!staged.value().journal.manifest_raw.empty());
    CHECK(staged.value().journal.manifest_raw == manifest);
    CHECK(!staged.value().journal.manifest_signature.empty());

    auto apply = make_test_policy(options, staged.value().payload);
    apply.manifest_public_key.clear();
    apply.manifest_public_keys.clear();

    // 1. 有绑定但更新器没有公钥：fail closed。
    auto no_key = relayup::apply_journal(staged.value().journal, staged.value().journal_path,
                                         apply);
    CHECK(!no_key.ok());
    CHECK(!no_key.ok() && no_key.error().code == relayup::ErrorCode::InvalidJournal);
    CHECK(std::filesystem::exists(install / "old.txt"));

    apply.manifest_public_key = key.value().public_key_base64();

    // 2. 改动清单原始字节：验签失败。
    {
        auto tampered = staged.value().journal;
        tampered.manifest_raw += " ";
        auto result = relayup::apply_journal(tampered, staged.value().journal_path, apply);
        CHECK(!result.ok());
        CHECK(!result.ok() && result.error().code == relayup::ErrorCode::InvalidJournal);
    }

    // 3. 改动 journal 版本：与签名清单不一致。
    {
        auto tampered = staged.value().journal;
        tampered.to_version = "9.9.9";
        auto result = relayup::apply_journal(tampered, staged.value().journal_path, apply);
        CHECK(!result.ok());
        CHECK(!result.ok() && result.error().code == relayup::ErrorCode::InvalidJournal);
    }

    // 4. 改动 journal 产物哈希：与签名清单不一致。
    {
        auto tampered = staged.value().journal;
        tampered.artifact_sha256 = std::string(64, '0');
        auto result = relayup::apply_journal(tampered, staged.value().journal_path, apply);
        CHECK(!result.ok());
        CHECK(!result.ok() && result.error().code == relayup::ErrorCode::InvalidJournal);
    }

    // 5. 用另一把公钥：验签失败。
    {
        auto other_key = relayup::generate_ed25519_keypair();
        CHECK(other_key.ok());
        if (other_key.ok()) {
            auto wrong = apply;
            wrong.manifest_public_key = other_key.value().public_key_base64();
            auto result =
                relayup::apply_journal(staged.value().journal, staged.value().journal_path, wrong);
            CHECK(!result.ok());
            CHECK(!result.ok() &&
                  result.error().code == relayup::ErrorCode::SignatureInvalid);
        }
    }

    // 6. 正确的公钥：正常提交。
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto applied = relayup::apply_journal(staged.value().journal, staged.value().journal_path,
                                          apply);
    clear_test_env("RELAYUP_FAKE_MODE");
    if (!applied.ok())
        std::cerr << "journal binding apply error: " << applied.error().message << "\n";
    CHECK(applied.ok());
    CHECK(std::filesystem::exists(install / "new.txt"));
    CHECK(!std::filesystem::exists(install / "old.txt"));

    remove_tree(root);
}

void test_key_rotation()
{
    const auto root = make_temp("key-rotation");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    const auto work = root / "work";
    write_text(payload / "new.txt", "new");
    write_text(install / "old.txt", "old");
    copy_fake_worker(payload / fake_relaunch_name());
    copy_fake_worker(install / fake_relaunch_name());

    auto tree_hash = relayup::sha256_tree(payload);
    auto key_old = relayup::generate_ed25519_keypair();
    auto key_new = relayup::generate_ed25519_keypair();
    CHECK(tree_hash.ok());
    CHECK(key_old.ok());
    CHECK(key_new.ok());
    if (!tree_hash.ok() || !key_old.ok() || !key_new.ok()) {
        remove_tree(root);
        return;
    }

    const std::string old_id = "release-2025-a";
    const std::string new_id = "release-2026-b";
    const std::string old_spec = old_id + "=" + key_old.value().public_key_base64();
    const std::string new_spec = new_id + "=" + key_new.value().public_key_base64();

    // 公钥规格解析：id、吊销前缀、非法输入。
    {
        auto parsed = relayup::parse_ed25519_public_key(old_spec);
        CHECK(parsed.ok());
        CHECK(parsed.ok() && parsed.value().id == old_id);
        CHECK(parsed.ok() && !parsed.value().revoked);
        auto revoked_spec = relayup::parse_ed25519_public_key("!" + new_spec);
        CHECK(revoked_spec.ok() && revoked_spec.value().revoked);
        CHECK(revoked_spec.ok() && revoked_spec.value().id == new_id);
        CHECK(!relayup::parse_ed25519_public_key("").ok());
        CHECK(!relayup::parse_ed25519_public_key("id=").ok());
    }

    // key_id 只在信封层声明；payload 里再出现就是旧协议。
    const std::string manifest =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    auto signature = relayup::ed25519_sign(key_old.value(), manifest);
    CHECK(signature.ok());
    const std::string envelope = make_sealed_manifest(manifest, key_old.value(), old_id);
    if (!signature.ok() || envelope.empty()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.json", envelope + "\n");
    // 裸 payload 形态的清单：v3 解析器直接拒绝。
    CHECK(!relayup::parse_manifest_envelope(manifest).ok());

    // 轮换重叠期：新旧两把密钥都可信。
    auto ring = relayup::Ed25519Keyring::from_specs({old_spec, new_spec});
    CHECK(ring.ok());
    if (!ring.ok()) {
        remove_tree(root);
        return;
    }

    // 声明 key_id：只接受同 id 的密钥。
    auto identified =
        ring.value().verify_with_key_id(old_id, manifest, signature.value());
    CHECK(identified.ok());
    CHECK(identified.ok() && identified.value() == old_id);
    auto unknown =
        ring.value().verify_with_key_id("release-2024-z", manifest, signature.value());
    CHECK(!unknown.ok());
    CHECK(!unknown.ok() && unknown.error().code == relayup::ErrorCode::SignatureInvalid);

    // 没有 key_id 的旧清单：依次尝试未吊销密钥。
    auto legacy = ring.value().verify_with_key_id({}, manifest, signature.value());
    CHECK(legacy.ok());
    CHECK(legacy.ok() && legacy.value() == old_id);

    // 旧密钥吊销后：声明旧 id 直接拒绝，旧清单也不再回退到旧密钥。
    auto revoked_ring = relayup::Ed25519Keyring::from_specs({"!" + old_spec, new_spec});
    CHECK(revoked_ring.ok());
    if (revoked_ring.ok()) {
        auto revoked = revoked_ring.value().verify_with_key_id(old_id, manifest,
                                                                signature.value());
        CHECK(!revoked.ok());
        CHECK(!revoked.ok() &&
              revoked.error().code == relayup::ErrorCode::SignatureInvalid);
        CHECK(!revoked_ring.value().verify(manifest, signature.value()).ok());
    }

    // 重复 key id 必须拒绝，避免验签歧义。
    CHECK(!relayup::Ed25519Keyring::from_specs({old_spec, old_spec}).ok());

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = fake_relaunch_name();
    options.manifest_public_keys = {old_spec, new_spec};

    auto verifier = std::make_shared<relayup::Ed25519Keyring>(ring.value());
    relayup::UpdateManager manager(options, std::make_unique<relayup::FileSystemProvider>(feed),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    CHECK(checked.ok() && checked.value().available);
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
    CHECK(staged.value().journal.manifest_key_id == old_id);
    auto reread = relayup::read_journal(staged.value().journal_path);
    CHECK(reread.ok());
    CHECK(reread.ok() && reread.value().manifest_key_id == old_id);

    // C ABI：多公钥创建入口可用。
    {
        const std::string feed_root = feed.string();
        const std::string work_root = (root / "work-ffi").string();
        const std::string install_root = install.string();
        const std::string updater = noop_executable().string();
        relayup_options ffi_options{};
        ffi_options.abi_version = RELAYUP_ABI_VERSION;
        ffi_options.struct_size = sizeof(ffi_options);
        ffi_options.product = "ffi-rotation";
        ffi_options.work_root = work_root.c_str();
        ffi_options.install_root = install_root.c_str();
        ffi_options.updater_exe = updater.c_str();
        ffi_options.relaunch_exe = "app";
        ffi_options.keep_backups = 1;
        relayup_provider_options provider{};
        provider.abi_version = RELAYUP_ABI_VERSION;
        provider.struct_size = sizeof(provider);
        provider.kind = RELAYUP_PROVIDER_FILESYSTEM;
        provider.root = feed_root.c_str();
        const char *keys[] = {old_spec.c_str(), new_spec.c_str()};
        relayup_error error{};
        relayup_manager *ffi_manager = relayup_manager_create_with_keys(
            &ffi_options, &provider, keys, 2, &error);
        CHECK(ffi_manager != nullptr);
        if (ffi_manager) {
            relayup_check_result result{};
            CHECK(relayup_manager_check(ffi_manager, "1.0.0", 1, &result, &error) ==
                  RELAYUP_ERROR_NONE);
            CHECK(result.available == 1);
            relayup_check_result_free(&result);
            relayup_manager_destroy(ffi_manager);
        } else {
            std::cerr << "ffi keyring create error: "
                      << (error.message ? error.message : "") << "\n";
            relayup_error_free(&error);
        }
    }

    auto apply = make_test_policy(options, staged.value().payload);

    // 更新器只信任新密钥：journal 声明的旧 key id 必须被拒绝。
    apply.manifest_public_keys = {new_spec};
    auto wrong_key = relayup::apply_journal(staged.value().journal, staged.value().journal_path,
                                            apply);
    CHECK(!wrong_key.ok());
    CHECK(!wrong_key.ok() &&
          wrong_key.error().code == relayup::ErrorCode::SignatureInvalid);
    CHECK(std::filesystem::exists(install / "old.txt"));

    // 轮换期同时提供新旧密钥：正常提交。
    apply.manifest_public_keys = {old_spec, new_spec};
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto applied = relayup::apply_journal(staged.value().journal, staged.value().journal_path,
                                          apply);
    clear_test_env("RELAYUP_FAKE_MODE");
    if (!applied.ok())
        std::cerr << "key rotation apply error: " << applied.error().message << "\n";
    CHECK(applied.ok());
    CHECK(std::filesystem::exists(install / "new.txt"));

    remove_tree(root);
}

void test_ffi()
{
    const auto root = make_temp("ffi");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    write_text(payload / "app.txt", "v2");
    write_text(install / "app.txt", "v1");

    auto tree_hash = relayup::sha256_tree(payload);
    auto key = relayup::generate_ed25519_keypair();
    CHECK(tree_hash.ok());
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"release_notes":"修复若干问题",)"
        R"("release_notes_url":"https://example.com/notes",)"
        R"("artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    const std::string envelope = make_sealed_manifest(manifest, key.value());
    if (!signature.ok() || envelope.empty()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.json", envelope + "\n");

    const std::string feed_root = feed.string();
    const std::string work = (root / "work").string();
    const std::string install_root = install.string();
    const std::string updater = noop_executable().string();
    const std::string public_key = key.value().public_key_base64();

    relayup_options options{};
    options.abi_version = RELAYUP_ABI_VERSION;
    options.struct_size = sizeof(options);
    options.product = "ffi";
    options.work_root = work.c_str();
    options.install_root = install_root.c_str();
    options.updater_exe = updater.c_str();
    options.relaunch_exe = "app";
    options.keep_backups = 1;

    relayup_provider_options provider{};
    provider.abi_version = RELAYUP_ABI_VERSION;
    provider.struct_size = sizeof(provider);
    provider.kind = RELAYUP_PROVIDER_FILESYSTEM;
    provider.root = feed_root.c_str();

    relayup_error error{};
    relayup_manager *manager =
        relayup_manager_create(&options, &provider, public_key.c_str(), &error);
    CHECK(manager != nullptr);
    if (!manager) {
        std::cerr << "ffi create error: " << (error.message ? error.message : "") << "\n";
        relayup_error_free(&error);
        remove_tree(root);
        return;
    }

    relayup_check_result checked{};
    CHECK(relayup_manager_check(manager, "1.0.0", 1, &checked, &error) ==
          RELAYUP_ERROR_NONE);
    CHECK(checked.available == 1);
    CHECK(checked.version && std::string(checked.version) == "1.1.0");
    CHECK(checked.build == 2);
    CHECK(checked.release_notes && std::string(checked.release_notes) == "修复若干问题");
    CHECK(checked.release_notes_url &&
          std::string(checked.release_notes_url) == "https://example.com/notes");
    CHECK(checked.unavailable_reason && std::string(checked.unavailable_reason).empty());
    relayup_check_result_free(&checked);

    int progress_calls = 0;
    const auto progress = [](std::uint64_t, std::uint64_t, void *user) {
        ++*static_cast<int *>(user);
    };
    CHECK(relayup_manager_download_and_stage(manager, progress, &progress_calls, &error) ==
          RELAYUP_ERROR_NONE);
    CHECK(progress_calls > 0);
    CHECK(std::string(relayup_manager_journal_path(manager)).size() > 0);
    CHECK(relayup_manager_state(manager) == RELAYUP_STATE_STAGED);

    std::uint64_t pid = 0;
    CHECK(relayup_manager_apply_and_relaunch(manager, &pid, &error) == RELAYUP_ERROR_NONE);
    CHECK(pid != 0);
    CHECK(relayup_manager_state(manager) == RELAYUP_STATE_EXITED);
#ifdef _WIN32
    CHECK(relayup::wait_for_exit(pid, std::chrono::seconds(5)).ok());
#endif
    relayup_manager_destroy(manager);

    // 健康报告导出必须通过 relayup_error 返回错误，且释放后清空所有权字段。
    clear_test_env("RELAYUP_HEALTH_ENDPOINT");
    clear_test_env("RELAYUP_UPDATE_ID");
    clear_test_env("RELAYUP_HEALTH_NONCE");
    relayup_error report_error{};
    CHECK(relayup_report_update_ready(2, &report_error) == RELAYUP_ERROR_INVALID_STATE);
    CHECK(report_error.message && report_error.message[0] != '\0');
    CHECK(report_error.stage && std::string(report_error.stage) == "health-client");
    relayup_error_free(&report_error);
    CHECK(report_error.message == nullptr && report_error.stage == nullptr);
    CHECK(relayup_report_update_failure(2, "boot failed", &report_error) ==
          RELAYUP_ERROR_INVALID_STATE);
    CHECK(report_error.message && report_error.message[0] != '\0');
    relayup_error_free(&report_error);

    // ABI 4 及更早的结构体不读取截断的旧结构，避免把缺失的健康策略当成默认值。
    options.struct_size = offsetof(relayup_options, bootstrap_exe);
    options.bootstrap_exe = reinterpret_cast<const char *>(0x1);
    relayup_error legacy_error{};
    relayup_manager *legacy =
        relayup_manager_create(&options, &provider, public_key.c_str(), &legacy_error);
    CHECK(legacy == nullptr);
    CHECK(legacy_error.code == RELAYUP_ERROR_UNSUPPORTED);
    relayup_error_free(&legacy_error);

    // 0.3.1 尾部追加降级开关后，旧 0.3.0 的 struct_size 仍必须可用。
    options.bootstrap_exe = nullptr;
    options.struct_size = offsetof(relayup_options, allow_untrusted_platform_signature);
    relayup_error compat_error{};
    relayup_manager *compat =
        relayup_manager_create(&options, &provider, public_key.c_str(), &compat_error);
    CHECK(compat != nullptr);
    relayup_manager_destroy(compat);
    relayup_error_free(&compat_error);
    options.struct_size = sizeof(options);
    options.bootstrap_exe = nullptr;

    // 0.5.0 尾部追加保留清单：旧 struct_size 截止在降级开关的调用方即使把新字段位
    // 放成野指针也不能被读——库只解引用 struct_size 覆盖到的部分。
    {
        relayup_options legacy_preserve = options;
        legacy_preserve.struct_size = offsetof(relayup_options, preserved_paths);
        legacy_preserve.preserved_paths = reinterpret_cast<const char *const *>(0x1);
        legacy_preserve.preserved_len = 8;
        relayup_error legacy_preserve_error{};
        relayup_manager *legacy_preserve_manager = relayup_manager_create(
            &legacy_preserve, &provider, public_key.c_str(), &legacy_preserve_error);
        CHECK(legacy_preserve_manager != nullptr);
        relayup_manager_destroy(legacy_preserve_manager);
        relayup_error_free(&legacy_preserve_error);
    }

    // 完整 struct_size 下新字段被读取：create 不校验保留清单形状（校验在 apply/stage 的
    // 策略门禁里），这里只断言复制路径本身不因空数组/非法项在 ABI 边界上炸掉。
    {
        static const char *const preserved_ok[] = {"data/app.db"};
        relayup_options with_preserve = options;
        with_preserve.preserved_paths = preserved_ok;
        with_preserve.preserved_len = 1;
        relayup_error preserve_error{};
        relayup_manager *preserve_manager =
            relayup_manager_create(&with_preserve, &provider, public_key.c_str(), &preserve_error);
        CHECK(preserve_manager != nullptr);
        relayup_manager_destroy(preserve_manager);
        relayup_error_free(&preserve_error);

        with_preserve.preserved_paths = nullptr;
        with_preserve.preserved_len = 3;
        relayup_error null_list_error{};
        relayup_manager *null_list_manager =
            relayup_manager_create(&with_preserve, &provider, public_key.c_str(), &null_list_error);
        CHECK(null_list_manager != nullptr);
        relayup_manager_destroy(null_list_manager);
        relayup_error_free(&null_list_error);
    }

    // 更新器本身由 noop 代替，替换动作由 applier 单测覆盖；这里只验证 ABI 流程。

    // 空公钥必须 fail closed。
    relayup_error create_error{};
    CHECK(relayup_manager_create(&options, &provider, "", &create_error) == nullptr);
    CHECK(create_error.code == RELAYUP_ERROR_INVALID_MANIFEST);
    relayup_error_free(&create_error);

    // ABI 5 追加的 provider 字段：旧 struct_size 仍兼容，新字段被正确读取。
    {
        relayup_provider_options legacy_provider = provider;
        legacy_provider.struct_size = offsetof(relayup_provider_options, spki_pins);
        relayup_error legacy_provider_error{};
        relayup_manager *legacy_provider_manager =
            relayup_manager_create(&options, &legacy_provider, public_key.c_str(),
                                   &legacy_provider_error);
        CHECK(legacy_provider_manager != nullptr);
        relayup_manager_destroy(legacy_provider_manager);
        relayup_error_free(&legacy_provider_error);
    }

    // 非法 SPKI pin 通过 C ABI 传入后，check 返回 Unsupported，不能被静默忽略。
    {
        const char *pins[] = {"not-a-valid-pin"};
        relayup_provider_options http_provider{};
        http_provider.abi_version = RELAYUP_ABI_VERSION;
        http_provider.struct_size = sizeof(http_provider);
        http_provider.kind = RELAYUP_PROVIDER_HTTP;
        http_provider.manifest_url = "https://example.com/manifest.json";
        const std::string cache = (root / "http-cache").string();
        http_provider.cache_root = cache.c_str();
        http_provider.require_https = 1;
        http_provider.spki_pins = pins;
        http_provider.spki_pins_len = 1;
        http_provider.proxy_mode = 2; // Direct
        http_provider.use_system_proxy = 0;

        relayup_error http_error{};
        relayup_manager *http_manager = relayup_manager_create(
            &options, &http_provider, public_key.c_str(), &http_error);
        CHECK(http_manager != nullptr);
        if (http_manager) {
            relayup_check_result http_checked{};
            const auto rc = relayup_manager_check(http_manager, "1.0.0", 1,
                                                  &http_checked, &http_error);
            CHECK(rc == RELAYUP_ERROR_UNSUPPORTED);
            relayup_check_result_free(&http_checked);
            relayup_manager_destroy(http_manager);
        }
        relayup_error_free(&http_error);
    }

    remove_tree(root);
}

void test_ffi_skip_and_notes()
{
    const auto root = make_temp("ffi-skip");
    const auto feed = root / "feed";
    const auto payload = feed / "payload";
    const auto install = root / "install";
    write_text(payload / "app.txt", "v2");
    write_text(install / "app.txt", "v1");

    auto tree_hash = relayup::sha256_tree(payload);
    auto key = relayup::generate_ed25519_keypair();
    CHECK(tree_hash.ok());
    CHECK(key.ok());
    if (!tree_hash.ok() || !key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.1.0","build":2,"release_notes":"notes",)"
        R"("release_notes_url":"https://example.com/n",)"
        R"("artifact":{)"
        R"("url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"("}})";
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    const std::string envelope = make_sealed_manifest(manifest, key.value());
    if (!signature.ok() || envelope.empty()) {
        remove_tree(root);
        return;
    }
    write_text(feed / "manifest.json", envelope + "\n");

    const std::string feed_root = feed.string();
    const std::string work = (root / "work").string();
    const std::string install_root = install.string();
    const std::string updater = noop_executable().string();
    const std::string public_key = key.value().public_key_base64();

    relayup_options options{};
    options.abi_version = RELAYUP_ABI_VERSION;
    options.struct_size = sizeof(options);
    options.product = "ffi";
    options.work_root = work.c_str();
    options.install_root = install_root.c_str();
    options.updater_exe = updater.c_str();
    options.relaunch_exe = "app";
    options.keep_backups = 1;

    relayup_provider_options provider{};
    provider.abi_version = RELAYUP_ABI_VERSION;
    provider.struct_size = sizeof(provider);
    provider.kind = RELAYUP_PROVIDER_FILESYSTEM;
    provider.root = feed_root.c_str();

    relayup_error error{};
    relayup_manager *manager =
        relayup_manager_create(&options, &provider, public_key.c_str(), &error);
    CHECK(manager != nullptr);
    if (!manager) {
        relayup_error_free(&error);
        remove_tree(root);
        return;
    }

    relayup_check_result checked{};
    CHECK(relayup_manager_check(manager, "1.0.0", 1, &checked, &error) ==
          RELAYUP_ERROR_NONE);
    CHECK(checked.available == 1);
    CHECK(checked.release_notes && std::string(checked.release_notes) == "notes");
    CHECK(checked.release_notes_url &&
          std::string(checked.release_notes_url) == "https://example.com/n");
    relayup_check_result_free(&checked);

    // 跳过后重新 check：不再下发，并给出可读原因。
    CHECK(relayup_manager_skip(manager, 2, "1.1.0", &error) == RELAYUP_ERROR_NONE);
    relayup_check_result skipped{};
    CHECK(relayup_manager_check(manager, "1.0.0", 1, &skipped, &error) ==
          RELAYUP_ERROR_NONE);
    CHECK(skipped.available == 0);
    CHECK(skipped.unavailable_reason &&
          std::string(skipped.unavailable_reason) == "已跳过该版本");
    relayup_check_result_free(&skipped);

    // skip 会清空最近一次 check/stage，避免继续下载已跳过的版本。
    CHECK(relayup_manager_download_and_stage(manager, nullptr, nullptr, &error) ==
          RELAYUP_ERROR_INVALID_STATE);

    relayup_error_free(&error);
    relayup_manager_destroy(manager);
    remove_tree(root);
}

void test_ffi_missing_manifest()
{
    const auto root = make_temp("ffi-missing");
    const auto feed = root / "feed";
    std::filesystem::create_directories(feed);

    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok()) {
        remove_tree(root);
        return;
    }
    const std::string work = (root / "work").string();
    const std::string install = (root / "install").string();
    const std::string updater = noop_executable().string();
    const std::string feed_root = feed.string();
    const std::string device_id;
    const std::string public_key = key.value().public_key_base64();

    // C ABI 默认值：state_file/channel 为空指针，device_id 为空字符串。
    relayup_options options{};
    options.abi_version = RELAYUP_ABI_VERSION;
    options.struct_size = sizeof(options);
    options.product = "ffi";
    options.work_root = work.c_str();
    options.install_root = install.c_str();
    options.updater_exe = updater.c_str();
    options.relaunch_exe = "app";
    options.keep_backups = 1;
    options.device_id = device_id.c_str();

    relayup_provider_options provider{};
    provider.abi_version = RELAYUP_ABI_VERSION;
    provider.struct_size = sizeof(provider);
    provider.kind = RELAYUP_PROVIDER_FILESYSTEM;
    provider.root = feed_root.c_str();

    relayup_error error{};
    relayup_manager *manager =
        relayup_manager_create(&options, &provider, public_key.c_str(), &error);
    CHECK(manager != nullptr);
    if (!manager) {
        relayup_error_free(&error);
        remove_tree(root);
        return;
    }

    relayup_check_result checked{};
    const auto rc = relayup_manager_check(manager, "1.0.0", 1, &checked, &error);
    CHECK(rc == RELAYUP_ERROR_NOT_FOUND);
    CHECK(relayup_manager_state(manager) == RELAYUP_STATE_FAILED);
    relayup_error_free(&error);
    relayup_manager_destroy(manager);
    remove_tree(root);
}

void test_self_update_ed25519()
{
    const auto root = make_temp("self-update-ed25519");
    const auto work = root / "work";
    const auto feed = root / "feed";
    std::filesystem::create_directories(work);

    const std::string artifact_bytes = "new-updater-binary";
    write_text(feed / "relayup-1.2.0", artifact_bytes);

    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok()) {
        remove_tree(root);
        return;
    }

    const std::string manifest =
        R"({"version":"1.2.0","build":5,"artifact":{)"
        R"("url":"relayup-1.2.0","size":)" + std::to_string(artifact_bytes.size()) +
        R"(,"sha256":")" + relayup::sha256_hex(artifact_bytes) + R"("}})";
    auto signature = relayup::ed25519_sign(key.value(), manifest);
    CHECK(signature.ok());
    const std::string envelope = make_sealed_manifest(manifest, key.value());
    if (!signature.ok() || envelope.empty()) {
        remove_tree(root);
        return;
    }
    // v3：更新器清单同样是统一信封，不再有 signature_url 分支。
    write_text(feed / "manifest.json", envelope + "\n");

    auto verifier = std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::SelfUpdater self(work, verifier);

    auto release = self.check(feed / "manifest.json", 4);
    CHECK(release.ok());
    CHECK(release.ok() && release.value().has_value());
    if (!release.ok() || !release.value()) {
        remove_tree(root);
        return;
    }

    auto staged = self.stage(*release.value());
    CHECK(staged.ok());
    CHECK(staged.ok() && std::filesystem::exists(staged.value()));

    // 已是最新版本：不返回升级。
    auto up_to_date = self.check(feed / "manifest.json", 5);
    CHECK(up_to_date.ok());
    CHECK(up_to_date.ok() && !up_to_date.value().has_value());

    // 篡改 payload 但保留旧签名：必须验签失败。
    const std::string other_payload =
        R"({"version":"1.3.0","build":6,"artifact":{)"
        R"("url":"relayup-1.2.0","size":)" + std::to_string(artifact_bytes.size()) +
        R"(,"sha256":")" + relayup::sha256_hex(artifact_bytes) + R"("}})";
    auto swapped = relayup::json::parse(envelope);
    auto swapped_b64 = relayup::base64_encode(other_payload);
    CHECK(swapped.ok());
    CHECK(swapped_b64.ok());
    if (swapped.ok() && swapped_b64.ok()) {
        swapped.value().set("payload_b64",
                            relayup::json::Value::make_string(swapped_b64.take()));
        write_text(feed / "manifest.json", relayup::json::dump(swapped.value()));
        auto tampered = self.check(feed / "manifest.json", 4);
        CHECK(!tampered.ok());
        CHECK(!tampered.ok() &&
              tampered.error().code == relayup::ErrorCode::SignatureInvalid);
    }

    // 裸清单（无信封）：必须拒绝，不能当作“未签名可放行”。
    write_text(feed / "manifest.json", manifest + "\n");
    CHECK(!self.check(feed / "manifest.json", 4).ok());

    // 篡改产物：stage 阶段必须哈希校验失败。
    write_text(feed / "manifest.json", envelope + "\n");
    write_text(feed / "relayup-1.2.0", "tampered-binary");
    auto tampered_stage = self.stage(*release.value());
    CHECK(!tampered_stage.ok());
    CHECK(!tampered_stage.ok() &&
          tampered_stage.error().code == relayup::ErrorCode::HashMismatch);

    remove_tree(root);
}

// #4：清单 version 串的形状边界，以及"落点与映像名不吃清单串"。
// 单看 check() 红不够——被绕过 check 直接 stage 的路径同样必须拦，
// 且路径断言要落在生成的文件名本身，不只目录。
void test_self_update_version_shape()
{
    const std::string oversized = std::string(64, '1') + '2'; // 65 字符
    std::string boundary = "1";
    boundary.append(63, '0'); // 64 字符：正则上界，须放行

    CHECK(!relayup::is_safe_updater_version("../escape"));
    CHECK(!relayup::is_safe_updater_version("a/b"));
    CHECK(!relayup::is_safe_updater_version("a\\b"));
    CHECK(!relayup::is_safe_updater_version("C:x"));
    CHECK(!relayup::is_safe_updater_version("*"));
    CHECK(!relayup::is_safe_updater_version(""));
    CHECK(!relayup::is_safe_updater_version(".hidden"));
    CHECK(!relayup::is_safe_updater_version("-flag"));
    CHECK(!relayup::is_safe_updater_version("1.0.0\n"));
    CHECK(!relayup::is_safe_updater_version("1.0.0 1"));
    CHECK(!relayup::is_safe_updater_version(oversized));
    CHECK(relayup::is_safe_updater_version("1.0.43"));
    CHECK(relayup::is_safe_updater_version("1.0.0-rc.1"));
    CHECK(relayup::is_safe_updater_version("1.0.0+build.7"));
    CHECK(relayup::is_safe_updater_version(boundary));

    const auto root = make_temp("self-update-version-shape");
    const auto work = root / "work";
    const auto feed = root / "feed";
    std::filesystem::create_directories(work);
    std::filesystem::create_directories(feed);

    const std::string artifact_bytes = "new-updater-binary";
    write_text(feed / "relayup-artifact", artifact_bytes);
    auto key = relayup::generate_ed25519_keypair();
    CHECK(key.ok());
    if (!key.ok()) {
        remove_tree(root);
        return;
    }
    auto verifier = std::make_shared<relayup::Ed25519Verifier>(key.value().public_key);
    relayup::SelfUpdater self(work, verifier);

    // 写进 JSON 前把反斜杠转义掉：否则 "a\b" 会被解析成退格符，用例通过的成因就变了。
    const auto write_manifest = [&](const std::string &version) {
        std::string escaped;
        for (const char ch : version) {
            if (ch == '\\' || ch == '"')
                escaped.push_back('\\');
            escaped.push_back(ch);
        }
        const std::string payload =
            R"({"version":")" + escaped + R"(","build":5,"artifact":{)"
            R"("url":"relayup-artifact","size":)" + std::to_string(artifact_bytes.size()) +
            R"(,"sha256":")" + relayup::sha256_hex(artifact_bytes) + R"("}})";
        write_text(feed / "manifest.json", make_sealed_manifest(payload, key.value()) + "\n");
    };

    // 签好名的越界 version：必须在 check 阶段就红，而不是靠后续路径拼接失败。
    for (const std::string &bad : {std::string("../escape"), std::string("a/b"),
                                   std::string("a\\b"), std::string("C:x"), std::string("*"),
                                   oversized}) {
        write_manifest(bad);
        auto checked = self.check(feed / "manifest.json", 4);
        if (checked.ok())
            std::cerr << "非法 version 未被 check 拒绝：" << bad << "\n";
        CHECK(!checked.ok());
        CHECK(!checked.ok() &&
              checked.error().code == relayup::ErrorCode::InvalidManifest);
    }

    // 合法 version：落点与映像名由 build 决定，version 串不得出现在路径里。
    write_manifest("1.2.0");
    auto release = self.check(feed / "manifest.json", 4);
    CHECK(release.ok());
    CHECK(release.ok() && release.value().has_value());
    if (release.ok() && release.value()) {
        // 在野的旧命名目录（relayup-<version>）先摆上，验它既不被复用也不被回收。
        const auto legacy = work / "relayup-1.0.0";
        std::filesystem::create_directories(legacy);
        write_text(legacy / "relayup-1.0.0", "legacy-updater");

        auto staged = self.stage(*release.value());
        CHECK(staged.ok());
        const std::string expected =
#ifdef _WIN32
            "relayup-5\\relayup-5.exe";
#else
            "relayup-5/relayup-5";
#endif
        const auto want = work / expected;
        std::error_code se;
        if (staged.ok() && relayup::path_to_utf8(staged.value()) != relayup::path_to_utf8(want))
            std::cerr << "暂存路径不是 build 派生：" << relayup::path_to_utf8(staged.value())
                      << "\n";
        CHECK(staged.ok() && staged.value() == want);
        CHECK(staged.ok() && std::filesystem::exists(staged.value()));
        CHECK(std::filesystem::exists(legacy / "relayup-1.0.0"));
        CHECK(!std::filesystem::exists(work / "relayup-1.2.0"));
        // 换入后的映像要能被 execvp 起起来，POSIX 侧等价断言是可执行位。
        if (staged.ok()) {
            const auto perms = std::filesystem::status(staged.value(), se).permissions();
            CHECK(se == std::error_code{} &&
                  (perms & std::filesystem::perms::owner_exec) != std::filesystem::perms::none);
        }

        // 绕过 check 直接构造 release：stage 入口的第二道校验必须挡住。
        relayup::UpdaterRelease forged;
        forged.version = "../escape";
        forged.build = 6;
        forged.artifact.url = "relayup-artifact";
        forged.artifact.sha256 = relayup::sha256_hex(artifact_bytes);
        forged.source_dir = feed;
        auto rejected = self.stage(forged);
        CHECK(!rejected.ok());
        CHECK(!rejected.ok() &&
              rejected.error().code == relayup::ErrorCode::InvalidManifest);
        // 反向锚：被拒的那次 stage 不得在 work 下多留一个目录（旧实现会拼出 relayup-../escape）。
        int staged_dirs = 0;
        for (const auto &entry : std::filesystem::directory_iterator(work)) {
            if (entry.is_directory())
                ++staged_dirs;
        }
        CHECK(staged_dirs == 2);
    }

    remove_tree(root);
}


} // namespace relayup_tests
