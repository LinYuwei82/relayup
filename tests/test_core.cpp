#include "test_support.h"

#include <cstring>
#include <locale>

namespace relayup_tests {

void test_sha256()
{
    CHECK(relayup::sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(relayup::sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const auto root = make_temp("sha-tree");
    write_text(root / "b.txt", "b");
    write_text(root / "a.txt", "a");
    auto first = relayup::sha256_tree(root);
    auto second = relayup::sha256_tree(root);
    CHECK(first.ok() && second.ok() && first.value() == second.value());
    write_text(root / "a.txt", "changed");
    auto third = relayup::sha256_tree(root);
    CHECK(third.ok() && third.value() != first.value());

#ifndef _WIN32
    // 安全相对链接计入树哈希；逃逸链接必须拒绝。
    std::error_code link_ec;
    std::filesystem::create_symlink("a.txt", root / "safe-link", link_ec);
    CHECK(!link_ec);
    auto with_link = relayup::sha256_tree(root);
    CHECK(with_link.ok() && with_link.value() != third.value());
    std::filesystem::create_symlink("../escape", root / "bad-link", link_ec);
    CHECK(!link_ec);
    CHECK(!relayup::sha256_tree(root).ok());
#endif
    remove_tree(root);
}

void test_json()
{
    const std::string text = R"({"version":"1.1.0","build":31,"sig":"test-signature","list":["a",true,2]})";
    auto parsed = relayup::json::parse(text);
    CHECK(parsed.ok());
    if (!parsed.ok()) return;
    const auto &root = parsed.value();
    CHECK(root.is_object());
    CHECK(root.find("version") && root.find("version")->as_string() == "1.1.0");
    CHECK(root.find("build") && root.find("build")->as_u64() == 31);
    CHECK(root.find("list") && root.find("list")->is_array());
    CHECK(root.find("list") && root.find("list")->children.size() == 3);
    CHECK(root.find("missing") == nullptr);
    auto reparsed = relayup::json::parse(relayup::json::dump(root));
    CHECK(reparsed.ok() && reparsed.value().find("sig")->as_string() == "test-signature");

    // 深嵌套必须被递归深度上限拒绝，而不是打爆调用栈。
    std::string deep;
    for (int i = 0; i < 100; ++i)
        deep += '[';
    deep += '0';
    for (int i = 0; i < 100; ++i)
        deep += ']';
    auto deep_parsed = relayup::json::parse(deep);
    CHECK(!deep_parsed.ok());

    std::string shallow;
    for (int i = 0; i < 32; ++i)
        shallow += '[';
    shallow += '0';
    for (int i = 0; i < 32; ++i)
        shallow += ']';
    CHECK(relayup::json::parse(shallow).ok());

    // RFC 8259 代理对：非 BMP 字符必须合并为 4 字节 UTF-8；孤立代理非法。
    auto emoji = relayup::json::parse(R"({"c":"😀"})");
    CHECK(emoji.ok());
    if (emoji.ok()) {
        const std::string expected_emoji = "\xF0\x9F\x98\x80";
        CHECK(emoji.value().find("c")->as_string() == expected_emoji);
    }
    auto cjk_ext_b = relayup::json::parse(R"("𠀀")");
    CHECK(cjk_ext_b.ok());
    if (cjk_ext_b.ok()) {
        const std::string expected_cjk = "\xF0\xA0\x80\x80";
        CHECK(cjk_ext_b.value().as_string() == expected_cjk);
    }
    // MSVC 经典预处理器在 CHECK 宏实参里解析不好 R"(...)"，把 \uD800 当真实 UCN 报 C3850；
    // 改用转义普通字符串表达同样的 JSON 输入。
    CHECK(!relayup::json::parse("\"\\uD800\"").ok());
    CHECK(!relayup::json::parse("\"\\uDE00\"").ok());
    CHECK(!relayup::json::parse("\"\\uD800\\uD800\"").ok());

    // 数字解析不得依赖进程全局 locale：宿主 GUI 常执行 setlocale(LC_ALL, "")，
    // 逗号小数 locale 下旧实现（strtod）会拒绝所有小数。环境缺目标 locale
    // 时跳过（如最小化 Linux runner）。
    for (const char *name : {"de_DE.UTF-8", "de_DE", "German"}) {
        try {
            std::locale::global(std::locale(name));
        } catch (const std::runtime_error &) {
            continue;
        }
        const auto number = relayup::json::parse(R"({"v":2.5})");
        std::locale::global(std::locale::classic());
        CHECK(number.ok());
        if (number.ok())
            CHECK(number.value().find("v")->as_number() == 2.5);
        break;
    }
}

void test_journal()
{
    auto binding = make_test_journal("demo", std::string(64, 'a'), 31);
    auto journal = binding.journal;
    journal.from_version = "1.0.33";
    journal.from_build = 30;
    journal.to_version = "2.0.0";
    journal.artifact_size = 42;
    journal.install_mode = "file";
    journal.payload_file = "MyApp.bin";
    journal.platform_signature_mode = "log_only";
    journal.platform_signature_status = "unsigned";
    journal.platform_signature_code = "0x800B0100";
    journal.platform_signature_reason = "WinVerifyTrust 返回 unsigned（0x800B0100）";
    auto parsed = relayup::parse_journal(relayup::serialize_journal(journal));
    CHECK(parsed.ok());
    if (parsed.ok()) {
        CHECK(parsed.value().schema == 3);
        CHECK(parsed.value().to_build == 31);
        CHECK(parsed.value().update_id == journal.update_id);
        CHECK(parsed.value().install_mode == "file");
        CHECK(parsed.value().payload_file == "MyApp.bin");
        CHECK(!parsed.value().health_nonce.empty());
        CHECK(parsed.value().platform_signature_mode == "log_only");
        CHECK(parsed.value().platform_signature_status == "unsigned");
        CHECK(parsed.value().platform_signature_code == "0x800B0100");
        CHECK(parsed.value().platform_signature_reason == journal.platform_signature_reason);
    }
    CHECK(!relayup::parse_journal(R"({"schema":1,"install_root":"/tmp/x"})").ok());
    // schema 2（manifest_raw 明文承载）与携带 manifest_raw 的 v3 journal 都要拒绝。
    CHECK(!relayup::parse_journal(R"({"schema":2,"product":"demo","manifest_raw":"{}"})").ok());
    auto legacy_text = relayup::serialize_journal(journal);
    const auto payload_key = legacy_text.find("\"manifest_payload_b64\"");
    CHECK(payload_key != std::string::npos);
    if (payload_key != std::string::npos) {
        legacy_text.replace(payload_key, std::strlen("\"manifest_payload_b64\""),
                            "\"manifest_raw\"");
        CHECK(!relayup::parse_journal(legacy_text).ok());
    }

    // 64 位 build：日期式大数（yyyymmddHHMM）不得被截断成 int32。
    constexpr std::int64_t kLargeBuild = 202612011501LL;
    auto large_binding = make_test_journal("demo", std::string(64, 'a'), kLargeBuild);
    auto large_journal = large_binding.journal;
    large_journal.from_version = "1.0.33";
    large_journal.from_build = kLargeBuild - 1;
    auto large_parsed = relayup::parse_journal(relayup::serialize_journal(large_journal));
    CHECK(large_parsed.ok());
    if (large_parsed.ok()) {
        CHECK(large_parsed.value().to_build == kLargeBuild);
        CHECK(large_parsed.value().from_build == kLargeBuild - 1);
    }

    // v3 清单 payload 不得内嵌签名字段，签名只存在于信封层。
    auto large_manifest = relayup::parse_manifest(
        std::string(R"({"version":"2.0.0","build":)") + std::to_string(kLargeBuild) +
        R"(,"artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})");
    CHECK(large_manifest.ok());
    if (large_manifest.ok())
        CHECK(large_manifest.value().info.build == kLargeBuild);
    const std::string embedded_signature =
        std::string(R"({"version":"2.0.0","build":)") + std::to_string(kLargeBuild) +
        R"(,"signature":"bound","artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    CHECK(!relayup::parse_manifest(embedded_signature).ok());
    const std::string embedded_url =
        std::string(R"({"version":"2.0.0","build":)") + std::to_string(kLargeBuild) +
        R"(,"signature_url":"manifest.sig","artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    CHECK(!relayup::parse_manifest(embedded_url).ok());
    const std::string embedded_key_id =
        std::string(R"({"version":"2.0.0","build":)") + std::to_string(kLargeBuild) +
        R"(,"key_id":"k1","artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"("}})";
    CHECK(!relayup::parse_manifest(embedded_key_id).ok());
    auto with_path = relayup::json::parse(relayup::serialize_journal(journal));
    with_path.value().set("install_root", relayup::json::Value::make_string("/tmp/evil"));
    CHECK(!relayup::parse_journal(relayup::json::dump(with_path.value())).ok());
    auto tampered = journal;
    ++tampered.manifest_signature[0];
    CHECK(!relayup::parse_journal(relayup::serialize_journal(tampered)).ok());
    CHECK(relayup::derive_update_id("ab", "c", "d") !=
          relayup::derive_update_id("a", "bc", "d"));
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
        CHECK(!second.ok() && second.error().code == relayup::ErrorCode::AlreadyRunning);
    }
    CHECK(relayup::ScopedLock::acquire(dir / "apply.lock").ok());
    std::filesystem::remove_all(dir);
    CHECK(!relayup::wait_for_exit(relayup::current_pid(), std::chrono::milliseconds{100}).ok());
}

void test_apply_commit()
{
    auto fixture = make_apply_fixture("apply-commit");
    set_test_env("RELAYUP_FAKE_MODE", "ready");
    auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    if (!applied.ok())
        std::cerr << "apply error: " << applied.error().message << " stage="
                  << applied.error().stage << "\n";
    CHECK(applied.ok());
    CHECK(std::filesystem::exists(fixture.install / "new.txt"));
    CHECK(!std::filesystem::exists(fixture.install / "old.txt"));
    const auto transaction = relayup::transaction_root_for(
        fixture.policy, fixture.binding.journal.update_id);
    CHECK(std::filesystem::exists(transaction / "old" / "old.txt"));
    auto reread = relayup::read_journal(fixture.journal_path);
    CHECK(reread.ok() && reread.value().state == "committed");
    CHECK(reread.ok() && reread.value().health_passed);
    remove_tree(fixture.root);
}

void test_apply_rollback()
{
    auto fixture = make_apply_fixture("apply-rollback");
    fixture.policy.health_timeout = std::chrono::milliseconds{300};
    set_test_env("RELAYUP_FAKE_MODE", "early-exit");
    auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path,
                                          fixture.policy);
    clear_test_env("RELAYUP_FAKE_MODE");
    CHECK(!applied.ok());
    CHECK(std::filesystem::exists(fixture.install / "old.txt"));
    CHECK(!std::filesystem::exists(fixture.install / "new.txt"));
    const auto transaction = relayup::transaction_root_for(
        fixture.policy, fixture.binding.journal.update_id);
    CHECK(std::filesystem::exists(transaction / "rejected" / "new.txt"));
    auto reread = relayup::read_journal(fixture.journal_path);
    CHECK(reread.ok() && reread.value().state == "rolled_back");
    remove_tree(fixture.root);
}

} // namespace relayup_tests
