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
        CHECK(parsed.value().schema == 4);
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
    // schema 3 没有保留清单语义，旧交接件一律拒收（升级需重新 stage）。
    CHECK(!relayup::parse_journal(R"({"schema":3,"product":"demo","install_mode":"tree"})").ok());

    // 保留清单往返：归一后落盘，同一清单两次序列化逐字节相同。
    auto preserved = journal;
    preserved.install_mode = "tree";
    preserved.payload_file.clear();
    preserved.preserved_paths = relayup::normalize_preserved(
        {"settings/config.ini", "data/app.db", "data/app.db"});
    const std::vector<std::string> canonical{"data/app.db", "settings/config.ini"};
    CHECK(preserved.preserved_paths == canonical);
    preserved.preserved_carried = {"data/app.db"};
    const std::string preserved_text = relayup::serialize_journal(preserved);
    CHECK(relayup::serialize_journal(preserved) == preserved_text);
    auto preserved_parsed = relayup::parse_journal(preserved_text);
    CHECK(preserved_parsed.ok());
    if (preserved_parsed.ok()) {
        CHECK(preserved_parsed.value().preserved_paths == preserved.preserved_paths);
        CHECK(preserved_parsed.value().preserved_carried == preserved.preserved_carried);
    }
    // 空清单不写键：除 schema 位以外与 schema 3 时代的字节完全一致（回归护栏）。
    CHECK(relayup::serialize_journal(journal).find("preserved_paths") == std::string::npos);
    CHECK(relayup::serialize_journal(journal).find("preserved_carried") == std::string::npos);

    auto tamper_preserved = [&](const char *field, const relayup::json::Value &value) {
        auto node = relayup::json::parse(preserved_text);
        CHECK(node.ok());
        if (!node.ok())
            return std::string{};
        node.value().set(field, value);
        return relayup::json::dump(node.value(), 0);
    };
    // 形状负例要能单独归因：同步清空 carried，否则"子集"规则先挡下，
    // 看不出越界项本身是否真的被拒。
    auto tamper_paths_only = [&](const relayup::json::Value &value) {
        auto node = relayup::json::parse(preserved_text);
        CHECK(node.ok());
        if (!node.ok())
            return std::string{};
        node.value().set("preserved_paths", value);
        node.value().set("preserved_carried", relayup::json::Value::make_array());
        return relayup::json::dump(node.value(), 0);
    };
    relayup::json::Value escaping = relayup::json::Value::make_array();
    escaping.children.push_back(relayup::json::Value::make_string("../outside"));
    CHECK(!relayup::parse_journal(tamper_paths_only(escaping)).ok());
    relayup::json::Value absolute = relayup::json::Value::make_array();
    absolute.children.push_back(relayup::json::Value::make_string("/etc/passwd"));
    CHECK(!relayup::parse_journal(tamper_paths_only(absolute)).ok());
    // 盘符与 UNC 形在 POSIX 的原生 path 判定里是"相对路径"，Windows 的 /etc 同理不是绝对路径：
    // 形状判定不依赖原生视角，同一串在任何平台上得到同一结论，journal 字节才可能跨侧一致。
    relayup::json::Value drive = relayup::json::Value::make_array();
    drive.children.push_back(relayup::json::Value::make_string("C:\\Windows\\app.db"));
    CHECK(!relayup::parse_journal(tamper_paths_only(drive)).ok());
    relayup::json::Value unc = relayup::json::Value::make_array();
    unc.children.push_back(relayup::json::Value::make_string("\\\\server\\share\\app.db"));
    CHECK(!relayup::parse_journal(tamper_paths_only(unc)).ok());
    relayup::json::Value non_normal = relayup::json::Value::make_array();
    non_normal.children.push_back(relayup::json::Value::make_string("data/../app.db"));
    CHECK(!relayup::parse_journal(tamper_paths_only(non_normal)).ok());
    relayup::json::Value not_array = relayup::json::Value::make_string("data/app.db");
    CHECK(!relayup::parse_journal(tamper_preserved("preserved_paths", not_array)).ok());
    // carried 越出申请集：按它搬运等于让交接件指挥未登记的条目。
    relayup::json::Value beyond = relayup::json::Value::make_array();
    beyond.children.push_back(relayup::json::Value::make_string("etc/hosts"));
    CHECK(!relayup::parse_journal(tamper_preserved("preserved_carried", beyond)).ok());
    // 解析侧宽容：线上乱序/重复在入库前归一，重序列化仍是规范形。
    relayup::json::Value unsorted = relayup::json::Value::make_array();
    unsorted.children.push_back(relayup::json::Value::make_string("settings/config.ini"));
    unsorted.children.push_back(relayup::json::Value::make_string("data/app.db"));
    unsorted.children.push_back(relayup::json::Value::make_string("data/app.db"));
    auto loosened = relayup::parse_journal(tamper_preserved("preserved_paths", unsorted));
    CHECK(loosened.ok());
    if (loosened.ok()) {
        CHECK(loosened.value().preserved_paths == preserved.preserved_paths);
        CHECK(relayup::serialize_journal(loosened.value()) == preserved_text);
    }
    // 写入侧严格：内存里未归一的 journal 不落盘，避免同一申请写出两种字节形。
    // 用重复项而不是乱序做样本：乱序还会同时踩"carried 是子集"（includes 要求
    // 两侧都已排序），那条规则会先把用例挡下，归一规则本身就没在接受检验。
    auto strict_dir = make_temp("journal-preserved-strict");
    auto unsorted_journal = preserved;
    unsorted_journal.preserved_paths = {"data/app.db", "data/app.db", "settings/config.ini"};
    CHECK(!relayup::write_journal(unsorted_journal, strict_dir / "journal.json").ok());
    CHECK(!std::filesystem::exists(strict_dir / "journal.json"));
    // file 模式带清单即拒：逐文件覆盖没有"换入后仍是旧内容"的落点。
    auto file_preserved = preserved;
    file_preserved.install_mode = "file";
    file_preserved.payload_file = "MyApp.bin";
    CHECK(!relayup::parse_journal(relayup::serialize_journal(file_preserved)).ok());
    remove_tree(strict_dir);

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
