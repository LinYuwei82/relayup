#include "test_support.h"

namespace relayup_tests {

void test_platform_filter()
{
    const auto &platform = relayup::current_platform();
    CHECK(!platform.os_version.empty());
    CHECK(platform.architecture == "x86_64" || platform.architecture == "arm64");

    CHECK(relayup::compare_platform_versions("14.5", "14.4") > 0);
    CHECK(relayup::compare_platform_versions("14", "14.0") == 0);
    CHECK(relayup::compare_platform_versions("10.0.19041", "10.0.22621") < 0);
    CHECK(relayup::compare_platform_versions("9.9", "10.0") < 0);
    CHECK(relayup::compare_platform_versions("abc", "0") == 0);

    // 清单字段解析（含 Sparkle 风格别名）。
    const std::string manifest =
        R"({"version":"2.0.0","build":2,"signature":"sig",)"
        R"("minimum_system_version":"13.0","supported_architectures":["arm64","amd64"],)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        std::string(64, 'a') + R"(", "signature":"sig"}})";
    auto parsed = relayup::parse_manifest(manifest);
    CHECK(parsed.ok());
    CHECK(parsed.ok() && parsed.value().info.minimum_os == "13.0");
    CHECK(parsed.ok() && parsed.value().info.architectures.size() == 2);

    const auto root = make_temp("platform-filter");
    const auto feed = root / "feed";
    const auto work = root / "work";
    const auto install = root / "install";
    std::filesystem::create_directories(install);

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto write_manifest = [&](const std::string &extra) {
        write_text(feed / "manifest.json",
                   R"({"version":"2.0.0","build":2,"signature":"test-signature",)" + extra +
                       R"("artifact":{"url":"payload","size":0,"sha256":")" +
                       std::string(64, 'a') + R"(","signature":"test-signature"}})");
    };
    auto check = [&] {
        relayup::UpdateManager manager(
            options, std::make_unique<relayup::FileSystemProvider>(feed),
            std::make_shared<TestSignatureVerifier>());
        return manager.check("1.0.0", 1);
    };

    // 最低系统版本高于当前：不下发，并说明原因。
    write_manifest(R"("minimum_os":"999.0",)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(checked.ok() && !checked.value().unavailable_reason.empty());
    }

    // 低于当前系统版本：正常下发。
    write_manifest(R"("minimum_os":"1.0",)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    // 架构不匹配：不下发。
    write_manifest(R"("architectures":["definitely-not-real"],)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && !checked.value().available);
        CHECK(checked.ok() && checked.value().unavailable_reason.find("架构") !=
                                  std::string::npos);
    }

    // 架构匹配（别名 amd64 也应被归一化）：正常下发。
    const std::string matching_arch =
        platform.architecture == "arm64" ? "arm64" : "amd64";
    write_manifest(R"("architectures":[")" + matching_arch + R"("],)");
    {
        auto checked = check();
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
    }

    remove_tree(root);
}

void test_isolation_boundaries()
{
    const auto root = make_temp("isolation");

    // 测试进程不是沙盒应用；探针能识别可写/不存在目录。
    const bool sandboxed = relayup::is_app_sandboxed();
    CHECK(!sandboxed);
    CHECK(relayup::is_directory_writable(root));
    CHECK(!relayup::is_directory_writable(root / "missing"));
    CHECK(relayup::classify_install_privilege(root) ==
          relayup::InstallPrivilege::Writable);
    if (!sandboxed) {
        CHECK(relayup::classify_install_privilege(root / "missing") ==
              relayup::InstallPrivilege::NeedsElevation);
    }

    const auto install = root / "install";
    write_text(install / "MyApp", "stub");
    relayup::Journal journal;
    journal.install_root = install.string();
    journal.relaunch_exe = "MyApp";
    journal.health_file = "update-health";

    CHECK(relayup::validate_helper_request(journal, install).ok());
    CHECK(!relayup::validate_helper_request(journal, root / "other").ok());
    CHECK(!relayup::validate_helper_request(journal, {}).ok());

    // relaunch_exe 绝对路径越出安装目录：拒绝。
    journal.relaunch_exe = (root / "outside" / "evil").string();
    auto outside = relayup::validate_helper_request(journal, install);
    CHECK(!outside.ok());
    CHECK(!outside.ok() && outside.error().code == relayup::ErrorCode::InvalidJournal);

    // 安装目录内的绝对路径：允许。
    journal.relaunch_exe = (install / "bin" / "MyApp").string();
    CHECK(relayup::validate_helper_request(journal, install).ok());

    // 相对路径包含 ".."：拒绝。
    journal.relaunch_exe = "../evil";
    CHECK(!relayup::validate_helper_request(journal, install).ok());

    // health_file 同样受安装目录约束。
    journal.relaunch_exe = "MyApp";
    journal.health_file = (root / "outside-health").string();
    CHECK(!relayup::validate_helper_request(journal, install).ok());
    journal.health_file = "update-health";
    CHECK(relayup::validate_helper_request(journal, install).ok());

    // apply_journal 的助手模式在换目录前就拒绝越界 journal。
    {
        relayup::Journal boundary_journal;
        boundary_journal.product = "test";
        boundary_journal.install_root = install.string();
        boundary_journal.staging_root = (root / "staging").string();
        boundary_journal.relaunch_exe = noop_executable().string();
        relayup::ApplyOptions options;
        options.expected_install_root = install;
        options.enforce_helper_boundary = true;
        auto applied =
            relayup::apply_journal(boundary_journal, root / "journal.json", options);
        CHECK(!applied.ok());
        CHECK(!applied.ok() &&
              applied.error().code == relayup::ErrorCode::InvalidJournal);
    }

    remove_tree(root);
}

void test_platform_signature()
{
    const auto root = make_temp("platform-signature");
    const auto plain = root / "plain.txt";
    write_text(plain, "not signed");

    // 默认关闭：不做平台校验。
    CHECK(relayup::verify_platform_signature(plain, {}).ok());

    relayup::PlatformSignatureOptions enabled;
    enabled.enabled = true;
    auto unsigned_result = relayup::verify_platform_signature(plain, enabled);
    CHECK(!unsigned_result.ok());
    CHECK(!unsigned_result.ok() &&
          unsigned_result.error().code == relayup::ErrorCode::SignatureInvalid);

#ifdef __APPLE__
    // 用系统二进制做 ad-hoc 签名，验证成功路径；公证评估对 ad-hoc 必须失败。
    const std::filesystem::path system_binary =
        std::filesystem::exists("/usr/bin/true") ? "/usr/bin/true" : "/bin/true";
    if (std::filesystem::is_regular_file(system_binary) &&
        std::filesystem::is_regular_file("/usr/bin/codesign")) {
        const auto signed_copy = root / "signed-true";
        std::error_code ec;
        std::filesystem::copy_file(system_binary, signed_copy,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        CHECK(!ec);
        const std::string command = "/usr/bin/codesign --force --sign - \"" +
                                    signed_copy.string() + "\" >/dev/null 2>&1";
        CHECK(std::system(command.c_str()) == 0);

        auto verified = relayup::verify_platform_signature(signed_copy, enabled);
        CHECK(verified.ok());

        relayup::PlatformSignatureOptions notarized;
        notarized.enabled = true;
        notarized.require_notarization = true;
        CHECK(!relayup::verify_platform_signature(signed_copy, notarized).ok());

        // 身份一致性：同一 Identifier 的 ad-hoc 副本通过，不同 Identifier 失败。
        const auto reference = root / "signed-reference";
        const auto same = root / "signed-same";
        const auto other = root / "signed-other";
        std::filesystem::copy_file(system_binary, reference,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::copy_file(system_binary, same,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::copy_file(system_binary, other,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        auto sign_with = [&](const std::filesystem::path &path, const std::string &identifier) {
            const std::string command = "/usr/bin/codesign --force --sign - --identifier " +
                                        identifier + " \"" + path.string() +
                                        "\" >/dev/null 2>&1";
            return std::system(command.c_str()) == 0;
        };
        CHECK(sign_with(reference, "com.relayup.identity"));
        CHECK(sign_with(same, "com.relayup.identity"));
        CHECK(sign_with(other, "com.relayup.other"));

        relayup::PlatformSignatureOptions identity;
        identity.enabled = true;
        identity.require_identity_match = true;
        identity.reference = reference;
        CHECK(relayup::verify_platform_signature(same, identity).ok());
        CHECK(!relayup::verify_platform_signature(other, identity).ok());
        CHECK(!relayup::verify_platform_signature(plain, identity).ok());

        auto missing_reference = identity;
        missing_reference.reference = root / "does-not-exist";
        CHECK(!relayup::verify_platform_signature(same, missing_reference).ok());
    }
#elif defined(_WIN32)
    relayup::PlatformSignatureOptions identity;
    identity.enabled = true;
    identity.require_identity_match = true;
    identity.reference = plain; // 未签名文件无法提取签名身份，必须失败
    auto identity_result = relayup::verify_platform_signature(plain, identity);
    CHECK(!identity_result.ok());
    CHECK(!identity_result.ok() &&
          identity_result.error().code == relayup::ErrorCode::SignatureInvalid);
#endif

    remove_tree(root);
}

void test_apply_platform_signature_rollback()
{
    const auto root = make_temp("apply-platform-signature");
    const auto install = root / "install";
    const auto staging = root / "staging";
    const auto payload = staging / "payload";
    write_text(install / "old.txt", "old");
    write_text(payload / "new.txt", "new");
    write_text(payload / "unsigned-app", "not a signed binary");

    auto tree_hash = relayup::sha256_tree(payload);
    CHECK(tree_hash.ok());
    if (!tree_hash.ok()) {
        remove_tree(root);
        return;
    }

    relayup::Journal journal;
    journal.product = "demo";
    journal.install_root = install.string();
    journal.staging_root = staging.string();
    journal.backup_root = (root / "backup").string();
    journal.to_version = "1.1.0";
    journal.to_build = 31;
    journal.artifact_sha256 = tree_hash.value();
    journal.relaunch_exe = "unsigned-app";
    journal.require_platform_signature = true;
    journal.require_signing_identity = true;
    journal.health_file = (root / "health").string();
    journal.state = "prepared";

    const auto journal_path = root / "journal.json";
    CHECK(relayup::write_journal(journal, journal_path).ok());
    write_text(root / "health", "ok");

    relayup::ApplyOptions options;
    options.health_timeout = std::chrono::milliseconds(200);
    options.poll_interval = std::chrono::milliseconds(10);
    auto applied = relayup::apply_journal(journal, journal_path, options);
    CHECK(!applied.ok());
    CHECK(!applied.ok() &&
          applied.error().code == relayup::ErrorCode::SignatureInvalid);
    CHECK(std::filesystem::exists(install / "old.txt"));
    CHECK(!std::filesystem::exists(install / "new.txt"));

    auto reread = relayup::read_journal(journal_path);
    CHECK(reread.ok());
    CHECK(reread.ok() && reread.value().state == "rolled_back");
    remove_tree(root);
}


} // namespace relayup_tests
