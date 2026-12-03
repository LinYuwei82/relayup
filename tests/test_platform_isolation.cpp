#include "test_support.h"

namespace relayup_tests {

void test_platform_filter()
{
    const auto &platform = relayup::current_platform();
    CHECK(!platform.os_version.empty());
    CHECK(platform.architecture == "x86_64" || platform.architecture == "arm64");
    CHECK(relayup::compare_platform_versions("14.5", "14.4") > 0);
    CHECK(relayup::compare_platform_versions("10.0.19041", "10.0.22621") < 0);
    const std::string manifest =
        R"({"version":"2.0.0","build":2,"minimum_system_version":"13.0",)"
        R"("supported_architectures":["arm64","amd64"],"artifact":{"url":"payload","size":0,)"
        R"("sha256":")" + std::string(64, 'a') + R"(","signature":"sig"}})";
    auto parsed = relayup::parse_manifest(manifest);
    CHECK(parsed.ok());
    CHECK(parsed.ok() && parsed.value().info.minimum_os == "13.0");
    CHECK(parsed.ok() && parsed.value().info.architectures.size() == 2);

    const auto root = make_temp("platform-filter");
    const auto feed = root / "feed";
    relayup::UpdateOptions options;
    options.product = "test"; options.work_root = root / "work";
    options.install_root = root / "install"; options.updater_exe = noop_executable();
    options.relaunch_exe = "app";
    std::filesystem::create_directories(options.install_root);
    const auto feed_key = make_feed_key();
    auto write_manifest = [&](const std::string &extra) {
        const std::string payload =
            R"({"version":"2.0.0","build":2,)" + extra +
            R"("artifact":{"url":"payload","size":0,"sha256":")" + std::string(64, 'a') +
            R"(","signature":"test-signature"}})";
        write_text(feed / "manifest.json", make_sealed_manifest(payload, feed_key));
    };
    auto check = [&] {
        relayup::UpdateManager manager(options, std::make_unique<relayup::FileSystemProvider>(feed),
                                       make_feed_verifier(feed_key));
        return manager.check("1.0.0", 1);
    };
    write_manifest(R"("minimum_os":"999.0",)");
    auto high = check(); CHECK(high.ok() && !high.value().available);
    write_manifest(R"("minimum_os":"1.0",)");
    auto low = check(); CHECK(low.ok() && low.value().available);
    write_manifest(R"("architectures":["definitely-not-real"],)");
    auto wrong = check(); CHECK(wrong.ok() && !wrong.value().available);
    write_manifest(R"("architectures":[")" +
                   std::string(platform.architecture == "arm64" ? "arm64" : "amd64") + R"("],)");
    auto matching = check(); CHECK(matching.ok() && matching.value().available);
    remove_tree(root);
}

void test_isolation_boundaries()
{
    const auto root = make_temp("isolation");
    CHECK(!relayup::is_app_sandboxed());
    CHECK(relayup::is_directory_writable(root));
    CHECK(!relayup::is_directory_writable(root / "missing"));
    CHECK(relayup::classify_install_privilege(root) == relayup::InstallPrivilege::Writable);

    relayup::ApplyPolicy policy;
    policy.product = "demo"; policy.install_root = root / "install";
    policy.work_root = root / "work"; policy.relaunch_exe = "MyApp";
    write_text(policy.install_root / "MyApp", "stub");
    CHECK(relayup::validate_apply_policy(policy).ok());
    auto outside = policy; outside.relaunch_exe = "../evil";
    CHECK(!relayup::validate_apply_policy(outside).ok());
    auto absolute = policy; absolute.relaunch_exe = (root / "evil").string();
    CHECK(!relayup::validate_apply_policy(absolute).ok());
    auto relative_root = policy; relative_root.install_root = "relative";
    CHECK(!relayup::validate_apply_policy(relative_root).ok());
    auto root_install = policy; root_install.install_root = root_install.install_root.root_path();
    CHECK(!relayup::validate_apply_policy(root_install).ok());
#ifndef _WIN32
    std::error_code ec;
    std::filesystem::create_directory_symlink(policy.install_root, root / "linked", ec);
    if (!ec) {
        auto linked = policy; linked.install_root = root / "linked";
        CHECK(!relayup::validate_apply_policy(linked).ok());
    }
#endif
    remove_tree(root);
}

void test_platform_signature()
{
    const auto root = make_temp("platform-signature");
    const auto plain = root / "plain.txt";
    write_text(plain, "not signed");
    CHECK(relayup::verify_platform_signature(plain, {}).ok());
    relayup::PlatformSignatureOptions enabled; enabled.enabled = true;
    relayup::PlatformSignatureReport report;
    CHECK(!relayup::verify_platform_signature(plain, enabled, &report).ok());
    CHECK(report.status != "verified");
    CHECK(report.status != "not_checked");

    relayup::PlatformSignatureOptions degraded = enabled;
    degraded.allow_untrusted = true;
    relayup::PlatformSignatureReport degraded_report;
    CHECK(relayup::verify_platform_signature(plain, degraded, &degraded_report).ok());
    CHECK(degraded_report.status != "verified");
    CHECK(degraded_report.status != "not_checked");

    CHECK(relayup::classify_windows_trust_status(0x800B0100u) == "unsigned");
    CHECK(relayup::classify_windows_trust_status(0x800B0109u) == "untrusted");
    CHECK(relayup::classify_windows_trust_status(0x800B0101u) == "expired");
    CHECK(relayup::classify_windows_trust_status(0x800B010Cu) == "revoked");
    CHECK(relayup::classify_windows_trust_status(0u) == "verified");
    CHECK(relayup::format_windows_trust_code(0x800B0100u) == "0x800B0100");
#ifdef __APPLE__
    const std::filesystem::path system = std::filesystem::exists("/usr/bin/true") ? "/usr/bin/true" : "/bin/true";
    if (std::filesystem::is_regular_file(system) && std::filesystem::is_regular_file("/usr/bin/codesign")) {
        const auto signed_copy = root / "signed-true";
        std::error_code ec;
        std::filesystem::copy_file(system, signed_copy, std::filesystem::copy_options::overwrite_existing, ec);
        const std::string command = "/usr/bin/codesign --force --sign - \"" + signed_copy.string() + "\" >/dev/null 2>&1";
        CHECK(std::system(command.c_str()) == 0);
        CHECK(relayup::verify_platform_signature(signed_copy, enabled).ok());
        relayup::PlatformSignatureOptions notarized = enabled; notarized.require_notarization = true;
        CHECK(!relayup::verify_platform_signature(signed_copy, notarized).ok());
        const auto reference = root / "reference";
        const auto same = root / "same";
        const auto other = root / "other";
        for (const auto *item : {&reference, &same, &other})
            std::filesystem::copy_file(system, *item, std::filesystem::copy_options::overwrite_existing, ec);
        auto sign = [&](const std::filesystem::path &path, const std::string &id) {
            return std::system(("/usr/bin/codesign --force --sign - --identifier " + id + " \"" +
                                path.string() + "\" >/dev/null 2>&1").c_str()) == 0;
        };
        CHECK(sign(reference, "com.relayup.identity"));
        CHECK(sign(same, "com.relayup.identity"));
        CHECK(sign(other, "com.relayup.other"));
        relayup::PlatformSignatureOptions identity;
        identity.enabled = true; identity.require_identity_match = true; identity.reference = reference;
        CHECK(relayup::verify_platform_signature(same, identity).ok());
        CHECK(!relayup::verify_platform_signature(other, identity).ok());
    }
#elif defined(_WIN32)
    relayup::PlatformSignatureOptions identity;
    identity.enabled = true; identity.require_identity_match = true; identity.reference = plain;
    CHECK(!relayup::verify_platform_signature(plain, identity).ok());
#endif
    remove_tree(root);
}

void test_apply_platform_signature_rollback()
{
    auto fixture = make_apply_fixture("apply-platform-signature");
    write_text(fixture.payload / fake_relaunch_name(), "not a signed binary");
    auto digest = relayup::sha256_tree(fixture.payload);
    CHECK(digest.ok());
    fixture.binding = make_test_journal("demo", digest.ok() ? digest.value() : std::string(64, '0'));
    fixture.policy.manifest_public_key = fixture.binding.key.public_key_base64();
    fixture.policy.manifest_public_keys.clear();
    fixture.policy.require_platform_signature = true;
    fixture.policy.require_signing_identity = true;
    CHECK(relayup::write_journal(fixture.binding.journal, fixture.journal_path).ok());
    auto applied = relayup::apply_journal(fixture.binding.journal, fixture.journal_path, fixture.policy);
    CHECK(!applied.ok());
    CHECK(std::filesystem::exists(fixture.install / "old.txt"));
    CHECK(!std::filesystem::exists(fixture.install / "new.txt"));
    auto journal = relayup::read_journal(fixture.journal_path);
    CHECK(journal.ok() && journal.value().state == "rolled_back");
    if (journal.ok()) {
        CHECK(journal.value().platform_signature_mode == "strict");
        CHECK(journal.value().platform_signature_status != "verified");
        CHECK(journal.value().platform_signature_status != "not_checked");
#ifdef _WIN32
        CHECK(!journal.value().platform_signature_code.empty());
#endif
    }
    CHECK(std::filesystem::exists(fixture.policy.work_root / "relayup.log"));
    remove_tree(fixture.root);
}

} // namespace relayup_tests
