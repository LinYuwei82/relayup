#include "test_support.h"

#include "relayup/helper_protocol.h"

#include <chrono>
#include <filesystem>
#include <string>

namespace relayup_tests {

void test_helper_protocol()
{
    auto keypair = relayup::generate_ed25519_keypair();
    CHECK(keypair.ok());
    if (!keypair.ok())
        return;
    const std::string public_key = keypair.value().public_key_base64();
    const auto app_root =
        (std::filesystem::temp_directory_path() / "MyApp.app").string();
    const auto journal_path =
        (std::filesystem::temp_directory_path() / "work" / "journal.json").string();

    relayup::HelperConfig config;
    config.install_root = app_root;
    config.manifest_public_keys = {public_key};
    config.client_identifier = "com.example.myapp";
    config.client_team_id = "ABCDE12345";
    CHECK(relayup::validate_helper_config(config).ok());

    auto broken = config;
    broken.client_identifier.clear();
    CHECK(!relayup::validate_helper_config(broken).ok());

    broken = config;
    broken.require_signed_client = false;
    broken.client_identifier.clear();
    CHECK(relayup::validate_helper_config(broken).ok());

    broken = config;
    broken.install_root = "relative/MyApp.app";
    CHECK(!relayup::validate_helper_config(broken).ok());

    broken = config;
    broken.install_root = "/";
    CHECK(!relayup::validate_helper_config(broken).ok());

    broken = config;
    broken.manifest_public_keys.clear();
    CHECK(!relayup::validate_helper_config(broken).ok());

    broken = config;
    broken.manifest_public_keys = {"id=not-base64"};
    CHECK(!relayup::validate_helper_config(broken).ok());

    // 配置文件：macOS 用 identifier，Windows 用 client_exe。
    auto windows = config;
    windows.client_identifier.clear();
    windows.client_team_id.clear();
    windows.client_exe =
        (std::filesystem::temp_directory_path() / "MyApp" / "relayup_app.exe").string();
    windows.service_name = "relayup.helper";
    windows.relaunch_uid.reset();
    windows.relaunch_gid.reset();
    windows.require_platform_signature = true;
    CHECK(relayup::validate_helper_config(windows).ok());

    auto reloaded = relayup::parse_helper_config(relayup::helper_config_json(windows));
    CHECK(reloaded.ok());
    if (reloaded.ok()) {
        CHECK(reloaded.value().install_root == windows.install_root);
        CHECK(reloaded.value().client_exe == windows.client_exe);
        CHECK(reloaded.value().manifest_public_keys == windows.manifest_public_keys);
        CHECK(reloaded.value().require_platform_signature);
        CHECK(!reloaded.value().relaunch_uid.has_value());
    }

    broken = windows;
    broken.client_exe = "relative/relayup_app.exe";
    CHECK(!relayup::validate_helper_config(broken).ok());

    CHECK(!relayup::parse_helper_config("not json").ok());
    CHECK(!relayup::parse_helper_config(R"({"install_root":"relative"})").ok());
    CHECK(!relayup::parse_helper_config(R"({"install_root":"/Applications/MyApp.app"})").ok());

    // 请求 / 回复协议。
    const std::string request_json = relayup::helper_request_json(journal_path);
    auto request = relayup::parse_helper_request(request_json);
    CHECK(request.ok());
    if (request.ok())
        CHECK(request.value().journal_path == std::filesystem::path(journal_path));

    auto roundtrip = relayup::parse_helper_request(relayup::helper_request_json(journal_path));
    CHECK(roundtrip.ok());
    if (roundtrip.ok())
        CHECK(roundtrip.value().journal_path == std::filesystem::path(journal_path));

    CHECK(!relayup::parse_helper_request("not json").ok());
    CHECK(!relayup::parse_helper_request(R"({"action":"apply","journal":"/tmp/j"})").ok());
    CHECK(!relayup::parse_helper_request(
               R"({"relayup":2,"action":"apply","journal":"/tmp/j"})")
               .ok());
    CHECK(!relayup::parse_helper_request(
               R"({"relayup":1,"action":"status","journal":"/tmp/j"})")
               .ok());
    CHECK(!relayup::parse_helper_request(
               R"({"relayup":1,"action":"apply","journal":"relative/journal.json"})")
               .ok());
    CHECK(!relayup::parse_helper_request(R"({"relayup":1,"action":"apply"})").ok());

    relayup::HelperReply reply;
    reply.ok = true;
    reply.code = "None";
    reply.message = "applied";
    auto parsed_reply = relayup::parse_helper_reply(relayup::helper_reply_json(reply));
    CHECK(parsed_reply.ok());
    if (parsed_reply.ok()) {
        CHECK(parsed_reply.value().ok);
        CHECK(parsed_reply.value().code == "None");
        CHECK(parsed_reply.value().message == "applied");
    }
    // 缺少 ok 字段时按失败回复解析，而不是解析错误。
    auto default_reply = relayup::parse_helper_reply(R"({"relayup":1})");
    CHECK(default_reply.ok());
    if (default_reply.ok())
        CHECK(!default_reply.value().ok);
    CHECK(!relayup::parse_helper_reply(R"({"ok":true})").ok());
    CHECK(!relayup::parse_helper_reply("broken").ok());

    // journal 边界：安装根、启动路径、签名绑定。
    relayup::Journal journal;
    journal.install_root = app_root;
    journal.relaunch_exe = "Contents/MacOS/MyApp";
    journal.manifest_raw = R"({"version":"1.1.0","build":2})";
    journal.manifest_signature = "signature";
    CHECK(relayup::validate_helper_journal(config, journal).ok());

    auto escaping = journal;
    escaping.relaunch_exe = "../../evil";
    CHECK(!relayup::validate_helper_journal(config, escaping).ok());

    auto wrong_root = journal;
    wrong_root.install_root = "/Applications/Other.app";
    CHECK(!relayup::validate_helper_journal(config, wrong_root).ok());

    auto unbound = journal;
    unbound.manifest_raw.clear();
    unbound.manifest_signature.clear();
    CHECK(!relayup::validate_helper_journal(config, unbound).ok());

#if defined(__APPLE__)
    // 未安装服务时客户端必须 fail closed（连接错误或超时都算失败）。
    auto missing = relayup::submit_journal_to_helper(
        "com.relayup.test.missing", std::filesystem::temp_directory_path() / "missing.json",
        std::chrono::milliseconds{500});
    CHECK(!missing.ok());
#endif
}

} // namespace relayup_tests
