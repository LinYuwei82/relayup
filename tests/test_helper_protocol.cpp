#include "test_support.h"
#include "relayup/helper_protocol.h"

namespace relayup_tests {

void test_helper_protocol()
{
    auto binding = make_test_journal("demo", std::string(64, 'a'));
    const std::string public_key = binding.key.public_key_base64();
    const auto app_root = std::filesystem::temp_directory_path() / "MyApp.app";
    const auto payload = std::filesystem::temp_directory_path() / "work" / "payload";

    relayup::HelperConfig config;
    config.product = "demo";
    config.install_root = app_root;
    config.work_root = std::filesystem::temp_directory_path() / "relayup-helper-work";
    config.relaunch_exe = "Contents/MacOS/MyApp";
    config.relaunch_args = {"--updated"};
    config.manifest_public_keys = {public_key};
    config.client_identifier = "com.example.myapp";
    config.client_team_id = "ABCDE12345";
    CHECK(relayup::validate_helper_config(config).ok());
    auto policy = relayup::helper_policy(config);
    CHECK(policy.product == "demo" && policy.relaunch_exe == config.relaunch_exe);
    CHECK(policy.enforce_helper_boundary);
    // 保留清单进策略即进授权面：配置里写乱序或重复，策略拿到的是归一形。
    auto ceiling = config;
    ceiling.preserved_paths = {"settings/config.ini", "data/app.db", "data/app.db"};
    CHECK(relayup::validate_helper_config(ceiling).ok());
    const std::vector<std::string> ceiling_policy{"data/app.db", "settings/config.ini"};
    CHECK(relayup::helper_policy(ceiling).preserved_paths == ceiling_policy);
    CHECK(relayup::helper_policy(config).preserved_paths.empty());

    auto broken = config;
    broken.client_identifier.clear();
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken.require_signed_client = false;
    CHECK(relayup::validate_helper_config(broken).ok());
    broken = config; broken.install_root = "relative/MyApp.app";
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.install_root = "/";
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.manifest_public_keys.clear();
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.manifest_public_keys = {"id=not-base64"};
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.relaunch_exe = "../escape";
    CHECK(!relayup::validate_helper_config(broken).ok());
    // 保留清单上限同样是运维手写的配置：畸形条目在 helper --check 就红，而不是等用户点更新
    // 时整条链判红。绝对形跨平台一致拒绝（POSIX 原生判定看不出盘符，Windows 不把 /x 当绝对）。
    broken = config; broken.preserved_paths = {"data/app.db", "/var/lib/app.db"};
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.preserved_paths = {"C:\\Windows\\app.db"};
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.preserved_paths = {"./data"};
    CHECK(!relayup::validate_helper_config(broken).ok());
    broken = config; broken.preserved_paths = {"data/app.db"};
    CHECK(relayup::validate_helper_config(broken).ok());
    // 错误只报下标不回显原文：含换行的条目会把 relayup.log 写出多行伪记录。
    broken = config; broken.preserved_paths = {"data/../app.db\nsecond"};
    auto ceiling_error = relayup::validate_helper_config(broken);
    CHECK(!ceiling_error.ok());
    CHECK(!ceiling_error.ok() &&
          ceiling_error.error().message.find("第 0 项") != std::string::npos);
    CHECK(!ceiling_error.ok() && ceiling_error.error().message.find('\n') == std::string::npos);
    // 序列化退化要在读配置时就红：脚本侧把数组写成标量或混进非字符串项，宽松解析会把上限
    // 静默丢成空，运维以为授权面写好了，实际等到用户点更新才判红。
    auto tamper_config = [&](const char *field, const relayup::json::Value &value) {
        auto node = relayup::json::parse(relayup::helper_config_json(ceiling));
        CHECK(node.ok());
        if (!node.ok())
            return std::string{};
        node.value().set(field, value);
        return relayup::json::dump(node.value(), 0);
    };
    CHECK(!relayup::parse_helper_config(
        tamper_config("preserved_paths", relayup::json::Value::make_string("data/app.db"))).ok());
    relayup::json::Value mixed = relayup::json::Value::make_array();
    mixed.children.push_back(relayup::json::Value::make_string("data/app.db"));
    mixed.children.push_back(relayup::json::Value::make_number(1));
    CHECK(!relayup::parse_helper_config(tamper_config("preserved_paths", mixed)).ok());
    // 显式 null 与缺键同义（没设上限），不算形状失真：脚本侧空清单的序列化形不该被误拒。
    const relayup::json::Value nulled;
    auto null_loaded = relayup::parse_helper_config(tamper_config("preserved_paths", nulled));
    CHECK(null_loaded.ok());
    CHECK(null_loaded.ok() && null_loaded.value().preserved_paths.empty());
    // relaunch_args 走同一条严判线：静默跳过非字符串项会让转发给重启进程的参数比配置里少，
    // 而失败点在 journal 提交之后，归因极难。
    auto args_base = ceiling;
    args_base.relaunch_args = {"--resume"};
    const auto args_json = relayup::helper_config_json(args_base);
    auto tamper_args = [&](const relayup::json::Value &value) {
        auto node = relayup::json::parse(args_json);
        CHECK(node.ok());
        if (!node.ok())
            return std::string{};
        node.value().set("relaunch_args", value);
        return relayup::json::dump(node.value(), 0);
    };
    CHECK(!relayup::parse_helper_config(
        tamper_args(relayup::json::Value::make_string("--resume"))).ok());
    relayup::json::Value args_mixed = relayup::json::Value::make_array();
    args_mixed.children.push_back(relayup::json::Value::make_string("--resume"));
    args_mixed.children.push_back(relayup::json::Value::make_number(1));
    const auto args_error = relayup::parse_helper_config(tamper_args(args_mixed));
    CHECK(!args_error.ok());
    CHECK(!args_error.ok() &&
          args_error.error().message.find("第 1 项") != std::string::npos);
    const relayup::json::Value args_nulled;
    auto args_null_loaded = relayup::parse_helper_config(tamper_args(args_nulled));
    CHECK(args_null_loaded.ok());
    CHECK(args_null_loaded.ok() && args_null_loaded.value().relaunch_args.empty());

    auto windows = config;
    windows.client_identifier.clear();
    windows.client_team_id.clear();
    windows.client_exe =
        (std::filesystem::temp_directory_path() / "MyApp" / "relayup_app.exe").string();
    windows.service_name = "RelayupTestHelper";
    windows.relaunch_uid = 1000;
    windows.relaunch_gid = 1001;
    windows.require_platform_signature = true;
    windows.require_notarization = true;
    windows.require_signing_identity = true;
    windows.allow_untrusted_platform_signature = true;
    windows.pipe_allowed_sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    windows.keep_backups = -1;
    windows.health_timeout = std::chrono::milliseconds{12345};
    windows.max_payload_bytes = 1234567;
    windows.max_payload_files = 4567;
    windows.notarized_cdhashes = "/Library/Application Support/com.relayup.helper/notarized-cdhashes.txt";
    windows.preserved_paths = {"data/app.db"};
    CHECK(relayup::validate_helper_config(windows).ok());
    auto reloaded = relayup::parse_helper_config(relayup::helper_config_json(windows));
    CHECK(reloaded.ok());
    if (reloaded.ok()) {
        const auto &actual = reloaded.value();
        CHECK(actual.product == windows.product);
        CHECK(actual.install_root == windows.install_root);
        CHECK(actual.work_root == windows.work_root);
        // 中文安装根：配置 JSON 必须按 UTF-8 写入/读回；Windows 上 path::string() 的 CP936
        // 字节若被当 UTF-8 解析，这里会读回乱码路径。
        {
            const auto base = std::filesystem::temp_directory_path() / L"\u4E2D\u6587\u5B89\u88C5";
            auto non_ascii = windows;
            non_ascii.install_root = base / "MyApp.app";
            non_ascii.work_root = base / "work";
            CHECK(relayup::validate_helper_config(non_ascii).ok());
            auto round = relayup::parse_helper_config(relayup::helper_config_json(non_ascii));
            CHECK(round.ok());
            if (round.ok()) {
                CHECK(round.value().install_root == non_ascii.install_root);
                CHECK(round.value().work_root == non_ascii.work_root);
            }
        }
        CHECK(actual.relaunch_exe == windows.relaunch_exe);
        CHECK(actual.relaunch_args == windows.relaunch_args);
        CHECK(actual.preserved_paths == windows.preserved_paths);
        CHECK(actual.manifest_public_keys == windows.manifest_public_keys);
        CHECK(actual.service_name == windows.service_name);
        CHECK(actual.require_signed_client == windows.require_signed_client);
        CHECK(actual.client_identifier == windows.client_identifier);
        CHECK(actual.client_team_id == windows.client_team_id);
        CHECK(actual.client_exe == windows.client_exe);
        CHECK(actual.require_platform_signature == windows.require_platform_signature);
        CHECK(actual.require_notarization == windows.require_notarization);
        CHECK(actual.notarized_cdhashes == windows.notarized_cdhashes);
        CHECK(actual.require_signing_identity == windows.require_signing_identity);
        CHECK(actual.allow_untrusted_platform_signature ==
              windows.allow_untrusted_platform_signature);
        CHECK(actual.pipe_allowed_sid == windows.pipe_allowed_sid);
        CHECK(actual.keep_backups == -1);
        CHECK(actual.health_timeout == windows.health_timeout);
        CHECK(actual.max_payload_bytes == windows.max_payload_bytes);
        CHECK(actual.max_payload_files == windows.max_payload_files);
        CHECK(actual.relaunch_uid == windows.relaunch_uid);
        CHECK(actual.relaunch_gid == windows.relaunch_gid);
    }
    CHECK(!relayup::parse_helper_config("not json").ok());

    const std::string request_json = relayup::helper_request_json(binding.journal, payload);
    auto request = relayup::parse_helper_request(request_json);
    CHECK(request.ok());
    if (request.ok()) {
        CHECK(request.value().update.update_id == binding.journal.update_id);
        CHECK(request.value().payload_path == payload);
    }
    CHECK(request_json.find("journal_path") == std::string::npos);
    CHECK(request_json.find("\"journal\"") == std::string::npos);
    CHECK(!relayup::parse_helper_request("not json").ok());
    CHECK(!relayup::parse_helper_request(R"({"relayup":1,"action":"apply","journal":"/tmp/j"})").ok());
    CHECK(!relayup::parse_helper_request(R"({"relayup":2,"action":"apply"})").ok());
    // v3 请求（内嵌 schema 3 journal）随 0.5.0 一并拒收，不做兼容层。
    CHECK(!relayup::parse_helper_request(R"({"relayup":3,"action":"apply"})").ok());

    relayup::HelperReply reply{true, "None", "applied"};
    auto parsed_reply = relayup::parse_helper_reply(relayup::helper_reply_json(reply));
    CHECK(parsed_reply.ok() && parsed_reply.value().ok);
    CHECK(!relayup::parse_helper_reply(R"({"relayup":1,"ok":true})").ok());
    CHECK(!relayup::parse_helper_reply(R"({"ok":true})").ok());

    CHECK(relayup::validate_helper_journal(config, binding.journal).ok());
    auto wrong_product = binding.journal;
    wrong_product.product = "other";
    wrong_product.update_id = relayup::derive_update_id(
        wrong_product.product, wrong_product.manifest_raw, wrong_product.manifest_signature);
    CHECK(!relayup::validate_helper_journal(config, wrong_product).ok());
    auto unbound = binding.journal;
    unbound.manifest_signature.clear();
    CHECK(!relayup::validate_helper_journal(config, unbound).ok());

    const auto config_root = make_temp("helper-config-trust");
    const auto config_path = config_root / "helper.json";
    write_text(config_path, relayup::helper_config_json(config));
#ifdef _WIN32
    CHECK(make_test_protected(config_path, false));
#endif
    auto trusted = relayup::read_helper_config(config_path);
    if (!trusted.ok()) {
        std::cerr << "read_helper_config 失败：" << trusted.error().message
                  << "（sys_error=" << trusted.error().sys_error << "）\n";
#ifdef _WIN32
        std::system(("icacls \"" + config_path.string() + "\" >> \"" +
                     (std::filesystem::temp_directory_path() / "acl-dump.txt").string() +
                     "\" 2>&1")
                        .c_str());
#endif
    }
    CHECK(trusted.ok() && trusted.value().product == config.product);
#ifndef _WIN32
    std::error_code permission_ec;
    std::filesystem::permissions(config_path, std::filesystem::perms::group_write,
                                 std::filesystem::perm_options::add, permission_ec);
    CHECK(!permission_ec);
    CHECK(!relayup::read_helper_config(config_path).ok());
    std::filesystem::permissions(config_path, std::filesystem::perms::group_write,
                                 std::filesystem::perm_options::remove, permission_ec);
    CHECK(relayup::read_helper_config(config_path).ok());
    const auto link = config_root / "helper-link.json";
    std::filesystem::create_symlink(config_path, link, permission_ec);
    CHECK(!permission_ec);
    if (!permission_ec)
        CHECK(!relayup::read_helper_config(link).ok());
#endif
    remove_tree(config_root);

#if defined(__APPLE__)
    auto missing = relayup::submit_update_to_helper(
        "com.relayup.test.missing", binding.journal, payload, std::chrono::milliseconds{500});
    CHECK(!missing.ok());
#endif
}

} // namespace relayup_tests
