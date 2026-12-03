#include "test_support.h"

#include "relayup/webview_ui.h"

#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace relayup_tests {

namespace {

relayup::InstallerMessage action(relayup::InstallerAction value)
{
    relayup::InstallerMessage message;
    message.protocol = relayup::kInstallerProtocolVersion;
    message.action = value;
    return message;
}

} // namespace

void test_installer_protocol()
{
    relayup::InstallerViewModel view;
    view.page = relayup::InstallerPage::Available;
    view.current_version = "1.0.0";
    view.current_build = 1;
    view.version = "1.1.0";
    view.build = 2;
    view.channel = "stable";
    view.release_notes = "修复 \"崩溃\"\n第二行";
    view.release_notes_url = "https://example.com/notes";
    view.downloaded = 512;
    view.total = 4096;

    const std::string encoded = relayup::installer_view_json(view);
    auto parsed = relayup::json::parse(encoded);
    CHECK(parsed.ok());
    if (parsed.ok()) {
        const auto &root = parsed.value();
        CHECK(root.find("protocol") && root.find("protocol")->as_u64() == 1);
        CHECK(root.find("page") && root.find("page")->as_string() == "available");
        CHECK(root.find("version") && root.find("version")->as_string() == "1.1.0");
        CHECK(root.find("release_notes") &&
              root.find("release_notes")->as_string() == view.release_notes);
        CHECK(root.find("downloaded") && root.find("downloaded")->as_u64() == 512);
        CHECK(root.find("total") && root.find("total")->as_u64() == 4096);
    }

    const std::string script = relayup::installer_render_script(view);
    CHECK(script.find("window.relayupInstaller.render(") == 0);
    CHECK(script.find("\"available\"") != std::string::npos);

    // 所有页面动作都能解析。
    const std::vector<std::pair<std::string, relayup::InstallerAction>> actions = {
        {"ready", relayup::InstallerAction::Ready},
        {"install", relayup::InstallerAction::Install},
        {"apply", relayup::InstallerAction::Apply},
        {"skip", relayup::InstallerAction::Skip},
        {"later", relayup::InstallerAction::Later},
        {"cancel", relayup::InstallerAction::Cancel},
        {"retry", relayup::InstallerAction::Retry},
        {"open-notes", relayup::InstallerAction::OpenNotes},
        {"dismiss", relayup::InstallerAction::Dismiss},
    };
    for (const auto &[name, expected] : actions) {
        auto message = relayup::parse_installer_message(
            R"({"relayup":1,"action":")" + name + R"(","locale":"zh-CN"})");
        CHECK(message.ok());
        if (message.ok()) {
            CHECK(message.value().action == expected);
            CHECK(message.value().locale == "zh-CN");
        }
        CHECK(std::string(relayup::to_string(expected)) == name);
    }

    CHECK(!relayup::parse_installer_message("not json").ok());
    CHECK(!relayup::parse_installer_message(R"({"action":"install"})").ok());
    CHECK(!relayup::parse_installer_message(R"({"relayup":2,"action":"install"})").ok());
    CHECK(!relayup::parse_installer_message(R"({"relayup":1,"action":"unknown"})").ok());
    CHECK(!relayup::parse_installer_message(R"([1,2,3])").ok());

    // UI 层：收到 ready 时自动重发当前快照；非法消息不渲染。
    std::vector<std::string> scripts;
    relayup::InstallerUi ui([&](std::string script_text) {
        scripts.push_back(std::move(script_text));
    });
    relayup::InstallerViewModel checking;
    checking.page = relayup::InstallerPage::Checking;
    checking.current_version = "1.0.0";
    ui.set_view(checking);
    CHECK(scripts.size() == 1);
    CHECK(scripts.back().find("\"checking\"") != std::string::npos);

    scripts.clear();
    auto ready = ui.receive(R"({"relayup":1,"action":"ready","locale":"zh-CN"})");
    CHECK(ready.ok());
    CHECK(ready.ok() && ready.value().action == relayup::InstallerAction::Ready);
    CHECK(ready.ok() && ready.value().locale == "zh-CN");
    CHECK(scripts.size() == 1);

    scripts.clear();
    const auto invalid = ui.receive(R"({"relayup":1,"action":"nope"})");
    CHECK(!invalid.ok());
    CHECK(scripts.empty());

    // 页面资源由 CMake 随产物复制；ctest 通过 RELAYUP_INSTALLER_ASSETS 指定源目录。
    if (const char *configured = std::getenv("RELAYUP_INSTALLER_ASSETS");
        configured != nullptr && *configured != '\0') {
        const auto assets = relayup::InstallerUi::assets_directory("/nonexistent/relayup");
        CHECK(assets == std::filesystem::path(configured));
        CHECK(std::filesystem::exists(assets / "index.html"));
        CHECK(std::filesystem::exists(assets / "installer.js"));
        CHECK(std::filesystem::exists(assets / "installer.css"));
        const auto html = read_text(assets / "index.html");
        CHECK(html.find("installer.js") != std::string::npos);
        CHECK(html.find("relayupInstaller") == std::string::npos);
    }
}

void test_installer_flow()
{
    const auto root = make_temp("installer-flow");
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

    const auto feed_key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.1.0","build":2,)"
        R"("release_notes":"修复崩溃","channel":"stable",)"
        R"("artifact":{"url":"payload","size":0,"sha256":")" +
        tree_hash.value() + R"(","signature":"test-signature"}})";
    write_text(feed / "manifest.json", make_sealed_manifest(manifest_payload, feed_key));

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = work;
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = make_feed_verifier(feed_key);
    auto make_manager = [&](const std::filesystem::path &source) {
        return std::make_unique<relayup::UpdateManager>(
            options, std::make_unique<relayup::FileSystemProvider>(source), verifier);
    };

    std::vector<std::string> scripts;
    relayup::InstallerUi ui([&](std::string script_text) {
        scripts.push_back(std::move(script_text));
    });

    // 稍后：进入 Deferred，不持久化跳过。
    {
        auto manager = make_manager(feed);
        relayup::InstallerFlow flow(*manager, "1.0.0", 1, ui);
        flow.start();
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);
        CHECK(ui.snapshot().version == "1.1.0");
        CHECK(ui.snapshot().release_notes == "修复崩溃");
        CHECK(ui.snapshot().channel == "stable");

        flow.dispatch(action(relayup::InstallerAction::Later));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Deferred);
        CHECK(manager->state() == relayup::UpdateState::Available);
        CHECK(!flow.take_staged().has_value());
    }

    // 安装：下载、校验、暂存，页面进入 ReadyToInstall；apply 后进入 Installed。
    {
        auto manager = make_manager(feed);
        relayup::InstallerFlow flow(*manager, "1.0.0", 1, ui);
        flow.start();
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);

        int progress_calls = 0;
        flow.dispatch(action(relayup::InstallerAction::Install), {},
                      [&](std::uint64_t, std::uint64_t) { ++progress_calls; });
        CHECK(ui.snapshot().page == relayup::InstallerPage::ReadyToInstall);
        CHECK(progress_calls > 0);
        CHECK(ui.snapshot().downloaded == ui.snapshot().total);

        flow.dispatch(action(relayup::InstallerAction::Apply));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Installed);
        auto staged = flow.take_staged();
        CHECK(staged.has_value());
        if (staged)
            CHECK(std::filesystem::exists(staged->payload / "new.txt"));
        CHECK(!flow.take_staged().has_value());

        // 非 Available 状态下重复 Install 不应再次下载。
        flow.dispatch(action(relayup::InstallerAction::Install));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Installed);
    }

    // 失败后重试：先缺少清单进入 Failed，补上清单后 Retry 回到 Available。
    {
        const auto empty_feed = root / "empty-feed";
        std::filesystem::create_directories(empty_feed);
        auto manager = make_manager(empty_feed);
        relayup::InstallerFlow flow(*manager, "1.0.0", 1, ui);
        flow.start();
        CHECK(ui.snapshot().page == relayup::InstallerPage::Failed);
        CHECK(!ui.snapshot().error_code.empty());

        write_text(empty_feed / "manifest.json",
                   make_sealed_manifest(manifest_payload, feed_key));
        flow.dispatch(action(relayup::InstallerAction::Retry));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);
        CHECK(ui.snapshot().version == "1.1.0");
    }

    // 关闭与打开详情页不改变状态。
    {
        auto manager = make_manager(feed);
        relayup::InstallerFlow flow(*manager, "1.0.0", 1, ui);
        flow.start();
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);
        flow.dispatch(action(relayup::InstallerAction::Dismiss));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);
        flow.dispatch(action(relayup::InstallerAction::OpenNotes));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);
    }

    // 跳过：持久化 skipped_build，下一次检查进入 UpToDate。
    {
        auto manager = make_manager(feed);
        relayup::InstallerFlow flow(*manager, "1.0.0", 1, ui);
        flow.start();
        CHECK(ui.snapshot().page == relayup::InstallerPage::Available);
        flow.dispatch(action(relayup::InstallerAction::Skip));
        CHECK(ui.snapshot().page == relayup::InstallerPage::Skipped);
        CHECK(manager->state() == relayup::UpdateState::UpToDate);
    }
    {
        auto manager = make_manager(feed);
        relayup::InstallerFlow flow(*manager, "1.0.0", 1, ui);
        flow.start();
        CHECK(ui.snapshot().page == relayup::InstallerPage::UpToDate);
        CHECK(!ui.snapshot().message.empty());
    }

    remove_tree(root);
}

} // namespace relayup_tests
