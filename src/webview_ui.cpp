#include "relayup/webview_ui.h"

#include "relayup/mini_json.h"

#include <algorithm>
#include <cstdlib>
#include <system_error>
#include <utility>

namespace relayup {

namespace {

std::string json_string(const json::Value &object, std::string_view member)
{
    const json::Value *value = object.find(member);
    return value ? value->as_string() : std::string{};
}

} // namespace

const char *to_string(InstallerPage page)
{
    switch (page) {
    case InstallerPage::Checking: return "checking";
    case InstallerPage::UpToDate: return "up-to-date";
    case InstallerPage::Available: return "available";
    case InstallerPage::Downloading: return "downloading";
    case InstallerPage::ReadyToInstall: return "ready-to-install";
    case InstallerPage::Installed: return "installed";
    case InstallerPage::Skipped: return "skipped";
    case InstallerPage::Deferred: return "deferred";
    case InstallerPage::Failed: return "failed";
    }
    return "failed";
}

const char *to_string(InstallerAction action)
{
    switch (action) {
    case InstallerAction::Ready: return "ready";
    case InstallerAction::Install: return "install";
    case InstallerAction::Apply: return "apply";
    case InstallerAction::Skip: return "skip";
    case InstallerAction::Later: return "later";
    case InstallerAction::Cancel: return "cancel";
    case InstallerAction::Retry: return "retry";
    case InstallerAction::OpenNotes: return "open-notes";
    case InstallerAction::Dismiss: return "dismiss";
    }
    return "";
}

std::string installer_view_json(const InstallerViewModel &view)
{
    json::Value root = json::Value::make_object();
    root.set("protocol", json::Value::make_number(kInstallerProtocolVersion));
    root.set("page", json::Value::make_string(to_string(view.page)));
    root.set("current_version", json::Value::make_string(view.current_version));
    root.set("current_build", json::Value::make_number(view.current_build));
    root.set("version", json::Value::make_string(view.version));
    root.set("build", json::Value::make_number(view.build));
    root.set("channel", json::Value::make_string(view.channel));
    root.set("release_notes", json::Value::make_string(view.release_notes));
    root.set("release_notes_url", json::Value::make_string(view.release_notes_url));
    root.set("message", json::Value::make_string(view.message));
    root.set("error_code", json::Value::make_string(view.error_code));
    root.set("retryable", json::Value::make_bool(view.retryable));
    root.set("downloaded", json::Value::make_number(static_cast<double>(view.downloaded)));
    root.set("total", json::Value::make_number(static_cast<double>(view.total)));
    return json::dump(root, 0);
}

Result<InstallerMessage> parse_installer_message(std::string_view text)
{
    auto parsed = json::parse(text);
    if (!parsed)
        return make_error(ErrorCode::Internal, "安装器消息不是合法 JSON", "installer-ui");
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::Internal, "安装器消息必须是 JSON 对象", "installer-ui");

    const json::Value *protocol_value = root.find("relayup");
    const auto protocol = protocol_value ? protocol_value->as_u64(0) : 0;
    if (protocol != static_cast<std::uint64_t>(kInstallerProtocolVersion)) {
        return make_error(ErrorCode::Internal,
                          "安装器协议版本不匹配：页面 " + std::to_string(protocol) +
                              "，核心 " + std::to_string(kInstallerProtocolVersion),
                          "installer-ui");
    }

    const std::string action = json_string(root, "action");
    InstallerMessage message;
    message.protocol = static_cast<int>(protocol);
    message.locale = json_string(root, "locale");

    if (action == "ready")
        message.action = InstallerAction::Ready;
    else if (action == "install")
        message.action = InstallerAction::Install;
    else if (action == "apply")
        message.action = InstallerAction::Apply;
    else if (action == "skip")
        message.action = InstallerAction::Skip;
    else if (action == "later")
        message.action = InstallerAction::Later;
    else if (action == "cancel")
        message.action = InstallerAction::Cancel;
    else if (action == "retry")
        message.action = InstallerAction::Retry;
    else if (action == "open-notes")
        message.action = InstallerAction::OpenNotes;
    else if (action == "dismiss")
        message.action = InstallerAction::Dismiss;
    else
        return make_error(ErrorCode::Internal, "未知的安装器动作：" + action, "installer-ui");

    return message;
}

std::string installer_render_script(const InstallerViewModel &view)
{
    return "window.relayupInstaller.render(" + installer_view_json(view) + ");\n";
}

InstallerUi::InstallerUi(InstallerScriptSink sink) : sink_(std::move(sink))
{
}

InstallerViewModel InstallerUi::snapshot() const
{
    std::lock_guard lock(mutex_);
    return view_;
}

void InstallerUi::set_view(InstallerViewModel view)
{
    {
        std::lock_guard lock(mutex_);
        view_ = std::move(view);
    }
    render();
}

void InstallerUi::render() const
{
    InstallerScriptSink sink;
    InstallerViewModel view;
    {
        std::lock_guard lock(mutex_);
        sink = sink_;
        view = view_;
    }
    if (sink)
        sink(installer_render_script(view));
}

Result<InstallerMessage> InstallerUi::receive(std::string_view message_json)
{
    auto parsed = parse_installer_message(message_json);
    if (!parsed)
        return parsed.error();
    // 页面刚加载完：把当前快照推回去，避免宿主必须先记住状态。
    if (parsed.value().action == InstallerAction::Ready)
        render();
    return parsed;
}

std::filesystem::path InstallerUi::assets_directory(const std::filesystem::path &executable)
{
    if (const char *configured = std::getenv("RELAYUP_INSTALLER_ASSETS");
        configured != nullptr && *configured != '\0') {
        return std::filesystem::path(configured);
    }

    std::error_code ec;
    const auto exe_dir = executable.parent_path();
#if defined(__APPLE__)
    // MyApp.app/Contents/MacOS/MyApp → MyApp.app/Contents/Resources/installer-ui
    const auto resources = exe_dir.parent_path() / "Resources" / "installer-ui";
    if (std::filesystem::is_directory(resources, ec))
        return resources;
#endif
    // Windows/Linux：可执行文件旁的 installer-ui 目录。
    return exe_dir / "installer-ui";
}

InstallerFlow::InstallerFlow(UpdateManager &manager, std::string_view current_version,
                             std::int64_t current_build, InstallerUi &ui)
    : manager_(manager),
      current_version_(current_version),
      current_build_(current_build),
      ui_(ui)
{
    view_.current_version = current_version_;
    view_.current_build = current_build;
}

void InstallerFlow::start(std::stop_token token, const ProgressCallback &progress)
{
    checked_ = false;
    staged_.reset();

    view_ = InstallerViewModel{};
    view_.current_version = current_version_;
    view_.current_build = current_build_;
    view_.page = InstallerPage::Checking;
    render();

    auto checked = manager_.check(current_version_, current_build_, token);
    if (!checked) {
        fail(checked.error());
        return;
    }

    check_ = checked.take();
    checked_ = true;
    view_.version = check_.info.version;
    view_.build = check_.info.build;
    view_.channel = check_.info.channel;
    view_.release_notes = check_.info.release_notes;
    view_.release_notes_url = check_.info.release_notes_url;

    if (!check_.available) {
        view_.page = InstallerPage::UpToDate;
        view_.message = check_.unavailable_reason;
        render();
        return;
    }

    view_.page = InstallerPage::Available;
    view_.message.clear();
    render();
    // progress 只用于后续下载；检查阶段不产生字节进度。
    (void)progress;
}

void InstallerFlow::dispatch(const InstallerMessage &message, std::stop_token token,
                             const ProgressCallback &progress)
{
    switch (message.action) {
    case InstallerAction::Ready:
        ui_.render();
        return;

    case InstallerAction::Install: {
        if (!checked_ || view_.page != InstallerPage::Available)
            return;
        view_.page = InstallerPage::Downloading;
        view_.downloaded = 0;
        view_.total = 0;
        view_.message.clear();
        view_.error_code.clear();
        view_.retryable = false;
        render();

        std::uint64_t last_reported = 0;
        auto staged = manager_.download_and_stage(
            check_.info, token,
            [this, &last_reported, &progress](std::uint64_t done, std::uint64_t total) {
                view_.downloaded = done;
                view_.total = total;
                const std::uint64_t step_size =
                    total > 0 ? std::max<std::uint64_t>(total / 100, 1) : 256 * 1024;
                if (done == total || done - last_reported >= step_size) {
                    last_reported = done;
                    render();
                }
                if (progress)
                    progress(done, total);
            });
        if (!staged) {
            fail(staged.error());
            return;
        }
        staged_ = staged.take();
        view_.page = InstallerPage::ReadyToInstall;
        view_.downloaded = view_.total;
        view_.message.clear();
        render();
        return;
    }

    case InstallerAction::Apply:
        if (view_.page == InstallerPage::ReadyToInstall && staged_) {
            view_.page = InstallerPage::Installed;
            view_.message = "更新器已接管安装，应用即将重启";
            render();
        }
        return;

    case InstallerAction::Skip: {
        if (!checked_ || !check_.available)
            return;
        auto skipped = manager_.skip(check_.info.build, check_.info.version);
        if (!skipped) {
            fail(skipped.error());
            return;
        }
        view_.page = InstallerPage::Skipped;
        view_.message = "已跳过该版本";
        render();
        return;
    }

    case InstallerAction::Later:
        if (view_.page == InstallerPage::Checking)
            return;
        view_.page = InstallerPage::Deferred;
        view_.message = "已稍后提醒";
        render();
        return;

    case InstallerAction::Cancel:
        view_.page = InstallerPage::Deferred;
        view_.message = "已取消本次更新";
        render();
        return;

    case InstallerAction::Retry:
        if (view_.page != InstallerPage::Failed)
            return;
        start(token, progress);
        return;

    case InstallerAction::OpenNotes:
        // 打开详情页是页面/宿主行为，核心不改状态。
        return;

    case InstallerAction::Dismiss:
        // 关闭窗口由宿主决定；状态保持不变，便于宿主再次打开时恢复。
        return;
    }
}

std::optional<StagedUpdate> InstallerFlow::take_staged()
{
    auto staged = std::move(staged_);
    staged_.reset();
    return staged;
}

void InstallerFlow::fail(const Error &error)
{
    view_.page = InstallerPage::Failed;
    view_.error_code = to_string(error.code);
    view_.message = error.message;
    view_.retryable = error.retryable;
    render();
}

} // namespace relayup
