#pragma once

#include "relayup/result.h"
#include "relayup/update_manager.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace relayup {

// 安装器页面 ↔ 宿主协议版本。页面在每条消息里回传 relayup 字段；
// 宿主只接受同版本消息，升级协议时同步改页面与核心。
inline constexpr int kInstallerProtocolVersion = 1;

// 页面状态，与 console UI 的 check → 询问 → 下载 → 暂存 一一对应。
enum class InstallerPage {
    Checking,
    UpToDate,
    Available,
    Downloading,
    ReadyToInstall,
    Installed,
    Skipped,
    Deferred,
    Failed,
};

const char *to_string(InstallerPage page);

// 一次完整渲染所需的快照。字段全部走 JSON，页面不直接读宿主内存。
struct InstallerViewModel {
    InstallerPage page = InstallerPage::Checking;
    std::string current_version;
    std::int64_t current_build = 0;
    std::string version;
    std::int64_t build = 0;
    std::string channel;
    std::string release_notes;
    std::string release_notes_url;
    // 失败原因、跳过/稍后的补充说明等。
    std::string message;
    std::string error_code;
    bool retryable = false;
    std::uint64_t downloaded = 0;
    std::uint64_t total = 0;
};

std::string installer_view_json(const InstallerViewModel &view);

enum class InstallerAction {
    Ready,     // 页面加载完成，请宿主下发当前快照
    Install,   // 开始下载并暂存
    Apply,     // 已就绪：立即安装并重启（宿主执行 apply_and_relaunch）
    Skip,      // 跳过该版本（持久化）
    Later,     // 稍后提醒
    Cancel,    // 取消本次更新
    Retry,     // 失败后重试
    OpenNotes, // 打开详情页（仅页面/宿主处理，核心不改状态）
    Dismiss,   // 关闭安装器窗口（宿主处理，核心不改状态）
};

const char *to_string(InstallerAction action);

struct InstallerMessage {
    InstallerAction action = InstallerAction::Ready;
    int protocol = 0;
    std::string locale;
};

// 解析页面 → 宿主消息：{"relayup":1,"action":"install","locale":"zh-CN"}。
// 协议版本不匹配、action 未知或不是合法 JSON 时返回错误。
Result<InstallerMessage> parse_installer_message(std::string_view json);

// 宿主 → 页面：window.relayupInstaller.render(<InstallerViewModel>)。
std::string installer_render_script(const InstallerViewModel &view);

using InstallerScriptSink = std::function<void(std::string)>;

// 宿主无关的协议层：生成脚本、解析消息、保存当前快照。
// 线程安全：页面消息通常在 UI 线程调用 receive()，下载/暂存在工作线程调用 set_view()；
// sink 可能在任意线程触发，宿主必须切回 UI 线程再执行 JS。
class InstallerUi {
public:
    explicit InstallerUi(InstallerScriptSink sink);

    // 当前快照（按值返回，避免与后台渲染竞争）。
    InstallerViewModel snapshot() const;

    void set_view(InstallerViewModel view);
    // 重新发送当前快照；页面重载或收到 ready 后调用。
    void render() const;

    // 供 WebView 的 message handler 直接调用。收到 Ready 时会自动重发当前快照。
    Result<InstallerMessage> receive(std::string_view json);

    // 页面资源目录：优先环境变量 RELAYUP_INSTALLER_ASSETS；
    // 其次 macOS 的 Contents/Resources/installer-ui，最后可执行文件旁的 installer-ui。
    static std::filesystem::path assets_directory(const std::filesystem::path &executable);

private:
    InstallerScriptSink sink_;
    mutable std::mutex mutex_;
    InstallerViewModel view_;
};

// 事件驱动的安装流程：宿主在 UI 线程收消息，把 install/skip/later 投递给工作线程调用 dispatch。
// 所有 manager 调用都发生在调用 start()/dispatch() 的线程；页面渲染通过 InstallerUi 同步发出。
class InstallerFlow {
public:
    InstallerFlow(UpdateManager &manager, std::string_view current_version, std::int64_t current_build,
                  InstallerUi &ui);

    // 检查更新并进入 Checking → UpToDate / Available / Failed。
    void start(std::stop_token token = {}, const ProgressCallback &progress = {});
    // 处理页面动作。Install 会同步下载并暂存；Cancel 需要宿主另行 request_stop。
    void dispatch(const InstallerMessage &message, std::stop_token token = {},
                  const ProgressCallback &progress = {});

    // ReadyToInstall / Installed 时由宿主取走，随后调用 manager.apply_and_relaunch。
    std::optional<StagedUpdate> take_staged();

private:
    void fail(const Error &error);

    void render() { ui_.set_view(view_); }

    UpdateManager &manager_;
    std::string current_version_;
    std::int64_t current_build_ = 0;
    InstallerUi &ui_;
    InstallerViewModel view_;
    CheckResult check_;
    std::optional<StagedUpdate> staged_;
    bool checked_ = false;
};

} // namespace relayup
