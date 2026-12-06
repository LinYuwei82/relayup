// relayup macOS 原生 WebView 宿主样例（#9 判据 1 与判据 3）。
//
// 结构：WKWebView 加载 assets/installer 页面，桥接走
// window.webkit.messageHandlers.relayupInstaller（页面 → 宿主）与
// evaluateJavaScript 的 window.relayupInstaller.render(...)（宿主 → 页面），
// 产品侧只用 relayup_core 的公开接口 InstallerUi / InstallerFlow / UpdateManager。
//
// 构建：examples/macos-webview-host/build.sh
// 运行与判据：examples/macos-webview-host/run_e2e.sh
//
// 线程契约（本样例要证明的东西之一）：
//   - InstallerFlow::dispatch 内部无锁，所有调用串到单个工作线程；
//   - InstallerUi 的 sink 可能在工作线程触发，必须切回主线程再执行 JS；
//   - 取消从主线程 request_stop（stop_source 线程安全），Cancel 动作排队等 worker 空出。

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>

#include "relayup/health.h"
#include "relayup/provider.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"
#include "relayup/webview_ui.h"

#include "relayup/path_utf8.h"
#include "relayup/sha256.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

constexpr const char *kAppVersion = "1.0.0";
constexpr std::int64_t kAppBuild = 1;
constexpr const char *kRelaunchExe = "MyApp";

std::string EnvText(const char *name, const char *fallback = "")
{
    const char *value = std::getenv(name);
    return (value != nullptr && *value != '\0') ? value : fallback;
}

std::int64_t EnvInt(const char *name, std::int64_t fallback)
{
    const std::string text = EnvText(name);
    if (text.empty())
        return fallback;
    try {
        return std::stoll(text);
    } catch (...) {
        return fallback;
    }
}

std::string JsonEscape(std::string_view text)
{
    std::string out;
    out.reserve(text.size() + 8);
    for (const char ch : text) {
        switch (ch) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(ch) < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
                out += buf;
            } else {
                out.push_back(ch);
            }
        }
    }
    return out;
}

std::int64_t NowMs()
{
    using clock = std::chrono::steady_clock;
    static const clock::time_point origin = clock::now();
    return std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - origin).count();
}

// 桥证据日志：JSON Lines，每行一个事件。剧本按行判定，不看宿主退出码单点。
class BridgeLog {
public:
    bool open(const std::filesystem::path &path)
    {
        std::lock_guard lock(mutex_);
        out_ = std::fopen(path.string().c_str(), "ab");
        return out_ != nullptr;
    }

    void write(std::string_view event, std::string_view fields = {})
    {
        std::lock_guard lock(mutex_);
        if (out_ == nullptr)
            return;
        std::fprintf(out_, "{\"ts\":%lld,\"event\":\"%s\"%s%s}\n",
                     static_cast<long long>(NowMs()), std::string(event).c_str(),
                     fields.empty() ? "" : ",", std::string(fields).c_str());
        std::fflush(out_);
    }

    void close()
    {
        std::lock_guard lock(mutex_);
        if (out_ != nullptr)
            std::fclose(out_);
        out_ = nullptr;
    }

private:
    std::mutex mutex_;
    FILE *out_ = nullptr;
};

BridgeLog &Log()
{
    static BridgeLog log;
    return log;
}

void Stdout(std::string_view line)
{
    fprintf(stdout, "%s\n", std::string(line).c_str());
    fflush(stdout);
}

struct ChunkPolicy {
    std::uint64_t chunk_bytes = 64 * 1024;
    std::chrono::milliseconds chunk_delay{20};
    // 结构性挡门：复制满 hold_after_bytes 后挂住（只轮询 stop_token），
    // 让"下载进行中"成为可判定的稳态，而不是靠毫秒余量抢时序。
    std::uint64_t hold_after_bytes = 0;
    std::chrono::milliseconds hold_max{15000};
    // 挂起发生时置位，供场景判定"此刻下载确实在途中"。
    std::atomic<bool> *hold_flag = nullptr;
};

std::uint64_t TreeBytes(const std::filesystem::path &root)
{
    std::error_code ec;
    std::uint64_t total = 0;
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (!ec && it->is_regular_file())
            total += static_cast<std::uint64_t>(std::filesystem::file_size(it->path(), ec));
    }
    return total;
}

// 只替换"搬运节奏"，不替换任何校验：清单仍走 FileSystemProvider 的真实解析，
// 落地字节由核心侧 inspect_staged_payload 重新做树哈希比对。
class ChunkedFileProvider final : public relayup::UpdateProvider {
public:
    ChunkedFileProvider(std::filesystem::path root, ChunkPolicy policy)
        : root_(std::move(root)), fs_(std::make_unique<relayup::FileSystemProvider>(root_)),
          policy_(policy)
    {
    }

    relayup::Result<relayup::ManifestBundle> fetch_manifest(std::stop_token token) override
    {
        return fs_->fetch_manifest(token);
    }

    relayup::Result<std::filesystem::path> stage_artifact(
        const relayup::Artifact &artifact, const std::filesystem::path &staging_root,
        const relayup::ProgressCallback &progress, std::stop_token token) override
    {
        std::error_code ec;
        const std::filesystem::path source = root_ / std::filesystem::path(artifact.url);
        if (!std::filesystem::is_directory(source, ec))
            return relayup::make_error(relayup::ErrorCode::NotFound,
                                       "样例 provider 只支持目录产物：" + artifact.url, "stage");
        const std::filesystem::path destination = staging_root / "payload";
        std::filesystem::remove_all(destination, ec);
        std::filesystem::create_directories(destination, ec);
        if (ec)
            return relayup::make_error(relayup::ErrorCode::PermissionDenied,
                                       "创建样例 staging 目录失败", "stage");

        const std::uint64_t total = TreeBytes(source);
        std::uint64_t moved = 0;
        std::vector<std::filesystem::path> files;
        for (std::filesystem::recursive_directory_iterator it(source, ec), end; !ec && it != end;
             it.increment(ec)) {
            if (it->is_directory(ec)) {
                std::filesystem::create_directories(
                    destination / std::filesystem::relative(it->path(), source, ec), ec);
                continue;
            }
            if (!it->is_regular_file(ec))
                continue;
            files.push_back(it->path());
        }

        for (const auto &file : files) {
            if (token.stop_requested())
                return relayup::make_error(relayup::ErrorCode::Cancelled, "已取消", "stage");
            const auto target = destination / std::filesystem::relative(file, source, ec);
            std::ifstream in(file, std::ios::binary);
            std::ofstream out(target, std::ios::binary | std::ios::trunc);
            if (!in || !out)
                return relayup::make_error(relayup::ErrorCode::Internal, "样例复制打开文件失败",
                                           "stage");
            std::vector<char> buffer(static_cast<std::size_t>(policy_.chunk_bytes));
            while (in) {
                if (token.stop_requested())
                    return relayup::make_error(relayup::ErrorCode::Cancelled, "已取消", "stage");
                in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
                const std::streamsize got = in.gcount();
                if (got <= 0)
                    break;
                out.write(buffer.data(), got);
                if (!out)
                    return relayup::make_error(relayup::ErrorCode::Internal, "样例复制写入失败",
                                               "stage");
                moved += static_cast<std::uint64_t>(got);
                if (progress)
                    progress(moved, total);
                HoldIfArmed(moved, token);
                if (token.stop_requested())
                    return relayup::make_error(relayup::ErrorCode::Cancelled, "已取消", "stage");
                if (policy_.chunk_delay.count() > 0)
                    std::this_thread::sleep_for(policy_.chunk_delay);
            }
            if (out.close(), !out)
                return relayup::make_error(relayup::ErrorCode::Internal, "样例复制落盘失败",
                                           "stage");
            // 必须搬运权限位：自写分块复制若丢掉 +x，换入后的主程序 exec 直接失败，
            // 事务会在健康等待处判红并回滚（本机实测踩到）。
            std::error_code perm_ec;
            const auto src_perms = std::filesystem::status(file, perm_ec).permissions();
            if (perm_ec)
                return relayup::make_error(relayup::ErrorCode::PermissionDenied,
                                           "样例读取源权限失败：" + perm_ec.message(), "stage");
            std::filesystem::permissions(target, src_perms, std::filesystem::perm_options::replace,
                                        perm_ec);
            if (perm_ec)
                return relayup::make_error(relayup::ErrorCode::PermissionDenied,
                                           "样例复制权限位失败：" + perm_ec.message(), "stage");
        }
        // 与 FileSystemProvider 同样的收尾校验：清单声明的树哈希必须命中暂存结果。
        // 校验留在样例 provider 里，哈希不符的用例才能证明"桥与页面确实把核心的
        // 校验失败呈现为 failed 页"，而不是宿主自己吞掉。
        auto digest = relayup::sha256_tree(destination);
        if (!digest)
            return digest.error();
        if (digest.value() != artifact.sha256)
            return relayup::make_error(
                relayup::ErrorCode::HashMismatch,
                "样例 provider 暂存树哈希与清单不符（期望 " + artifact.sha256 + "，实际 " +
                    digest.value() + "）",
                "stage");

        if (progress && total > 0)
            progress(total, total);
        return destination;
    }

private:
    void HoldIfArmed(std::uint64_t moved, std::stop_token token)
    {
        if (policy_.hold_after_bytes == 0 || held_)
            return;
        if (moved < policy_.hold_after_bytes)
            return;
        held_ = true;
        if (policy_.hold_flag != nullptr)
            policy_.hold_flag->store(true);
        Log().write("provider_hold", "\"moved\":" + std::to_string(moved));
        const auto deadline = std::chrono::steady_clock::now() + policy_.hold_max;
        while (!token.stop_requested() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        Log().write("provider_hold_release",
                    "\"stop_requested\":" + std::string(token.stop_requested() ? "true" : "false") +
                        ",\"moved\":" + std::to_string(moved));
    }

    std::filesystem::path root_;
    std::unique_ptr<relayup::FileSystemProvider> fs_;
    ChunkPolicy policy_;
    bool held_ = false;
};

struct HostConfig {
    std::string feed;
    std::filesystem::path install;
    std::filesystem::path work;
    std::filesystem::path updater;
    std::filesystem::path bootstrap;
    std::string public_key;
    std::filesystem::path assets;
    std::filesystem::path bridge_log;
    std::string scenario = "full";
    std::int64_t timeout_ms = 45000;
    std::int64_t hold_after_bytes = 0;
    std::int64_t hold_max_ms = 15000;
    bool apply_on_done = true;
};

std::optional<HostConfig> LoadHostConfig()
{
    HostConfig config;
    config.feed = EnvText("RELAYUP_FEED");
    config.install = EnvText("RELAYUP_INSTALL");
    config.work = EnvText("RELAYUP_WORK");
    config.updater = EnvText("RELAYUP_UPDATER");
    config.bootstrap = EnvText("RELAYUP_BOOTSTRAP");
    config.public_key = EnvText("RELAYUP_PUBLIC_KEY");
    config.bridge_log = EnvText("RELAYUP_BRIDGE_LOG");
    config.scenario = EnvText("RELAYUP_HOST_SCENARIO", "full");
    config.timeout_ms = EnvInt("RELAYUP_HOST_TIMEOUT_MS", 45000);
    config.hold_after_bytes = EnvInt("RELAYUP_HOST_HOLD_AFTER_BYTES", 0);
    config.hold_max_ms = EnvInt("RELAYUP_HOST_HOLD_MAX_MS", 15000);
    config.apply_on_done = EnvText("RELAYUP_HOST_APPLY", "1") != "0";

    if (const char *assets = std::getenv("RELAYUP_INSTALLER_ASSETS"); assets != nullptr &&
                                                                            *assets != '\0') {
        config.assets = assets;
    }

    if (config.feed.empty() || config.install.empty() || config.work.empty() ||
        config.updater.empty() || config.public_key.empty() || config.bridge_log.empty()) {
        Stdout("host: 缺少环境变量 RELAYUP_FEED / RELAYUP_INSTALL / RELAYUP_WORK / "
               "RELAYUP_UPDATER / RELAYUP_PUBLIC_KEY / RELAYUP_BRIDGE_LOG");
        return std::nullopt;
    }
    if (config.assets.empty()) {
        config.assets = relayup::InstallerUi::assets_directory(config.updater);
    }
    std::error_code indexEc;
    if (!std::filesystem::exists(config.assets / "index.html", indexEc)) {
        Stdout("host: 找不到页面资源 " + relayup::path_to_utf8(config.assets / "index.html"));
        return std::nullopt;
    }
    return config;
}

} // namespace

@interface RelayupHost : NSObject <WKScriptMessageHandler, WKNavigationDelegate>
- (instancetype)initWithConfig:(const void *)config;
- (void)attachWebView:(WKWebView *)webView controller:(WKUserContentController *)controller;
- (void)tick;
- (void)destroyPage:(NSString *)reason;
- (void)shutdownWorker;
- (void)finishScenario:(int)code reason:(const char *)reason;
- (BOOL)scenarioDone;
- (int)exitCode;
@end

@interface RelayupHost ()
- (void)enqueue:(std::function<void()> &&)action;
- (void)runWorker;
- (void)pumpScript:(NSString *)script;
- (void)readbackPage;
- (BOOL)waitForRenderedPage:(NSString *)page timeoutMs:(int)timeout_ms;
- (NSString *)currentPage;
- (void)startCheck;
- (void)dispatchOnWorker:(const relayup::InstallerMessage &)message;
- (void)clickButton:(NSString *)buttonId reason:(NSString *)reason;
- (BOOL)buttonClickedFor:(NSString *)tag;
- (void)markButtonClickedFor:(NSString *)tag;
@end

@implementation RelayupHost {
    HostConfig config_;
    std::unique_ptr<relayup::UpdateManager> manager_;
    std::unique_ptr<relayup::InstallerUi> ui_;
    std::unique_ptr<relayup::InstallerFlow> flow_;
    std::deque<std::function<void()>> queue_;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::thread worker_;
    std::stop_source stop_source_;
    WKWebView *webView_;
    WKUserContentController *contentController_;
    NSMutableArray<NSString *> *clicked_tags_;
    bool queue_closed_;
    bool page_alive_;
    bool first_ready_seen_;
    std::atomic<int> downloading_renders_;
    std::atomic<int> click_scripts_sent_;
    std::atomic<bool> scenario_done_;
    std::atomic<bool> download_held_;
    std::atomic<int> exit_code_;
    std::string current_page_;
    std::mutex page_mutex_;
    // 渲染屏障：交接是终止式（宿主随后必须退出），所以 apply 之前先等页面把
    // installed 真的显示出来，而不是假定"发过脚本＝页面已呈现"。
    std::mutex readback_mutex_;
    std::condition_variable readback_cv_;
    std::string readback_page_;
}

- (instancetype)initWithConfig:(const void *)raw_config
{
    if (self = [super init]) {
        config_ = *static_cast<const HostConfig *>(raw_config);
        queue_closed_ = false;
        page_alive_ = true;
        first_ready_seen_ = false;
        downloading_renders_.store(0);
        click_scripts_sent_.store(0);
        scenario_done_.store(false);
        download_held_.store(false);
        exit_code_.store(3);

        relayup::UpdateOptions options;
        options.product = "webview-host-demo";
        options.work_root = config_.work;
        options.install_root = config_.install;
        options.updater_exe = config_.updater;
        options.relaunch_exe = kRelaunchExe;
        options.manifest_public_key = config_.public_key;
        if (!config_.bootstrap.empty())
            options.bootstrap_exe = config_.bootstrap;

        ChunkPolicy policy;
        policy.hold_after_bytes = static_cast<std::uint64_t>(config_.hold_after_bytes);
        policy.hold_max = std::chrono::milliseconds(config_.hold_max_ms);
        policy.hold_flag = &download_held_;
        auto provider = std::make_unique<ChunkedFileProvider>(config_.feed, policy);

        auto key = relayup::Ed25519Verifier::from_base64(config_.public_key);
        if (!key) {
            Stdout("host: 公钥解析失败 " + key.error().message);
            return nil;
        }
        manager_ = std::make_unique<relayup::UpdateManager>(
            std::move(options), std::move(provider),
            std::make_shared<relayup::Ed25519Verifier>(key.take()));

        // ObjC++ 限制：C++ lambda（含 std::function/std::thread 的闭包）不能捕获 self。
        // 这里用非拥有的 __bridge 指针回转：宿主由 main() 强持有直到进程退出，
        // 且 InstallerUi 的 sink 若强引用宿主会形成 self→ui_→sink→self 循环。
        void *selfRef = (__bridge void *)self;
        auto ui = std::make_unique<relayup::InstallerUi>([selfRef](std::string script) {
            RelayupHost *owner = (__bridge RelayupHost *)selfRef;
            NSString *js = @(script.c_str());
            dispatch_async(dispatch_get_main_queue(), ^{
                [owner pumpScript:js];
            });
        });
        ui_ = std::move(ui);
        flow_ = std::make_unique<relayup::InstallerFlow>(*manager_, kAppVersion, kAppBuild, *ui_);

        worker_ = std::thread([selfRef] {
            [(__bridge RelayupHost *)selfRef runWorker];
        });

        Log().write("host_start",
                    "\"scenario\":\"" + JsonEscape(config_.scenario) + "\",\"assets\":\"" +
                        JsonEscape(relayup::path_to_utf8(config_.assets)) + "\"");
    }
    return self;
}

- (void)dealloc
{
    [self shutdownWorker];
}

- (void)shutdownWorker
{
    if (worker_.joinable()) {
        {
            std::lock_guard lock(queue_mutex_);
            queue_closed_ = true;
        }
        queue_cv_.notify_all();
        worker_.join();
    }
}

- (void)enqueue:(std::function<void()> &&)action
{
    {
        std::lock_guard lock(queue_mutex_);
        if (queue_closed_)
            return;
        queue_.push_back(std::move(action));
    }
    queue_cv_.notify_one();
}

- (void)runWorker
{
    void *selfRef = (__bridge void *)self;
    for (;;) {
        std::function<void()> action;
        {
            std::unique_lock lock(queue_mutex_);
            queue_cv_.wait(lock, [selfRef] {
                RelayupHost *owner = (__bridge RelayupHost *)selfRef;
                return owner->queue_closed_ || !owner->queue_.empty();
            });
            if (queue_.empty())
                return;
            action = std::move(queue_.front());
            queue_.pop_front();
        }
        action();
    }
}

- (void)attachWebView:(WKWebView *)webView controller:(WKUserContentController *)controller
{
    webView_ = webView;
    contentController_ = controller;
}

// 宿主 -> 页面：唯一出口。页面销毁后只记跳过事件，不再打 JS。
- (void)pumpScript:(NSString *)script
{
    const std::string script_text = std::string([script UTF8String]);
    if (!page_alive_ || webView_ == nil) {
        Log().write("host_to_page_skipped",
                    "\"script_prefix\":\"" + JsonEscape(script_text.substr(0, 48)) + "\"");
        return;
    }
    [webView_ evaluateJavaScript:script
               completionHandler:^(id result, NSError *error) {
                   (void)result;
                   Log().write("host_to_page",
                               "\"js_ok\":" + std::string(error == nil ? "true" : "false") +
                                   ",\"js_error\":\"" +
                                   JsonEscape(error == nil
                                                  ? ""
                                                  : std::string(
                                                        [error.localizedDescription UTF8String])) +
                                   "\",\"script_prefix\":\"" +
                                   JsonEscape(script_text.substr(0, 48)) + "\"");
                   [self readbackPage];
               }];
}

- (void)readbackPage
{
    if (!page_alive_ || webView_ == nil)
        return;
    // 回读真实 DOM 文本：证明页面确实消费了宿主状态，而不是宿主单方面发脚本成功。
    NSString *probe = @"JSON.stringify({"
                      @"page:document.body.dataset.page,"
                      @"title:document.getElementById('title').textContent,"
                      @"subtitle:document.getElementById('subtitle').textContent,"
                      @"currentVersion:document.getElementById('currentVersion').textContent,"
                      @"newVersion:document.getElementById('newVersion').textContent,"
                      @"channel:document.getElementById('channel').textContent,"
                      @"notes:document.getElementById('notes').textContent,"
                      @"notesVisible:!document.getElementById('notesSection').hidden,"
                      @"notesUrl:document.getElementById('notesLink').dataset.url,"
                      @"notesLinkHidden:document.getElementById('notesLink').hidden,"
                      @"percent:document.getElementById('progressPercent').textContent,"
                      @"bytes:document.getElementById('progressBytes').textContent,"
                      @"aria:document.getElementById('progressBar').getAttribute('aria-valuenow'),"
                      @"primary:document.getElementById('primary').textContent,"
                      @"primaryAction:document.getElementById('primary').dataset.action,"
                      @"secondary:document.getElementById('secondary').textContent,"
                      @"secondaryAction:document.getElementById('secondary').dataset.action,"
                      @"tertiary:document.getElementById('tertiary').textContent,"
                      @"tertiaryAction:document.getElementById('tertiary').dataset.action,"
                      @"message:document.getElementById('message').textContent})";
    [webView_ evaluateJavaScript:probe
               completionHandler:^(id result, NSError *error) {
                   std::string text =
                       (result != nil && [result isKindOfClass:[NSString class]])
                           ? std::string([(NSString *)result UTF8String])
                           : std::string();
                   {
                       std::lock_guard lock(page_mutex_);
                       current_page_.clear();
                       const std::string marker = "\"page\":\"";
                       const auto begin = text.find(marker);
                       if (begin != std::string::npos) {
                           const auto end = text.find('"', begin + marker.size());
                           if (end != std::string::npos)
                               current_page_ = text.substr(begin + marker.size(),
                                                           end - begin - marker.size());
                       }
                   }
                   const bool downloading = current_page_ == "downloading";
                   {
                       std::lock_guard lock(readback_mutex_);
                       readback_page_ = current_page_;
                   }
                   readback_cv_.notify_all();
                   Log().write("dom_readback",
                               "\"js_ok\":" + std::string(error == nil ? "true" : "false") +
                                   ",\"dom\":" + (text.empty() ? std::string("null") : text));
                   if (downloading)
                       downloading_renders_.fetch_add(1);
               }];
}

- (BOOL)waitForRenderedPage:(NSString *)page timeoutMs:(int)timeout_ms
{
    // 只在工作线程调用：等主线程的 DOM 回读把目标页面确认下来，再决定下一步。
    // 页面已销毁或场景已结束时立刻返回，避免把屏障变成挂死。
    const std::string want = std::string([page UTF8String]);
    void *selfRef = (__bridge void *)self;
    RelayupHost *owner = (__bridge RelayupHost *)selfRef;
    std::unique_lock<std::mutex> lock(owner->readback_mutex_);
    owner->readback_cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms),
                                 [selfRef, want] {
                                     RelayupHost *o = (__bridge RelayupHost *)selfRef;
                                     return o->readback_page_ == want || !o->page_alive_ ||
                                            o->scenario_done_.load();
                                 });
    return owner->readback_page_ == want;
}

- (NSString *)currentPage
{
    std::lock_guard lock(page_mutex_);
    return @(current_page_.c_str());
}

// 页面 -> 宿主：只接受 relayupInstaller 命名通道的字符串消息，交给产品侧协议层解析。
- (void)userContentController:(WKUserContentController *)controller
      didReceiveScriptMessage:(WKScriptMessage *)message
{
    (void)controller;
    if (![message.name isEqualToString:@"relayupInstaller"] ||
        ![message.body isKindOfClass:[NSString class]]) {
        Log().write("page_to_host_rejected",
                    "\"name\":\"" + JsonEscape(std::string([message.name UTF8String])) + "\"");
        return;
    }
    const std::string body = std::string([(NSString *)message.body UTF8String]);
    auto parsed = ui_->receive(body);
    if (!parsed) {
        Log().write("page_to_host_error",
                    "\"raw\":\"" + JsonEscape(body) + "\",\"error\":\"" +
                        JsonEscape(parsed.error().message) + "\"");
        return;
    }
    const relayup::InstallerMessage action_message = parsed.take();
    const std::string action_name = relayup::to_string(action_message.action);
    Log().write("page_to_host", "\"action\":\"" + JsonEscape(action_name) +
                                    "\",\"protocol\":" + std::to_string(action_message.protocol) +
                                    ",\"locale\":\"" + JsonEscape(action_message.locale) + "\"");

    if (!first_ready_seen_ && action_message.action == relayup::InstallerAction::Ready) {
        first_ready_seen_ = true;
        [self startCheck];
        return;
    }

    switch (action_message.action) {
    case relayup::InstallerAction::Cancel:
        // 取消必须立刻打断在途下载：stop_source 线程安全，直接在主线程按停；
        // dispatch(Cancel) 只能排队等工作线程空出（它正阻塞在 download_and_stage 里）。
        stop_source_.request_stop();
        Log().write("host_stop_requested", "\"from\":\"cancel\"");
        break;
    case relayup::InstallerAction::Dismiss:
        Log().write("host_dismiss");
        break;
    case relayup::InstallerAction::OpenNotes:
        // 详情页由宿主打开（本样例不真的启动浏览器，避免不可逆的外部副作用）；
        // 只记录动作到达时的页面，证明核心状态未被该动作改动。
        Log().write("host_open_notes",
                    "\"page_at_open_notes\":\"" +
                        JsonEscape(std::string([[self currentPage] UTF8String])) + "\"");
        break;
    default:
        break;
    }

    void *selfRef = (__bridge void *)self;
    [self enqueue:[selfRef, action_message] {
        [(__bridge RelayupHost *)selfRef dispatchOnWorker:action_message];
    }];
}

- (void)startCheck
{
    void *selfRef = (__bridge void *)self;
    [self enqueue:[selfRef] {
        RelayupHost *owner = (__bridge RelayupHost *)selfRef;
        Log().write("flow_start");
        owner->flow_->start(owner->stop_source_.get_token());
        Log().write("flow_start_returned",
                    "\"page\":\"" +
                        JsonEscape(std::string([[owner currentPage] UTF8String])) + "\"");
    }];
}

- (void)dispatchOnWorker:(const relayup::InstallerMessage &)message
{
    Log().write("flow_dispatch",
                "\"action\":\"" + std::string(relayup::to_string(message.action)) + "\"");
    flow_->dispatch(message, stop_source_.get_token());

    if (message.action == relayup::InstallerAction::Install) {
        // 这里不能 take_staged()：InstallerFlow::dispatch(Apply) 的前置条件是它自己
        // 还持有暂存结果，宿主提前取走会让 installed 页永远不出现（本机实测踩到）。
        const auto snapshot = ui_->snapshot();
        const std::string fields =
            "\"state\":\"" + std::string(relayup::to_string(manager_->state())) +
            "\",\"page\":\"" + std::string(relayup::to_string(snapshot.page)) +
            "\",\"error_code\":\"" + JsonEscape(snapshot.error_code) + "\"";
        if (snapshot.page == relayup::InstallerPage::ReadyToInstall)
            Log().write("flow_staged", fields);
        else
            Log().write("flow_not_staged", fields);
    }

    if (message.action == relayup::InstallerAction::Apply) {
        // 交接前等 installed 真的显示在页面上：屏障按"页面已呈现"这个结构条件放行，
        // 不靠固定 sleep；超时也照常交接，只把没呈现这件事记进证据。
        const bool rendered = [self waitForRenderedPage:@"installed" timeoutMs:5000];
        Log().write("flow_apply_render_barrier",
                    "\"installed_rendered\":" + std::string(rendered ? "true" : "false"));
        auto staged = flow_->take_staged();
        if (!staged) {
            Log().write("flow_apply_without_staged");
            return;
        }
        Log().write("flow_journal",
                    "\"journal\":\"" +
                        JsonEscape(relayup::path_to_utf8(staged->journal_path)) + "\"");
        if (!config_.apply_on_done) {
            Log().write("flow_apply_skipped");
            return;
        }
        auto receipt = manager_->apply_and_relaunch(*staged);
        if (!receipt) {
            Log().write("flow_apply_error",
                        "\"code\":\"" + std::string(relayup::to_string(receipt.error().code)) +
                            "\",\"message\":\"" + JsonEscape(receipt.error().message) + "\"");
            return;
        }
        Log().write("flow_handed_off",
                    "\"updater_pid\":" + std::to_string(receipt.value().updater_pid) +
                        ",\"journal\":\"" +
                        JsonEscape(relayup::path_to_utf8(receipt.value().journal_path)) + "\"");
        // 交接是终止式：宿主必须立刻退出，不能再碰安装目录。
        [self finishScenario:0 reason:"handed_off"];
    }
}

- (void)clickButton:(NSString *)buttonId reason:(NSString *)reason
{
    if (!page_alive_) {
        Log().write("click_skipped",
                    "\"button\":\"" + JsonEscape(std::string([buttonId UTF8String])) + "\"");
        return;
    }
    NSString *script = [NSString
        stringWithFormat:
            @"(function(){var b=document.getElementById('%@');"
            @"if(!b||b.hidden){return 'absent';}"
            @"var a=b.dataset.action||'';if(!a){return 'no-action';}"
            @"b.click();return 'clicked:'+a;})()",
            buttonId];
    std::string reason_text = std::string([reason UTF8String]);
    std::string button_text = std::string([buttonId UTF8String]);
    [webView_ evaluateJavaScript:script
               completionHandler:^(id result, NSError *error) {
                   click_scripts_sent_.fetch_add(1);
                   Log().write("click_injected",
                               "\"button\":\"" + JsonEscape(button_text) + "\",\"reason\":\"" +
                                   JsonEscape(reason_text) + "\",\"result\":\"" +
                                   JsonEscape((result != nil && [result isKindOfClass:[NSString class]])
                                                  ? std::string([(NSString *)result UTF8String])
                                                  : std::string("<null>")) +
                                   "\",\"js_ok\":" + std::string(error == nil ? "true" : "false"));
               }];
}

- (void)destroyPage:(NSString *)reason
{
    if (!page_alive_)
        return;
    page_alive_ = false;
    Log().write("page_destroy_begin",
                "\"reason\":\"" + JsonEscape(std::string([reason UTF8String])) + "\"");
    [contentController_ removeScriptMessageHandlerForName:@"relayupInstaller"];
    [webView_ removeFromSuperview];
    webView_ = nil;
    contentController_ = nil;
    Log().write("page_destroy_end");
    readback_cv_.notify_all();
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation
{
    (void)webView;
    (void)navigation;
    Log().write("nav_finished");
}

- (void)webView:(WKWebView *)webView didFailProvisionalNavigation:(WKNavigation *)navigation
                      withError:(NSError *)error
{
    (void)webView;
    (void)navigation;
    Log().write("nav_provisional_fail",
                "\"error\":\"" + JsonEscape(std::string([error.localizedDescription UTF8String])) +
                    "\"");
    [self finishScenario:4 reason:"navigation-failed"];
}

- (void)webView:(WKWebView *)webView didFailNavigation:(WKNavigation *)navigation
                      withError:(NSError *)error
{
    (void)webView;
    (void)navigation;
    Log().write("nav_fail",
                "\"error\":\"" + JsonEscape(std::string([error.localizedDescription UTF8String])) +
                    "\"");
    [self finishScenario:4 reason:"navigation-failed"];
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)webView
{
    (void)webView;
    // WebContent 进程被系统回收：这是宿主必须显式处理的分支，不能静默当成还在渲染。
    page_alive_ = false;
    Log().write("web_content_terminated");
    [self finishScenario:5 reason:"web-content-terminated"];
}

- (void)tick
{
    const std::string page = [self currentPage].UTF8String;
    const std::string &scenario = config_.scenario;

    if (scenario == "skip" && page == "available" &&
        [self buttonClickedFor:@"skip"] == false) {
        [self markButtonClickedFor:@"skip"];
        [self clickButton:@"tertiary" reason:@"scenario=skip"];
        return;
    }
    if (scenario == "later" && page == "available" &&
        [self buttonClickedFor:@"later"] == false) {
        [self markButtonClickedFor:@"later"];
        [self clickButton:@"secondary" reason:@"scenario=later"];
        return;
    }

    const bool wants_install = scenario == "full" || scenario == "cancel" ||
                               scenario == "destroy" || scenario == "killmid" ||
                               scenario == "badhash";
    if (wants_install && page == "available" && click_scripts_sent_.load() == 0) {
        [self clickButton:@"primary" reason:@"install"];
        return;
    }

    const int progress_events = downloading_renders_.load();
    // 挡门启用时，只有 provider 真的挂住才算"下载在途中"；否则退回进度渲染计数。
    const bool in_flight = config_.hold_after_bytes == 0 || download_held_.load();
    if (scenario == "cancel" && progress_events >= 2 && in_flight &&
        [self buttonClickedFor:@"cancel"] == false) {
        // 取消由页面按钮触发：真实走 DOM -> installer.js -> 桥消息，不在宿主里伪造。
        [self markButtonClickedFor:@"cancel"];
        [self clickButton:@"secondary" reason:@"cancel-mid-download"];
        return;
    }
    if (scenario == "destroy" && progress_events >= 2 && in_flight &&
        [self buttonClickedFor:@"destroy"] == false) {
        [self markButtonClickedFor:@"destroy"];
        [self destroyPage:@"mid-download"];
        return;
    }
    if (scenario == "killmid" && progress_events >= 2 && in_flight) {
        Log().write("host_exit_mid_download", "\"progress_events\":" + std::to_string(progress_events));
        Log().close();
        std::_Exit(7);
    }

    if (scenario == "full" && page == "ready-to-install" &&
        [self buttonClickedFor:@"apply"] == false) {
        [self markButtonClickedFor:@"apply"];
        [self clickButton:@"primary" reason:@"apply"];
        return;
    }
    if (scenario == "cancel" && page == "deferred" &&
        [self buttonClickedFor:@"cancel"] == true) {
        [self finishScenario:0 reason:"deferred-after-cancel"];
        return;
    }
    if (scenario == "destroy") {
        // 页面已销毁：暂存完成只能从 InstallerUi 的快照读（sink 已被跳过，页面不再回读）。
        if (ui_->snapshot().page == relayup::InstallerPage::ReadyToInstall) {
            Log().write("staged_after_page_destroy",
                        "\"progress_events\":" + std::to_string(progress_events));
            [self finishScenario:0 reason:"staged-after-destroy"];
        }
        return;
    }
    if (scenario == "badhash" && page == "failed") {
        [self finishScenario:0 reason:"failed-terminal-shown"];
        return;
    }
    // 终态展示：每个场景只认自己的终态页，避免"任意页面都算通过"的空断言。
    const char *expected = nullptr;
    if (scenario == "uptodate")
        expected = "up-to-date";
    else if (scenario == "skip")
        expected = "skipped";
    else if (scenario == "later")
        expected = "deferred";
    if (expected != nullptr && page == expected &&
        // 未点过按钮的场景（uptodate）不要求点击；点过的必须已派发。
        (scenario == "uptodate" || [self buttonClickedFor:@(scenario.c_str())] == YES)) {
        [self finishScenario:0 reason:"terminal-page-shown"];
        return;
    }
}

- (BOOL)buttonClickedFor:(NSString *)tag
{
    return [clicked_tags_ containsObject:tag];
}

- (void)markButtonClickedFor:(NSString *)tag
{
    if (clicked_tags_ == nil)
        clicked_tags_ = [NSMutableArray array];
    [clicked_tags_ addObject:tag];
}

- (void)finishScenario:(int)code reason:(const char *)reason
{
    if (scenario_done_.exchange(true))
        return;
    exit_code_.store(code);
    // 场景结束要唤醒可能卡在渲染屏障上的工作线程，否则它只能等自己的超时。
    readback_cv_.notify_all();
    Log().write("host_scenario_done",
                "\"reason\":\"" + JsonEscape(reason) + "\",\"exit\":" + std::to_string(code));
}

- (BOOL)scenarioDone
{
    return scenario_done_.load();
}

- (int)exitCode
{
    return exit_code_.load();
}

@end

int main(int argc, char *argv[])
{
    (void)argc;
    (void)argv;
    @autoreleasepool {
        // 被更新器带健康握手环境变量拉起时，样例充当"新版本业务进程"：只上报就绪后退出。
        // 与 app/integration_main.cpp 同一形状，证明宿主接了 WebView 也不破坏健康链。
        if (relayup::health_handoff_active()) {
            auto ready = relayup::report_update_ready(kAppBuild);
            if (!ready) {
                Stdout("host: 健康上报失败 " + ready.error().message);
                return 1;
            }
            Stdout("host: 健康握手已上报（未启动 WebView）");
            return 0;
        }

        if (!Log().open(EnvText("RELAYUP_BRIDGE_LOG"))) {
            Stdout("host: 无法打开桥证据日志");
            return 2;
        }
        auto config = LoadHostConfig();
        if (!config)
            return 2;

        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];

        WKWebViewConfiguration *webConfig = [[WKWebViewConfiguration alloc] init];
        RelayupHost *host = [[RelayupHost alloc] initWithConfig:&*config];
        if (host == nil)
            return 2;
        WKUserContentController *controller = webConfig.userContentController;
        // 注册必须在 load 之前：页面脚本一执行就要看到 window.webkit.messageHandlers.relayupInstaller。
        [controller addScriptMessageHandler:host name:@"relayupInstaller"];
        WKWebView *webView = [[WKWebView alloc]
            initWithFrame:NSMakeRect(0, 0, 960, 660)
              configuration:webConfig];
        webView.navigationDelegate = host;
        [host attachWebView:webView controller:controller];

        const std::filesystem::path html = config->assets / "index.html";
        NSURL *htmlUrl = [NSURL fileURLWithPath:@(relayup::path_to_utf8(html).c_str())
                                    isDirectory:NO];
        NSURL *assetsUrl = [NSURL fileURLWithPath:@(relayup::path_to_utf8(config->assets).c_str())
                                      isDirectory:YES];
        [webView loadFileURL:htmlUrl allowingReadAccessToURL:assetsUrl];

        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                                         dispatch_get_main_queue());
        dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC,
                                  10 * NSEC_PER_MSEC);
        __block BOOL loop_stop = NO;
        dispatch_source_set_event_handler(timer, ^{
            [host tick];
            if ([host scenarioDone]) {
                loop_stop = YES;
                dispatch_source_cancel(timer);
            }
        });
        dispatch_resume(timer);

        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(config->timeout_ms);
        while (!loop_stop && std::chrono::steady_clock::now() < deadline) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                     beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        }
        if (!loop_stop)
            [host finishScenario:3 reason:"host-timeout"];

        // 宿主正常退出路径：先摘掉消息处理器（否则 WKUserContentController 强引用宿主），
        // 再销毁页面，最后收工作线程。顺序本身是生命周期证据的一部分。
        [host destroyPage:@"host-exit"];
        [host shutdownWorker];
        Log().write("host_exit", "\"exit\":" + std::to_string([host exitCode]));
        Log().close();
        return [host exitCode];
    }
}
