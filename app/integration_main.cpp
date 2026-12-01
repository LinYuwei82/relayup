// C++ 桌面应用接入示例：后台线程检查/下载，UI 线程只消费事件。
//
// 与 relayup_demo 的区别：本示例演示真实应用常见的“后台线程 + 事件队列”结构，
// 主线程不阻塞在 check / download_and_stage 上，并可通过 stop_source 取消。
//
// 构建：
//   cmake --build build --target relayup_integration
//
// 运行（本地目录源；换成 https 清单地址即可走 HTTP）：
//   RELAYUP_FEED=./feed \
//   RELAYUP_INSTALL=./MyApp.app \
//   RELAYUP_WORK=/tmp/myapp-update \
//   RELAYUP_UPDATER=./MyApp.app/Contents/MacOS/relayup_app \
//   RELAYUP_PUBLIC_KEY=<base64> \
//   ./build/relayup_integration
//
// RELAYUP_APPLY=0 只暂存不交接；RELAYUP_SKIP=1 在发现更新后直接跳过该版本。

#include "relayup/health.h"
#include "relayup/http.h"
#include "relayup/provider.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"

#include "relayup/path_utf8.h"

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>

namespace {

// 1. 应用自己的版本信息：公钥应该编进二进制，不要从网络或可写配置读取。
constexpr const char *kAppVersion = "1.0.0";
constexpr int kAppBuild = 1;

#if defined(__APPLE__)
constexpr const char *kRelaunchExe = "Contents/MacOS/MyApp";
#elif defined(_WIN32)
constexpr const char *kRelaunchExe = "MyApp.exe";
#else
constexpr const char *kRelaunchExe = "MyApp";
#endif

struct AppConfig {
    std::string feed;
    std::filesystem::path install;
    std::filesystem::path work;
    std::filesystem::path updater;
    std::string public_key;
    bool auto_apply = true;
    bool skip = false;
};

std::string env_value(const char *name)
{
    const char *value = std::getenv(name);
    return value ? value : "";
}

std::optional<AppConfig> load_config()
{
    AppConfig config;
    config.feed = env_value("RELAYUP_FEED");
    config.install = env_value("RELAYUP_INSTALL");
    config.work = env_value("RELAYUP_WORK");
    config.updater = env_value("RELAYUP_UPDATER");
    config.public_key = env_value("RELAYUP_PUBLIC_KEY");
    config.auto_apply = env_value("RELAYUP_APPLY") != "0";
    config.skip = env_value("RELAYUP_SKIP") == "1";

    if (config.feed.empty() || config.install.empty() || config.work.empty() ||
        config.updater.empty() || config.public_key.empty()) {
        std::cerr << "缺少环境变量：RELAYUP_FEED / RELAYUP_INSTALL / RELAYUP_WORK / "
                     "RELAYUP_UPDATER / RELAYUP_PUBLIC_KEY\n";
        return std::nullopt;
    }
    return config;
}

// 2. UI 只依赖这些事件；以后换掉更新实现时，界面代码不需要改。
enum class EventKind {
    Checking,
    UpToDate,
    Available,
    Progress,
    Staged,
    Skipped,
    HandedOff,
    Cancelled,
    Failed,
};

struct UpdateEvent {
    EventKind kind = EventKind::Checking;
    std::string version;
    std::int64_t build = 0;
    std::string channel;
    std::string release_notes;
    std::string release_notes_url;
    std::string reason;
    std::string message;
    std::string journal;
    std::uint64_t done = 0;
    std::uint64_t total = 0;
    std::uint64_t updater_pid = 0;
    relayup::ErrorCode code = relayup::ErrorCode::None;
    bool retryable = false;
};

class EventQueue {
public:
    void push(UpdateEvent event)
    {
        {
            std::lock_guard lock(mutex_);
            events_.push_back(std::move(event));
        }
        cv_.notify_one();
    }

    bool wait_pop(UpdateEvent &out)
    {
        std::unique_lock lock(mutex_);
        cv_.wait(lock, [this] { return closed_ || !events_.empty(); });
        if (events_.empty())
            return false;
        out = std::move(events_.front());
        events_.pop_front();
        return true;
    }

    void close()
    {
        {
            std::lock_guard lock(mutex_);
            closed_ = true;
        }
        cv_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<UpdateEvent> events_;
    bool closed_ = false;
};

relayup::UpdateOptions make_options(const AppConfig &config)
{
    relayup::UpdateOptions options;
    options.product = "my-cpp-app";
    options.work_root = config.work;
    options.install_root = config.install;
    options.updater_exe = config.updater;
    options.relaunch_exe = kRelaunchExe;
    options.manifest_public_key = config.public_key;
    return options;
}

std::unique_ptr<relayup::UpdateProvider> make_provider(const AppConfig &config)
{
    if (config.feed.rfind("http://", 0) == 0 || config.feed.rfind("https://", 0) == 0) {
        relayup::HttpProviderOptions http;
        http.manifest_url = config.feed;
        http.cache_root = config.work / "http-cache";
        return std::make_unique<relayup::HttpProvider>(std::move(http));
    }
    return std::make_unique<relayup::FileSystemProvider>(config.feed);
}

UpdateEvent available_event(const relayup::UpdateInfo &info)
{
    UpdateEvent event;
    event.kind = EventKind::Available;
    event.version = info.version;
    event.build = info.build;
    event.channel = info.channel;
    event.release_notes = info.release_notes;
    event.release_notes_url = info.release_notes_url;
    return event;
}

// 3. 后台服务：管理器完全留在工作线程，UI 线程只收事件。
class UpdateService {
public:
    UpdateService(AppConfig config, EventQueue &events)
        : config_(std::move(config)), events_(events)
    {
    }

    UpdateService(const UpdateService &) = delete;
    UpdateService &operator=(const UpdateService &) = delete;

    ~UpdateService() { stop(); }

    void start() { worker_ = std::thread([this] { run(); }); }

    // 窗口关闭 / 用户点取消：可从任意线程调用。
    void cancel() { stop_source_.request_stop(); }

    void join()
    {
        if (worker_.joinable())
            worker_.join();
    }

private:
    void stop()
    {
        cancel();
        join();
    }

    void send(UpdateEvent event) { events_.push(std::move(event)); }

    void report(const relayup::Error &error)
    {
        if (error.code == relayup::ErrorCode::Cancelled) {
            send(UpdateEvent{EventKind::Cancelled});
            return;
        }
        UpdateEvent event;
        event.kind = EventKind::Failed;
        event.code = error.code;
        event.message = error.message;
        event.retryable = error.retryable;
        send(std::move(event));
    }

    void report_progress(std::uint64_t done, std::uint64_t total)
    {
        const std::uint64_t step =
            total > 0 ? std::max<std::uint64_t>(total / 100, 1) : 1024 * 1024;
        if (done != total && done - last_reported_ < step)
            return;
        last_reported_ = done;
        UpdateEvent event;
        event.kind = EventKind::Progress;
        event.done = done;
        event.total = total;
        send(std::move(event));
    }

    bool handle_skip(relayup::UpdateManager &manager, const relayup::UpdateInfo &info)
    {
        auto skipped = manager.skip(info.build, info.version);
        if (!skipped) {
            report(skipped.error());
            return false;
        }
        UpdateEvent event;
        event.kind = EventKind::Skipped;
        event.version = info.version;
        event.build = info.build;
        send(std::move(event));
        return true;
    }

    void run();

    AppConfig config_;
    EventQueue &events_;
    std::stop_source stop_source_;
    std::thread worker_;
    std::uint64_t last_reported_ = 0;
};

void UpdateService::run()
{
    auto key = relayup::Ed25519Verifier::from_base64(config_.public_key);
    if (!key) {
        report(key.error());
        events_.close();
        return;
    }

    relayup::UpdateManager manager(
        make_options(config_), make_provider(config_),
        std::make_shared<relayup::Ed25519Verifier>(key.take()));

    send(UpdateEvent{EventKind::Checking});
    auto checked = manager.check(kAppVersion, kAppBuild, stop_source_.get_token());
    if (!checked) {
        report(checked.error());
        events_.close();
        return;
    }
    if (!checked.value().available) {
        UpdateEvent event;
        event.kind = EventKind::UpToDate;
        event.reason = checked.value().unavailable_reason;
        send(std::move(event));
        events_.close();
        return;
    }

    const relayup::UpdateInfo &info = checked.value().info;
    send(available_event(info));
    if (config_.skip) {
        handle_skip(manager, info);
        events_.close();
        return;
    }

    auto staged = manager.download_and_stage(
        info, stop_source_.get_token(),
        [this](std::uint64_t done, std::uint64_t total) { report_progress(done, total); });
    if (!staged) {
        report(staged.error());
        events_.close();
        return;
    }

    UpdateEvent staged_event;
    staged_event.kind = EventKind::Staged;
    staged_event.journal = relayup::path_to_utf8(staged.value().journal_path);
    send(std::move(staged_event));
    if (!config_.auto_apply) {
        events_.close();
        return;
    }

    auto receipt = manager.apply_and_relaunch(staged.value());
    if (!receipt) {
        report(receipt.error());
        events_.close();
        return;
    }

    UpdateEvent handed_off;
    handed_off.kind = EventKind::HandedOff;
    handed_off.updater_pid = receipt.value().updater_pid;
    send(std::move(handed_off));
    // 更新器已接管安装：业务代码必须立即退出，不能再访问安装目录。
    std::exit(0);
}

// 4. UI 线程：只读事件并渲染。
void print_event(const UpdateEvent &event)
{
    switch (event.kind) {
    case EventKind::Checking:
        std::cout << "[ui] 正在检查更新…\n";
        break;
    case EventKind::UpToDate:
        if (event.reason.empty())
            std::cout << "[ui] 当前已是最新版本\n";
        else
            std::cout << "[ui] 本次不下发更新：" << event.reason << "\n";
        break;
    case EventKind::Available:
        std::cout << "[ui] 发现新版本 " << event.version << " (build " << event.build
                  << ")，渠道 " << event.channel << "\n";
        if (!event.release_notes.empty())
            std::cout << "[ui] 更新说明：\n" << event.release_notes << "\n";
        if (!event.release_notes_url.empty())
            std::cout << "[ui] 详情：" << event.release_notes_url << "\n";
        break;
    case EventKind::Progress: {
        const std::uint64_t percent =
            event.total > 0 ? event.done * 100 / event.total : 0;
        std::cout << "[ui] 下载进度 " << percent << "%（" << event.done << "/" << event.total
                  << "）\n";
        break;
    }
    case EventKind::Staged:
        std::cout << "[ui] 已暂存，journal=" << event.journal << "\n";
        break;
    case EventKind::Skipped:
        std::cout << "[ui] 已跳过 " << event.version << " (build " << event.build << ")\n";
        break;
    case EventKind::HandedOff:
        std::cout << "[ui] 更新器已启动 pid=" << event.updater_pid << "，应用即将退出\n";
        break;
    case EventKind::Cancelled:
        std::cout << "[ui] 已取消更新\n";
        break;
    case EventKind::Failed:
        std::cerr << "[ui] 更新失败（" << relayup::to_string(event.code)
                  << "，retryable=" << (event.retryable ? "true" : "false")
                  << "）：" << event.message << "\n";
        break;
    }
}

} // namespace

int main()
{
    if (relayup::health_handoff_active()) {
        auto ready = relayup::report_update_ready(kAppBuild);
        if (!ready) {
            std::cerr << "update health report failed: " << ready.error().message << '\n';
            return 1;
        }
    }
    auto config = load_config();
    if (!config)
        return 2;

    EventQueue events;
    UpdateService service(std::move(*config), events);
    service.start();

    UpdateEvent event;
    while (events.wait_pop(event))
        print_event(event);

    service.join();
    return 0;
}
