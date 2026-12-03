#include "relayup/health.h"
#include "relayup/path_utf8.h"
#include "relayup/journal.h"
#include "relayup/process.h"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>

namespace {
std::string env(const char *name)
{
    const char *value = std::getenv(name);
    return value ? value : "";
}
void set_env(const char *name, const std::string &value)
{
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}
}

int main(int argc, char **argv)
{
    bool updater = false;
    std::string mode = env("RELAYUP_FAKE_MODE");
    if (mode.empty()) mode = "ready";
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        if (flag == "--apply") updater = true;
        else if (flag == "--mode" && i + 1 < argc) mode = argv[++i];
    }

    const auto diag = [](const std::string &line) {
        const std::string path = env("RELAYUP_FAKE_DIAG");
        if (path.empty()) return;
        std::ofstream out(relayup::path_from_utf8(path), std::ios::binary | std::ios::app);
        out << "pid=" << relayup::current_pid() << ' ' << line << '\n';
    };
    diag("start mode=" + mode + " handoff=" +
         (relayup::health_handoff_active() ? "active" : "inactive") +
         " endpoint=" + env("RELAYUP_HEALTH_ENDPOINT") +
         " update=" + env("RELAYUP_UPDATE_ID") + " nonce=" + env("RELAYUP_HEALTH_NONCE"));

    if (updater) {
        const std::string args_file = env("RELAYUP_TEST_ARGS_FILE");
        if (!args_file.empty()) {
            std::ofstream output(relayup::path_from_utf8(args_file), std::ios::binary | std::ios::trunc);
            for (int i = 0; i < argc; ++i)
                output << argv[i] << '\n';
        }
        if (mode == "noop" || mode == "ready") return 0;
        if (mode == "fail") return 7;
        if (mode == "crash") std::_Exit(90);
        if (mode == "hang" || mode == "worker-hang") {
            std::this_thread::sleep_for(std::chrono::seconds{60});
            return 0;
        }
        return 0;
    }

    // 回滚后重启旧版本时健康环境被清空，旧应用无需报告。
    if (!relayup::health_handoff_active()) return 0;
    const std::string build_text = env("RELAYUP_FAKE_BUILD");
    const std::int64_t build =
        build_text.empty() ? 2 : std::strtoll(build_text.c_str(), nullptr, 10);
    if (mode == "early-exit" || mode == "eof") return 0;
    if (mode == "hang") {
        std::this_thread::sleep_for(std::chrono::seconds{60});
        return 0;
    }
    if (mode == "wrong-nonce") set_env("RELAYUP_HEALTH_NONCE", "wrong-nonce");
    if (mode == "failure")
        return relayup::report_update_failure(build, "fake failure").ok() ? 0 : 11;
    const std::int64_t reported = mode == "wrong-build" ? build + 1 : build;
    auto ready = relayup::report_update_ready(reported, std::chrono::seconds{10});
    if (!ready) {
        diag("ready failed: " + ready.error().message);
        return 10;
    }
    diag("ready ok");
    if (mode == "ready-hang")
        std::this_thread::sleep_for(std::chrono::seconds{60});
    return 0;
}
