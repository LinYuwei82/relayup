// 测试专用假 worker：按 --mode 模拟不同失败场景，不执行真实更新。
#include "relayup/journal.h"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <thread>

int main(int argc, char **argv)
{
    std::filesystem::path journal_path;
    std::string mode = "noop";

    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        if (flag == "--apply" && i + 1 < argc) {
            journal_path = argv[++i];
        } else if (flag == "--mode" && i + 1 < argc) {
            mode = argv[++i];
        }
    }

    if (journal_path.empty())
        return 2;

    // bootstrapper 只传标准参数；测试通过环境变量注入故障模式。
    if (const char *mode_env = std::getenv("RELAYUP_FAKE_MODE"); mode_env && *mode_env)
        mode = mode_env;

    if (mode == "noop")
        return 0;
    if (mode == "fail")
        return 7;
    if (mode == "hang") {
        std::this_thread::sleep_for(std::chrono::seconds{60});
        return 0;
    }
    if (mode == "crash-after-backup") {
        auto journal = relayup::read_journal(journal_path);
        if (!journal)
            return 4;
        auto &value = journal.value();
        value.state = "applying";
        if (value.backup_root.empty())
            value.backup_root = value.install_root + ".backup-fake";
        auto saved = relayup::write_journal(value, journal_path);
        if (!saved)
            return 5;

        std::error_code ec;
        std::filesystem::rename(value.install_root, value.backup_root, ec);
        return ec ? 6 : 9;
    }

    return 3;
}
