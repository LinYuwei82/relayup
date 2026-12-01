#include "relayup/ui.h"

#include <iostream>
#include <utility>

namespace relayup {

std::string format_release_notes(const UpdateInfo &info)
{
    std::string text = "版本 " + info.version + "（build " + std::to_string(info.build) + "）";
    if (!info.release_notes.empty()) {
        text += "\n更新说明：\n";
        text += info.release_notes;
    }
    if (!info.release_notes_url.empty())
        text += "\n详细信息：" + info.release_notes_url;
    return text;
}

UpdatePromptChoice console_update_prompt(const CheckResult &result)
{
    std::cout << format_release_notes(result.info) << "\n\n"
              << "1) 立即安装  2) 跳过此版本  3) 稍后提醒\n"
              << "请选择 [1/2/3]: " << std::flush;

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line == "1")
            return UpdatePromptChoice::Install;
        if (line == "2")
            return UpdatePromptChoice::Skip;
        if (line == "3" || line.empty())
            return UpdatePromptChoice::Later;
        std::cout << "请输入 1、2 或 3: " << std::flush;
    }
    // 输入流关闭（非交互环境）时按“稍后”处理，避免误装。
    return UpdatePromptChoice::Later;
}

Result<UpdateFlowResult> run_update_flow(UpdateManager &manager, std::string_view current_version,
                                         std::int64_t current_build, const UpdatePrompt &prompt,
                                         std::stop_token token, const ProgressCallback &progress)
{
    auto checked = manager.check(current_version, current_build, token);
    if (!checked)
        return checked.error();

    UpdateFlowResult result;
    result.check = checked.take();
    if (!result.check.available) {
        result.outcome = UpdateFlowOutcome::UpToDate;
        return result;
    }

    const auto choice = prompt(result.check);
    if (choice == UpdatePromptChoice::Skip) {
        auto skipped = manager.skip(result.check.info.build, result.check.info.version);
        if (!skipped)
            return skipped.error();
        result.outcome = UpdateFlowOutcome::Skipped;
        return result;
    }
    if (choice == UpdatePromptChoice::Later) {
        result.outcome = UpdateFlowOutcome::Deferred;
        return result;
    }

    auto staged = manager.download_and_stage(result.check.info, token, progress);
    if (!staged)
        return staged.error();
    result.staged = staged.take();
    result.outcome = UpdateFlowOutcome::Staged;
    return result;
}

} // namespace relayup
