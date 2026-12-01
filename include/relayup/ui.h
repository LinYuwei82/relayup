#pragma once

#include "relayup/update_manager.h"

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace relayup {

enum class UpdatePromptChoice {
    Install,
    Skip,
    Later,
};

// 宿主程序的“最小 UI”：拿到检查结果后决定安装、跳过该版本或稍后再说。
using UpdatePrompt = std::function<UpdatePromptChoice(const CheckResult &)>;

enum class UpdateFlowOutcome {
    UpToDate,
    Skipped,
    Deferred,
    Staged,
};

struct UpdateFlowResult {
    UpdateFlowOutcome outcome = UpdateFlowOutcome::UpToDate;
    CheckResult check;
    // Install 且下载/校验成功时存在；调用方负责随后 apply_and_relaunch。
    std::optional<StagedUpdate> staged;
};

// 完整的最小流程：check -> 询问用户 -> 跳过/稍后/下载并准备。
// 检查、跳过或下载失败时返回错误，manager 的状态保持真实值。
Result<UpdateFlowResult> run_update_flow(UpdateManager &manager, std::string_view current_version,
                                         std::int64_t current_build, const UpdatePrompt &prompt,
                                         std::stop_token token = {},
                                         const ProgressCallback &progress = {});

// Release Notes 的纯文本摘要；没有说明时只包含版本行。
std::string format_release_notes(const UpdateInfo &info);

// 最小控制台 UI：打印版本和 Release Notes，读取 1=安装 / 2=跳过此版本 / 3=稍后。
UpdatePromptChoice console_update_prompt(const CheckResult &result);

} // namespace relayup
