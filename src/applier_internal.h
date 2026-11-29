#pragma once

#include "relayup/applier.h"
#include "relayup/platform_signature.h"

#include <filesystem>
#include <string_view>

namespace relayup {
namespace detail {

Result<void> save_state(Journal &journal, const std::filesystem::path &path,
                        std::string_view state);
std::filesystem::path resolve_relaunch(const Journal &journal);
std::filesystem::path health_path(const Journal &journal);
Result<void> relaunch(const Journal &journal, const ApplyOptions &options);

} // namespace detail

// 单文件覆盖：校验 payload → 备份旧文件 → 原子替换 → 健康检查 → 提交/回滚。
Result<void> apply_file_journal(Journal journal, const std::filesystem::path &journal_path,
                                const ApplyOptions &options);

} // namespace relayup
