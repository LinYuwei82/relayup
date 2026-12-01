#pragma once

#include "relayup/update_manager.h"

#include <filesystem>
#include <string>
#include <string_view>

namespace relayup::detail {

// 防降级/跳过版本状态；文件放在 work_root 下，跨进程保留。
struct DowngradeState {
    std::int64_t highest_build = 0;
    std::string highest_version;
    std::int64_t skipped_build = 0;
    std::string skipped_version;
};

std::filesystem::path state_file_path(const UpdateOptions &options);
Result<DowngradeState> read_downgrade_state(const std::filesystem::path &path);
Result<void> write_downgrade_state(const std::filesystem::path &path, std::int64_t build,
                                   std::string_view version, std::int64_t skipped_build = 0,
                                   std::string_view skipped_version = {});

// 已成功提交安装的 build，用于更新器/helper 侧的防降级。
// 与 update-state.json 分开：后者记录“见过”的最高 build，可能包含未安装的版本。
struct AppliedBuildState {
    std::string product;
    std::int64_t build = 0;
    std::string version;
    std::string update_id;
};

std::filesystem::path applied_build_state_path(const std::filesystem::path &work_root);
Result<AppliedBuildState> read_applied_build_state(const std::filesystem::path &path);
Result<void> write_applied_build_state(const std::filesystem::path &path,
                                       const AppliedBuildState &state);

} // namespace relayup::detail
