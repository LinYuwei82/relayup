#pragma once

#include "relayup/update_manager.h"

#include <filesystem>
#include <string>
#include <string_view>

namespace relayup::detail {

// 防降级/跳过版本状态；文件放在 work_root 下，跨进程保留。
struct DowngradeState {
    int highest_build = 0;
    std::string highest_version;
    int skipped_build = 0;
    std::string skipped_version;
};

std::filesystem::path state_file_path(const UpdateOptions &options);
Result<DowngradeState> read_downgrade_state(const std::filesystem::path &path);
Result<void> write_downgrade_state(const std::filesystem::path &path, int build,
                                   std::string_view version, int skipped_build = 0,
                                   std::string_view skipped_version = {});

} // namespace relayup::detail
