#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>

namespace relayup {

struct ExtractLimits {
    std::uint64_t max_entries = 100000;
    std::uint64_t max_file_size = 1024ULL * 1024 * 1024;
    std::uint64_t max_total_size = 8ULL * 1024 * 1024 * 1024;
    std::uint64_t max_compression_ratio = 1000;
};

struct ExtractResult {
    std::uint64_t expanded_size = 0;
    std::uint64_t entries = 0;
};

// 仅使用进程内 libarchive，逐条解包普通目录/文件；失败时删除本次半成品。
Result<ExtractResult> extract_archive(const std::filesystem::path &archive,
                                      const std::filesystem::path &dest,
                                      const ExtractLimits &limits = {});

} // namespace relayup
