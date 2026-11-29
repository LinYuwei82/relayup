#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>

namespace relayup {

inline constexpr std::uint64_t kDeltaIoBufferSize = 64 * 1024;
inline constexpr std::uint64_t kDefaultDeltaMemoryBudget = 16ULL * 1024 * 1024;

// RLDP2：magic、old_size、new_size、32 字节结果 SHA-256、copy/insert/EOF 流。
// 所有整数均为规范 varint；生成和应用都只使用固定窗口及固定 I/O 缓冲。
struct DeltaPatchStats {
    std::uint64_t op_count = 0;
    std::uint64_t copied_bytes = 0;
    std::uint64_t literal_bytes = 0;
    std::uint64_t patch_bytes = 0;
    std::uint64_t memory_budget = 0;
    std::uint64_t memory_bytes = 0;
    std::uint64_t index_slots = 0;
    std::uint64_t window_size = 0;
    std::uint64_t literal_capacity = 0;
};

// 生成两遍扫描新文件，旧文件索引槽位由 memory_budget 决定；补丁临时写入后原子替换。
Result<void> create_binary_patch(
    const std::filesystem::path &old_file, const std::filesystem::path &new_file,
    const std::filesystem::path &patch_file, DeltaPatchStats *stats = nullptr,
    std::uint64_t memory_budget = kDefaultDeltaMemoryBudget);

// 固定 64 KiB 缓冲流式应用；严格校验大小、越界、EOF、尾随数据和增量结果哈希。
Result<void> apply_binary_patch(const std::filesystem::path &old_file,
                                const std::filesystem::path &patch_file,
                                const std::filesystem::path &new_file);

} // namespace relayup
