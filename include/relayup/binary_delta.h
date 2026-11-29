#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>

namespace relayup {

// 二进制补丁（自定义 RLDP1 格式）：
//   "RLDP1" | varint op_count | (copy/insert op)* | 64 字节十六进制结果 SHA-256
// copy op 从旧文件按 offset/length 复制；insert op 携带字面量。
// 生成端使用固定大小窗口的滚动哈希索引旧文件，对未命中的字节原样插入。
struct DeltaPatchStats {
    std::uint64_t op_count = 0;
    std::uint64_t copied_bytes = 0;
    std::uint64_t literal_bytes = 0;
    std::uint64_t patch_bytes = 0;
};

// 根据 old_file/new_file 生成补丁；patch_file 通过临时文件原子替换。
Result<void> create_binary_patch(const std::filesystem::path &old_file,
                                 const std::filesystem::path &new_file,
                                 const std::filesystem::path &patch_file,
                                 DeltaPatchStats *stats = nullptr);

// 用旧文件 + 补丁重建新文件；结果 SHA-256 与补丁尾部声明不一致时失败并删除输出。
Result<void> apply_binary_patch(const std::filesystem::path &old_file,
                                const std::filesystem::path &patch_file,
                                const std::filesystem::path &new_file);

} // namespace relayup
