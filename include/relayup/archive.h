#pragma once

#include "relayup/result.h"

#include <filesystem>

namespace relayup {

// 把 zip/tar(.gz) 解包到 dest。
// 解包前先列出条目并拒绝绝对路径、盘符和 ..；解包后拒绝符号链接和特殊文件。
Result<void> extract_archive(const std::filesystem::path &archive,
                              const std::filesystem::path &dest);

} // namespace relayup
