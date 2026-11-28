#pragma once

#include "relayup/result.h"

#include <filesystem>
#include <string>
#include <string_view>

namespace relayup {

std::string sha256_hex(std::string_view data);
Result<std::string> sha256_file(const std::filesystem::path &path);

// 目录树的稳定哈希：相对路径排序后，把路径 + 文件哈希依次喂给 SHA-256。
// 任何符号链接都会拒绝，避免更新包通过链接逃逸安装目录。
Result<std::string> sha256_tree(const std::filesystem::path &root);

} // namespace relayup
