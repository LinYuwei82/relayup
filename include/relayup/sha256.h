#pragma once

#include "relayup/result.h"

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace relayup {

// 可复用的增量 SHA-256；finish_hex 前的所有 update 都不要求输入常驻内存。
class Sha256 {
public:
    Sha256();

    void update(const std::uint8_t *data, std::size_t size);
    void update(std::string_view text);
    void update(char value);
    std::string finish_hex();

private:
    void transform(const std::uint8_t *block);

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t used_ = 0;
    std::uint64_t total_ = 0;
};

std::string sha256_hex(std::string_view data);
Result<std::string> sha256_file(const std::filesystem::path &path);

// 目录树的稳定哈希：相对路径排序后，把路径 + 文件哈希依次喂给 SHA-256。
// 任何符号链接都会拒绝，避免更新包通过链接逃逸安装目录。
Result<std::string> sha256_tree(const std::filesystem::path &root);

} // namespace relayup
