#include "relayup/path_utf8.h"
#include "relayup/sha256.h"

#include "fs_links.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <vector>

namespace relayup {
namespace {

constexpr std::array<std::uint32_t, 64> kRound = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

constexpr std::uint32_t rotr(std::uint32_t value, int bits)
{
    return (value >> bits) | (value << (32 - bits));
}

// 参与哈希的路径按 generic（'/' 分隔）格式取 UTF-8 字节。Windows 上
// path::u8string() 使用反斜杠，path::generic_string() 又按 ANSI 代码页
// 转换，两者都会破坏与 Linux/macOS 及共享向量的一致性。
std::string path_utf8_generic(const std::filesystem::path &path)
{
    const std::u8string text = path.generic_u8string();
    return std::string(reinterpret_cast<const char *>(text.data()), text.size());
}

} // namespace

Sha256::Sha256()
{
    state_ = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
}

void Sha256::update(const std::uint8_t *data, std::size_t size)
{
        total_ += size;
        while (size > 0) {
            const std::size_t take = std::min(size, buffer_.size() - used_);
            std::copy(data, data + take, buffer_.begin() + static_cast<std::ptrdiff_t>(used_));
            used_ += take;
            data += take;
            size -= take;
            if (used_ == buffer_.size()) {
                transform(buffer_.data());
                used_ = 0;
            }
        }
    }

void Sha256::update(std::string_view text)
{
    update(reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
}

void Sha256::update(char value)
{
    update(reinterpret_cast<const std::uint8_t *>(&value), 1);
}

std::string Sha256::finish_hex()
{
        const std::uint64_t bit_length = total_ * 8;
        const std::uint8_t marker = 0x80;
        update(&marker, 1);
        const std::uint8_t zero = 0x00;
        while (used_ != 56)
            update(&zero, 1);
        std::uint8_t length_bytes[8];
        for (int i = 0; i < 8; ++i)
            length_bytes[7 - i] = static_cast<std::uint8_t>((bit_length >> (i * 8)) & 0xFF);
        update(length_bytes, 8);

        static const char *hex = "0123456789abcdef";
        std::string output;
        output.reserve(64);
        for (const std::uint32_t word : state_) {
            for (int shift = 28; shift >= 0; shift -= 4)
                output.push_back(hex[(word >> shift) & 0xF]);
        }
        return output;
    }

void Sha256::transform(const std::uint8_t *block)
{
        std::array<std::uint32_t, 64> w{};
        for (int i = 0; i < 16; ++i) {
            w[static_cast<std::size_t>(i)] =
                (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                static_cast<std::uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[static_cast<std::size_t>(i - 15)], 7) ^
                                     rotr(w[static_cast<std::size_t>(i - 15)], 18) ^
                                     (w[static_cast<std::size_t>(i - 15)] >> 3);
            const std::uint32_t s1 = rotr(w[static_cast<std::size_t>(i - 2)], 17) ^
                                     rotr(w[static_cast<std::size_t>(i - 2)], 19) ^
                                     (w[static_cast<std::size_t>(i - 2)] >> 10);
            w[static_cast<std::size_t>(i)] = w[static_cast<std::size_t>(i - 16)] + s0 +
                                             w[static_cast<std::size_t>(i - 7)] + s1;
        }

        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];

        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t choose = (e & f) ^ (~e & g);
            const std::uint32_t temp1 = h + s1 + choose + kRound[static_cast<std::size_t>(i)] +
                                        w[static_cast<std::size_t>(i)];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = s0 + majority;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
}

std::string sha256_hex(std::string_view data)
{
    Sha256 hasher;
    hasher.update(data);
    return hasher.finish_hex();
}

Result<std::string> sha256_file(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "无法读取文件：" + path_to_utf8(path), "hash");

    Sha256 hasher;
    std::array<char, 64 * 1024> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = input.gcount();
        if (got > 0)
            hasher.update(reinterpret_cast<const std::uint8_t *>(buffer.data()),
                          static_cast<std::size_t>(got));
    }
    if (input.bad())
        return make_error(ErrorCode::Internal, "读取文件失败：" + path_to_utf8(path), "hash");
    return hasher.finish_hex();
}

// 协议定义见 relayup-rs 的 docs/tree-hash-protocol.md（updater-tree-v1 的唯一权威出处）：
// https://github.com/LinYuwei82/relayup-rs/blob/main/docs/tree-hash-protocol.md
Result<std::string> sha256_tree(const std::filesystem::path &root)
{
    std::error_code ec;
    const auto root_status = std::filesystem::symlink_status(root, ec);
    if (ec || !std::filesystem::is_directory(root_status))
        return make_error(ErrorCode::NotFound, "目录不存在：" + path_to_utf8(root), "hash");

    struct Entry {
        std::filesystem::path path;
        std::string relative;
        bool link = false;
        std::string link_target;
    };

    std::vector<Entry> entries;
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        const bool is_link = it->is_symlink(ec);
        std::filesystem::path relative =
            is_link ? it->path().lexically_relative(root)
                    : std::filesystem::relative(it->path(), root, ec);
        if (relative.empty() || (!is_link && ec))
            return make_error(ErrorCode::Internal,
                              "计算相对路径失败：" + path_to_utf8(it->path()), "hash");
        if (is_link) {
            if (!detail::kPayloadSymlinksAllowed)
                return make_error(ErrorCode::InvalidManifest,
                                  "当前平台更新包不允许符号链接：" + path_to_utf8(it->path()),
                                  "hash");
            const auto target = std::filesystem::read_symlink(it->path(), ec);
            if (ec)
                return make_error(ErrorCode::Internal,
                                  "读取符号链接失败：" + path_to_utf8(it->path()), "hash");
            auto valid = detail::validate_link_target(relative, target, "hash");
            if (!valid)
                return valid.error();
            entries.push_back({it->path(), path_utf8_generic(relative), true,
                               path_utf8_generic(target)});
        } else if (it->is_regular_file(ec)) {
            entries.push_back({it->path(), path_utf8_generic(relative), false, {}});
        }
    }
    if (ec)
        return make_error(ErrorCode::Internal, "遍历目录失败：" + path_to_utf8(root), "hash");

    // 统一按相对路径的 UTF-8 字节序排序，且按 unsigned char 比较：Windows 上
    // path::operator< 比较的是 UTF-16 code unit（非 BMP 字符会排到 U+E000–U+FFFF
    // 之前），MSVC 的 char 又是有符号的，两者都会与其它平台产生不同顺序。
    // 同一 root 下完整路径共享前缀，ASCII 名称的结果与旧语义逐字节一致。
    const auto byte_less = [](char left, char right) {
        return static_cast<unsigned char>(left) < static_cast<unsigned char>(right);
    };
    std::sort(entries.begin(), entries.end(), [&byte_less](const Entry &left, const Entry &right) {
        return std::lexicographical_compare(left.relative.begin(), left.relative.end(),
                                            right.relative.begin(), right.relative.end(),
                                            byte_less);
    });

    Sha256 hasher;
    hasher.update("updater-tree-v1\n");
    for (const auto &entry : entries) {
        hasher.update(entry.relative);
        hasher.update('\0');
        if (entry.link) {
            // 链接以 "link:" 前缀参与哈希，与 64 位十六进制文件摘要不会冲突。
            hasher.update("link:");
            hasher.update(entry.link_target);
        } else {
            auto digest = sha256_file(entry.path);
            if (!digest)
                return digest.error();
            hasher.update(digest.value());
        }
        hasher.update('\n');
    }
    return hasher.finish_hex();
}

} // namespace relayup
