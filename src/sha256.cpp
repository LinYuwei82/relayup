#include "relayup/sha256.h"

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

class Sha256 {
public:
    Sha256()
    {
        state_ = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    }

    void update(const std::uint8_t *data, std::size_t size)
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

    void update(std::string_view text)
    {
        update(reinterpret_cast<const std::uint8_t *>(text.data()), text.size());
    }

    void update(char value)
    {
        update(reinterpret_cast<const std::uint8_t *>(&value), 1);
    }

    std::string finish_hex()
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

private:
    void transform(const std::uint8_t *block)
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

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t used_ = 0;
    std::uint64_t total_ = 0;
};

} // namespace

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
        return make_error(ErrorCode::NotFound, "无法读取文件：" + path.string(), "hash");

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
        return make_error(ErrorCode::Internal, "读取文件失败：" + path.string(), "hash");
    return hasher.finish_hex();
}

Result<std::string> sha256_tree(const std::filesystem::path &root)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(root, ec))
        return make_error(ErrorCode::NotFound, "目录不存在：" + root.string(), "hash");

    std::vector<std::filesystem::path> files;
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_symlink(ec))
            return make_error(ErrorCode::InvalidManifest,
                              "更新包内不允许符号链接：" + it->path().string(), "hash");
        if (it->is_regular_file(ec))
            files.push_back(it->path());
    }
    if (ec)
        return make_error(ErrorCode::Internal, "遍历目录失败：" + root.string(), "hash");

    std::sort(files.begin(), files.end());
    Sha256 hasher;
    hasher.update("updater-tree-v1\n");
    for (const auto &file : files) {
        const std::string relative =
            std::filesystem::relative(file, root, ec).generic_string();
        if (ec)
            return make_error(ErrorCode::Internal, "计算相对路径失败：" + file.string(), "hash");
        auto digest = sha256_file(file);
        if (!digest)
            return digest.error();
        hasher.update(relative);
        hasher.update('\0');
        hasher.update(digest.value());
        hasher.update('\n');
    }
    return hasher.finish_hex();
}

} // namespace relayup
