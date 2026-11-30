#include "relayup/path_utf8.h"
#include "relayup/binary_delta.h"

#include "binary_delta_internal.h"
#include "relayup/sha256.h"

#include <cstdio>
#include <cstring>
#include <limits>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace relayup::delta_detail {

Error invalid_patch(std::string message)
{
    return make_error(ErrorCode::InvalidPatch, std::move(message), "delta");
}

Error io_error(std::string message)
{
    return make_error(ErrorCode::Internal, std::move(message), "delta");
}

void append_varint(std::string &out, std::uint64_t value)
{
    while (value >= 0x80) {
        out.push_back(static_cast<char>((value & 0x7f) | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<char>(value));
}

Result<void> write_varint(std::ofstream &output, std::uint64_t value)
{
    std::string encoded;
    append_varint(encoded, value);
    output.write(encoded.data(), static_cast<std::streamsize>(encoded.size()));
    if (!output)
        return io_error("写入补丁 varint 失败");
    return {};
}

Result<std::uint64_t> read_varint(std::ifstream &input)
{
    std::uint64_t value = 0;
    for (unsigned index = 0; index < 10; ++index) {
        char byte = 0;
        input.read(&byte, 1);
        if (input.gcount() != 1)
            return invalid_patch("补丁 varint 被截断");
        const auto octet = static_cast<std::uint8_t>(byte);
        if (index == 9 && octet > 1)
            return invalid_patch("补丁 varint 整数溢出");
        value |= static_cast<std::uint64_t>(octet & 0x7f) << (index * 7);
        if ((octet & 0x80) == 0) {
            if (index > 0 && octet == 0)
                return invalid_patch("补丁 varint 不是规范编码");
            return value;
        }
    }
    return invalid_patch("补丁 varint 超长");
}

Result<void> read_exact(std::ifstream &input, char *data, std::size_t size,
                        std::string_view message)
{
    if (size == 0)
        return {};
    input.read(data, static_cast<std::streamsize>(size));
    if (input.gcount() != static_cast<std::streamsize>(size))
        return invalid_patch(std::string(message));
    return {};
}

Result<void> read_at(std::ifstream &input, std::uint64_t offset, char *data, std::size_t size)
{
    if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::streamoff>::max()))
        return invalid_patch("文件偏移超出平台范围");
    input.clear();
    input.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!input)
        return invalid_patch("补丁 copy 随机读取定位失败");
    return read_exact(input, data, size, "补丁 copy 读取旧文件被截断");
}

Result<std::uint64_t> file_size(const std::filesystem::path &path, std::ifstream &input)
{
    input.seekg(0, std::ios::end);
    const auto end = input.tellg();
    if (end < 0)
        return io_error("无法确定文件大小：" + path.string());
    input.seekg(0, std::ios::beg);
    if (!input)
        return io_error("无法重置文件读取位置：" + path.string());
    return static_cast<std::uint64_t>(end);
}

Result<void> prepare_output(const std::filesystem::path &path)
{
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建输出目录失败：" + ec.message(),
                          "delta", false, ec.value());
    std::filesystem::remove(path_with_suffix(path, ".tmp"), ec);
    ec.clear();
    return {};
}

Result<void> replace_file(const std::filesystem::path &temp,
                          const std::filesystem::path &destination)
{
#ifdef _WIN32
    if (!MoveFileExW(temp.wstring().c_str(), destination.wstring().c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return io_error("原子替换文件失败，Windows 错误 " + std::to_string(GetLastError()));
#else
    if (std::rename(temp.c_str(), destination.c_str()) != 0)
        return io_error("原子替换文件失败：" + std::string(std::strerror(errno)));
#endif
    return {};
}

Result<std::array<std::uint8_t, 32>> hex_to_digest(std::string_view hex)
{
    if (hex.size() != 64)
        return invalid_patch("结果 SHA-256 长度非法");
    std::array<std::uint8_t, 32> digest{};
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < digest.size(); ++i) {
        const int high = nibble(hex[i * 2]);
        const int low = nibble(hex[i * 2 + 1]);
        if (high < 0 || low < 0)
            return invalid_patch("结果 SHA-256 编码非法");
        digest[i] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return digest;
}

std::string digest_to_hex(const std::array<std::uint8_t, 32> &digest)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string output(64, '0');
    for (std::size_t i = 0; i < digest.size(); ++i) {
        output[i * 2] = hex[digest[i] >> 4];
        output[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    return output;
}

std::uint64_t window_hash(const std::uint8_t *data, std::size_t size)
{
    std::uint64_t hash = 0;
    for (std::size_t i = 0; i < size; ++i)
        hash = hash * kHashBase + data[i];
    return hash;
}

} // namespace relayup::delta_detail

namespace relayup {
namespace {

using namespace delta_detail;

Result<void> emit_chunk(std::ofstream &output, Sha256 &hasher, const char *data,
                        std::size_t size)
{
    output.write(data, static_cast<std::streamsize>(size));
    if (!output)
        return io_error("写入补丁结果失败");
    hasher.update(reinterpret_cast<const std::uint8_t *>(data), size);
    return {};
}

Result<void> apply_copy(std::ifstream &old_input, std::ofstream &output, Sha256 &hasher,
                        Buffer &buffer, std::uint64_t old_size, std::uint64_t offset,
                        std::uint64_t length)
{
    if (length == 0 || offset > old_size || length > old_size - offset)
        return invalid_patch("补丁 copy 操作越界或长度为零");
    while (length > 0) {
        const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(length, buffer.size()));
        auto read = read_at(old_input, offset, buffer.data(), chunk);
        if (!read)
            return read.error();
        auto written = emit_chunk(output, hasher, buffer.data(), chunk);
        if (!written)
            return written.error();
        offset += chunk;
        length -= chunk;
    }
    return {};
}

Result<void> apply_insert(std::ifstream &patch_input, std::ofstream &output, Sha256 &hasher,
                          Buffer &buffer, std::uint64_t length)
{
    if (length == 0)
        return invalid_patch("补丁 insert 长度为零");
    while (length > 0) {
        const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(length, buffer.size()));
        auto read = read_exact(patch_input, buffer.data(), chunk, "补丁 insert 数据被截断");
        if (!read)
            return read.error();
        auto written = emit_chunk(output, hasher, buffer.data(), chunk);
        if (!written)
            return written.error();
        length -= chunk;
    }
    return {};
}

} // namespace

Result<void> apply_binary_patch(const std::filesystem::path &old_file,
                                const std::filesystem::path &patch_file,
                                const std::filesystem::path &new_file)
{
    auto prepared = prepare_output(new_file);
    if (!prepared)
        return prepared.error();
    const std::filesystem::path temp = path_with_suffix(new_file, ".tmp");
    auto fail = [&temp](Error error) -> Result<void> {
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        return error;
    };

    std::ifstream old_input(old_file, std::ios::binary);
    std::ifstream patch_input(patch_file, std::ios::binary);
    if (!old_input || !patch_input)
        return fail(make_error(ErrorCode::NotFound, "无法读取旧文件或补丁", "delta"));
    auto actual_old_size = file_size(old_file, old_input);
    if (!actual_old_size)
        return fail(actual_old_size.error());

    std::array<char, 5> magic{};
    auto magic_read = read_exact(patch_input, magic.data(), magic.size(), "补丁头被截断");
    if (!magic_read)
        return fail(magic_read.error());
    if (std::string_view(magic.data(), magic.size()) != kMagic)
        return fail(invalid_patch("仅支持 RLDP2 补丁"));
    auto declared_old_size = read_varint(patch_input);
    auto declared_new_size = declared_old_size ? read_varint(patch_input)
                                               : Result<std::uint64_t>(declared_old_size.error());
    if (!declared_old_size || !declared_new_size)
        return fail(!declared_old_size ? declared_old_size.error() : declared_new_size.error());
    if (*declared_old_size != *actual_old_size)
        return fail(invalid_patch("补丁 old_size 与实际旧文件不一致"));

    std::array<std::uint8_t, 32> expected_digest{};
    auto digest_read = read_exact(patch_input, reinterpret_cast<char *>(expected_digest.data()),
                                  expected_digest.size(), "补丁结果哈希被截断");
    if (!digest_read)
        return fail(digest_read.error());

    std::ofstream output(temp, std::ios::binary | std::ios::trunc);
    if (!output)
        return fail(make_error(ErrorCode::PermissionDenied, "无法创建补丁结果临时文件", "delta"));
    Sha256 hasher;
    Buffer buffer{};
    std::uint64_t produced = 0;
    bool eof = false;
    while (!eof) {
        char op = 0;
        auto op_read = read_exact(patch_input, &op, 1, "补丁操作流缺少 EOF");
        if (!op_read) {
            output.close();
            return fail(op_read.error());
        }
        if (op == static_cast<char>(kOpEof)) {
            eof = true;
            break;
        }
        if (op != static_cast<char>(kOpCopy) && op != static_cast<char>(kOpInsert)) {
            output.close();
            return fail(invalid_patch("未知 RLDP2 操作"));
        }
        auto first = read_varint(patch_input);
        if (!first) {
            output.close();
            return fail(first.error());
        }
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        if (op == static_cast<char>(kOpCopy)) {
            offset = *first;
            auto read_length = read_varint(patch_input);
            if (!read_length) {
                output.close();
                return fail(read_length.error());
            }
            length = *read_length;
        } else {
            length = *first;
        }
        if (length > *declared_new_size - produced) {
            output.close();
            return fail(invalid_patch("补丁输出超过 new_size"));
        }
        Result<void> applied = op == static_cast<char>(kOpCopy)
                                   ? apply_copy(old_input, output, hasher, buffer,
                                                *actual_old_size, offset, length)
                                   : apply_insert(patch_input, output, hasher, buffer, length);
        if (!applied) {
            output.close();
            return fail(applied.error());
        }
        produced += length;
    }
    if (produced != *declared_new_size) {
        output.close();
        return fail(invalid_patch("补丁最终大小与 new_size 不一致"));
    }
    char trailing = 0;
    patch_input.read(&trailing, 1);
    if (patch_input.gcount() != 0 || patch_input.bad()) {
        output.close();
        return fail(invalid_patch("RLDP2 EOF 后存在尾随数据"));
    }
    if (hasher.finish_hex() != digest_to_hex(expected_digest)) {
        output.close();
        return fail(make_error(ErrorCode::HashMismatch, "补丁结果 SHA-256 不匹配", "delta"));
    }
    output.close();
    if (!output)
        return fail(io_error("关闭补丁结果失败"));
    old_input.close();
    patch_input.close();
    auto replaced = replace_file(temp, new_file);
    if (!replaced)
        return fail(replaced.error());
    return {};
}

} // namespace relayup
