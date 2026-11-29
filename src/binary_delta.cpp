#include "relayup/binary_delta.h"

#include "relayup/sha256.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace relayup {

namespace {

constexpr std::string_view kMagic = "RLDP1";
constexpr std::uint64_t kBlockSize = 4096;
constexpr std::uint64_t kHashBase = 0x100000001b3ULL;
constexpr std::size_t kMaxCandidatesPerHash = 8;
constexpr std::uint8_t kOpCopy = 0x01;
constexpr std::uint8_t kOpInsert = 0x02;

Result<std::string> read_file(const std::filesystem::path &path, std::string_view stage)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "无法读取文件：" + path.string(),
                          std::string(stage));
    std::string data((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (input.bad())
        return make_error(ErrorCode::Internal, "读取文件失败：" + path.string(),
                          std::string(stage));
    return data;
}

void append_varint(std::string &out, std::uint64_t value)
{
    while (value >= 0x80) {
        out.push_back(static_cast<char>((value & 0x7f) | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<char>(value));
}

bool read_varint(std::string_view data, std::size_t &pos, std::uint64_t &value)
{
    value = 0;
    int shift = 0;
    while (pos < data.size()) {
        const auto byte = static_cast<std::uint8_t>(data[pos++]);
        if (shift > 63)
            return false;
        value |= static_cast<std::uint64_t>(byte & 0x7f) << shift;
        if ((byte & 0x80) == 0)
            return true;
        shift += 7;
    }
    return false;
}

std::uint64_t window_hash(std::string_view data, std::size_t pos, std::size_t window)
{
    std::uint64_t hash = 0;
    for (std::size_t i = 0; i < window; ++i)
        hash = hash * kHashBase + static_cast<std::uint8_t>(data[pos + i]);
    return hash;
}

// 写入临时文件后原子替换，避免生成器中断留下半截补丁。
Result<void> write_file_atomic(const std::filesystem::path &path, std::string_view data)
{
    std::error_code ec;
    if (!path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied,
                              "创建补丁目录失败：" + ec.message(), "delta", false, ec.value());
    }
    const std::filesystem::path temp = path.string() + ".tmp";
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied, "无法写入补丁：" + temp.string(),
                              "delta");
        output.write(data.data(), static_cast<std::streamsize>(data.size()));
        if (!output)
            return make_error(ErrorCode::Internal, "写入补丁失败：" + temp.string(), "delta");
    }
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temp, path, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "替换补丁失败：" + ec.message(), "delta", false,
                          ec.value());
    return {};
}

} // namespace

Result<void> create_binary_patch(const std::filesystem::path &old_file,
                                 const std::filesystem::path &new_file,
                                 const std::filesystem::path &patch_file,
                                 DeltaPatchStats *stats)
{
    auto old_bytes = read_file(old_file, "delta");
    if (!old_bytes)
        return old_bytes.error();
    auto new_bytes = read_file(new_file, "delta");
    if (!new_bytes)
        return new_bytes.error();

    auto new_hash = sha256_file(new_file);
    if (!new_hash)
        return new_hash.error();

    const auto &old_data = old_bytes.value();
    const auto &new_data = new_bytes.value();
    const std::size_t window =
        static_cast<std::size_t>(std::min<std::uint64_t>(kBlockSize, old_data.size()));

    // 索引旧文件中每个对齐窗口的哈希；同一哈希最多保留少量候选，控制内存。
    std::unordered_map<std::uint64_t, std::vector<std::size_t>> index;
    if (window > 0) {
        for (std::size_t offset = 0; offset + window <= old_data.size(); offset += window) {
            auto &candidates = index[window_hash(old_data, offset, window)];
            if (candidates.size() < kMaxCandidatesPerHash)
                candidates.push_back(offset);
        }
    }

    std::string body;
    DeltaPatchStats local;
    std::size_t literal_begin = 0;
    auto flush_literal = [&](std::size_t end) {
        if (end <= literal_begin)
            return;
        append_varint(body, kOpInsert);
        append_varint(body, end - literal_begin);
        body.append(new_data, literal_begin, end - literal_begin);
        local.literal_bytes += end - literal_begin;
        ++local.op_count;
        literal_begin = end;
    };
    auto emit_copy = [&](std::size_t offset, std::size_t length) {
        append_varint(body, kOpCopy);
        append_varint(body, offset);
        append_varint(body, length);
        local.copied_bytes += length;
        ++local.op_count;
    };

    std::uint64_t power = 1;
    for (std::size_t i = 0; i + 1 < window; ++i)
        power *= kHashBase;

    std::size_t pos = 0;
    std::uint64_t rolling = window > 0 && new_data.size() >= window
                                ? window_hash(new_data, 0, window)
                                : 0;
    while (window > 0 && pos + window <= new_data.size()) {
        std::size_t matched_offset = 0;
        std::size_t matched_length = 0;
        const auto found = index.find(rolling);
        if (found != index.end()) {
            for (const std::size_t candidate : found->second) {
                if (std::memcmp(old_data.data() + candidate, new_data.data() + pos, window) != 0)
                    continue;
                // 命中后向后扩展，尽量把连续内容合并成一个 copy。
                std::size_t length = window;
                while (pos + length < new_data.size() &&
                       candidate + length < old_data.size() &&
                       old_data[candidate + length] == new_data[pos + length])
                    ++length;
                matched_offset = candidate;
                matched_length = length;
                break;
            }
        }

        if (matched_length > 0) {
            flush_literal(pos);
            emit_copy(matched_offset, matched_length);
            pos += matched_length;
            literal_begin = pos;
            if (pos + window <= new_data.size())
                rolling = window_hash(new_data, pos, window);
            continue;
        }

        if (pos + window >= new_data.size())
            break;
        // 滚动到下一个字节：去掉最高位字节，加入新字节。
        rolling = (rolling - static_cast<std::uint8_t>(new_data[pos]) * power) * kHashBase +
                  static_cast<std::uint8_t>(new_data[pos + window]);
        ++pos;
    }
    flush_literal(new_data.size());

    std::string patch;
    patch.reserve(body.size() + kMagic.size() + 16 + 64);
    patch.append(kMagic);
    append_varint(patch, local.op_count);
    patch.append(body);
    patch.append(new_hash.value());

    auto written = write_file_atomic(patch_file, patch);
    if (!written)
        return written;

    local.patch_bytes = patch.size();
    if (stats)
        *stats = local;
    return {};
}

Result<void> apply_binary_patch(const std::filesystem::path &old_file,
                                const std::filesystem::path &patch_file,
                                const std::filesystem::path &new_file)
{
    auto patch = read_file(patch_file, "delta");
    if (!patch)
        return patch.error();

    const std::string_view data = patch.value();
    if (data.size() < kMagic.size() + 1 + 64 ||
        data.substr(0, kMagic.size()) != kMagic)
        return make_error(ErrorCode::InvalidPatch, "补丁头非法", "delta");

    std::size_t pos = kMagic.size();
    std::uint64_t op_count = 0;
    if (!read_varint(data, pos, op_count))
        return make_error(ErrorCode::InvalidPatch, "补丁操作数非法", "delta");

    // 尾部固定 64 字节十六进制结果哈希。
    const std::size_t trailer_pos = data.size() - 64;
    if (pos > trailer_pos)
        return make_error(ErrorCode::InvalidPatch, "补丁数据被截断", "delta");
    const std::string expected_hash(data.substr(trailer_pos, 64));

    std::ifstream old_input(old_file, std::ios::binary);
    if (!old_input)
        return make_error(ErrorCode::NotFound, "无法读取旧文件：" + old_file.string(),
                          "delta");
    old_input.seekg(0, std::ios::end);
    const auto old_size = static_cast<std::uint64_t>(old_input.tellg());
    if (old_input.fail())
        return make_error(ErrorCode::Internal, "无法确定旧文件大小", "delta");

    const std::filesystem::path temp = new_file.string() + ".tmp";
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied, "无法写入补丁结果：" + temp.string(),
                              "delta");

        bool failed = false;
        Error failure;
        for (std::uint64_t index = 0; index < op_count && !failed; ++index) {
            if (pos >= trailer_pos) {
                failed = true;
                failure = make_error(ErrorCode::InvalidPatch, "补丁操作数超出数据范围",
                                     "delta");
                break;
            }
            const auto op = static_cast<std::uint8_t>(data[pos++]);
            if (op == kOpCopy) {
                std::uint64_t offset = 0;
                std::uint64_t length = 0;
                if (!read_varint(data, pos, offset) || !read_varint(data, pos, length) ||
                    offset > old_size || length > old_size - offset) {
                    failed = true;
                    failure = make_error(ErrorCode::InvalidPatch, "补丁 copy 操作越界",
                                         "delta");
                    break;
                }
                old_input.clear();
                old_input.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
                std::uint64_t remaining = length;
                std::vector<char> buffer(64 * 1024);
                while (remaining > 0) {
                    const auto chunk =
                        static_cast<std::streamsize>(std::min<std::uint64_t>(remaining,
                                                                             buffer.size()));
                    old_input.read(buffer.data(), chunk);
                    if (old_input.gcount() != chunk) {
                        failed = true;
                        failure = make_error(ErrorCode::InvalidPatch, "补丁 copy 读取旧文件失败",
                                             "delta");
                        break;
                    }
                    output.write(buffer.data(), chunk);
                    remaining -= static_cast<std::uint64_t>(chunk);
                }
            } else if (op == kOpInsert) {
                std::uint64_t length = 0;
                if (!read_varint(data, pos, length) || pos > trailer_pos ||
                    length > trailer_pos - pos) {
                    failed = true;
                    failure = make_error(ErrorCode::InvalidPatch, "补丁 insert 操作越界",
                                         "delta");
                    break;
                }
                output.write(data.data() + pos, static_cast<std::streamsize>(length));
                pos += static_cast<std::size_t>(length);
            } else {
                failed = true;
                failure = make_error(ErrorCode::InvalidPatch, "未知补丁操作", "delta");
            }
            if (!output) {
                failed = true;
                failure = make_error(ErrorCode::Internal, "写入补丁结果失败", "delta");
            }
        }

        if (!failed && pos != trailer_pos) {
            failed = true;
            failure = make_error(ErrorCode::InvalidPatch, "补丁尾部存在多余数据", "delta");
        }
        if (!failed && !output) {
            failed = true;
            failure = make_error(ErrorCode::Internal, "写入补丁结果失败", "delta");
        }
        output.close();

        if (failed) {
            std::error_code ec;
            std::filesystem::remove(temp, ec);
            return failure;
        }
    }

    auto actual_hash = sha256_file(temp);
    if (!actual_hash) {
        std::error_code ec;
        std::filesystem::remove(temp, ec);
        return actual_hash.error();
    }
    if (actual_hash.value() != expected_hash) {
        std::error_code ec;
        std::filesystem::remove(temp, ec);
        return make_error(ErrorCode::HashMismatch,
                          "补丁应用后的哈希不匹配（期望 " + expected_hash + "，实际 " +
                              actual_hash.value() + "）",
                          "delta");
    }

    std::error_code ec;
    std::filesystem::remove(new_file, ec);
    ec.clear();
    std::filesystem::rename(temp, new_file, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "替换补丁结果失败：" + ec.message(), "delta",
                          false, ec.value());
    return {};
}

} // namespace relayup
