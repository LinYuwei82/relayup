#include "relayup/path_utf8.h"
#include "relayup/binary_delta.h"

#include "binary_delta_internal.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>

namespace relayup {
namespace {

using namespace delta_detail;

struct Slot {
    std::uint64_t hash = 0;
    std::uint64_t offset = 0;
    bool occupied = false;
};

class BlockIndex {
public:
    explicit BlockIndex(std::size_t slots) : slots_(slots) {}

    void insert(std::uint64_t hash, std::uint64_t offset)
    {
        std::size_t position = static_cast<std::size_t>(hash) & (slots_.size() - 1);
        for (std::size_t probe = 0; probe < kIndexProbeLimit; ++probe) {
            Slot &slot = slots_[position];
            if (!slot.occupied) {
                slot = {hash, offset, true};
                return;
            }
            position = (position + 1) & (slots_.size() - 1);
        }
    }

    std::size_t candidates(std::uint64_t hash,
                           std::array<std::uint64_t, kIndexProbeLimit> &offsets) const
    {
        std::size_t count = 0;
        std::size_t position = static_cast<std::size_t>(hash) & (slots_.size() - 1);
        for (std::size_t probe = 0; probe < kIndexProbeLimit; ++probe) {
            const Slot &slot = slots_[position];
            if (!slot.occupied)
                break;
            if (slot.hash == hash)
                offsets[count++] = slot.offset;
            position = (position + 1) & (slots_.size() - 1);
        }
        return count;
    }

private:
    std::vector<Slot> slots_;
};

class NewWindow {
public:
    NewWindow(const std::filesystem::path &path, std::uint64_t size)
        : input_(path, std::ios::binary), size_(size), ring_(kWindowSize)
    {
    }

    bool open() const { return input_.is_open(); }
    std::uint64_t position() const { return position_; }
    std::size_t valid() const { return valid_; }
    std::uint64_t rolling() const { return rolling_; }
    std::uint8_t byte(std::size_t index) const { return ring_[(start_ + index) % kWindowSize]; }

    Result<void> load(std::uint64_t position)
    {
        if (position > size_ || position > static_cast<std::uint64_t>(
                                               std::numeric_limits<std::streamoff>::max()))
            return invalid_patch("新文件窗口位置越界");
        position_ = position;
        valid_ = static_cast<std::size_t>(std::min<std::uint64_t>(kWindowSize, size_ - position));
        start_ = 0;
        input_.clear();
        input_.seekg(static_cast<std::streamoff>(position), std::ios::beg);
        if (!input_)
            return io_error("定位新文件窗口失败");
        auto read = read_exact(input_, reinterpret_cast<char *>(ring_.data()), valid_,
                               "读取新文件窗口被截断");
        if (!read)
            return read.error();
        rolling_ = valid_ == kWindowSize ? window_hash(ring_.data(), valid_) : 0;
        return {};
    }

    Result<void> advance()
    {
        const std::uint8_t outgoing = byte(0);
        const bool has_next = position_ + kWindowSize < size_;
        std::uint8_t incoming = 0;
        if (has_next) {
            auto read = read_exact(input_, reinterpret_cast<char *>(&incoming), 1,
                                   "滚动读取新文件被截断");
            if (!read)
                return read.error();
        }
        start_ = (start_ + 1) % kWindowSize;
        if (has_next) {
            ring_[(start_ + kWindowSize - 1) % kWindowSize] = incoming;
            rolling_ = (rolling_ - outgoing * power_) * kHashBase + incoming;
        } else if (valid_ > 0) {
            --valid_;
        }
        ++position_;
        return {};
    }

private:
    static std::uint64_t power()
    {
        std::uint64_t value = 1;
        for (std::size_t i = 1; i < kWindowSize; ++i)
            value *= kHashBase;
        return value;
    }

    std::ifstream input_;
    std::uint64_t size_;
    std::vector<std::uint8_t> ring_;
    std::uint64_t position_ = 0;
    std::uint64_t rolling_ = 0;
    std::uint64_t power_ = power();
    std::size_t valid_ = 0;
    std::size_t start_ = 0;
};

std::size_t index_slot_count(std::uint64_t memory_budget)
{
    constexpr std::uint64_t reserved = kLiteralSize + kWindowSize + 3 * kIoSize;
    if (memory_budget < reserved + 16 * sizeof(Slot))
        return 0;
    const std::uint64_t capacity = (memory_budget - reserved) / sizeof(Slot);
    std::size_t slots = 16;
    while (slots <= capacity / 2 && slots <= std::numeric_limits<std::size_t>::max() / 2)
        slots *= 2;
    return slots;
}

Result<std::unique_ptr<BlockIndex>> build_index(std::ifstream &old_input,
                                                std::uint64_t old_size, std::size_t slots)
{
    auto index = std::make_unique<BlockIndex>(slots);
    const std::uint64_t blocks = old_size / kWindowSize;
    const std::uint64_t max_samples = slots / 2;
    const std::uint64_t stride = blocks / max_samples + (blocks % max_samples != 0);
    if (blocks == 0)
        return index;

    old_input.clear();
    old_input.seekg(0, std::ios::beg);
    Buffer buffer;
    std::uint64_t base = 0;
    while (base < old_size) {
        const auto wanted = static_cast<std::size_t>(
            std::min<std::uint64_t>(buffer.size(), old_size - base));
        old_input.read(buffer.data(), static_cast<std::streamsize>(wanted));
        const auto got = static_cast<std::size_t>(old_input.gcount());
        if (got != wanted)
            return io_error("建立旧文件索引时读取被截断");
        for (std::size_t offset = 0; offset + kWindowSize <= got; offset += kWindowSize) {
            const std::uint64_t block = (base + offset) / kWindowSize;
            if (block % stride != 0)
                continue;
            const auto *data = reinterpret_cast<const std::uint8_t *>(buffer.data() + offset);
            index->insert(window_hash(data, kWindowSize), base + offset);
        }
        base += got;
    }
    return index;
}

struct MatchScratch {
    Buffer old_data;
    Buffer new_data;
};

struct BlockMatch {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

Result<BlockMatch> find_match(const BlockIndex &index, NewWindow &window,
                              std::ifstream &old_input, std::ifstream &new_input,
                              std::uint64_t old_size, std::uint64_t new_size,
                              MatchScratch &scratch)
{
    std::array<std::uint64_t, kIndexProbeLimit> candidates{};
    const std::size_t count = index.candidates(window.rolling(), candidates);
    for (std::size_t i = 0; i < count; ++i) {
        const std::uint64_t candidate = candidates[i];
        auto initial = read_at(old_input, candidate, scratch.old_data.data(), kWindowSize);
        if (!initial)
            return initial.error();
        bool equal = true;
        for (std::size_t j = 0; j < kWindowSize; ++j) {
            if (static_cast<std::uint8_t>(scratch.old_data[j]) != window.byte(j)) {
                equal = false;
                break;
            }
        }
        if (!equal)
            continue;

        const std::uint64_t maximum =
            std::min(old_size - candidate, new_size - window.position());
        std::uint64_t length = kWindowSize;
        while (length < maximum) {
            const auto chunk = static_cast<std::size_t>(
                std::min<std::uint64_t>(scratch.old_data.size(), maximum - length));
            auto old_read = read_at(old_input, candidate + length, scratch.old_data.data(), chunk);
            auto new_read = read_at(new_input, window.position() + length,
                                    scratch.new_data.data(), chunk);
            if (!old_read || !new_read)
                return !old_read ? old_read.error() : new_read.error();
            const auto *old_bytes = reinterpret_cast<const std::uint8_t *>(scratch.old_data.data());
            const auto *new_bytes = reinterpret_cast<const std::uint8_t *>(scratch.new_data.data());
            std::size_t same = 0;
            while (same < chunk && old_bytes[same] == new_bytes[same])
                ++same;
            length += same;
            if (same != chunk)
                break;
        }
        return BlockMatch{candidate, length};
    }
    return BlockMatch{};
}

class PatchWriter {
public:
    PatchWriter(std::ofstream &output, DeltaPatchStats &stats) : output_(output), stats_(stats)
    {
        literal_.reserve(kLiteralSize);
    }

    Result<void> add_literal(std::uint8_t byte)
    {
        literal_.push_back(static_cast<char>(byte));
        if (literal_.size() == kLiteralSize)
            return flush_literal();
        return {};
    }

    Result<void> flush_literal()
    {
        if (literal_.empty())
            return {};
        output_.put(static_cast<char>(kOpInsert));
        auto length = write_varint(output_, literal_.size());
        if (!length)
            return length.error();
        output_.write(literal_.data(), static_cast<std::streamsize>(literal_.size()));
        if (!output_)
            return io_error("写入 insert 数据失败");
        stats_.literal_bytes += literal_.size();
        ++stats_.op_count;
        literal_.clear();
        return {};
    }

    Result<void> emit_copy(std::uint64_t offset, std::uint64_t length)
    {
        auto flushed = flush_literal();
        if (!flushed)
            return flushed.error();
        output_.put(static_cast<char>(kOpCopy));
        auto first = write_varint(output_, offset);
        auto second = first ? write_varint(output_, length) : Result<void>(first.error());
        if (!first || !second)
            return !first ? first.error() : second.error();
        stats_.copied_bytes += length;
        ++stats_.op_count;
        return {};
    }

    Result<void> finish()
    {
        auto flushed = flush_literal();
        if (!flushed)
            return flushed.error();
        output_.put(static_cast<char>(kOpEof));
        output_.flush();
        if (!output_)
            return io_error("写入补丁 EOF 失败");
        return {};
    }

private:
    std::ofstream &output_;
    DeltaPatchStats &stats_;
    std::vector<char> literal_;
};

Result<void> generate_operations(std::ifstream &old_input, const std::filesystem::path &new_file,
                                 std::uint64_t old_size, std::uint64_t new_size,
                                 const BlockIndex &index, std::ofstream &patch_output,
                                 DeltaPatchStats &stats)
{
    NewWindow window(new_file, new_size);
    std::ifstream compare_new(new_file, std::ios::binary);
    if (!window.open() || !compare_new)
        return make_error(ErrorCode::NotFound, "无法读取新文件", "delta");
    auto loaded = window.load(0);
    if (!loaded)
        return loaded.error();
    PatchWriter writer(patch_output, stats);
    MatchScratch scratch;

    while (window.position() < new_size) {
        if (window.valid() < kWindowSize) {
            for (std::size_t i = 0; i < window.valid(); ++i) {
                auto added = writer.add_literal(window.byte(i));
                if (!added)
                    return added.error();
            }
            break;
        }
        auto match = find_match(index, window, old_input, compare_new, old_size, new_size, scratch);
        if (!match)
            return match.error();
        if (match.value().length > 0) {
            auto copied = writer.emit_copy(match.value().offset, match.value().length);
            if (!copied)
                return copied.error();
            auto next = window.load(window.position() + match.value().length);
            if (!next)
                return next.error();
        } else {
            auto added = writer.add_literal(window.byte(0));
            auto advanced = added ? window.advance() : Result<void>(added.error());
            if (!added || !advanced)
                return !added ? added.error() : advanced.error();
        }
    }
    return writer.finish();
}

} // namespace

Result<void> create_binary_patch(const std::filesystem::path &old_file,
                                 const std::filesystem::path &new_file,
                                 const std::filesystem::path &patch_file,
                                 DeltaPatchStats *stats, std::uint64_t memory_budget)
{
    const std::size_t slots = index_slot_count(memory_budget);
    if (slots == 0)
        return invalid_patch("memory_budget 小于 RLDP2 固定缓冲下限");

    auto new_hash = sha256_file(new_file);
    if (!new_hash)
        return new_hash.error();
    auto digest = delta_detail::hex_to_digest(new_hash.value());
    if (!digest)
        return digest.error();

    std::ifstream old_input(old_file, std::ios::binary);
    if (!old_input)
        return make_error(ErrorCode::NotFound, "无法读取旧文件：" + old_file.string(), "delta");
    auto old_size = delta_detail::file_size(old_file, old_input);
    if (!old_size)
        return old_size.error();
    std::error_code size_error;
    const std::uint64_t new_size = std::filesystem::file_size(new_file, size_error);
    if (size_error)
        return io_error("无法确定新文件大小");

    auto index = build_index(old_input, *old_size, slots);
    if (!index)
        return index.error();
    auto prepared = delta_detail::prepare_output(patch_file);
    if (!prepared)
        return prepared.error();
    const std::filesystem::path temp = path_with_suffix(patch_file, ".tmp");
    std::ofstream output(temp, std::ios::binary | std::ios::trunc);
    if (!output)
        return make_error(ErrorCode::PermissionDenied, "无法创建补丁临时文件", "delta");
    auto fail = [&temp, &output](Error error) -> Result<void> {
        output.close();
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        return error;
    };

    DeltaPatchStats local_stats;
    local_stats.memory_budget = memory_budget;
    local_stats.index_slots = slots;
    local_stats.window_size = kWindowSize;
    local_stats.literal_capacity = kLiteralSize;
    local_stats.memory_bytes = slots * sizeof(Slot) + kLiteralSize + kWindowSize + 3 * kIoSize;
    output.write(kMagic.data(), static_cast<std::streamsize>(kMagic.size()));
    auto old_written = write_varint(output, *old_size);
    auto new_written = old_written ? write_varint(output, new_size) : Result<void>(old_written.error());
    if (!old_written || !new_written)
        return fail(!old_written ? old_written.error() : new_written.error());
    output.write(reinterpret_cast<const char *>(digest.value().data()), digest.value().size());
    if (!output)
        return fail(io_error("写入 RLDP2 头失败"));

    auto generated = generate_operations(old_input, new_file, *old_size, new_size, **index,
                                         output, local_stats);
    if (!generated)
        return fail(generated.error());
    output.close();
    if (!output)
        return fail(io_error("关闭补丁临时文件失败"));
    std::error_code ec;
    local_stats.patch_bytes = std::filesystem::file_size(temp, ec);
    if (ec)
        return fail(io_error("读取补丁大小失败"));
    auto replaced = delta_detail::replace_file(temp, patch_file);
    if (!replaced)
        return fail(replaced.error());
    if (stats)
        *stats = local_stats;
    return {};
}

} // namespace relayup
