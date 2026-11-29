#include "test_support.h"

#include <array>
#include <cstring>

#ifdef _WIN32
#include <psapi.h>
#else
#include <sys/resource.h>
#endif

namespace relayup_tests {
namespace {

void varint(std::string &out, std::uint64_t value)
{
    while (value >= 0x80) {
        out.push_back(static_cast<char>((value & 0x7f) | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<char>(value));
}

std::string digest(std::string_view data)
{
    const std::string hex = relayup::sha256_hex(data);
    std::string raw;
    raw.reserve(32);
    auto nibble = [](char c) {
        return c <= '9' ? c - '0' : c - 'a' + 10;
    };
    for (std::size_t i = 0; i < 32; ++i)
        raw.push_back(static_cast<char>((nibble(hex[i * 2]) << 4) | nibble(hex[i * 2 + 1])));
    return raw;
}

std::string patch(std::uint64_t old_size, std::uint64_t new_size, std::string_view result)
{
    std::string out = "RLDP2";
    varint(out, old_size);
    varint(out, new_size);
    out += digest(result);
    return out;
}

void expect_bad_patch(const std::filesystem::path &root, std::string_view name,
                      std::string_view bytes, std::string_view old_data = "abc")
{
    write_text(root / "old", std::string(old_data));
    write_text(root / name, std::string(bytes));
    const auto output = root / (std::string(name) + ".out");
    auto applied = relayup::apply_binary_patch(root / "old", root / name, output);
    CHECK(!applied.ok());
    CHECK(!std::filesystem::exists(output));
    CHECK(!std::filesystem::exists(output.string() + ".tmp"));
}

void check_malformed(const std::filesystem::path &root)
{
    std::string valid = patch(3, 5, "hello");
    valid.push_back(2);
    varint(valid, 5);
    valid += "hello";
    valid.push_back(0);
    write_text(root / "old", "abc");
    write_text(root / "valid.rdp", valid);
    CHECK(relayup::apply_binary_patch(root / "old", root / "valid.rdp", root / "valid.out").ok());
    CHECK(read_text(root / "valid.out") == "hello");

    expect_bad_patch(root, "rldp1.rdp", "RLDP1\0\0");
    auto overlong = std::string("RLDP2");
    overlong.append("\x80\x00", 2);
    expect_bad_patch(root, "overlong.rdp", overlong);
    auto overflow = std::string("RLDP2");
    overflow.append(9, '\x80');
    overflow.push_back('\x02');
    expect_bad_patch(root, "overflow.rdp", overflow);
    expect_bad_patch(root, "short-header.rdp", std::string("RLDP2\3\5", 7));

    auto unknown = patch(3, 0, "");
    unknown.push_back(3);
    expect_bad_patch(root, "unknown-op.rdp", unknown);
    auto missing_eof = patch(3, 5, "hello");
    missing_eof.push_back(2);
    varint(missing_eof, 5);
    missing_eof += "hello";
    expect_bad_patch(root, "missing-eof.rdp", missing_eof);
    auto trailing = valid + "x";
    expect_bad_patch(root, "trailing.rdp", trailing);
    auto wrong_size = patch(3, 1, "");
    wrong_size.push_back(0);
    expect_bad_patch(root, "wrong-size.rdp", wrong_size);
    auto wrong_hash = patch(3, 0, "x");
    wrong_hash.push_back(0);
    expect_bad_patch(root, "wrong-hash.rdp", wrong_hash);

    auto copy_bounds = patch(3, 1, "x");
    copy_bounds.push_back(1);
    varint(copy_bounds, 3);
    varint(copy_bounds, 1);
    copy_bounds.push_back(0);
    expect_bad_patch(root, "copy-bounds.rdp", copy_bounds);
    auto copy_length = patch(3, 4, "abcd");
    copy_length.push_back(1);
    varint(copy_length, 0);
    varint(copy_length, 4);
    expect_bad_patch(root, "copy-length.rdp", copy_length);
    auto output_overflow = patch(3, 0, "");
    output_overflow.push_back(2);
    varint(output_overflow, 1);
    output_overflow += "x";
    expect_bad_patch(root, "output-overflow.rdp", output_overflow);
    auto short_insert = patch(3, 5, "hello");
    short_insert.push_back(2);
    varint(short_insert, 5);
    short_insert += "he";
    expect_bad_patch(root, "short-insert.rdp", short_insert);
    auto zero_insert = patch(3, 0, "");
    zero_insert.push_back(2);
    varint(zero_insert, 0);
    expect_bad_patch(root, "zero-insert.rdp", zero_insert);
    auto wrong_old_size = patch(4, 0, "");
    wrong_old_size.push_back(0);
    expect_bad_patch(root, "old-size.rdp", wrong_old_size);
}

void check_deterministic_budget(const std::filesystem::path &root)
{
    std::string old_data;
    old_data.reserve(512 * 1024);
    for (std::size_t i = 0; i < 512 * 1024; ++i)
        old_data.push_back(static_cast<char>((i * 31 + i / 7) % 251));
    std::string new_data = old_data.substr(0, 100000);
    new_data += std::string(80000, 'Q');
    new_data += old_data.substr(100000);
    new_data += "tail";
    write_text(root / "old", old_data);
    write_text(root / "new", new_data);

    relayup::DeltaPatchStats small;
    relayup::DeltaPatchStats small_again;
    relayup::DeltaPatchStats large;
    constexpr std::uint64_t small_budget = 512 * 1024;
    constexpr std::uint64_t large_budget = 2 * 1024 * 1024;
    CHECK(relayup::create_binary_patch(root / "old", root / "new", root / "small.rdp", &small,
                                       small_budget).ok());
    CHECK(relayup::create_binary_patch(root / "old", root / "new", root / "small-again.rdp",
                                       &small_again, small_budget).ok());
    CHECK(relayup::create_binary_patch(root / "old", root / "new", root / "large.rdp", &large,
                                       large_budget).ok());
    CHECK(small.memory_bytes <= small_budget && large.memory_bytes <= large_budget);
    CHECK(small.index_slots == small_again.index_slots);
    CHECK(small.memory_bytes == small_again.memory_bytes);
    CHECK(small.index_slots < large.index_slots);
    CHECK(small.window_size == 64 && small.literal_capacity == 64 * 1024);
    CHECK(small.copied_bytes > 0 && small.literal_bytes >= 80000);
    CHECK(read_text(root / "small.rdp") == read_text(root / "small-again.rdp"));
    CHECK(relayup::apply_binary_patch(root / "old", root / "small.rdp", root / "small.out").ok());
    CHECK(read_text(root / "small.out") == new_data);
    CHECK(!relayup::create_binary_patch(root / "old", root / "new", root / "tiny.rdp", nullptr,
                                        1024).ok());

    const std::string insert_only(200000, 'I');
    write_text(root / "empty-old", "");
    write_text(root / "large-insert", insert_only);
    relayup::DeltaPatchStats insert_stats;
    CHECK(relayup::create_binary_patch(root / "empty-old", root / "large-insert",
                                       root / "insert.rdp", &insert_stats, small_budget).ok());
    CHECK(insert_stats.copied_bytes == 0 && insert_stats.literal_bytes == insert_only.size());
    CHECK(relayup::apply_binary_patch(root / "empty-old", root / "insert.rdp",
                                      root / "insert.out").ok());
    CHECK(read_text(root / "insert.out") == insert_only);
}

std::uint64_t peak_rss()
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
        return 0;
    return counters.PeakWorkingSetSize;
#else
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0)
        return 0;
#ifdef __APPLE__
    return static_cast<std::uint64_t>(usage.ru_maxrss);
#else
    return static_cast<std::uint64_t>(usage.ru_maxrss) * 1024;
#endif
#endif
}

void write_large_inputs(const std::filesystem::path &old_file,
                        const std::filesystem::path &new_file)
{
    std::filesystem::create_directories(old_file.parent_path());
    std::ofstream old_output(old_file, std::ios::binary | std::ios::trunc);
    std::ofstream new_output(new_file, std::ios::binary | std::ios::trunc);
    std::array<char, 64 * 1024> buffer{};
    constexpr std::uint64_t old_size = 64ULL * 1024 * 1024;
    for (std::uint64_t base = 0; base < old_size; base += buffer.size()) {
        for (std::size_t i = 0; i < buffer.size(); ++i) {
            const std::uint64_t position = base + i;
            buffer[i] = static_cast<char>((position * 31 + position / 7) % 251);
        }
        old_output.write(buffer.data(), buffer.size());
        new_output.write(buffer.data(), buffer.size());
    }
    for (std::size_t i = 0; i < buffer.size(); ++i)
        buffer[i] = static_cast<char>('A' + i % 23);
    for (int i = 0; i < 16; ++i)
        new_output.write(buffer.data(), buffer.size());
    CHECK(old_output.good() && new_output.good());
}

void check_large_smoke(const std::filesystem::path &root)
{
    write_large_inputs(root / "old-large", root / "new-large");
    const std::uint64_t before = peak_rss();
    relayup::DeltaPatchStats stats;
    auto created = relayup::create_binary_patch(root / "old-large", root / "new-large",
                                                root / "large.rdp", &stats, 2 * 1024 * 1024);
    CHECK(created.ok());
    if (!created.ok()) {
        std::cerr << "large create error: " << created.error().message << '\n';
        return;
    }
    CHECK(stats.memory_bytes <= 2 * 1024 * 1024);
    auto applied = relayup::apply_binary_patch(root / "old-large", root / "large.rdp",
                                               root / "large.out");
    CHECK(applied.ok());
    auto expected = relayup::sha256_file(root / "new-large");
    auto actual = relayup::sha256_file(root / "large.out");
    CHECK(expected.ok() && actual.ok() && expected.value() == actual.value());
    const std::uint64_t after = peak_rss();
    if (before > 0 && after > 0) {
        constexpr std::uint64_t allowance = 48ULL * 1024 * 1024;
        CHECK(after <= before + allowance);
        if (after > before + allowance)
            std::cerr << "RSS grew from " << before << " to " << after << '\n';
    } else {
        CHECK(false);
    }
}

} // namespace

void test_delta_streaming()
{
    const auto root = make_temp("delta-streaming");
    check_malformed(root);
    check_deterministic_budget(root);
    check_large_smoke(root);
    remove_tree(root);
}

} // namespace relayup_tests
