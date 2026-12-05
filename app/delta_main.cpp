#include "relayup/argv_utf8.h"
#include "relayup/binary_delta.h"
#include "relayup/path_utf8.h"
#include "relayup/sha256.h"

#include <charconv>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>

namespace {

void usage()
{
    std::cout << "usage: relayup_delta --old <file> --new <file> --output <patch>"
                 " [--memory-budget <bytes>]\n"
                 "  生成有界内存 RLDP2 补丁，并输出清单 JSON 元数据。\n";
}

std::uint64_t size_of(const std::filesystem::path &path)
{
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    return ec ? 0 : static_cast<std::uint64_t>(size);
}

} // namespace

static int real_main(int argc, char **argv)
{
    std::filesystem::path old_file;
    std::filesystem::path new_file;
    std::filesystem::path patch_file;
    std::uint64_t memory_budget = relayup::kDefaultDeltaMemoryBudget;
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::filesystem::path &out) {
            if (i + 1 >= argc)
                return false;
            out = relayup::path_from_utf8(argv[++i]);
            return true;
        };
        if (flag == "--old") {
            if (!next(old_file))
                return 2;
        } else if (flag == "--new") {
            if (!next(new_file))
                return 2;
        } else if (flag == "--output") {
            if (!next(patch_file))
                return 2;
        } else if (flag == "--memory-budget") {
            if (i + 1 >= argc)
                return 2;
            const std::string value = argv[++i];
            const auto parsed = std::from_chars(value.data(), value.data() + value.size(),
                                                memory_budget);
            if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size())
                return 2;
        } else {
            std::cerr << "unknown argument: " << flag << '\n';
            return 2;
        }
    }
    if (old_file.empty() || new_file.empty() || patch_file.empty()) {
        usage();
        return 2;
    }

    relayup::DeltaPatchStats stats;
    auto created = relayup::create_binary_patch(old_file, new_file, patch_file, &stats,
                                                memory_budget);
    if (!created) {
        std::cerr << "create patch failed: " << created.error().message << '\n';
        return 1;
    }

    auto base_hash = relayup::sha256_file(old_file);
    auto result_hash = relayup::sha256_file(new_file);
    auto patch_hash = relayup::sha256_file(patch_file);
    if (!base_hash || !result_hash || !patch_hash) {
        std::cerr << "hash failed\n";
        return 1;
    }

    std::cout << "{\"format\":\"RLDP2\",\"base_sha256\":\"" << base_hash.value()
              << "\",\"result_sha256\":\"" << result_hash.value()
              << "\",\"patch_sha256\":\"" << patch_hash.value()
              << "\",\"patch_size\":" << size_of(patch_file)
              << ",\"result_size\":" << size_of(new_file)
              << ",\"op_count\":" << stats.op_count
              << ",\"copied_bytes\":" << stats.copied_bytes
              << ",\"literal_bytes\":" << stats.literal_bytes
              << ",\"memory_budget\":" << stats.memory_budget
              << ",\"memory_bytes\":" << stats.memory_bytes
              << ",\"index_slots\":" << stats.index_slots << "}\n";
    return 0;
}

#if defined(_WIN32)
int wmain(int argc, wchar_t **argv)
{
    auto args = relayup::utf8_args(argc, argv);
    if (!args.ok) {
        std::cerr << "参数不是有效的 UTF-16 序列\n";
        return 2;
    }
    return real_main(args.argc(), args.argv());
}
#else
int main(int argc, char **argv)
{
    return real_main(argc, argv);
}
#endif
