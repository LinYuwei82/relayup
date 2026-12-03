// libFuzzer 目标：受控解包。归档内容完全由攻击者控制，libarchive 路径
// 炸弹/路径穿越/资源上限都要靠 ExtractLimits 拦截；这里用收紧后的上限
// 锁定 extract_archive 面对任意字节流不崩溃、不失控。
//
// 构建：cmake -B build-fuzz -DRELAYUP_ENABLE_FUZZ=ON && cmake --build build-fuzz
// 运行：./build-fuzz/relayup_fuzz_archive corpus -max_total_time=60

#include "fuzz_util.h"

#include "relayup/archive.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>

using namespace relayup;

namespace {
std::atomic<unsigned> counter{0};
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // 收紧上限，保证单次执行时间有界。
    ExtractLimits limits;
    limits.max_entries = 4096;
    limits.max_file_size = 8ull * 1024 * 1024;
    limits.max_total_size = 32ull * 1024 * 1024;

    const auto base = std::filesystem::temp_directory_path() /
                      ("relayup-fuzz-archive-" + std::to_string(relayup_fuzz::fuzz_pid())) /
                      std::to_string(counter.fetch_add(1));
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    if (ec)
        return 0;

    const auto archive = base / "input.bin";
    {
        std::ofstream out(archive, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(size));
    }
    (void)extract_archive(archive, base / "dest", limits);
    std::filesystem::remove_all(base, ec);
    return 0;
}
