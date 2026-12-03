// libFuzzer 目标：RLDP2 二进制补丁应用。补丁字节流来自网络，
// apply_binary_patch 必须对畸形 varint、越界 copy、错误哈希保持稳定。
// 输入前半段作为旧文件、后半段作为补丁，覆盖 copy/insert/EOF 分支。
//
// 构建：cmake -B build-fuzz -DRELAYUP_ENABLE_FUZZ=ON && cmake --build build-fuzz
// 运行：./build-fuzz/relayup_fuzz_delta corpus -max_total_time=60

#include "fuzz_util.h"

#include "relayup/binary_delta.h"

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
    if (size > 256 * 1024)
        return 0;

    const auto base = std::filesystem::temp_directory_path() /
                      ("relayup-fuzz-delta-" + std::to_string(relayup_fuzz::fuzz_pid())) /
                      std::to_string(counter.fetch_add(1));
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    if (ec)
        return 0;

    const size_t split = size / 2;
    const auto old_file = base / "old.bin";
    const auto patch_file = base / "patch.bin";
    for (const auto &[path, bytes] :
         {std::pair{old_file, std::string(reinterpret_cast<const char *>(data), split)},
          std::pair{patch_file,
                    std::string(reinterpret_cast<const char *>(data) + split, size - split)}}) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    (void)apply_binary_patch(old_file, patch_file, base / "new.bin");
    std::filesystem::remove_all(base, ec);
    return 0;
}
