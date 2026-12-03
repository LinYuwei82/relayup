// 独立驱动：没有 libFuzzer 时也能跑 fuzz harness 的冒烟模式。
// 以固定种子生成确定性伪随机输入并批量喂给 LLVMFuzzerTestOneInput，
// 任何崩溃/卡死/断言都会让进程非零退出。深 fuzz 请用 RELAYUP_ENABLE_FUZZ=ON
// 的 libFuzzer 目标；本驱动用于回归冒烟与 ctest。

#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(int argc, char **argv)
{
    constexpr int kIterations = 2000;
    constexpr size_t kMaxLen = 4096;
    std::mt19937 rng(20261203u);
    std::vector<uint8_t> buffer;
    for (int i = 0; i < kIterations; ++i) {
        const size_t length = static_cast<size_t>(rng()) % (kMaxLen + 1);
        buffer.resize(length);
        for (auto &byte : buffer)
            byte = static_cast<uint8_t>(rng());
        LLVMFuzzerTestOneInput(buffer.data(), buffer.size());
    }
    // 支持从文件读取真实样本（语料回放）：relayup_fuzz_smoke_x file1 file2 ...
    for (int i = 1; i < argc; ++i) {
        FILE *file = std::fopen(argv[i], "rb");
        if (file == nullptr) {
            std::fprintf(stderr, "cannot open: %s\n", argv[i]);
            return 2;
        }
        buffer.resize(1 << 20);
        const size_t read = std::fread(buffer.data(), 1, buffer.size(), file);
        std::fclose(file);
        LLVMFuzzerTestOneInput(buffer.data(), read);
    }
    std::fprintf(stderr, "fuzz smoke ok: %d deterministic iterations\n", kIterations);
    return 0;
}
