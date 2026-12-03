// libFuzzer 目标：manifest 解析。清单在验签之前就会被读取和解析，
// 是攻击者可控输入的第一道入口；这里锁定 parse_manifest 不崩溃、不越界，
// 并连带覆盖 URL 安全检查与增量清单字段的消费路径。
//
// 构建：cmake -B build-fuzz -DRELAYUP_ENABLE_FUZZ=ON && cmake --build build-fuzz
// 运行：./build-fuzz/relayup_fuzz_manifest corpus -max_total_time=60

#include "relayup/provider.h"

#include <cstdint>
#include <string_view>

using namespace relayup;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // 与生产一致：超过清单大小上限直接视为无效输入。
    if (size > kMaxManifestBytes)
        return 0;
    const std::string_view raw(reinterpret_cast<const char *>(data), size);
    auto bundle = parse_manifest(raw);
    if (!bundle.ok())
        return 0;
    (void)is_safe_artifact_url(bundle.value().info.artifact.url);
    for (const auto &mirror : bundle.value().info.artifact.mirrors)
        (void)is_safe_artifact_url(mirror);
    for (const auto &delta : bundle.value().info.artifact.deltas) {
        for (const auto &file : delta.files)
            (void)is_safe_artifact_url(file.url);
    }
    if (bundle.value().info.updater)
        (void)is_safe_artifact_url(bundle.value().info.updater->artifact.url);
    return 0;
}
