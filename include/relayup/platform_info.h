#pragma once

#include "relayup/provider.h"

#include <string>
#include <string_view>

namespace relayup {

struct PlatformInfo {
    // macOS: kern.osproductversion（如 14.5）；Windows: 10.0.22621。
    std::string os_version;
    // 当前进程架构：x86_64 或 arm64。
    std::string architecture;
};

// 运行时平台信息，首次调用后缓存。
const PlatformInfo &current_platform();

// 点分数字版本比较：left < right 返回负数，相等 0，left > right 正数。
// 非数字段按 0 处理，缺失段按 0 补齐（"14" == "14.0"）。
int compare_platform_versions(std::string_view left, std::string_view right);

// 清单声明的 minimum_os / architectures 是否满足当前平台。
// 返回 false 时 reason 为非空的可读原因。
bool platform_supports(const UpdateInfo &info, std::string *reason = nullptr);

} // namespace relayup
