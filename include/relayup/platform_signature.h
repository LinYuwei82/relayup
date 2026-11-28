#pragma once

#include "relayup/result.h"

#include <filesystem>

namespace relayup {

// 平台层签名策略。默认关闭：它依赖操作系统工具/接口，且在开发与测试环境
// 未必可用；生产环境应在 UpdateOptions 中显式开启。
struct PlatformSignatureOptions {
    bool enabled = false;
    // 仅 macOS：追加 spctl 公证评估。无公证的开发包应保持 false。
    bool require_notarization = false;
};

// 校验安装目录中的可执行文件是否带有平台签名：
// - macOS: codesign --verify --deep --strict [--spctl 公证]
// - Windows: WinVerifyTrust（Embedded Authenticode）
Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options);

} // namespace relayup
