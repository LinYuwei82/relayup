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
    // 要求新包的签名身份与 reference（旧版本同一可执行文件）一致：
    // - macOS: Identifier + TeamIdentifier；旧包为 ad-hoc 时要求同为 ad-hoc 且 Identifier 相同
    // - Windows: 签名证书 SHA-1 指纹一致
    bool require_identity_match = false;
    std::filesystem::path reference;
};

// 校验安装目录中的可执行文件是否带有平台签名：
// - macOS: codesign --verify --deep --strict [--spctl 公证] [身份一致性]
// - Windows: WinVerifyTrust（Embedded Authenticode）[签名证书指纹一致性]
Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options);

// 读取 Authenticode 签名证书的 SHA-1 指纹（大写十六进制，无分隔符）。
// 仅 Windows 实现；其他平台返回 Unsupported。用于把受信任客户端固定到签名证书。
Result<std::string> read_signer_thumbprint(const std::filesystem::path &target);

} // namespace relayup
