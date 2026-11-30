#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <filesystem>
#include <string>

namespace relayup {

// 平台层签名策略。默认关闭：它依赖操作系统工具/接口，且在开发与测试环境
// 未必可用；生产环境应在 UpdateOptions 中显式开启。
struct PlatformSignatureOptions {
    bool enabled = false;
    // 仅 macOS：要求载荷 CDHash 出现在公证记录清单中。裸可执行文件没有
    // 可装订的 ticket，因此不调用 spctl，而是比对发布时由公证结果生成的清单。
    bool require_notarization = false;
    // 公证记录清单路径（每行一个 CDHash，十六进制）。清单来自公证 Accepted 的
    // 发布产物，由 root 安装；为空时 require_notarization 直接失败。
    std::filesystem::path notarized_cdhashes;
    // 要求新包的签名身份与 reference（旧版本同一可执行文件）一致：
    // - macOS: Identifier + TeamIdentifier；旧包为 ad-hoc 时要求同为 ad-hoc 且 Identifier 相同
    // - Windows: 签名证书 SHA-1 指纹一致
    bool require_identity_match = false;
    // 降级模式：平台签名校验失败（未签名、根证书不受信、系统不支持等）只记录不拒绝。
    // 默认 false = 严格模式；清单 Ed25519 校验始终是硬门槛，签名身份不一致也始终拒绝。
    bool allow_untrusted = false;
    std::filesystem::path reference;
};

// 平台签名校验结果，用于 journal 审计。status 取值：
// verified / unsigned / untrusted / expired / revoked / invalid / unsupported / not_checked
struct PlatformSignatureReport {
    std::string status = "not_checked";
    std::string reason_code; // Windows WinVerifyTrust 码，如 0x800B0100
    std::string message;
};

// 将 WinVerifyTrust 返回码映射为稳定状态名与十六进制码（跨平台可测试）。
std::string classify_windows_trust_status(std::uint32_t status);
std::string format_windows_trust_code(std::uint32_t status);

// 校验安装目录中的可执行文件是否带有平台签名：
// - macOS: codesign --verify --deep --strict [CDHash 公证记录] [身份一致性]
// - Windows: WinVerifyTrust（Embedded Authenticode）[签名证书指纹一致性]
// allow_untrusted=true 时，签名本身失败会写入 report 并返回成功；身份不一致仍失败。
Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options,
                                       PlatformSignatureReport *report = nullptr);

// 读取 Authenticode 签名证书的 SHA-1 指纹（大写十六进制，无分隔符）。
// 仅 Windows 实现；其他平台返回 Unsupported。用于把受信任客户端固定到签名证书。
Result<std::string> read_signer_thumbprint(const std::filesystem::path &target);

} // namespace relayup
