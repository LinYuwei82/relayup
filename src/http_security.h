#pragma once

#include "relayup/http.h"
#include "relayup/result.h"

#include <string>
#include <string_view>
#include <vector>

namespace relayup::http_detail {

// 代理解析结果。System 表示交给平台传输层使用系统代理（Linux 没有系统代理，
// 传输层按直连处理）。
enum class ProxyKind { Direct, Explicit, System };

struct ProxyRoute {
    ProxyKind kind = ProxyKind::Direct;
    std::string host;
    unsigned short port = 0;
    // host:port；IPv6 带方括号，供 WinHTTP 使用。
    std::string authority;
    // http://host:port；不含凭据，供 libcurl 使用。
    std::string url;
    std::string username;
    std::string password;
};

struct TargetUrl {
    std::string scheme;
    std::string host;
    unsigned short port = 0;
};

bool parse_http_target(std::string_view url, TargetUrl &target);

// NO_PROXY 匹配：支持 *、精确主机、后缀（example.com 匹配 api.example.com）、
// 可选端口、IPv4/IPv6 字面量。不支持 CIDR；CIDR 会按普通主机名处理。
bool no_proxy_matches(std::string_view no_proxy, std::string_view host,
                      unsigned short port);

// 解析配置与实际生效的代理。Auto 模式的优先级：
// 显式字段 > 环境变量 > 系统代理（use_system_proxy=false 时直连）。
Result<ProxyRoute> resolve_proxy_route(const ProxyConfig &config,
                                       std::string_view target_url);

// 从 X.509 证书 DER 中提取 SubjectPublicKeyInfo 的完整 DER 编码。
Result<std::string> extract_spki_der(std::string_view certificate_der);

// base64(SHA-256(DER SubjectPublicKeyInfo))。
Result<std::string> certificate_spki_pin(std::string_view certificate_der);

// 接受标准 base64、base64url、64 位 hex，以及 curl 风格的 "sha256//" 前缀；
// 统一输出标准 base64。
Result<std::vector<std::string>> normalize_spki_pins(
    const std::vector<std::string> &pins);

// 空 pin 列表视为不启用。配置非法返回 Unsupported；无匹配返回 PinMismatch；
// 匹配任意一个 pin 即成功（支持轮换期新旧并存）。
Result<void> verify_spki_pins(std::string_view certificate_der,
                              const std::vector<std::string> &pins);

} // namespace relayup::http_detail
