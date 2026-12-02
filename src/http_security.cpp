#include "http_security.h"

#include "http_provider_internal.h"

#include "relayup/base64.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace relayup::http_detail {
namespace {

bool parse_port(std::string_view text, unsigned short &port)
{
    if (text.empty() || text.size() > 5)
        return false;
    unsigned int value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9')
            return false;
        value = value * 10 + static_cast<unsigned int>(c - '0');
    }
    if (value == 0 || value > 65535)
        return false;
    port = static_cast<unsigned short>(value);
    return true;
}

int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

std::string percent_decode(std::string_view text)
{
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '%' && i + 2 < text.size()) {
            const int high = hex_digit(text[i + 1]);
            const int low = hex_digit(text[i + 2]);
            if (high >= 0 && low >= 0) {
                out.push_back(static_cast<char>((high << 4) | low));
                i += 2;
                continue;
            }
        }
        out.push_back(text[i]);
    }
    return out;
}

std::string env_first(std::initializer_list<const char *> names)
{
    for (const char *name : names) {
        const char *value = std::getenv(name);
        if (value && *value != '\0')
            return std::string(value);
    }
    return {};
}

struct ParsedAuthority {
    std::string host;
    unsigned short port = 0;
    std::string username;
    std::string password;
};

bool parse_authority(std::string_view text, unsigned short default_port,
                     ParsedAuthority &out)
{
    if (text.empty())
        return false;

    std::string_view authority = text;
    const std::size_t at = authority.rfind('@');
    if (at != std::string_view::npos) {
        const std::string_view userinfo = authority.substr(0, at);
        authority = authority.substr(at + 1);
        const std::size_t colon = userinfo.find(':');
        if (colon == std::string_view::npos) {
            out.username = percent_decode(userinfo);
        } else {
            out.username = percent_decode(userinfo.substr(0, colon));
            out.password = percent_decode(userinfo.substr(colon + 1));
        }
    }

    std::string host;
    unsigned short port = default_port;
    if (!authority.empty() && authority.front() == '[') {
        const std::size_t close = authority.find(']');
        if (close == std::string_view::npos)
            return false;
        host = std::string(authority.substr(1, close - 1));
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':')
                return false;
            if (!parse_port(authority.substr(close + 2), port))
                return false;
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos && authority.find(':') == colon) {
            host = std::string(authority.substr(0, colon));
            if (!parse_port(authority.substr(colon + 1), port))
                return false;
        } else {
            // 无端口，或未加方括号的 IPv6 字面量（含多个冒号）。
            host = std::string(authority);
        }
    }

    if (host.empty())
        return false;
    out.host = lower_ascii(host);
    out.port = port;
    return true;
}

Result<ProxyRoute> parse_proxy_url(std::string text)
{
    text = trim(text);
    if (text.empty())
        return make_error(ErrorCode::Unsupported, "代理 URL 为空", "http");

    std::string scheme = "http";
    const std::size_t scheme_end = text.find("://");
    if (scheme_end != std::string::npos) {
        scheme = lower_ascii(text.substr(0, scheme_end));
        text = text.substr(scheme_end + 3);
    }

    const std::size_t authority_end = text.find_first_of("/?#");
    if (authority_end != std::string::npos) {
        const std::string tail = text.substr(authority_end);
        if (tail != "/")
            return make_error(ErrorCode::Unsupported,
                              "代理 URL 不支持路径/查询：" + tail, "http");
        text = text.substr(0, authority_end);
    }

    if (scheme != "http") {
        // 只承诺普通 HTTP 代理；TLS-to-proxy / SOCKS 的跨平台行为差异太大，
        // 明确拒绝而不是静默降级成直连。
        return make_error(ErrorCode::Unsupported,
                          "只支持 http:// 代理，收到：" + scheme, "http");
    }

    ParsedAuthority parsed;
    if (!parse_authority(text, 80, parsed))
        return make_error(ErrorCode::Unsupported, "代理 URL 非法", "http");

    ProxyRoute route;
    route.kind = ProxyKind::Explicit;
    route.host = parsed.host;
    route.port = parsed.port;
    route.username = parsed.username;
    route.password = parsed.password;

    const bool ipv6 = parsed.host.find(':') != std::string::npos;
    const std::string host_for_url = ipv6 ? "[" + parsed.host + "]" : parsed.host;
    route.authority = host_for_url + ":" + std::to_string(parsed.port);
    route.url = "http://" + route.authority;
    return route;
}

struct DerElement {
    unsigned char tag = 0;
    const unsigned char *raw = nullptr;
    const unsigned char *value = nullptr;
    std::size_t length = 0;
    std::size_t total = 0;
};

bool read_der(const unsigned char *&cursor, const unsigned char *end,
              DerElement &out)
{
    if (cursor >= end)
        return false;
    const unsigned char *start = cursor;
    const unsigned char tag = *cursor++;
    // X.509 不使用 high-tag-number 形式。
    if ((tag & 0x1F) == 0x1F)
        return false;
    if (cursor >= end)
        return false;

    const unsigned char first = *cursor++;
    std::size_t length = 0;
    if (first < 0x80) {
        length = first;
    } else if (first == 0x80) {
        return false; // 不支持不定长
    } else {
        const int count = first & 0x7F;
        if (count == 0 || count > 4)
            return false;
        if (static_cast<std::size_t>(end - cursor) < static_cast<std::size_t>(count))
            return false;
        for (int i = 0; i < count; ++i)
            length = (length << 8) | *cursor++;
    }

    if (length > static_cast<std::size_t>(end - cursor))
        return false;
    out.tag = tag;
    out.raw = start;
    out.value = cursor;
    out.length = length;
    out.total = static_cast<std::size_t>(cursor - start) + length;
    cursor += length;
    return true;
}

std::optional<std::vector<unsigned char>> hex_to_bytes(std::string_view text)
{
    if (text.size() % 2 != 0)
        return std::nullopt;
    std::vector<unsigned char> out;
    out.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int high = hex_digit(text[i]);
        const int low = hex_digit(text[i + 1]);
        if (high < 0 || low < 0)
            return std::nullopt;
        out.push_back(static_cast<unsigned char>((high << 4) | low));
    }
    return out;
}

bool is_hex_string(std::string_view text)
{
    if (text.empty())
        return false;
    return std::all_of(text.begin(), text.end(), [](char c) {
        return hex_digit(c) >= 0;
    });
}

Result<std::string> normalize_one_pin(std::string_view raw)
{
    std::string text = trim(raw);
    if (text.empty())
        return make_error(ErrorCode::Unsupported, "SPKI pin 不能为空", "http");

    if (starts_with_ci(text, "sha256//"))
        text = text.substr(8);

    if (text.size() == 64 && is_hex_string(text)) {
        const auto bytes = hex_to_bytes(text);
        if (!bytes)
            return make_error(ErrorCode::Unsupported, "SPKI pin 不是合法 hex", "http");
        return base64_encode(std::string_view(
            reinterpret_cast<const char *>(bytes->data()), bytes->size()));
    }

    for (char &c : text) {
        if (c == '-')
            c = '+';
        else if (c == '_')
            c = '/';
    }
    while (text.size() % 4 != 0)
        text.push_back('=');

    auto decoded = base64_decode(text);
    if (!decoded || decoded.value().size() != 32)
        return make_error(ErrorCode::Unsupported,
                          "SPKI pin 必须是 SHA-256（base64 或 64 位 hex）", "http");
    return base64_encode(std::string_view(
        reinterpret_cast<const char *>(decoded.value().data()),
        decoded.value().size()));
}

} // namespace

bool parse_http_target(std::string_view url, TargetUrl &target)
{
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos)
        return false;
    target.scheme = lower_ascii(url.substr(0, scheme_end));
    if (target.scheme != "http" && target.scheme != "https")
        return false;

    const std::size_t authority_begin = scheme_end + 3;
    const std::size_t authority_end = url.find_first_of("/?#", authority_begin);
    const std::string_view authority = url.substr(
        authority_begin, authority_end == std::string_view::npos
                             ? std::string_view::npos
                             : authority_end - authority_begin);

    ParsedAuthority parsed;
    const unsigned short default_port = target.scheme == "https" ? 443 : 80;
    if (!parse_authority(authority, default_port, parsed))
        return false;
    target.host = parsed.host;
    target.port = parsed.port;
    return true;
}

bool no_proxy_matches(std::string_view no_proxy, std::string_view host,
                      unsigned short port)
{
    if (no_proxy.empty())
        return false;

    std::string target_host = lower_ascii(std::string(host));
    if (target_host.size() >= 2 && target_host.front() == '[' &&
        target_host.back() == ']')
        target_host = target_host.substr(1, target_host.size() - 2);

    std::string_view remaining = no_proxy;
    while (!remaining.empty()) {
        const std::size_t comma = remaining.find(',');
        std::string entry = trim(remaining.substr(0, comma));
        remaining = comma == std::string_view::npos
                        ? std::string_view{}
                        : remaining.substr(comma + 1);
        if (entry.empty())
            continue;
        if (entry == "*")
            return true;

        std::string entry_host = entry;
        std::optional<unsigned short> entry_port;
        if (entry.front() == '[') {
            const std::size_t close = entry.find(']');
            if (close != std::string::npos) {
                entry_host = entry.substr(1, close - 1);
                if (close + 1 < entry.size() && entry[close + 1] == ':') {
                    unsigned short value = 0;
                    if (parse_port(std::string_view(entry).substr(close + 2), value))
                        entry_port = value;
                }
            }
        } else {
            const std::size_t colon = entry.rfind(':');
            if (colon != std::string::npos && entry.find(':') == colon) {
                unsigned short value = 0;
                if (parse_port(std::string_view(entry).substr(colon + 1), value)) {
                    entry_host = entry.substr(0, colon);
                    entry_port = value;
                }
            }
        }

        if (entry_port && *entry_port != port)
            continue;

        entry_host = lower_ascii(entry_host);
        if (entry_host.size() > 2 && entry_host[0] == '*' && entry_host[1] == '.')
            entry_host.erase(0, 2);
        if (!entry_host.empty() && entry_host.front() == '.')
            entry_host.erase(0, 1);
        if (entry_host.empty())
            continue;

        if (target_host == entry_host)
            return true;
        if (target_host.size() > entry_host.size() &&
            target_host.compare(target_host.size() - entry_host.size(),
                                entry_host.size(), entry_host) == 0 &&
            target_host[target_host.size() - entry_host.size() - 1] == '.')
            return true;
    }
    return false;
}

Result<ProxyRoute> resolve_proxy_route(const ProxyConfig &config,
                                       std::string_view target_url)
{
    TargetUrl target;
    if (!parse_http_target(target_url, target))
        return make_error(ErrorCode::Unsupported,
                          "无法解析目标 URL：" + std::string(target_url), "http");

    if (config.mode == ProxyConfig::Mode::Direct)
        return ProxyRoute{ProxyKind::Direct};

    std::string proxy_text;
    std::string no_proxy;
    if (config.mode == ProxyConfig::Mode::Explicit) {
        proxy_text = target.scheme == "https" ? config.https_proxy : config.http_proxy;
        no_proxy = config.no_proxy;
    } else {
        const std::string env_no_proxy = env_first({"no_proxy", "NO_PROXY"});
        no_proxy = config.no_proxy.empty() ? env_no_proxy : config.no_proxy;
        if (target.scheme == "https") {
            proxy_text = !config.https_proxy.empty()
                             ? config.https_proxy
                             : env_first({"https_proxy", "HTTPS_PROXY",
                                          "all_proxy", "ALL_PROXY"});
        } else {
            proxy_text = !config.http_proxy.empty()
                             ? config.http_proxy
                             : env_first({"http_proxy", "HTTP_PROXY",
                                          "all_proxy", "ALL_PROXY"});
        }
    }

    if (!no_proxy.empty() && no_proxy_matches(no_proxy, target.host, target.port))
        return ProxyRoute{ProxyKind::Direct};

    if (proxy_text.empty()) {
        if (config.mode == ProxyConfig::Mode::Auto && config.use_system_proxy)
            return ProxyRoute{ProxyKind::System};
        return ProxyRoute{ProxyKind::Direct};
    }

    return parse_proxy_url(proxy_text);
}

Result<std::string> extract_spki_der(std::string_view certificate_der)
{
    if (certificate_der.empty())
        return make_error(ErrorCode::Security, "证书为空", "http");
    if (certificate_der.size() > 4 * 1024 * 1024)
        return make_error(ErrorCode::Security, "证书过大", "http");

    const auto *begin =
        reinterpret_cast<const unsigned char *>(certificate_der.data());
    const auto *end = begin + certificate_der.size();
    const auto *cursor = begin;

    DerElement certificate;
    if (!read_der(cursor, end, certificate) || certificate.tag != 0x30)
        return make_error(ErrorCode::Security, "X.509 证书解析失败", "http");

    const unsigned char *tbs_cursor = certificate.value;
    const unsigned char *tbs_end = certificate.value + certificate.length;
    DerElement tbs;
    if (!read_der(tbs_cursor, tbs_end, tbs) || tbs.tag != 0x30)
        return make_error(ErrorCode::Security, "X.509 TBSCertificate 解析失败", "http");

    const unsigned char *cursor2 = tbs.value;
    const unsigned char *end2 = tbs.value + tbs.length;
    DerElement element;
    if (!read_der(cursor2, end2, element))
        return make_error(ErrorCode::Security, "证书字段缺失", "http");

    // version [0] EXPLICIT 可选；没有时 element 已经是 serialNumber。
    if (element.tag == 0xA0) {
        if (!read_der(cursor2, end2, element))
            return make_error(ErrorCode::Security, "证书序列号缺失", "http");
    }
    if (element.tag != 0x02)
        return make_error(ErrorCode::Security, "证书序列号格式非法", "http");

    // signatureAlgorithm / issuer / validity / subject
    const unsigned char expected[] = {0x30, 0x30, 0x30, 0x30};
    for (const unsigned char tag : expected) {
        if (!read_der(cursor2, end2, element) || element.tag != tag)
            return make_error(ErrorCode::Security, "证书字段格式非法", "http");
    }

    // subjectPublicKeyInfo
    if (!read_der(cursor2, end2, element) || element.tag != 0x30)
        return make_error(ErrorCode::Security, "证书缺少 SubjectPublicKeyInfo", "http");

    return std::string(reinterpret_cast<const char *>(element.raw), element.total);
}

Result<std::string> certificate_spki_pin(std::string_view certificate_der)
{
    auto spki = extract_spki_der(certificate_der);
    if (!spki)
        return spki.error();

    const std::string hex = sha256_hex(spki.value());
    const auto bytes = hex_to_bytes(hex);
    if (!bytes)
        return make_error(ErrorCode::Internal, "SPKI 哈希转换失败", "http");
    return base64_encode(std::string_view(
        reinterpret_cast<const char *>(bytes->data()), bytes->size()));
}

Result<std::vector<std::string>> normalize_spki_pins(
    const std::vector<std::string> &pins)
{
    std::vector<std::string> normalized;
    normalized.reserve(pins.size());
    for (const auto &pin : pins) {
        auto one = normalize_one_pin(pin);
        if (!one)
            return one.error();
        normalized.push_back(one.take());
    }
    return normalized;
}

Result<void> verify_spki_pins(std::string_view certificate_der,
                              const std::vector<std::string> &pins)
{
    if (pins.empty())
        return {};

    auto normalized = normalize_spki_pins(pins);
    if (!normalized)
        return normalized.error();

    auto actual = certificate_spki_pin(certificate_der);
    if (!actual)
        return actual.error();

    for (const auto &pin : normalized.value()) {
        if (pin == actual.value())
            return {};
    }
    return make_error(ErrorCode::PinMismatch, "SPKI pin 不匹配", "http");
}

} // namespace relayup::http_detail
