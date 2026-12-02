#include "relayup/http.h"

#include "http_provider_internal.h"
#include "http_security.h"

#include <filesystem>
#include <string>
#include <string_view>
#include <utility>

namespace relayup {

using namespace http_detail;

Result<void> validate_http_url(std::string_view url, const TlsPolicy &policy,
                               std::string_view stage)
{
    if (url.empty())
        return make_error(ErrorCode::InvalidManifest, "URL 为空", std::string(stage));

    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos)
        return make_error(ErrorCode::InvalidManifest, "URL 缺少 scheme", std::string(stage));

    const std::string scheme = lower_ascii(url.substr(0, scheme_end));
    if (scheme != "https" && scheme != "http")
        return make_error(ErrorCode::InvalidManifest, "只支持 http/https URL",
                          std::string(stage));

    if (scheme == "https" || !policy.require_https)
        return {};

    if (policy.allow_insecure_localhost) {
        const std::size_t host_begin = scheme_end + 3;
        std::string host;
        if (host_begin < url.size() && url[host_begin] == '[') {
            const std::size_t close = url.find(']', host_begin + 1);
            if (close != std::string_view::npos)
                host = std::string(url.substr(host_begin + 1, close - host_begin - 1));
        } else {
            const std::size_t host_end = url.find_first_of("/:?#", host_begin);
            host = std::string(url.substr(host_begin, host_end - host_begin));
        }
        if (is_local_host(host))
            return {};
    }

    return make_error(ErrorCode::Network,
                      "只允许 HTTPS（本地测试可显式开启 allow_insecure_localhost）",
                      std::string(stage));
}

HttpProvider::HttpProvider(HttpProviderOptions options,
                           std::unique_ptr<HttpTransport> transport)
    : options_(std::move(options)),
      transport_(transport ? std::move(transport) : make_system_http_transport())
{
    if (!options_.spki_pins.empty()) {
        auto normalized = normalize_spki_pins(options_.spki_pins);
        if (!normalized) {
            has_pin_config_error_ = true;
            pin_config_error_ = normalized.error();
        } else {
            options_.spki_pins = normalized.take();
        }
    }
}

Result<ManifestBundle> HttpProvider::fetch_manifest(std::stop_token token)
{
    if (has_pin_config_error_)
        return pin_config_error_;

    // 主地址优先，其次按配置顺序尝试备用 CDN；相对 URL 统一以成功地址为基址。
    std::vector<std::string> candidates;
    append_unique(candidates, options_.manifest_url);
    for (const auto &url : options_.manifest_urls)
        append_unique(candidates, url);

    if (candidates.empty())
        return make_error(ErrorCode::InvalidManifest, "未配置清单地址", "check");

    Error last_error = make_error(ErrorCode::InvalidManifest, "没有可用的清单地址", "check");
    for (const auto &url : candidates) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", "check");

        auto url_ok = validate_http_url(url, options_.tls, "check");
        if (!url_ok) {
            last_error = url_ok.error();
            continue;
        }

        auto body = fetch_text(*transport_, options_, url, "check", token,
                               options_.max_manifest_bytes);
        if (!body) {
            if (body.error().code == ErrorCode::Cancelled ||
                terminal_error(body.error()))
                return body.error();
            last_error = body.error();
            continue;
        }

        auto bundle = parse_manifest(body.value());
        if (!bundle)
            return bundle.error();

        // detached 签名：签名覆盖 manifest 的原始字节，放在 signature_url 指向的资源里。
        if (!bundle.value().signature_url.empty()) {
            const std::string signature_url =
                resolve_url(url, bundle.value().signature_url);
            auto signature_url_ok = validate_http_url(signature_url, options_.tls, "check");
            if (!signature_url_ok) {
                last_error = signature_url_ok.error();
                continue;
            }

            auto signature = fetch_text(*transport_, options_, signature_url, "check", token,
                                        options_.max_signature_bytes);
            if (!signature) {
                if (signature.error().code == ErrorCode::Cancelled ||
                    terminal_error(signature.error()))
                    return signature.error();
                last_error = signature.error();
                continue;
            }
            const std::string trimmed = trim(signature.value());
            if (trimmed.empty()) {
                last_error = make_error(ErrorCode::InvalidManifest, "清单签名为空", "check");
                continue;
            }
            bundle.value().info.signature = trimmed;
        }

        manifest_base_url_ = url;
        return bundle;
    }

    return last_error;
}

Result<std::filesystem::path> HttpProvider::stage_artifact(
    const Artifact &artifact, const std::filesystem::path &staging_root,
    const ProgressCallback &progress, std::stop_token token)
{
    if (has_pin_config_error_)
        return pin_config_error_;

    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "download");
    if (!is_sha256_hex(artifact.sha256))
        return make_error(ErrorCode::InvalidManifest, "artifact SHA-256 非法", "download");

    const std::string base =
        manifest_base_url_.empty() ? options_.manifest_url : manifest_base_url_;
    std::vector<std::string> candidates;
    append_unique(candidates, resolve_url(base, artifact.url));
    for (const auto &mirror : artifact.mirrors)
        append_unique(candidates, resolve_url(base, mirror));

    if (candidates.empty())
        return make_error(ErrorCode::InvalidManifest, "产物没有可用地址", "download");

    Error last_error = make_error(ErrorCode::InvalidManifest, "没有可用的产物地址", "download");
    for (const auto &url : candidates) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", "download");

        auto url_ok = validate_http_url(url, options_.tls, "download");
        if (!url_ok) {
            last_error = url_ok.error();
            continue;
        }

        auto staged = stage_from_url(url, artifact, staging_root, progress, token);
        if (staged)
            return staged;
        if (staged.error().code == ErrorCode::Cancelled || !can_failover(staged.error()))
            return staged.error();
        last_error = staged.error();
    }

    return last_error;
}


} // namespace relayup
