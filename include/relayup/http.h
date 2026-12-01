#pragma once

#include "relayup/provider.h"
#include "relayup/result.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {

struct HttpHeader {
    std::string name;
    std::string value;
};

// 传输层契约：一次请求对应一个完整响应。
// - output_path 为空：响应体写入 HttpResponse::body（适合小清单）。
// - output_path 非空：响应体写入该文件（适合大产物）。
// - 不跟随/不信任重定向之外的任何参数；重定向后的最终 URL 由 HttpProvider 复检。
// - TLS 证书校验交给系统传输层，不允许调用方关闭。
// - 瞬时故障必须把 Error::retryable 设为 true；证书校验失败等确定性错误用 Security
//   错误码并设 retryable=false，HttpProvider 只按该字段决定是否重试。
struct HttpRequest {
    std::string url;
    std::string method = "GET";
    std::vector<HttpHeader> headers;
    std::filesystem::path output_path;
    std::chrono::milliseconds connect_timeout{15000};
    std::chrono::milliseconds request_timeout{120000};
    // 响应体内存上限；0 表示不限制（产物下载走 output_path，不受此限制）。
    // 传输层在写入 body 前检查，避免未验签的远端响应耗尽内存。
    std::uint64_t max_body_bytes = 0;
    ProgressCallback progress;
};

struct HttpResponse {
    int status_code = 0;
    std::string final_url;
    std::vector<HttpHeader> headers;
    std::string body;
    std::uint64_t bytes = 0;
};

class HttpTransport {
public:
    virtual ~HttpTransport() = default;
    virtual Result<HttpResponse> perform(const HttpRequest &request,
                                         std::stop_token token) = 0;
};

// macOS: NSURLSession；Windows: WinHTTP。
std::unique_ptr<HttpTransport> make_system_http_transport();

struct TlsPolicy {
    // 默认只允许 https；http 仅用于本地测试。
    bool require_https = true;
    bool allow_insecure_localhost = false;
};

// 校验 URL scheme；https 直接通过，http 仅在 allow_insecure_localhost
// 且 host 为 localhost/127.0.0.1/[::1] 时通过。
Result<void> validate_http_url(std::string_view url, const TlsPolicy &policy,
                               std::string_view stage = "http");

std::string http_header_value(const HttpResponse &response, std::string_view name);

struct HttpProviderOptions {
    std::string manifest_url;
    // 清单备用地址：manifest_url 失败时按顺序尝试（多 CDN）。成功后以该地址
    // 作为相对 URL 的解析基址。
    std::vector<std::string> manifest_urls;
    std::filesystem::path cache_root; // 断点续传的 .part/.meta 存放目录
    TlsPolicy tls;
    // 附加到每个请求（清单、签名、产物）的头，例如 Authorization。
    std::vector<HttpHeader> extra_headers;
    int max_attempts = 4;
    std::chrono::milliseconds retry_delay{500};
    std::chrono::milliseconds connect_timeout{15000};
    std::chrono::milliseconds request_timeout{120000};
    // 清单和 detached 签名在验签前读取，必须设置上限。
    std::uint64_t max_manifest_bytes = kMaxManifestBytes;
    std::uint64_t max_signature_bytes = kMaxSignatureBytes;
};

class HttpProvider final : public UpdateProvider {
public:
    explicit HttpProvider(HttpProviderOptions options,
                          std::unique_ptr<HttpTransport> transport = {});

    Result<ManifestBundle> fetch_manifest(std::stop_token token) override;
    Result<std::filesystem::path> stage_artifact(
        const Artifact &artifact, const std::filesystem::path &staging_root,
        const ProgressCallback &progress, std::stop_token token) override;

private:
    // 从单个 URL 完成下载、哈希校验与解包。
    Result<std::filesystem::path> stage_from_url(const std::string &url, const Artifact &artifact,
                                                 const std::filesystem::path &staging_root,
                                                 const ProgressCallback &progress,
                                                 std::stop_token token);

    HttpProviderOptions options_;
    std::unique_ptr<HttpTransport> transport_;
    // fetch_manifest 成功后记录实际使用的清单地址，供相对产物 URL 解析。
    std::string manifest_base_url_;
};

} // namespace relayup
