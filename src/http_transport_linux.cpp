#include "relayup/http.h"

#include "http_security.h"

#include <curl/curl.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <system_error>
#include <vector>

namespace relayup {
namespace {

std::string trim_ascii(std::string text)
{
    std::size_t begin = 0;
    std::size_t end = text.size();
    auto is_space = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (begin < end && is_space(text[begin]))
        ++begin;
    while (end > begin && is_space(text[end - 1]))
        --end;
    return text.substr(begin, end - begin);
}

// curl_slist 必须在 curl_easy_perform 之后释放；用 RAII 覆盖所有退出路径。
struct SlistGuard {
    struct curl_slist *list = nullptr;

    ~SlistGuard() { reset(); }

    void reset()
    {
        if (list) {
            curl_slist_free_all(list);
            list = nullptr;
        }
    }
};

struct CurlContext {
    const HttpRequest *request = nullptr;
    std::stop_token token;
    std::string *body = nullptr;
    FILE *file = nullptr;
    std::vector<HttpHeader> *headers = nullptr;
    bool cancelled = false;
    bool write_failed = false;
    bool body_too_large = false;
    bool proxy_configured = false;
    int write_errno = 0;
};

std::size_t write_callback(char *data, std::size_t size, std::size_t count, void *userdata)
{
    const std::size_t total = size * count;
    auto *context = static_cast<CurlContext *>(userdata);
    if (context->file) {
        if (std::fwrite(data, 1, total, context->file) != total) {
            context->write_failed = true;
            context->write_errno = errno;
            return 0;
        }
        return total;
    }
    if (context->body) {
        if (context->request && context->request->max_body_bytes != 0 &&
            context->body->size() + total > context->request->max_body_bytes) {
            context->body_too_large = true;
            return 0;
        }
        context->body->append(data, total);
    }
    return total;
}

std::size_t header_callback(char *data, std::size_t size, std::size_t count, void *userdata)
{
    const std::size_t total = size * count;
    auto *context = static_cast<CurlContext *>(userdata);
    if (!context->headers)
        return total;

    std::string line = trim_ascii(std::string(data, total));
    if (line.rfind("HTTP/", 0) == 0) {
        // 重定向会带来多段响应头，只保留最终响应。
        context->headers->clear();
        return total;
    }
    if (line.empty())
        return total;

    const std::size_t colon = line.find(':');
    if (colon != std::string::npos)
        context->headers->push_back({line.substr(0, colon), trim_ascii(line.substr(colon + 1))});
    return total;
}

int progress_callback(void *userdata, curl_off_t download_total, curl_off_t download_now,
                      curl_off_t, curl_off_t)
{
    auto *context = static_cast<CurlContext *>(userdata);
    if (context->token.stop_requested()) {
        context->cancelled = true;
        return 1;
    }
    if (context->request && context->request->progress) {
        const std::uint64_t done = download_now > 0 ? static_cast<std::uint64_t>(download_now) : 0;
        const std::uint64_t total =
            download_total > 0 ? static_cast<std::uint64_t>(download_total) : 0;
        context->request->progress(done, total);
    }
    return 0;
}

Error map_curl_error(CURLcode code, const CurlContext &context)
{
    if (context.cancelled)
        return make_error(ErrorCode::Cancelled, "已取消", "http");
    if (context.body_too_large)
        return make_error(ErrorCode::InvalidManifest, "响应体超过上限", "http");
    if (context.write_failed)
        return make_error(ErrorCode::PermissionDenied,
                          "写入下载文件失败：" + std::string(std::strerror(context.write_errno)),
                          "http", false, context.write_errno);

    const std::string detail = curl_easy_strerror(code);
    switch (code) {
    case CURLE_URL_MALFORMAT:
    case CURLE_UNSUPPORTED_PROTOCOL:
        return make_error(ErrorCode::InvalidManifest, "URL 无法解析：" + detail, "http");
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CERTPROBLEM:
    case CURLE_SSL_ISSUER_ERROR:
        // 证书校验失败是确定性错误：独立错误码，不重试、不退避。
        return make_error(ErrorCode::Security, "TLS 证书校验失败：" + detail, "http", false,
                          static_cast<int>(code));
    case CURLE_SSL_CIPHER:
        return make_error(ErrorCode::Network, "TLS 协商失败：" + detail, "http", false,
                          static_cast<int>(code));
    case CURLE_SSL_CONNECT_ERROR:
        // 握手期的瞬时断连按网络故障处理，保持可重试。
        return make_error(ErrorCode::Network, "TLS 握手失败：" + detail, "http", true,
                          static_cast<int>(code));
#if LIBCURL_VERSION_NUM >= 0x072700
    case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
        return make_error(ErrorCode::PinMismatch, "SPKI pin 不匹配：" + detail, "http",
                          false, static_cast<int>(code));
#endif
    case CURLE_LOGIN_DENIED:
        if (context.proxy_configured)
            return make_error(ErrorCode::ProxyAuthRequired, "代理要求认证：" + detail,
                              "http", false, static_cast<int>(code));
        return make_error(ErrorCode::Network, detail, "http", true,
                          static_cast<int>(code));
    case CURLE_NOT_BUILT_IN:
        return make_error(ErrorCode::Unsupported, "当前 libcurl 不支持该能力：" + detail,
                          "http", false, static_cast<int>(code));
    case CURLE_ABORTED_BY_CALLBACK:
        return make_error(ErrorCode::Internal, "下载被中止：" + detail, "http");
    default:
        return make_error(ErrorCode::Network, detail, "http", true,
                          static_cast<int>(code));
    }
}

class LinuxHttpTransport final : public HttpTransport {
public:
    Result<HttpResponse> perform(const HttpRequest &request, std::stop_token token) override
    {
        static std::once_flag global_once;
        std::call_once(global_once, [] { (void)curl_global_init(CURL_GLOBAL_DEFAULT); });

        CURL *curl = curl_easy_init();
        if (!curl)
            return make_error(ErrorCode::Internal, "无法初始化 libcurl", "http");

        std::string body;
        std::vector<HttpHeader> headers;
        CurlContext context;
        context.request = &request;
        context.token = token;
        context.body = request.output_path.empty() ? &body : nullptr;
        context.headers = &headers;

        SlistGuard header_guard;
        auto cleanup = [&] {
            if (context.file) {
                std::fclose(context.file);
                context.file = nullptr;
            }
            header_guard.reset();
            curl_easy_cleanup(curl);
        };

        auto route_result = http_detail::resolve_proxy_route(request.proxy, request.url);
        if (!route_result) {
            cleanup();
            return route_result.error();
        }
        const http_detail::ProxyRoute route = route_result.take();
        context.proxy_configured = route.kind == http_detail::ProxyKind::Explicit;

        std::string proxy_credentials;
        switch (route.kind) {
        case http_detail::ProxyKind::Explicit:
            curl_easy_setopt(curl, CURLOPT_PROXY, route.url.c_str());
            curl_easy_setopt(curl, CURLOPT_PROXYTYPE, static_cast<long>(CURLPROXY_HTTP));
            if (!route.username.empty()) {
                proxy_credentials = route.username + ":" + route.password;
                curl_easy_setopt(curl, CURLOPT_PROXYUSERPWD,
                                 proxy_credentials.c_str());
                curl_easy_setopt(curl, CURLOPT_PROXYAUTH,
                                 static_cast<long>(CURLAUTH_BASIC));
            }
            break;
        case http_detail::ProxyKind::System:
        case http_detail::ProxyKind::Direct:
            // Linux 没有系统代理；同时显式清空 CURLOPT_PROXY，避免 libcurl 再次读取
            // 环境变量而与共享解析结果不一致。
            curl_easy_setopt(curl, CURLOPT_PROXY, "");
            break;
        }
        curl_easy_setopt(curl, CURLOPT_NOPROXY, "");

        std::string pinned_public_key;
        if (!request.spki_pins.empty()) {
#if LIBCURL_VERSION_NUM >= 0x072700
            auto normalized = http_detail::normalize_spki_pins(request.spki_pins);
            if (!normalized) {
                cleanup();
                return normalized.error();
            }
            for (const auto &pin : normalized.value()) {
                if (!pinned_public_key.empty())
                    pinned_public_key.push_back(';');
                pinned_public_key += "sha256//";
                pinned_public_key += pin;
            }
            const CURLcode set = curl_easy_setopt(
                curl, CURLOPT_PINNEDPUBLICKEY, pinned_public_key.c_str());
            if (set != CURLE_OK) {
                cleanup();
                return make_error(ErrorCode::Unsupported,
                                  "当前 libcurl 不支持 SPKI pinning", "http", false,
                                  static_cast<int>(set));
            }
#else
            cleanup();
            return make_error(ErrorCode::Unsupported,
                              "libcurl 版本过低，不支持 SPKI pinning", "http");
#endif
        }

        if (!request.output_path.empty()) {
            std::error_code ec;
            if (!request.output_path.parent_path().empty())
                std::filesystem::create_directories(request.output_path.parent_path(), ec);
            context.file = std::fopen(request.output_path.string().c_str(), "wb");
            if (!context.file) {
                cleanup();
                return make_error(ErrorCode::PermissionDenied,
                                  "无法创建下载文件：" + request.output_path.string(), "http");
            }
        }

        curl_easy_setopt(curl, CURLOPT_URL, request.url.c_str());
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &context);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_callback);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &context);
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, progress_callback);
        curl_easy_setopt(curl, CURLOPT_XFERINFODATA, &context);
#if LIBCURL_VERSION_NUM >= 0x075500
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
        curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
        curl_easy_setopt(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
        curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
        if (request.connect_timeout.count() > 0)
            curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS,
                             static_cast<long>(request.connect_timeout.count()));
        if (request.request_timeout.count() > 0)
            curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS,
                             static_cast<long>(request.request_timeout.count()));
        if (!request.method.empty() && request.method != "GET")
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, request.method.c_str());

        for (const auto &header : request.headers) {
            const std::string line = header.name + ": " + header.value;
            struct curl_slist *next = curl_slist_append(header_guard.list, line.c_str());
            if (!next) {
                cleanup();
                return make_error(ErrorCode::Internal, "无法设置 HTTP 头", "http");
            }
            header_guard.list = next;
        }
        if (header_guard.list)
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_guard.list);

        const CURLcode code = curl_easy_perform(curl);

        HttpResponse response;
        long status = 0;
        (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        char *effective = nullptr;
        (void)curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &effective);
        if (effective)
            response.final_url = effective;

        cleanup();

        if (code != CURLE_OK)
            return map_curl_error(code, context);
        if (context.write_failed)
            return map_curl_error(CURLE_WRITE_ERROR, context);

        if (status == 407)
            return make_error(ErrorCode::ProxyAuthRequired,
                              "代理要求认证（HTTP 407）", "http", false,
                              static_cast<int>(status));

        response.status_code = static_cast<int>(status);
        response.headers = std::move(headers);
        if (request.output_path.empty()) {
            response.body = std::move(body);
            response.bytes = response.body.size();
        } else {
            std::error_code ec;
            response.bytes = std::filesystem::file_size(request.output_path, ec);
            if (ec)
                response.bytes = 0;
        }
        if (request.progress)
            request.progress(response.bytes, 0);
        return response;
    }
};

} // namespace

std::unique_ptr<HttpTransport> make_system_http_transport()
{
    return std::make_unique<LinuxHttpTransport>();
}

} // namespace relayup
