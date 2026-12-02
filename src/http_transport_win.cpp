#include "relayup/http.h"

#include "http_security.h"

#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace relayup {
namespace {

std::wstring widen(const std::string &text)
{
    if (text.empty())
        return {};
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), size);
    return result;
}

std::string narrow(const std::wstring &text)
{
    if (text.empty())
        return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0,
                                         nullptr, nullptr);
    std::string result(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        result.data(), size, nullptr, nullptr);
    return result;
}

struct WinHttpHandle {
    HINTERNET value = nullptr;

    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET handle) : value(handle) {}
    ~WinHttpHandle()
    {
        if (value)
            WinHttpCloseHandle(value);
    }
    WinHttpHandle(const WinHttpHandle &) = delete;
    WinHttpHandle &operator=(const WinHttpHandle &) = delete;
    WinHttpHandle(WinHttpHandle &&other) noexcept : value(other.value)
    {
        other.value = nullptr;
    }
    WinHttpHandle &operator=(WinHttpHandle &&other) noexcept
    {
        if (this != &other) {
            if (value)
                WinHttpCloseHandle(value);
            value = other.value;
            other.value = nullptr;
        }
        return *this;
    }
};

Error win_error(std::string message, std::string stage = "http", bool retryable = true)
{
    const DWORD code = GetLastError();
    if (code == ERROR_WINHTTP_SECURE_FAILURE) {
        // 证书校验失败是确定性错误：独立错误码，不重试、不退避。
        return make_error(ErrorCode::Security, "TLS 证书校验失败：" + message,
                          std::move(stage), false, static_cast<int>(code));
    }
    if (code == ERROR_WINHTTP_LOGIN_FAILURE) {
        return make_error(ErrorCode::ProxyAuthRequired, "代理要求认证：" + message,
                          std::move(stage), false, static_cast<int>(code));
    }
    return make_error(ErrorCode::Network, std::move(message), std::move(stage),
                      retryable, static_cast<int>(code));
}

struct CertContextGuard {
    PCCERT_CONTEXT value = nullptr;

    explicit CertContextGuard(PCCERT_CONTEXT context) : value(context) {}
    ~CertContextGuard()
    {
        if (value)
            CertFreeCertificateContext(value);
    }
    CertContextGuard(const CertContextGuard &) = delete;
    CertContextGuard &operator=(const CertContextGuard &) = delete;
};

std::string query_raw_headers(HINTERNET request)
{
    DWORD size = 0;
    WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF,
                        WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size,
                        WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0)
        return {};

    std::wstring buffer(size / sizeof(wchar_t) + 1, L'\0');
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF,
                             WINHTTP_HEADER_NAME_BY_INDEX, buffer.data(), &size,
                             WINHTTP_NO_HEADER_INDEX))
        return {};
    buffer.resize(size / sizeof(wchar_t));
    return narrow(buffer);
}

std::vector<HttpHeader> parse_headers(const std::string &raw)
{
    std::vector<HttpHeader> headers;
    std::size_t begin = 0;
    bool first = true;
    while (begin < raw.size()) {
        std::size_t end = raw.find("\r\n", begin);
        if (end == std::string::npos)
            end = raw.size();
        std::string line = raw.substr(begin, end - begin);
        begin = end + 2;
        if (first) {
            first = false;
            continue;
        }
        if (line.empty())
            continue;
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos)
            continue;
        std::string name = line.substr(0, colon);
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
            value.erase(value.begin());
        headers.push_back({std::move(name), std::move(value)});
    }
    return headers;
}

std::uint64_t content_total(const HttpResponse &response)
{
    const std::string length = http_header_value(response, "Content-Length");
    if (!length.empty()) {
        std::uint64_t total = 0;
        const auto parsed = std::from_chars(length.data(), length.data() + length.size(), total);
        if (parsed.ec == std::errc{} && parsed.ptr == length.data() + length.size())
            return total;
    }
    const std::string range = http_header_value(response, "Content-Range");
    const std::size_t slash = range.rfind('/');
    if (slash != std::string::npos) {
        std::uint64_t total = 0;
        const std::string_view text(range.data() + slash + 1, range.size() - slash - 1);
        const auto parsed = std::from_chars(text.data(), text.data() + text.size(), total);
        if (parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size())
            return total;
    }
    return 0;
}

class WinHttpTransport final : public HttpTransport {
public:
    Result<HttpResponse> perform(const HttpRequest &request,
                                 std::stop_token token) override
    {
        const std::wstring url = widen(request.url);
        URL_COMPONENTS components{};
        components.dwStructSize = sizeof(components);
        wchar_t host[256]{};
        wchar_t path[4096]{};
        components.lpszHostName = host;
        components.dwHostNameLength = static_cast<DWORD>(std::size(host));
        components.lpszUrlPath = path;
        components.dwUrlPathLength = static_cast<DWORD>(std::size(path));

        if (!WinHttpCrackUrl(url.c_str(), 0, 0, &components))
            return make_error(ErrorCode::InvalidManifest, "URL 无法解析", "http");

        const bool secure = components.nScheme == INTERNET_SCHEME_HTTPS;

        auto route_result = relayup::http_detail::resolve_proxy_route(request.proxy, request.url);
        if (!route_result)
            return route_result.error();
        const relayup::http_detail::ProxyRoute route = route_result.take();

        DWORD access_type = WINHTTP_ACCESS_TYPE_NO_PROXY;
        LPCWSTR proxy_name = WINHTTP_NO_PROXY_NAME;
        std::wstring proxy_authority;
        if (route.kind == relayup::http_detail::ProxyKind::System) {
            access_type = WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
        } else if (route.kind == relayup::http_detail::ProxyKind::Explicit) {
            access_type = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
            proxy_authority = widen(route.authority);
            proxy_name = proxy_authority.c_str();
        }

        WinHttpHandle session(WinHttpOpen(L"relayup/1.0", access_type, proxy_name,
                                          WINHTTP_NO_PROXY_BYPASS, 0));
        if (!session.value)
            return win_error("WinHttpOpen 失败");

        const int connect_ms = static_cast<int>(request.connect_timeout.count());
        const int receive_ms = static_cast<int>(request.request_timeout.count());
        WinHttpSetTimeouts(session.value, connect_ms, connect_ms, receive_ms, receive_ms);

        WinHttpHandle connection(WinHttpConnect(session.value, host,
                                                static_cast<INTERNET_PORT>(components.nPort), 0));
        if (!connection.value)
            return win_error("连接失败");

        const std::wstring method = widen(request.method.empty() ? "GET" : request.method);
        WinHttpHandle http_request(WinHttpOpenRequest(
            connection.value, method.c_str(), path, nullptr, WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0));
        if (!http_request.value)
            return win_error("创建请求失败");

        DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        WinHttpSetOption(http_request.value, WINHTTP_OPTION_REDIRECT_POLICY,
                         &redirect_policy, sizeof(redirect_policy));

        if (route.kind == relayup::http_detail::ProxyKind::Explicit &&
            !route.username.empty()) {
            const std::wstring username = widen(route.username);
            const std::wstring password = widen(route.password);
            if (!WinHttpSetCredentials(http_request.value, WINHTTP_AUTH_TARGET_PROXY,
                                       WINHTTP_AUTH_SCHEME_BASIC, username.c_str(),
                                       password.c_str(), nullptr))
                return win_error("设置代理认证失败");
        }

        std::wstring header_block;
        for (const auto &header : request.headers) {
            header_block += widen(header.name) + L": " + widen(header.value) + L"\r\n";
        }
        if (!header_block.empty()) {
            WinHttpAddRequestHeaders(http_request.value, header_block.c_str(), -1,
                                     WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
        }

        if (!WinHttpSendRequest(http_request.value, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
            return win_error("发送请求失败");
        if (!WinHttpReceiveResponse(http_request.value, nullptr))
            return win_error("接收响应失败");

        HttpResponse response;
        DWORD status = 0;
        DWORD status_size = sizeof(status);
        if (!WinHttpQueryHeaders(http_request.value,
                                 WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size,
                                 WINHTTP_NO_HEADER_INDEX))
            return win_error("读取 HTTP 状态失败");
        response.status_code = static_cast<int>(status);

        if (status == 407)
            return make_error(ErrorCode::ProxyAuthRequired, "代理要求认证（HTTP 407）",
                              "http", false, static_cast<int>(status));

        if (secure && !request.spki_pins.empty()) {
            PCCERT_CONTEXT certificate = nullptr;
            DWORD certificate_size = sizeof(certificate);
            if (!WinHttpQueryOption(http_request.value,
                                    WINHTTP_OPTION_SERVER_CERT_CONTEXT, &certificate,
                                    &certificate_size) ||
                !certificate)
                return make_error(ErrorCode::PinMismatch,
                                  "未获取到服务器证书，无法校验 SPKI pin", "http");
            CertContextGuard guard(certificate);
            const std::string der(
                reinterpret_cast<const char *>(certificate->pbCertEncoded),
                static_cast<std::size_t>(certificate->cbCertEncoded));
            auto verified = relayup::http_detail::verify_spki_pins(der, request.spki_pins);
            if (!verified)
                return verified.error();
        }

        DWORD url_size = 0;
        WinHttpQueryOption(http_request.value, WINHTTP_OPTION_URL, nullptr, &url_size);
        if (url_size > 0) {
            std::wstring final_url(url_size / sizeof(wchar_t), L'\0');
            if (WinHttpQueryOption(http_request.value, WINHTTP_OPTION_URL, final_url.data(),
                                   &url_size)) {
                final_url.resize(url_size / sizeof(wchar_t));
                response.final_url = narrow(final_url);
            }
        }
        if (response.final_url.empty())
            response.final_url = request.url;

        response.headers = parse_headers(query_raw_headers(http_request.value));
        const std::uint64_t total = content_total(response);
        if (request.output_path.empty() && request.max_body_bytes != 0 && total != 0 &&
            total > request.max_body_bytes)
            return make_error(ErrorCode::InvalidManifest, "响应体超过上限", "http");

        std::ofstream output;
        if (!request.output_path.empty()) {
            output.open(request.output_path, std::ios::binary | std::ios::trunc);
            if (!output)
                return make_error(ErrorCode::PermissionDenied,
                                  "无法写入下载文件", "http");
        }

        DWORD available = 0;
        while (WinHttpQueryDataAvailable(http_request.value, &available) && available > 0) {
            std::vector<char> buffer(available);
            DWORD read = 0;
            if (!WinHttpReadData(http_request.value, buffer.data(), available, &read))
                return win_error("读取响应失败");
            if (read == 0)
                break;
            if (request.output_path.empty()) {
                if (request.max_body_bytes != 0 &&
                    response.body.size() + read > request.max_body_bytes)
                    return make_error(ErrorCode::InvalidManifest, "响应体超过上限", "http");
                response.body.append(buffer.data(), read);
            } else {
                output.write(buffer.data(), read);
            }
            response.bytes += read;
            if (request.progress)
                request.progress(response.bytes, total);
            if (token.stop_requested())
                return make_error(ErrorCode::Cancelled, "已取消", "http");
        }

        if (!request.output_path.empty()) {
            output.close();
            if (!output)
                return make_error(ErrorCode::DiskFull, "写入下载文件失败", "http");
        }
        return response;
    }
};

} // namespace

std::unique_ptr<HttpTransport> make_system_http_transport()
{
    return std::make_unique<WinHttpTransport>();
}

} // namespace relayup
