#pragma once

#include "relayup/path_utf8.h"
#include "relayup/http.h"
#include "relayup/mini_json.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace relayup::http_detail {

struct ContentRange {
    std::uint64_t start = 0;
    std::uint64_t end = 0;
    std::optional<std::uint64_t> total;
};

struct ResumeMeta {
    std::string url;
    std::string etag;
    std::string last_modified;
    std::string sha256;
    std::uint64_t total = 0;
};

inline std::string lower_ascii(std::string_view text)
{
    std::string result(text);
    for (char &c : result)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return result;
}

inline std::string trim(std::string_view text)
{
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])))
        ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])))
        --end;
    return std::string(text.substr(begin, end - begin));
}

inline bool starts_with_ci(std::string_view text, std::string_view prefix)
{
    if (text.size() < prefix.size())
        return false;
    return lower_ascii(text.substr(0, prefix.size())) == lower_ascii(prefix);
}

inline bool is_local_host(std::string host)
{
    host = lower_ascii(host);
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    return host == "localhost" || host == "127.0.0.1" || host == "::1";
}

inline std::string resolve_url(std::string_view base, std::string_view reference)
{
    if (starts_with_ci(reference, "https://") || starts_with_ci(reference, "http://"))
        return std::string(reference);

    const std::size_t scheme_end = base.find("://");
    if (scheme_end == std::string_view::npos)
        return std::string(reference);

    const std::size_t authority_end = base.find('/', scheme_end + 3);
    const std::string origin(base.substr(0, authority_end));
    if (!reference.empty() && reference.front() == '/')
        return origin + std::string(reference);

    const std::size_t slash = base.rfind('/');
    if (slash != std::string_view::npos && slash >= scheme_end + 3)
        return std::string(base.substr(0, slash + 1)) + std::string(reference);
    return origin + "/" + std::string(reference);
}

inline std::string filename_from_url(std::string_view url)
{
    const std::size_t query = url.find_first_of("?#");
    const std::string_view path = url.substr(0, query);
    const std::size_t slash = path.rfind('/');
    const std::string_view raw = slash == std::string_view::npos ? path : path.substr(slash + 1);

    std::string name;
    for (const char c : raw) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (std::isalnum(uc) || c == '.' || c == '-' || c == '_')
            name.push_back(c);
        else
            name.push_back('_');
    }
    if (name.empty() || name == "." || name == "..")
        name = "artifact.bin";
    return name;
}

inline std::optional<ContentRange> parse_content_range(std::string_view value)
{
    const std::string text = trim(value);
    if (!starts_with_ci(text, "bytes "))
        return std::nullopt;
    const std::size_t dash = text.find('-', 6);
    const std::size_t slash = text.find('/', dash == std::string::npos ? 6 : dash + 1);
    if (dash == std::string::npos || slash == std::string::npos)
        return std::nullopt;

    ContentRange range;
    auto parse_u64 = [](std::string_view input, std::uint64_t &output) {
        const auto result = std::from_chars(input.data(), input.data() + input.size(), output);
        return result.ec == std::errc{} && result.ptr == input.data() + input.size();
    };
    if (!parse_u64(std::string_view(text).substr(6, dash - 6), range.start) ||
        !parse_u64(std::string_view(text).substr(dash + 1, slash - dash - 1), range.end))
        return std::nullopt;
    if (std::string_view(text).substr(slash + 1) != "*") {
        std::uint64_t total = 0;
        if (parse_u64(std::string_view(text).substr(slash + 1), total))
            range.total = total;
    }
    return range;
}

inline bool retryable_status(int status)
{
    return status == 408 || status == 425 || status == 429 || (status >= 500 && status <= 599);
}

inline bool retryable_error(const Error &error)
{
    // 传输层负责区分「可恢复的网络故障」与「证书校验 / pin / 代理认证」等确定性错误，
    // HttpProvider 只消费 Error::retryable；上述确定性错误即使被误标 retryable 也不重试。
    if (error.code == ErrorCode::Security || error.code == ErrorCode::PinMismatch ||
        error.code == ErrorCode::ProxyAuthRequired)
        return false;
    return error.retryable;
}

// 必须立即上报、不能被下一个清单地址或镜像掩盖的错误。
inline bool terminal_error(const Error &error)
{
    return error.code == ErrorCode::PinMismatch ||
           error.code == ErrorCode::ProxyAuthRequired;
}

// 哪些错误值得换一个 CDN 再试。本地错误（磁盘、权限）和取消不应故障转移；
// 校验失败说明该源的内容不可信，换源是合理的。pin 不匹配与代理认证失败属于
// 确定性安全/配置错误，换源不会改变结论，直接上报。
inline bool can_failover(const Error &error)
{
    switch (error.code) {
    case ErrorCode::Network:
    case ErrorCode::Timeout:
    case ErrorCode::HttpStatus:
    case ErrorCode::NotFound:
    case ErrorCode::HashMismatch:
    case ErrorCode::Security:
        return true;
    case ErrorCode::PinMismatch:
    case ErrorCode::ProxyAuthRequired:
        return false;
    default:
        return false;
    }
}

inline void append_unique(std::vector<std::string> &list, std::string_view value)
{
    if (value.empty())
        return;
    if (std::find(list.begin(), list.end(), value) == list.end())
        list.push_back(std::string(value));
}

inline void sleep_before_retry(const HttpProviderOptions &options, int attempt)
{
    const auto factor = std::uint64_t{1} << std::min(attempt, 4);
    std::this_thread::sleep_for(options.retry_delay * factor);
}

inline Result<std::string> fetch_text(HttpTransport &transport, const HttpProviderOptions &options,
                               const std::string &url, std::string_view stage,
                               std::stop_token token, std::uint64_t max_body_bytes)
{
    HttpRequest request;
    request.url = url;
    request.headers = options.extra_headers;
    request.connect_timeout = options.connect_timeout;
    request.request_timeout = options.request_timeout;
    request.max_body_bytes = max_body_bytes;
    request.proxy = options.proxy;
    request.spki_pins = options.spki_pins;

    for (int attempt = 0; attempt < std::max(1, options.max_attempts); ++attempt) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", std::string(stage));

        auto response = transport.perform(request, token);
        if (!response) {
            if (response.error().code == ErrorCode::Cancelled)
                return response.error();
            if (attempt + 1 < options.max_attempts && retryable_error(response.error())) {
                sleep_before_retry(options, attempt);
                continue;
            }
            return response.error();
        }

        const HttpResponse &http = response.value();
        auto final_ok = validate_http_url(
            http.final_url.empty() ? url : http.final_url, options.tls, stage);
        if (!final_ok)
            return final_ok.error();

        if (http.status_code == 407)
            return make_error(ErrorCode::ProxyAuthRequired, "代理要求认证（HTTP 407）",
                              std::string(stage), false);

        if (http.status_code != 200) {
            if (attempt + 1 < options.max_attempts && retryable_status(http.status_code)) {
                sleep_before_retry(options, attempt);
                continue;
            }
            return make_error(ErrorCode::HttpStatus,
                              "下载 " + std::string(stage) + " 失败：HTTP " +
                                  std::to_string(http.status_code),
                              std::string(stage), retryable_status(http.status_code));
        }
        if (max_body_bytes != 0 && http.body.size() > max_body_bytes)
            return make_error(ErrorCode::InvalidManifest,
                              "响应体超过上限（" + std::to_string(max_body_bytes) + " 字节）",
                              std::string(stage));
        return http.body;
    }

    return make_error(ErrorCode::Network, "下载重试次数已用尽：" + std::string(stage),
                      std::string(stage), true);
}

inline Result<void> append_file(const std::filesystem::path &source,
                         const std::filesystem::path &destination)
{
    std::ifstream input(source, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "找不到下载分片：" + source.string(), "download");
    std::ofstream output(destination, std::ios::binary | std::ios::app);
    if (!output)
        return make_error(ErrorCode::PermissionDenied, "无法追加下载文件：" +
                                                            destination.string(),
                          "download");
    output << input.rdbuf();
    if (!output)
        return make_error(ErrorCode::DiskFull, "写入下载文件失败：" + destination.string(),
                          "download");
    return {};
}

inline Result<void> replace_file(const std::filesystem::path &source,
                          const std::filesystem::path &destination)
{
    std::error_code ec;
    std::filesystem::remove(destination, ec);
    ec.clear();
    std::filesystem::rename(source, destination, ec);
    if (!ec)
        return {};
    std::filesystem::copy_file(source, destination,
                               std::filesystem::copy_options::overwrite_existing, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "替换下载文件失败：" + ec.message(),
                          "download", false, ec.value());
    std::filesystem::remove(source, ec);
    return {};
}

inline Result<ResumeMeta> read_meta(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "找不到续传元数据", "download");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    auto parsed = json::parse(buffer.str());
    if (!parsed)
        return parsed.error();
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidJournal, "续传元数据必须是对象", "download");
    ResumeMeta meta;
    meta.url = root.find("url") ? root.find("url")->as_string() : "";
    meta.etag = root.find("etag") ? root.find("etag")->as_string() : "";
    meta.last_modified =
        root.find("last_modified") ? root.find("last_modified")->as_string() : "";
    meta.sha256 = root.find("sha256") ? root.find("sha256")->as_string() : "";
    meta.total = root.find("total") ? root.find("total")->as_u64(0) : 0;
    return meta;
}

inline Result<void> write_meta(const std::filesystem::path &path, const ResumeMeta &meta)
{
    json::Value root = json::Value::make_object();
    root.set("url", json::Value::make_string(meta.url));
    root.set("etag", json::Value::make_string(meta.etag));
    root.set("last_modified", json::Value::make_string(meta.last_modified));
    root.set("sha256", json::Value::make_string(meta.sha256));
    root.set("total", json::Value::make_number(static_cast<double>(meta.total)));

    const std::filesystem::path temporary = path_with_suffix(path, ".tmp");
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    if (!output)
        return make_error(ErrorCode::PermissionDenied, "无法写入续传元数据", "download");
    output << json::dump(root, 2);
    output.close();
    if (!output)
        return make_error(ErrorCode::DiskFull, "写入续传元数据失败", "download");

    std::error_code ec;
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "保存续传元数据失败：" + ec.message(),
                          "download", false, ec.value());
    return {};
}

} // namespace relayup::http_detail
