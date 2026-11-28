#include "relayup/http.h"

#include "relayup/archive.h"
#include "relayup/mini_json.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>
#include <system_error>
#include <thread>

namespace relayup {

namespace {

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

std::string lower_ascii(std::string_view text)
{
    std::string result(text);
    for (char &c : result)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return result;
}

std::string trim(std::string_view text)
{
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])))
        ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])))
        --end;
    return std::string(text.substr(begin, end - begin));
}

bool starts_with_ci(std::string_view text, std::string_view prefix)
{
    if (text.size() < prefix.size())
        return false;
    return lower_ascii(text.substr(0, prefix.size())) == lower_ascii(prefix);
}

bool is_local_host(std::string host)
{
    host = lower_ascii(host);
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    return host == "localhost" || host == "127.0.0.1" || host == "::1";
}

std::string resolve_url(std::string_view base, std::string_view reference)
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

std::string filename_from_url(std::string_view url)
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

std::optional<ContentRange> parse_content_range(std::string_view value)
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

bool retryable_status(int status)
{
    return status == 408 || status == 425 || status == 429 || (status >= 500 && status <= 599);
}

bool retryable_error(const Error &error)
{
    return error.retryable || error.code == ErrorCode::Network ||
           error.code == ErrorCode::Timeout;
}

// 哪些错误值得换一个 CDN 再试。本地错误（磁盘、权限）和取消不应故障转移；
// 校验失败说明该源的内容不可信，换源是合理的。
bool can_failover(const Error &error)
{
    switch (error.code) {
    case ErrorCode::Network:
    case ErrorCode::Timeout:
    case ErrorCode::HttpStatus:
    case ErrorCode::NotFound:
    case ErrorCode::HashMismatch:
        return true;
    default:
        return false;
    }
}

void append_unique(std::vector<std::string> &list, std::string_view value)
{
    if (value.empty())
        return;
    if (std::find(list.begin(), list.end(), value) == list.end())
        list.push_back(std::string(value));
}

void sleep_before_retry(const HttpProviderOptions &options, int attempt)
{
    const auto factor = std::uint64_t{1} << std::min(attempt, 4);
    std::this_thread::sleep_for(options.retry_delay * factor);
}

Result<std::string> fetch_text(HttpTransport &transport, const HttpProviderOptions &options,
                               const std::string &url, std::string_view stage,
                               std::stop_token token)
{
    HttpRequest request;
    request.url = url;
    request.headers = options.extra_headers;
    request.connect_timeout = options.connect_timeout;
    request.request_timeout = options.request_timeout;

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
        return http.body;
    }

    return make_error(ErrorCode::Network, "下载重试次数已用尽：" + std::string(stage),
                      std::string(stage), true);
}

Result<void> append_file(const std::filesystem::path &source,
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

Result<void> replace_file(const std::filesystem::path &source,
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

Result<ResumeMeta> read_meta(const std::filesystem::path &path)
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

Result<void> write_meta(const std::filesystem::path &path, const ResumeMeta &meta)
{
    json::Value root = json::Value::make_object();
    root.set("url", json::Value::make_string(meta.url));
    root.set("etag", json::Value::make_string(meta.etag));
    root.set("last_modified", json::Value::make_string(meta.last_modified));
    root.set("sha256", json::Value::make_string(meta.sha256));
    root.set("total", json::Value::make_number(static_cast<double>(meta.total)));

    const std::filesystem::path temporary = path.string() + ".tmp";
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

} // namespace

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

std::string http_header_value(const HttpResponse &response, std::string_view name)
{
    for (const auto &header : response.headers) {
        if (lower_ascii(header.name) == lower_ascii(name))
            return trim(header.value);
    }
    return {};
}

HttpProvider::HttpProvider(HttpProviderOptions options,
                           std::unique_ptr<HttpTransport> transport)
    : options_(std::move(options)),
      transport_(transport ? std::move(transport) : make_system_http_transport())
{
}

Result<ManifestBundle> HttpProvider::fetch_manifest(std::stop_token token)
{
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

        auto body = fetch_text(*transport_, options_, url, "check", token);
        if (!body) {
            if (body.error().code == ErrorCode::Cancelled)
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

            auto signature = fetch_text(*transport_, options_, signature_url, "check", token);
            if (!signature) {
                if (signature.error().code == ErrorCode::Cancelled)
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

Result<std::filesystem::path> HttpProvider::stage_from_url(
    const std::string &url, const Artifact &artifact, const std::filesystem::path &staging_root,
    const ProgressCallback &progress, std::stop_token token)
{
    if (token.stop_requested())
        return make_error(ErrorCode::Cancelled, "已取消", "download");

    std::error_code ec;
    std::filesystem::create_directories(options_.cache_root, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建下载缓存目录失败：" + ec.message(), "download", false, ec.value());
    std::filesystem::create_directories(staging_root, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建 staging 目录失败：" + ec.message(), "download", false, ec.value());

    const std::string filename = filename_from_url(url);
    const std::string prefix = artifact.sha256.substr(0, 16);
    const std::filesystem::path part = options_.cache_root / (prefix + "-" + filename + ".part");
    const std::filesystem::path meta_path =
        options_.cache_root / (prefix + "-" + filename + ".meta.json");
    const std::filesystem::path chunk = options_.cache_root / (prefix + "-" + filename + ".chunk");

    ResumeMeta meta;
    std::uint64_t existing = 0;
    if (std::filesystem::is_regular_file(part, ec)) {
        auto loaded = read_meta(meta_path);
        if (!loaded || loaded.value().url != url || loaded.value().sha256 != artifact.sha256) {
            std::filesystem::remove(part, ec);
            std::filesystem::remove(meta_path, ec);
            meta = {};
        } else {
            meta = loaded.take();
            existing = std::filesystem::file_size(part, ec);
            if (ec) {
                std::filesystem::remove(part, ec);
                existing = 0;
                meta = {};
            }
        }
    }

    if (artifact.size > 0 && existing > artifact.size) {
        std::filesystem::remove(part, ec);
        std::filesystem::remove(meta_path, ec);
        existing = 0;
        meta = {};
    }

    const int max_attempts = std::max(1, options_.max_attempts);
    int failures = 0;
    int request_count = 0;
    while (true) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", "download");
        if (meta.total > 0 && existing >= meta.total)
            break;
        if (++request_count > 100000)
            return make_error(ErrorCode::Network, "下载请求次数异常", "download");

        HttpRequest request;
        request.url = url;
        request.headers = options_.extra_headers;
        request.output_path = chunk;
        request.connect_timeout = options_.connect_timeout;
        request.request_timeout = options_.request_timeout;
        if (existing > 0) {
            request.headers.push_back(
                {"Range", "bytes=" + std::to_string(existing) + "-"});
            if (!meta.etag.empty())
                request.headers.push_back({"If-Range", meta.etag});
            else if (!meta.last_modified.empty())
                request.headers.push_back({"If-Range", meta.last_modified});
        }
        request.progress = [&](std::uint64_t received, std::uint64_t total) {
            if (progress)
                progress(existing + received,
                         total > 0 ? total
                                   : (meta.total > 0 ? meta.total : artifact.size));
        };

        std::filesystem::remove(chunk, ec);
        auto response = transport_->perform(request, token);
        if (!response) {
            std::filesystem::remove(chunk, ec);
            if (response.error().code == ErrorCode::Cancelled)
                return response.error();
            if (failures + 1 < max_attempts && retryable_error(response.error())) {
                ++failures;
                sleep_before_retry(options_, failures - 1);
                continue;
            }
            return response.error();
        }

        const HttpResponse &http = response.value();
        auto final_ok = validate_http_url(
            http.final_url.empty() ? url : http.final_url, options_.tls, "download");
        if (!final_ok)
            return final_ok.error();

        if (http.status_code == 416) {
            std::filesystem::remove(chunk, ec);
            std::filesystem::remove(part, ec);
            std::filesystem::remove(meta_path, ec);
            existing = 0;
            meta = {};
            if (failures + 1 >= max_attempts)
                return make_error(ErrorCode::HttpStatus, "服务器拒绝续传范围", "download");
            ++failures;
            sleep_before_retry(options_, failures - 1);
            continue;
        }

        if (http.status_code != 200 && http.status_code != 206) {
            std::filesystem::remove(chunk, ec);
            if (failures + 1 < max_attempts && retryable_status(http.status_code)) {
                ++failures;
                sleep_before_retry(options_, failures - 1);
                continue;
            }
            return make_error(ErrorCode::HttpStatus,
                              "下载产物失败：HTTP " + std::to_string(http.status_code),
                              "download", retryable_status(http.status_code));
        }

        if (http.status_code == 206) {
            const auto range = parse_content_range(
                http_header_value(http, "Content-Range"));
            if (!range || range->start != existing) {
                std::filesystem::remove(chunk, ec);
                std::filesystem::remove(part, ec);
                std::filesystem::remove(meta_path, ec);
                existing = 0;
                meta = {};
                if (failures + 1 >= max_attempts)
                    return make_error(ErrorCode::HttpStatus, "续传响应范围不匹配", "download");
                ++failures;
                sleep_before_retry(options_, failures - 1);
                continue;
            }
            auto appended = append_file(chunk, part);
            if (!appended) {
                std::filesystem::remove(chunk, ec);
                return appended.error();
            }
            if (range->total)
                meta.total = *range->total;
        } else {
            auto replaced = replace_file(chunk, part);
            if (!replaced)
                return replaced.error();
            // 服务器忽略了 Range 或首次请求：以完整响应为准。
            meta.total = 0;
            meta.etag.clear();
            meta.last_modified.clear();
            const std::string length = http_header_value(http, "Content-Length");
            if (!length.empty()) {
                std::uint64_t total = 0;
                const auto parsed = std::from_chars(length.data(),
                                                    length.data() + length.size(), total);
                if (parsed.ec == std::errc{} && parsed.ptr == length.data() + length.size())
                    meta.total = total;
            }
        }

        std::filesystem::remove(chunk, ec);
        existing = std::filesystem::file_size(part, ec);
        if (ec) {
            std::filesystem::remove(part, ec);
            return make_error(ErrorCode::DiskFull, "下载文件不可读：" + ec.message(),
                              "download", false, ec.value());
        }

        meta.url = url;
        meta.sha256 = artifact.sha256;
        const std::string etag = http_header_value(http, "ETag");
        const std::string last_modified = http_header_value(http, "Last-Modified");
        if (!etag.empty())
            meta.etag = etag;
        if (!last_modified.empty())
            meta.last_modified = last_modified;
        if (meta.total == 0 && artifact.size > 0)
            meta.total = artifact.size;

        auto saved = write_meta(meta_path, meta);
        if (!saved)
            return saved.error();

        if (progress)
            progress(existing, meta.total > 0 ? meta.total : artifact.size);

        if (artifact.size > 0 && existing > artifact.size) {
            std::filesystem::remove(part, ec);
            std::filesystem::remove(meta_path, ec);
            return make_error(ErrorCode::HashMismatch, "下载产物超过清单声明大小", "download");
        }
        if (meta.total > 0 && existing > meta.total) {
            std::filesystem::remove(part, ec);
            std::filesystem::remove(meta_path, ec);
            return make_error(ErrorCode::HashMismatch, "下载产物超过服务器声明大小", "download");
        }
        if (meta.total == 0)
            break;
        if (http.bytes == 0) {
            std::filesystem::remove(part, ec);
            std::filesystem::remove(meta_path, ec);
            return make_error(ErrorCode::Network, "服务器没有返回数据", "download", true);
        }
        failures = 0;
    }

    if (meta.total > 0 && existing < meta.total)
        return make_error(ErrorCode::Network, "下载未完成，可重试续传", "download", true);

    auto actual_hash = sha256_file(part);
    if (!actual_hash) {
        std::filesystem::remove(part, ec);
        std::filesystem::remove(meta_path, ec);
        return actual_hash.error();
    }
    if (actual_hash.value() != artifact.sha256) {
        std::filesystem::remove(part, ec);
        std::filesystem::remove(meta_path, ec);
        return make_error(ErrorCode::HashMismatch, "产物 SHA-256 不匹配", "download");
    }
    if (artifact.size > 0 && existing != artifact.size) {
        std::filesystem::remove(part, ec);
        std::filesystem::remove(meta_path, ec);
        return make_error(ErrorCode::HashMismatch, "产物大小与清单不一致", "download");
    }

    const std::filesystem::path destination = staging_root / filename;
    auto moved = replace_file(part, destination);
    if (!moved)
        return moved.error();
    std::filesystem::remove(meta_path, ec);

    if (artifact.archive) {
        const std::filesystem::path payload = staging_root / "payload";
        std::filesystem::remove_all(payload, ec);
        auto extracted = extract_archive(destination, payload);
        if (!extracted) {
            std::filesystem::remove(destination, ec);
            return extracted.error();
        }
        std::filesystem::remove(destination, ec);
        if (progress)
            progress(existing, existing);
        return payload;
    }

    if (progress)
        progress(existing, existing);
    return destination;
}

} // namespace relayup
