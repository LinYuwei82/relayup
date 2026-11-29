#include "relayup/http.h"

#include "relayup/archive.h"
#include "relayup/sha256.h"

#include "http_provider_internal.h"

#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace relayup {

using namespace http_detail;

std::string http_header_value(const HttpResponse &response, std::string_view name)
{
    for (const auto &header : response.headers) {
        if (lower_ascii(header.name) == lower_ascii(name))
            return trim(header.value);
    }
    return {};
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
