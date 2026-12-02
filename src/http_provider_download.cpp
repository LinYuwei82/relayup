#include "relayup/http.h"

#include "relayup/archive.h"
#include "relayup/sha256.h"

#include "http_provider_internal.h"

#include <algorithm>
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

namespace {

struct DownloadPaths {
    std::string filename;
    std::filesystem::path part;
    std::filesystem::path meta_path;
    std::filesystem::path chunk;
};

struct DownloadSession {
    DownloadPaths paths;
    ResumeMeta meta;
    std::uint64_t existing = 0;
    int failures = 0;
    int request_count = 0;
};

enum class NextStep { Retry, Proceed };

DownloadPaths make_download_paths(const HttpProviderOptions &options, const std::string &url,
                                  const Artifact &artifact)
{
    DownloadPaths paths;
    paths.filename = filename_from_url(url);
    const std::string stem = artifact.sha256.substr(0, 16) + "-" + paths.filename;
    paths.part = options.cache_root / (stem + ".part");
    paths.meta_path = options.cache_root / (stem + ".meta.json");
    paths.chunk = options.cache_root / (stem + ".chunk");
    return paths;
}

// 只有 URL 与哈希都匹配的 .part 才能续传；否则丢弃残留从头开始。
DownloadSession init_download_session(const DownloadPaths &paths, const std::string &url,
                                      const Artifact &artifact)
{
    DownloadSession session;
    session.paths = paths;

    std::error_code ec;
    if (!std::filesystem::is_regular_file(paths.part, ec))
        return session;

    auto loaded = read_meta(paths.meta_path);
    if (!loaded || loaded.value().url != url || loaded.value().sha256 != artifact.sha256) {
        std::filesystem::remove(paths.part, ec);
        std::filesystem::remove(paths.meta_path, ec);
        return session;
    }

    session.meta = loaded.take();
    session.existing = std::filesystem::file_size(paths.part, ec);
    if (ec) {
        std::filesystem::remove(paths.part, ec);
        session.existing = 0;
        session.meta = {};
    }
    if (artifact.size > 0 && session.existing > artifact.size) {
        std::filesystem::remove(paths.part, ec);
        std::filesystem::remove(paths.meta_path, ec);
        session.existing = 0;
        session.meta = {};
    }
    return session;
}

HttpRequest build_download_request(const DownloadSession &session, const std::string &url,
                                   const Artifact &artifact,
                                   const HttpProviderOptions &options,
                                   const ProgressCallback &progress)
{
    HttpRequest request;
    request.url = url;
    request.headers = options.extra_headers;
    request.output_path = session.paths.chunk;
    request.connect_timeout = options.connect_timeout;
    request.request_timeout = options.request_timeout;
    request.proxy = options.proxy;
    request.spki_pins = options.spki_pins;
    if (session.existing > 0) {
        request.headers.push_back({"Range", "bytes=" + std::to_string(session.existing) + "-"});
        if (!session.meta.etag.empty())
            request.headers.push_back({"If-Range", session.meta.etag});
        else if (!session.meta.last_modified.empty())
            request.headers.push_back({"If-Range", session.meta.last_modified});
    }

    const std::uint64_t done = session.existing;
    const std::uint64_t total = session.meta.total;
    const std::uint64_t expected = artifact.size;
    request.progress = [progress, done, total, expected](std::uint64_t received,
                                                         std::uint64_t reported_total) {
        if (progress)
            progress(done + received,
                     reported_total > 0 ? reported_total : (total > 0 ? total : expected));
    };
    return request;
}

void discard_partial(DownloadSession &session)
{
    std::error_code ec;
    std::filesystem::remove(session.paths.chunk, ec);
    std::filesystem::remove(session.paths.part, ec);
    std::filesystem::remove(session.paths.meta_path, ec);
    session.existing = 0;
    session.meta = {};
}

// 网络失败：可重试时退避并返回 true；否则返回原始错误。
Result<bool> handle_transport_error(DownloadSession &session, const Error &error,
                                    int max_attempts, const HttpProviderOptions &options)
{
    if (error.code == ErrorCode::Cancelled)
        return error;
    if (session.failures + 1 < max_attempts && retryable_error(error)) {
        ++session.failures;
        sleep_before_retry(options, session.failures - 1);
        return true;
    }
    return error;
}

// 416 与不可用的状态码：清理残片，必要时退避重试。
Result<NextStep> check_http_status(DownloadSession &session, const HttpResponse &http,
                                   const HttpProviderOptions &options)
{
    const int max_attempts = std::max(1, options.max_attempts);
    if (http.status_code == 407)
        return make_error(ErrorCode::ProxyAuthRequired, "代理要求认证（HTTP 407）",
                          "download", false);

    if (http.status_code == 416) {
        discard_partial(session);
        if (session.failures + 1 >= max_attempts)
            return make_error(ErrorCode::HttpStatus, "服务器拒绝续传范围", "download");
        ++session.failures;
        sleep_before_retry(options, session.failures - 1);
        return NextStep::Retry;
    }

    if (http.status_code != 200 && http.status_code != 206) {
        std::error_code ec;
        std::filesystem::remove(session.paths.chunk, ec);
        if (session.failures + 1 < max_attempts && retryable_status(http.status_code)) {
            ++session.failures;
            sleep_before_retry(options, session.failures - 1);
            return NextStep::Retry;
        }
        return make_error(ErrorCode::HttpStatus,
                          "下载产物失败：HTTP " + std::to_string(http.status_code),
                          "download", retryable_status(http.status_code));
    }
    return NextStep::Proceed;
}

// 206 追加到 .part；200 以完整响应替换。范围不匹配则需要重新开始。
Result<NextStep> merge_response_body(DownloadSession &session, const HttpResponse &http,
                                     const HttpProviderOptions &options)
{
    std::error_code ec;
    if (http.status_code == 206) {
        const auto range = parse_content_range(http_header_value(http, "Content-Range"));
        if (!range || range->start != session.existing) {
            discard_partial(session);
            if (session.failures + 1 >= std::max(1, options.max_attempts))
                return make_error(ErrorCode::HttpStatus, "续传响应范围不匹配", "download");
            ++session.failures;
            sleep_before_retry(options, session.failures - 1);
            return NextStep::Retry;
        }
        auto appended = append_file(session.paths.chunk, session.paths.part);
        if (!appended) {
            std::filesystem::remove(session.paths.chunk, ec);
            return appended.error();
        }
        if (range->total)
            session.meta.total = *range->total;
        return NextStep::Proceed;
    }

    auto replaced = replace_file(session.paths.chunk, session.paths.part);
    if (!replaced)
        return replaced.error();

    // 服务器忽略了 Range 或首次请求：以完整响应为准。
    session.meta.total = 0;
    session.meta.etag.clear();
    session.meta.last_modified.clear();
    const std::string length = http_header_value(http, "Content-Length");
    if (!length.empty()) {
        std::uint64_t total = 0;
        const auto parsed =
            std::from_chars(length.data(), length.data() + length.size(), total);
        if (parsed.ec == std::errc{} && parsed.ptr == length.data() + length.size())
            session.meta.total = total;
    }
    return NextStep::Proceed;
}

// 返回 true 表示服务器未声明总长度，本次下载视为完成。
Result<bool> update_download_progress(DownloadSession &session, const std::string &url,
                                      const Artifact &artifact, const HttpResponse &http,
                                      const ProgressCallback &progress,
                                      const HttpProviderOptions &options)
{
    std::error_code ec;
    const std::uint64_t previous = session.existing;
    std::filesystem::remove(session.paths.chunk, ec);
    session.existing = std::filesystem::file_size(session.paths.part, ec);
    if (ec) {
        std::filesystem::remove(session.paths.part, ec);
        return make_error(ErrorCode::DiskFull, "下载文件不可读：" + ec.message(), "download",
                          false, ec.value());
    }

    session.meta.url = url;
    session.meta.sha256 = artifact.sha256;
    const std::string etag = http_header_value(http, "ETag");
    const std::string last_modified = http_header_value(http, "Last-Modified");
    if (!etag.empty())
        session.meta.etag = etag;
    if (!last_modified.empty())
        session.meta.last_modified = last_modified;
    if (session.meta.total == 0 && artifact.size > 0)
        session.meta.total = artifact.size;

    auto saved = write_meta(session.paths.meta_path, session.meta);
    if (!saved)
        return saved.error();

    if (progress)
        progress(session.existing,
                 session.meta.total > 0 ? session.meta.total : artifact.size);

    if (artifact.size > 0 && session.existing > artifact.size) {
        std::filesystem::remove(session.paths.part, ec);
        std::filesystem::remove(session.paths.meta_path, ec);
        return make_error(ErrorCode::HashMismatch, "下载产物超过清单声明大小", "download");
    }
    if (session.meta.total > 0 && session.existing > session.meta.total) {
        std::filesystem::remove(session.paths.part, ec);
        std::filesystem::remove(session.paths.meta_path, ec);
        return make_error(ErrorCode::HashMismatch, "下载产物超过服务器声明大小", "download");
    }
    if (session.meta.total == 0)
        return true;
    if (http.bytes == 0) {
        std::filesystem::remove(session.paths.part, ec);
        std::filesystem::remove(session.paths.meta_path, ec);
        return make_error(ErrorCode::Network, "服务器没有返回数据", "download", true);
    }

    // 收到字节不足以判为健康：传输层可能把「短于 Content-Length 的响应」当成功返回。
    // 只有相对上一轮确有推进、且本次响应没有短于自身声明的 Content-Length 时才清零
    // 失败计数；否则按一次失败退避，避免主循环无退避地反复请求到 10 万次上限。
    const std::string declared = http_header_value(http, "Content-Length");
    std::uint64_t declared_bytes = 0;
    bool has_declared = false;
    if (!declared.empty()) {
        const auto parsed = std::from_chars(declared.data(), declared.data() + declared.size(),
                                            declared_bytes);
        has_declared = parsed.ec == std::errc{} && parsed.ptr == declared.data() + declared.size();
    }
    const bool short_response = has_declared && http.bytes < declared_bytes;
    if (session.existing > previous && !short_response) {
        session.failures = 0;
        return false;
    }

    const int max_attempts = std::max(1, options.max_attempts);
    if (session.failures + 1 >= max_attempts)
        return make_error(ErrorCode::Network,
                          short_response ? "响应短于声明的 Content-Length，无法完成下载"
                                         : "下载没有推进",
                          "download", true);
    ++session.failures;
    sleep_before_retry(options, session.failures - 1);
    return false;
}

Result<void> verify_downloaded_file(const DownloadSession &session, const Artifact &artifact)
{
    std::error_code ec;
    // 主循环只在「已收满声明长度」或「服务器未声明长度」时退出，走到这里说明
    // 内部状态不一致；调用方在这一层也不会重试，因此按不可重试的状态错误返回，
    // 避免分类（可重试 Network）与实际行为（不重试）不一致。
    if (session.meta.total > 0 && session.existing < session.meta.total)
        return make_error(ErrorCode::InvalidState, "下载未完成但主循环已退出", "download");

    auto actual_hash = sha256_file(session.paths.part);
    if (!actual_hash) {
        std::filesystem::remove(session.paths.part, ec);
        std::filesystem::remove(session.paths.meta_path, ec);
        return actual_hash.error();
    }
    if (actual_hash.value() != artifact.sha256) {
        std::filesystem::remove(session.paths.part, ec);
        std::filesystem::remove(session.paths.meta_path, ec);
        return make_error(ErrorCode::HashMismatch, "产物 SHA-256 不匹配", "download");
    }
    if (artifact.size > 0 && session.existing != artifact.size) {
        std::filesystem::remove(session.paths.part, ec);
        std::filesystem::remove(session.paths.meta_path, ec);
        return make_error(ErrorCode::HashMismatch, "产物大小与清单不一致", "download");
    }
    return {};
}

// 移动到 staging；归档产物解包为 payload 目录。
Result<std::filesystem::path> finalize_download(DownloadSession &session,
                                                const std::filesystem::path &staging_root,
                                                const Artifact &artifact,
                                                const ProgressCallback &progress)
{
    std::error_code ec;
    const std::filesystem::path destination = staging_root / session.paths.filename;
    auto moved = replace_file(session.paths.part, destination);
    if (!moved)
        return moved.error();
    std::filesystem::remove(session.paths.meta_path, ec);

    if (artifact.archive) {
        const std::filesystem::path payload = staging_root / "payload";
        std::filesystem::remove_all(payload, ec);
        if (!artifact.expanded_size)
            return make_error(ErrorCode::InvalidManifest, "归档缺少 expanded_size", "download");
        ExtractLimits limits;
        limits.max_total_size = std::min(limits.max_total_size, *artifact.expanded_size);
        auto extracted = extract_archive(destination, payload, limits);
        if (!extracted) {
            std::filesystem::remove(destination, ec);
            return extracted.error();
        }
        if (extracted.value().expanded_size != *artifact.expanded_size) {
            std::filesystem::remove_all(payload, ec);
            std::filesystem::remove(destination, ec);
            return make_error(ErrorCode::HashMismatch,
                              "归档实际展开大小与 expanded_size 不一致", "download");
        }
        std::filesystem::remove(destination, ec);
        if (progress)
            progress(session.existing, session.existing);
        return payload;
    }

    if (progress)
        progress(session.existing, session.existing);
    return destination;
}

} // namespace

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

    DownloadSession session =
        init_download_session(make_download_paths(options_, url, artifact), url, artifact);
    const int max_attempts = std::max(1, options_.max_attempts);

    while (true) {
        if (token.stop_requested())
            return make_error(ErrorCode::Cancelled, "已取消", "download");
        if (session.meta.total > 0 && session.existing >= session.meta.total)
            break;
        if (++session.request_count > 100000)
            return make_error(ErrorCode::Network, "下载请求次数异常", "download");

        HttpRequest request =
            build_download_request(session, url, artifact, options_, progress);
        std::filesystem::remove(session.paths.chunk, ec);
        auto response = transport_->perform(request, token);
        if (!response) {
            std::filesystem::remove(session.paths.chunk, ec);
            auto retry =
                handle_transport_error(session, response.error(), max_attempts, options_);
            if (!retry)
                return retry.error();
            continue;
        }

        const HttpResponse &http = response.value();
        auto final_ok = validate_http_url(
            http.final_url.empty() ? url : http.final_url, options_.tls, "download");
        if (!final_ok)
            return final_ok.error();

        auto status = check_http_status(session, http, options_);
        if (!status)
            return status.error();
        if (status.value() == NextStep::Retry)
            continue;

        auto merged = merge_response_body(session, http, options_);
        if (!merged)
            return merged.error();
        if (merged.value() == NextStep::Retry)
            continue;

        auto complete =
            update_download_progress(session, url, artifact, http, progress, options_);
        if (!complete)
            return complete.error();
        if (complete.value())
            break;
    }

    auto verified = verify_downloaded_file(session, artifact);
    if (!verified)
        return verified.error();
    return finalize_download(session, staging_root, artifact, progress);
}


} // namespace relayup
