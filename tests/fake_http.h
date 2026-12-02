#pragma once
#include "test_support.h"

namespace relayup_tests {
class FakeHttpTransport final : public relayup::HttpTransport {
public:
    struct Resource {
        std::string body;
        std::string etag{"\"v1\""};
        std::string last_modified{"Wed, 01 Jan 2025 00:00:00 GMT"};
        bool chunked = true;
    };

    std::map<std::string, Resource, std::less<>> resources;
    std::vector<relayup::HttpRequest> requests;
    std::uint64_t chunk_size = 0;
    bool force_416_once = false;
    bool fail_first = false;
    // >0：再成功返回 N 次后失败；0：下一次直接失败。用于模拟下载中途断网。
    int fail_after_chunks = -1;
    // >0：每个响应的实际字节数被截断为该值，但 Content-Length 仍按完整切片声明。
    // 用于模拟「传输层把短于 Content-Length 的响应当成功返回」。
    std::uint64_t short_body_bytes = 0;
    enum class FailureMode { None, TransientNetwork, Certificate, PinMismatch, ProxyAuthRequired };
    FailureMode failure_mode = FailureMode::None;
    // >0：接下来 N 次请求返回可重试网络错误，用于验证「最后一次尝试成功」。
    int transient_failures = 0;
    // 非 0 时直接返回该 HTTP 状态，用于验证状态码重试分类。
    int forced_status = 0;

    relayup::Result<relayup::HttpResponse> perform(
        const relayup::HttpRequest &request, std::stop_token token) override
    {
        requests.push_back(request);
        if (token.stop_requested())
            return relayup::make_error(relayup::ErrorCode::Cancelled, "已取消", "http");
        if (transient_failures > 0) {
            --transient_failures;
            return relayup::make_error(relayup::ErrorCode::Network, "模拟网络错误", "http",
                                       true);
        }
        if (failure_mode == FailureMode::Certificate)
            return relayup::make_error(relayup::ErrorCode::Security, "TLS 证书校验失败", "http",
                                       false);
        if (failure_mode == FailureMode::PinMismatch)
            return relayup::make_error(relayup::ErrorCode::PinMismatch, "SPKI pin 不匹配",
                                       "http", false);
        if (failure_mode == FailureMode::ProxyAuthRequired)
            return relayup::make_error(relayup::ErrorCode::ProxyAuthRequired,
                                       "代理要求认证", "http", false);
        if (failure_mode == FailureMode::TransientNetwork)
            return relayup::make_error(relayup::ErrorCode::Network, "模拟网络错误", "http",
                                       true);
        if (fail_after_chunks == 0)
            return relayup::make_error(relayup::ErrorCode::Network, "模拟下载中断", "http",
                                       true);
        if (fail_after_chunks > 0)
            --fail_after_chunks;
        if (fail_first) {
            fail_first = false;
            return relayup::make_error(relayup::ErrorCode::Network, "模拟网络错误", "http",
                                       true);
        }

        auto found = resources.find(request.url);
        if (found == resources.end())
            return relayup::make_error(relayup::ErrorCode::NotFound, "没有资源", "http");

        const Resource &resource = found->second;
        const std::uint64_t total = resource.body.size();
        relayup::HttpResponse response;
        response.final_url = request.url;
        response.headers.push_back({"ETag", resource.etag});
        response.headers.push_back({"Last-Modified", resource.last_modified});

        if (forced_status != 0) {
            response.status_code = forced_status;
            return response;
        }

        if (force_416_once) {
            force_416_once = false;
            response.status_code = 416;
            response.headers.push_back({"Content-Range", "bytes */" + std::to_string(total)});
            return response;
        }

        const std::string range = request_header(request, "Range");
        const bool has_range = !range.empty();
        const std::uint64_t start = has_range ? range_start(range) : 0;
        if (start > total) {
            response.status_code = 416;
            response.headers.push_back({"Content-Range", "bytes */" + std::to_string(total)});
            return response;
        }

        const bool partial = has_range || (resource.chunked && chunk_size > 0);
        std::uint64_t end = total;
        if (partial && chunk_size > 0)
            end = std::min(total, start + chunk_size);

        response.status_code = partial ? 206 : 200;
        if (partial) {
            response.headers.push_back(
                {"Content-Range", "bytes " + std::to_string(start) + "-" +
                                      std::to_string(end == 0 ? 0 : end - 1) + "/" +
                                      std::to_string(total)});
        }
        const std::string_view slice(resource.body.data() + start, end - start);
        response.headers.push_back({"Content-Length", std::to_string(slice.size())});

        const std::uint64_t send =
            (short_body_bytes > 0 && slice.size() > short_body_bytes) ? short_body_bytes
                                                                      : slice.size();
        const std::string_view payload(slice.data(), static_cast<std::size_t>(send));
        if (request.output_path.empty()) {
            response.body = std::string(payload);
            response.bytes = response.body.size();
        } else {
            std::ofstream output(request.output_path, std::ios::binary | std::ios::trunc);
            output.write(payload.data(), static_cast<std::streamsize>(payload.size()));
            if (!output)
                return relayup::make_error(relayup::ErrorCode::DiskFull, "写入失败", "http");
            response.bytes = payload.size();
        }
        if (request.progress)
            request.progress(response.bytes, total);
        return response;
    }
};
} // namespace relayup_tests
