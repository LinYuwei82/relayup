#include "relayup/http.h"

#import <Foundation/Foundation.h>

#include <filesystem>
#include <string>

namespace relayup {
namespace {

std::string to_std_string(NSString *value)
{
    if (!value)
        return {};
    const char *utf8 = [value UTF8String];
    return utf8 ? std::string(utf8) : std::string{};
}

NSString *to_ns_string(const std::string &value)
{
    return [NSString stringWithUTF8String:value.c_str()];
}

Error map_ns_error(NSError *error)
{
    if (!error)
        return make_error(ErrorCode::Internal, "未知网络错误", "http");

    const bool certificate_error =
        [error.domain isEqualToString:NSURLErrorDomain] &&
        (error.code == NSURLErrorServerCertificateUntrusted ||
         error.code == NSURLErrorSecureConnectionFailed ||
         error.code == NSURLErrorServerCertificateHasBadDate ||
         error.code == NSURLErrorServerCertificateNotYetValid ||
         error.code == NSURLErrorServerCertificateHasUnknownRoot);
    const bool cancelled = [error.domain isEqualToString:NSURLErrorDomain] &&
                           error.code == NSURLErrorCancelled;

    if (cancelled)
        return make_error(ErrorCode::Cancelled, "已取消", "http");
    if (certificate_error)
        return make_error(ErrorCode::Security,
                          "TLS 证书校验失败：" + to_std_string(error.localizedDescription),
                          "http", false, static_cast<int>(error.code));
    return make_error(ErrorCode::Network,
                      to_std_string(error.localizedDescription), "http", true,
                      static_cast<int>(error.code));
}

class MacHttpTransport final : public HttpTransport {
public:
    Result<HttpResponse> perform(const HttpRequest &request,
                                 std::stop_token token) override
    {
        @autoreleasepool {
            NSURL *url = [NSURL URLWithString:to_ns_string(request.url)];
            if (!url)
                return make_error(ErrorCode::InvalidManifest, "URL 无法解析", "http");

            NSMutableURLRequest *ns_request = [NSMutableURLRequest requestWithURL:url];
            ns_request.HTTPMethod = to_ns_string(request.method.empty() ? "GET" : request.method);
            if (request.request_timeout.count() > 0)
                ns_request.timeoutInterval =
                    static_cast<NSTimeInterval>(request.request_timeout.count()) / 1000.0;
            for (const auto &header : request.headers) {
                [ns_request setValue:to_ns_string(header.value)
                 forHTTPHeaderField:to_ns_string(header.name)];
            }

            dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
            __block NSHTTPURLResponse *http_response = nil;
            __block NSError *ns_error = nil;
            __block NSError *read_error = nil;
            __block std::string body;
            __block std::string write_error;
            __block int write_errno = 0;
            __block bool body_too_large = false;

            NSURLSessionDownloadTask *task = [[NSURLSession sharedSession]
                downloadTaskWithRequest:ns_request
                      completionHandler:^(NSURL *location, NSURLResponse *response,
                                          NSError *error) {
                          http_response = (NSHTTPURLResponse *)response;
                          ns_error = error;
                          if (!error && location) {
                              if (request.output_path.empty()) {
                                  // 先看临时文件大小，再决定是否读入内存，避免超大响应体
                                  // 在未验签阶段直接撑爆内存。
                                  NSDictionary *attributes = [[NSFileManager defaultManager]
                                      attributesOfItemAtPath:location.path
                                                       error:&read_error];
                                  NSNumber *size_number = attributes[NSFileSize];
                                  const auto file_size =
                                      size_number ? [size_number unsignedLongLongValue] : 0;
                                  if (request.max_body_bytes != 0 &&
                                      file_size > request.max_body_bytes) {
                                      body_too_large = true;
                                      dispatch_semaphore_signal(semaphore);
                                      return;
                                  }
                                  NSData *data = [NSData dataWithContentsOfURL:location
                                                                       options:0
                                                                         error:&read_error];
                                  if (data) {
                                      body.assign(static_cast<const char *>(data.bytes),
                                                  data.length);
                                  } else {
                                      write_error = "读取响应体失败";
                                      write_errno = static_cast<int>(read_error.code);
                                  }
                              } else {
                                  std::error_code ec;
                                  std::filesystem::copy_file(
                                      std::filesystem::path([location.path UTF8String]),
                                      request.output_path,
                                      std::filesystem::copy_options::overwrite_existing, ec);
                                  if (ec) {
                                      write_error = ec.message();
                                      write_errno = ec.value();
                                  }
                              }
                          }
                          dispatch_semaphore_signal(semaphore);
                      }];
            [task resume];

            while (dispatch_semaphore_wait(
                       semaphore,
                       dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC)) != 0) {
                if (token.stop_requested()) {
                    [task cancel];
                    dispatch_semaphore_wait(semaphore, DISPATCH_TIME_FOREVER);
                    return make_error(ErrorCode::Cancelled, "已取消", "http");
                }
            }

            if (ns_error)
                return map_ns_error(ns_error);
            if (body_too_large)
                return make_error(ErrorCode::InvalidManifest, "响应体超过上限", "http");
            if (!write_error.empty())
                return make_error(ErrorCode::PermissionDenied,
                                  "写入下载文件失败：" + write_error, "http", false,
                                  write_errno);
            if (!http_response)
                return make_error(ErrorCode::Network, "没有收到 HTTP 响应", "http", true);

            HttpResponse result;
            result.status_code = static_cast<int>(http_response.statusCode);
            result.final_url = to_std_string(http_response.URL.absoluteString);
            for (id key in http_response.allHeaderFields) {
                result.headers.push_back(
                    {to_std_string([key description]),
                     to_std_string([[http_response.allHeaderFields objectForKey:key]
                         description])});
            }

            if (request.output_path.empty()) {
                result.body = std::move(body);
                result.bytes = result.body.size();
            } else {
                std::error_code ec;
                result.bytes = std::filesystem::file_size(request.output_path, ec);
                if (ec)
                    result.bytes = 0;
            }

            if (request.progress)
                request.progress(result.bytes, 0);
            return result;
        }
    }
};

} // namespace

std::unique_ptr<HttpTransport> make_system_http_transport()
{
    return std::make_unique<MacHttpTransport>();
}

} // namespace relayup
