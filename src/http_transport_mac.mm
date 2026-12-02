#include "relayup/http.h"

#include "http_security.h"

#import <CFNetwork/CFProxySupport.h>
#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include <cctype>
#include <filesystem>
#include <string>
#include <vector>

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

bool is_https_url(const std::string &url)
{
    static const char kPrefix[] = "https://";
    if (url.size() < 8)
        return false;
    for (std::size_t i = 0; i < 8; ++i) {
        if (std::tolower(static_cast<unsigned char>(url[i])) != kPrefix[i])
            return false;
    }
    return true;
}

} // namespace

// 每个请求单独创建会话与 delegate，pin 配置和代理凭据不跨请求共享。
@interface RelayupSessionDelegate : NSObject <NSURLSessionTaskDelegate>
@property (nonatomic, assign) BOOL pin_failed;
@property (nonatomic, assign) BOOL pin_checked;
@property (nonatomic, assign) BOOL proxy_auth_required;
@property (nonatomic, assign) int pin_error_code;
@property (nonatomic, copy) NSString *pin_error_message;
@property (nonatomic, copy) NSArray<NSString *> *spki_pins;
@property (nonatomic, copy) NSString *proxy_username;
@property (nonatomic, copy) NSString *proxy_password;
@end

@implementation RelayupSessionDelegate

- (void)URLSession:(NSURLSession *)session
                         task:(NSURLSessionTask *)task
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:
          (void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))completionHandler
{
    NSURLProtectionSpace *space = challenge.protectionSpace;

    if ([space.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        if (self.spki_pins.count == 0) {
            completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
            return;
        }

        self.pin_checked = YES;
        SecTrustRef trust = space.serverTrust;
        SecCertificateRef certificate = nullptr;
        CFArrayRef chain = nullptr;

        if (!trust) {
            self.pin_error_code = static_cast<int>(relayup::ErrorCode::PinMismatch);
            self.pin_error_message = @"无法获取服务器信任链";
            self.pin_failed = YES;
            completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
            return;
        }

        if (@available(macOS 12.0, *)) {
            chain = SecTrustCopyCertificateChain(trust);
            if (chain && CFArrayGetCount(chain) > 0) {
                certificate = (SecCertificateRef)CFArrayGetValueAtIndex(chain, 0);
                if (certificate)
                    CFRetain(certificate);
            }
        } else {
            certificate = SecTrustGetCertificateAtIndex(trust, 0);
            if (certificate)
                CFRetain(certificate);
        }

        bool matched = false;
        if (certificate) {
            CFDataRef data = SecCertificateCopyData(certificate);
            if (data) {
                const std::string der(
                    reinterpret_cast<const char *>(CFDataGetBytePtr(data)),
                    static_cast<std::size_t>(CFDataGetLength(data)));
                std::vector<std::string> pins;
                pins.reserve(self.spki_pins.count);
                for (NSString *pin in self.spki_pins)
                    pins.push_back(to_std_string(pin));

                auto verification = relayup::http_detail::verify_spki_pins(der, pins);
                matched = verification.ok();
                if (!matched) {
                    self.pin_error_code =
                        static_cast<int>(verification.error().code);
                    self.pin_error_message =
                        to_ns_string(verification.error().message);
                }
                CFRelease(data);
            } else {
                self.pin_error_code =
                    static_cast<int>(relayup::ErrorCode::PinMismatch);
                self.pin_error_message = @"无法读取服务器证书";
            }
            CFRelease(certificate);
        } else {
            self.pin_error_code = static_cast<int>(relayup::ErrorCode::PinMismatch);
            self.pin_error_message = @"无法获取服务器证书";
        }
        if (chain)
            CFRelease(chain);

        if (matched) {
            completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
        } else {
            self.pin_failed = YES;
            completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        }
        return;
    }

    if (space.isProxy) {
        // 不做交互式认证，也不读取系统钥匙串：只使用代理 URL 中的显式凭据。
        // 没有凭据时取消挑战，由外层映射为 ProxyAuthRequired，避免弹出认证框。
        if (self.proxy_username.length > 0) {
            NSURLCredential *credential =
                [NSURLCredential credentialWithUser:self.proxy_username
                                           password:self.proxy_password ?: @""
                                        persistence:NSURLCredentialPersistenceForSession];
            completionHandler(NSURLSessionAuthChallengeUseCredential, credential);
        } else {
            self.proxy_auth_required = YES;
            completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
        }
        return;
    }

    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}

@end

namespace relayup {
namespace {

Error map_ns_error(NSError *error, bool proxy_configured)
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
    const bool proxy_auth_error =
        proxy_configured && [error.domain isEqualToString:NSURLErrorDomain] &&
        (error.code == NSURLErrorUserAuthenticationRequired ||
         error.code == NSURLErrorUserCancelledAuthentication);

    if (cancelled)
        return make_error(ErrorCode::Cancelled, "已取消", "http");
    if (certificate_error)
        return make_error(ErrorCode::Security,
                          "TLS 证书校验失败：" + to_std_string(error.localizedDescription),
                          "http", false, static_cast<int>(error.code));
    if (proxy_auth_error)
        return make_error(ErrorCode::ProxyAuthRequired,
                          "代理要求认证：" + to_std_string(error.localizedDescription),
                          "http", false, static_cast<int>(error.code));
    return make_error(ErrorCode::Network,
                      to_std_string(error.localizedDescription), "http", true,
                      static_cast<int>(error.code));
}

NSMutableDictionary *proxy_dictionary_for(const http_detail::ProxyRoute &route)
{
    // 同时填 HTTP/HTTPS 两组键：一次请求的重定向可能改变 scheme，不能让另一组键
    // 回落到系统代理而绕过本次显式代理。
    NSMutableDictionary *dictionary = [NSMutableDictionary dictionary];
    NSString *host = to_ns_string(route.host);
    NSNumber *port = @(route.port);
    dictionary[(__bridge NSString *)kCFNetworkProxiesHTTPEnable] = @YES;
    dictionary[(__bridge NSString *)kCFNetworkProxiesHTTPProxy] = host;
    dictionary[(__bridge NSString *)kCFNetworkProxiesHTTPPort] = port;
    dictionary[(__bridge NSString *)kCFNetworkProxiesHTTPSEnable] = @YES;
    dictionary[(__bridge NSString *)kCFNetworkProxiesHTTPSProxy] = host;
    dictionary[(__bridge NSString *)kCFNetworkProxiesHTTPSPort] = port;
    return dictionary;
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

            auto route_result = http_detail::resolve_proxy_route(request.proxy, request.url);
            if (!route_result)
                return route_result.error();
            const http_detail::ProxyRoute route = route_result.take();
            const bool https_target = is_https_url(request.url);

            NSURLSessionConfiguration *configuration =
                [NSURLSessionConfiguration ephemeralSessionConfiguration];
            if (route.kind == http_detail::ProxyKind::Explicit)
                configuration.connectionProxyDictionary = proxy_dictionary_for(route);

            RelayupSessionDelegate *delegate = [[RelayupSessionDelegate alloc] init];
            delegate.spki_pins = [NSArray array];
            if (!request.spki_pins.empty()) {
                NSMutableArray<NSString *> *pins =
                    [NSMutableArray arrayWithCapacity:request.spki_pins.size()];
                for (const auto &pin : request.spki_pins)
                    [pins addObject:to_ns_string(pin)];
                delegate.spki_pins = pins;
            }
            delegate.proxy_username = to_ns_string(route.username);
            delegate.proxy_password = to_ns_string(route.password);
            delegate.pin_error_code = static_cast<int>(ErrorCode::PinMismatch);
            delegate.pin_error_message = @"SPKI pin 不匹配";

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

            NSURLSession *session =
                [NSURLSession sessionWithConfiguration:configuration
                                              delegate:delegate
                                         delegateQueue:nil];
            NSURLSessionDownloadTask *task = [session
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
                    [session finishTasksAndInvalidate];
                    return make_error(ErrorCode::Cancelled, "已取消", "http");
                }
            }
            [session finishTasksAndInvalidate];

            // 代理认证失败优先于 NSURLErrorCancelled；pin 失败优先于取消。
            // 先处理网络/证书错误：握手未完成时不能把“没拿到证书”误报成 pin 不匹配。
            if (delegate.proxy_auth_required)
                return make_error(ErrorCode::ProxyAuthRequired,
                                  "代理要求认证（未配置凭据）", "http");
            if (delegate.pin_failed)
                return make_error(static_cast<ErrorCode>(delegate.pin_error_code),
                                  to_std_string(delegate.pin_error_message), "http", false);
            if (ns_error)
                return map_ns_error(
                    ns_error,
                    route.kind != http_detail::ProxyKind::Direct);
            if (body_too_large)
                return make_error(ErrorCode::InvalidManifest, "响应体超过上限", "http");
            if (!write_error.empty())
                return make_error(ErrorCode::PermissionDenied,
                                  "写入下载文件失败：" + write_error, "http", false,
                                  write_errno);
            if (!http_response)
                return make_error(ErrorCode::Network, "没有收到 HTTP 响应", "http", true);

            const bool final_https =
                http_response.URL != nil &&
                is_https_url(to_std_string(http_response.URL.absoluteString));
            if ((https_target || final_https) && delegate.spki_pins.count > 0 &&
                !delegate.pin_checked)
                return make_error(ErrorCode::PinMismatch,
                                  "未获得服务器证书，无法校验 SPKI pin", "http");
            if (http_response.statusCode == 407)
                return make_error(ErrorCode::ProxyAuthRequired,
                                  "代理要求认证（HTTP 407）", "http", false);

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
