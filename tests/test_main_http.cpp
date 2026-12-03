// HTTP 域测试入口：清单解析、多 CDN、续传、TLS/代理策略、SPKI pin、
// 自签证书拒绝。可在 sanitizer 构建下独立定位网络栈问题。
#include "test_support.h"

int main()
{
    using namespace relayup_tests;
    return run_test_suite("http", [] {
        test_http_provider();
        test_http_delta_support();
        test_multi_cdn();
        test_proxy_config();
        test_spki_pinning();
    });
}
