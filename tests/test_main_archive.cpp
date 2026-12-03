// 归档与增量域测试入口：ZIP/tar 受控解包、归档安全边界、文件级与 RLDP2
// 二进制增量、多基线、Unicode 路径、流式补丁。
#include "test_support.h"

int main()
{
    using namespace relayup_tests;
    return run_test_suite("archive", [] {
        test_archive_extraction();
        test_archive_preserves_executable_bit();
        test_archive_security();
        test_manager_archive_journal();
        test_delta_update();
        test_delta_unicode_paths();
        test_binary_delta_patch();
        test_delta_streaming();
        test_multi_baseline_delta();
    });
}
