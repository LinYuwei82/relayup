// 安装事务与恢复域测试入口：安装根校验、幂等、崩溃恢复、健康握手矩阵、
// 故障注入、备份清理、跨卷/占用/非 ASCII 安装根与单文件模式。
// 大量派生真实子进程，是耗时最长的域，拆分后可与其它域并行。
#include "test_support.h"

int main()
{
    using namespace relayup_tests;
    return run_test_suite("apply", [] {
        test_resume_after_interruption();
        test_self_signed_certificate_rejected();
        test_apply_install_root_guard();
        test_relaunch_exe_utf8();
        test_apply_layout_gate();
        test_apply_preserve_gate();
        test_apply_preserve_carry();
        test_apply_landed_data_probe();
        test_apply_committed_idempotent();
        test_apply_downgrade_rejected();
        test_transaction_root_placement();
        test_recover_continues_after_corrupt_transaction();
        test_apply_crash_recovery();
        test_health_failure_matrix();
        test_health_supervisor_reconnect();
        test_backup_cleanup();
        test_apply_fault_points();
        test_apply_crash_points();
        test_apply_materialize_permissions();
        // 纯判定矩阵跨平台执行，令牌探测与副本 DACL 断言在 Windows 内部再分支。
        test_relaunch_api_selection();
        test_transaction_acl_replay();
#ifdef _WIN32
        test_apply_cross_volume();
        test_apply_non_ascii_install_root();
        test_apply_locked_install_file();
#endif
        test_manager_single_file_stage();
#if !defined(_WIN32)
        test_apply_preserves_safe_symlinks();
        test_apply_single_file_commit();
        test_apply_single_file_rollback();
#endif
    });
}
