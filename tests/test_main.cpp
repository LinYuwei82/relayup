#include "test_support.h"

#include <exception>
#include <iostream>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

int main()
{
    using namespace relayup_tests;
#if !defined(_WIN32)
    // 特权目录/配置校验要求禁止组写入；固定 umask，避免 umask 002 的环境
    // 让临时目录与文件默认带组写权限。
    ::umask(022);
#endif
    try {
        test_sha256();
        test_json();
        test_journal();
        test_version_compare();
        test_lock();
        test_apply_commit();
        test_apply_rollback();
        test_manager_state_machine();
        test_missing_manifest();
        test_ed25519();
        test_ed25519_signing();
        test_manifest_detached_signature();
        test_downgrade_protection();
        test_revocation_semantics();
        test_release_notes();
        test_skip_version();
        test_auto_check();
        test_update_flow();
        test_installer_protocol();
        test_installer_flow();
        test_helper_protocol();
        test_archive_extraction();
        test_archive_preserves_executable_bit();
        test_archive_security();
        test_manager_archive_journal();
        test_http_provider();
        test_http_delta_support();
        test_multi_cdn();
        test_proxy_config();
        test_spki_pinning();
        test_channel_rollout();
        test_rollout_bucket_vectors();
        test_tree_hash_vectors();
        test_protocol_vectors();
        test_delta_update();
        test_delta_unicode_paths();
        test_binary_delta_patch();
        test_delta_streaming();
        test_multi_baseline_delta();
        test_platform_filter();
        test_isolation_boundaries();
        test_journal_manifest_binding();
        test_key_rotation();
        test_ffi();
        test_ffi_skip_and_notes();
        test_ffi_missing_manifest();
        test_platform_signature();
        test_apply_platform_signature_rollback();
        test_resume_after_interruption();
        test_self_signed_certificate_rejected();
        test_self_update_ed25519();
        test_apply_install_root_guard();
        test_apply_committed_idempotent();
        test_apply_downgrade_rejected();
        test_recover_continues_after_corrupt_transaction();
        test_apply_crash_recovery();
        test_health_failure_matrix();
        test_health_supervisor_reconnect();
        test_backup_cleanup();
        test_apply_fault_points();
        test_apply_crash_points();
        test_apply_materialize_permissions();
#ifdef _WIN32
        test_apply_cross_volume();
        test_apply_non_ascii_install_root();
        test_apply_locked_install_file();
#endif
        test_bootstrap_fallback_apply();
        test_bootstrap_recovers_after_backup();
        test_bootstrap_terminates_hanging_worker();
        test_bootstrap_recovers_stale_locks();
        test_manager_handoff_policy();
        test_manager_single_file_stage();
#if !defined(_WIN32)
        test_apply_preserves_safe_symlinks();
        test_apply_single_file_commit();
        test_apply_single_file_rollback();
#endif
    } catch (const std::exception &error) {
        std::cerr << "unhandled exception: " << error.what() << "\n";
        return 99;
    } catch (...) {
        std::cerr << "unhandled non-standard exception\n";
        return 98;
    }

    if (failures == 0) {
        std::cout << "all updater tests passed\n";
        return 0;
    }
    std::cerr << failures << " test(s) failed\n";
    return 1;
}
