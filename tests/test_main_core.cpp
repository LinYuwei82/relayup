// 核心域测试入口：SHA/JSON/journal/锁、状态机、Ed25519、防降级、Release Notes、
// 跳过版本、自动检查、UI 流程、渠道/灰度、协议共享向量、平台/隔离、安全绑定、
// C ABI、自更新验签与 bootstrapper。进程密集的 apply 恢复与网络域在其他二进制。
#include "test_support.h"

int main()
{
    using namespace relayup_tests;
    return run_test_suite("core", [] {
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
        test_manifest_envelope_signature();
        test_downgrade_protection();
        test_revocation_semantics();
        test_release_notes();
        test_skip_version();
        test_auto_check();
        test_update_flow();
        test_installer_protocol();
        test_installer_flow();
        test_helper_protocol();
        test_channel_rollout();
        test_rollout_bucket_vectors();
        test_tree_hash_vectors();
        test_protocol_vectors();
        test_platform_filter();
        test_isolation_boundaries();
        test_journal_manifest_binding();
        test_key_rotation();
        test_ffi();
        test_ffi_skip_and_notes();
        test_ffi_missing_manifest();
        test_platform_signature();
        test_apply_platform_signature_rollback();
        test_self_update_ed25519();
        test_self_update_version_shape();
        test_bootstrap_fallback_apply();
        test_bootstrap_recovers_after_backup();
        test_bootstrap_terminates_hanging_worker();
        test_bootstrap_recovers_stale_locks();
        test_manager_handoff_policy();
    });
}
