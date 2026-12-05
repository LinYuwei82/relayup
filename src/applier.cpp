#include "relayup/applier.h"

#include "fault.h"
#include "relayup/health.h"
#include "relayup/platform_signature.h"
#include "relayup/process.h"
#include "relayup/provider.h"
#include "relayup/verifier.h"
#include "transaction.h"

#include <atomic>
#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace relayup {
namespace {

Result<void> verify_manifest_binding(const Journal &journal, const ApplyPolicy &policy)
{
    std::vector<std::string> keys = policy.manifest_public_keys;
    if (!policy.manifest_public_key.empty())
        keys.push_back(policy.manifest_public_key);
    if (keys.empty())
        return make_error(ErrorCode::InvalidJournal, "v2 更新必须提供可信清单公钥", "journal-signature");
    auto keyring = make_ed25519_keyring(keys);
    if (!keyring)
        return make_error(ErrorCode::InvalidJournal, "可信公钥配置非法：" + keyring.error().message,
                          "journal-signature");
    auto verified = keyring.value().verify_with_key_id(
        journal.manifest_key_id, journal.manifest_raw, journal.manifest_signature);
    if (!verified)
        return make_error(ErrorCode::SignatureInvalid,
                          "更新清单验签失败：" + verified.error().message, "journal-signature");
    auto bundle = parse_manifest(journal.manifest_raw);
    if (!bundle)
        return make_error(ErrorCode::InvalidJournal,
                          "签名清单无法解析：" + bundle.error().message, "journal-signature");
    const UpdateInfo &info = bundle.value().info;
    if (!journal.manifest_key_id.empty() && !info.key_id.empty() &&
        journal.manifest_key_id != info.key_id)
        return make_error(ErrorCode::InvalidJournal, "清单 key id 与 journal 不一致",
                          "journal-signature");
    if (info.version != journal.to_version || info.build != journal.to_build)
        return make_error(ErrorCode::InvalidJournal, "更新版本与签名清单不一致", "journal-signature");
    const std::string &expected =
        journal.archive_sha256.empty() ? journal.artifact_sha256 : journal.archive_sha256;
    if (info.artifact.sha256 != expected)
        return make_error(ErrorCode::InvalidJournal, "更新产物哈希与签名清单不一致",
                          "journal-signature");
    return {};
}

SpawnEnvironment health_environment(const detail::InstallTransaction &transaction, bool enabled)
{
    if (!enabled) {
        return {{"RELAYUP_HEALTH_ENDPOINT", ""}, {"RELAYUP_UPDATE_ID", ""},
                {"RELAYUP_HEALTH_NONCE", ""}};
    }
    return {{"RELAYUP_HEALTH_ENDPOINT",
             health_endpoint_for(transaction.journal.update_id, transaction.journal.health_nonce,
                                 transaction.root)},
            {"RELAYUP_UPDATE_ID", transaction.journal.update_id},
            {"RELAYUP_HEALTH_NONCE", transaction.journal.health_nonce}};
}

SpawnCredentials spawn_credentials(const ApplyPolicy &policy)
{
    SpawnCredentials credentials;
    credentials.uid = policy.relaunch_uid;
    credentials.gid = policy.relaunch_gid;
    credentials.windows_token = policy.relaunch_token;
    return credentials;
}

void append_platform_log(const ApplyPolicy &policy, const std::string &line);

// 重启 API 由令牌特权与会话选择，验收要看实际落到了哪条分支。
void append_relaunch_audit(const detail::InstallTransaction &transaction,
                           const SpawnedProcess &spawned)
{
    // §3.6 的 acquisition 行在前：只有 api 行而无这行，等于特权启用分支未被验证。
    if (!spawned.relaunch_privilege_audit.empty())
        append_platform_log(transaction.policy, spawned.relaunch_privilege_audit);
    if (!spawned.relaunch_api.empty())
        append_platform_log(transaction.policy, "relaunch api=" + spawned.relaunch_api);
}

// 失败路径同样要落一行（§3.5）：成功才有 api/privilege 两行，失败时调用方只拿到返回值，
// relayup.log 里没有重启分支的现场，"缺 api 行等于该分支未被验证"就分不清是未选中还是起不来。
void append_relaunch_failure(const detail::InstallTransaction &transaction, const Error &error)
{
    append_platform_log(transaction.policy,
                        "relaunch failed: " + error.stage + ": " + error.message);
}

Result<void> relaunch_old(detail::InstallTransaction &transaction)
{
    const auto exe = detail::transaction_executable(transaction);
    if (!std::filesystem::is_regular_file(exe))
        return make_error(ErrorCode::NotFound, "回滚后旧程序不存在：" + exe.string(), "rollback");
    auto spawned = spawn_detached_ex(exe, transaction.policy.relaunch_args,
                                     transaction.policy.install_root,
                                     spawn_credentials(transaction.policy),
                                     health_environment(transaction, false));
    if (!spawned) {
        append_relaunch_failure(transaction, spawned.error());
        return spawned.error();
    }
    append_relaunch_audit(transaction, spawned.value());
    return {};
}

Result<void> rollback_with_error(detail::InstallTransaction &transaction, Error cause)
{
    // 给显式 failure 的应用一个协作退出窗口；绝不强杀业务进程。
    if (detail::transaction_child_alive(transaction))
        (void)wait_for_exit(transaction.journal.child_pid, std::chrono::milliseconds(500));
    auto rolled = detail::rollback_transaction(transaction);
    if (!rolled) {
        // 回滚自身失败时保留触发回滚的原始错误，否则调用方只能看到回滚的
        // 次生错误（如 "同卷 rename 失败"），真实原因（健康检查失败等）被吞掉。
        auto error = rolled.error();
        error.message += "；回滚前原因：" + cause.stage + ": " + cause.message;
        return error;
    }
    auto restarted = relaunch_old(transaction);
    if (!restarted) {
        auto error = restarted.error();
        error.message += "；回滚前原因：" + cause.stage + ": " + cause.message;
        return error;
    }
    return cause;
}

void append_platform_log(const ApplyPolicy &policy, const std::string &line)
{
    std::clog << line << '\n';
    if (policy.work_root.empty())
        return;
    std::error_code ec;
    std::filesystem::create_directories(policy.work_root, ec);
    std::ofstream output(policy.work_root / "relayup.log", std::ios::app);
    if (!output) {
        // Same shape as the helper's carrier: once this file stops opening, every
        // later apply line disappears with no trace beyond stderr.
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true)) {
            std::clog << "relayup.log is not writable in " << policy.work_root.string()
                      << "; apply log lines are not being persisted\n";
        }
        return;
    }
    output << line << '\n';
}

Result<void> verify_platform(detail::InstallTransaction &transaction)
{
    const ApplyPolicy &policy = transaction.policy;
    PlatformSignatureOptions options;
    options.enabled = policy.require_platform_signature ||
                      policy.require_notarization ||
                      policy.require_signing_identity;
    options.require_notarization = policy.require_notarization;
    options.notarized_cdhashes = policy.notarized_cdhashes;
    options.require_identity_match = policy.require_signing_identity;
    options.allow_untrusted = policy.allow_untrusted_platform_signature;
    if (options.require_identity_match) {
        options.reference = detail::transaction_backup_executable(transaction);
        if (!std::filesystem::is_regular_file(options.reference))
            return make_error(ErrorCode::SignatureInvalid, "旧版本签名参考不存在", "platform-signature");
    }

    const std::string mode = !options.enabled
                                 ? "disabled"
                                 : (options.allow_untrusted ? "log_only" : "strict");
    PlatformSignatureReport report;
    Result<void> verified{};
    if (options.enabled)
        verified = verify_platform_signature(detail::transaction_executable(transaction),
                                             options, &report);

    Journal &journal = transaction.journal;
    journal.platform_signature_mode = mode;
    journal.platform_signature_status = report.status;
    journal.platform_signature_code = report.reason_code;
    journal.platform_signature_reason = report.message;

    if (options.enabled && report.status != "verified") {
        std::string line = "platform-signature mode=" + mode + " status=" + report.status;
        if (!report.reason_code.empty())
            line += " code=" + report.reason_code;
        if (!report.message.empty())
            line += " reason=" + report.message;
        append_platform_log(policy, line);
    }
    return verified;
}

Result<void> wait_health(detail::InstallTransaction &transaction)
{
    detail::HealthWaitOptions options;
    options.update_id = transaction.journal.update_id;
    options.nonce = transaction.journal.health_nonce;
    options.build = transaction.journal.to_build;
    options.child_pid = transaction.journal.child_pid;
    options.child_start_id = transaction.journal.child_start_id;
    options.child_uid = transaction.policy.relaunch_uid;
    options.child_gid = transaction.policy.relaunch_gid;
    options.child_token = transaction.policy.relaunch_token;
    options.transaction_root = transaction.root;
    options.on_ready = [&transaction]() -> Result<void> {
        transaction.journal.health_passed = true;
        return detail::save_transaction(transaction, "health_passed");
    };
    auto report = detail::wait_for_health_report(options, transaction.policy.health_timeout);
    if (!report) {
        // ready 已在 ack 前持久化；ack 丢失不应抹掉已经验证的健康状态。
        if (transaction.journal.health_passed)
            return detail::commit_transaction(transaction);
        return rollback_with_error(transaction, report.error());
    }
    if (!report.value().ready) {
        return rollback_with_error(
            transaction,
            make_error(ErrorCode::Internal,
                       "新程序显式报告更新失败：" + report.value().reason, "health"));
    }
    if (transaction.journal.child_pid == 0) {
        transaction.journal.child_pid = report.value().pid;
        transaction.journal.child_start_id = report.value().start_id;
        auto saved = detail::save_transaction(transaction, "health_passed");
        if (!saved)
            return saved.error();
    }
    return detail::commit_transaction(transaction);
}

Result<void> finish_health(detail::InstallTransaction &transaction)
{
    if (transaction.journal.health_passed || transaction.journal.state == "health_passed")
        return detail::commit_transaction(transaction);
    if (transaction.journal.state == "rollback_pending")
        return rollback_with_error(
            transaction, make_error(ErrorCode::Internal, "继续未完成的回滚", "rollback"));
    if (transaction.journal.state == "health_wait") {
        if (transaction.journal.child_pid != 0 &&
            !detail::transaction_child_alive(transaction)) {
            return rollback_with_error(
                transaction,
                make_error(ErrorCode::Internal, "新程序在健康检查通过前退出", "recover"));
        }
        // supervisor 崩溃后重建同一 endpoint；存活的子进程会重连，不重复启动。
        return wait_health(transaction);
    }

    auto platform = verify_platform(transaction);
    if (!platform)
        return rollback_with_error(transaction, platform.error());
    transaction.journal.child_pid = 0;
    transaction.journal.child_start_id.clear();
    transaction.journal.health_passed = false;
    auto waiting = detail::save_transaction(transaction, "health_wait");
    if (!waiting)
        return waiting.error();

    if (auto failed = detail::fail_point("spawn"); !failed)
        return rollback_with_error(transaction, failed.error());
    detail::crash_point("spawn");
    auto spawned = spawn_detached_ex(detail::transaction_executable(transaction),
                                     transaction.policy.relaunch_args,
                                     transaction.policy.install_root,
                                     spawn_credentials(transaction.policy),
                                     health_environment(transaction, true));
    if (!spawned) {
        append_relaunch_failure(transaction, spawned.error());
        return rollback_with_error(transaction, spawned.error());
    }
    append_relaunch_audit(transaction, spawned.value());
    transaction.journal.child_pid = spawned.value().pid;
    transaction.journal.child_start_id = spawned.value().start_id;
    auto saved = detail::save_transaction(transaction, "health_wait");
    if (!saved)
        return saved.error();
    return wait_health(transaction);
}

} // namespace

Result<void> apply_journal(Journal journal, const std::filesystem::path &journal_path,
                           const ApplyPolicy &policy)
{
    auto identity = validate_journal_identity(journal);
    if (!identity)
        return identity.error();
    auto binding = verify_manifest_binding(journal, policy);
    if (!binding)
        return binding.error();
    // 交接 journal 的初始状态是 prepared；此时先做防降级检查，
    // 避免被重放的历史签名清单把系统级安装降到旧版本。
    if (journal.state == "prepared") {
        auto downgrade = detail::enforce_no_downgrade(journal, policy);
        if (!downgrade)
            return downgrade.error();
    }
    auto opened = detail::open_transaction(std::move(journal), journal_path, policy);
    if (!opened)
        return opened.error();
    auto transaction = opened.take();
    if (transaction.journal.state == "committed")
        return detail::commit_transaction(transaction);
    if (transaction.journal.state == "rolled_back")
        return {};

    auto materialized = detail::materialize_transaction(transaction);
    if (!materialized)
        return materialized.error();
    auto swapped = detail::swap_transaction(transaction);
    if (!swapped) {
        // applying 之后的任何中断都通过同一可重试回滚矩阵收敛。
        if (transaction.journal.state == "applying" ||
            transaction.journal.state == "applied")
            return rollback_with_error(transaction, swapped.error());
        return swapped.error();
    }
    return finish_health(transaction);
}

} // namespace relayup
