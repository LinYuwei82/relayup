#include "transaction.h"

#include "relayup/helper_protocol.h"
#include "relayup/isolation.h"
#include "relayup/random.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <cctype>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace relayup {
namespace {

bool terminal(std::string_view state)
{
    return state == "committed" || state == "rolled_back";
}

std::string safe_product(std::string_view product)
{
    std::string output;
    for (const unsigned char c : product) {
        output.push_back(std::isalnum(c) || c == '-' || c == '_' ? static_cast<char>(c) : '-');
    }
    if (output.empty())
        output = "product";
    if (output.size() > 48)
        output.resize(48);
    return output + "-" + sha256_hex(product).substr(0, 8);
}

std::string transaction_prefix(std::string_view product)
{
    return ".relayup-" + safe_product(product) + "-";
}

Result<void> check_safe_relative(const std::filesystem::path &relative)
{
    if (relative.empty() || relative.is_absolute() || relative.has_root_name() ||
        relative.lexically_normal() != relative)
        return make_error(ErrorCode::InvalidState, "启动文件必须是安全相对路径", "apply");
    for (const auto &part : relative) {
        if (part == ".." || part == ".")
            return make_error(ErrorCode::InvalidState, "启动文件路径包含逃逸组件", "apply");
    }
    return {};
}

Result<void> mirror_journal(detail::InstallTransaction &transaction)
{
    auto written = write_journal(transaction.journal, transaction.journal_path);
    if (!written)
        return written.error();
    if (transaction.handoff_path.lexically_normal() != transaction.journal_path.lexically_normal())
        return write_journal(transaction.journal, transaction.handoff_path);
    return {};
}

} // namespace

namespace detail {

Result<void> reject_symlinks(const std::filesystem::path &root,
                             const std::filesystem::path &relative)
{
    std::error_code ec;
    auto is_link = [&](const std::filesystem::path &path) {
#ifdef _WIN32
        const DWORD attributes = GetFileAttributesW(path.wstring().c_str());
        return attributes != INVALID_FILE_ATTRIBUTES &&
               (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
        ec.clear();
        return std::filesystem::is_symlink(path, ec);
#endif
    };
    std::filesystem::path current = root;
    if (is_link(current))
        return make_error(ErrorCode::PermissionDenied, "安装根不得是链接/reparse point：" +
                              root.string(), "apply");
    for (const auto &part : relative) {
        current /= part;
        if (is_link(current))
            return make_error(ErrorCode::PermissionDenied,
                              "安装路径不得包含链接/reparse point：" + current.string(), "apply");
        ec.clear();
        if (!std::filesystem::exists(current, ec))
            break;
    }
    return {};
}

} // namespace detail

std::filesystem::path transaction_root_for(const ApplyPolicy &policy, std::string_view update_id)
{
    if (policy.transaction_root)
        return *policy.transaction_root;
    return policy.install_root.parent_path() /
           (transaction_prefix(policy.product) + std::string(update_id));
}

Result<void> validate_apply_policy(const ApplyPolicy &policy)
{
    if (policy.product.empty() || policy.install_root.empty() || !policy.install_root.is_absolute())
        return make_error(ErrorCode::InvalidState, "策略必须包含 product 和绝对 install_root", "apply");
    if (policy.install_root == policy.install_root.root_path())
        return make_error(ErrorCode::InvalidState, "拒绝把根目录作为安装根", "apply");
    if (!policy.work_root.empty() && !policy.work_root.is_absolute())
        return make_error(ErrorCode::InvalidState, "work_root 必须是绝对路径", "apply");
    if (!policy.staging_root.empty() && !policy.staging_root.is_absolute())
        return make_error(ErrorCode::InvalidState, "staging_root 必须是绝对路径", "apply");
    if (!policy.payload_path.empty() && !policy.payload_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload_path 必须是绝对路径", "apply");
    auto safe = check_safe_relative(std::filesystem::path(policy.relaunch_exe));
    if (!safe)
        return safe.error();
    auto links = detail::reject_symlinks(policy.install_root,
                                         std::filesystem::path(policy.relaunch_exe));
    if (!links)
        return links.error();
    std::error_code ec;
    const auto parent = policy.install_root.parent_path();
    if (!std::filesystem::is_directory(parent, ec))
        return make_error(ErrorCode::NotFound, "安装根父目录不存在：" + parent.string(), "apply");
    if (!is_directory_writable(parent))
        return make_error(ErrorCode::PermissionDenied, "安装根父目录不可写：" + parent.string(),
                          "apply");
    if (policy.enforce_helper_boundary) {
        auto trusted_parent = validate_helper_directory(parent, policy.service_account_sid);
        if (!trusted_parent)
            return trusted_parent.error();
        if (!policy.work_root.empty()) {
            std::filesystem::path probe = policy.work_root;
            while (!std::filesystem::exists(probe, ec) && probe != probe.root_path())
                probe = probe.parent_path();
            auto trusted_work = validate_helper_directory(probe, policy.service_account_sid);
            if (!trusted_work)
                return trusted_work.error();
        }
    }
    if (policy.transaction_root &&
        (!policy.transaction_root->is_absolute() ||
         policy.transaction_root->parent_path().lexically_normal() != parent.lexically_normal()))
        return make_error(ErrorCode::InvalidState, "事务目录必须位于安装根旁", "apply");
    if (policy.max_payload_bytes == 0 || policy.max_payload_files == 0)
        return make_error(ErrorCode::InvalidState, "payload 资源上限必须大于零", "apply");
    return {};
}

namespace detail {

Result<InstallTransaction> open_transaction(Journal journal,
                                            const std::filesystem::path &handoff_path,
                                            const ApplyPolicy &policy)
{
    auto valid = validate_apply_policy(policy);
    if (!valid)
        return valid.error();
    if (journal.product != policy.product)
        return make_error(ErrorCode::InvalidJournal, "更新 product 与可信策略不一致", "apply");
    InstallTransaction transaction;
    transaction.policy = policy;
    transaction.handoff_path = handoff_path;
    transaction.root = transaction_root_for(policy, journal.update_id);
    transaction.new_path = transaction.root / "new";
    transaction.old_path = transaction.root / "old";
    transaction.rejected_path = transaction.root / "rejected";
    transaction.journal_path = transaction.root / "journal" / "journal.json";
    std::error_code ec;
    auto root_links = reject_symlinks(transaction.root);
    if (!root_links)
        return make_error(ErrorCode::PermissionDenied, "事务根不得是链接/reparse point", "recover");
    std::filesystem::create_directories(transaction.root, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建事务目录失败：" + ec.message(), "recover");
#ifndef _WIN32
    (void)::chmod(transaction.root.c_str(), 0700);
#endif
    if (policy.enforce_helper_boundary) {
        auto trusted_root = validate_helper_directory(transaction.root, policy.service_account_sid);
        if (!trusted_root)
            return trusted_root.error();
    }
    if (auto existing = read_journal(transaction.journal_path); existing.ok()) {
        if (existing.value().update_id != journal.update_id ||
            existing.value().product != journal.product)
            return make_error(ErrorCode::InvalidJournal, "事务目录属于另一更新", "recover");
        // rolled_back 是上一次尝试的终态。新的交接 journal（prepared、revision 0）
        // 代表用户的再次尝试，不能被旧终态覆盖，否则同一更新在失败后重试会被静默当作已完成。
        const bool retry_after_rollback =
            existing.value().state == "rolled_back" && !terminal(journal.state);
        if (!retry_after_rollback && existing.value().revision > journal.revision)
            journal = existing.take();
    }
    transaction.journal = std::move(journal);
    if (transaction.journal.health_nonce.empty() && !terminal(transaction.journal.state))
        transaction.journal.health_nonce = random_hex(16);
    if (!terminal(transaction.journal.state)) {
        ++transaction.journal.recovery_count;
        ++transaction.journal.revision;
    }
    auto mirrored = mirror_journal(transaction);
    if (!mirrored)
        return mirrored.error();
    return transaction;
}

Result<void> save_transaction(InstallTransaction &transaction, std::string_view state)
{
    transaction.journal.state = std::string(state);
    ++transaction.journal.revision;
    return mirror_journal(transaction);
}

} // namespace detail

Result<void> recover_pending_transactions(const ApplyPolicy &policy)
{
    auto valid = validate_apply_policy(policy);
    if (!valid)
        return valid.error();
    const std::string prefix = transaction_prefix(policy.product);
    std::error_code ec;
    std::vector<std::filesystem::path> pending;
    for (std::filesystem::directory_iterator it(policy.install_root.parent_path(), ec), end;
         !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (name.starts_with(prefix) && std::filesystem::is_directory(it->path(), ec))
            pending.push_back(it->path());
    }
    if (ec)
        return make_error(ErrorCode::Internal, "扫描 pending 事务失败：" + ec.message(), "recover");
    std::sort(pending.begin(), pending.end());
    bool failed = false;
    std::size_t failed_count = 0;
    Error first_error;
    for (const auto &root : pending) {
        const auto path = root / "journal" / "journal.json";
        auto journal = read_journal(path);
        if (!journal) {
            if (!failed)
                first_error = journal.error();
            failed = true;
            ++failed_count;
            continue;
        }
        if (terminal(journal.value().state))
            continue;
        auto applied = apply_journal(journal.take(), path, policy);
        if (!applied) {
            if (!failed)
                first_error = applied.error();
            failed = true;
            ++failed_count;
        }
    }
    if (failed) {
        first_error.message += "（共 " + std::to_string(failed_count) +
                               " 个 pending 事务恢复失败，已继续处理其余事务）";
        return first_error;
    }
    return {};
}

} // namespace relayup
