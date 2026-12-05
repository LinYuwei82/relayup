#include "transaction.h"

#include "relayup/helper_protocol.h"
#include "relayup/isolation.h"
#include "relayup/path_utf8.h"
#include "relayup/random.h"
#include "relayup/sha256.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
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

// 取路径所在卷的标识：沿最近存在的祖先打开句柄比较卷号。无法确定时返回
// nullopt，调用方按「不同卷」fail closed（同卷 rename 是事务交换的前提）。
std::optional<std::uint64_t> volume_id(const std::filesystem::path &path)
{
    std::error_code ec;
    auto current = path;
    while (!std::filesystem::exists(current, ec) && current != current.root_path())
        current = current.parent_path();
#ifdef _WIN32
    HANDLE handle = CreateFileW(current.wstring().c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        return std::nullopt;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool queried = GetFileInformationByHandle(handle, &info) != FALSE;
    CloseHandle(handle);
    if (!queried || info.dwVolumeSerialNumber == 0)
        return std::nullopt;
    return static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
#else
    struct stat st{};
    if (::stat(current.c_str(), &st) != 0)
        return std::nullopt;
    return static_cast<std::uint64_t>(st.st_dev);
#endif
}

bool same_volume(const std::filesystem::path &a, const std::filesystem::path &b)
{
    const auto left = volume_id(a);
    const auto right = volume_id(b);
    return left && right && *left == *right;
}

Result<void> check_safe_relative(const std::filesystem::path &relative)
{
    // has_root_directory 是 Windows 侧的洞：MSVC 把无盘符的 \example 判成"相对当前盘"而不是
    // 绝对（is_absolute 为假），只看 is_absolute 会让根相对形蒙混过启动文件校验。POSIX 上
    // has_root_directory 蕴含 is_absolute，加这条不改变既有结论。
    if (relative.empty() || relative.is_absolute() || relative.has_root_name() ||
        relative.has_root_directory() || relative.lexically_normal() != relative)
        return make_error(ErrorCode::InvalidState, "启动文件必须是安全相对路径", "apply");
    for (const auto &part : relative) {
        if (part == ".." || part == ".")
            return make_error(ErrorCode::InvalidState, "启动文件路径包含逃逸组件", "apply");
    }
    return {};
}

// candidate 是否落在 install_root 之内（同一目录算在内：它同样会被整根改名搬走）。
// 用 lexically_relative 而不是 string().find()：后者把 C:\a 与 C:\ab 判成包含关系。
bool nested_within(const std::filesystem::path &install_root,
                   const std::filesystem::path &candidate)
{
    if (candidate.empty())
        return false;
    const auto relative = candidate.lexically_relative(install_root);
    // 无相对结果＝两者不同根；绝对/带根同理落在安装根之外。
    if (relative.empty() || relative.is_absolute() || relative.has_root_name() ||
        relative.has_root_directory())
        return false;
    const auto first = relative.begin();
    // 同目录的相对结果是 "."；以 ".." 开头才是走出去。
    return first == relative.end() || *first != "..";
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
    const std::filesystem::path name = transaction_prefix(policy.product) + std::string(update_id);
    // work_root 与安装根同卷时优先放 work_root：那里是更新器/helper 已可写的工作区，
    // 避免在只读的父目录里建事务目录。rename 必须同卷，跨卷时回退到安装根旁。
    if (!policy.work_root.empty() && same_volume(policy.work_root, policy.install_root))
        return policy.work_root / name;
    return policy.install_root.parent_path() / name;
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
    // 安装根之内的工作区/暂存区会被整根改名搬走：交接 journal 与防降级状态随旧根一起
    // 进 old/，表现为"更新成功但状态找不到"。反向（安装根在 work_root 内）是宿主自愿
    // 的目录选择，危险方向只有这一支，故不判。
    if (nested_within(policy.install_root, policy.work_root))
        return make_error(ErrorCode::InvalidState,
                          "work_root 不得位于 install_root 之内：" +
                              path_to_utf8(policy.work_root) + " 在 " +
                              path_to_utf8(policy.install_root) + " 之内",
                          "apply");
    if (nested_within(policy.install_root, policy.staging_root))
        return make_error(ErrorCode::InvalidState,
                          "staging_root 不得位于 install_root 之内：" +
                              path_to_utf8(policy.staging_root) + " 在 " +
                              path_to_utf8(policy.install_root) + " 之内",
                          "apply");
    if (!policy.payload_path.empty() && !policy.payload_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload_path 必须是绝对路径", "apply");
    auto safe = check_safe_relative(std::filesystem::path(policy.relaunch_exe));
    if (!safe)
        return safe.error();
    auto links = detail::reject_symlinks(policy.install_root,
                                         std::filesystem::path(policy.relaunch_exe));
    if (!links)
        return links.error();
    // 保留清单走 journal 侧同一份平台中立形状判定（不用 relaunch_exe 的原生 path 校验：
    // 绝对形在两个平台上的原生结论不同，见 is_safe_preserved_relative）。错误只报下标不回显
    // 原文：条目是宿主可控串，含换行的值会污染 relayup.log（与更新器清单 version 同规则）。
    for (std::size_t i = 0; i < policy.preserved_paths.size(); ++i) {
        const auto relative = path_from_utf8(policy.preserved_paths[i]);
        if (!is_safe_preserved_relative(policy.preserved_paths[i]))
            return make_error(ErrorCode::InvalidState,
                              "保留清单第 " + std::to_string(i) +
                                  " 项必须是安装根内的安全相对路径",
                              "apply");
        if (!detail::reject_symlinks(policy.install_root, relative))
            return make_error(ErrorCode::InvalidState,
                              "保留清单第 " + std::to_string(i) +
                                  " 项包含链接/reparse point，搬运会穿链接",
                              "apply");
    }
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
    if (policy.transaction_root && (!policy.transaction_root->is_absolute() ||
                                    !same_volume(*policy.transaction_root, policy.install_root)))
        return make_error(ErrorCode::InvalidState, "事务目录必须与安装根同卷", "apply");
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
    // journal 的保留清单只是自述：授权面在可信策略里，越权条目一律判红。
    // 错误只报下标不回显原文（条目是宿主可控串，换行会污染日志）。
    auto authorized = [&policy](const Journal &self) -> Result<void> {
        const auto ceiling = normalize_preserved(policy.preserved_paths);
        for (std::size_t i = 0; i < self.preserved_paths.size(); ++i) {
            if (std::find(ceiling.begin(), ceiling.end(), self.preserved_paths[i]) == ceiling.end())
                return make_error(ErrorCode::InvalidJournal,
                                  "journal 保留清单第 " + std::to_string(i) +
                                      " 项超出可信策略授权",
                                  "apply");
        }
        return {};
    };
    if (auto allowed = authorized(journal); !allowed)
        return allowed.error();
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
    // 事务目录内已落盘的 journal 可能出自授权更宽的策略：接手前按当前策略再核一遍。
    if (auto allowed = authorized(journal); !allowed)
        return allowed.error();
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

namespace {

// 恢复扫描的可见性：扫描落空曾经表现为"恢复成功但状态没推进"，所以计数必须
// 无条件成行。stderr 是保证通道，work_root 下的 relayup.log 尽力追加（父目录
// 不存在时放弃，恢复扫描不该顺手创建目录）。
void report_recover_scan(const ApplyPolicy &policy, const std::string &line)
{
    std::cerr << "[relayup] " << line << '\n';
    if (policy.work_root.empty())
        return;
    std::ofstream output(policy.work_root / "relayup.log", std::ios::app);
    if (output)
        output << line << '\n';
}

std::string join_scan_roots(const std::vector<std::filesystem::path> &roots)
{
    std::string text;
    for (const auto &root : roots) {
        if (!text.empty())
            text += ", ";
        text += root.string();
    }
    return text;
}

} // namespace

Result<void> recover_pending_transactions(const ApplyPolicy &policy)
{
    auto valid = validate_apply_policy(policy);
    if (!valid)
        return valid.error();
    const std::string prefix = transaction_prefix(policy.product);
    std::error_code ec;
    // 与 transaction_root_for 的放置规则保持一致：同卷 work_root 优先，父目录兜底。
    std::vector<std::filesystem::path> scan_roots{policy.install_root.parent_path()};
    if (!policy.work_root.empty() &&
        policy.work_root.lexically_normal() != scan_roots.front().lexically_normal() &&
        same_volume(policy.work_root, policy.install_root))
        scan_roots.push_back(policy.work_root);
    std::vector<std::filesystem::path> pending;
    for (const auto &scan_root : scan_roots) {
        std::filesystem::directory_iterator it(scan_root, ec);
        const std::filesystem::directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            const std::string name = it->path().filename().string();
            if (name.starts_with(prefix) && std::filesystem::is_directory(it->path(), ec))
                pending.push_back(it->path());
        }
        // work_root 可能尚未创建：不存在视作无 pending，扫描出错才失败。
        std::error_code probe;
        if (ec && scan_root != scan_roots.front() && !std::filesystem::exists(scan_root, probe)) {
            ec.clear();
            continue;
        }
        if (ec)
            return make_error(ErrorCode::Internal,
                              "扫描 pending 事务失败：" + ec.message(), "recover");
    }
    std::sort(pending.begin(), pending.end());
    if (pending.empty()) {
        report_recover_scan(policy, "recover: 前缀 " + prefix + " 在扫描根 [" +
                                        join_scan_roots(scan_roots) +
                                        "] 未发现事务，无需恢复；若事务位于其它目录，说明 work_root 与实际放置不一致");
        return {};
    }
    bool failed = false;
    std::size_t failed_count = 0;
    std::size_t attempted_count = 0;
    std::size_t terminal_count = 0;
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
        if (terminal(journal.value().state)) {
            ++terminal_count;
            continue;
        }
        ++attempted_count;
        auto applied = apply_journal(journal.take(), path, policy);
        if (!applied) {
            if (!failed)
                first_error = applied.error();
            failed = true;
            ++failed_count;
        }
    }
    report_recover_scan(policy, "recover: 扫描根 [" + join_scan_roots(scan_roots) + "] 发现 " +
                                    std::to_string(pending.size()) + " 个事务，继续 " +
                                    std::to_string(attempted_count) + "，已终态跳过 " +
                                    std::to_string(terminal_count) + "，返回错误 " +
                                    std::to_string(failed_count));
    if (failed) {
        first_error.message += "（共 " + std::to_string(failed_count) +
                               " 个 pending 事务恢复失败，已继续处理其余事务）";
        return first_error;
    }
    return {};
}

} // namespace relayup
