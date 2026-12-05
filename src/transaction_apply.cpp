#include "transaction.h"

#include "fault.h"
#include "fs_links.h"
#include "relayup/path_utf8.h"
#include "relayup/process.h"
#include "relayup/sha256.h"
#include "update_state.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <iostream>
#include <string_view>

#ifdef _WIN32
#include "transaction_acl_internal.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace relayup {
namespace {

Result<void> rename_same_volume(const std::filesystem::path &from,
                                const std::filesystem::path &to)
{
    if (auto failed = detail::fail_point("rename"); !failed)
        return failed.error();
    detail::crash_point("rename");
#ifdef _WIN32
    if (!MoveFileExW(from.wstring().c_str(), to.wstring().c_str(), MOVEFILE_WRITE_THROUGH)) {
        const DWORD error = GetLastError();
        return make_error(ErrorCode::FileLocked,
                          "同卷 rename 失败：" + path_to_utf8(from) + " -> " + path_to_utf8(to), "rename",
                          true, static_cast<int>(error));
    }
#else
    // 对已校验的父目录使用句柄相对 rename，避免检查后路径被替换成符号链接。
    const int from_parent = ::open(from.parent_path().c_str(),
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (from_parent < 0)
        return make_error(ErrorCode::PermissionDenied, "无法安全打开 rename 源目录", "rename",
                          false, errno);
    const int to_parent = ::open(to.parent_path().c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (to_parent < 0) {
        const int error = errno;
        ::close(from_parent);
        return make_error(ErrorCode::PermissionDenied, "无法安全打开 rename 目标目录", "rename",
                          false, error);
    }
    const int result = ::renameat(from_parent, from.filename().c_str(), to_parent,
                                  to.filename().c_str());
    const int error = result == 0 ? 0 : errno;
    if (result == 0) {
        (void)::fsync(from_parent);
        (void)::fsync(to_parent);
    }
    ::close(from_parent);
    ::close(to_parent);
    if (result != 0)
        return make_error(ErrorCode::FileLocked,
                          "同卷 rename 失败：" + path_to_utf8(from) + " -> " + path_to_utf8(to), "rename",
                          true, error);
#endif
    return {};
}

Result<void> flush_file(const std::filesystem::path &path)
{
#ifdef _WIN32
    HANDLE file = CreateFileW(path.wstring().c_str(), GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::Internal, "打开物化文件失败：" + path_to_utf8(path), "materialize");
    const BOOL ok = FlushFileBuffers(file);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!ok)
        return make_error(ErrorCode::Internal, "物化文件 flush 失败", "materialize", false,
                          static_cast<int>(error));
#else
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0)
        return make_error(ErrorCode::Internal, "打开物化文件失败：" + path_to_utf8(path), "materialize",
                          false, errno);
    const int result = ::fsync(fd);
    const int error = result == 0 ? 0 : errno;
    ::close(fd);
    if (result != 0)
        return make_error(ErrorCode::Internal, "物化文件 fsync 失败", "materialize", false, error);
#endif
    return {};
}

Result<void> flush_tree(const std::filesystem::path &root)
{
#ifndef _WIN32
    std::error_code ec;
    const int fd = ::open(root.c_str(), O_RDONLY
#ifdef O_DIRECTORY
                                         | O_DIRECTORY
#endif
    );
    if (fd >= 0) {
        (void)::fsync(fd);
        ::close(fd);
    }
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (it->is_directory(ec)) {
            const int dir = ::open(it->path().c_str(), O_RDONLY
#ifdef O_DIRECTORY
                                                         | O_DIRECTORY
#endif
            );
            if (dir >= 0) {
                (void)::fsync(dir);
                ::close(dir);
            }
        }
    }
#else
    (void)root;
#endif
    return {};
}

Result<std::filesystem::path> source_payload(const detail::InstallTransaction &transaction)
{
    if (!transaction.policy.payload_path.empty())
        return transaction.policy.payload_path;
    if (transaction.policy.staging_root.empty())
        return make_error(ErrorCode::NotFound, "可信策略缺少 payload 路径", "materialize");
    if (transaction.journal.install_mode == "file")
        return transaction.policy.staging_root / path_from_utf8(transaction.journal.payload_file);
    return transaction.policy.staging_root / "payload";
}

Result<std::string> digest_path(const std::filesystem::path &path, bool file)
{
    return file ? sha256_file(path) : sha256_tree(path);
}

// 事务侧可观测行：与恢复扫描的 report_recover_scan 同规则——stderr 为保证通道，
// work_root/relayup.log 尽力追加（父目录不存在就放弃，不为记日志顺手建目录）。
void report_transaction_note(const ApplyPolicy &policy, const std::string &line)
{
    std::cerr << "[relayup] " << line << '\n';
    if (policy.work_root.empty())
        return;
    std::ofstream output(policy.work_root / "relayup.log", std::ios::app);
    if (output)
        output << line << '\n';
}

#ifdef _WIN32
// 落地权审计：缺这行等于该分支未被真机验证过。
// 换入前把安装根的应然访问权显式落到新载体：同卷 rename 保留载体自身的安全描述符、
// 不按新父重算继承（docs/win-transaction-file-acl.md §1 第 4 点），换入之后再改只能靠
// 子进程或逐文件回填。失败一律 fail closed，不把"桌面用户起不来"留给重启 API 的
// ERROR_ACCESS_DENIED。载体子项不逐条定型：它们在 new_path 之后创建，创建时即继承那份显式项。
Result<void> stage_landed_acl(const detail::InstallTransaction &transaction,
                              bool target_is_directory)
{
    auto staged = detail::stage_transaction_dacl(transaction.new_path,
                                                transaction.policy.install_root,
                                                target_is_directory);
    if (!staged) {
        const auto &fault = staged.error();
        // source/users/entries 在失败态无从得知（错误来自读、选、写任一环节），故标 unknown
        // 而不是"没有来源"；真正的原因放在 reason= 里原样带上，客户端与 relayup.log 同读一份。
        report_transaction_note(transaction.policy,
                               "transaction acl staged: source=unknown users=absent entries=0/0"
                               " inherit=0 failed=1 code=" +
                                   std::string(to_string(fault.code)) +
                                   " sys=" + std::to_string(fault.sys_error) +
                                   " reason=" + fault.message);
        return make_error(ErrorCode::PermissionDenied,
                          "无法为事务落地文件定型访问权：" + path_to_utf8(transaction.new_path) +
                              "（原因：" + fault.message + "）",
                          "materialize", false, fault.sys_error);
    }
    report_transaction_note(transaction.policy,
                           "transaction acl staged: " + staged.value().audit);
    return {};
}
#endif

Result<void> copy_payload(const detail::InstallTransaction &transaction,
                          const std::filesystem::path &source)
{
    std::error_code ec;
    const bool file = transaction.journal.install_mode == "file";
    if (file) {
        if (!std::filesystem::is_regular_file(source, ec) ||
            std::filesystem::is_symlink(source, ec))
            return make_error(ErrorCode::NotFound, "单文件 payload 不是普通文件", "materialize");
        std::filesystem::copy_file(source, transaction.new_path,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec)
            return make_error(ErrorCode::Internal, "复制 payload 失败：" + ec.message(),
                              "materialize", false, ec.value());
#ifdef _WIN32
        // overwrite_existing 复用已存在的 new 载体时保留其原 DACL，故必须在复制之后定型。
        if (auto staged = stage_landed_acl(transaction, false); !staged)
            return staged;
#endif
#ifndef _WIN32
        (void)::chmod(transaction.new_path.c_str(), 0755);
#endif
        return flush_file(transaction.new_path);
    }

    if (!std::filesystem::is_directory(source, ec) || std::filesystem::is_symlink(source, ec))
        return make_error(ErrorCode::NotFound, "目录 payload 不存在或是链接", "materialize");
    std::filesystem::create_directories(transaction.new_path, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建事务 new 目录失败", "materialize");
#ifdef _WIN32
    if (auto staged = stage_landed_acl(transaction, true); !staged)
        return staged;
#endif
#ifndef _WIN32
    // new 最终会成为安装根。显式模式避免继承更新进程的 umask：root helper
    // 常带 UMask=0077，0700 的安装根会让降权应用无法进入。
    (void)::chmod(transaction.new_path.c_str(), 0755);
#endif
    std::uint64_t files = 0;
    std::uint64_t bytes = 0;
    for (std::filesystem::recursive_directory_iterator it(source, ec), end; !ec && it != end;
         it.increment(ec)) {
        const bool is_link = it->is_symlink(ec);
        std::filesystem::path relative =
            is_link ? it->path().lexically_relative(source)
                    : std::filesystem::relative(it->path(), source, ec);
        if (relative.empty() || (!is_link && ec))
            return make_error(ErrorCode::Internal, "计算 payload 相对路径失败", "materialize");
        const auto target = transaction.new_path / relative;
        if (is_link) {
            if (++files > transaction.policy.max_payload_files)
                return make_error(ErrorCode::InvalidJournal, "payload 条目数超过可信上限",
                                  "materialize");
            auto copied = detail::copy_symlink(it->path(), target, relative, "materialize");
            if (!copied)
                return copied.error();
            continue;
        }
        if (it->is_directory(ec)) {
            std::filesystem::create_directories(target, ec);
            if (ec)
                return make_error(ErrorCode::PermissionDenied, "创建 payload 子目录失败",
                                  "materialize", false, ec.value());
#ifndef _WIN32
            (void)::chmod(target.c_str(), 0755);
#endif
            continue;
        }
        if (!it->is_regular_file(ec))
            return make_error(ErrorCode::InvalidJournal, "payload 含特殊文件", "materialize");
        if (++files > transaction.policy.max_payload_files)
            return make_error(ErrorCode::InvalidJournal, "payload 文件数超过可信上限", "materialize");
        const auto size = static_cast<std::uint64_t>(it->file_size(ec));
        if (ec || size > transaction.policy.max_payload_bytes - bytes)
            return make_error(ErrorCode::DiskFull, "payload 字节数超过可信上限", "materialize");
        bytes += size;
        std::filesystem::create_directories(target.parent_path(), ec);
        std::filesystem::copy_file(it->path(), target,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec)
            return make_error(ErrorCode::Internal, "流式物化文件失败：" + ec.message(),
                              "materialize", false, ec.value());
#ifndef _WIN32
        // copy_file 生成的权限受更新进程 umask 影响；显式保留可执行位，
        // 避免 root helper（UMask=0077）产出的应用无法被降权进程执行。
        struct stat source_status {};
        const mode_t target_mode =
            (::stat(it->path().c_str(), &source_status) == 0 &&
             (source_status.st_mode & 0111) != 0) ? 0755 : 0644;
        if (::chmod(target.c_str(), target_mode) != 0)
            return make_error(ErrorCode::PermissionDenied,
                              "设置安装文件权限失败：" + path_to_utf8(target), "materialize", false,
                              errno);
#endif
        auto flushed = flush_file(target);
        if (!flushed)
            return flushed.error();
        detail::crash_point("copy");
    }
    if (ec)
        return make_error(ErrorCode::Internal, "遍历 payload 失败：" + ec.message(), "materialize");
    return flush_tree(transaction.new_path);
}

bool entity_exists(const std::filesystem::path &path)
{
    std::error_code ec;
    return std::filesystem::exists(path, ec) && !ec;
}

// 删除失败过去完全静默：备份删不干净就长期堆积，且无人知晓。这里只补可观测——
// 清理失败不改变任何返回码语义，事务成败不由它决定。
void remove_entity(const std::filesystem::path &path, const ApplyPolicy &policy)
{
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    if (!ec)
        return;
    report_transaction_note(policy, "entity remove failed: path=" + path_to_utf8(path) +
                                        " sys=" + std::to_string(ec.value()) +
                                        " reason=" + ec.message());
}

Result<void> rollback_tree(detail::InstallTransaction &transaction)
{
    const auto &install = transaction.policy.install_root;
    // 旧目录尚未备份、new 仍在事务内，说明换入尚未开始；当前 install 就是旧版。
    if (!entity_exists(transaction.old_path) && entity_exists(transaction.new_path))
        return {};
    if (entity_exists(install)) {
        if (entity_exists(transaction.rejected_path))
            remove_entity(transaction.rejected_path, transaction.policy);
        auto rejected = rename_same_volume(install, transaction.rejected_path);
        if (!rejected)
            return rejected.error();
    }
    if (entity_exists(transaction.old_path) && !entity_exists(install)) {
        auto restored = rename_same_volume(transaction.old_path, install);
        if (!restored)
            return restored.error();
    }
    return {};
}

Result<void> rollback_file(detail::InstallTransaction &transaction)
{
    const auto target = transaction.policy.install_root /
                        path_from_utf8(transaction.policy.relaunch_exe);
    if (!entity_exists(transaction.old_path) && entity_exists(transaction.new_path))
        return {};
    if (entity_exists(target)) {
        if (entity_exists(transaction.rejected_path))
            remove_entity(transaction.rejected_path, transaction.policy);
        auto rejected = rename_same_volume(target, transaction.rejected_path);
        if (!rejected)
            return rejected.error();
    }
    if (entity_exists(transaction.old_path) && !entity_exists(target)) {
        auto restored = rename_same_volume(transaction.old_path, target);
        if (!restored)
            return restored.error();
    }
    return {};
}

} // namespace

namespace detail {

Result<void> materialize_transaction(InstallTransaction &transaction)
{
    if (transaction.journal.state != "prepared" && transaction.journal.state != "materializing")
        return {};
    auto source = source_payload(transaction);
    if (!source)
        return source.error();
    auto saved = save_transaction(transaction, "materializing");
    if (!saved)
        return saved.error();
    remove_entity(transaction.new_path, transaction.policy);
    if (auto failed = fail_point("copy"); !failed)
        return failed.error();
    crash_point("copy");
    auto copied = copy_payload(transaction, source.value());
    if (!copied)
        return copied.error();
    auto digest = digest_path(transaction.new_path, transaction.journal.install_mode == "file");
    if (!digest)
        return digest.error();
    if (digest.value() != transaction.journal.artifact_sha256)
        return make_error(ErrorCode::HashMismatch, "安装卷内 payload 副本哈希不匹配", "materialize");
    return save_transaction(transaction, "ready");
}

// 换入前数一遍安装根内的"疑似宿主数据"。只记不搬：命中不等于保留义务，
// 真正的保留由宿主登记 preserved_paths 决定；本行治的是"静默丢"这一半。
constexpr std::size_t kDataProbeCap = 5000;

void report_landed_tree_data(const detail::InstallTransaction &transaction)
{
    static constexpr std::array<std::string_view, 6> suffixes{
        ".db", ".sqlite", ".sqlite-wal", ".ini", ".conf", ".json"};
    std::error_code ec;
    std::filesystem::recursive_directory_iterator cursor(
        transaction.policy.install_root, std::filesystem::directory_options::skip_permission_denied,
        ec);
    if (ec) {
        report_transaction_note(transaction.policy,
                                "landed tree data probe: files=0 unreadable=1");
        return;
    }
    std::size_t hits = 0;
    bool capped = false;
    const std::filesystem::recursive_directory_iterator end;
    for (; cursor != end; cursor.increment(ec)) {
        if (ec)
            break;
        std::error_code fec;
        if (!cursor->is_regular_file(fec) || fec)
            continue;
        std::string name = path_to_utf8(cursor->path().filename());
        for (auto &ch : name)
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        for (const auto &suffix : suffixes) {
            if (name.size() >= suffix.size() &&
                name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0) {
                ++hits;
                break;
            }
        }
        if (hits >= kDataProbeCap) {
            capped = true;
            break;
        }
    }
    report_transaction_note(transaction.policy, "landed tree data probe: files=" +
                                                    std::to_string(hits) +
                                                    (capped ? " capped=1" : " capped=0"));
}

// 保留清单搬运（设计 §3.6）：在旧根已挪成 old/、新树尚未换入的窗口里执行。
// 两段式让每个崩溃点都能判位：
//   第一段 copy：old/<rel> -> new/<rel>.relayup-preserved，成功即记入 preserved_carried 并落盘；
//   第二段 rename：把暂名就位为 new/<rel>（先摘掉同名项，包内同名条目按保留语义让位）。
// old 侧原件绝不在这里删——回滚就是把 old/ 整体改回安装根，原件必须原样在位，
// 删除动作排在 journal 进入 committed 之后（见 drop_preserved_sources）。
// 保留项不存在不判红：宿主首装或该数据尚未生成，只记一行可观测。
// 但"已 carried 而两个载体都不在"不可信：从 old 侧重搬；old 侧也丢了才判红，
// 否则装上去的就是包内容，等于把没保住伪装成保住了。
Result<void> carry_preserved(detail::InstallTransaction &transaction)
{
    if (transaction.journal.preserved_paths.empty())
        return {};
    bool advanced = false;
    std::error_code ec;
    for (const auto &relative : transaction.journal.preserved_paths) {
        const auto rel = path_from_utf8(relative);
        const auto source = transaction.old_path / rel;
        const auto landing = transaction.new_path / rel;
        const auto scratch = path_with_suffix(landing, ".relayup-preserved");
        const auto &carried = transaction.journal.preserved_carried;
        const bool done = std::find(carried.begin(), carried.end(), relative) != carried.end();
        // carried 只是进度，不是既成事实：载体丢了就得从 old 侧重搬（设计 §3.6 第 3 条）。
        // 静默跳过会把"承诺保留"变成"换成了包里的内容"，比判红更难发现。
        const bool lost = done && !entity_exists(scratch) && !entity_exists(landing);
        if (lost)
            report_transaction_note(transaction.policy, "preserved re-carry: " + relative);
        if (!done || lost) {
            if (!entity_exists(source)) {
                if (lost)
                    return make_error(ErrorCode::NotFound,
                                      "保留项的载体与原件均已丢失：" + path_to_utf8(rel), "apply");
                report_transaction_note(transaction.policy, "preserved missing: " + relative);
                continue;
            }
            // 暂名是本轮自己写的载体：先清掉再复制，覆盖语义才确定。
            std::filesystem::remove_all(scratch, ec);
            ec.clear();
            std::filesystem::create_directories(scratch.parent_path(), ec);
            if (ec)
                return make_error(ErrorCode::PermissionDenied, "创建保留项目录失败", "apply",
                                  false, ec.value());
            if (std::filesystem::is_directory(source, ec))
                std::filesystem::copy(source, scratch, std::filesystem::copy_options::recursive, ec);
            else
                std::filesystem::copy_file(source, scratch,
                                           std::filesystem::copy_options::overwrite_existing, ec);
            if (ec)
                return make_error(ErrorCode::Internal, "保留项搬运复制失败：" + path_to_utf8(rel),
                                  "apply", false, ec.value());
            if (!done) {
                transaction.journal.preserved_carried.push_back(relative);
                advanced = true;
                // carried 先落盘再进第二段：崩溃后重入才知道该项 copy 已完成。
                // 重搬（lost）时进度记录本就存在，不再写盘，避免同一申请写出重复项。
                if (auto saved = save_transaction(transaction, transaction.journal.state); !saved)
                    return saved.error();
            }
            if (auto failed = detail::fail_point("preserve-copy"); !failed)
                return failed.error();
            detail::crash_point("preserve-copy");
        }
        if (!entity_exists(scratch))
            continue;
        if (entity_exists(landing)) {
            std::filesystem::remove_all(landing, ec);
            if (ec)
                return make_error(ErrorCode::Internal, "保留项让位失败：" + path_to_utf8(rel),
                                  "apply", false, ec.value());
        }
        auto moved = rename_same_volume(scratch, landing);
        if (!moved)
            return moved.error();
    }
    if (advanced) {
        transaction.journal.preserved_carried =
            normalize_preserved(transaction.journal.preserved_carried);
        if (auto saved = save_transaction(transaction, transaction.journal.state); !saved)
            return saved.error();
    }
    return flush_tree(transaction.new_path);
}

// committed 之后才摘除 old 侧原件：keep_backups > 0 时备份树整体保留，
// 不逐条删除的话，被"保留"的数据会在 old/ 里再存一份且永不回收。
void drop_preserved_sources(detail::InstallTransaction &transaction)
{
    std::error_code ec;
    for (const auto &relative : transaction.journal.preserved_carried) {
        const auto source = transaction.old_path / path_from_utf8(relative);
        if (!entity_exists(source))
            continue;
        std::filesystem::remove_all(source, ec);
        if (ec)
            report_transaction_note(transaction.policy,
                                    "preserved source remove failed: " + relative + " sys=" +
                                        std::to_string(ec.value()) + " reason=" + ec.message());
    }
}

Result<void> swap_transaction(InstallTransaction &transaction)
{
    if (transaction.journal.state == "ready") {
        auto saved = save_transaction(transaction, "applying");
        if (!saved)
            return saved.error();
    }
    if (transaction.journal.state != "applying")
        return {};
    auto links = reject_symlinks(transaction.policy.install_root,
                                 path_from_utf8(transaction.policy.relaunch_exe));
    if (!links)
        return links.error();

    if (transaction.journal.install_mode == "tree") {
        const auto &install = transaction.policy.install_root;
        // 放在任何挪动之前：旧根此刻还完整挂在安装路径上。
        report_landed_tree_data(transaction);
        if (entity_exists(transaction.new_path)) {
#ifdef _WIN32
            // 换入前再定型一次：恢复路径可能接手旧版本 materialize 出的载体（未经定型），
            // 落地权不变量必须对每次 swap 成立，而不只对新生成的载体成立。
            // 必须在旧安装根被挪走之前：来源形状只有此刻还在 install_root 上，挪到
            // old/rejected 之后读它只会退化去取父目录（形状不同源，且可能无可重放项）。
            if (auto staged = stage_landed_acl(transaction, true); !staged)
                return staged;
#endif
            if (entity_exists(install)) {
                if (!entity_exists(transaction.old_path)) {
                    auto backed = rename_same_volume(install, transaction.old_path);
                    if (!backed)
                        return backed.error();
                } else {
                    if (entity_exists(transaction.rejected_path))
                        remove_entity(transaction.rejected_path, transaction.policy);
                    auto rejected = rename_same_volume(install, transaction.rejected_path);
                    if (!rejected)
                        return rejected.error();
                }
            }
            // old/ 此刻在位、new/ 尚未成为安装根：保留项只能在这个窗口里搬。
            if (auto carried = carry_preserved(transaction); !carried)
                return carried.error();
            auto installed = rename_same_volume(transaction.new_path, install);
            if (!installed)
                return installed.error();
        } else if (!entity_exists(install)) {
            return make_error(ErrorCode::Internal, "事务实体不完整：install/new 均不存在", "recover");
        }
    } else {
        const auto target = transaction.policy.install_root /
                            path_from_utf8(transaction.policy.relaunch_exe);
        std::error_code ec;
        std::filesystem::create_directories(target.parent_path(), ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied, "创建单文件安装目录失败", "apply");
        if (entity_exists(transaction.new_path)) {
#ifdef _WIN32
            // 同 tree 分支：定型必须在旧载体被挪走之前，来源形状此刻仍在安装根上。
            if (auto staged = stage_landed_acl(transaction, false); !staged)
                return staged;
#endif
            if (entity_exists(target)) {
                if (!entity_exists(transaction.old_path)) {
                    auto backed = rename_same_volume(target, transaction.old_path);
                    if (!backed)
                        return backed.error();
                } else {
                    if (entity_exists(transaction.rejected_path))
                        remove_entity(transaction.rejected_path, transaction.policy);
                    auto rejected = rename_same_volume(target, transaction.rejected_path);
                    if (!rejected)
                        return rejected.error();
                }
            }
            auto installed = rename_same_volume(transaction.new_path, target);
            if (!installed)
                return installed.error();
        } else if (!entity_exists(target)) {
            return make_error(ErrorCode::Internal, "单文件事务实体不完整", "recover");
        }
    }
    return save_transaction(transaction, "applied");
}

bool transaction_child_alive(const InstallTransaction &transaction)
{
    return process_matches(transaction.journal.child_pid, transaction.journal.child_start_id);
}

Result<void> rollback_transaction(InstallTransaction &transaction)
{
    if (transaction.journal.state == "rolled_back")
        return {};
    if (transaction.journal.state != "rollback_pending") {
        auto saved = save_transaction(transaction, "rollback_pending");
        if (!saved)
            return saved.error();
    }
    if (transaction_child_alive(transaction))
        return make_error(ErrorCode::FileLocked,
                          "新程序仍存活；保持 rollback_pending，等待协作退出后恢复", "rollback",
                          true);
    auto restored = transaction.journal.install_mode == "file" ? rollback_file(transaction)
                                                               : rollback_tree(transaction);
    if (!restored)
        return restored.error();
    return save_transaction(transaction, "rolled_back");
}

Result<void> enforce_no_downgrade(const Journal &journal, const ApplyPolicy &policy)
{
    const auto path = applied_build_state_path(policy.work_root);
    if (path.empty())
        return {};
    auto state = read_applied_build_state(path);
    if (!state)
        return state.error();
    if (state.value().build <= 0)
        return {};
    if (!state.value().product.empty() && state.value().product != journal.product)
        return make_error(ErrorCode::InvalidJournal,
                          "已安装 build 状态属于其他产品：" + state.value().product, "apply");
    if (journal.to_build < state.value().build)
        return make_error(ErrorCode::DowngradeRejected,
                          "拒绝降级安装：已提交 build " + std::to_string(state.value().build) +
                              "，目标 build " + std::to_string(journal.to_build),
                          "apply");
    return {};
}

Result<void> commit_transaction(InstallTransaction &transaction)
{
    // 先持久化已提交 build，再写 committed：即使提交落盘失败，重试恢复
    // 也会重新写入，避免出现“安装成功但防降级状态缺失”的窗口。
    AppliedBuildState applied;
    applied.product = transaction.journal.product;
    applied.build = transaction.journal.to_build;
    applied.version = transaction.journal.to_version;
    applied.update_id = transaction.journal.update_id;
    const auto path = applied_build_state_path(transaction.policy.work_root);
    // 恢复旧的已应用事务时不得把状态回退到更低 build。
    if (auto existing = read_applied_build_state(path);
        existing.ok() && existing.value().product == applied.product &&
        existing.value().build > applied.build) {
        applied.build = existing.value().build;
        applied.version = existing.value().version;
        applied.update_id = existing.value().update_id;
    }
    auto recorded = write_applied_build_state(path, applied);
    if (!recorded)
        return recorded.error();

    if (transaction.journal.state != "committed") {
        auto saved = save_transaction(transaction, "committed");
        if (!saved)
            return saved.error();
    }
    // committed 已落盘：old 侧的保留项原件此刻才有资格摘除（回滚窗口已关闭）。
    detail::crash_point("commit");
    drop_preserved_sources(transaction);
    if (transaction.policy.keep_backups == 0)
        remove_entity(transaction.old_path, transaction.policy);
    remove_entity(transaction.rejected_path, transaction.policy);
    return {};
}

std::filesystem::path transaction_executable(const InstallTransaction &transaction)
{
    return transaction.policy.install_root /
           path_from_utf8(transaction.policy.relaunch_exe);
}

std::filesystem::path transaction_backup_executable(const InstallTransaction &transaction)
{
    if (transaction.journal.install_mode == "file")
        return transaction.old_path;
    return transaction.old_path / path_from_utf8(transaction.policy.relaunch_exe);
}

} // namespace detail

} // namespace relayup
