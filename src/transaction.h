#pragma once

#include "relayup/applier.h"

namespace relayup::detail {

struct InstallTransaction {
    Journal journal;
    ApplyPolicy policy;
    std::filesystem::path handoff_path;
    std::filesystem::path root;
    std::filesystem::path new_path;
    std::filesystem::path old_path;
    std::filesystem::path rejected_path;
    std::filesystem::path journal_path;
};

Result<void> reject_symlinks(const std::filesystem::path &root,
                             const std::filesystem::path &relative = {});
// 更新器和 helper 共用的防降级检查：目标 build 不得低于已经成功提交的 build。
Result<void> enforce_no_downgrade(const Journal &journal, const ApplyPolicy &policy);
Result<InstallTransaction> open_transaction(Journal journal,
                                            const std::filesystem::path &handoff_path,
                                            const ApplyPolicy &policy);
Result<void> save_transaction(InstallTransaction &transaction, std::string_view state);
Result<void> materialize_transaction(InstallTransaction &transaction);
Result<void> swap_transaction(InstallTransaction &transaction);
Result<void> rollback_transaction(InstallTransaction &transaction);
Result<void> commit_transaction(InstallTransaction &transaction);
std::filesystem::path transaction_executable(const InstallTransaction &transaction);
std::filesystem::path transaction_backup_executable(const InstallTransaction &transaction);
bool transaction_child_alive(const InstallTransaction &transaction);

} // namespace relayup::detail
