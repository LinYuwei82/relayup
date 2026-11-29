#include "relayup/helper_protocol.h"

namespace relayup {

// Windows/Linux 的特权服务由各自批次接入；未接入前 fail closed。
Result<HelperReply> submit_journal_to_helper(std::string_view, const std::filesystem::path &,
                                             std::chrono::milliseconds)
{
    return make_error(ErrorCode::Unsupported,
                      "当前平台尚未接入特权服务客户端（macOS 使用 XPC）", "helper-client");
}

} // namespace relayup
