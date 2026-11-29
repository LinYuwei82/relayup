#include "relayup/helper_protocol.h"

#include <dispatch/dispatch.h>
#include <xpc/xpc.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

namespace relayup {

namespace {

struct ReplyState {
    dispatch_semaphore_t semaphore = nullptr;
    std::mutex mutex;
    bool done = false;
    bool has_reply = false;
    HelperReply reply;
    std::string failure;
};

void finish_with_error(const std::shared_ptr<ReplyState> &state, std::string message)
{
    std::lock_guard lock(state->mutex);
    if (state->done)
        return;
    state->done = true;
    state->failure = std::move(message);
    dispatch_semaphore_signal(state->semaphore);
}

void consume_event(const std::shared_ptr<ReplyState> &state, xpc_object_t event)
{
    if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
        const char *payload = xpc_dictionary_get_string(event, "payload");
        if (payload == nullptr) {
            finish_with_error(state, "特权服务响应缺少 payload");
            return;
        }
        auto parsed = parse_helper_reply(payload);
        if (!parsed) {
            finish_with_error(state, parsed.error().message);
            return;
        }
        std::lock_guard lock(state->mutex);
        if (state->done)
            return;
        state->done = true;
        state->has_reply = true;
        state->reply = parsed.take();
        dispatch_semaphore_signal(state->semaphore);
        return;
    }

    if (xpc_get_type(event) == XPC_TYPE_ERROR) {
        const char *description = xpc_dictionary_get_string(event, XPC_ERROR_KEY_DESCRIPTION);
        finish_with_error(state, std::string("无法连接特权服务：") +
                                    (description ? description : "连接被拒绝或中断"));
    }
}

} // namespace

Result<HelperReply> submit_update_to_helper(std::string_view service_name,
                                            const Journal &update,
                                            const std::filesystem::path &payload_path,
                                            std::chrono::milliseconds timeout)
{
    if (service_name.empty())
        return make_error(ErrorCode::InvalidState, "缺少特权服务名", "helper-client");
    if (payload_path.empty() || !payload_path.is_absolute())
        return make_error(ErrorCode::InvalidState, "payload 必须是绝对路径", "helper-client");
    auto identity = validate_journal_identity(update);
    if (!identity)
        return identity.error();

    const std::string request = helper_request_json(update, payload_path);
    const std::string service(service_name);

    auto state = std::make_shared<ReplyState>();
    state->semaphore = dispatch_semaphore_create(0);
    if (state->semaphore == nullptr)
        return make_error(ErrorCode::Internal, "创建 XPC 同步信号失败", "helper-client");

    dispatch_queue_t queue = dispatch_queue_create("com.relayup.xpc-client", DISPATCH_QUEUE_SERIAL);
    xpc_connection_t connection =
        xpc_connection_create_mach_service(service.c_str(), queue, 0);
    if (connection == nullptr)
        return make_error(ErrorCode::Network, "无法创建到特权服务的 XPC 连接", "helper-client");

    xpc_connection_set_target_queue(connection, queue);
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_ERROR)
            consume_event(state, event);
    });

    xpc_object_t message = xpc_dictionary_create(nullptr, nullptr, 0);
    xpc_dictionary_set_string(message, "payload", request.c_str());

    xpc_connection_resume(connection);
    xpc_connection_send_message_with_reply(connection, message, queue, ^(xpc_object_t event) {
        consume_event(state, event);
    });

    const auto clamped = std::max<std::chrono::milliseconds>(timeout, std::chrono::milliseconds{0});
    const auto wait_ns = static_cast<std::int64_t>(clamped.count()) * 1'000'000;
    const bool signaled =
        dispatch_semaphore_wait(state->semaphore,
                                dispatch_time(DISPATCH_TIME_NOW, wait_ns)) == 0;
    xpc_connection_cancel(connection);

    if (!signaled)
        return make_error(ErrorCode::Timeout, "等待特权服务响应超时", "helper-client");

    std::lock_guard lock(state->mutex);
    if (!state->has_reply)
        return make_error(ErrorCode::Network,
                          state->failure.empty() ? "特权服务未返回结果" : state->failure,
                          "helper-client");
    return state->reply;
}

} // namespace relayup
