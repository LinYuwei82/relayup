// macOS 特权助手：由 LaunchDaemon 以 root 启动，通过 Mach service 接收更新请求。
// 客户端签名、安装根、journal 签名绑定全部由助手复核，不信任请求内容。

#include "relayup/applier.h"
#include "relayup/helper_protocol.h"
#include "relayup/journal.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>

#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace relayup;

struct Args {
    HelperConfig config;
    bool check_only = false;
};

void log_line(const std::string &message)
{
    std::cerr << "[relayup-helper] " << message << '\n';
}

bool parse_args(int argc, char **argv, Args &args)
{
    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];
        auto next = [&](std::string &out) {
            if (i + 1 >= argc)
                return false;
            out = argv[++i];
            return true;
        };
        std::string value;
        if (flag == "--service") {
            if (!next(args.config.service_name))
                return false;
        } else if (flag == "--product") {
            if (!next(args.config.product))
                return false;
        } else if (flag == "--work-root") {
            if (!next(value))
                return false;
            args.config.work_root = value;
        } else if (flag == "--relaunch-exe") {
            if (!next(args.config.relaunch_exe))
                return false;
        } else if (flag == "--relaunch-arg") {
            if (!next(value))
                return false;
            args.config.relaunch_args.push_back(value);
        } else if (flag == "--preserve") {
            if (!next(value))
                return false;
            args.config.preserved_paths.push_back(value);
        } else if (flag == "--install-root") {
            if (!next(value))
                return false;
            args.config.install_root = value;
        } else if (flag == "--public-key") {
            if (!next(value))
                return false;
            args.config.manifest_public_keys.push_back(std::move(value));
        } else if (flag == "--client-identifier") {
            if (!next(args.config.client_identifier))
                return false;
        } else if (flag == "--client-team-id") {
            if (!next(args.config.client_team_id))
                return false;
        } else if (flag == "--allow-unsigned-client") {
            args.config.require_signed_client = false;
        } else if (flag == "--require-platform-signature") {
            args.config.require_platform_signature = true;
        } else if (flag == "--require-notarization") {
            args.config.require_notarization = true;
        } else if (flag == "--notarized-cdhashes") {
            if (!next(args.config.notarized_cdhashes))
                return false;
        } else if (flag == "--require-signing-identity") {
            args.config.require_signing_identity = true;
        } else if (flag == "--keep-backups") {
            if (!next(value))
                return false;
            args.config.keep_backups = std::stoi(value);
        } else if (flag == "--health-timeout-ms") {
            if (!next(value))
                return false;
            args.config.health_timeout = std::chrono::milliseconds(std::stoll(value));
        } else if (flag == "--max-payload-bytes") {
            if (!next(value))
                return false;
            args.config.max_payload_bytes = std::stoull(value);
        } else if (flag == "--max-payload-files") {
            if (!next(value))
                return false;
            args.config.max_payload_files = std::stoull(value);
        } else if (flag == "--relaunch-uid") {
            if (!next(value))
                return false;
            args.config.relaunch_uid =
                static_cast<std::uint32_t>(std::stoul(value));
        } else if (flag == "--relaunch-gid") {
            if (!next(value))
                return false;
            args.config.relaunch_gid =
                static_cast<std::uint32_t>(std::stoul(value));
        } else if (flag == "--check") {
            args.check_only = true;
        } else {
            return false;
        }
    }
    return true;
}

std::string cf_string(CFStringRef value)
{
    if (value == nullptr)
        return {};
    const CFIndex length = CFStringGetLength(value);
    const CFIndex max_size =
        CFStringGetMaximumSizeForEncoding(length, kCFStringEncodingUTF8) + 1;
    std::string output(static_cast<std::size_t>(max_size), '\0');
    if (!CFStringGetCString(value, output.data(), max_size, kCFStringEncodingUTF8))
        return {};
    output.resize(std::strlen(output.c_str()));
    return output;
}

bool client_allowed(xpc_connection_t connection, const HelperConfig &config,
                    std::string &reason)
{
    if (!config.require_signed_client)
        return true;

    // 通过 XPCMach 服务获取对端 PID，再让 Security 框架解析其代码签名。
    // 连接处于活跃状态，PID 在本次校验期间不会复用。
    const pid_t peer_pid = xpc_connection_get_pid(connection);
    if (peer_pid <= 0) {
        reason = "无法获取客户端 PID";
        return false;
    }
    CFNumberRef pid_value = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &peer_pid);
    if (pid_value == nullptr) {
        reason = "无法构造客户端 PID 查询";
        return false;
    }
    const void *keys[] = {kSecGuestAttributePid};
    const void *values[] = {pid_value};
    CFDictionaryRef attributes =
        CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
                           &kCFTypeDictionaryKeyCallBacks,
                           &kCFTypeDictionaryValueCallBacks);
    CFRelease(pid_value);
    if (attributes == nullptr) {
        reason = "无法构造客户端签名查询";
        return false;
    }

    SecCodeRef code = nullptr;
    OSStatus status =
        SecCodeCopyGuestWithAttributes(nullptr, attributes, kSecCSDefaultFlags, &code);
    CFRelease(attributes);
    if (status != errSecSuccess || code == nullptr) {
        reason = "无法获取客户端代码签名（OSStatus " + std::to_string(status) + "）";
        return false;
    }

    std::string requirement = "anchor apple generic and identifier \"" +
                              config.client_identifier + "\"";
    if (!config.client_team_id.empty()) {
        requirement += " and certificate leaf[subject.OU] = \"" +
                       config.client_team_id + "\"";
    }
    CFStringRef requirement_text = CFStringCreateWithCString(
        kCFAllocatorDefault, requirement.c_str(), kCFStringEncodingUTF8);
    SecRequirementRef requirement_ref = nullptr;
    status = requirement_text != nullptr
                 ? SecRequirementCreateWithString(requirement_text, kSecCSDefaultFlags,
                                                  &requirement_ref)
                 : errSecParam;
    if (requirement_text != nullptr)
        CFRelease(requirement_text);
    if (status != errSecSuccess || requirement_ref == nullptr) {
        CFRelease(code);
        reason = "客户端签名要求无效（OSStatus " + std::to_string(status) + "）";
        return false;
    }

    status = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement_ref);
    CFRelease(requirement_ref);
    CFRelease(code);
    if (status != errSecSuccess) {
        reason = "客户端签名不满足要求（OSStatus " + std::to_string(status) + "）";
        return false;
    }
    return true;
}

HelperReply apply_from_client(const HelperConfig &config, std::string_view payload)
{
    HelperReply reply;
    auto request = parse_helper_request(payload);
    if (!request) {
        reply.code = to_string(request.error().code);
        reply.message = request.error().message;
        return reply;
    }

    auto boundary = validate_helper_journal(config, request.value().update);
    if (!boundary) {
        reply.code = to_string(boundary.error().code);
        reply.message = boundary.error().message;
        return reply;
    }

    auto policy = helper_policy(config);
    policy.payload_path = request.value().payload_path;
    const auto handoff = policy.work_root /
                         ("journal-" + request.value().update.update_id + ".json");
    auto applied = apply_journal(request.value().update, handoff, policy);
    if (!applied) {
        reply.code = to_string(applied.error().code);
        reply.message = applied.error().message;
        return reply;
    }

    reply.ok = true;
    reply.code = "None";
    reply.message = "applied";
    return reply;
}

void handle_message(xpc_connection_t peer, xpc_object_t message,
                    const HelperConfig &config, std::mutex &apply_mutex)
{
    xpc_object_t response = xpc_dictionary_create_reply(message);
    if (response == nullptr)
        return;

    HelperReply reply;
    std::string reason;
    if (!client_allowed(peer, config, reason)) {
        log_line("rejected client: " + reason);
        reply.code = "PermissionDenied";
        reply.message = reason;
    } else {
        const char *payload = xpc_dictionary_get_string(message, "payload");
        if (payload == nullptr) {
            reply.code = "InvalidState";
            reply.message = "请求缺少 payload";
        } else {
            log_line("applying journal request");
            std::lock_guard lock(apply_mutex);
            reply = apply_from_client(config, payload);
            log_line(reply.ok ? "apply committed" : "apply failed: " + reply.message);
        }
    }

    const std::string text = helper_reply_json(reply);
    xpc_dictionary_set_string(response, "payload", text.c_str());
    xpc_connection_send_message(peer, response);
}

int serve(const HelperConfig &config)
{
    auto recovered = recover_pending_transactions(helper_policy(config));
    if (!recovered)
        log_line("pending recovery: " + recovered.error().message);
    dispatch_queue_t queue =
        dispatch_queue_create("com.relayup.helper.listener", DISPATCH_QUEUE_SERIAL);
    xpc_connection_t listener = xpc_connection_create_mach_service(
        config.service_name.c_str(), queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (listener == nullptr) {
        log_line("无法创建 Mach service: " + config.service_name);
        return 1;
    }

    auto apply_mutex = std::make_shared<std::mutex>();
    xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_ERROR) {
            const char *description =
                xpc_dictionary_get_string(event, XPC_ERROR_KEY_DESCRIPTION);
            log_line(std::string("Mach service 错误：") +
                     (description ? description : "未知错误"));
            return;
        }
        if (xpc_get_type(event) != XPC_TYPE_CONNECTION)
            return;

        xpc_connection_t peer = reinterpret_cast<xpc_connection_t>(event);
        xpc_connection_set_event_handler(peer, ^(xpc_object_t message) {
            if (xpc_get_type(message) == XPC_TYPE_DICTIONARY)
                handle_message(peer, message, config, *apply_mutex);
        });
        xpc_connection_resume(peer);
    });

    xpc_connection_resume(listener);
    log_line("listening on " + config.service_name + " for " +
             config.install_root.string());
    dispatch_main();
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    try {
        Args args;
        if (!parse_args(argc, argv, args)) {
            std::cerr << "usage: relayup_helper --product <name> --install-root <dir> "
                         "--relaunch-exe <relative> --public-key <base64|id=base64>... "
                         "[--work-root <dir>] [--service <name>] "
                         "[--client-identifier <id>] [--client-team-id <team>] "
                         "[--allow-unsigned-client] [--relaunch-uid <n>] "
                         "[--relaunch-gid <n>] [--keep-backups <n>] "
                         "[--health-timeout-ms <n>] [--max-payload-bytes <n>] "
                         "[--max-payload-files <n>] [--preserve <relative>]... "
                         "[--require-platform-signature] "
                         "[--require-notarization] [--require-signing-identity] [--check]\n";
            return 2;
        }

        auto valid = validate_helper_config(args.config);
        if (!valid) {
            std::cerr << "invalid helper config: " << valid.error().message << '\n';
            return 2;
        }
        if (args.config.require_signed_client && args.config.client_identifier.empty()) {
            std::cerr << "macOS helper requires --client-identifier for client verification\n";
            return 2;
        }
        if (args.check_only) {
            std::cout << "helper config ok: " << args.config.service_name << " -> "
                      << args.config.install_root << '\n';
            return 0;
        }
        if (!args.config.require_signed_client)
            log_line("warning: client signature verification disabled (development only)");

        return serve(args.config);
    } catch (const std::exception &error) {
        log_line(std::string("fatal: ") + error.what());
        return 1;
    }
}
