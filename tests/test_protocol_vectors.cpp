#include "test_support.h"

#include "health_internal.h"
#include "relayup/mini_json.h"

#include <cstdint>
#include <cstdlib>
#include <string>

namespace relayup_tests {
namespace {

// 协议向量文件已 vendor 进 tests/vectors/（生成方式见文件头 _comment），
// 默认使用构建期注册的绝对路径；RELAYUP_PROTOCOL_VECTORS 环境变量可覆盖。
std::filesystem::path locate_protocol_vectors()
{
    if (const char *from_env = std::getenv("RELAYUP_PROTOCOL_VECTORS");
        from_env != nullptr && *from_env != '\0')
        return from_env;
#ifdef RELAYUP_PROTOCOL_VECTORS
    return std::filesystem::path(RELAYUP_PROTOCOL_VECTORS);
#else
    return {};
#endif
}

std::string vec_str(const relayup::json::Value &vector, const char *field)
{
    const auto *node = vector.find(field);
    return node != nullptr ? node->as_string() : std::string();
}

void journal_fields_check(const relayup::Journal &journal, const relayup::json::Value &expected)
{
    auto check_str = [&](const char *field, const std::string &actual) {
        if (const auto *node = expected.find(field))
            CHECK(actual == node->as_string());
    };
    auto check_u64 = [&](const char *field, std::uint64_t actual) {
        if (const auto *node = expected.find(field))
            CHECK(node->as_u64() == actual);
    };
    auto check_i64 = [&](const char *field, std::int64_t actual) {
        if (const auto *node = expected.find(field))
            CHECK(static_cast<std::int64_t>(node->as_number()) == actual);
    };
    check_str("product", journal.product);
    check_str("update_id", journal.update_id);
    check_str("from_version", journal.from_version);
    check_i64("from_build", journal.from_build);
    check_str("to_version", journal.to_version);
    check_i64("to_build", journal.to_build);
    check_str("artifact_sha256", journal.artifact_sha256);
    check_u64("artifact_size", journal.artifact_size);
    check_str("install_mode", journal.install_mode);
    check_str("payload_file", journal.payload_file);
    check_str("manifest_raw", journal.manifest_raw);
    check_str("manifest_signature", journal.manifest_signature);
    check_str("manifest_key_id", journal.manifest_key_id);
    check_str("state", journal.state);
    check_u64("revision", journal.revision);
    check_str("health_nonce", journal.health_nonce);
    // 保留清单是数组字段：语义期望值缺省即不校验，写了就必须逐字节同序。
    auto check_list = [&](const char *field, const std::vector<std::string> &actual) {
        const auto *node = expected.find(field);
        if (node == nullptr || !node->is_array())
            return;
        std::vector<std::string> wanted;
        for (const auto &item : node->children)
            wanted.push_back(item.as_string());
        CHECK(actual == wanted);
    };
    check_list("preserved_paths", journal.preserved_paths);
    check_list("preserved_carried", journal.preserved_carried);
}

std::string vector_name(const relayup::json::Value &vector)
{
    const auto *node = vector.find("name");
    return node != nullptr ? node->as_string() : "<unnamed>";
}

} // namespace

// health v2 消息与 helper v2 请求/回复的序列化向量：与 relayup-rs 共享同一份
// JSON，锁定跨实现（以及本仓库三平台实现）的线上字节格式。详见向量文件 _comment。
void test_protocol_vectors()
{
    const auto path = locate_protocol_vectors();
    if (path.empty()) {
        std::cerr << "[skip] 未注册协议向量文件路径\n";
        return;
    }
    auto parsed = relayup::json::parse(read_text(path));
    CHECK(parsed.ok());
    if (!parsed.ok())
        return;
    const auto &root = parsed.value();

    // ---- health v2：detail::health_message 必须逐字节复现规范输出。----
    if (const auto *health = root.find("health_messages");
        health != nullptr && health->is_array()) {
        for (const auto &vector : health->children) {
            const std::string name = vector_name(vector);
            const auto actual = relayup::detail::health_message(
                vector.find("action")->as_string(), vector.find("update_id")->as_string(),
                vector.find("nonce")->as_string(),
                static_cast<std::int64_t>(vector.find("build")->as_number()),
                static_cast<std::uint64_t>(vector.find("pid")->as_number()),
                vec_str(vector, "reason"));
            const std::string expected = vector.find("expected")->as_string();
            if (actual != expected) {
                std::cerr << "health 向量 " << name << " 不一致:\n  期望 " << expected
                          << "\n  实际 " << actual << "\n";
                CHECK(false);
                continue;
            }
            // 解析回读校验：协议版本、action、reason 有无必须与输入一致。
            auto roundtrip = relayup::json::parse(actual);
            CHECK(roundtrip.ok());
            if (roundtrip.ok()) {
                CHECK(roundtrip.value().find("relayup")->as_number() == 2.0);
                CHECK(roundtrip.value().find("action")->as_string() ==
                      vector.find("action")->as_string());
                CHECK((roundtrip.value().find("reason") != nullptr) ==
                      !vec_str(vector, "reason").empty());
            }
        }
    }

    // ---- helper v2 回复：序列化逐字节一致，解析回读字段一致。----
    if (const auto *replies = root.find("helper_replies"); replies != nullptr && replies->is_array()) {
        for (const auto &vector : replies->children) {
            const std::string name = vector_name(vector);
            relayup::HelperReply reply;
            reply.ok = vector.find("ok")->as_bool();
            reply.code = vector.find("code")->as_string();
            reply.message = vector.find("message")->as_string();
            const auto actual = relayup::helper_reply_json(reply);
            if (actual != vector.find("expected")->as_string()) {
                std::cerr << "helper reply 向量 " << name << " 不一致:\n  期望 "
                          << vector.find("expected")->as_string() << "\n  实际 " << actual << "\n";
                CHECK(false);
            }
            auto roundtrip = relayup::parse_helper_reply(actual);
            CHECK(roundtrip.ok());
            if (roundtrip.ok()) {
                CHECK(roundtrip.value().ok == reply.ok);
                CHECK(roundtrip.value().code == reply.code);
                CHECK(roundtrip.value().message == reply.message);
            }
        }
    }

    // ---- helper v2 请求：解析字段一致 + 序列化→再解析往返一致。----
    // 请求含文件路径字段，不同平台路径转义可能不同，因此这里锁定语义字段；
    // 逐字节锁定由不含路径的 health/reply 向量承担。
    if (const auto *requests = root.find("helper_requests");
        requests != nullptr && requests->is_array()) {
        for (const auto &vector : requests->children) {
            const std::string name = vector_name(vector);
            const auto *expected_journal = vector.find("journal");
            std::string expected_json = vector.find("expected")->as_string();
            std::string expected_payload = vector.find("payload_path")->as_string();
#if defined(_WIN32)
            // 向量中的 POSIX 根路径在 Windows 上不是绝对路径（is_absolute
            // 需要盘符）。helper 的"payload 必须是绝对路径"是产品语义，
            // 不应放松；Windows 侧改写为等价的带盘符路径后再解析。
            auto rewritten = relayup::json::parse(expected_json);
            CHECK(rewritten.ok());
            if (rewritten.ok()) {
                expected_payload = "C:" + expected_payload;
                rewritten.value().set("payload",
                                      relayup::json::Value::make_string(expected_payload));
                expected_json = relayup::json::dump(rewritten.value(), 0);
            }
#endif

            auto request = relayup::parse_helper_request(expected_json);
            CHECK(request.ok());
            if (!request.ok())
                continue;
            journal_fields_check(request.value().update, *expected_journal);
            CHECK(request.value().payload_path.generic_string() == expected_payload);

            auto dumped = relayup::helper_request_json(request.value().update,
                                                       request.value().payload_path);
#if !defined(_WIN32)
            // POSIX 侧路径无需改写，请求报文可以逐字节锁定：保留清单这类
            // 数组字段的线上形状（紧凑模式每项一行）由这里承担，Windows 侧只锁语义。
            const std::string canonical = vector.find("expected")->as_string();
            if (dumped != canonical) {
                std::cerr << "helper request 向量 " << name << " 序列化不一致:\n  期望 "
                          << canonical << "\n  实际 " << dumped << "\n";
                CHECK(false);
            }
#endif
            auto roundtrip = relayup::parse_helper_request(dumped);
            CHECK(roundtrip.ok());
            if (roundtrip.ok()) {
                journal_fields_check(roundtrip.value().update, *expected_journal);
                CHECK(roundtrip.value().payload_path.generic_string() ==
                      request.value().payload_path.generic_string());
            }
        }
    }
}

} // namespace relayup_tests
