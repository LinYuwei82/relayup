#include "relayup/health.h"

#include "relayup/mini_json.h"

#include <cstdlib>

namespace relayup {

bool health_handoff_active()
{
    const char *endpoint = std::getenv("RELAYUP_HEALTH_ENDPOINT");
    const char *update = std::getenv("RELAYUP_UPDATE_ID");
    const char *nonce = std::getenv("RELAYUP_HEALTH_NONCE");
    return endpoint && *endpoint && update && *update && nonce && *nonce;
}

namespace detail {

std::string health_message(std::string_view action, std::string_view update_id,
                           std::string_view nonce, std::int64_t build, std::uint64_t pid,
                           std::string_view reason = {})
{
    json::Value root = json::Value::make_object();
    root.set("relayup", json::Value::make_number(kHealthProtocolVersion));
    root.set("action", json::Value::make_string(std::string(action)));
    root.set("update_id", json::Value::make_string(std::string(update_id)));
    root.set("nonce", json::Value::make_string(std::string(nonce)));
    root.set("build", json::Value::make_number(build));
    root.set("pid", json::Value::make_number(static_cast<double>(pid)));
    if (!reason.empty())
        root.set("reason", json::Value::make_string(std::string(reason)));
    return json::dump(root, 0);
}

} // namespace detail
} // namespace relayup
