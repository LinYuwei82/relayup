#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace relayup::detail {
std::string health_message(std::string_view action, std::string_view update_id,
                           std::string_view nonce, std::int64_t build, std::uint64_t pid,
                           std::string_view reason = {});
}
