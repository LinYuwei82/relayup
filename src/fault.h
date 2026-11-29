#pragma once

#include "relayup/result.h"

#include <cstdlib>
#include <string>
#include <string_view>

namespace relayup::detail {

inline bool test_point_enabled(const char *name, std::string_view point)
{
    const char *value = std::getenv(name);
    if (!value)
        return false;
    const std::string_view points(value);
    std::size_t begin = 0;
    while (begin <= points.size()) {
        const std::size_t end = points.find(',', begin);
        if (points.substr(begin, end == std::string_view::npos ? std::string_view::npos
                                                               : end - begin) == point)
            return true;
        if (end == std::string_view::npos)
            break;
        begin = end + 1;
    }
    return false;
}

inline void crash_point(std::string_view point)
{
    if (test_point_enabled("RELAYUP_TEST_CRASH_POINT", point))
        std::_Exit(90);
}

inline Result<void> fail_point(std::string_view point)
{
    if (test_point_enabled("RELAYUP_TEST_FAIL_POINT", point))
        return make_error(ErrorCode::Internal, "测试故障注入：" + std::string(point),
                          std::string(point));
    return {};
}

} // namespace relayup::detail
