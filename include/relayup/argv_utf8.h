#pragma once

#include <string>
#include <vector>

// 仅 Windows：入口拿到的窄 argv 是系统 ACP 字节，下游 spawn 的 to_wide() 却按 UTF-8 解码
// 同一串，非 ASCII 参数在 en-US 一类码页下会被换成 '?'。POSIX 的窄 argv 本来就是 UTF-8。
#if defined(_WIN32)

namespace relayup {

// 转换后的 UTF-8 参数集。pointers 与 values 同序，末尾补一个 nullptr 供 exec 风格调用。
struct Utf8Args {
    bool ok = false;
    std::vector<std::string> values;
    std::vector<char *> pointers;

    int argc() const { return static_cast<int>(values.size()); }
    char **argv() { return pointers.empty() ? nullptr : pointers.data(); }
};

// wmain 的宽参数转 UTF-8。任一参数含码点无效（孤立代理对）即 ok=false，
// 由入口判为参数错误——绝不退回 ACP 解码，那正是本条要修的歧义。
Utf8Args utf8_args(int argc, wchar_t **wide_argv);

} // namespace relayup

#endif
