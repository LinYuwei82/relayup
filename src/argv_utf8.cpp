// 入口宽参数到 UTF-8 窄参数的唯一转换点（docs/v0.5.0-feed-and-layout-hardening.md §4.5）。
// 整体只在 _WIN32 下编译，mac 本机不参与；CMake 把它挂在 relayup_core 的 Windows 源里。

#if defined(_WIN32)

#include "relayup/argv_utf8.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <climits>
#include <cwchar>
#include <utility>

namespace relayup {
namespace {

// 显式传长度而不是 -1：WC_ERR_INVALID_CHARS 在"由实现求长度"的模式下不被支持，
// 且孤立代理对必须让整次转换失败，不能悄悄出 '?'。
bool wide_to_utf8(const wchar_t *text, std::string &out)
{
    if (text == nullptr)
        return false;
    const auto wide_len = std::wcslen(text);
    if (wide_len == 0) {
        out.clear();
        return true;
    }
    if (wide_len > static_cast<std::size_t>(INT_MAX))
        return false;
    const int chars = static_cast<int>(wide_len);
    const int size = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, chars, nullptr, 0,
                                           nullptr, nullptr);
    if (size <= 0)
        return false;
    out.assign(static_cast<std::size_t>(size), '\0');
    return ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, chars, out.data(), size,
                                 nullptr, nullptr) == size;
}

} // namespace

Utf8Args utf8_args(int argc, wchar_t **wide_argv)
{
    Utf8Args args;
    if (argc < 0 || (argc > 0 && wide_argv == nullptr))
        return args;
    args.values.reserve(static_cast<std::size_t>(argc));
    for (int index = 0; index < argc; ++index) {
        std::string text;
        if (!wide_to_utf8(wide_argv[index], text))
            return args;
        args.values.push_back(std::move(text));
    }
    args.pointers.reserve(args.values.size() + 1);
    for (auto &value : args.values)
        args.pointers.push_back(value.data());
    args.pointers.push_back(nullptr);
    args.ok = true;
    return args;
}

} // namespace relayup

#endif
