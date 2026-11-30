#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace relayup {

// 仓库约定：std::string 承载 UTF-8，std::filesystem::path 才是路径的权威表示。
// Windows 上 path::string() 返回 CP936 等系统 ANSI 字节，把它当 UTF-8 解码会破坏中文路径。
// 因此凡是路径跨到字符串边界（子进程 argv、JSON/配置文件、C ABI、日志）都必须走这两个函数。
inline std::string path_to_utf8(const std::filesystem::path &path)
{
#ifdef _WIN32
    const std::u8string text = path.u8string();
    return std::string(reinterpret_cast<const char *>(text.data()), text.size());
#else
    return path.string();
#endif
}

inline std::filesystem::path path_from_utf8(std::string_view text)
{
#ifdef _WIN32
    return std::filesystem::path(
        std::u8string(reinterpret_cast<const char8_t *>(text.data()), text.size()));
#else
    return std::filesystem::path(std::string(text));
#endif
}

// 追加 ASCII 后缀（".tmp" / ".public" 等）。不要用 path.string() + 后缀再构造 path：
// Windows 上会先转成 CP936，路径含超出该代码页的字符时会被替换成 '?'。
inline std::filesystem::path path_with_suffix(const std::filesystem::path &path,
                                              std::string_view suffix)
{
    std::filesystem::path out = path;
    out += path_from_utf8(suffix);
    return out;
}

} // namespace relayup
