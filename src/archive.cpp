#include "relayup/archive.h"

#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/wait.h>
#endif

namespace relayup {
namespace {

bool ends_with_ci(const std::string &value, const std::string &suffix)
{
    if (value.size() < suffix.size())
        return false;
    for (std::size_t i = 0; i < suffix.size(); ++i) {
        const char a = static_cast<char>(
            std::tolower(static_cast<unsigned char>(value[value.size() - suffix.size() + i])));
        const char b = static_cast<char>(
            std::tolower(static_cast<unsigned char>(suffix[i])));
        if (a != b)
            return false;
    }
    return true;
}

std::string shell_quote(const std::filesystem::path &path)
{
    const std::string text = path.string();
#ifdef _WIN32
    std::string quoted = "\"";
    for (const char c : text) {
        if (c == '"')
            quoted += "\\\"";
        else
            quoted += c;
    }
    quoted += '"';
    return quoted;
#else
    std::string quoted = "'";
    for (const char c : text) {
        if (c == '\'')
            quoted += "'\\''";
        else
            quoted += c;
    }
    quoted += '\'';
    return quoted;
#endif
}

bool command_success(int status)
{
#ifdef _WIN32
    return status == 0;
#else
    return status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
#endif
}

Result<std::string> capture(const std::string &command)
{
#ifdef _WIN32
    FILE *pipe = _popen(command.c_str(), "r");
#else
    FILE *pipe = popen(command.c_str(), "r");
#endif
    if (!pipe)
        return make_error(ErrorCode::Internal, "无法执行归档命令", "extract");

    std::string output;
    std::array<char, 4096> buffer{};
    while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), pipe))
        output += buffer.data();

#ifdef _WIN32
    const int status = _pclose(pipe);
#else
    const int status = pclose(pipe);
#endif
    if (!command_success(status))
        return make_error(ErrorCode::InvalidManifest,
                          "归档工具执行失败，退出码 " + std::to_string(status), "extract");
    return output;
}

bool safe_entry(std::string entry)
{
    for (char &c : entry) {
        if (c == '\\')
            c = '/';
    }
    while (!entry.empty() && (entry.back() == '\r' || entry.back() == '\n'))
        entry.pop_back();
    if (entry.empty())
        return true;
    if (entry.front() == '/')
        return false;
    if (entry.size() >= 2 && entry[1] == ':')
        return false;

    std::size_t begin = 0;
    while (begin <= entry.size()) {
        const std::size_t end = entry.find('/', begin);
        const std::string part =
            entry.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
        if (part == "..")
            return false;
        if (end == std::string::npos)
            break;
        begin = end + 1;
    }
    return true;
}

std::string list_command(const std::filesystem::path &archive)
{
#ifdef _WIN32
    return "tar.exe -tf " + shell_quote(archive);
#else
    if (ends_with_ci(archive.string(), ".zip"))
        return "/usr/bin/unzip -Z1 " + shell_quote(archive);
    return "/usr/bin/tar -tf " + shell_quote(archive);
#endif
}

std::string extract_command(const std::filesystem::path &archive,
                            const std::filesystem::path &dest)
{
#ifdef _WIN32
    return "tar.exe -xf " + shell_quote(archive) + " -C " + shell_quote(dest);
#elif defined(__APPLE__)
    if (ends_with_ci(archive.string(), ".zip"))
        return "/usr/bin/ditto -x -k " + shell_quote(archive) + " " + shell_quote(dest);
    return "/usr/bin/tar -xf " + shell_quote(archive) + " -C " + shell_quote(dest);
#else
    if (ends_with_ci(archive.string(), ".zip"))
        return "/usr/bin/unzip -o -q " + shell_quote(archive) + " -d " + shell_quote(dest);
    return "/usr/bin/tar -xf " + shell_quote(archive) + " -C " + shell_quote(dest);
#endif
}

Result<void> validate_tree(const std::filesystem::path &root)
{
    std::error_code ec;
    for (std::filesystem::recursive_directory_iterator it(root, ec), end;
         !ec && it != end; it.increment(ec)) {
        if (it->is_symlink(ec))
            return make_error(ErrorCode::InvalidManifest,
                              "归档中不允许符号链接：" + it->path().string(), "extract");
        if (!it->is_regular_file(ec) && !it->is_directory(ec))
            return make_error(ErrorCode::InvalidManifest,
                              "归档中不允许特殊文件：" + it->path().string(), "extract");
    }
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "检查解包目录失败：" + ec.message(), "extract", false, ec.value());
    return {};
}

} // namespace

Result<void> extract_archive(const std::filesystem::path &archive,
                             const std::filesystem::path &dest)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(archive, ec))
        return make_error(ErrorCode::NotFound, "归档不存在：" + archive.string(), "extract");

    auto listing = capture(list_command(archive));
    if (!listing)
        return listing.error();

    std::istringstream lines(listing.value());
    std::string line;
    while (std::getline(lines, line)) {
        if (!safe_entry(line))
            return make_error(ErrorCode::InvalidManifest,
                              "归档包含不安全路径：" + line, "extract");
    }

    std::filesystem::create_directories(dest, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建解包目录失败：" + ec.message(), "extract", false, ec.value());

    const std::string command = extract_command(archive, dest);
    const int status = std::system(command.c_str());
    if (!command_success(status))
        return make_error(ErrorCode::InvalidManifest,
                          "解包失败，退出码 " + std::to_string(status), "extract");

    return validate_tree(dest);
}

} // namespace relayup
