#include "relayup/archive.h"
#include "relayup/path_utf8.h"

#include "fs_links.h"

#include <archive.h>
#include <archive_entry.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <string_view>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace relayup {
namespace {

using ArchivePtr = std::unique_ptr<archive, decltype(&archive_read_free)>;

Error archive_error(std::string message, archive *reader = nullptr)
{
    if (reader) {
        const char *detail = archive_error_string(reader);
        if (detail) {
            message += "：";
            message += detail;
        }
    }
    return make_error(ErrorCode::InvalidManifest, std::move(message), "extract");
}

std::uint16_t little16(const std::string &data, std::size_t offset)
{
    return static_cast<std::uint16_t>(static_cast<unsigned char>(data[offset])) |
           (static_cast<std::uint16_t>(static_cast<unsigned char>(data[offset + 1])) << 8);
}

std::uint32_t little32(const std::string &data, std::size_t offset)
{
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i)
        value |= static_cast<std::uint32_t>(static_cast<unsigned char>(data[offset + i])) << (i * 8);
    return value;
}

Result<void> validate_zip_end(const std::filesystem::path &path, std::uint64_t size)
{
    std::ifstream input(path, std::ios::binary);
    std::array<char, 4> signature{};
    input.read(signature.data(), signature.size());
    if (input.gcount() != static_cast<std::streamsize>(signature.size()))
        return {};
    const bool zip = (signature[0] == 'P' && signature[1] == 'K' &&
                      ((signature[2] == 3 && signature[3] == 4) ||
                       (signature[2] == 5 && signature[3] == 6)));
    if (!zip) {
        const bool gzip = static_cast<unsigned char>(signature[0]) == 0x1f &&
                          static_cast<unsigned char>(signature[1]) == 0x8b;
        if (gzip)
            return {};
        if (size < 1024)
            return archive_error("tar 缺少两个结束块");
        std::string ending(1024, '\0');
        input.seekg(static_cast<std::streamoff>(size - ending.size()), std::ios::beg);
        input.read(ending.data(), static_cast<std::streamsize>(ending.size()));
        if (input.gcount() != static_cast<std::streamsize>(ending.size()) ||
            std::any_of(ending.begin(), ending.end(), [](char c) { return c != 0; }))
            return archive_error("tar 结束块缺失或被截断");
        return {};
    }
    if (size < 22)
        return archive_error("ZIP 缺少结束目录");

    const auto tail_size = static_cast<std::size_t>(std::min<std::uint64_t>(size, 65557));
    std::string tail(tail_size, '\0');
    input.seekg(static_cast<std::streamoff>(size - tail_size), std::ios::beg);
    input.read(tail.data(), static_cast<std::streamsize>(tail.size()));
    if (input.gcount() != static_cast<std::streamsize>(tail.size()))
        return archive_error("读取 ZIP 结束目录失败");

    std::size_t position = tail_size - 22;
    while (true) {
        if (little32(tail, position) == 0x06054b50) {
            const std::size_t comment = little16(tail, position + 20);
            if (position + 22 + comment == tail_size)
                break;
        }
        if (position == 0)
            return archive_error("ZIP 结束目录缺失或被截断");
        --position;
    }
    if (little16(tail, position + 4) != 0 || little16(tail, position + 6) != 0 ||
        little16(tail, position + 8) != little16(tail, position + 10) ||
        little16(tail, position + 10) == 0xffff || little32(tail, position + 12) == 0xffffffff ||
        little32(tail, position + 16) == 0xffffffff)
        return archive_error("不支持多卷或 ZIP64 归档");
    const std::uint64_t eocd = size - tail_size + position;
    const std::uint64_t central_size = little32(tail, position + 12);
    const std::uint64_t central_offset = little32(tail, position + 16);
    if (central_offset > eocd || central_size != eocd - central_offset)
        return archive_error("ZIP 中央目录范围非法或被截断");
    return {};
}

#ifdef _WIN32
// Windows 保留设备名（CON/NUL/COM1...）：即使带扩展名也会打开设备而非
// 创建文件；归档条目名必须先剥离扩展名再比对词干。
bool is_windows_reserved_name(std::string_view part)
{
    std::string upper(part);
    for (char &c : upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    const std::size_t dot = upper.find('.');
    const std::string_view stem = dot == std::string_view::npos
                                      ? std::string_view(upper)
                                      : std::string_view(upper).substr(0, dot);
    static constexpr std::string_view kReserved[] = {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5",
        "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
        "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
    for (const std::string_view name : kReserved)
        if (stem == name)
            return true;
    return false;
}
#endif

Result<std::string> normalize_entry(std::string_view name, bool directory)
{
    if (name.empty() || name.front() == '/' || name.find('\\') != std::string_view::npos ||
        (name.size() >= 2 && name[1] == ':'))
        return archive_error("归档包含绝对、盘符或反斜杠路径");

    std::string normalized;
    std::size_t begin = 0;
    while (begin <= name.size()) {
        const std::size_t end = name.find('/', begin);
        const auto part = name.substr(begin, end == std::string_view::npos
                                                ? std::string_view::npos
                                                : end - begin);
        if (part == "..")
            return archive_error("归档包含父目录穿越：" + std::string(name));
        if (!part.empty() && part != ".") {
#ifdef _WIN32
            if (part.find(':') != std::string_view::npos || part.back() == '.' ||
                part.back() == ' ')
                return archive_error("归档包含 Windows 非法路径：" + std::string(name));
            if (is_windows_reserved_name(part))
                return archive_error("归档包含 Windows 保留设备名：" + std::string(name));
#endif
            if (!normalized.empty())
                normalized.push_back('/');
            normalized.append(part);
        }
        if (end == std::string_view::npos)
            break;
        begin = end + 1;
    }
    if (normalized.empty() && !directory)
        return archive_error("归档文件名为空");
    return normalized;
}

std::string conflict_key(std::string value)
{
#if defined(_WIN32) || defined(__APPLE__)
    for (char &c : value)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
#endif
    return value;
}

Result<void> check_conflict(const std::map<std::string, bool> &entries,
                            const std::string &key, bool file)
{
    if (entries.contains(key))
        return archive_error("归档包含重复或规范化冲突路径：" + key);

    std::size_t slash = key.find('/');
    while (slash != std::string::npos) {
        const auto parent = entries.find(key.substr(0, slash));
        if (parent != entries.end() && parent->second)
            return archive_error("归档把普通文件用作目录：" + parent->first);
        slash = key.find('/', slash + 1);
    }
    if (file) {
        const std::string prefix = key + "/";
        auto child = entries.lower_bound(prefix);
        if (child != entries.end() && child->first.starts_with(prefix))
            return archive_error("归档文件与已有目录冲突：" + key);
    }
    return {};
}

Result<void> prepare_destination(const std::filesystem::path &dest)
{
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(dest, ec);
    if (!ec && std::filesystem::exists(status)) {
        if (std::filesystem::is_symlink(status) || !std::filesystem::is_directory(status) ||
            !std::filesystem::is_empty(dest, ec))
            return make_error(ErrorCode::InvalidManifest,
                              "解包目标必须不存在或为非链接空目录", "extract");
        if (ec)
            return make_error(ErrorCode::PermissionDenied, "检查解包目标失败：" + ec.message(),
                              "extract", false, ec.value());
        return {};
    }
    ec.clear();
    std::filesystem::create_directories(dest, ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied, "创建解包目录失败：" + ec.message(),
                          "extract", false, ec.value());
    return {};
}

Result<void> create_parent_directories(const std::filesystem::path &dest,
                                       const std::filesystem::path &relative)
{
    std::filesystem::path current = dest;
    for (const auto &part : relative.parent_path()) {
        current /= part;
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(current, ec);
        if (!ec && std::filesystem::exists(status)) {
            if (std::filesystem::is_symlink(status) || !std::filesystem::is_directory(status))
                return archive_error("解包父目录不是安全目录：" + path_to_utf8(current));
            continue;
        }
        ec.clear();
        std::filesystem::create_directory(current, ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied,
                              "创建解包父目录失败：" + ec.message(), "extract", false, ec.value());
    }
    return {};
}

bool ratio_exceeded(std::uint64_t output, std::uint64_t compressed, std::uint64_t limit)
{
    if (output == 0)
        return false;
    if (compressed == 0)
        return true;
    const std::uint64_t quotient = output / compressed;
    return quotient > limit || (quotient == limit && output % compressed != 0);
}

Result<void> apply_entry_permissions(const std::filesystem::path &path, archive_entry *entry)
{
#if defined(_WIN32)
    (void)path;
    (void)entry;
    return {};
#else
    const auto perm = archive_entry_perm(entry);
    if (perm < 0)
        return {};
    // 只恢复 rwx 权限位，并确保所有者仍可读写，避免解包结果不可用。
    const mode_t mode = static_cast<mode_t>((perm & 0777) | S_IRUSR | S_IWUSR);
    if (::chmod(path.c_str(), mode) != 0)
        return make_error(ErrorCode::PermissionDenied,
                              "恢复归档文件权限失败：" + path_to_utf8(path), "extract",
                              false, errno);
    return {};
#endif
}

Result<void> write_file_data(archive *reader, const std::filesystem::path &path,
                             const ExtractLimits &limits, std::uint64_t compressed_size,
                             std::uint64_t &file_size, std::uint64_t &total_size)
{
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (!ec && std::filesystem::exists(status))
        return archive_error("解包文件已存在：" + path_to_utf8(path));

    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output)
        return make_error(ErrorCode::PermissionDenied, "无法创建解包文件：" + path_to_utf8(path),
                          "extract");
    std::array<char, 64 * 1024> buffer{};
    while (true) {
        const la_ssize_t count = archive_read_data(reader, buffer.data(), buffer.size());
        if (count < 0) {
            output.close();
            return archive_error("读取归档文件数据失败", reader);
        }
        if (count == 0)
            break;
        const auto amount = static_cast<std::uint64_t>(count);
        if (amount > limits.max_file_size - file_size ||
            amount > limits.max_total_size - total_size) {
            output.close();
            return archive_error("归档超过单文件或总展开字节限制");
        }
        file_size += amount;
        total_size += amount;
        if (ratio_exceeded(total_size, compressed_size, limits.max_compression_ratio)) {
            output.close();
            return archive_error("归档超过压缩比限制");
        }
        output.write(buffer.data(), static_cast<std::streamsize>(count));
        if (!output) {
            output.close();
            return make_error(ErrorCode::DiskFull, "写入解包文件失败：" + path_to_utf8(path),
                              "extract");
        }
    }
    output.close();
    if (!output)
        return make_error(ErrorCode::DiskFull, "关闭解包文件失败：" + path_to_utf8(path),
                          "extract");
    return {};
}

} // namespace

Result<ExtractResult> extract_archive(const std::filesystem::path &archive_path,
                                      const std::filesystem::path &dest,
                                      const ExtractLimits &limits)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(archive_path, ec))
        return make_error(ErrorCode::NotFound, "归档不存在：" + path_to_utf8(archive_path),
                            "extract");
    const auto compressed_size =
        static_cast<std::uint64_t>(std::filesystem::file_size(archive_path, ec));
    if (ec)
        return make_error(ErrorCode::Internal, "读取归档大小失败", "extract");
    auto zip_validated = validate_zip_end(archive_path, compressed_size);
    if (!zip_validated)
        return zip_validated.error();

    ArchivePtr reader(archive_read_new(), &archive_read_free);
    if (!reader)
        return make_error(ErrorCode::Internal, "无法创建归档读取器", "extract");
    archive_read_support_filter_none(reader.get());
    archive_read_support_filter_gzip(reader.get());
    archive_read_support_format_zip(reader.get());
    archive_read_support_format_tar(reader.get());
    // 窄入口在 Windows 上按系统 ACP 解释字节；POSIX 的窄串本就是 UTF-8，无宽入口对应符号。
#if defined(_WIN32)
    if (archive_read_open_filename_w(reader.get(), archive_path.wstring().c_str(), 64 * 1024) !=
        ARCHIVE_OK)
#else
    if (archive_read_open_filename(reader.get(), archive_path.string().c_str(), 64 * 1024) !=
        ARCHIVE_OK)
#endif
        return archive_error("无法打开归档", reader.get());

    auto prepared = prepare_destination(dest);
    if (!prepared)
        return prepared.error();
    auto fail = [&dest](Error error) -> Result<ExtractResult> {
        std::error_code ignored;
        std::filesystem::remove_all(dest, ignored);
        return error;
    };

    ExtractResult result;
    std::map<std::string, bool> entries;
    while (true) {
        archive_entry *entry = nullptr;
        const int status = archive_read_next_header(reader.get(), &entry);
        if (status == ARCHIVE_EOF)
            break;
        if (status != ARCHIVE_OK)
            return fail(archive_error("归档条目损坏或被截断", reader.get()));
        if (result.entries >= limits.max_entries)
            return fail(archive_error("归档条目数超过限制"));
        ++result.entries;

        const char *raw_name = archive_entry_pathname(entry);
        const char *raw_link = archive_entry_symlink(entry);
        const auto type = archive_entry_filetype(entry);
        const bool directory = type == AE_IFDIR;
        const bool link = raw_link != nullptr;
        if (!raw_name || archive_entry_hardlink(entry) ||
            (type != AE_IFREG && !directory && !(link && type == AE_IFLNK)))
            return fail(archive_error("归档包含链接或特殊文件"));
        auto normalized = normalize_entry(raw_name, directory && !link);
        if (!normalized)
            return fail(normalized.error());
        if (normalized.value().empty()) {
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return fail(archive_error("跳过归档根目录失败", reader.get()));
            continue;
        }

        const std::string key = conflict_key(normalized.value());
        auto conflict = check_conflict(entries, key, !directory || link);
        if (!conflict)
            return fail(conflict.error());
        const std::filesystem::path relative(normalized.value());
        auto parents = create_parent_directories(dest, relative);
        if (!parents)
            return fail(parents.error());
        const std::filesystem::path output_path = dest / relative;
        if (link) {
            if (!detail::kPayloadSymlinksAllowed)
                return fail(archive_error("当前平台归档不允许符号链接"));
            auto valid = detail::validate_link_target(relative,
                                                      std::filesystem::path(raw_link), "extract");
            if (!valid)
                return fail(valid.error());
            const auto status = std::filesystem::symlink_status(output_path, ec);
            if (!ec && std::filesystem::exists(status))
                return fail(archive_error("解包链接已存在：" + path_to_utf8(output_path)));
            ec.clear();
            std::filesystem::create_symlink(raw_link, output_path, ec);
            if (ec)
                return fail(make_error(ErrorCode::PermissionDenied,
                                       "创建归档符号链接失败：" + ec.message(), "extract", false,
                                       ec.value()));
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return fail(archive_error("跳过归档符号链接失败", reader.get()));
        } else if (directory) {
            std::filesystem::create_directory(output_path, ec);
            if (ec)
                return fail(make_error(ErrorCode::PermissionDenied,
                                       "创建归档目录失败：" + ec.message(), "extract", false,
                                       ec.value()));
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return fail(archive_error("跳过归档目录失败", reader.get()));
        } else {
            if (archive_entry_size(entry) < 0)
                return fail(archive_error("归档文件声明大小非法"));
            std::uint64_t file_size = 0;
            auto written = write_file_data(reader.get(), output_path, limits, compressed_size,
                                           file_size, result.expanded_size);
            if (!written)
                return fail(written.error());
            auto restored = apply_entry_permissions(output_path, entry);
            if (!restored)
                return fail(restored.error());
        }
        entries.emplace(key, !directory || link);
    }
    if (archive_read_close(reader.get()) != ARCHIVE_OK)
        return fail(archive_error("归档结尾校验失败", reader.get()));
    return result;
}

} // namespace relayup
