#pragma once

#include "relayup/result.h"

#include <filesystem>
#include <string>
#include <string_view>

namespace relayup::detail {

// Windows 更新包不允许出现符号链接/reparse point；POSIX 上只保留
// 目标为相对路径且不逃逸更新根目录的链接（macOS .app framework 常见）。
#ifdef _WIN32
inline constexpr bool kPayloadSymlinksAllowed = false;
#else
inline constexpr bool kPayloadSymlinksAllowed = true;
#endif

// 校验链接目标：必须是非空相对路径，不得包含反斜杠/盘符/绝对路径，
// 并且相对于链接所在目录解析后不能逃逸更新根目录。
inline Result<void> validate_link_target(const std::filesystem::path &link_relative,
                                         const std::filesystem::path &target,
                                         std::string_view stage)
{
    if (target.empty())
        return make_error(ErrorCode::InvalidManifest, "符号链接目标为空", std::string(stage));
    if (target.is_absolute() || target.has_root_name() || target.has_root_directory())
        return make_error(ErrorCode::InvalidManifest,
                          "符号链接目标必须是相对路径：" + target.generic_string(),
                          std::string(stage));
    const std::string text = target.generic_string();
    if (text.find('\\') != std::string::npos)
        return make_error(ErrorCode::InvalidManifest,
                          "符号链接目标不允许包含反斜杠：" + text, std::string(stage));

    const auto resolved = (link_relative.parent_path() / target).lexically_normal();
    if (resolved.empty())
        return make_error(ErrorCode::InvalidManifest, "符号链接目标为空", std::string(stage));
    if (resolved.is_absolute() || resolved.has_root_name())
        return make_error(ErrorCode::InvalidManifest,
                          "符号链接目标不能是绝对路径：" + text, std::string(stage));
    for (const auto &part : resolved) {
        if (part == "..")
            return make_error(ErrorCode::InvalidManifest,
                              "符号链接目标逃逸更新根目录：" + text, std::string(stage));
    }
    if (resolved == link_relative)
        return make_error(ErrorCode::InvalidManifest,
                          "符号链接不能指向自身：" + text, std::string(stage));
    return {};
}

// 写入/删除前确认路径的所有父目录都是真实目录，避免通过已存在的符号链接
// 把操作带到更新根目录之外。
inline Result<void> ensure_no_symlink_parent(const std::filesystem::path &root,
                                             const std::filesystem::path &relative,
                                             std::string_view stage)
{
    std::error_code ec;
    const auto root_status = std::filesystem::symlink_status(root, ec);
    if (!ec && std::filesystem::is_symlink(root_status))
        return make_error(ErrorCode::InvalidManifest,
                          "更新根目录不能是符号链接：" + root.generic_string(),
                          std::string(stage));

    std::filesystem::path current = root;
    for (const auto &part : relative.parent_path()) {
        if (part.empty() || part == ".")
            continue;
        current /= part;
        const auto status = std::filesystem::symlink_status(current, ec);
        if (ec) {
            if (ec == std::errc::no_such_file_or_directory)
                return {};
            return make_error(ErrorCode::Internal,
                              "检查路径失败：" + current.generic_string(), std::string(stage),
                              false, ec.value());
        }
        if (std::filesystem::is_symlink(status))
            return make_error(ErrorCode::InvalidManifest,
                              "路径父目录是符号链接：" + current.generic_string(),
                              std::string(stage));
        if (std::filesystem::exists(status) && !std::filesystem::is_directory(status))
            return make_error(ErrorCode::InvalidManifest,
                              "路径父级不是目录：" + current.generic_string(),
                              std::string(stage));
    }
    return {};
}

inline Result<void> copy_symlink(const std::filesystem::path &source,
                                 const std::filesystem::path &destination,
                                 const std::filesystem::path &relative,
                                 std::string_view stage)
{
    if (!kPayloadSymlinksAllowed)
        return make_error(ErrorCode::InvalidManifest,
                          "当前平台更新包不允许符号链接：" + source.generic_string(),
                          std::string(stage));

    std::error_code ec;
    const auto target = std::filesystem::read_symlink(source, ec);
    if (ec)
        return make_error(ErrorCode::Internal,
                          "读取符号链接失败：" + source.generic_string(), std::string(stage),
                          false, ec.value());
    auto valid = validate_link_target(relative, target, stage);
    if (!valid)
        return valid.error();

    if (!destination.parent_path().empty()) {
        std::filesystem::create_directories(destination.parent_path(), ec);
        if (ec)
            return make_error(ErrorCode::PermissionDenied,
                              "创建符号链接父目录失败：" + ec.message(), std::string(stage),
                              false, ec.value());
    }
    std::filesystem::create_symlink(target, destination, ec);
    if (ec)
        return make_error(ErrorCode::Internal,
                          "创建符号链接失败：" + destination.generic_string() + " -> " +
                              target.generic_string(),
                          std::string(stage), false, ec.value());
    return {};
}

} // namespace relayup::detail
