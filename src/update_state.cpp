#include "update_state.h"

#include "relayup/path_utf8.h"
#include "relayup/mini_json.h"

#include <fstream>
#include <sstream>

namespace relayup::detail {

std::filesystem::path state_file_path(const UpdateOptions &options)
{
    if (!options.state_file.empty())
        return options.state_file;
    if (!options.work_root.empty())
        return options.work_root / "update-state.json";
    return {};
}

Result<DowngradeState> read_downgrade_state(const std::filesystem::path &path)
{
    // 无法持久化时宁可报错，也不静默关闭防降级。
    if (path.empty())
        return make_error(ErrorCode::Internal,
                          "未配置 work_root/state_file，无法执行防降级检查", "check");

    std::error_code ec;
    if (!std::filesystem::exists(path, ec))
        return DowngradeState{};

    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::PermissionDenied,
                          "无法读取防降级状态：" + path.string(), "check");
    std::ostringstream buffer;
    buffer << input.rdbuf();

    auto parsed = json::parse(buffer.str());
    if (!parsed)
        return make_error(ErrorCode::Internal, "防降级状态文件损坏：" + path.string(), "check");
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::Internal, "防降级状态文件格式非法：" + path.string(),
                          "check");

    DowngradeState state;
    state.highest_build =
        root.find("highest_build") ? static_cast<int>(root.find("highest_build")->as_u64(0)) : 0;
    state.highest_version =
        root.find("highest_version") ? root.find("highest_version")->as_string() : "";
    state.skipped_build =
        root.find("skipped_build") ? static_cast<int>(root.find("skipped_build")->as_u64(0)) : 0;
    state.skipped_version =
        root.find("skipped_version") ? root.find("skipped_version")->as_string() : "";
    return state;
}

Result<void> write_downgrade_state(const std::filesystem::path &path, int build,
                                   std::string_view version, int skipped_build,
                                   std::string_view skipped_version)
{
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建防降级状态目录失败：" + ec.message(), "check", false, ec.value());

    json::Value root = json::Value::make_object();
    root.set("highest_build", json::Value::make_number(build));
    root.set("highest_version", json::Value::make_string(std::string(version)));
    if (skipped_build > 0) {
        root.set("skipped_build", json::Value::make_number(skipped_build));
        root.set("skipped_version", json::Value::make_string(std::string(skipped_version)));
    }

    const std::filesystem::path temp = path_with_suffix(path, ".tmp");
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied,
                              "无法写入防降级状态：" + temp.string(), "check");
        output << json::dump(root, 2);
        if (!output)
            return make_error(ErrorCode::Internal, "写入防降级状态失败：" + temp.string(),
                              "check");
    }

    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temp, path, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "替换防降级状态失败：" + ec.message(), "check",
                          false, ec.value());
    return {};
}


} // namespace relayup::detail
