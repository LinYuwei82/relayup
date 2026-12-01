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
        root.find("highest_build") ? static_cast<std::int64_t>(root.find("highest_build")->as_u64(0)) : 0;
    state.highest_version =
        root.find("highest_version") ? root.find("highest_version")->as_string() : "";
    state.skipped_build =
        root.find("skipped_build") ? static_cast<std::int64_t>(root.find("skipped_build")->as_u64(0)) : 0;
    state.skipped_version =
        root.find("skipped_version") ? root.find("skipped_version")->as_string() : "";
    return state;
}

Result<void> write_downgrade_state(const std::filesystem::path &path, std::int64_t build,
                                   std::string_view version, std::int64_t skipped_build,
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

std::filesystem::path applied_build_state_path(const std::filesystem::path &work_root)
{
    if (work_root.empty())
        return {};
    return work_root / "applied-build.json";
}

Result<AppliedBuildState> read_applied_build_state(const std::filesystem::path &path)
{
    if (path.empty())
        return AppliedBuildState{};

    std::error_code ec;
    if (!std::filesystem::exists(path, ec))
        return AppliedBuildState{};

    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::PermissionDenied,
                          "无法读取已安装 build 状态：" + path.string(), "apply");
    std::ostringstream buffer;
    buffer << input.rdbuf();

    auto parsed = json::parse(buffer.str());
    if (!parsed || !parsed.value().is_object())
        return make_error(ErrorCode::InvalidJournal,
                          "已安装 build 状态文件损坏：" + path.string(), "apply");
    const json::Value &root = parsed.value();
    AppliedBuildState state;
    state.product =
        root.find("product") ? root.find("product")->as_string() : "";
    state.build =
        root.find("build") ? static_cast<std::int64_t>(root.find("build")->as_u64(0)) : 0;
    state.version =
        root.find("version") ? root.find("version")->as_string() : "";
    state.update_id =
        root.find("update_id") ? root.find("update_id")->as_string() : "";
    if (state.build <= 0 || state.product.empty())
        return make_error(ErrorCode::InvalidJournal,
                          "已安装 build 状态文件缺少 product/build：" + path.string(), "apply");
    return state;
}

Result<void> write_applied_build_state(const std::filesystem::path &path,
                                       const AppliedBuildState &state)
{
    if (path.empty())
        return {};
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建已安装 build 状态目录失败：" + ec.message(), "apply", false,
                          ec.value());

    json::Value root = json::Value::make_object();
    root.set("product", json::Value::make_string(state.product));
    root.set("build", json::Value::make_number(state.build));
    root.set("version", json::Value::make_string(state.version));
    root.set("update_id", json::Value::make_string(state.update_id));

    const std::filesystem::path temp = path_with_suffix(path, ".tmp");
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied,
                              "无法写入已安装 build 状态：" + temp.string(), "apply");
        output << json::dump(root, 2);
        output.flush();
        if (!output)
            return make_error(ErrorCode::Internal,
                              "写入已安装 build 状态失败：" + temp.string(), "apply");
    }

    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temp, path, ec);
    if (ec) {
        std::filesystem::remove(temp, ec);
        return make_error(ErrorCode::Internal,
                          "替换已安装 build 状态失败：" + ec.message(), "apply", false,
                          ec.value());
    }
    return {};
}

} // namespace relayup::detail
