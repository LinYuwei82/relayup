#include "relayup/journal.h"

#include "relayup/mini_json.h"

#include <fstream>
#include <sstream>

namespace relayup {
namespace {

json::Value path_value(const std::string &path)
{
    return json::Value::make_string(path);
}

} // namespace

Result<Journal> parse_journal(std::string_view json_text)
{
    auto parsed = json::parse(json_text);
    if (!parsed)
        return parsed.error();
    const json::Value &root = parsed.value();
    if (!root.is_object())
        return make_error(ErrorCode::InvalidJournal, "journal 根节点必须是对象", "journal");

    Journal journal;
    journal.schema = static_cast<int>(root.find("schema") ? root.find("schema")->as_u64(1) : 1);
    journal.product = root.find("product") ? root.find("product")->as_string() : "";
    journal.install_root = root.find("install_root") ? root.find("install_root")->as_string() : "";
    journal.staging_root = root.find("staging_root") ? root.find("staging_root")->as_string() : "";
    journal.backup_root = root.find("backup_root") ? root.find("backup_root")->as_string() : "";
    journal.from_version = root.find("from_version") ? root.find("from_version")->as_string() : "";
    journal.to_version = root.find("to_version") ? root.find("to_version")->as_string() : "";
    journal.artifact_sha256 =
        root.find("artifact_sha256") ? root.find("artifact_sha256")->as_string() : "";
    journal.artifact_size = root.find("artifact_size") ? root.find("artifact_size")->as_u64(0) : 0;
    journal.archive_sha256 =
        root.find("archive_sha256") ? root.find("archive_sha256")->as_string() : "";
    journal.archive_size = root.find("archive_size") ? root.find("archive_size")->as_u64(0) : 0;
    journal.install_mode =
        root.find("install_mode") ? root.find("install_mode")->as_string("tree") : "tree";
    journal.payload_file =
        root.find("payload_file") ? root.find("payload_file")->as_string() : "";
    journal.relaunch_exe = root.find("relaunch_exe") ? root.find("relaunch_exe")->as_string() : "";
    journal.health_file = root.find("health_file") ? root.find("health_file")->as_string() : "";
    journal.require_platform_signature =
        root.find("require_platform_signature")
            ? root.find("require_platform_signature")->as_bool(false)
            : false;
    journal.require_notarization = root.find("require_notarization")
                                       ? root.find("require_notarization")->as_bool(false)
                                       : false;
    journal.require_signing_identity =
        root.find("require_signing_identity")
            ? root.find("require_signing_identity")->as_bool(false)
            : false;
    journal.manifest_raw = root.find("manifest_raw") ? root.find("manifest_raw")->as_string() : "";
    journal.manifest_signature = root.find("manifest_signature")
                                     ? root.find("manifest_signature")->as_string()
                                     : "";
    journal.manifest_key_id =
        root.find("manifest_key_id") ? root.find("manifest_key_id")->as_string() : "";
    journal.state = root.find("state") ? root.find("state")->as_string("prepared") : "prepared";

    if (const json::Value *from_build = root.find("from_build"))
        journal.from_build = static_cast<int>(from_build->as_u64(0));
    if (const json::Value *to_build = root.find("to_build"))
        journal.to_build = static_cast<int>(to_build->as_u64(0));

    if (const json::Value *args = root.find("relaunch_args"); args && args->is_array()) {
        for (const auto &arg : args->children) {
            if (!arg.is_string())
                return make_error(ErrorCode::InvalidJournal, "relaunch_args 必须是字符串数组",
                                  "journal");
            journal.relaunch_args.push_back(arg.string);
        }
    }

    if (journal.install_mode != "tree" && journal.install_mode != "file")
        return make_error(ErrorCode::InvalidJournal,
                          "journal install_mode 必须是 tree 或 file", "journal");
    if (journal.install_mode == "file" && journal.payload_file.empty())
        return make_error(ErrorCode::InvalidJournal,
                          "单文件 journal 缺少 payload_file", "journal");
    if (journal.install_root.empty() || journal.staging_root.empty() ||
        journal.to_version.empty() || journal.artifact_sha256.empty()) {
        return make_error(ErrorCode::InvalidJournal,
                          "journal 缺少 install_root/staging_root/to_version/artifact_sha256",
                          "journal");
    }
    return journal;
}

std::string serialize_journal(const Journal &journal)
{
    json::Value root = json::Value::make_object();
    root.set("schema", json::Value::make_number(journal.schema));
    root.set("product", json::Value::make_string(journal.product));
    root.set("install_root", path_value(journal.install_root));
    root.set("staging_root", path_value(journal.staging_root));
    root.set("backup_root", path_value(journal.backup_root));
    root.set("from_version", json::Value::make_string(journal.from_version));
    root.set("from_build", json::Value::make_number(journal.from_build));
    root.set("to_version", json::Value::make_string(journal.to_version));
    root.set("to_build", json::Value::make_number(journal.to_build));
    root.set("artifact_sha256", json::Value::make_string(journal.artifact_sha256));
    root.set("artifact_size", json::Value::make_number(static_cast<double>(journal.artifact_size)));
    root.set("archive_sha256", json::Value::make_string(journal.archive_sha256));
    root.set("archive_size", json::Value::make_number(static_cast<double>(journal.archive_size)));
    root.set("install_mode", json::Value::make_string(journal.install_mode));
    root.set("payload_file", json::Value::make_string(journal.payload_file));
    root.set("relaunch_exe", json::Value::make_string(journal.relaunch_exe));
    root.set("health_file", json::Value::make_string(journal.health_file));
    root.set("require_platform_signature",
             json::Value::make_bool(journal.require_platform_signature));
    root.set("require_notarization", json::Value::make_bool(journal.require_notarization));
    root.set("require_signing_identity",
             json::Value::make_bool(journal.require_signing_identity));
    root.set("manifest_raw", json::Value::make_string(journal.manifest_raw));
    root.set("manifest_signature", json::Value::make_string(journal.manifest_signature));
    root.set("manifest_key_id", json::Value::make_string(journal.manifest_key_id));
    root.set("state", json::Value::make_string(journal.state));

    json::Value args = json::Value::make_array();
    for (const auto &arg : journal.relaunch_args)
        args.children.push_back(json::Value::make_string(arg));
    root.set("relaunch_args", std::move(args));

    return json::dump(root);
}

Result<void> write_journal(const Journal &journal, const std::filesystem::path &path)
{
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
        return make_error(ErrorCode::PermissionDenied,
                          "创建 journal 目录失败：" + ec.message(), "journal", false, ec.value());

    const std::filesystem::path temp = path.string() + ".tmp";
    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output)
            return make_error(ErrorCode::PermissionDenied, "无法写入 journal：" + temp.string(),
                              "journal");
        const std::string text = serialize_journal(journal);
        output.write(text.data(), static_cast<std::streamsize>(text.size()));
        if (!output)
            return make_error(ErrorCode::Internal, "写入 journal 失败：" + temp.string(),
                              "journal");
    }

    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temp, path, ec);
    if (ec)
        return make_error(ErrorCode::Internal, "替换 journal 失败：" + ec.message(), "journal",
                          false, ec.value());
    return {};
}

Result<Journal> read_journal(const std::filesystem::path &path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input)
        return make_error(ErrorCode::NotFound, "无法读取 journal：" + path.string(), "journal");
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return parse_journal(buffer.str());
}

} // namespace relayup
