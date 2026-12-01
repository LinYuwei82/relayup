#include "test_support.h"

#include "relayup/path_utf8.h"

#include <fstream>
#include <string>
#include <vector>

namespace relayup_tests {
namespace {

// 向量文件里的 platforms 取值为 unix / linux / windows / macos。
bool host_matches_platform(const std::string &platform)
{
#ifdef _WIN32
    return platform == "windows";
#elif defined(__linux__)
    return platform == "linux" || platform == "unix";
#elif defined(__APPLE__)
    return platform == "unix" || platform == "macos";
#else
    return platform == "unix";
#endif
}

bool vector_runs_on_host(const relayup::json::Value &vector)
{
    const relayup::json::Value *platforms = vector.find("platforms");
    if (platforms == nullptr || !platforms->is_array() || platforms->children.empty())
        return true;
    for (const auto &platform : platforms->children) {
        if (platform.is_string() && host_matches_platform(platform.string))
            return true;
    }
    return false;
}

// 探针文件只用于判定文件系统是否区分大小写，物化前删除，不参与哈希。
bool filesystem_is_case_sensitive(const std::filesystem::path &root)
{
    const auto probe = root / "CaseSensitivityProbe";
    {
        std::ofstream out(probe, std::ios::binary | std::ios::trunc);
        if (!out)
            return true; // 探测失败时按区分大小写处理，让后续条目自行暴露真实错误。
    }
    std::error_code ec;
    const bool sensitive = !std::filesystem::exists(root / "casesensitivityprobe", ec);
    std::filesystem::remove(probe, ec);
    return sensitive;
}

bool decode_entry_path(const relayup::json::Value &entry, std::string &path)
{
    if (const auto *text = entry.find("path")) {
        if (!text->is_string())
            return false;
        path = text->as_string();
        return true;
    }
    const auto *encoded = entry.find("path_b64");
    if (encoded == nullptr || !encoded->is_string())
        return false;
    auto decoded = relayup::base64_decode(encoded->as_string());
    if (!decoded.ok())
        return false;
    path.assign(decoded.value().begin(), decoded.value().end());
    return true;
}

bool materialize_vector(const std::filesystem::path &root,
                        const relayup::json::Value &vector, std::string &error)
{
    const auto *entries = vector.find("entries");
    if (entries == nullptr || !entries->is_array()) {
        error = "entries 缺失或不是数组";
        return false;
    }
    for (const auto &entry : entries->children) {
        const auto *type = entry.find("type");
        std::string relative;
        if (type == nullptr || !type->is_string() || !decode_entry_path(entry, relative)) {
            error = "条目缺少 type/path";
            return false;
        }
        // path 字段是 UTF-8；POSIX 上 path_from_utf8 原样保留字节，
        // 因此非法 UTF-8 文件名也能按原始字节物化。
        const auto target = root / relayup::path_from_utf8(relative);
        std::error_code ec;
        if (type->as_string() == "dir") {
            std::filesystem::create_directories(target, ec);
        } else if (type->as_string() == "file") {
            std::filesystem::create_directories(target.parent_path(), ec);
            const auto *content = entry.find("content_b64");
            if (content == nullptr || !content->is_string()) {
                error = "文件条目缺少 content_b64";
                return false;
            }
            auto decoded = relayup::base64_decode(content->as_string());
            if (!decoded.ok()) {
                error = "content_b64 解码失败";
                return false;
            }
            std::ofstream out(target, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char *>(decoded.value().data()),
                      static_cast<std::streamsize>(decoded.value().size()));
            out.close();
            if (!out) {
                error = "写入文件失败：" + relative;
                return false;
            }
        } else if (type->as_string() == "symlink") {
            const auto *link = entry.find("target");
            if (link == nullptr || !link->is_string()) {
                error = "链接条目缺少 target";
                return false;
            }
            std::filesystem::create_directories(target.parent_path(), ec);
            if (!ec)
                std::filesystem::create_symlink(
                    relayup::path_from_utf8(link->as_string()), target, ec);
        } else {
            error = "未知条目类型：" + type->as_string();
            return false;
        }
        if (ec) {
            error = "创建 " + relative + " 失败：" + ec.message();
            return false;
        }
    }
    return true;
}

} // namespace

// relayup-rs 维护的共享树哈希向量：协议定义见
// https://github.com/LinYuwei82/relayup-rs/blob/main/docs/tree-hash-protocol.md，
// 这里逐组物化 entries 后与 expected.cpp（向量唯一真值）逐字节比对。
void test_tree_hash_vectors()
{
    const auto is_file = [](const std::filesystem::path &path) {
        std::error_code ec;
        return std::filesystem::is_regular_file(path, ec);
    };

    std::filesystem::path vectors_path;
    const char *from_env = std::getenv("RELAYUP_TREE_HASH_VECTORS");
    const bool env_set = from_env != nullptr && *from_env != '\0';
    // 显式指定的路径（环境变量或 -D 覆盖默认值）缺失时必须失败；
    // 只有默认位置缺失才允许按现有惯例跳过。
    if (env_set) {
        if (!is_file(from_env)) {
            std::cerr << "RELAYUP_TREE_HASH_VECTORS 指向的向量文件不存在: " << from_env << "\n";
            CHECK(false);
            return;
        }
        vectors_path = from_env;
    }
#ifdef RELAYUP_TREE_HASH_VECTORS
    const std::filesystem::path builtin_vectors = RELAYUP_TREE_HASH_VECTORS;
    if (vectors_path.empty() && is_file(builtin_vectors))
        vectors_path = builtin_vectors;
#ifdef RELAYUP_TREE_HASH_VECTORS_EXPLICIT
    if (vectors_path.empty()) {
        std::cerr << "构建期指定的树哈希向量文件不存在: " << builtin_vectors.string() << "\n";
        CHECK(false);
        return;
    }
#endif
#endif
    // 从仓库根目录直接运行测试二进制时的相对路径兜底。
    if (vectors_path.empty()) {
        for (const auto &candidate : {std::filesystem::path(
                                          "relayup-rs/crates/relayup-core/tests/vectors/"
                                          "tree_hash_vectors.json"),
                                      std::filesystem::path(
                                          "../relayup-rs/crates/relayup-core/tests/vectors/"
                                          "tree_hash_vectors.json")}) {
            if (is_file(candidate)) {
                vectors_path = candidate;
                break;
            }
        }
    }
    if (vectors_path.empty()) {
        std::cerr << "[skip] 未找到 relayup-rs 的树哈希共享向量，跳过跨实现一致性校验\n";
        return;
    }

    auto parsed = relayup::json::parse(read_text(vectors_path));
    CHECK(parsed.ok());
    if (!parsed.ok())
        return;
    const relayup::json::Value *vectors = parsed.value().find("vectors");
    CHECK(vectors != nullptr && vectors->is_array());
    if (vectors == nullptr || !vectors->is_array())
        return;
    CHECK(!vectors->children.empty());

    int compared = 0;
    int skipped = 0;
    for (const auto &vector : vectors->children) {
        const relayup::json::Value *name_value = vector.find("name");
        const std::string name = name_value != nullptr ? name_value->as_string() : "<unnamed>";
        const relayup::json::Value *expected_value = vector.find("expected");
        const relayup::json::Value *expected =
            expected_value != nullptr ? expected_value->find("cpp") : nullptr;
        CHECK(expected != nullptr && expected->is_string());
        if (expected == nullptr || !expected->is_string())
            continue;

        if (!vector_runs_on_host(vector)) {
            ++skipped;
            std::cerr << "[skip] 树哈希向量 " << name << "：当前平台不适用\n";
            continue;
        }

        const auto root = make_temp("tree-vector-" + name);
        const relayup::json::Value *case_requirement = vector.find("requires_case_sensitive_fs");
        if (case_requirement != nullptr && case_requirement->as_bool() &&
            !filesystem_is_case_sensitive(root)) {
            ++skipped;
            std::cerr << "[skip] 树哈希向量 " << name << "：文件系统不区分大小写\n";
            remove_tree(root);
            continue;
        }

        std::string error;
        if (!materialize_vector(root, vector, error)) {
            std::cerr << "树哈希向量 " << name << " 物化失败: " << error << "\n";
            CHECK(false);
            remove_tree(root);
            continue;
        }

        // 已物化即计入比对；失败由下面的 CHECK 单独报告，避免同一条向量重复计数失败。
        ++compared;
        auto digest = relayup::sha256_tree(root);
        if (!digest.ok()) {
            std::cerr << "树哈希向量 " << name << " 计算失败: " << digest.error().message << "\n";
            CHECK(false);
        } else if (digest.value() != expected->as_string()) {
            std::cerr << "树哈希向量 " << name << " 不一致: 期望 " << expected->as_string()
                      << " 实际 " << digest.value() << "\n";
            CHECK(false);
        }
        remove_tree(root);
    }
    // 每条适用向量都必须被真正比对，避免字段缺失或物化失败时静默少跑。
    CHECK(compared > 0);
    CHECK(compared + skipped == static_cast<int>(vectors->children.size()));
}

} // namespace relayup_tests
