#include "test_support.h"

#include "relayup/path_utf8.h"

namespace relayup_tests {
namespace {

class PathGuard {
public:
    PathGuard()
    {
        const char *value = std::getenv("PATH");
        if (value)
            old_ = value;
#ifdef _WIN32
        _putenv_s("PATH", "C:\\relayup-no-tools");
#else
        setenv("PATH", "/nonexistent/relayup-tools", 1);
#endif
    }
    ~PathGuard()
    {
#ifdef _WIN32
        _putenv_s("PATH", old_.c_str());
#else
        setenv("PATH", old_.c_str(), 1);
#endif
    }

private:
    std::string old_;
};

void check_normal_archives(const std::filesystem::path &root)
{
    const std::vector<TestArchiveEntry> entries = {
        {"dir/", "", "", '5'}, {"dir/a.txt", "alpha", "", '0'}, {"root.bin", "beta", "", '0'}};
    CHECK(make_zip_entries(root / "normal.zip", entries, true));
    CHECK(make_tar_entries(root / "normal.tar", entries));
    CHECK(make_tar_entries(root / "normal.tar.gz", entries, true));
    PathGuard no_system_archive_tools;
    for (const char *name : {"normal.zip", "normal.tar", "normal.tar.gz"}) {
        const auto dest = root / (std::string(name) + "-out");
        auto extracted = relayup::extract_archive(root / name, dest);
        CHECK(extracted.ok());
        CHECK(extracted.ok() && extracted.value().expanded_size == 9);
        CHECK(extracted.ok() && read_text(dest / "dir" / "a.txt") == "alpha");
        CHECK(extracted.ok() && read_text(dest / "root.bin") == "beta");
    }
}

void check_bad_paths(const std::filesystem::path &root)
{
    const std::vector<std::string> paths = {
        "/absolute", "C:/drive", "//server/share", "../escape", "a/../../escape",
        "..\\escape", "safe\\..\\escape", "\\\\server\\share"};
    for (std::size_t i = 0; i < paths.size(); ++i) {
        const auto archive = root / ("bad-path-" + std::to_string(i) + ".zip");
        const auto dest = root / ("bad-path-" + std::to_string(i));
        CHECK(make_zip_entries(archive, {{paths[i], "bad", "", '0'}}));
        auto extracted = relayup::extract_archive(archive, dest);
        CHECK(!extracted.ok());
        CHECK(!std::filesystem::exists(dest));
    }
}

void check_links_and_special_files(const std::filesystem::path &root)
{
    CHECK(make_zip_entries(root / "symlink.zip", {{"link", "../../escape", "", '2'}}));
    auto zip_link = relayup::extract_archive(root / "symlink.zip", root / "symlink-out");
    CHECK(!zip_link.ok());
    CHECK(!std::filesystem::exists(root / "symlink-out"));

#ifndef _WIN32
    // 安全的相对符号链接必须保留，macOS .app framework 依赖这种结构。
    CHECK(make_tar_entries(root / "safe-link.tar",
                           {{"target", "x", "", '0'}, {"link", "", "target", '2'}}));
    auto tar_out = relayup::extract_archive(root / "safe-link.tar", root / "safe-link-out");
    CHECK(tar_out.ok());
    CHECK(std::filesystem::is_symlink(root / "safe-link-out" / "link"));
    CHECK(read_text(root / "safe-link-out" / "link") == "x");

    // ZIP 的符号链接目标存放在文件数据里。
    CHECK(make_zip_entries(root / "safe-link.zip",
                           {{"target", "x", "", '0'}, {"link", "target", "", '2'}}));
    auto zip_out = relayup::extract_archive(root / "safe-link.zip", root / "safe-link-zip-out");
    CHECK(zip_out.ok());
    CHECK(std::filesystem::is_symlink(root / "safe-link-zip-out" / "link"));
#else
    CHECK(make_tar_entries(root / "symlink.tar",
                           {{"target", "x", "", '0'}, {"link", "", "target", '2'}}));
    CHECK(!relayup::extract_archive(root / "symlink.tar", root / "symlink-tar-out").ok());
#endif

    const std::vector<TestArchiveEntry> special = {
        {"target", "x", "", '0'},
        {"hard", "", "target", '1'},
        {"fifo", "", "", '6'}};
    for (std::size_t i = 1; i < special.size(); ++i) {
        const auto archive = root / ("special-" + std::to_string(i) + ".tar");
        const auto dest = root / ("special-" + std::to_string(i));
        CHECK(make_tar_entries(archive, {special[0], special[i]}));
        auto extracted = relayup::extract_archive(archive, dest);
        CHECK(!extracted.ok());
        CHECK(!std::filesystem::exists(dest));
    }
}

void check_conflicts(const std::filesystem::path &root)
{
    const std::vector<std::vector<TestArchiveEntry>> conflicts = {
        {{"a", "1", "", '0'}, {"a", "2", "", '0'}},
        {{"a/./b", "1", "", '0'}, {"a/b", "2", "", '0'}},
        {{"a//b", "1", "", '0'}, {"a/b", "2", "", '0'}},
        {{"a", "1", "", '0'}, {"a/b", "2", "", '0'}},
        {{"a/b", "1", "", '0'}, {"a", "2", "", '0'}},
        {{"a/", "", "", '5'}, {"a", "2", "", '0'}}};
    for (std::size_t i = 0; i < conflicts.size(); ++i) {
        const auto archive = root / ("conflict-" + std::to_string(i) + ".zip");
        const auto dest = root / ("conflict-" + std::to_string(i));
        CHECK(make_zip_entries(archive, conflicts[i]));
        auto extracted = relayup::extract_archive(archive, dest);
        CHECK(!extracted.ok());
        CHECK(!std::filesystem::exists(dest));
    }
#if defined(_WIN32) || defined(__APPLE__)
    CHECK(make_zip_entries(root / "case.zip",
                           {{"Readme", "1", "", '0'}, {"readme", "2", "", '0'}}));
    CHECK(!relayup::extract_archive(root / "case.zip", root / "case-out").ok());
#endif
}

void check_truncated(const std::filesystem::path &root)
{
    CHECK(make_zip_entries(root / "truncated-source.zip",
                           {{"file", std::string(8192, 'x'), "", '0'}}, true));
    std::string zip = read_text(root / "truncated-source.zip");
    zip.resize(zip.size() / 2);
    write_text(root / "truncated.zip", zip);
    auto bad_zip = relayup::extract_archive(root / "truncated.zip", root / "truncated-zip-out");
    CHECK(!bad_zip.ok());
    CHECK(!std::filesystem::exists(root / "truncated-zip-out"));

    CHECK(make_tar_entries(root / "truncated-source.tar",
                           {{"file", std::string(8192, 'x'), "", '0'}}));
    std::string tar = read_text(root / "truncated-source.tar");
    tar.resize(512 + 100);
    write_text(root / "truncated.tar", tar);
    auto bad_tar = relayup::extract_archive(root / "truncated.tar", root / "truncated-tar-out");
    CHECK(!bad_tar.ok());
    CHECK(!std::filesystem::exists(root / "truncated-tar-out"));

    std::string no_end = read_text(root / "truncated-source.tar");
    no_end.resize(no_end.size() - 1024);
    write_text(root / "no-end.tar", no_end);
    CHECK(!relayup::extract_archive(root / "no-end.tar", root / "no-end-out").ok());
    CHECK(!std::filesystem::exists(root / "no-end-out"));

    CHECK(make_tar_entries(root / "truncated-source.tar.gz",
                           {{"file", std::string(8192, 'x'), "", '0'}}, true));
    std::string gzip = read_text(root / "truncated-source.tar.gz");
    gzip.resize(gzip.size() - 5);
    write_text(root / "truncated.tar.gz", gzip);
    auto bad_gzip = relayup::extract_archive(root / "truncated.tar.gz", root / "gzip-out");
    CHECK(!bad_gzip.ok());
    CHECK(!std::filesystem::exists(root / "gzip-out"));
}

void check_limits(const std::filesystem::path &root)
{
    const std::vector<TestArchiveEntry> entries = {
        {"a", "12345", "", '0'}, {"b", "67890", "", '0'}};
    CHECK(make_zip_entries(root / "limits.zip", entries, true));
    relayup::ExtractLimits limits;
    limits.max_entries = 1;
    CHECK(!relayup::extract_archive(root / "limits.zip", root / "entries-out", limits).ok());
    CHECK(!std::filesystem::exists(root / "entries-out"));

    limits = {};
    limits.max_file_size = 4;
    CHECK(!relayup::extract_archive(root / "limits.zip", root / "file-out", limits).ok());
    CHECK(!std::filesystem::exists(root / "file-out"));

    limits = {};
    limits.max_total_size = 9;
    CHECK(!relayup::extract_archive(root / "limits.zip", root / "total-out", limits).ok());
    CHECK(!std::filesystem::exists(root / "total-out"));

    CHECK(make_zip_entries(root / "bomb.zip",
                           {{"zeros", std::string(1024 * 1024, '\0'), "", '0'}}, true));
    limits = {};
    limits.max_compression_ratio = 2;
    auto bomb = relayup::extract_archive(root / "bomb.zip", root / "bomb-out", limits);
    CHECK(!bomb.ok());
    CHECK(!std::filesystem::exists(root / "bomb-out"));
}

void check_manifest_expanded_size(const std::filesystem::path &root)
{
    const auto feed = root / "feed";
    CHECK(make_zip_entries(feed / "app.zip", {{"app", "12345", "", '0'}}, true));
    auto hash = relayup::sha256_file(feed / "app.zip");
    CHECK(hash.ok());
    if (!hash.ok())
        return;
    const std::string prefix =
        R"({"version":"2.0.0","build":2,"artifact":{"url":"app.zip")";
    const std::string suffix = R"(,"sha256":")" + hash.value() + R"(","archive":true)";
    auto missing = relayup::parse_manifest(prefix + suffix + "}}");
    CHECK(!missing.ok());

    const std::string manifest_payload = prefix + suffix + R"(,"expanded_size":6}})";
    const auto feed_key = make_feed_key();
    write_text(feed / "manifest.json", make_sealed_manifest(manifest_payload, feed_key));
    relayup::UpdateOptions options;
    options.product = "archive-size";
    options.work_root = root / "work";
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(feed),
                                   make_feed_verifier(feed_key));
    auto checked = manager.check("1.0.0", 1);
    if (!checked.ok())
        std::cerr << "expanded-size check error: " << checked.error().message << '\n'
                  << manifest_payload << '\n';
    CHECK(checked.ok());
    if (checked.ok()) {
        auto staged = manager.download_and_stage(checked.value().info);
        CHECK(!staged.ok());
        CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::HashMismatch);
        CHECK(!std::filesystem::exists(root / "work" / "stage-2.0.0" / "payload"));
    }
}

void check_non_ascii_archive_path(const std::filesystem::path &root)
{
    // 被修的边是 extract_archive 内部把 archive_path 转成窄串，所以用例必须真走窄串构造：
    // 目录名用 UTF-8 窄字节经 path_from_utf8 落成 path，POSIX 上两侧同形、en-US 码页下才见分晓。
    const std::string cjk_dir = "\xe5\xae\x89\xe8\xa3\x85\xe7\x9b\xae\xe5\xbd\x95"; // 安装目录
    const auto dir = root / relayup::path_from_utf8(cjk_dir);
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    CHECK(!ec);
    if (ec)
        return;

    const auto archive = dir / "normal.zip";
    CHECK(make_zip_entries(archive, {{"dir/a.txt", "alpha", "", '0'}, {"root.bin", "beta", "", '0'}}));
    const auto dest = root / "non-ascii-out";
    auto extracted = relayup::extract_archive(archive, dest);
    if (!extracted.ok())
        std::cerr << "非 ACP 归档路径解包失败：" << extracted.error().message << "\n";
    CHECK(extracted.ok());
    CHECK(extracted.ok() && read_text(dest / "dir" / "a.txt") == "alpha");
    CHECK(extracted.ok() && read_text(dest / "root.bin") == "beta");

    // 展示面同源：错误消息里的路径要是 UTF-8 原文，窄串按码页解释时非 ASCII 目录会被换成 '?'。
    auto missing = relayup::extract_archive(dir / "absent.zip", root / "non-ascii-missing");
    CHECK(!missing.ok());
    CHECK(!missing.ok() && missing.error().message.find(cjk_dir) != std::string::npos);
    CHECK(!std::filesystem::exists(root / "non-ascii-missing"));
}

} // namespace

void test_archive_security()
{
    const auto root = make_temp("archive-security");
    check_normal_archives(root);
    check_bad_paths(root);
    check_links_and_special_files(root);
    check_conflicts(root);
    check_truncated(root);
    check_limits(root);
    check_manifest_expanded_size(root);
    check_non_ascii_archive_path(root);
    remove_tree(root);
}

} // namespace relayup_tests
