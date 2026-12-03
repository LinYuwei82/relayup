#include "test_support.h"

#include "relayup/path_utf8.h"

namespace relayup_tests {

void test_archive_extraction()
{
    const auto root = make_temp("archive");
    const std::string content = "archived-content";
    write_text(root / "app.bin", content);
    const auto archive = root / "app.zip";
    CHECK(make_zip(root / "app.bin", archive));

    const auto dest = root / "extract";
    auto extracted = relayup::extract_archive(archive, dest);
    CHECK(extracted.ok());
    CHECK(extracted.ok() && read_text(dest / "app.bin") == content);

    remove_tree(root);
}

void test_archive_preserves_executable_bit()
{
    const auto root = make_temp("archive-exec");
    const auto archive = root / "app.tar.gz";
    CHECK(make_tar_entries(archive,
                           {{"bin/tool", "#!/bin/sh\nexit 0\n", "", '0', 0755}},
                           true));
    auto extracted = relayup::extract_archive(archive, root / "extract");
    CHECK(extracted.ok());
#ifndef _WIN32
    std::error_code ec;
    const auto perms =
        std::filesystem::status(root / "extract" / "bin" / "tool", ec).permissions();
    CHECK(!ec && (perms & std::filesystem::perms::owner_exec) != std::filesystem::perms::none);
#endif
    remove_tree(root);
}

void test_manager_archive_journal()
{
    const auto root = make_temp("manager-archive");
    const std::string content = "archived-app";
    const auto source_root = root / "feed";
    const auto payload_file = root / "app.bin";
    write_text(payload_file, content);
    const auto archive = source_root / "app.zip";
    CHECK(make_zip(payload_file, archive));

    auto archive_hash = relayup::sha256_file(archive);
    CHECK(archive_hash.ok());
    const std::uint64_t archive_size =
        static_cast<std::uint64_t>(std::filesystem::file_size(archive));
    const auto feed_key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.1.0","build":2,"artifact":{)"
        R"("url":"app.zip","size":)" + std::to_string(archive_size) +
        R"(,"sha256":")" + archive_hash.value() +
        R"(","signature":"test-signature","archive":true,"expanded_size":)" +
        std::to_string(content.size()) + "}}";
    write_text(source_root / "manifest.json",
               make_sealed_manifest(manifest_payload, feed_key));

    std::filesystem::create_directories(root / "install");
    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = root / "install";
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto verifier = make_feed_verifier(feed_key);
    relayup::UpdateManager manager(options,
                                   std::make_unique<relayup::FileSystemProvider>(source_root),
                                   verifier);
    auto checked = manager.check("1.0.0", 1);
    CHECK(checked.ok());
    if (checked.ok()) {
        auto staged = manager.download_and_stage(checked.value().info);
        CHECK(staged.ok());
        if (staged.ok()) {
            CHECK(staged.value().payload.filename() == "payload");
            CHECK(read_text(staged.value().payload / "app.bin") == content);
            CHECK(staged.value().journal.archive_sha256 == archive_hash.value());
            CHECK(staged.value().journal.archive_size == archive_size);
            CHECK(staged.value().journal.archive_expanded_size &&
                  *staged.value().journal.archive_expanded_size == content.size());
            auto tree_hash = relayup::sha256_tree(staged.value().payload);
            CHECK(tree_hash.ok());
            CHECK(tree_hash.ok() &&
                  staged.value().journal.artifact_sha256 == tree_hash.value());
        }
    }

    remove_tree(root);
}

void test_delta_update()
{
    const auto root = make_temp("delta");
    const auto feed = root / "feed";
    const auto install = root / "install";

    // 旧安装目录：app 旧内容、保留 keep、待删除 gone。
    write_text(install / "app.txt", "old");
    write_text(install / "keep.txt", "keep");
    write_text(install / "gone.txt", "gone");

    // 目标目录树 = 完整产物；增量执行后必须与它的哈希一致。
    const auto full = feed / "payload";
    write_text(full / "app.txt", "new");
    write_text(full / "keep.txt", "keep");
    write_text(full / "added.txt", "added");
    auto target_hash = relayup::sha256_tree(full);
    CHECK(target_hash.ok());

    // 增量文件。
    write_text(feed / "delta" / "app.txt", "new");
    write_text(feed / "delta" / "added.txt", "added");
    const std::string app_hash = relayup::sha256_hex("new");
    const std::string added_hash = relayup::sha256_hex("added");

    auto artifact_json = [&](const std::string &url, int base_build) {
        return R"("artifact":{)" R"("url":")" + url +
               R"(","size":0,"sha256":")" + target_hash.value() +
               R"(","signature":"test-signature","delta":{)"
               R"("base_build":)" + std::to_string(base_build) + R"(,"files":[)"
               R"({"path":"app.txt","url":"delta/app.txt","size":3,"sha256":")" +
               app_hash + R"("},)"
               R"({"path":"added.txt","url":"delta/added.txt","size":5,"sha256":")" +
               added_hash + R"("}],"deletes":["gone.txt"]}})";
    };

    const auto feed_key = make_feed_key();
    auto sealed = [&](const std::string &payload) {
        return make_sealed_manifest(payload, feed_key);
    };

    auto make_options = [&](const std::string &name) {
        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = root / name;
        options.install_root = install;
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
            return options;
    };

    // 1. base_build 匹配：只下载增量文件，结果为完整目标树。
    {
        write_text(feed / "manifest.json",
                   sealed(R"({"version":"1.3.0","build":3,)" + artifact_json("payload", 2) +
                          "}"));
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-delta"),
            std::make_unique<relayup::FileSystemProvider>(feed),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.2.0", 2);
        if (!checked.ok())
            std::cerr << "delta check error: " << checked.error().message << "\n";
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.txt") == "new");
            CHECK(staged.ok() && read_text(staged.value().payload / "added.txt") == "added");
            CHECK(staged.ok() && read_text(staged.value().payload / "keep.txt") == "keep");
            CHECK(staged.ok() &&
                  !std::filesystem::exists(staged.value().payload / "gone.txt"));
            CHECK(staged.ok() &&
                  staged.value().journal.artifact_sha256 == target_hash.value());
        }
    }

    // 2. base_build 不匹配：回退全量产物。
    {
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-fallback"),
            std::make_unique<relayup::FileSystemProvider>(feed),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.2.0", 1);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.txt") == "new");
            CHECK(staged.ok() && read_text(staged.value().payload / "added.txt") == "added");
            CHECK(staged.ok() &&
                  !std::filesystem::exists(staged.value().payload / "gone.txt"));
        }
    }

    // 3. 只有增量、没有全量回退且基线不匹配：必须失败。
    {
        const auto feed2 = root / "feed-delta-only";
        write_text(feed2 / "manifest.json",
                   sealed(R"({"version":"1.4.0","build":4,)" + artifact_json("", 2) + "}"));
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-no-fallback"),
            std::make_unique<relayup::FileSystemProvider>(feed2),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.2.0", 1);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(!staged.ok());
            CHECK(!staged.ok() &&
                  staged.error().code == relayup::ErrorCode::InvalidManifest);
        }
    }

    remove_tree(root);
}

// 增量清单里的 files[].path / deletes 是 UTF-8 字节；在 Windows 上若按 ANSI
// 解释，会写出乱码文件名并导致最终 HashMismatch。这里的 setup 与断言也都用
// path_from_utf8 构造路径，避免测试自身被同一问题掩盖。
void test_delta_unicode_paths()
{
    const auto root = make_temp("delta-utf8");
    const auto feed = root / "feed";
    const auto install = root / "install";

    const auto unicode_name = relayup::path_from_utf8("中文.txt");
    const auto deleted_name = relayup::path_from_utf8("旧文件.txt");
    write_text(install / unicode_name, "old");
    write_text(install / deleted_name, "gone");
    write_text(install / "keep.txt", "keep");

    const auto full = feed / "payload";
    write_text(full / unicode_name, "new");
    write_text(full / "keep.txt", "keep");
    auto target_hash = relayup::sha256_tree(full);
    CHECK(target_hash.ok());

    // 下载 URL 保持 ASCII，专门覆盖 files[].path 与 deletes 的目标路径编码。
    write_text(feed / "delta" / "blob-1.bin", "new");
    const std::string hash = relayup::sha256_hex("new");
    const auto feed_key = make_feed_key();
    const std::string unicode_payload =
        R"({"version":"1.5.0","build":5,"artifact":{)"
        R"("url":"payload","size":0,"sha256":")" + target_hash.value() +
        R"(","signature":"test-signature","delta":{"base_build":2,"files":[)"
        R"({"path":"中文.txt","url":"delta/blob-1.bin","size":3,"sha256":")" + hash +
        R"("}],"deletes":["旧文件.txt"]}}})";
    write_text(feed / "manifest.json", make_sealed_manifest(unicode_payload, feed_key));

    relayup::UpdateOptions options;
    options.product = "test";
    options.work_root = root / "work";
    options.install_root = install;
    options.updater_exe = noop_executable();
    options.relaunch_exe = options.updater_exe.string();

    auto manager = std::make_unique<relayup::UpdateManager>(
        options, std::make_unique<relayup::FileSystemProvider>(feed),
        make_feed_verifier(feed_key));
    auto checked = manager->check("1.2.0", 2);
    CHECK(checked.ok());
    if (checked.ok()) {
        auto staged = manager->download_and_stage(checked.value().info);
        if (!staged.ok())
            std::cerr << "delta unicode error: " << staged.error().message << "\n";
        CHECK(staged.ok());
        CHECK(staged.ok() && read_text(staged.value().payload / unicode_name) == "new");
        CHECK(staged.ok() && !std::filesystem::exists(staged.value().payload / deleted_name));
        CHECK(staged.ok() && read_text(staged.value().payload / "keep.txt") == "keep");
        CHECK(staged.ok() && staged.value().journal.artifact_sha256 == target_hash.value());
    }

    remove_tree(root);
}

void test_binary_delta_patch()
{
    const auto root = make_temp("binary-delta");
    std::string old_bytes;
    for (int i = 0; i < 20000; ++i)
        old_bytes.push_back(static_cast<char>((i * 31 + i / 7) % 251));
    std::string new_bytes = old_bytes;
    new_bytes.replace(5000, 300, std::string(300, 'Z'));
    new_bytes.insert(12000, "INSERTED-BLOCK");

    write_text(root / "old.bin", old_bytes);
    write_text(root / "new.bin", new_bytes);

    relayup::DeltaPatchStats stats;
    auto created = relayup::create_binary_patch(root / "old.bin", root / "new.bin",
                                                root / "app.rdp", &stats);
    CHECK(created.ok());
    CHECK(stats.op_count > 0);
    CHECK(stats.copied_bytes > 0);
    CHECK(stats.literal_bytes > 0);
    CHECK(stats.patch_bytes < new_bytes.size());

    auto applied =
        relayup::apply_binary_patch(root / "old.bin", root / "app.rdp", root / "out.bin");
    CHECK(applied.ok());
    CHECK(read_text(root / "out.bin") == new_bytes);

    // 旧文件不对：结果哈希必然不匹配，且不应留下输出。
    write_text(root / "wrong.bin", old_bytes.substr(1) + "x");
    auto wrong = relayup::apply_binary_patch(root / "wrong.bin", root / "app.rdp",
                                             root / "wrong-out.bin");
    CHECK(!wrong.ok());
    CHECK(!std::filesystem::exists(root / "wrong-out.bin"));

    // 损坏补丁：拒绝应用。
    std::string corrupted = read_text(root / "app.rdp");
    corrupted[corrupted.size() / 2] ^= 0x5a;
    write_text(root / "bad.rdp", corrupted);
    auto bad =
        relayup::apply_binary_patch(root / "old.bin", root / "bad.rdp", root / "bad-out.bin");
    CHECK(!bad.ok());
    CHECK(bad.ok() || bad.error().code == relayup::ErrorCode::InvalidPatch ||
          bad.error().code == relayup::ErrorCode::HashMismatch);
    CHECK(!std::filesystem::exists(root / "bad-out.bin"));

    // 空旧文件退化为纯 insert。
    write_text(root / "empty.bin", "");
    write_text(root / "small.bin", "hello relayup");
    CHECK(relayup::create_binary_patch(root / "empty.bin", root / "small.bin",
                                       root / "small.rdp")
              .ok());
    CHECK(relayup::apply_binary_patch(root / "empty.bin", root / "small.rdp",
                                      root / "small.out")
              .ok());
    CHECK(read_text(root / "small.out") == "hello relayup");

    remove_tree(root);
}

void test_multi_baseline_delta()
{
    const auto root = make_temp("multi-baseline");
    const auto feed = root / "feed";
    const auto target = root / "target";
    const auto old10 = root / "old10";
    const auto old9 = root / "old9";

    auto make_blob = [](int seed, std::size_t size) {
        std::string blob;
        blob.reserve(size);
        for (std::size_t i = 0; i < size; ++i)
            blob.push_back(static_cast<char>('a' + (seed + i * 7 + i / 13) % 26));
        return blob;
    };

    const std::string blob10 = make_blob(10, 20000);
    const std::string blob9 = make_blob(9, 20000);
    std::string new_blob = blob10;
    new_blob.replace(4000, 500, std::string(500, 'Q'));
    new_blob.insert(9000, "NEW-SECTION");

    write_text(target / "app.bin", new_blob);
    write_text(target / "keep.txt", "keep");
    write_text(target / "added.txt", "added");
    write_text(old10 / "app.bin", blob10);
    write_text(old10 / "keep.txt", "keep");
    write_text(old9 / "app.bin", blob9);
    write_text(old9 / "keep.txt", "keep");
    write_text(feed / "files" / "added.txt", "added");

    auto target_hash = relayup::sha256_tree(target);
    CHECK(target_hash.ok());

    relayup::DeltaPatchStats stats10;
    relayup::DeltaPatchStats stats9;
    CHECK(relayup::create_binary_patch(old10 / "app.bin", target / "app.bin",
                                       feed / "patches" / "app-10.rdp", &stats10)
              .ok());
    CHECK(relayup::create_binary_patch(old9 / "app.bin", target / "app.bin",
                                       feed / "patches" / "app-9.rdp", &stats9)
              .ok());

    auto patch_hash10 = relayup::sha256_file(feed / "patches" / "app-10.rdp");
    auto patch_hash9 = relayup::sha256_file(feed / "patches" / "app-9.rdp");
    auto base_hash10 = relayup::sha256_file(old10 / "app.bin");
    auto base_hash9 = relayup::sha256_file(old9 / "app.bin");
    auto result_hash = relayup::sha256_file(target / "app.bin");
    auto added_hash = relayup::sha256_file(target / "added.txt");
    CHECK(patch_hash10.ok() && patch_hash9.ok() && base_hash10.ok() && base_hash9.ok() &&
          result_hash.ok() && added_hash.ok());
    if (!target_hash.ok() || !patch_hash10.ok() || !patch_hash9.ok() || !base_hash10.ok() ||
        !base_hash9.ok() || !result_hash.ok() || !added_hash.ok()) {
        remove_tree(root);
        return;
    }

    const std::string added_entry =
        R"({"path":"added.txt","url":"files/added.txt","size":5,"sha256":")" +
        added_hash.value() + R"("})";
    auto patch_entry = [&](const char *url, const std::string &patch_sha,
                           const std::string &base_sha) {
        return R"({"path":"app.bin","url":")" + std::string(url) + R"(","size":)" +
               std::to_string(std::filesystem::file_size(feed / url)) +
               R"(,"sha256":")" + patch_sha + R"(","base_sha256":")" + base_sha +
               R"(","result_sha256":")" + result_hash.value() + R"(","result_size":)" +
               std::to_string(std::filesystem::file_size(target / "app.bin")) + "}";
    };

    const auto feed_key = make_feed_key();
    const std::string manifest_payload =
        R"({"version":"1.2.0","build":11,"artifact":{)"
        R"("sha256":")" + target_hash.value() + R"(","signature":"test-signature",)"
        R"("deltas":[{"base_build":9,"files":[)" +
        patch_entry("patches/app-9.rdp", patch_hash9.value(), base_hash9.value()) + "," +
        added_entry + R"(]},{"base_build":10,"files":[)" +
        patch_entry("patches/app-10.rdp", patch_hash10.value(), base_hash10.value()) + "," +
        added_entry + R"(]}]}})";
    write_text(feed / "manifest.json", make_sealed_manifest(manifest_payload, feed_key));

    auto make_options = [&](const std::string &name,
                            const std::filesystem::path &install_root) {
        relayup::UpdateOptions options;
        options.product = "test";
        options.work_root = root / name;
        options.install_root = install_root;
        options.updater_exe = noop_executable();
        options.relaunch_exe = options.updater_exe.string();
        return options;
    };

    // 基线 10：选中 base_build=10 的补丁。
    {
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work10", old10), std::make_unique<relayup::FileSystemProvider>(feed),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.1.0", 10);
        CHECK(checked.ok());
        CHECK(checked.ok() && checked.value().available);
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.bin") == new_blob);
            CHECK(staged.ok() &&
                  read_text(staged.value().payload / "added.txt") == "added");
            CHECK(staged.ok() &&
                  staged.value().journal.artifact_sha256 == target_hash.value());
        }
    }

    // 基线 9：同一清单里另一条 delta 生效。
    {
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work9", old9), std::make_unique<relayup::FileSystemProvider>(feed),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.0.0", 9);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(staged.ok());
            CHECK(staged.ok() && read_text(staged.value().payload / "app.bin") == new_blob);
        }
    }

    // 基线内容被篡改：补丁基线哈希不匹配，必须失败。
    {
        const auto bad10 = root / "bad10";
        write_text(bad10 / "app.bin", "tampered");
        write_text(bad10 / "keep.txt", "keep");
        auto manager = std::make_unique<relayup::UpdateManager>(
            make_options("work-bad", bad10), std::make_unique<relayup::FileSystemProvider>(feed),
            make_feed_verifier(feed_key));
        auto checked = manager->check("1.1.0", 10);
        CHECK(checked.ok());
        if (checked.ok()) {
            auto staged = manager->download_and_stage(checked.value().info);
            CHECK(!staged.ok());
            CHECK(!staged.ok() && staged.error().code == relayup::ErrorCode::HashMismatch);
            CHECK(manager->state() == relayup::UpdateState::Failed);
        }
    }

    // 重复 base_build 的清单必须被拒绝。
    {
        const std::string duplicate =
            R"({"version":"1.2.0","build":11,"artifact":{)"
            R"("sha256":")" + std::string(64, 'a') + R"(","deltas":[)"
            R"({"base_build":10,"files":[{"path":"app.bin","url":"p","size":1,"sha256":")" +
            std::string(64, 'b') +
            R"("}]},{"base_build":10,"files":[{"path":"app.bin","url":"p","size":1,"sha256":")" +
            std::string(64, 'b') + R"("}]}]}})";
        auto parsed = relayup::parse_manifest(duplicate);
        CHECK(!parsed.ok());
        CHECK(!parsed.ok() && parsed.error().code == relayup::ErrorCode::InvalidManifest);
    }

    // 补丁条目缺少 result_sha256：清单解析失败。
    {
        const std::string missing =
            R"({"version":"1.2.0","build":11,"artifact":{)"
            R"("sha256":")" + std::string(64, 'a') +
            R"(","delta":{"base_build":10,"files":[)"
            R"({"path":"app.bin","url":"p","size":1,"sha256":")" + std::string(64, 'b') +
            R"(","base_sha256":")" + std::string(64, 'c') + R"("}]}}})";
        auto parsed = relayup::parse_manifest(missing);
        CHECK(!parsed.ok());
        CHECK(!parsed.ok() && parsed.error().code == relayup::ErrorCode::InvalidManifest);
    }

    remove_tree(root);
}


} // namespace relayup_tests
