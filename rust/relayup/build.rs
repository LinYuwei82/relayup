use std::env;
use std::path::{Path, PathBuf};

fn main() {
    let repo_root = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("Cargo 必须设置 CARGO_MANIFEST_DIR"),
    );
    for path in ["include", "src", "third_party", "assets", "CMakeLists.txt"] {
        println!("cargo:rerun-if-changed={}", repo_root.join(path).display());
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" && target_os != "windows" && target_os != "linux" {
        panic!("relayup 目前只支持 macOS、Windows 与 Linux");
    }

    // crate 根就是 CMake 根；解包后的 .crate 不需要任何包外源码。
    let dst = cmake::Config::new(&repo_root)
        .define("CMAKE_BUILD_TYPE", "Release")
        .define("CMAKE_ARCHIVE_OUTPUT_DIRECTORY", "lib")
        // MSVC 多配置生成器会忽略 CMAKE_BUILD_TYPE，必须显式指定 Release，
        // 否则 Rust 链接到 Debug CRT 会缺 __imp__calloc_dbg。
        .profile("Release")
        .build_target("relayup_core")
        .build();

    for (names, link_name) in [
        (
            &["librelayup_core.a", "relayup_core.lib"][..],
            "relayup_core",
        ),
        (&["libarchive.a", "archive.lib"][..], "archive"),
        (
            &["librelayup_zlib.a", "relayup_zlib.lib"][..],
            "relayup_zlib",
        ),
    ] {
        let lib_dir = find_lib_dir(&dst, names)
            .unwrap_or_else(|| panic!("找不到 {link_name} 静态库（构建目录：{}）", dst.display()));
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        println!("cargo:rustc-link-lib=static={link_name}");
    }

    if target_os == "macos" {
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=objc");
        println!("cargo:rustc-link-lib=c++");
    } else if target_os == "windows" {
        for lib in [
            "winhttp", "bcrypt", "wintrust", "crypt32", "advapi32", "shell32",
        ] {
            println!("cargo:rustc-link-lib={lib}");
        }
    } else {
        // Linux：libcurl 由 CMake 的 CURL::libcurl 解析，Rust 侧需显式链接。
        println!("cargo:rustc-link-lib=dylib=curl");
        println!("cargo:rustc-link-lib=dylib=stdc++");
    }
}

fn find_lib_dir(dst: &Path, names: &[&str]) -> Option<PathBuf> {
    find_lib_dir_in(&dst.join("build"), names, 0)
}

fn find_lib_dir_in(directory: &Path, names: &[&str], depth: usize) -> Option<PathBuf> {
    if names.iter().any(|name| directory.join(name).is_file()) {
        return Some(directory.to_path_buf());
    }
    if depth >= 8 {
        return None;
    }
    let mut children: Vec<PathBuf> = std::fs::read_dir(directory)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    children.sort();
    children
        .into_iter()
        .find_map(|child| find_lib_dir_in(&child, names, depth + 1))
}
