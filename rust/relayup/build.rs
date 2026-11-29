use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=../../include");
    println!("cargo:rerun-if-changed=../../src");
    println!("cargo:rerun-if-changed=../../CMakeLists.txt");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" && target_os != "windows" && target_os != "linux" {
        panic!("relayup 目前只支持 macOS、Windows 与 Linux");
    }

    // 复用仓库根目录的 CMake 构建，只编译核心静态库。
    let repo_root = Path::new("..").join("..");
    let dst = cmake::Config::new(&repo_root)
        .define("CMAKE_BUILD_TYPE", "Release")
        .define("CMAKE_ARCHIVE_OUTPUT_DIRECTORY", "lib")
        // MSVC 多配置生成器会忽略 CMAKE_BUILD_TYPE，必须显式指定 Release，
        // 否则 Rust 链接到 Debug CRT 会缺 __imp__calloc_dbg。
        .profile("Release")
        .build_target("relayup_core")
        .build();

    let lib_dir = find_lib_dir(&dst)
        .unwrap_or_else(|| panic!("找不到 relayup_core 静态库（构建目录：{}）", dst.display()));
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=relayup_core");

    if target_os == "macos" {
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=objc");
        println!("cargo:rustc-link-lib=c++");
    } else if target_os == "windows" {
        for lib in ["winhttp", "bcrypt", "wintrust", "crypt32", "advapi32"] {
            println!("cargo:rustc-link-lib={lib}");
        }
    } else {
        // Linux：libcurl 由 CMake 的 CURL::libcurl 解析，Rust 侧需显式链接。
        println!("cargo:rustc-link-lib=dylib=curl");
        println!("cargo:rustc-link-lib=dylib=stdc++");
    }
}

fn find_lib_dir(dst: &Path) -> Option<PathBuf> {
    let build = dst.join("build");
    let candidates = [
        build.join("lib"),
        build.join("lib").join("Release"),
        build.join("lib").join("Debug"),
        build.join("Release"),
        build.join("Debug"),
        build.clone(),
    ];
    candidates.into_iter().find(|dir| {
        ["librelayup_core.a", "relayup_core.lib"]
            .iter()
            .any(|name| dir.join(name).is_file())
    })
}
