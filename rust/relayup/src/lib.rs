//! relayup 的安全 Rust 封装。
//!
//! 底层是 C ABI（`include/relayup/ffi.h`），C++ 核心由 `build.rs` 通过 CMake 构建。
//! 当前支持 macOS、Windows 与 Linux；安装形态为整目录（macOS 为 `.app`）或单文件覆盖：
//! `check()` → `download_and_stage()` → `apply_and_relaunch()`，之后调用方必须退出。
//!
//! ```no_run
//! use relayup::{Provider, UpdateManager, UpdateOptions};
//!
//! # fn main() -> Result<(), relayup::Error> {
//! let options = UpdateOptions {
//!     product: "my-rust-app".into(),
//!     work_root: "/tmp/my-app-work".into(),
//!     install_root: "/Applications/MyApp.app".into(),
//!     updater_exe: "/Applications/MyApp.app/Contents/MacOS/relayup_app".into(),
//!     relaunch_exe: "Contents/MacOS/MyApp".into(),
//!     ..Default::default()
//! };
//! let provider = Provider::FileSystem { root: "/tmp/my-app-feed".into() };
//! let mut updater = UpdateManager::new(options, provider, "<内置 Ed25519 公钥>")?;
//!
//! let checked = updater.check("1.0.0", 1)?;
//! if checked.available {
//!     println!("{}", checked.release_notes);
//!     updater.download_and_stage(|_done, _total| {})?;
//!     updater.apply_and_relaunch()?;
//!     // 更新器已拉起，调用方必须尽快退出。
//! } else if !checked.unavailable_reason.is_empty() {
//!     println!("暂不更新：{}", checked.unavailable_reason);
//! }
//! # Ok(())
//! # }
//! ```

mod error;
mod ffi;
mod manager;
mod types;

pub use error::{Error, ErrorCode};
pub use manager::{CancelToken, UpdateManager};
pub use types::{CheckResult, HttpOptions, Provider, UpdateOptions, UpdateState};

/// C ABI 版本；与 `include/relayup/ffi.h` 的 `RELAYUP_ABI_VERSION` 保持一致。
pub const ABI_VERSION: u32 = 4;

/// 在更新后的 UI/主循环真正可用后报告 ready，并等待 supervisor ack。
pub fn report_update_ready(build: i32) -> Result<(), Error> {
    let mut error = ffi::RawError::zeroed();
    let code = unsafe { ffi::relayup_report_update_ready(build, &mut error) };
    if code == 0 {
        Ok(())
    } else {
        Err(ffi::take_error(&mut error))
    }
}

/// 显式报告本次更新不可用；宿主随后必须在提供服务前退出。
pub fn report_update_failure(build: i32, reason: &str) -> Result<(), Error> {
    let reason = ffi::cstring(reason)?;
    let mut error = ffi::RawError::zeroed();
    let code = unsafe { ffi::relayup_report_update_failure(build, reason.as_ptr(), &mut error) };
    if code == 0 {
        Ok(())
    } else {
        Err(ffi::take_error(&mut error))
    }
}

/// 底层 C ABI 版本。
pub fn version() -> &'static str {
    unsafe { std::ffi::CStr::from_ptr(ffi::relayup_version()) }
        .to_str()
        .unwrap_or("unknown")
}
