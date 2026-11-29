//! relayup 的安全 Rust 封装。
//!
//! 底层是 C ABI（`include/relayup/ffi.h`），C++ 核心由 `build.rs` 通过 CMake 构建。
//! 当前支持 macOS 与 Windows，安装形态为整目录或 `.app`：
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
//!     updater.download_and_stage(|_done, _total| {})?;
//!     updater.apply_and_relaunch()?;
//!     // 更新器已拉起，调用方必须尽快退出。
//! }
//! # Ok(())
//! # }
//! ```

use std::ffi::{CStr, CString};
use std::fmt;
use std::marker::PhantomData;
use std::os::raw::{c_char, c_void};
use std::path::{Path, PathBuf};
use std::ptr;

pub const ABI_VERSION: u32 = 2;

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    None = 0,
    Network = 1,
    HttpStatus = 2,
    HashMismatch = 3,
    SignatureInvalid = 4,
    DiskFull = 5,
    PermissionDenied = 6,
    FileLocked = 7,
    Timeout = 8,
    Cancelled = 9,
    DowngradeRejected = 10,
    InvalidManifest = 11,
    InvalidJournal = 12,
    InvalidState = 13,
    NotFound = 14,
    AlreadyRunning = 15,
    Unsupported = 16,
    Internal = 17,
    InvalidPatch = 18,
}

impl ErrorCode {
    fn from_raw(value: i32) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Network,
            2 => Self::HttpStatus,
            3 => Self::HashMismatch,
            4 => Self::SignatureInvalid,
            5 => Self::DiskFull,
            6 => Self::PermissionDenied,
            7 => Self::FileLocked,
            8 => Self::Timeout,
            9 => Self::Cancelled,
            10 => Self::DowngradeRejected,
            11 => Self::InvalidManifest,
            12 => Self::InvalidJournal,
            13 => Self::InvalidState,
            14 => Self::NotFound,
            15 => Self::AlreadyRunning,
            16 => Self::Unsupported,
            18 => Self::InvalidPatch,
            _ => Self::Internal,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
    pub stage: String,
    pub retryable: bool,
    pub sys_error: i32,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.stage.is_empty() {
            write!(f, "[{:?}] {}", self.code, self.message)
        } else {
            write!(f, "[{:?}/{}] {}", self.code, self.stage, self.message)
        }
    }
}

impl std::error::Error for Error {}

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateState {
    Idle = 0,
    Checking = 1,
    UpToDate = 2,
    Available = 3,
    Staging = 4,
    Verifying = 5,
    Staged = 6,
    HandingOff = 7,
    Exited = 8,
    Failed = 9,
    Cancelled = 10,
    Closed = 11,
}

impl UpdateState {
    fn from_raw(value: i32) -> Self {
        match value {
            0 => Self::Idle,
            1 => Self::Checking,
            2 => Self::UpToDate,
            3 => Self::Available,
            4 => Self::Staging,
            5 => Self::Verifying,
            6 => Self::Staged,
            7 => Self::HandingOff,
            8 => Self::Exited,
            9 => Self::Failed,
            10 => Self::Cancelled,
            _ => Self::Closed,
        }
    }
}

/// 更新器选项；`health_file` 默认 `"update-health"`。
#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub product: String,
    pub work_root: PathBuf,
    pub state_file: Option<PathBuf>,
    pub install_root: PathBuf,
    pub updater_exe: PathBuf,
    pub relaunch_exe: String,
    pub relaunch_args: Vec<String>,
    pub health_file: String,
    pub updater_manifest: Option<PathBuf>,
    pub updater_version: String,
    pub updater_build: i32,
    pub channel: String,
    pub device_id: String,
    pub require_platform_signature: bool,
    pub require_notarization: bool,
    pub require_signing_identity: bool,
}

impl Default for UpdateOptions {
    fn default() -> Self {
        Self {
            product: String::new(),
            work_root: PathBuf::new(),
            state_file: None,
            install_root: PathBuf::new(),
            updater_exe: PathBuf::new(),
            relaunch_exe: String::new(),
            relaunch_args: Vec::new(),
            health_file: "update-health".into(),
            updater_manifest: None,
            updater_version: String::new(),
            updater_build: 0,
            channel: String::new(),
            device_id: String::new(),
            require_platform_signature: false,
            require_notarization: false,
            require_signing_identity: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HttpOptions {
    pub manifest_url: String,
    pub manifest_urls: Vec<String>,
    pub cache_root: PathBuf,
    pub require_https: bool,
    pub allow_insecure_localhost: bool,
    pub extra_headers: Vec<(String, String)>,
    pub max_attempts: i32,
    pub retry_delay_ms: i32,
    pub connect_timeout_ms: i32,
    pub request_timeout_ms: i32,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            manifest_url: String::new(),
            manifest_urls: Vec::new(),
            cache_root: PathBuf::new(),
            require_https: true,
            allow_insecure_localhost: false,
            extra_headers: Vec::new(),
            max_attempts: 4,
            retry_delay_ms: 500,
            connect_timeout_ms: 15000,
            request_timeout_ms: 120000,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Provider {
    FileSystem { root: PathBuf },
    Http(HttpOptions),
}

#[derive(Clone, Debug)]
pub struct CheckResult {
    pub available: bool,
    pub version: String,
    pub build: i32,
    pub channel: String,
    pub rollout: i32,
    pub artifact_sha256: String,
}

#[repr(C)]
struct RawOptions {
    abi_version: u32,
    struct_size: u32,
    product: *const c_char,
    work_root: *const c_char,
    state_file: *const c_char,
    install_root: *const c_char,
    updater_exe: *const c_char,
    relaunch_exe: *const c_char,
    relaunch_args: *const *const c_char,
    relaunch_args_len: usize,
    health_file: *const c_char,
    updater_manifest: *const c_char,
    updater_version: *const c_char,
    updater_build: i32,
    channel: *const c_char,
    device_id: *const c_char,
    require_platform_signature: i32,
    require_notarization: i32,
    require_signing_identity: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawHeader {
    name: *const c_char,
    value: *const c_char,
}

#[repr(C)]
struct RawProviderOptions {
    abi_version: u32,
    struct_size: u32,
    kind: i32,
    root: *const c_char,
    manifest_url: *const c_char,
    manifest_urls: *const *const c_char,
    manifest_urls_len: usize,
    cache_root: *const c_char,
    require_https: i32,
    allow_insecure_localhost: i32,
    extra_headers: *const RawHeader,
    extra_headers_len: usize,
    max_attempts: i32,
    retry_delay_ms: i32,
    connect_timeout_ms: i32,
    request_timeout_ms: i32,
}

#[repr(C)]
struct RawError {
    code: i32,
    message: *mut c_char,
    stage: *mut c_char,
    retryable: i32,
    sys_error: i32,
}

impl RawError {
    fn zeroed() -> Self {
        Self {
            code: 0,
            message: ptr::null_mut(),
            stage: ptr::null_mut(),
            retryable: 0,
            sys_error: 0,
        }
    }
}

#[repr(C)]
struct RawCheckResult {
    available: i32,
    version: *mut c_char,
    build: i32,
    channel: *mut c_char,
    rollout: i32,
    artifact_sha256: *mut c_char,
}

impl RawCheckResult {
    fn zeroed() -> Self {
        Self {
            available: 0,
            version: ptr::null_mut(),
            build: 0,
            channel: ptr::null_mut(),
            rollout: 0,
            artifact_sha256: ptr::null_mut(),
        }
    }
}

#[repr(C)]
struct RawManager {
    _private: [u8; 0],
}

extern "C" {
    fn relayup_manager_create(
        options: *const RawOptions,
        provider: *const RawProviderOptions,
        public_key_base64: *const c_char,
        error: *mut RawError,
    ) -> *mut RawManager;
    fn relayup_manager_destroy(manager: *mut RawManager);
    fn relayup_manager_state(manager: *const RawManager) -> i32;
    fn relayup_manager_cancel(manager: *mut RawManager);
    fn relayup_manager_check(
        manager: *mut RawManager,
        current_version: *const c_char,
        current_build: i32,
        out: *mut RawCheckResult,
        error: *mut RawError,
    ) -> i32;
    fn relayup_manager_download_and_stage(
        manager: *mut RawManager,
        progress: Option<unsafe extern "C" fn(u64, u64, *mut c_void)>,
        user_data: *mut c_void,
        error: *mut RawError,
    ) -> i32;
    fn relayup_manager_apply_and_relaunch(
        manager: *mut RawManager,
        updater_pid: *mut u64,
        error: *mut RawError,
    ) -> i32;
    fn relayup_manager_shutdown(manager: *mut RawManager);
    fn relayup_manager_journal_path(manager: *const RawManager) -> *const c_char;
    fn relayup_version() -> *const c_char;
    fn relayup_check_result_free(result: *mut RawCheckResult);
    fn relayup_error_free(error: *mut RawError);
}

#[derive(Default)]
struct KeepAlive {
    strings: Vec<CString>,
    args: Vec<CString>,
    arg_ptrs: Vec<*const c_char>,
    urls: Vec<CString>,
    url_ptrs: Vec<*const c_char>,
    headers: Vec<(CString, CString)>,
    header_ptrs: Vec<RawHeader>,
}

impl KeepAlive {
    fn text(&mut self, text: &str) -> Result<*const c_char, Error> {
        let value = cstring(text)?;
        self.strings.push(value);
        Ok(self.strings.last().unwrap().as_ptr())
    }

    fn path(&mut self, path: &Path) -> Result<*const c_char, Error> {
        let value = path_to_cstring(path)?;
        self.strings.push(value);
        Ok(self.strings.last().unwrap().as_ptr())
    }
}

fn make_raw_options(options: &UpdateOptions, keep: &mut KeepAlive) -> Result<RawOptions, Error> {
    let product = keep.text(&options.product)?;
    let work_root = keep.path(&options.work_root)?;
    let state_file = match &options.state_file {
        Some(path) => keep.path(path)?,
        None => ptr::null(),
    };
    let install_root = keep.path(&options.install_root)?;
    let updater_exe = keep.path(&options.updater_exe)?;
    let relaunch_exe = keep.text(&options.relaunch_exe)?;
    let health_file = keep.text(&options.health_file)?;
    let updater_manifest = match &options.updater_manifest {
        Some(path) => keep.path(path)?,
        None => ptr::null(),
    };
    let updater_version = keep.text(&options.updater_version)?;
    let channel = keep.text(&options.channel)?;
    let device_id = keep.text(&options.device_id)?;

    for arg in &options.relaunch_args {
        let value = cstring(arg)?;
        keep.arg_ptrs.push(value.as_ptr());
        keep.args.push(value);
    }
    let (relaunch_args, relaunch_args_len) = if keep.arg_ptrs.is_empty() {
        (ptr::null(), 0)
    } else {
        (keep.arg_ptrs.as_ptr(), keep.arg_ptrs.len())
    };

    Ok(RawOptions {
        abi_version: ABI_VERSION,
        struct_size: std::mem::size_of::<RawOptions>() as u32,
        product,
        work_root,
        state_file,
        install_root,
        updater_exe,
        relaunch_exe,
        relaunch_args,
        relaunch_args_len,
        health_file,
        updater_manifest,
        updater_version,
        updater_build: options.updater_build,
        channel,
        device_id,
        require_platform_signature: i32::from(options.require_platform_signature),
        require_notarization: i32::from(options.require_notarization),
        require_signing_identity: i32::from(options.require_signing_identity),
    })
}

fn make_raw_provider(
    provider: &Provider,
    keep: &mut KeepAlive,
) -> Result<RawProviderOptions, Error> {
    match provider {
        Provider::FileSystem { root } => {
            let root = keep.path(root)?;
            Ok(RawProviderOptions {
                abi_version: ABI_VERSION,
                struct_size: std::mem::size_of::<RawProviderOptions>() as u32,
                kind: 0,
                root,
                manifest_url: ptr::null(),
                manifest_urls: ptr::null(),
                manifest_urls_len: 0,
                cache_root: ptr::null(),
                require_https: 0,
                allow_insecure_localhost: 0,
                extra_headers: ptr::null(),
                extra_headers_len: 0,
                max_attempts: 0,
                retry_delay_ms: 0,
                connect_timeout_ms: 0,
                request_timeout_ms: 0,
            })
        }
        Provider::Http(http) => {
            if http.cache_root.as_os_str().is_empty() {
                return Err(invalid_argument("HTTP Provider 的 cache_root 不能为空"));
            }
            let manifest_url = keep.text(&http.manifest_url)?;
            for url in &http.manifest_urls {
                let value = cstring(url)?;
                keep.url_ptrs.push(value.as_ptr());
                keep.urls.push(value);
            }
            let (manifest_urls, manifest_urls_len) = if keep.url_ptrs.is_empty() {
                (ptr::null(), 0)
            } else {
                (keep.url_ptrs.as_ptr(), keep.url_ptrs.len())
            };
            let cache_root = keep.path(&http.cache_root)?;

            for (name, value) in &http.extra_headers {
                let name = cstring(name)?;
                let value = cstring(value)?;
                keep.header_ptrs.push(RawHeader {
                    name: name.as_ptr(),
                    value: value.as_ptr(),
                });
                keep.headers.push((name, value));
            }
            let (extra_headers, extra_headers_len) = if keep.header_ptrs.is_empty() {
                (ptr::null(), 0)
            } else {
                (keep.header_ptrs.as_ptr(), keep.header_ptrs.len())
            };

            Ok(RawProviderOptions {
                abi_version: ABI_VERSION,
                struct_size: std::mem::size_of::<RawProviderOptions>() as u32,
                kind: 1,
                root: ptr::null(),
                manifest_url,
                manifest_urls,
                manifest_urls_len,
                cache_root,
                require_https: i32::from(http.require_https),
                allow_insecure_localhost: i32::from(http.allow_insecure_localhost),
                extra_headers,
                extra_headers_len,
                max_attempts: http.max_attempts,
                retry_delay_ms: http.retry_delay_ms,
                connect_timeout_ms: http.connect_timeout_ms,
                request_timeout_ms: http.request_timeout_ms,
            })
        }
    }
}

fn cstring(text: &str) -> Result<CString, Error> {
    CString::new(text).map_err(|_| invalid_argument("字符串包含 NUL"))
}

#[cfg(unix)]
fn path_to_cstring(path: &Path) -> Result<CString, Error> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid_argument("路径包含 NUL"))
}

#[cfg(windows)]
fn path_to_cstring(path: &Path) -> Result<CString, Error> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid_argument("Windows 路径必须是有效 UTF-8"))?;
    cstring(text)
}

fn invalid_argument(message: &str) -> Error {
    Error {
        code: ErrorCode::Internal,
        message: message.to_string(),
        stage: "rust".to_string(),
        retryable: false,
        sys_error: 0,
    }
}

unsafe fn c_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

fn take_error(raw: &mut RawError) -> Error {
    let error = Error {
        code: ErrorCode::from_raw(raw.code),
        message: unsafe { c_string(raw.message) },
        stage: unsafe { c_string(raw.stage) },
        retryable: raw.retryable != 0,
        sys_error: raw.sys_error,
    };
    unsafe { relayup_error_free(raw) };
    error
}

struct ProgressState<'a> {
    callback: &'a mut dyn FnMut(u64, u64),
}

unsafe extern "C" fn progress_trampoline(done: u64, total: u64, user_data: *mut c_void) {
    // SAFETY: user_data 来自同一次同步调用中的 ProgressState，回调期间始终有效。
    let state = unsafe { &mut *(user_data as *mut ProgressState<'_>) };
    (state.callback)(done, total);
}

/// 更新管理器。非 `Sync`；`cancel_handle()` 可跨线程取消正在进行的操作。
pub struct UpdateManager {
    raw: *mut RawManager,
    _not_sync: PhantomData<*mut ()>,
}

// C++ 侧只在单线程内调用；Rust 侧允许把管理器移到其他线程。
unsafe impl Send for UpdateManager {}

impl UpdateManager {
    /// 创建管理器。`public_key_base64` 同时用于清单验签与 journal 绑定。
    pub fn new(
        options: UpdateOptions,
        provider: Provider,
        public_key_base64: &str,
    ) -> Result<Self, Error> {
        if public_key_base64.is_empty() {
            return Err(invalid_argument("public_key 不能为空"));
        }
        let mut keep = KeepAlive::default();
        let raw_options = make_raw_options(&options, &mut keep)?;
        let raw_provider = make_raw_provider(&provider, &mut keep)?;
        let key = cstring(public_key_base64)?;

        let mut error = RawError::zeroed();
        let raw = unsafe {
            relayup_manager_create(&raw_options, &raw_provider, key.as_ptr(), &mut error)
        };
        if raw.is_null() {
            return Err(take_error(&mut error));
        }
        Ok(Self {
            raw,
            _not_sync: PhantomData,
        })
    }

    pub fn check(&mut self, current_version: &str, current_build: i32) -> Result<CheckResult, Error> {
        let version = cstring(current_version)?;
        let mut out = RawCheckResult::zeroed();
        let mut error = RawError::zeroed();
        let code = unsafe {
            relayup_manager_check(
                self.raw,
                version.as_ptr(),
                current_build,
                &mut out,
                &mut error,
            )
        };
        if code != 0 {
            return Err(take_error(&mut error));
        }
        let result = CheckResult {
            available: out.available != 0,
            version: unsafe { c_string(out.version) },
            build: out.build,
            channel: unsafe { c_string(out.channel) },
            rollout: out.rollout,
            artifact_sha256: unsafe { c_string(out.artifact_sha256) },
        };
        unsafe { relayup_check_result_free(&mut out) };
        Ok(result)
    }

    /// 下载并落盘；`progress` 会收到 (已完成字节, 总字节)。
    pub fn download_and_stage<F>(&mut self, mut progress: F) -> Result<(), Error>
    where
        F: FnMut(u64, u64),
    {
        let mut state = ProgressState {
            callback: &mut progress,
        };
        let mut error = RawError::zeroed();
        let code = unsafe {
            relayup_manager_download_and_stage(
                self.raw,
                Some(progress_trampoline),
                &mut state as *mut ProgressState<'_> as *mut c_void,
                &mut error,
            )
        };
        if code != 0 {
            return Err(take_error(&mut error));
        }
        Ok(())
    }

    /// 拉起更新器并返回其 PID；成功后调用方必须尽快退出。
    pub fn apply_and_relaunch(&mut self) -> Result<u64, Error> {
        let mut pid = 0u64;
        let mut error = RawError::zeroed();
        let code =
            unsafe { relayup_manager_apply_and_relaunch(self.raw, &mut pid, &mut error) };
        if code != 0 {
            return Err(take_error(&mut error));
        }
        Ok(pid)
    }

    pub fn state(&self) -> UpdateState {
        UpdateState::from_raw(unsafe { relayup_manager_state(self.raw) })
    }

    /// 最近一次 stage 写出的 journal 路径；未 stage 时为空字符串。
    pub fn journal_path(&self) -> String {
        unsafe { c_string(relayup_manager_journal_path(self.raw)) }
    }

    pub fn cancel(&self) {
        unsafe { relayup_manager_cancel(self.raw) }
    }

    /// 可发送到其他线程的取消句柄；生命周期不能超过管理器。
    pub fn cancel_handle(&self) -> CancelHandle<'_> {
        CancelHandle {
            raw: self.raw,
            _marker: PhantomData,
        }
    }

    pub fn shutdown(&mut self) {
        unsafe { relayup_manager_shutdown(self.raw) }
    }
}

impl Drop for UpdateManager {
    fn drop(&mut self) {
        unsafe { relayup_manager_destroy(self.raw) }
    }
}

pub struct CancelHandle<'a> {
    raw: *mut RawManager,
    _marker: PhantomData<&'a UpdateManager>,
}

// cancel 在 C++ 侧只调用 stop_source::request_stop（线程安全）。
unsafe impl Send for CancelHandle<'_> {}
unsafe impl Sync for CancelHandle<'_> {}

impl CancelHandle<'_> {
    pub fn cancel(&self) {
        unsafe { relayup_manager_cancel(self.raw) }
    }
}

/// 底层 C ABI 版本。
pub fn version() -> &'static str {
    unsafe { CStr::from_ptr(relayup_version()) }
        .to_str()
        .unwrap_or("unknown")
}
