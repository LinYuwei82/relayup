use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::path::Path;
use std::ptr;

use crate::error::{Error, ErrorCode};
use crate::types::{Provider, UpdateOptions};
use crate::ABI_VERSION;

#[repr(C)]
pub(crate) struct RawOptions {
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
    updater_manifest: *const c_char,
    updater_version: *const c_char,
    updater_build: i32,
    pub(crate) channel: *const c_char,
    device_id: *const c_char,
    require_platform_signature: i32,
    require_notarization: i32,
    require_signing_identity: i32,
    bootstrap_exe: *const c_char,
    health_timeout_ms: i32,
    keep_backups: i32,
    max_payload_bytes: u64,
    max_payload_files: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RawHeader {
    name: *const c_char,
    value: *const c_char,
}

#[repr(C)]
pub(crate) struct RawProviderOptions {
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
pub(crate) struct RawError {
    code: i32,
    message: *mut c_char,
    stage: *mut c_char,
    retryable: i32,
    sys_error: i32,
}

impl RawError {
    pub(crate) fn zeroed() -> Self {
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
pub(crate) struct RawCheckResult {
    pub(crate) available: i32,
    pub(crate) version: *mut c_char,
    pub(crate) build: i32,
    pub(crate) channel: *mut c_char,
    pub(crate) rollout: i32,
    pub(crate) artifact_sha256: *mut c_char,
    pub(crate) release_notes: *mut c_char,
    pub(crate) release_notes_url: *mut c_char,
    pub(crate) unavailable_reason: *mut c_char,
}

impl RawCheckResult {
    pub(crate) fn zeroed() -> Self {
        Self {
            available: 0,
            version: ptr::null_mut(),
            build: 0,
            channel: ptr::null_mut(),
            rollout: 0,
            artifact_sha256: ptr::null_mut(),
            release_notes: ptr::null_mut(),
            release_notes_url: ptr::null_mut(),
            unavailable_reason: ptr::null_mut(),
        }
    }
}

#[repr(C)]
pub(crate) struct RawManager {
    _private: [u8; 0],
}

extern "C" {
    pub(crate) fn relayup_manager_create_with_keys(
        options: *const RawOptions,
        provider: *const RawProviderOptions,
        public_keys: *const *const c_char,
        public_keys_len: usize,
        error: *mut RawError,
    ) -> *mut RawManager;
    pub(crate) fn relayup_manager_destroy(manager: *mut RawManager);
    pub(crate) fn relayup_manager_state(manager: *const RawManager) -> i32;
    pub(crate) fn relayup_manager_cancel(manager: *mut RawManager);
    pub(crate) fn relayup_manager_check(
        manager: *mut RawManager,
        current_version: *const c_char,
        current_build: i32,
        out: *mut RawCheckResult,
        error: *mut RawError,
    ) -> i32;
    pub(crate) fn relayup_manager_download_and_stage(
        manager: *mut RawManager,
        progress: Option<unsafe extern "C" fn(u64, u64, *mut c_void)>,
        user_data: *mut c_void,
        error: *mut RawError,
    ) -> i32;
    pub(crate) fn relayup_manager_skip(
        manager: *mut RawManager,
        build: i32,
        version: *const c_char,
        error: *mut RawError,
    ) -> i32;
    pub(crate) fn relayup_manager_apply_and_relaunch(
        manager: *mut RawManager,
        updater_pid: *mut u64,
        error: *mut RawError,
    ) -> i32;
    pub(crate) fn relayup_manager_shutdown(manager: *mut RawManager);
    pub(crate) fn relayup_manager_journal_path(manager: *const RawManager) -> *const c_char;
    pub(crate) fn relayup_version() -> *const c_char;
    pub(crate) fn relayup_report_update_ready(build: i32, error: *mut RawError) -> i32;
    pub(crate) fn relayup_report_update_failure(
        build: i32,
        reason: *const c_char,
        error: *mut RawError,
    ) -> i32;
    pub(crate) fn relayup_check_result_free(result: *mut RawCheckResult);
    pub(crate) fn relayup_error_free(error: *mut RawError);
}

#[derive(Default)]
pub(crate) struct KeepAlive {
    strings: Vec<CString>,
    args: Vec<CString>,
    arg_ptrs: Vec<*const c_char>,
    urls: Vec<CString>,
    url_ptrs: Vec<*const c_char>,
    headers: Vec<(CString, CString)>,
    header_ptrs: Vec<RawHeader>,
}

impl KeepAlive {
    pub(crate) fn text(&mut self, text: &str) -> Result<*const c_char, Error> {
        let value = cstring(text)?;
        self.strings.push(value);
        Ok(self.strings.last().unwrap().as_ptr())
    }

    pub(crate) fn path(&mut self, path: &Path) -> Result<*const c_char, Error> {
        let value = path_to_cstring(path)?;
        self.strings.push(value);
        Ok(self.strings.last().unwrap().as_ptr())
    }
}

pub(crate) fn make_raw_options(
    options: &UpdateOptions,
    keep: &mut KeepAlive,
) -> Result<RawOptions, Error> {
    let product = keep.text(&options.product)?;
    let work_root = keep.path(&options.work_root)?;
    let state_file = match &options.state_file {
        Some(path) => keep.path(path)?,
        None => ptr::null(),
    };
    let install_root = keep.path(&options.install_root)?;
    let updater_exe = keep.path(&options.updater_exe)?;
    let bootstrap_exe = match &options.bootstrap_exe {
        Some(path) => keep.path(path)?,
        None => ptr::null(),
    };
    let relaunch_exe = keep.text(&options.relaunch_exe)?;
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
        updater_manifest,
        updater_version,
        updater_build: options.updater_build,
        channel,
        device_id,
        require_platform_signature: i32::from(options.require_platform_signature),
        require_notarization: i32::from(options.require_notarization),
        require_signing_identity: i32::from(options.require_signing_identity),
        bootstrap_exe,
        health_timeout_ms: options.health_timeout_ms,
        keep_backups: options.keep_backups,
        max_payload_bytes: options.max_payload_bytes,
        max_payload_files: options.max_payload_files,
    })
}

pub(crate) fn make_raw_provider(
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

pub(crate) fn cstring(text: &str) -> Result<CString, Error> {
    CString::new(text).map_err(|_| invalid_argument("字符串包含 NUL"))
}

#[cfg(unix)]
pub(crate) fn path_to_cstring(path: &Path) -> Result<CString, Error> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid_argument("路径包含 NUL"))
}

#[cfg(windows)]
pub(crate) fn path_to_cstring(path: &Path) -> Result<CString, Error> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid_argument("Windows 路径必须是有效 UTF-8"))?;
    cstring(text)
}

pub(crate) fn invalid_argument(message: &str) -> Error {
    Error {
        code: ErrorCode::Internal,
        message: message.to_string(),
        stage: "rust".to_string(),
        retryable: false,
        sys_error: 0,
    }
}

pub(crate) unsafe fn c_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

pub(crate) fn take_error(raw: &mut RawError) -> Error {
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

pub(crate) struct ProgressState<'a> {
    pub(crate) callback: &'a mut dyn FnMut(u64, u64),
}

pub(crate) unsafe extern "C" fn progress_trampoline(done: u64, total: u64, user_data: *mut c_void) {
    // SAFETY: user_data 来自同一次同步调用中的 ProgressState，回调期间始终有效。
    let state = unsafe { &mut *(user_data as *mut ProgressState<'_>) };
    (state.callback)(done, total);
}
