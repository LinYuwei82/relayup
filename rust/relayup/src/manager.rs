use std::marker::PhantomData;
use std::os::raw::c_void;
use std::sync::Arc;

use crate::error::Error;
use crate::ffi::{
    c_string, cstring, invalid_argument, make_raw_options, make_raw_provider, progress_trampoline,
    relayup_check_result_free, relayup_manager_apply_and_relaunch, relayup_manager_cancel,
    relayup_manager_check, relayup_manager_create_with_keys, relayup_manager_destroy,
    relayup_manager_download_and_stage, relayup_manager_journal_path, relayup_manager_shutdown,
    relayup_manager_skip, relayup_manager_state, take_error, KeepAlive, ProgressState,
    RawCheckResult, RawError, RawManager,
};
use std::ffi::CString;
use std::os::raw::c_char;
use crate::types::{CheckResult, Provider, UpdateOptions, UpdateState};

/// 底层管理器句柄。`CancelToken` 通过 `Arc` 共享所有权，
/// 保证 token 存活期间句柄不会被销毁。
pub(crate) struct ManagerInner {
    raw: *mut RawManager,
}

// C ABI 约定：relayup_manager_cancel 是唯一允许跨线程调用的方法；
// CancelToken 只暴露 cancel，因此可以安全地跨线程共享句柄。
unsafe impl Send for ManagerInner {}
unsafe impl Sync for ManagerInner {}

impl Drop for ManagerInner {
    fn drop(&mut self) {
        unsafe { relayup_manager_destroy(self.raw) }
    }
}

/// 更新管理器。非 `Sync`；`cancel_token()` 可发送到其他线程取消正在进行的操作。
pub struct UpdateManager {
    inner: Arc<ManagerInner>,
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
        Self::new_with_keys(options, provider, &[public_key_base64])
    }

    /// 多公钥版本：轮换期间同时信任新旧密钥。
    /// 每项为 `"id=base64"` 或 `"base64"`（`"!"` 前缀表示已吊销）。
    /// 清单带 `key_id` 时只接受同 id 的密钥。
    pub fn new_with_keys(
        options: UpdateOptions,
        provider: Provider,
        public_keys: &[&str],
    ) -> Result<Self, Error> {
        if public_keys.is_empty() {
            return Err(invalid_argument("public_keys 不能为空"));
        }
        let mut keep = KeepAlive::default();
        let raw_options = make_raw_options(&options, &mut keep)?;
        let raw_provider = make_raw_provider(&provider, &mut keep)?;

        let keys: Vec<CString> = public_keys
            .iter()
            .map(|key| cstring(key))
            .collect::<Result<_, _>>()?;
        let key_ptrs: Vec<*const c_char> = keys.iter().map(|key| key.as_ptr()).collect();

        let mut error = RawError::zeroed();
        let raw = unsafe {
            relayup_manager_create_with_keys(
                &raw_options,
                &raw_provider,
                key_ptrs.as_ptr(),
                key_ptrs.len(),
                &mut error,
            )
        };
        if raw.is_null() {
            return Err(take_error(&mut error));
        }
        Ok(Self {
            inner: Arc::new(ManagerInner { raw }),
            _not_sync: PhantomData,
        })
    }

    fn raw(&self) -> *mut RawManager {
        self.inner.raw
    }

    pub fn check(
        &mut self,
        current_version: &str,
        current_build: i32,
    ) -> Result<CheckResult, Error> {
        let version = cstring(current_version)?;
        let mut out = RawCheckResult::zeroed();
        let mut error = RawError::zeroed();
        let code = unsafe {
            relayup_manager_check(
                self.raw(),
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
            release_notes: unsafe { c_string(out.release_notes) },
            release_notes_url: unsafe { c_string(out.release_notes_url) },
            unavailable_reason: unsafe { c_string(out.unavailable_reason) },
        };
        unsafe { relayup_check_result_free(&mut out) };
        Ok(result)
    }

    /// 跳过指定 build：后续 `check` 不再提示该版本。`version` 可为空。
    /// 成功后最近一次 check/stage 结果失效。
    pub fn skip(&mut self, build: i32, version: &str) -> Result<(), Error> {
        let version = cstring(version)?;
        let mut error = RawError::zeroed();
        let code = unsafe { relayup_manager_skip(self.raw(), build, version.as_ptr(), &mut error) };
        if code != 0 {
            return Err(take_error(&mut error));
        }
        Ok(())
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
                self.raw(),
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
        let code = unsafe { relayup_manager_apply_and_relaunch(self.raw(), &mut pid, &mut error) };
        if code != 0 {
            return Err(take_error(&mut error));
        }
        Ok(pid)
    }

    pub fn state(&self) -> UpdateState {
        UpdateState::from_raw(unsafe { relayup_manager_state(self.raw()) })
    }

    /// 最近一次 stage 写出的 journal 路径；未 stage 时为空字符串。
    pub fn journal_path(&self) -> String {
        unsafe { c_string(relayup_manager_journal_path(self.raw())) }
    }

    pub fn cancel(&self) {
        unsafe { relayup_manager_cancel(self.raw()) }
    }

    /// 独立的取消令牌：可 clone 后移动到其他线程，在下载过程中调用 `cancel()`。
    /// token 持有管理器句柄的所有权，drop 顺序不会造成悬垂指针。
    pub fn cancel_token(&self) -> CancelToken {
        CancelToken {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn shutdown(&mut self) {
        unsafe { relayup_manager_shutdown(self.raw()) }
    }
}

/// 可跨线程克隆的取消令牌；只暴露线程安全的 `cancel()`。
#[derive(Clone)]
pub struct CancelToken {
    inner: Arc<ManagerInner>,
}

unsafe impl Send for CancelToken {}
unsafe impl Sync for CancelToken {}

impl CancelToken {
    pub fn cancel(&self) {
        unsafe { relayup_manager_cancel(self.inner.raw) }
    }
}
