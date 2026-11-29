use std::os::raw::c_void;
use std::marker::PhantomData;

use crate::error::Error;
use crate::ffi::{
    c_string, cstring, invalid_argument, make_raw_options, make_raw_provider,
    progress_trampoline, relayup_check_result_free, relayup_manager_apply_and_relaunch,
    relayup_manager_cancel, relayup_manager_check, relayup_manager_create,
    relayup_manager_destroy, relayup_manager_download_and_stage,
    relayup_manager_journal_path, relayup_manager_shutdown, relayup_manager_state,
    take_error, KeepAlive, ProgressState, RawCheckResult, RawError, RawManager,
};
use crate::types::{CheckResult, Provider, UpdateOptions, UpdateState};


/// 更新管理器。非 `Sync`；`cancel_handle()` 可跨线程取消正在进行的操作。
pub struct UpdateManager {
    pub(crate) raw: *mut RawManager,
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
    pub(crate) raw: *mut RawManager,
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
