use std::path::PathBuf;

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
    pub(crate) fn from_raw(value: i32) -> Self {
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

/// 更新器选项。健康状态通过认证 IPC 汇报，不再使用安装目录标记文件。
#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub product: String,
    pub work_root: PathBuf,
    pub state_file: Option<PathBuf>,
    pub install_root: PathBuf,
    pub updater_exe: PathBuf,
    /// 可选的稳定 bootstrapper；非空时由它监督 `updater_exe`。
    pub bootstrap_exe: Option<PathBuf>,
    /// 更新成功后要启动的程序；必须是相对于 `install_root` 的安全相对路径。
    pub relaunch_exe: String,
    pub relaunch_args: Vec<String>,
    pub health_timeout_ms: i32,
    pub keep_backups: i32,
    pub max_payload_bytes: u64,
    pub max_payload_files: u64,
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
            bootstrap_exe: None,
            relaunch_exe: String::new(),
            relaunch_args: Vec::new(),
            health_timeout_ms: 30000,
            keep_backups: 1,
            max_payload_bytes: 8 * 1024 * 1024 * 1024,
            max_payload_files: 100000,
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
    /// 清单里的更新说明（纯文本或 HTML 片段）。
    pub release_notes: String,
    /// 更新说明详情页；为空表示没有链接。
    pub release_notes_url: String,
    /// `available == false` 时的可读原因（渠道/灰度/跳过/平台不满足）。
    pub unavailable_reason: String,
}
