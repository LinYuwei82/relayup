//! 桌面应用内接入示例：启动后自动检查、后台线程下载、UI 线程消费事件。
//!
//! 与 `update_demo.rs` 的区别：本示例演示应用里常见的“后台线程 + 事件通道”结构，
//! 主线程只处理 `UpdateEvent`，不直接阻塞在 `check` / `download_and_stage` 上。
//!
//! Cargo.toml：
//! ```toml
//! [dependencies]
//! relayup = { path = "../relayup" }
//! ```
//!
//! 运行（本地目录源；把 RELAYUP_FEED 换成 https 清单地址即可走 HTTP）：
//! ```text
//! RELAYUP_FEED=./feed \
//! RELAYUP_INSTALL=./MyApp.app \
//! RELAYUP_WORK=/tmp/myapp-update \
//! RELAYUP_UPDATER=./MyApp.app/Contents/MacOS/relayup_app \
//! RELAYUP_PUBLIC_KEY=<base64> \
//! cargo run --example app_integration
//! ```
//!
//! `RELAYUP_APPLY=0` 只暂存、不交接，便于联调；默认暂存成功后立即拉起更新器并退出。

use relayup::{Error, ErrorCode, Provider, UpdateManager, UpdateOptions};
use std::env;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

// 1. 应用自己的版本信息：公钥应该编进二进制，不要从网络或可写配置读取。
const APP_VERSION: &str = "1.0.0";
const APP_BUILD: i32 = 1;

#[cfg(target_os = "macos")]
const RELAUNCH_EXE: &str = "Contents/MacOS/MyApp";
#[cfg(target_os = "windows")]
const RELAUNCH_EXE: &str = "MyApp.exe";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
const RELAUNCH_EXE: &str = "MyApp";

// 2. UI 只依赖这些事件；以后换掉更新实现时，界面代码不需要改。
#[derive(Debug)]
pub enum UpdateEvent {
    Checking,
    UpToDate,
    Available {
        version: String,
        build: i32,
        channel: String,
    },
    Progress {
        done: u64,
        total: u64,
    },
    Staged {
        journal: String,
    },
    HandedOff {
        updater_pid: u64,
    },
    Failed {
        code: ErrorCode,
        message: String,
        retryable: bool,
    },
}

pub struct AppConfig {
    feed: String,
    install: PathBuf,
    work: PathBuf,
    updater: PathBuf,
    public_key: String,
}

impl AppConfig {
    fn from_env() -> Result<Self, String> {
        fn required(name: &str) -> Result<String, String> {
            env::var(name).map_err(|_| format!("缺少环境变量 {name}"))
        }

        Ok(Self {
            feed: required("RELAYUP_FEED")?,
            install: PathBuf::from(required("RELAYUP_INSTALL")?),
            work: PathBuf::from(required("RELAYUP_WORK")?),
            updater: PathBuf::from(required("RELAYUP_UPDATER")?),
            public_key: required("RELAYUP_PUBLIC_KEY")?,
        })
    }

    fn update_options(&self) -> UpdateOptions {
        UpdateOptions {
            product: "my-rust-app".into(),
            work_root: self.work.clone(),
            install_root: self.install.clone(),
            updater_exe: self.updater.clone(),
            relaunch_exe: RELAUNCH_EXE.into(),
            ..Default::default()
        }
    }

    fn provider(&self) -> Provider {
        if self.feed.starts_with("http://") || self.feed.starts_with("https://") {
            Provider::Http(relayup::HttpOptions {
                manifest_url: self.feed.clone(),
                cache_root: self.work.join("http-cache"),
                ..Default::default()
            })
        } else {
            Provider::FileSystem {
                root: PathBuf::from(&self.feed),
            }
        }
    }
}

// 3. 后台任务：管理器完全留在工作线程里，UI 线程只收事件。
pub struct UpdateTask {
    events: Receiver<UpdateEvent>,
    join: thread::JoinHandle<()>,
}

impl UpdateTask {
    pub fn spawn(config: AppConfig, auto_apply: bool) -> Self {
        let (sender, events) = mpsc::channel();
        let join = thread::spawn(move || run_worker(config, auto_apply, sender));
        Self { events, join }
    }

    pub fn events(&self) -> &Receiver<UpdateEvent> {
        &self.events
    }

    pub fn wait(self) {
        let _ = self.join.join();
    }
}

fn run_worker(config: AppConfig, auto_apply: bool, sender: Sender<UpdateEvent>) {
    let mut manager = match UpdateManager::new(
        config.update_options(),
        config.provider(),
        &config.public_key,
    ) {
        Ok(manager) => manager,
        Err(error) => return report(error, &sender),
    };

    let _ = sender.send(UpdateEvent::Checking);
    let checked = match manager.check(APP_VERSION, APP_BUILD) {
        Ok(checked) => checked,
        Err(error) => return report(error, &sender),
    };
    if !checked.available {
        let _ = sender.send(UpdateEvent::UpToDate);
        return;
    }

    let _ = sender.send(UpdateEvent::Available {
        version: checked.version.clone(),
        build: checked.build,
        channel: checked.channel.clone(),
    });
    if let Err(error) = stage(&mut manager, &sender) {
        return report(error, &sender);
    }
    let _ = sender.send(UpdateEvent::Staged {
        journal: manager.journal_path(),
    });

    if !auto_apply {
        return;
    }

    match manager.apply_and_relaunch() {
        Ok(updater_pid) => {
            let _ = sender.send(UpdateEvent::HandedOff { updater_pid });
            // 更新器已接管安装；真实应用在这里走自己的正常退出流程。
            std::process::exit(0);
        }
        Err(error) => report(error, &sender),
    }
}

fn stage(manager: &mut UpdateManager, sender: &Sender<UpdateEvent>) -> Result<(), Error> {
    let mut reported = 0u64;
    manager.download_and_stage(|done, total| {
        // 节流：总量未知时每 1 MiB 报一次，避免 UI 消息风暴。
        let step = if total > 0 {
            (total / 100).max(1)
        } else {
            1024 * 1024
        };
        if done == total || done.saturating_sub(reported) >= step {
            reported = done;
            let _ = sender.send(UpdateEvent::Progress { done, total });
        }
    })
}

fn report(error: Error, sender: &Sender<UpdateEvent>) {
    let _ = sender.send(UpdateEvent::Failed {
        code: error.code,
        message: error.message,
        retryable: error.retryable,
    });
}

// 4. 应用侧建议：不同错误码对应不同 UI 文案，不要一律弹“更新失败”。
fn advice(code: ErrorCode, retryable: bool) -> &'static str {
    match code {
        ErrorCode::Cancelled => "已取消更新",
        ErrorCode::Network | ErrorCode::Timeout | ErrorCode::HttpStatus if retryable => {
            "网络异常，稍后自动重试"
        }
        ErrorCode::SignatureInvalid | ErrorCode::HashMismatch | ErrorCode::InvalidPatch => {
            "更新内容校验失败，已拒绝安装"
        }
        ErrorCode::DowngradeRejected => "拒绝降级到旧版本",
        ErrorCode::PermissionDenied | ErrorCode::FileLocked => "权限不足，请重新启动应用后再试",
        _ => "更新失败，请查看日志",
    }
}

fn main() {
    let config = match AppConfig::from_env() {
        Ok(config) => config,
        Err(message) => {
            eprintln!("app_integration: {message}");
            std::process::exit(2);
        }
    };
    let auto_apply = env::var("RELAYUP_APPLY").map(|value| value != "0").unwrap_or(true);

    let task = UpdateTask::spawn(config, auto_apply);
    let mut last_percent = u8::MAX;
    for event in task.events() {
        match event {
            UpdateEvent::Checking => println!("[ui] 正在检查更新…"),
            UpdateEvent::UpToDate => println!("[ui] 当前已是最新版本"),
            UpdateEvent::Available {
                version,
                build,
                channel,
            } => println!("[ui] 发现新版本 {version} (build {build})，渠道 {channel}"),
            UpdateEvent::Progress { done, total } => {
                let percent = if total > 0 {
                    (done.saturating_mul(100) / total) as u8
                } else {
                    0
                };
                if percent != last_percent {
                    last_percent = percent;
                    println!("[ui] 下载进度 {percent}%（{done}/{total}）");
                }
            }
            UpdateEvent::Staged { journal } => println!("[ui] 已暂存，journal={journal}"),
            UpdateEvent::HandedOff { updater_pid } => {
                println!("[ui] 更新器已启动 pid={updater_pid}，应用即将退出")
            }
            UpdateEvent::Failed {
                code,
                message,
                retryable,
            } => eprintln!("[ui] {}（{code:?}）：{message}", advice(code, retryable)),
        }
    }
    task.wait();
}
