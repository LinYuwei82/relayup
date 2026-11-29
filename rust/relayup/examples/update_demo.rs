//! 最小可运行的 Rust 应用接入示例。
//!
//! Cargo.toml：
//! ```toml
//! [dependencies]
//! relayup = { path = "../relayup" }
//! ```
//!
//! 运行（本地目录源，适合联调）：
//! ```text
//! cargo run --example update_demo -- \
//!   --source ./feed --install ./MyApp.app --work /tmp/myapp-update \
//!   --updater ./MyApp.app/Contents/MacOS/relayup_app \
//!   --relaunch Contents/MacOS/MyApp \
//!   --version 1.0.0 --build 1 --public-key <base64>
//! ```
//!
//! HTTPS 源把 `--source` 换成清单 URL 即可（同一二进制同时演示两种 Provider）。
//! 完整流程：check → 用户确认 → download_and_stage → （可选）apply_and_relaunch。
//! apply 成功后更新器接管安装，调用方必须立即退出进程。

use relayup::{HttpOptions, Provider, UpdateManager, UpdateOptions};
use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;

#[derive(Debug)]
struct Args {
    source: String,
    install: PathBuf,
    work: PathBuf,
    updater: PathBuf,
    relaunch: String,
    version: String,
    build: i32,
    public_key: String,
    product: String,
    channel: String,
    require_signature: bool,
    require_notarization: bool,
    require_identity: bool,
    apply: bool,
    yes: bool,
    skip: bool,
}

fn usage() -> &'static str {
    "用法: update_demo --source <dir|url> --install <dir> --work <dir> \
     --updater <file> --relaunch <相对路径> --version <x.y.z> --build <n> \
     --public-key <base64> [--product name] [--channel stable] \
     [--require-signature] [--require-notarization] [--require-identity] \
     [--apply] [--yes] [--skip]"
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        source: String::new(),
        install: PathBuf::new(),
        work: PathBuf::new(),
        updater: PathBuf::new(),
        relaunch: String::new(),
        version: String::new(),
        build: 0,
        public_key: String::new(),
        product: "rust-demo".into(),
        channel: String::new(),
        require_signature: false,
        require_notarization: false,
        require_identity: false,
        apply: false,
        yes: false,
        skip: false,
    };
    let mut items = env::args().skip(1);
    while let Some(flag) = items.next() {
        match flag.as_str() {
            "--source" => args.source = next_value(&mut items, &flag)?,
            "--install" => args.install = PathBuf::from(next_value(&mut items, &flag)?),
            "--work" => args.work = PathBuf::from(next_value(&mut items, &flag)?),
            "--updater" => args.updater = PathBuf::from(next_value(&mut items, &flag)?),
            "--relaunch" => args.relaunch = next_value(&mut items, &flag)?,
            "--version" => args.version = next_value(&mut items, &flag)?,
            "--build" => {
                args.build = next_value(&mut items, &flag)?
                    .parse()
                    .map_err(|_| "--build 必须是整数".to_string())?
            }
            "--public-key" => args.public_key = next_value(&mut items, &flag)?,
            "--product" => args.product = next_value(&mut items, &flag)?,
            "--channel" => args.channel = next_value(&mut items, &flag)?,
            "--require-signature" => args.require_signature = true,
            "--require-notarization" => args.require_notarization = true,
            "--require-identity" => args.require_identity = true,
            "--apply" => args.apply = true,
            "--yes" => args.yes = true,
            "--skip" => args.skip = true,
            "-h" | "--help" => return Err(usage().into()),
            other => return Err(format!("未知参数：{other}\n{}", usage())),
        }
    }
    for (name, value) in [
        ("--source", &args.source),
        ("--version", &args.version),
        ("--public-key", &args.public_key),
        ("--relaunch", &args.relaunch),
    ] {
        if value.is_empty() {
            return Err(format!("缺少 {name}\n{}", usage()));
        }
    }
    if args.install.as_os_str().is_empty()
        || args.work.as_os_str().is_empty()
        || args.updater.as_os_str().is_empty()
        || args.build <= 0
    {
        return Err(usage().into());
    }
    Ok(args)
}

fn next_value(items: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    items.next().ok_or_else(|| format!("{flag} 缺少值"))
}

fn build_provider(source: &str, work: &Path) -> Provider {
    if source.starts_with("http://") || source.starts_with("https://") {
        Provider::Http(HttpOptions {
            manifest_url: source.to_string(),
            cache_root: work.join("http-cache"),
            ..Default::default()
        })
    } else {
        Provider::FileSystem {
            root: PathBuf::from(source),
        }
    }
}

fn confirm(prompt: &str, assume_yes: bool) -> bool {
    if assume_yes {
        return true;
    }
    print!("{prompt} [y/N]: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes" | "YES")
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args().map_err(|message| -> Box<dyn std::error::Error> { message.into() })?;
    if std::env::var_os("RELAYUP_HEALTH_ENDPOINT").is_some() {
        relayup::report_update_ready(args.build)?;
    }

    let options = UpdateOptions {
        product: args.product.clone(),
        work_root: args.work.clone(),
        install_root: args.install.clone(),
        updater_exe: args.updater.clone(),
        relaunch_exe: args.relaunch.clone(),
        channel: args.channel.clone(),
        require_platform_signature: args.require_signature,
        require_notarization: args.require_notarization,
        require_signing_identity: args.require_identity,
        ..Default::default()
    };
    let provider = build_provider(&args.source, &args.work);
    let mut updater = UpdateManager::new(options, provider, &args.public_key)?;

    println!("当前版本 {} (build {})", args.version, args.build);
    let checked = updater.check(&args.version, args.build)?;
    if !checked.available {
        if checked.unavailable_reason.is_empty() {
            println!("没有可用更新。");
        } else {
            println!("本次不下发更新：{}", checked.unavailable_reason);
        }
        return Ok(());
    }
    println!(
        "发现新版本 {} (build {})，渠道 {}，产物 {}",
        checked.version, checked.build, checked.channel, checked.artifact_sha256
    );
    if !checked.release_notes.is_empty() {
        println!("更新说明：\n{}", checked.release_notes);
    }
    if !checked.release_notes_url.is_empty() {
        println!("详情：{}", checked.release_notes_url);
    }

    if args.skip {
        updater.skip(checked.build, &checked.version)?;
        println!(
            "已跳过 {} (build {})，后续 check 不再提示。",
            checked.version, checked.build
        );
        return Ok(());
    }

    if !confirm("下载并准备安装？", args.yes) {
        println!("已取消（不写入跳过状态）。");
        return Ok(());
    }

    println!("开始下载并校验…");
    let mut last_percent = u8::MAX;
    updater.download_and_stage(|done, total| {
        if let Some(percent) = done.saturating_mul(100).checked_div(total) {
            let percent = percent as u8;
            if percent != last_percent && percent % 10 == 0 {
                last_percent = percent;
                println!("  {done}/{total} 字节（{percent}%）");
            }
        }
    })?;
    println!("已暂存，journal = {}", updater.journal_path());

    if !args.apply {
        println!("未传 --apply，本次只做暂存。安装入口可稍后调用 apply_and_relaunch()。");
        return Ok(());
    }

    // apply 成功后更新器会在后台完成替换并重启应用；当前进程必须尽快退出。
    let pid = updater.apply_and_relaunch()?;
    println!("更新器已启动（pid={pid}），本进程即将退出。");
    std::process::exit(0);
}

fn main() {
    if let Err(error) = run() {
        eprintln!("update_demo: {error}");
        process::exit(1);
    }
}
