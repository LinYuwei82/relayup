# 7. 接入应用：C++、Rust 与健康握手

## 7.1 最小 C++ 接入

`run_update_flow` 封装了“检查 → 询问 → 下载/暂存 → 安装/跳过/稍后”：

```cpp
#include "relayup/ui.h"

auto flow = relayup::run_update_flow(manager, "1.0.0", 1,
                                     relayup::console_update_prompt);
if (!flow) {
    // flow.error()：区分可重试 / 需要用户处理 / 已取消
} else if (flow.value().outcome == relayup::UpdateFlowOutcome::Staged) {
    auto receipt = manager.apply_and_relaunch(flow.value().staged.value());
    if (receipt)
        std::exit(0); // 更新器已接管安装，业务进程必须退出
}
```

如果自己组织工作线程：

```cpp
std::stop_source stop;
std::thread worker([&] {
    relayup::UpdateManager manager(options, provider, verifier);
    auto checked = manager.check("1.0.0", 1, stop.get_token());
    if (!checked || !checked.value().available)
        return;

    auto staged = manager.download_and_stage(
        checked.value().info, stop.get_token(),
        [&](std::uint64_t done, std::uint64_t total) {
            // 把进度投递到 UI 事件队列
        });
    if (!staged)
        return;

    auto receipt = manager.apply_and_relaunch(staged.value());
    if (receipt)
        std::exit(0);
});
```

`UpdateManager` 是同步 API，不要在工作线程里直接操作界面；退出时先取消、再 join。

本手册验证了 `relayup_integration` 的仅暂存模式：

![integration 暂存实际输出](images/05-integration.png)

`RELAYUP_APPLY=1` 的完整替换、重启和健康握手未在本次验证。

## 7.2 Rust 接入

仓库根就是 crate 根，路径依赖写 `relayup = { path = "../relayup" }`。crate 0.2.6 的 MSRV 为
Rust 1.85；`build.rs` 会调用 CMake 构建 C++ 核心，首次编译较慢。

```rust
use relayup::{Provider, UpdateManager, UpdateOptions};

let options = UpdateOptions {
    product: "my-rust-app".into(),
    work_root: "/tmp/my-app-work".into(),
    install_root: "/Applications/MyApp.app".into(),
    updater_exe: "/Applications/MyApp.app/Contents/MacOS/relayup_app".into(),
    relaunch_exe: "Contents/MacOS/MyApp".into(),
    ..Default::default()
};
let provider = Provider::FileSystem { root: "/tmp/my-app-feed".into() };
let mut updater = UpdateManager::new(options, provider, kPublicKeyBase64)?;

let checked = updater.check("1.0.0", 1)?;
if checked.available {
    updater.download_and_stage(|done, total| {
        eprintln!("{done}/{total}");
    })?;
    updater.apply_and_relaunch()?; // 返回更新器 PID，随后尽快退出
} else if !checked.unavailable_reason.is_empty() {
    eprintln!("暂不更新：{}", checked.unavailable_reason);
}
```

可运行示例 `update_demo` 的实际输出：

![Rust update_demo 暂存实际输出](images/07-rust-demo.png)

运行命令：

```bash
cargo run --example update_demo -- --help

cargo run --example update_demo -- \
  --source ./feed --install ./MyApp.app --work /tmp/myapp-update \
  --updater ./build/relayup_app \
  --relaunch Contents/MacOS/MyApp \
  --version 1.0.0 --build 1 --public-key "$RELAYUP_PUBLIC_KEY" --yes
```

输出中的关键行：

```text
当前版本 1.0.0 (build 1)
发现新版本 1.1.0 (build 2)，渠道 stable，产物 8677e9c0440bf1caaf6c7266d898313e68328d7f3a94d5f5f3f5abe16b1b44eb
已暂存，journal = /tmp/relayup-manual-demo/work-rust/journal-88acbbdccfe3af45a74af3bc23797bce69bd22229ee70d9e171ab4594341289b.json
未传 --apply，本次只做暂存。安装入口可稍后调用 apply_and_relaunch()。
```

Rust 侧不提供关闭签名校验的开关；`public_key` 必填。轮换期可用
`UpdateManager::new_with_keys` 同时信任多把公钥。crate 尚未真实发布到 crates.io，只能 path 依赖
或使用仓库源码；`cargo package` / `cargo publish --dry-run` 属于发布前检查，未在本次执行。

## 7.3 健康握手：必须实现的部分

更新器替换文件并启动新程序后，会等待认证 IPC：

- 新程序在 UI/主循环真正可用后调用 `report_update_ready(build)`，并等待 ack。
- 明确失败时调用 `report_update_failure(build, reason)`，并在提供服务前退出。
- 错误握手、提前退出、EOF 或超时都会进入回滚。

握手使用 nonce、`update_id`、build、PID 和启动标识校验。不要用“进程已启动”代替“应用可用”。

## 7.4 更新器自更新

更新器自身也可以先更新：清单格式与主清单一致，产物是新的 `relayup_app`。调用方传入
`--updater-manifest` 和当前更新器版本/build；旧更新器会把新二进制复制到
`work/relayup-<version>/`，交接成功后由新更新器继续处理同一个 journal。

如果缺少 `--public-key` 或验签失败，旧更新器会跳过自更新，继续用自身逻辑更新主程序。
完整时序与失败矩阵见 README 第 6 节。本次未在真机执行自更新。

## 7.5 崩溃恢复与 bootstrapper

`relayup_boot` 是稳定的 bootstrapper，可监督 worker、处理超时并执行兜底恢复：

```bash
relayup_boot --recover-pending \
  --product myapp \
  --install-root /Applications/MyApp.app \
  --relaunch-exe Contents/MacOS/MyApp
```

清理 pending 事务、跨重启恢复、`--recover-pending` 的实际行为本次未验证。生产接入前应在目标平台
演练“替换失败回滚”和进程被 `kill -9` 后的恢复。

## 7.6 接入检查清单

- [ ] 更新器放在安装目录之外，主程序退出后更新器仍可运行
- [ ] `apply_and_relaunch()` 成功后立即退出主程序
- [ ] 新版本启动后调用 `report_update_ready`，失败调用 `report_update_failure`
- [ ] 安装根为绝对路径，父目录可写，或已接入特权 helper
- [ ] 客户端公钥与发布端一致，且不来自清单
- [ ] 在目标平台测试回滚、断网、磁盘满、文件占用
- [ ] 桌面应用把更新逻辑放在后台线程，UI 线程只消费事件
