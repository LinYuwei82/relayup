# 7. 接入应用：C++、其他语言与健康握手

> 英文译稿：[docs/en/07-integration.md](../en/07-integration.md)。本文是权威版本，两者冲突时以本文为准。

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

完整替换、重启与健康握手由 `tests/e2e/run_local_update.sh` 在 macOS 真机执行；同一脚本还覆盖
显式 failure 回滚和健康超时后的 `rollback_pending` → `--recover-pending` 恢复。交互式示例仍以
`relayup_integration` 的仅暂存模式为准。

## 7.2 其他语言接入（C ABI）

C++ 之外的宿主语言通过 `include/relayup/ffi.h` 的稳定 C ABI 接入，不需要重写更新逻辑。
当前 C ABI 版本为 5。

接入步骤：

1. 零初始化 `relayup_options` 与 `relayup_provider_options`，填写 `abi_version`、`struct_size`
   与业务字段（`product`、`work_root`、`install_root`、`updater_exe`、`relaunch_exe` 等）。
2. 调用 `relayup_manager_create`（轮换期用 `relayup_manager_create_with_keys`），传入 Base64 公钥。
3. 依次调用 `relayup_manager_check` → `relayup_manager_download_and_stage`
   → `relayup_manager_apply_and_relaunch`；最后一步成功后，宿主必须尽快退出，由更新器接管安装。
4. 更新后的新版本在真正可用后调用 `relayup_report_update_ready`；明确失败时调用
   `relayup_report_update_failure`，并在提供服务前退出。

约定：

- 字符串统一 UTF-8、以 NUL 结尾，只在调用期间借用；返回的 `char *` 用 `relayup_error_free` /
  `relayup_check_result_free` 释放。
- `relayup_manager` 不是线程安全的；只有 `relayup_manager_cancel` 可以在其他线程调用。
- 进度回调 `relayup_progress_fn` 在下载线程触发，回调里不要阻塞、不要销毁管理器。

Rust 用户使用独立维护的 relayup-rs（独立的 Rust 实现，不是对本 C ABI 的绑定）。本仓库 C ABI 的
字段演进规则、错误码、内存所有权与回调线程模型见仓库 `docs/abi-contract.md`。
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
  --relaunch-exe Contents/MacOS/MyApp \
  --work "$HOME/Library/Application Support/MyApp/relayup"
```

`--work` 必须与主程序实际使用的 work_root 一致；省略时 boot 不会扫描应用的工作目录，
而是退回到 `<install-root 父目录>/.relayup-recovery`，通常找不到原事务。

清理 pending 事务与 `--recover-pending` 已由 `tests/e2e` 的健康超时恢复用例在 macOS 真机执行；
跨重启恢复仍需在目标平台演练。生产接入前应演练“替换失败回滚”和进程被 `kill -9` 后的恢复。

## 7.6 接入检查清单

- [ ] 更新器放在安装目录之外，主程序退出后更新器仍可运行
- [ ] `apply_and_relaunch()` 成功后立即退出主程序
- [ ] 新版本启动后调用 `report_update_ready`，失败调用 `report_update_failure`
- [ ] 安装根为绝对路径，父目录可写，或已接入特权 helper
- [ ] 客户端公钥与发布端一致，且不来自清单
- [ ] 在目标平台测试回滚、断网、磁盘满、文件占用
- [ ] 桌面应用把更新逻辑放在后台线程，UI 线程只消费事件

## 7.7 保留安装根内的宿主数据

整树换入会把安装根整体换成包内容，安装根内的本地配置、数据库、插件因此丢失。0.5.0 起可以用保留清单
把这些路径登记下来，换入后仍是旧内容。常规接入走 `UpdateOptions::preserved_paths`（C ABI 见
`relayup_options` 尾部字段）；手工调用更新器时：

```bash
relayup_app --apply "$work/journal-<update_id>.json" \
  --product myapp --install-root /Applications/MyApp.app \
  --payload "$work/stage-1.1.0" --relaunch-exe Contents/MacOS/MyApp \
  --preserve data/app.db --preserve settings/config.ini
```

- `relayup_app` 与 `relayup_boot` 都接受可重复的 `--preserve <relative>`；C++ 侧是
  `ApplyPolicy::preserved_paths`，C ABI 是 `relayup_options` 尾部的 `preserved_paths` /
  `preserved_len`（ABI 位仍是 5）。
- 条目必须是安装根内的**安全相对路径规范形**：绝对路径、盘符/UNC、`..`、`.`、尾部分隔符，以及父链
  上的符号链接/reparse point 都会被拒。
- 只适用整树换入。单文件产物（`install_mode=file`）没有"换入后仍是旧内容"的落点，带保留清单即在
  stage 阶段判红，不会静默忽略。
- 包内与保留项同名时，旧内容让位给包内条目再被旧内容覆盖，最终以旧内容为准。
- 服务模式（helper）的可申请集上限来自受保护的 `HelperConfig.preserved_paths`，不由请求或 journal
  决定；越权条目在打开事务时判红。安装脚本侧用 `--preserve <relative>`（Windows 为 `-Preserve`，
  可重复）声明；已装好的部署要改上限，仍按受保护配置手工编辑并重启 helper。
- 原件的删除排在事务 `committed` 之后，所以回滚仍是纯树改名，不需要反向搬运。

字段语义、两段式搬运与崩溃恢复矩阵见 [docs/v4-protocol.md](../v4-protocol.md) §3–§4。
