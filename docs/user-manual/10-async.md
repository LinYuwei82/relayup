# 10. 异步接入：后台线程 + 事件队列模式

> 验证基线 0.3.9。本章描述的模式对应仓库内可运行示例
> [app/integration_main.cpp](../../app/integration_main.cpp)（`relayup_integration`）；
> 状态机、取消与错误语义由 `ctest` 的 core/apply 域测试覆盖。模式本身未做 GUI 宿主 E2E。

`UpdateManager` 的同步 API 不是线程安全的：`check()` / `download_and_stage()`
接受 `std::stop_token` 用于取消，`relayup_manager_cancel` 是 C ABI 下唯一允许
跨线程调用的函数。GUI、游戏循环或 async 运行时（如 Rust tokio）宿主不应把
这些调用放进主线程，而是采用本章的“后台线程 + 事件队列”结构。

## 10.1 结构总览

```
UI 线程（主循环）                    工作线程
  │                                   UpdateManager manager(...)
  │  ── start()/cancel() ──►           check(token)
  │                                     download_and_stage(token, progress)
  │  ◄── EventQueue.push() ──          apply_and_relaunch()
  │  wait_pop() 渲染                    std::exit(0)
```

三个不变式：

1. **管理器完全留在工作线程**：`UpdateManager` 的创建、check、下载、交接
   全部在同一工作线程内串行发生；UI 线程不持有 manager 指针。
2. **UI 只依赖事件**：界面消费一个事件枚举（`Checking / UpToDate / Available /
   Progress / Staged / Skipped / HandedOff / Cancelled / Failed`），不直接调用
   更新 API。以后替换更新实现时，界面代码不变。
3. **取消走 stop_token**：窗口关闭或用户点取消，只需 `stop_source.request_stop()`；
   被取消的 `check/download_and_stage` 返回 `Cancelled` 并删除半成品。

## 10.2 事件队列

参考 [app/integration_main.cpp](../../app/integration_main.cpp) 的 `EventQueue`：
互斥量 + 条件变量保护的双端队列，`close()` 之后 `wait_pop` 排空即返回 `false`，
UI 循环自然退出。要点：

- `push` 从工作线程调用；`wait_pop/close` 从 UI 线程调用。
- 事件携带完整上下文（版本、build、渠道、错误码、retryable、journal 路径），
  UI 不需要反向查询更新状态。

## 10.3 工作线程主流程

```cpp
relayup::UpdateManager manager(make_options(config), make_provider(config),
                               std::make_shared<relayup::Ed25519Verifier>(key.take()));

send(EventKind::Checking);
auto checked = manager.check(kAppVersion, kAppBuild, stop_source_.get_token());
// 失败/已最新/跳过分支各自 send 事件后 close 队列并返回

auto staged = manager.download_and_stage(
    info, stop_source_.get_token(),
    [this](std::uint64_t done, std::uint64_t total) { report_progress(done, total); });

auto receipt = manager.apply_and_relaunch(staged.value());
if (receipt)
    std::exit(0);   // 更新器已接管安装，必须立即退出，不能再访问安装目录
```

实现细节：

- **进度节流**：progress 回调在下载热路径上触发，直接逐字节推事件会淹没队列。
  示例按 `total/100` 或 1 MiB 步长节流（`report_progress`）。
- **错误分类**：`Error::code == ErrorCode::Cancelled` 映射为取消事件；
  其余按 `retryable` 决定 UI 提示“可重试”还是“需人工介入”。
- **退出纪律**：`apply_and_relaunch` 成功返回只代表更新器已拉起，工作线程必须
  立即 `std::exit(0)`（或通知 UI 走退出流程），不能再访问安装目录内的文件。
  新版本进程在 UI/主循环真正可用后调用
  `relayup::report_update_ready(build)`（见第 7 章）。

## 10.4 退出与析构顺序

宿主退出时必须按固定顺序收尾，任何一步颠倒都可能死锁或在后台线程析构管理器：

```
1. 停止接收新更新请求（UI 侧禁用入口）
2. stop_source.request_stop()          // 取消进行中的 check/download
3. worker.join()                       // 等工作线程退出
4. 释放 UpdateManager / EventQueue     // 析构兜底调用 shutdown()，幂等
```

`UpdateService`（示例类）把这个顺序封进 `stop()`，析构函数兜底调用；
`cancel()` 可从任意线程调用，`join()` 只能调用一次。

## 10.5 其他语言宿主

- **Rust（relayup-rs）**：使用 relayup-rs 自己的 Rust API（独立实现，不经过本仓库 C ABI）；
  tokio 宿主用 `spawn_blocking` 包住同步调用，线程模型与取消入口以 relayup-rs 仓库文档为准。
  管理器不是 `Send + Sync` 语义——一个 manager 实例固定绑定一个工作线程。
- **Qt**：工作线程即 `QThread`，事件队列映射为 queued signal；
  `apply_and_relaunch` 成功后走 `QCoreApplication::exit(0)` 并立即返回事件循环。

## 10.6 常见错误

| 错误 | 后果 |
| --- | --- |
| 在 UI 线程直接调 `download_and_stage` | 主循环卡住数秒到数分钟，窗口无响应 |
| 多个线程共享同一个 `UpdateManager` | 状态机校验触发 `InvalidState` 或竞态 |
| 退出时只 kill 工作线程不 join | journal/半成品可能残留，依赖恢复矩阵兜底但日志嘈杂 |
| `apply_and_relaunch` 后继续访问安装目录 | 与更新器的换入操作竞态，替换期间文件句柄/占用导致失败 |
| 忘记在新进程里 `report_update_ready` | 健康握手超时 → 更新器判定失败 → 回滚到旧版本 |
