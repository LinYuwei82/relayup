# macOS WKWebView 宿主样例（#9 判据 1 / 判据 3）

把 `assets/installer` 的安装页嵌进一个真实的原生宿主：`WKWebView` 承载页面，
`WKScriptMessageHandler` 收回页面动作，`evaluateJavaScript` 推宿主状态，
更新链走 `relayup::UpdateManager` 的真事务（暂存、journal、交接、恢复）。

**范围声明**：本目录只覆盖 macOS / WKWebView 一侧。Windows WebView2 在同一套桥下的
行为与消息时序**仍未验证**，其载体属真机轮（S1）；手册首页「原生 WebView 宿主集成」
行的口径不由本样例改动。

## 前置

核心库需先按 CI 同口径构建一次：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --target relayup_core relayup_ui relayup_sign relayup_app relayup_boot \
  relayup_fake_worker --parallel 4
```

宿主本身刻意不进根 `CMakeLists.txt`（该文件另有归属），由 `build.sh` 直接链静态库：

```sh
RELAYUP_BIN_DIR="$PWD/build" bash examples/macos-webview-host/build.sh
# 产物：examples/macos-webview-host/bin/relayup_host_macos
```

## 运行

```sh
# 九个端到端用例（默认全跑）
RELAYUP_BIN_DIR="$PWD/build" bash examples/macos-webview-host/run_e2e.sh

# 只跑指定用例 / 把证据复制到删树之前的目录
RELAYUP_BIN_DIR="$PWD/build" RELAYUP_E2E_CASES=full,cancel \
  RELAYUP_E2E_EVIDENCE_DIR="$HOME/relayup-evidence/<轮次>/run" \
  bash examples/macos-webview-host/run_e2e.sh

# 六条变异锚：逐条改坏宿主契约，证明上面的断言必红，并还原回全绿
RELAYUP_BIN_DIR="$PWD/build" bash examples/macos-webview-host/mutate_anchors.sh
```

`run_e2e.sh` 的产物（`bridge.jsonl` / `host.log` / `recover-*.log` / `logs/`）默认落在临时目录，
`RELAYUP_E2E_KEEP=1` 保留工作根；证据只在 EXIT 钩子里、任何删树动作之前复制。

本目录下的 `bin/`、`mutation-logs/`、`host_main.mm.mutation-backup` 都是本地运行产物，不入库。

## 场景 ↔ 判据映射

| 用例 | 场景 | 断言到的判据 |
| --- | --- | --- |
| `full` | available → install → downloading → ready-to-install → apply → installed → 交接 | 判据 1 双向桥 + 进度回传 + 终态展示；判据 3 交接链 |
| `cancel` | 下载在途中点「取消」 | 判据 1 取消回传（`stop_token` 真打断下载） |
| `skip` / `later` | 页面按钮 → `skip` / `later` 动作 | 判据 1 双向桥的三个动作 |
| `uptodate` | 清单无新版本 | 判据 1 终态展示（`up-to-date` 页） |
| `badhash` | 清单哈希被改末位 | 判据 1 失败终态 + 核心拒绝哈希不符 + 错误码回传 |
| `destroy` | 下载在途中销毁 WebView | 判据 3 页面销毁后事务仍完成暂存，渲染降级为显式跳过 |
| `killmid` | 下载在途中宿主 `_Exit` | 判据 3 宿主退出只留暂存、无事务目录，恢复链报「未发现事务」 |
| `crashrecover` | 交接后更新器在 `rename` 崩溃 | 判据 3 `relayup_boot --recover-pending` 把非终态事务推到终态 |

每个用例都以 DOM 真实文本为准（`document.body.dataset.page`、标题、进度百分比、
按钮文案与 `dataset.action`），而不是只看宿主"发脚本成功"。

## 桥接契约（实测口径）

- 页面 → 宿主：`window.webkit.messageHandlers.relayupInstaller.postMessage(...)`，
  协议版本由 `relayup::kInstallerProtocolVersion`（当前 1）随每条动作上行。
- 宿主 → 页面：`window.relayupInstaller.render(<InstallerViewModel>)`，脚本由
  `relayup::installer_render_script()` 生成，宿主不自己拼。
- **处理器名写错不会报错**：页面 `hasHost()` 判假后静默落回 DEMO 模式，桥消息归零。
  这条由变异锚 `a1-handler-name` 钉住。
- 详情页链接落在 `dataset.url`（页面把"打开"动作交给宿主），不在 `href`；
  `message` 文案只在 `failed` 页出现。断言若按 `href` / 通用文案写会恒空。

## 线程与生命周期

- `InstallerUi` 自带锁（快照 + sink），可在任意线程 `set_view`。
- `InstallerFlow` **无内部锁**：所有 `dispatch()` 必须在同一条串行队列上。本样例用一条
  工作线程 + 宿主自管队列；页面动作先到主线程，再 `enqueue` 给工作线程派发。
- 取消例外：`download_and_stage` 阻塞在工作线程里，`dispatch(Cancel)` 只能排队等待，
  所以 `stop_source_.request_stop()` 在主线程直接调用（`stop_source` 本身线程安全）。
- 生命周期由主线程 50ms 的 timer 驱动 `tick` 判定；场景达成后撤掉 timer，退出路径固定为：
  摘除消息处理器（否则 `WKUserContentController` 强引用宿主）→ `removeFromSuperview` →
  置空 `WKWebView` → `shutdownWorker`（关队列并 join）→ `host_exit`。顺序本身是生命周期证据。
  销毁后 `pumpScript:` 只记 `host_to_page_skipped`，不再向死对象打 JS。

## 两条宿主侧硬结论（本样例实测踩到）

1. **不要在 `dispatch(Apply)` 之前 `take_staged()`**。`InstallerFlow` 的 apply 前置条件是
   它自己仍持有暂存结果（`src/webview_ui.cpp:285`：`page == ReadyToInstall && staged_`），
   宿主提前取走会让
   `installed` 页永远不出现，交接也拿不到 journal。正确顺序：`dispatch(Apply)` →
   等 `installed` 真的渲染出来（渲染屏障）→ `take_staged()` → `apply_and_relaunch()`。
   变异锚 `a4-early-take-staged` 钉住这一点。
2. **自定义 `UpdateProvider` 必须搬运权限位**。只按字节复制会让暂存树里的可执行文件失去
   `x` 位，交接后健康检查失败并回滚（`新程序在健康报告前退出`）。样例用
   `status()` + `permissions()` 显式搬运，并由用例断言 `[ -x work/stage-<version>/payload/MyApp ]`
   与变异锚 `a6-perm-drop` 双向钉住。

## 变异锚（证明断言非空转）

`mutate_anchors.sh` 逐条把宿主契约改坏、重新构建、跑对应用例，要求"红因"落在点名断言上，
跑完还原并回到全绿。六条锚（全部改值/改串，不删引用，变异体保持可编译且不带新警告）：

| 锚 | 改坏的东西 | 点名变红的断言 |
| --- | --- | --- |
| `a1-handler-name` | 消息处理器名注册成 `relayupInstallerBroken` | 页面经桥发出 ready |
| `a2-dom-readback` | 回读把标题读到 `#subtitle` 元素 | available 页标题经 DOM 落地 |
| `a3-cancel-stop` | 取消分支不再 `request_stop()` | 在途下载确实被中断 |
| `a4-early-take-staged` | Install 分支抢先 `take_staged()` | 暂存 journal 文件路径来自核心 |
| `a5-progress-zero` | 在途进度恒报 0 字节 | 进度百分比落在页面上 |
| `a6-perm-drop` | 暂存写权限时与上 `owner_read`（丢掉执行位） | full 用例暂存结果丢失可执行位 |

台账落在 `mutation-logs/`（`mutation-anchors.log` 为总账，每条锚各有 `-build.log` 与 `-run.log`）。

口径校正（实测得出，不是推断）：`downloading 多次渲染` 的计数来自核心自己的进度里程碑，
把样例的分块从 64 KiB 改成 64 MiB 仍会有 5 次渲染，因此它不能作为"分块节奏"的锚；
真正能钉住进度回传的是把在途上报改成恒 0（中段百分比消失）。

## 尚未覆盖（不要当成已验证）

- **Windows WebView2**：同一套桥在真实 runtime 下的行为、消息时序、`chrome.webview` 通道，
  均未验证；需真机轮。
- **回滚侧的 relaunch 链**：本样例只做 `apply_and_relaunch` 的正向交接与崩溃恢复，
  不触发 `relaunch_old`，回滚重启的覆盖仍归 `tests/e2e/run_local_update.sh`。
- **键盘可达性 / 焦点顺序 / VoiceOver**：样例以 DOM 文本与 `aria-valuenow` 为准，未做真实
  辅助器验证。
- **签名信封的生产链路**：用例用 `relayup_sign keygen/seal` 现造密钥，只验"宿主按可信公钥
  消费清单"，不验发布侧。
- 门件落 `tests/e2e` 与 CMake 目标归 S3；本目录的脚本是取证载体，不是 CI 门件。
