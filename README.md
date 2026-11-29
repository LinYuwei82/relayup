# relayup（C++23 软件更新框架）

一个**进程隔离**的更新框架骨架：主程序只负责“检查 → 下载 → 校验 → 写 journal → 拉起更新器 → 退出”，
更新器独立运行，负责“等主程序退出 → 备份 → 替换 → 健康检查 → 提交/回滚 → 重启”。

> 当前骨架在 macOS（Apple clang 17）、Windows（VS 2022 17.14 / MSVC 19.44 / Windows SDK 10.0.26100）
> 和 Linux（GCC + libcurl）上都已编译、单测通过，并由 GitHub Actions 在
> `macos-latest` / `windows-latest` / `ubuntu-latest` 上持续构建与跑测（`.github/workflows/ci.yml`），
> 同时覆盖 Rust 的 `fmt`、`clippy`、`test` 与 examples 编译。
> macOS 实际跑通两套端到端流程：主程序交接后替换目录并提交；更新器自更新交接后由新更新器继续完成更新。
> Windows 已跑通 WinHTTP 本机下载 smoke，以及独立更新器真实替换安装目录的端到端流程（备份 → 替换 → 健康检查 → committed）。
> Linux 支持两种安装形态：整目录替换，以及**单文件覆盖更新**（备份旧文件 → 原子 rename 覆盖 → 健康检查 → 失败回滚）；
> 已在 Linux 上跑通真实更新器单文件覆盖 E2E 与真实 HTTPS 下载。
> 清单与更新器自更新均使用 Ed25519 detached 签名；校验失败、缺失公钥、install_root 不匹配、崩溃恢复等路径都有单测覆盖。
> 已支持多 CDN 故障转移、渠道/灰度、文件级与二进制增量、自动检查/跳过版本/Release Notes、
> 最低系统版本与架构过滤、macOS codesign 与 Windows Authenticode 校验，以及沙盒/提权边界。

---

## 1. 目标与非目标

**目标**

- 不覆盖正在运行的 exe / .app：替换动作全部在独立更新器进程里完成。
- 不把“启动更新器、等待、退出”三步暴露给业务代码，只暴露一个终止式入口。
- 所有失败走返回值（`Result<T>`），不跨 API 抛异常。
- 更新器自己重新校验，不信任主程序传来的路径、哈希或命令行。
- 更新器可自更新：先换更新器，再由新更新器完成主程序更新，且不会双重执行。

**非目标（留给后续版本）**

- GUI 会话集成：Linux systemd 服务以 root 运行并降权重启进程，但不会注入桌面会话的
  `DISPLAY`/`WAYLAND_DISPLAY`；Windows 常驻服务与 macOS LaunchAgent 同理，由宿主按平台接入。

---

## 2. 语言与平台

- **C++23 only**：`Result<T>` 直接使用 `std::expected`，不再维护 C++20 回退路径。
- **macOS + Windows + Linux**：CMake 在其他平台直接报错。
- HTTP 传输层：
  - macOS：`NSURLSession`，系统证书校验；
  - Windows：`WinHTTP`，系统证书校验；
  - Linux：`libcurl`（构建需要 `libcurl` 开发包），使用系统 CA 校验；
  - 默认只允许 HTTPS；`http://` 仅在显式 `allow_insecure_localhost` 且 host 为 localhost/127.0.0.1/[::1] 时放行（仅测试用）。
- 安装形态：macOS/Windows/Linux 均支持整目录替换与单文件覆盖更新；macOS/Windows 默认整目录（macOS 为 `.app`），Linux 上单文件形态更常用。

---

## 3. 目录结构

```
include/relayup/
  result.h            Result<T> / ErrorCode / Error
  mini_json.h         极简 JSON（清单与 journal）
  sha256.h            SHA-256、文件哈希、目录树哈希
  random.h            系统 CSPRNG 随机串（device-id）
  journal.h           主程序 ↔ 更新器的交接文件
  verifier.h          Ed25519 / 拒绝验签实现
  signer.h            Ed25519 密钥生成与签名
  provider.h          UpdateProvider / FileSystemProvider / 增量清单（多基线）
  http.h              HttpTransport / HttpProvider / TlsPolicy
  archive.h           zip/tar 解包与路径校验
  binary_delta.h      RLDP1 二进制补丁生成与应用
  platform_info.h     运行时系统版本/架构与最低版本过滤
  isolation.h         沙盒/提权检测与 XPC 助手边界
  helper_protocol.h   特权助手 JSON 协议、配置校验与 XPC 客户端
  auto_check.h        后台定时检查（interval / jitter / trigger）
  ui.h                最小更新流程：check → 询问 → 安装/跳过/稍后
  webview_ui.h        WebView 安装器：快照/消息协议与事件驱动流程
  process.h           脱离父进程启动、等待退出
  lock.h              单实例锁
  applier.h           备份/替换/健康检查/回滚/崩溃恢复
  platform_signature.h macOS codesign/spctl、Windows WinVerifyTrust（Linux 返回不支持）
  ffi.h               C ABI：供 Rust 及其他语言调用
  update_manager.h    主程序侧门面
  self_update.h       更新器自更新
rust/relayup/         Rust crate：build.rs 调 CMake 构建核心，提供安全封装
src/                  对应实现；process_posix.cpp / process_win.cpp 按平台编译
  applier.cpp         目录级备份/替换/回滚
  applier_file.cpp    单文件覆盖/回滚/崩溃恢复
  http_transport_mac.mm   macOS NSURLSession
  http_transport_win.cpp  Windows WinHTTP
  http_transport_linux.cpp Linux libcurl
app/
  demo_main.cpp       主程序示例：check → stage → handoff
  integration_main.cpp 应用内接入示例：后台线程 + 事件队列 + 取消
  relayup_main.cpp    更新器入口：ack/lock/wait/self-update/apply
  helper_main.cpp     macOS 特权助手：XPC Mach service 入口
  helper_main_win.cpp Windows 一次性提权安装器：UAC manifest + journal 应用
  helper_main_linux.cpp Linux 特权助手：systemd + Unix domain socket
  bootstrap_main.cpp  稳定 bootstrapper 入口：监督 worker、超时与兜底恢复
  sign_main.cpp       发布端密钥生成 / 签名 / 验签工具
  delta_main.cpp      relayup_delta：生成 RLDP1 二进制补丁与清单元数据
assets/installer/     安装器本地页面（index.html + installer.css/js），随产物复制到 installer-ui/
platform/macos/       LaunchDaemon plist 模板与特权助手安装/卸载脚本
platform/windows/     UAC manifest、资源脚本与提权安装器安装/卸载脚本
platform/linux/       systemd unit 与特权助手安装/卸载脚本
tests/
  test_support.h      CHECK、临时目录、二进制/文本读写、签名/传输测试替身
  fake_http.h         假 HTTP 传输与本地测试服务器辅助
  test_main.cpp       用例调度入口
  test_core.cpp       SHA、JSON、journal、版本比较、锁、提交/回滚
  test_manager.cpp    状态机、Ed25519、detached 签名、防降级
  test_manager_features.cpp Release Notes、跳过版本、自动检查、UI 流程、渠道/灰度
  test_webview_ui.cpp WebView 安装器协议、页面状态与流程转换
  test_helper_protocol.cpp 特权助手协议、配置校验与 journal 边界
  test_http.cpp       清单解析、多 CDN、续传、TLS 策略
  test_archive_delta.cpp 归档、文件级/二进制增量、多基线
  test_platform_isolation.cpp 平台过滤、沙盒/提权/助手边界
  test_security.cpp   journal 签名绑定、C ABI、自更新验签
  test_apply_recovery.cpp 安装根校验、幂等、崩溃恢复、备份清理
rust/relayup/         Rust crate：C ABI 安全封装与冒烟测试
  src/{lib,error,types,ffi,manager}.rs
  examples/update_demo.rs  可运行的 Rust 应用接入示例（CLI）
  examples/app_integration.rs 桌面应用接入示例（后台线程 + 事件通道）
.github/workflows/
  ci.yml              macOS / Windows / Linux 构建与 ctest
```

---

## 4. 角色与更新时序

| 角色 | 职责 | 约束 |
|---|---|---|
| 主程序 + `UpdateManager` | 拉清单、验签、下载、校验、写 journal、启动更新器 | 不碰安装目录里正在运行的文件 |
| 更新器 `relayup_app` | 等主程序退出、复核、备份、替换、健康检查、回滚、重启 | 独立可执行文件，放在安装目录之外 |
| 清单 / 产物 | 版本、build、URL、size、SHA256、签名 | 公钥编译进二进制，不从清单动态获取 |

```
主程序                                 更新器
  check()
  download_and_stage()
  write_journal()
  apply_and_relaunch() ── spawn ───────► 读 journal
  exit(0)                                等主程序 PID 退出（60s 超时）
                                         复核 payload 哈希
                                         旧目录/旧文件 → backup
                                         payload → install_root（目录 rename / 单文件覆盖）
                                         启动新程序
                                         等 health_file（30s）
                                         成功 → committed
                                         失败 → 恢复 backup → rolled_back → 重启旧版
```

骨架里 `apply_and_relaunch()` 返回成功即代表更新器已拉起，调用方**必须**立刻结束进程。
建议再包一层 `[[noreturn]] void relaunch_and_exit(...)`，避免调用方忘记退出。

---

## 5. 核心 API

```cpp
relayup::UpdateOptions options;
options.product = "myapp";
options.work_root = "/path/to/cache";
options.install_root = "/Applications/MyApp.app";
options.updater_exe = "/path/to/relayup_app";
options.relaunch_exe = "Contents/MacOS/MyApp";
options.health_file = "update-health";
options.channel = "stable";              // 空表示接受所有渠道
options.device_id = "";                  // 留空时自动生成并持久化到 work_root/device-id
options.manifest_public_key = kPublicKeyBase64; // 写入 journal 签名绑定，并传给更新器复核
// 轮换期可改为多公钥（"id=base64" / "!id=base64" 表示吊销）：
// options.manifest_public_keys = {kKey2025Spec, kKey2026Spec};
options.require_platform_signature = true; // 更新器在替换后校验 codesign / Authenticode；Linux 请置 false
options.require_notarization = true;       // 仅 macOS：追加 spctl 公证评估
options.require_signing_identity = true;   // 新包签名身份必须与旧版本一致（TeamID/证书指纹）
// Linux 单文件：install_root 是安装目录，relaunch_exe 是要覆盖的文件名（如 "myapp"）；
// 清单 artifact.archive=false 且产物是普通文件时自动进入单文件覆盖模式。

// 公钥编译进客户端，绝不从清单动态获取
auto key = relayup::Ed25519Verifier::from_base64(kPublicKeyBase64);
if (!key)
    return; // 公钥配置错误
relayup::UpdateManager manager(
    options,
    std::make_unique<relayup::FileSystemProvider>(feed_dir),
    std::make_shared<relayup::Ed25519Verifier>(key.take()));

auto checked = manager.check("1.0.33", 30);
if (checked && checked.value().available) {
    auto staged = manager.download_and_stage(checked.value().info);
    if (staged) {
        auto receipt = manager.apply_and_relaunch(staged.value());
        if (receipt) {
            // 更新器已启动；业务代码必须马上退出
            std::exit(0);
        }
    }
}
```

关键约定：

- `check/download_and_stage` 接受 `std::stop_token`，取消后删除半成品。
- `shutdown()` 幂等，析构兜底调用；接入后台线程后必须“停止接收 → request_stop → join → 释放”。
- 错误统一映射为 `UpdateErrorCode`，区分可重试 / 永久失败 / 取消 / 需要用户操作。
- `manager.state()` 返回 `UpdateState`；非法调用顺序返回 `InvalidState`，`shutdown()` 后返回 `Cancelled`。
- `check()` 内置防降级：状态文件默认 `work_root/update-state.json`，可用 `UpdateOptions::state_file` 覆盖；
  清单 build 低于“已见最高 build”（取状态与当前 build 的较大值）时返回 `DowngradeRejected`。
- 渠道/灰度：清单 `channel` 与 `UpdateOptions::channel` 不匹配时视为 `UpToDate`；
  `rollout`（0-100，或 `{"percentage": n}`）按 `sha256(device_id|version|build)` 稳定分桶，未命中同样返回 `UpToDate`。
- 增量：清单 `artifact.delta` 或 `artifact.deltas`（多基线数组）声明 `base_build`、`files`、`deletes`；
  按当前 build 精确选择基线，没有匹配时回退全量 `artifact.url`。增量结果仍要匹配 `artifact.sha256`（目标目录树哈希）。
  `files` 条目支持两种模式：完整文件替换，或带 `base_sha256`/`result_sha256` 的 RLDP1 二进制补丁。
- Release Notes：清单 `release_notes`（别名 `notes`）与 `release_notes_url` 会进入 `UpdateInfo`，
  `format_release_notes` 可生成纯文本摘要。
- 跳过版本：`manager.skip(build)` 把 build 持久化到状态文件；之后同一 build 返回 `UpToDate`，更高 build 仍可下发。
- 自动检查：`AutoCheckScheduler` 按 `interval ± jitter` 在后台触发回调，支持 `check_on_start` 与手动 `trigger()`。
- 最小 UI：`run_update_flow(manager, version, build, prompt)` 串起 check → 询问 → 安装/跳过/稍后；
  `console_update_prompt` 是可直接运行的控制台实现。
- WebView 安装器：`InstallerUi` + `InstallerFlow` 提供与最小 UI 相同的状态机，页面资源在
  `assets/installer/`，宿主用 WKWebView / WebView2 加载并通过 JSON 协议驱动；详见 5.1 末节。
- 特权助手（macOS）：`relayup_helper` 提供真实 XPC Mach service，按客户端签名、安装根与
  journal 签名绑定复核请求；`platform/macos/` 提供 LaunchDaemon 安装/卸载脚本。详见第 9 节。
- Windows 提权安装器：`relayup_helper.exe` 嵌入 `requireAdministrator` manifest，
  读取安装时写入的 `relayup-helper.json`，校验父进程后应用 journal，并以桌面用户令牌重启应用；
  `platform/windows/` 提供 PowerShell 安装/卸载脚本。详见第 9 节。
- Linux 特权服务：`relayup_helper` + `relayup-helper.service` 以 systemd 常驻，监听
  Unix domain socket；按 `SO_PEERCRED` 校验客户端 uid，校验 journal 后应用更新。
  `platform/linux/` 提供安装/卸载脚本。详见第 9 节。
- 平台过滤：清单 `minimum_os`（别名 `minimum_system_version`）与 `architectures`
  （别名 `supported_architectures`）不满足当前平台时不下发，`CheckResult::unavailable_reason` 给出原因。
- 隔离边界：`classify_install_privilege` 区分可写/需提权/沙盒受限；`apply_and_relaunch` 在不可写时提前拒绝；
  `validate_helper_request` + `--xpc-helper` 供特权助手校验 journal 的安装根与启动路径。
- 平台签名：`require_platform_signature` 写入 journal，更新器在 payload → install_root 之后、重启之前校验；失败自动回滚。
- journal 签名绑定：配置了 `manifest_public_key` 或 `manifest_public_keys` 时，主程序把 `check()` 验过的清单
  **原始字节 + 签名**写入 journal；更新器用受信的 `--public-key`（可重复）重新验签，并核对版本、build、产物哈希
  与实际命中的 `manifest_key_id`。缺公钥或验签失败直接拒绝执行。
- 密钥轮换：清单可声明 `key_id`，验签时只接受同 id 的可信密钥；未声明时依次尝试所有未吊销密钥（兼容旧清单）。
  发布端用 `relayup_sign keyid` 生成指纹、`keygen --id` 输出 `id=base64` 规格。完整流程见
  [docs/key-rotation.md](docs/key-rotation.md)。
- 完整状态机、journal 持久化状态、自更新交接子状态机与崩溃恢复矩阵见 [docs/state-machine.md](docs/state-machine.md)。

### 5.1 应用内接入（后台线程 + 事件队列）

完整可运行代码见 [app/integration_main.cpp](app/integration_main.cpp)：`UpdateManager` 放在工作线程，
UI 线程只消费事件；用 `std::stop_source` 支持下载中取消，并演示 `skip()`、Release Notes 与错误分类。

```cpp
std::stop_source stop;
std::thread worker([&] {
    relayup::UpdateManager manager(options, provider, verifier);
    auto checked = manager.check("1.0.0", 1, stop.get_token());
    if (!checked || !checked.value().available)
        return; // 投递 UpToDate / Failed 事件

    auto staged = manager.download_and_stage(
        checked.value().info, stop.get_token(),
        [&](std::uint64_t done, std::uint64_t total) {
            // 把进度投递到 UI 事件队列，不要在工作者线程里直接操作界面
        });
    if (!staged)
        return; // Cancelled / 可重试错误

    auto receipt = manager.apply_and_relaunch(staged.value());
    if (receipt)
        std::exit(0); // 更新器已接管安装，业务进程必须退出
});

// UI 线程：窗口关闭时 stop.request_stop(); worker.join();
```

构建与运行：

```bash
cmake --build build --target relayup_integration
RELAYUP_FEED=./feed RELAYUP_INSTALL=./MyApp.app RELAYUP_WORK=/tmp/myapp-update \
RELAYUP_UPDATER=./MyApp.app/Contents/MacOS/relayup_app \
RELAYUP_PUBLIC_KEY="$RELAYUP_PUBLIC_KEY" ./build/relayup_integration
```

`RELAYUP_APPLY=0` 只暂存、不交接；`RELAYUP_SKIP=1` 发现更新后直接调用 `manager.skip()`。

#### 最小接入（约 20 行）

如果只需要“启动时检查 + 让用户选择安装/跳过/稍后”，直接复用 `run_update_flow`：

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

`console_update_prompt` 可以替换成任意 `UpdatePrompt`，把 Install / Skip / Later 接到自己的对话框；
GUI 应用应在主线程收集选择，再把结果交给持有 `manager` 的工作线程，避免跨线程使用同一个管理器。

#### 周期性自动检查

```cpp
relayup::AutoCheckScheduler scheduler(
    relayup::AutoCheckOptions{std::chrono::hours{24}, std::chrono::minutes{30}, true},
    [&app] { app.post_update_task(); }); // 回调只投递任务，不直接调用 manager
scheduler.start();

// 用户点击“检查更新”：scheduler.trigger();
// 退出顺序：scheduler.stop(); 工作线程 request_stop + join; manager.shutdown();
```

#### WebView 安装器（完整 UI）

需要完整安装器窗口时，不必自己写原生界面：`assets/installer/` 提供本地 HTML/CSS/JS，
宿主用 WKWebView（macOS）或 WebView2（Windows）加载 `installer-ui/index.html` 即可。
页面不访问网络，CSP 只允许同目录样式与脚本。

- 资源目录：构建时自动复制到可执行文件旁 `installer-ui/`；macOS 打包放到
  `MyApp.app/Contents/Resources/installer-ui`。`InstallerUi::assets_directory(exe)` 按
  `RELAYUP_INSTALLER_ASSETS` → `Contents/Resources/installer-ui` → `exe 目录/installer-ui` 解析。
- 核心：`InstallerUi` 负责快照序列化与消息解析；`InstallerFlow` 复用与 `run_update_flow`
  相同的状态机：check → available → 下载/暂存 → ready-to-install → apply。
- 页面 → 宿主（`ready|install|apply|skip|later|cancel|retry|open-notes|dismiss`）：
  `{"relayup":1,"action":"install","locale":"zh-CN"}`；协议版本不匹配会直接拒绝。
- 宿主 → 页面：`window.relayupInstaller.render(<快照 JSON>)`。
- 页面内置演示模式：浏览器直接打开 `index.html?demo=1` 可预览全部状态与按钮。

```cpp
#include "relayup/webview_ui.h"

// UI 线程：注册消息处理器 relayupInstaller（页面已按平台自动选择
// WKWebView / WebView2 / relayupInstallerHost 三个通道发送 JSON 字符串）。
relayup::InstallerUi ui([webView](std::string script) {
    // ObjC++：sink 可能来自工作线程，切回主线程再执行
    dispatch_async(dispatch_get_main_queue(), ^{
        [webView evaluateJavaScript:@(script.c_str()) completionHandler:nil];
    });
});

const auto assets = relayup::InstallerUi::assets_directory(exe_path);
// ObjC++：
// NSURL *page = [NSURL fileURLWithPath:@((assets / "index.html").c_str())];
// [webView loadFileURL:page
//   allowingReadAccessToURL:[NSURL fileURLWithPath:@(assets.c_str())]];

// 页面消息回调（UI 线程）：只解析与渲染，不阻塞界面。
auto message = ui.receive(json_from_webview);
if (!message) {
    // 非法消息：记录日志并忽略
    return;
}

// 工作线程：start()/dispatch() 内部会做网络与磁盘 IO，并通过 ui 的 sink 回推进度。
relayup::InstallerFlow flow(manager, "1.0.0", 1, ui);
flow.start();
// 收到 install / skip / later / retry 后：flow.dispatch(*message);
// 收到 apply 后：
auto staged = flow.take_staged();
if (staged) {
    auto receipt = manager.apply_and_relaunch(*staged);
    if (receipt)
        std::exit(0); // 更新器已接管安装
}
```

`InstallerUi` 的 sink 可能在工作线程触发，宿主必须切回 UI 线程再执行 JS；
Windows 侧把 `WebMessageReceived` 的 JSON 字符串直接交给 `ui.receive()`。

#### CMake 接入

```cmake
# 以子目录方式引入 relayup 源码
add_subdirectory(third_party/relayup)

target_link_libraries(MyApp PRIVATE relayup_core)
# relayup_core 是静态库；HTTP 传输层会按平台自动链接
# Foundation / WinHTTP / bcrypt / wintrust 等系统库。
```

把 `relayup_app` 与主程序一起打包，并把实际路径填入 `UpdateOptions::updater_exe`。

### 5.2 HttpProvider

```cpp
relayup::HttpProviderOptions http;
http.manifest_url = "https://example.com/app/manifest.json";
http.manifest_urls = {"https://cdn2.example.com/app/manifest.json"}; // 主地址失败时按序回退
http.cache_root = "/path/to/cache/http"; // .part / .meta 放这里
http.tls.require_https = true;
// 清单、签名、产物请求都会带上这些头（例如私有源鉴权）
http.extra_headers = {{"Authorization", "Bearer <token>"}};

auto provider = std::make_unique<relayup::HttpProvider>(std::move(http));
relayup::UpdateManager manager(options, std::move(provider), verifier);
```

- 传输层与协议层分离：`HttpTransport` 只做一次请求/响应；`HttpProvider` 负责清单解析、URL 解析、Range 续传、重试、SHA-256 校验。
- 多 CDN：`manifest_urls` 依次回退清单；产物清单可写 `mirrors` / `urls` 数组，网络、HTTP、404 或哈希失败时按序切换，
  本地磁盘/权限错误与取消不会触发切换。
- 附加请求头：`HttpProviderOptions::extra_headers` 会加到清单、detached 签名和产物三类请求上，适合私有源鉴权。
- 断点续传使用 `Range` + `If-Range`，支持 `206` 追加、`200` 覆盖、`416` 清空重试；`.part` 与 `.meta` 在 `cache_root` 中跨进程保留。
- 归档产物：清单里 `"archive": true`（或 `"kind": "archive"`）时，下载完成后解包到 `staging_root/payload`；解包前校验条目，拒绝绝对路径、盘符、`..`，解包后拒绝符号链接。
- 双哈希：清单里的 SHA-256 对应归档文件；journal 的 `artifact_sha256` 是解包后的目录树哈希（单文件模式为文件哈希），`archive_sha256` 保留归档哈希。
- TLS：由 NSURLSession / WinHTTP / libcurl 做证书校验，框架不允许关闭；HTTP 仅允许显式开启的 localhost 测试。
- 详细设计、状态码处理和与 Sparkle 的对照见 [docs/http-provider.md](docs/http-provider.md)；与 Sparkle 的完整设计对齐见 [docs/sparkle-alignment.md](docs/sparkle-alignment.md)。

### 5.3 Rust 接入（C ABI）

Rust 应用不需要重写更新逻辑：`include/relayup/ffi.h` 提供稳定的 C ABI，
[rust/relayup](rust/relayup) 是安全封装 crate，复用同一套验签、journal 绑定、增量与回滚。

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
    if !checked.release_notes.is_empty() {
        println!("{}", checked.release_notes);
    }
    updater.download_and_stage(|done, total| {
        eprintln!("{done}/{total}");
    })?;
    updater.apply_and_relaunch()?; // 返回更新器 PID
    // 更新器已拉起，调用方必须尽快退出进程。
} else if !checked.unavailable_reason.is_empty() {
    eprintln!("暂不更新：{}", checked.unavailable_reason);
}
```

- 依赖方式：`relayup = { path = "../relayup/rust/relayup" }`。`build.rs` 会用 CMake 构建
  `relayup_core`（Release；MSVC 多配置下也会强制 Release，避免 CRT 不匹配），因此构建机需要 CMake 与 C++ 编译器；
  Linux 还需要 `libcurl` 开发包。
- `public_key` 必填，同时用于清单验签和 journal 绑定；轮换期用
  `UpdateManager::new_with_keys(options, provider, &[key_a, key_b])` 同时信任多把密钥。
  Rust 侧不提供关闭签名校验的开关。
- `check` / `download_and_stage` / `apply_and_relaunch` 与 C++ 一样是同步 API。
- `CheckResult` 除版本信息外还包含 `release_notes`、`release_notes_url` 与
  `unavailable_reason`；`skip(build, version)` 可记录“跳过该版本”。
- `cancel_token()` 返回可 `Clone` 的 `CancelToken`，可移动到任意线程在 check/download 中
  `cancel()`；token 持有管理器句柄所有权，不会因 drop 顺序产生悬垂指针。
- `state()` 返回与 C++ 一致的状态；`journal_path()` 返回最近一次 stage 的 journal 路径。
- 支持 macOS / Windows / Linux；目录产物走整目录或 `.app` 替换，普通文件产物走单文件覆盖。
- C ABI 的字符串统一为 UTF-8；Windows 路径在库内转成宽字符路径。

可直接运行的完整接入示例见
[examples/update_demo.rs](rust/relayup/examples/update_demo.rs)：支持本地目录或 HTTPS 清单、
用户确认、进度回调、只暂存或暂存后立即交接。运行方式：

```bash
cd rust/relayup
cargo run --example update_demo -- --help
cargo run --example update_demo -- \
  --source ./feed --install ./MyApp.app --work /tmp/myapp-update \
  --updater ./MyApp.app/Contents/MacOS/relayup_app \
  --relaunch Contents/MacOS/MyApp \
  --version 1.0.0 --build 1 --public-key "$RELAYUP_PUBLIC_KEY" --apply
```

桌面应用通常不希望 UI 线程阻塞在下载上：把 `UpdateManager` 放进后台线程，用事件通道驱动界面。
完整可运行代码见 [examples/app_integration.rs](rust/relayup/examples/app_integration.rs)，核心结构：

```rust
pub enum UpdateEvent {
    Checking,
    UpToDate { reason: String },
    Available { version: String, build: i32, channel: String,
                release_notes: String, release_notes_url: String },
    Progress { done: u64, total: u64 },
    Staged { journal: String },
    HandedOff { updater_pid: u64 },
    Cancelled,
    Failed { code: ErrorCode, message: String, retryable: bool },
}

// 先创建管理器并拿取消令牌，再把管理器 move 进工作线程。
let manager = UpdateManager::new(options, provider, PUBLIC_KEY)?;
let cancel = manager.cancel_token(); // Clone + 'static，可交给 UI 线程
let (tx, rx) = std::sync::mpsc::channel();
std::thread::spawn(move || run_worker(manager, tx));

fn run_worker(mut manager: UpdateManager, tx: Sender<UpdateEvent>) {
    let _ = tx.send(UpdateEvent::Checking);
    let checked = match manager.check(APP_VERSION, APP_BUILD) {
        Ok(checked) => checked,
        Err(error) => return report(error, &tx),
    };
    if !checked.available {
        let _ = tx.send(UpdateEvent::UpToDate {
            reason: checked.unavailable_reason.clone(),
        });
        return;
    }
    let _ = tx.send(UpdateEvent::Available {
        version: checked.version.clone(),
        build: checked.build,
        channel: checked.channel.clone(),
        release_notes: checked.release_notes.clone(),
        release_notes_url: checked.release_notes_url.clone(),
    });

    if manager.download_and_stage(|done, total| {
        let _ = tx.send(UpdateEvent::Progress { done, total });
    }).is_err() {
        return;
    }
    let _ = tx.send(UpdateEvent::Staged { journal: manager.journal_path() });

    let pid = match manager.apply_and_relaunch() {
        Ok(pid) => pid,
        Err(error) => return report(error, &tx),
    };
    let _ = tx.send(UpdateEvent::HandedOff { updater_pid: pid });
    std::process::exit(0); // 更新器已接管安装，应用必须退出
}

// UI 线程：for event in rx { ... }；窗口关闭时调用 cancel.cancel()
```

```bash
cd rust/relayup
RELAYUP_FEED=./feed RELAYUP_INSTALL=./MyApp.app RELAYUP_WORK=/tmp/myapp-update \
RELAYUP_UPDATER=./MyApp.app/Contents/MacOS/relayup_app \
RELAYUP_PUBLIC_KEY="$RELAYUP_PUBLIC_KEY" \
cargo run --example app_integration
```

> `RELAYUP_APPLY=0` 只暂存、不交接，适合联调；默认暂存成功后立即拉起更新器并退出。

> 项目约定：单个源文件不超过 500 行；每个函数只承担单一职责，避免“上帝函数”，
> 编排函数只做流程串联，细节下沉到匿名命名空间的小函数。测试、Rust 模块与 HTTP 实现都按此约定拆分。

---

## 6. 更新器自更新（重点）

### 6.1 三个文件

| 文件 | 作用 |
|---|---|
| `work/relayup-<ver>/relayup-<ver>` | 已校验的新更新器副本，放在安装目录之外 |
| `work/self-update-<id>.ack` | 新更新器成功启动的证明 |
| `work/self-update-<id>.abort` | 旧更新器放弃交接的通知 |

### 6.2 完整时序

1. **旧更新器启动**：解析参数 → 读 journal 并校验 → 如果发现 abort 文件直接退出 → 写 ack（仅新更新器）→ 获取单实例锁 → 等主程序退出。
2. **检查自更新**：读取 `--updater-manifest`，用 `--public-key` 对**清单原始字节**验签；缺少公钥或验签失败时记录日志并跳过自更新；比较更新器 `build`，不高于当前则跳过。
3. **落下新更新器**：复制到 `work/relayup-<ver>/`，校验 size、SHA-256、产物签名，POSIX 下 `chmod 0755`。
4. **交接**：旧更新器用 `spawn_detached` 启动新更新器，参数包含：
   ```
   --apply <同一个 journal>
   --wait-pid <主程序或旧更新器 pid>
   --work <work>
   --lock <work>/apply.lock
   --install-root <受信安装目录>
   --public-key <清单公钥 base64>
   --ack <ack 文件>
   --abort <abort 文件>
   --no-self-update
   ```
   旧更新器持有 `apply.lock`，等待 ack 最多 10 秒。`--install-root` 继续传递给新更新器，
   保证自更新后仍然只写受信目录。
5. **新更新器启动**：
   - 先读 journal 并校验；失败则不写 ack，旧更新器会超时继续。
   - 检查 abort 文件；存在则退出。
   - 写 ack（此时旧更新器才会退出）。
   - 等待 `apply.lock`（最多 30 秒）。
   - 再次检查 abort 文件。
   - 等 `--wait-pid` 退出。
   - 因为带 `--no-self-update`，直接执行 journal 的 apply。
6. **旧更新器收到 ack**：返回 0，RAII 析构删除 `apply.lock`；新更新器拿到锁后继续。
7. **旧更新器等不到 ack**：写 abort 文件，**继续用自己的逻辑更新主程序**；它一直持锁，新更新器拿不到锁或看到 abort 后退出，因此不会双重 apply。

### 6.3 为什么这样设计

- **不在运行中的安装目录里替换自己**：Windows 会锁 exe，macOS 换整个 bundle 也会踩到运行中的 inode。新更新器先落到 `work/relayup-<ver>/`，旧更新器退出后新更新器再工作。
- **ack 必须在拿锁之前写**：新更新器要拿锁必须等旧更新器退出，而旧更新器要等 ack 才退出；先 ack 再等锁才能打破死锁。
- **abort 文件解决竞态**：旧更新器超时后不会“假装成功”，而是明确通知新更新器放弃；新更新器拿到锁后二次检查 abort。
- **`--no-self-update` 防循环**：新更新器不再检查自更新，避免 A 换 B、B 又换 C 的递归。
- **锁保证单实例**：两个更新器同时替换目录是最危险的状态，任何情况下都只能有一个持有 `apply.lock`。

### 6.4 失败矩阵

| 场景 | 行为 |
|---|---|
| 新更新器清单验签失败 | 旧更新器记录错误，继续用旧逻辑更新主程序 |
| 新更新器哈希/大小错误 | 不交接，旧更新器继续 |
| 新更新器启动失败 | 等不到 ack，写 abort，旧更新器继续 |
| 新更新器启动后读 journal 失败 | 不写 ack，旧更新器超时继续 |
| 旧更新器在 ack 后崩溃 | 新更新器等锁超时后退出，更新未执行（生产建议加 bootstrapper） |
| 新更新器拿到锁后崩溃 | 旧更新器已退出，主程序仍是旧版；下次启动重新检查更新 |
| 两个更新器同时启动 | POSIX `flock` / Windows 独占句柄，只有一个成功 |

### 6.5 生产建议：bootstrapper + worker

骨架实现的是“worker 自更新 + ack/abort/lock”。更稳的长期形态是：

```
稳定 bootstrapper（几乎不更新）
   └─ 启动 worker（可被替换）
        ├─ worker 检查新 worker → 下载/验签 → 启动新 worker → 自己退出
        └─ 新 worker 完成主程序更新
```

bootstrapper 常驻且极小，负责“worker 起不来就重启/回滚”，可以覆盖“旧更新器 ack 后崩溃”这类窗口。
如果更新器需要长期维护安全补丁，建议直接采用这种两层结构。

### 6.6 独立 bootstrapper（`relayup_boot`）

`relayup_boot` 是可选但推荐的稳定监督进程，用来闭合“进程链整体死亡后没人接手”的窗口：

- 位于安装目录之外，自身不参与自更新；worker 仍由 `relayup_app` 承担，可被替换。
- 主程序配置 `UpdateOptions::bootstrap_exe` 后，`apply_and_relaunch` 拉起 boot，
  boot 再把 `updater_exe` 作为 `--worker` 启动。
- 执行顺序：拿 `supervisor.lock` → 等主程序退出 → 按 `updater_manifest` 可选升级 worker
  → 启动 worker（固定 `--no-self-update`）→ 监控退出码与总超时。
- worker 失败或超时：先终止 worker，再由 boot 在进程内复用 `apply_journal` 兜底；
  `applying/applied` 的崩溃恢复、健康检查与回滚都走同一套逻辑。
- journal 进入 `committed/rolled_back` 视为完成；`rollback_blocked` 只记录并停止自动重试。
- `apply.lock` / `supervisor.lock` 支持清理 pid 已不存在的陈旧锁，避免崩溃后永久卡死。

```cpp
options.bootstrap_exe = "/path/to/relayup_boot";
options.updater_exe = "/path/to/relayup_app";
```

```bash
./relayup_boot --apply <journal> --worker ./relayup_app \
  --work <work> --install-root <install> --public-key "$RELAYUP_PUBLIC_KEY" \
  --wait-pid <主程序 pid> --apply-timeout-ms 300000 --max-attempts 2
```

仍需宿主补齐的部分：如果要求“boot 自身崩溃后立即恢复”，需要 Windows Service / LaunchDaemon
或登录时的一次性 RunOnce / LaunchAgent；boot 只负责在被启动后把 journal 推进到终态。

---

## 7. 安全模型

骨架已经做了：

- 清单原始字节验签（`UpdateManager::check`），支持 `signature_url` 指向的 detached 签名资源。
- 更新器自更新同样用 Ed25519 验签；没有 `--public-key` 时拒绝自更新，绝不回退到“测试签名”。
- 产物哈希复核（目录树或单文件，主程序一次，更新器再算一次）。
- 产物签名复核（`download_and_stage`，签名覆盖哈希）。
- 更新包内拒绝符号链接（`copy_tree` / `sha256_tree`）。
- `artifact.url` 必须是安全的相对路径（拒绝绝对路径、盘符和 `..`），SHA-256 必须是 64 位小写十六进制。
- 更新器只接受 journal 路径，自己重新校验 payload。
- 安装目录必须是绝对路径且不能是根目录；更新器还要求 `--install-root` 与 journal 一致，拒绝把更新写到任意目录。
- 崩溃恢复：`applying/applied` 会自动补做替换/启动/健康检查/回滚；`committed` 重复执行幂等。
- 备份清理：`ApplyOptions::keep_backups` 默认保留 1 份，按修改时间清理旧备份。
- 防降级：`work_root/update-state.json` 记录已见最高 build，拒绝“比当前新、但比已见最高旧”的重放清单（状态文件损坏时 fail closed）。
- 渠道/灰度：清单 `channel` 不匹配或稳定分桶未命中 `rollout` 时不下发；分桶只依赖 `device_id/version/build`，同一设备结果稳定。
- 多 CDN：清单地址与产物地址都可配置备用源；换源后仍然必须通过清单签名与产物哈希（目录树或单文件），降级为一个更弱的信任是不允许的。
- 文件级增量：`delta.files` 中的每个文件都要通过 SHA-256 校验，删除路径必须是安全相对路径；合并后的目录树哈希必须等于清单 `artifact.sha256`。
- 二进制增量：RLDP1 补丁应用前要求旧文件哈希等于 `base_sha256`，应用后要求结果哈希/大小等于 `result_sha256`/`result_size`；
  补丁文件本身也要通过 SHA-256 校验，最终目录树哈希仍然兜底。
- 平台过滤：不满足 `minimum_os` / `architectures` 的清单不会下发；版本比较按点分数字，架构名做 `amd64→x86_64` 等归一化。
- 签名身份一致性：开启 `require_signing_identity` 后，更新器比较新旧包的 macOS Identifier/TeamIdentifier
  或 Windows 证书指纹；ad-hoc 状态不一致、TeamID 缺失或指纹不同都会回滚。
- 隔离边界：`apply_and_relaunch` 在安装目录不可写且非提权进程时提前返回 `PermissionDenied`；
  沙盒进程直接写入返回 `Unsupported`。`--xpc-helper` 模式要求签名清单绑定，并校验 relaunch/health 路径不越出安装根。
- 平台签名：开启后更新器在替换安装目录后、重启前执行 `codesign --verify --deep --strict`（可选 `spctl --assess`）
  或 WinVerifyTrust；失败会回滚旧版本，而不是启动未签名程序。
- journal 签名绑定：更新器不信任 journal 里的版本/哈希，必须与受信公钥验过的清单一致；
  本地路径（install_root / staging_root / relaunch_exe）仍由 `--install-root` 等白名单约束。

生产仍须补：

1. journal 绑定只覆盖清单可证明的字段；install_root/relaunch_exe 等本地路径依赖更新器白名单与权限隔离，若威胁模型包含同权限本地攻击者，仍需特权分离。
2. 解包时防 zip slip、绝对路径、逃逸符号链接、解压炸弹。
3. 最小权限：优先用户级安装；系统级安装走服务 / Authorization Services / polkit；真正的 XPC/Mach 服务与 UAC 提权安装器需宿主接入。
4. 日志不打印令牌、URL 中的签名参数等敏感信息。

---

## 8. 构建、测试、demo

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Linux 需要 `libcurl` 开发包与 C++23 编译器（Ubuntu：`sudo apt-get install libcurl4-openssl-dev`，
GCC 12+ 已验证）。`/etc/os-release` 的 `VERSION_ID` 用于 `minimum_os` 过滤。

单测覆盖：SHA-256 已知向量、目录树哈希稳定性、JSON 解析/回写、journal 往返、
版本比较、防降级保护、跳过版本持久化、Release Notes 解析、自动检查调度、
渠道/灰度分桶与 device-id 持久化、单实例锁、目录替换与单文件覆盖提交、
健康检查失败回滚、崩溃恢复（applying/applied/committed）、备份清理策略、Ed25519 验签与签名、
detached 清单签名、更新器自更新验签、HTTP 清单解析、多 CDN 故障转移、附加请求头、
206 分块续传、416 重置、哈希不匹配、TLS 策略与网络重试、文件级与二进制增量、多基线选择、
平台过滤（最低系统版本/架构）、沙盒/提权探测与助手边界、
journal 签名绑定（缺公钥/篡改清单/篡改版本或哈希/错误公钥）、平台签名与签名失败回滚、
密钥轮换（重叠期多公钥、未知/吊销 key id、journal key id 绑定）、
C ABI 全流程（create/check/stage/apply/free、多公钥创建）与 Rust crate 冒烟测试。

### 发布端签名流程

发布清单使用 detached 签名：`manifest.json` 里写 `"signature_url": "manifest.sig"`，
签名文件是 base64(Ed25519(manifest 原始字节))。客户端把公钥编译/配置进程序，绝不从清单读取。
清单可声明 `key_id` 选择签名密钥；轮换与吊销步骤见 [docs/key-rotation.md](docs/key-rotation.md)。

```bash
# 1. 生成密钥（secret 只留在发布机）
./build/relayup_sign keygen --out release-key

# 2. 写清单（artifact.sha256 是产物哈希；目录产物为目录树哈希）
#    注意：签名覆盖的是文件的完整原始字节，签完不要再改一个空格或换行
./build/relayup_sign sign --key release-key.secret \
  --input feed/manifest.json --output feed/manifest.sig

# 3. 本地自检
./build/relayup_sign verify --public-key "$(cat release-key.public)" \
  --input feed/manifest.json --signature feed/manifest.sig
```

清单示例：

```json
{
  "version": "1.1.0",
  "build": 31,
  "channel": "stable",
  "rollout": 100,
  "minimum_os": "12.0",
  "architectures": ["arm64", "x86_64"],
  "release_notes": "修复崩溃并提升启动速度",
  "release_notes_url": "https://example.com/notes/1.1.0",
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "<payload 目录树哈希>",
    "mirrors": ["https://cdn2.example.com/app/payload"]
  }
}
```

增量清单示例（`artifact.sha256` 仍是**目标**目录树哈希；`url` 可省略表示没有全量回退）：

```json
{
  "version": "1.2.0",
  "build": 32,
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "<目标目录树哈希>",
    "deltas": [
      {
        "base_build": 31,
        "files": [
          {"path": "Contents/MacOS/MyApp", "url": "delta/MyApp", "size": 123456, "sha256": "<文件哈希>"},
          {"path": "Contents/MacOS/MyLib",
           "url": "delta/MyLib.rdp", "size": 20480, "sha256": "<补丁哈希>",
           "base_sha256": "<旧文件哈希>", "result_sha256": "<新文件哈希>", "result_size": 65536}
        ],
        "deletes": ["Contents/Resources/old.txt"]
      },
      {
        "base_build": 30,
        "files": [
          {"path": "Contents/MacOS/MyApp", "url": "delta/from30/MyApp", "size": 123456, "sha256": "<文件哈希>"}
        ]
      }
    ]
  }
}
```

`base_build` 与本次 `check()` 的当前 build 不一致、或旧安装目录不存在时，会回退到全量 `url`。
同一清单可放多个基线；`base_build` 重复会在解析阶段被拒绝。

生成二进制补丁（stdout 是可直接拼进清单的 JSON 元数据）：

```bash
./build/relayup_delta --old old/MyLib --new new/MyLib --output feed/delta/MyLib.rdp
# {"base_sha256":"...","result_sha256":"...","patch_sha256":"...","patch_size":20480,...}
```

发布时把 `patch_sha256`/`patch_size` 填到 `sha256`/`size`，`result_sha256`/`result_size` 照抄，
`base_sha256` 用旧版本文件哈希。补丁应用失败或结果哈希不符时整个增量更新失败，不会产生半成品。

### 发布打包与签名流水线

[.github/workflows/release.yml](.github/workflows/release.yml) 在推送 `v*` tag 或手动
`workflow_dispatch` 时构建并打包：

- macOS：`relayup-<version>-macos-<arch>.tar.gz` 与同名 `.dmg`（`relayup_app` /
  `relayup_demo` / `relayup_sign` / `relayup_delta` / `relayup_integration`）。
- Windows：`relayup-<version>-windows-x64.zip`（同名 `.exe`）。
- 两个平台都会附带 `README.md`、`LICENSE` 与 `SHA256SUMS-<platform>.txt`。
- 推送 tag 时自动创建/更新 GitHub Release；手动运行只上传 Actions artifacts。

默认**不签名**：未配置证书时日志会明确提示“产出未签名二进制”。

#### macOS：签名与公证

| Secret | 用途 |
| --- | --- |
| `MACOS_CERT_P12` | base64 编码的 Developer ID Application `.p12` |
| `MACOS_CERT_PASSWORD` | `.p12` 密码 |
| `MACOS_SIGN_IDENTITY` | 证书标识，如 `Developer ID Application: Example Inc. (TEAMID)` |
| `MACOS_NOTARY_APPLE_ID` | Apple ID 邮箱 |
| `MACOS_NOTARY_TEAM_ID` | Apple Developer Team ID |
| `MACOS_NOTARY_PASSWORD` | App 专用密码（在 appleid.apple.com 生成） |

流水线行为：

1. `codesign --options runtime --timestamp` 签 5 个可执行文件并 `--verify`；
2. 生成 `relayup-<version>-macos-<arch>.dmg`；
3. `notarytool submit --wait` 提交 DMG，成功后 `stapler staple` 装订；
4. 最后统一生成 SHA256。

从零接入：

1. 在 Apple Developer 后台创建 **Developer ID Application** 证书，从钥匙串导出为 `.p12`；
   在 Membership 页面记录 Team ID。
2. 在 [appleid.apple.com](https://appleid.apple.com) 的“登录与安全”中创建 App 专用密码。
3. 生成 base64 并写入仓库 secrets（`gh` 会提示输入或读取 stdin）：

```bash
base64 -i DeveloperID.p12 | tr -d '\n' > cert.p12.b64

gh secret set MACOS_CERT_P12 --repo LinYuwei82/relayup < cert.p12.b64
gh secret set MACOS_CERT_PASSWORD --repo LinYuwei82/relayup
gh secret set MACOS_SIGN_IDENTITY --repo LinYuwei82/relayup \
  --body "Developer ID Application: Example Inc. (ABCDE12345)"
gh secret set MACOS_NOTARY_APPLE_ID --repo LinYuwei82/relayup --body "dev@example.com"
gh secret set MACOS_NOTARY_TEAM_ID --repo LinYuwei82/relayup --body "ABCDE12345"
gh secret set MACOS_NOTARY_PASSWORD --repo LinYuwei82/relayup
```

4. 推送 `v*` tag 或手动运行 Release，日志中应出现 `notarytool submit` 与 `stapler staple`。
5. 下载 DMG 在本地复核：

```bash
xcrun stapler validate relayup-<version>-macos-<arch>.dmg
spctl --assess --type open --context context:primary-signature -v \
  relayup-<version>-macos-<arch>.dmg
codesign --verify --strict --verbose=2 /Volumes/relayup*/relayup_app
```

公证失败时用 `xcrun notarytool log <submission-id> --apple-id ... --team-id ... --password ...`
查看原因；常见问题是存在未签名代码、缺少 `--timestamp`，或 hardened runtime 与代码不兼容。

注意：

- 公证只对 `.app` / `.dmg` / `.pkg` 生效，裸 Mach-O 无法装订，因此流水线额外产出 DMG；
  `tar.gz` 内的二进制由 Gatekeeper 在线校验。
- 公证耗时通常几分钟，`--wait` 会阻塞到出结果；失败时 job 直接失败并保留日志。
- 本地验证：

```bash
xcrun notarytool submit app.dmg --apple-id "$APPLE_ID" --team-id "$TEAM_ID" \
  --password "$APP_PASSWORD" --wait
xcrun stapler staple app.dmg
xcrun stapler validate app.dmg
spctl --assess --type open --context context:primary-signature -v app.dmg
```

#### Windows：PFX / Azure 云签名 / EV 硬件令牌

流水线按优先级选择一种方式：

1. **Azure Artifact Signing（推荐，云端 EV/HSM）**

   | Secret | 用途 |
   | --- | --- |
   | `AZURE_TENANT_ID` | Azure 租户 ID |
   | `AZURE_CLIENT_ID` | App Registration 客户端 ID |
   | `AZURE_CLIENT_SECRET` | 客户端密钥 |
   | `AZURE_SIGNING_ENDPOINT` | 如 `https://eus.codesigning.azure.net/` |
   | `AZURE_SIGNING_ACCOUNT` | Artifact Signing 账户名 |
   | `AZURE_SIGNING_PROFILE` | 证书配置文件名 |

   接入步骤：

   1. 在 Azure 订阅中注册 `Microsoft.CodeSigning` 资源提供程序；
   2. 创建 Artifact Signing 账户，完成身份验证后创建 **Public Trust** 证书配置（EV 等效）；
   3. 在 Entra ID 注册应用并创建客户端密钥，在 Artifact Signing 账户上授予
      “Artifact Signing Certificate Profile Signer” 角色；
   4. 写入 secrets：

   ```bash
   gh secret set AZURE_TENANT_ID --repo LinYuwei82/relayup --body "<tenant-id>"
   gh secret set AZURE_CLIENT_ID --repo LinYuwei82/relayup --body "<client-id>"
   gh secret set AZURE_CLIENT_SECRET --repo LinYuwei82/relayup --body "<client-secret>"
   gh secret set AZURE_SIGNING_ENDPOINT --repo LinYuwei82/relayup \
     --body "https://eus.codesigning.azure.net/"
   gh secret set AZURE_SIGNING_ACCOUNT --repo LinYuwei82/relayup --body "<account>"
   gh secret set AZURE_SIGNING_PROFILE --repo LinYuwei82/relayup --body "<profile>"
   ```

   5. 运行 Release 后本地验证：

   ```powershell
   Get-AuthenticodeSignature .\relayup_app.exe | Format-List Status, SignerCertificate
   signtool verify /pa /all /v .\relayup_app.exe
   ```

   工作流调用 `azure/artifact-signing-action@v2`，支持 GitHub 托管 runner；也可以改用 OIDC 免密钥。

2. **EV 硬件令牌（自托管 runner）**

   硬件令牌（SafeNet、YubiKey 等）中的证书不能导出为 PFX，必须在插有令牌的 Windows
   runner 上签名。GitHub 托管 runner 看不到令牌，因此需要自托管 runner：

   1. 安装令牌厂商的 CSP/KSP 驱动、中间证书与根证书，确认系统能识别令牌；
   2. 确认证书位于 `LocalMachine\My` 并可访问私钥：

   ```powershell
   Get-ChildItem Cert:\LocalMachine\My |
     Where-Object { $_.Subject -match "Your Company" } |
     Format-List Subject, Thumbprint, NotAfter
   ```

   3. 打开 `certlm.msc` → 个人 → 证书 → 所有任务 → 管理私钥，授予 runner 服务账号
      读取权限（例如 `NT AUTHORITY\NETWORK SERVICE`）；
   4. 在 runner 目录配置并安装服务，打上自定义标签：

   ```powershell
   .\config.cmd --url https://github.com/LinYuwei82/relayup `
     --token <RUNNER_TOKEN> --labels windows-ev --runasservice
   ```

   5. 设置仓库变量与 secret（指纹去掉空格）：

   ```bash
   gh variable set WINDOWS_RUNNER --repo LinYuwei82/relayup --body "windows-ev"
   gh secret set WINDOWS_EV_CERT_THUMBPRINT --repo LinYuwei82/relayup \
     --body "<THUMBPRINT>"
   ```

   6. 运行 Release；流水线执行
      `signtool sign /sha1 <thumbprint> /fd SHA256 /tr <RFC3161> /td SHA256`。
      本地验证：

   ```powershell
   signtool verify /pa /all /v .\relayup_app.exe
   Get-AuthenticodeSignature .\relayup_app.exe | Format-List Status
   ```

   安全提示：release 只由 tag 或手动触发；请限制 tag 推送权限，自托管 runner 不要执行
   不可信 PR 的代码。

3. **PFX 证书（兼容路径）**

   | Secret | 用途 |
   | --- | --- |
   | `WINDOWS_CERT_PFX_BASE64` | base64 编码的 `.pfx` |
   | `WINDOWS_CERT_PASSWORD` | `.pfx` 密码 |

   仅适用于可导出证书；多数 EV 证书不可导出，应使用上面两种方式。

macOS 签名使用 hardened runtime；Windows 统一 SHA-256 摘要 + RFC3161 时间戳。

本地复现打包（macOS）：

```bash
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release --parallel 4
mkdir -p dist && cp README.md LICENSE dist/
tar -C build-release -czf "dist/relayup-$(git describe --tags --always)-macos-$(uname -m).tar.gz" \
  relayup_app relayup_demo relayup_sign relayup_delta relayup_integration
(cd dist && shasum -a 256 ./*.tar.gz > SHA256SUMS-macos.txt)
```

### 本地文件源 demo

`FileSystemProvider` 约定：

```
feed/
  manifest.json
  manifest.sig        # detached 签名
  payload/            # 目录产物，会变成 install_root
```

运行：

```bash
./build/relayup_demo \
  --source /path/to/feed \
  --install /path/to/install \
  --work /path/to/work \
  --updater ./build/relayup_app \
  --current-version 1.0.33 --current-build 30 \
  --relaunch MyApp --apply
```

不传 `--apply` 时只做检查/落盘，不启动更新器。

### 自更新 demo

```bash
./build/relayup_app \
  --apply /path/to/work/journal.json \
  --work /path/to/work \
  --lock /path/to/work/apply.lock \
  --install-root /path/to/install \
  --updater-manifest /path/to/updater-update/manifest.json \
  --public-key "$(cat release-key.public)" \
  --current-updater-version 1.0.0 \
  --current-updater-build 1
```

更新器清单格式（同样使用 detached 签名）：

```json
{
  "version": "2.0.0",
  "build": 2,
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "relayup_app",
    "size": 123456,
    "sha256": "<更新器文件 SHA-256>"
  }
}
```

`--updater-manifest` 旁边按文件名放置新更新器二进制，并为清单生成 `manifest.sig`。
缺少 `--public-key` 或验签失败时，旧更新器会记录日志并**跳过自更新**，继续用自身逻辑更新主程序。
旧更新器会把新二进制复制到 `work/relayup-2.0.0/`，交接成功后由新更新器继续执行同一个 journal。

---

## 9. 平台差异

**Windows**

- 使用 `OpenProcess(SYNCHRONIZE)` + `WaitForSingleObject` 等主程序退出。
- 开启 `require_platform_signature` 后，更新器在替换后、重启前调用 WinVerifyTrust 校验 `relaunch_exe` 的 Authenticode 签名；未签名或签名损坏会回滚。
- 运行中的 exe 不能覆盖，但可以改名；生产替换算法建议：
  `MoveFileEx(old → backup)` → `MoveFileEx(new → old, MOVEFILE_REPLACE_EXISTING)`，
  失败时退避重试，最后手段才是 `MOVEFILE_DELAY_UNTIL_REBOOT`。
- 主程序如果把更新器放进“退出即杀”的 Job Object，更新器会被一起杀掉；需要
  `CREATE_BREAKAWAY_FROM_JOB` 或不要共用 Job。
- 更新器放在 `%LOCALAPPDATA%\Vendor\Product\updater\<version>\`，不要放进安装目录。

真机验证记录（2026-11-29，`i5-12600k` / Windows + VS 2022 17.14 / MSVC 19.44 / SDK 10.0.26100）：

- 用 CMake 构建 `relayup_app` 与一个独立 harness；harness 计算 `stage/payload` 的目录树 SHA-256 并写出 `state=prepared` 的 journal。
- 运行 `relayup_app.exe --apply <journal> --work <dir>`：备份 `install/` → 用 payload 替换 → 重启 `cmd.exe /c echo ok > update-health` → 等到健康文件。
- 断言全部成立：`install/new.txt` 存在、`install/old.txt` 不存在、`install/update-health` 存在、journal `state=committed`，输出 `WINDOWS_E2E_OK`。

**Windows 提权安装器（UAC）**

`relayup_helper.exe` 嵌入 `requireAdministrator` manifest，由更新器通过 UAC 一次性拉起：

```powershell
# 管理员 PowerShell
.\platform\windows\install-helper.ps1 `
  -Helper .\build\relayup_helper.exe `
  -InstallRoot "C:\Program Files\MyApp" `
  -ClientExe "C:\Program Files\MyApp\relayup_app.exe" `
  -PublicKey $env:RELAYUP_PUBLIC_KEY
```

- 脚本校验 Authenticode 签名，复制 helper 到 `%ProgramFiles%\relayup\`，写入
  `relayup-helper.json`（安装根、公钥、允许的父进程），并执行 `relayup_helper --check`。
- 更新器调用：`relayup_app --apply <journal> --helper-service
  "C:\Program Files\relayup\relayup_helper.exe"`；客户端用 `ShellExecuteEx(runas)` 触发 UAC，
  等待提权进程退出码。
- helper 校验更新器显式传入的 `--client-pid` 镜像路径必须等于配置的 `client_exe`
  （UAC 下父进程会变成 AppInfo，不能依赖 PPID），再校验 journal 的安装根、启动路径
  与签名清单绑定；替换完成后通过 shell 窗口的桌面用户令牌 `CreateProcessWithTokenW` 重启应用，
  避免 GUI 继承高完整性级别。
- 生产必须用 Authenticode 签名（EV 或 Azure Trusted Signing 均可）；开发可用 `-AllowUnsigned`。
- 卸载：`.\platform\windows\uninstall-helper.ps1`。

**macOS**

- 替换整个 `.app`，不要逐文件覆盖；生产建议 APFS `renamex_np(..., RENAME_SWAP)` 原子交换。
- 开启 `require_platform_signature` 后，更新器在替换后自动执行 `codesign --verify --deep --strict`；
  再做公证评估需开启 `require_notarization`（`spctl --assess --type execute`）。ad-hoc 签名只适合本地验证。
- 替换前后都要处理 quarantine / App Translocation。
- 更新器要放在 `.app` 之外，或先复制到临时目录再运行。

**macOS 特权助手（XPC + LaunchDaemon）**

`relayup_helper` 是常驻的 Mach service，用于系统级安装目录（如 `/Applications`）：

```bash
sudo platform/macos/install-helper.sh \
  --helper ./build/relayup_helper \
  --install-root /Applications/MyApp.app \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-identifier com.example.myapp \
  --client-team-id ABCDE12345
```

- 脚本先 `codesign --verify --strict`，再执行 `relayup_helper --check` 自检配置，
  然后复制到 `/Library/PrivilegedHelperTools/com.relayup.helper`，渲染
  `/Library/LaunchDaemons/com.relayup.helper.plist` 并 `launchctl bootstrap`。
- plist 的 `MachServices` 注册服务名；`--relaunch-uid/gid` 由脚本按 `/dev/console`
  登录用户生成，避免助手以 root 身份启动 GUI。root 运行助手、普通用户运行应用。
- 每个 XPC 连接先用 Security 框架校验客户端 `identifier` / Team ID
  （`anchor apple generic`），再校验 journal 的安装根、启动路径与签名清单绑定，
  最后调用 `apply_journal`。任一校验失败都拒绝，不执行 install_root 之外的写入。
- 更新器侧无需 setuid：`relayup_app --apply <journal> --helper-service com.relayup.helper`
  把 journal 交给助手；助手完成替换后按配置的登录用户重启应用。
- 生产签名：`codesign --sign "Developer ID Application: ..." --options runtime --timestamp
  relayup_helper`，并对 helper 公证；宿主 App 与 helper 使用同一 Team ID。
- 卸载：`sudo platform/macos/uninstall-helper.sh`。
- 已用 GUI LaunchAgent 对真实 Mach service 做往返验证：客户端连接 → 助手校验 → 返回结构化拒绝响应。

**Linux**

- HTTP 使用 `libcurl`：构建机需要 `libcurl` 开发包（Ubuntu：`libcurl4-openssl-dev`）。
- 支持**单文件覆盖更新**：清单 `artifact.archive` 为 false，产物是单个可执行文件；
  `install_root` 是安装目录，`relaunch_exe` 是目录内的目标文件名。
  更新器先备份旧文件，再把新文件复制到目标目录内并用 `rename` 原子覆盖；
  健康检查失败时恢复备份。
- 单文件模式同样支持崩溃恢复：journal 处于 `applying/applied` 时按备份与目标哈希判断继续安装或补做健康检查。
- 平台签名：Linux 没有统一的系统级可执行文件签名校验，开启 `require_platform_signature`
  会按失败处理；安全边界由清单 Ed25519 签名与产物 SHA-256 保证。
- 完整接入步骤、清单示例、回滚/崩溃恢复与排障见
  [docs/linux-single-file.md](docs/linux-single-file.md)。

**Linux 特权服务（systemd + Unix socket）**

```bash
sudo platform/linux/install-helper.sh \
  --helper ./build/relayup_helper \
  --install-root /opt/MyApp \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-uid "$(id -u "$USER")" --client-gid "$(id -g "$USER")"
```

- 脚本安装 `/usr/local/libexec/relayup/relayup_helper`，写入 `/etc/relayup/helper.json`，
  安装 `relayup-helper.service` 并 `systemctl enable --now`；`RuntimeDirectory=relayup`
  创建 `/run/relayup`。
- 协议与 macOS/Windows 相同，只是传输改为 4 字节大端长度前缀 + JSON 的 Unix socket；
  默认 `/run/relayup/helper.sock`（配置里的 `service_name`）。
- 助手用 `SO_PEERCRED` 校验客户端 uid：允许 root 与配置的 `relaunch_uid`；
  socket 权限 `0660` 并 chown 到 `relaunch_gid`，其他用户无法连接。
- 更新器调用：`relayup_app --apply <journal> --helper-service /run/relayup/helper.sock`。
- systemd 的加固项（`RestrictAddressFamilies=AF_UNIX`、`PrivateTmp`、`NoNewPrivileges`）
  不限制安装根写入；GUI 应用的 `DISPLAY`/`WAYLAND_DISPLAY` 需宿主自行注入或改用用户级服务。
- 卸载：`sudo platform/linux/uninstall-helper.sh`。
- CI（ubuntu-latest）已覆盖 Linux 构建、全量单测，并真实安装 `relayup-helper.service`、
  通过 Unix socket 提交 journal 完成 systemd → 助手 → 结构化拒绝的往返验证。

**所有平台**

- 更新器用 `/MT`（Windows）或静态链接，减少目标机缺运行库的失败。
- 目录模式要求 `staging_root` 和 `install_root` 在同一文件系统，否则 `rename` 会失败；
  单文件模式会把产物复制到目标目录再 `rename`，可以跨文件系统。
- 备份目录保留策略要明确：立即删除、保留 N 天、或只保留上一版。
- 系统级安装目录（macOS `/Applications`、Windows `Program Files`、Linux `/opt`）通常不可写：
  `apply_and_relaunch` 会提前返回 `PermissionDenied`；需要宿主提供提权机制或改用用户级安装。
  macOS 使用第 9 节的 `relayup_helper`（XPC/LaunchDaemon），Windows 使用 `relayup_helper.exe`
  （UAC 提权），Linux 使用 systemd + Unix socket 助手；`--xpc-helper` 仍保留给由宿主自行拉起的
  特权进程，它只接受带签名清单绑定的 journal 和预配置安装根。

---

## 10. 与现有应用的接入建议

1. 如果应用已有清单解析/版本比较逻辑，保留它作为 `UpdateProvider` 的策略实现，不必重写判定。
2. 新增独立的更新器可执行目标（例如 `MyAppUpdater.exe` 或 macOS 独立 helper），放在安装目录之外。
3. 主程序侧只新增 `UpdateManager` 门面，封装 `check → stage → handoff`。
4. 把现有清单里的 `build` 语义映射到 journal 的 `from_build/to_build`。
5. 先在一台真机上跑通“替换失败回滚”和“kill -9 恢复”，再开启增量、灰度与平台签名。

---

## 11. 已知限制 / TODO

- **归档解包依赖系统工具**：macOS 用 `ditto`/`unzip`/`tar`，Windows 用 `tar.exe`，Linux 用 `unzip`/`tar`；已做条目路径预检，但仍建议后续替换为受控解包库。
- **journal 签名绑定是“清单绑定”而非独立私钥签名**：主程序只持有公钥，无法在本地生成新的签名；
  因此 journal 携带已验签的清单，更新器重新验签并核对版本/build/产物哈希。它能阻止篡改这些字段，
  但不能证明 `install_root`/`relaunch_exe` 一定来自主程序，仍需 `--install-root` 白名单与权限隔离。
- **单实例锁由内核释放**：POSIX 使用 `flock`，Windows 使用 `FILE_SHARE_NONE` 独占句柄；
  进程崩溃后锁自动释放。旧的目录锁会由 `acquire_recovering_stale` 自动迁移。
- **等待进程退出不是轮询**：macOS 使用 `kqueue`/`EVFILT_PROC`，Linux 使用 `pidfd_open` + `poll`；
  不支持时退回 50ms 轮询。
- **Windows 真机回归**：已完成 VS 2022 Debug 构建 + `ctest` 全通过、UAC manifest 提取校验
  （`requestedExecutionLevel=requireAdministrator`）、`signtool sign` → `verify /pa` 签名流水线
  实测（自签根）；WinHTTP 本机下载 smoke、独立更新器的真实替换/健康检查端到端流程与自更新
  验签单测也已完成。真实签名的发布 exe 由 release 流水线的 `signtool verify /pa` 步骤校验
  （需配置证书 secrets）。尚未覆盖安装目录权限、杀毒软件锁文件与自更新跨进程真实交接。
- **没有真实健康检查协议**：目前只等文件；生产建议新程序启动后写 `ready` 或通过管道握手。
- **二进制补丁在内存中处理**：`create_binary_patch`/`apply_binary_patch` 会把旧文件读入内存做滚动哈希或复制；
  超大安装包应分文件生成补丁，或后续改为流式索引。
- **AutoCheckScheduler 只负责定时**：`UpdateManager` 仍是同步 API；下载/安装不要直接在调度线程里阻塞太久，
  建议回调只投递任务到业务线程。`shutdown()` 前必须先 `scheduler.stop()`。
- **回滚可能被占用阻塞**：新程序仍在运行时可能无法删除/覆盖新目录或新文件，会留下 `rollback_blocked` 状态。
- **备份保留策略是本地静态配置**：`ApplyOptions::keep_backups` 按 mtime 保留最近 N 份，不做时间窗口/容量配额。
- **Rust crate 未发布到 crates.io**：当前通过 path 依赖使用；`build.rs` 依赖本机 CMake 与 C++ 编译器，
  且会随 crate 一起编译 C++ 核心（首次构建较慢）。

---

## 12. 许可证

本项目使用 [GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）。
