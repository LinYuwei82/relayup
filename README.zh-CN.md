# relayup（C++23 更新框架：C++ API + 稳定 C ABI）

> **本文为中文权威版本（真源）。** 仓库根目录的 [`README.md`](README.md) 是面向外部读者的英文精简稿，
> 只覆盖项目定位、入门路径、API 形状与验证状态索引；两者表述冲突时**以本文为准**，英文稿若落后请视为待修。
> 英文稿未覆盖的深层文档——[`docs/CODE_WIKI.md`](docs/CODE_WIKI.md)、`docs/win-*.md` 取证记录、
> [`docs/user-manual/`](docs/user-manual/) 除已翻译页外的其余章节、历史
> [`docs/release-notes/`](docs/release-notes/)——目前仅有中文。

relayup 是一个**进程隔离、持久化事务、可恢复健康握手**的软件更新框架。主程序负责“检查 → 下载/解包 → 校验 → 写 schema 4 journal → 拉起 boot/更新器 → 退出”；独立更新器负责安装卷物化、同卷换入、ready/failure 健康握手、提交或可恢复回滚。

> 当前协议为 journal schema 4、helper protocol 4、health protocol 2、C ABI 5 和 RLDP2；当前版本 0.5.1。
> v1/v2/v3 journal 与 helper、RLDP1 补丁和健康文件均不兼容；现行协议见 [v4 保留清单协议](docs/v4-protocol.md)，
> 统一信封台阶见 [v3-protocol.md](docs/v3-protocol.md)。
> 已在 macOS、Ubuntu 22.04（GCC 12.3）、Debian 13（GCC 14.2）与 Windows 11（MSVC 2022 / CMake 4.4）
> 完成本机构建和 `ctest`；CI（`.github/workflows/ci.yml`）在三平台执行构建、`ctest` 与真实进程 E2E，
> 仓库已配置 OSS 凭据，同仓 PR / push 会另跑真实 HTTPS feed E2E，并覆盖 Linux systemd helper smoke。
> macOS 发布流程已完成 Developer ID 签名 + `notarytool` 公证 + `stapler` 装订（v0.3.5 起真实发布）。
> Windows 11 真机已验证服务命名管道真实替换、文件占用重试与健康失败回滚、真实跨卷（自建 VHD），
> 以及服务模式重启前的令牌特权启用（acquisition，`relaunch api=create-process-as-user`）和事务落地
> 实体的访问权定型（换入根与映像带 `Users:(I)(RX)`、撤权负例 fail closed、跨卷纯继承来源整份重放）。
> 未验证：真实桌面会话、Windows Authenticode 真实证书签名、杀毒软件锁文件、系统服务故障矩阵；
> UAC 一次性提权真实替换的两条根因（`WithToken` 副本掩码缺 `TOKEN_ADJUST_SESSIONID`、换入实体
> 继承受限访问权导致桌面用户读不到映像）已随 v0.4.2 修复并在服务模式实证，2026-12-05 真人轮另出一次
> `UAC_ONCE_OK`（样本量一次、未进默认 CI，验收需真人点一次 UAC 同意），见
> [docs/win-relaunch-token-privileges.md](docs/win-relaunch-token-privileges.md)
> 与 [docs/win-transaction-file-acl.md](docs/win-transaction-file-acl.md)。
> 功能包括 Ed25519 统一信封签名、多 CDN、渠道/灰度、文件级与有界内存二进制增量、自动检查、Release Notes、
> 最低系统/架构过滤、整树换入时保留安装根内登记的宿主数据（`preserved_paths`）、macOS codesign/公证 CDHash、
> Windows Authenticode 和三平台特权 helper。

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
  base64.h            Base64 编解码
  mini_json.h         极简 JSON（清单与 journal）
  sha256.h            SHA-256、文件哈希、目录树哈希
  random.h            系统 CSPRNG 随机串（device-id）
  path_utf8.h         path ↔ UTF-8 字符串边界（Windows 非 ASCII 路径）
  journal.h           主程序 ↔ 更新器的交接文件
  verifier.h          Ed25519 / 拒绝验签实现
  signer.h            Ed25519 密钥生成与签名
  envelope.h          v3 统一信封解析/组装（清单线格式，规范 base64）
  provider.h          UpdateProvider / FileSystemProvider / 增量清单（多基线）
  http.h              HttpTransport / HttpProvider / TlsPolicy
  archive.h           进程内 ZIP/tar/tar.gz 受控解包与资源上限
  binary_delta.h      有界内存 RLDP2 二进制补丁生成与应用
  platform_info.h     运行时系统版本/架构与最低版本过滤
  isolation.h         沙盒/提权检测与 XPC 助手边界
  helper_protocol.h   特权助手 JSON 协议、配置校验与 XPC 客户端
  auto_check.h        后台定时检查（interval / jitter / trigger）
  ui.h                最小更新流程：check → 询问 → 安装/跳过/稍后
  webview_ui.h        WebView 安装器：快照/消息协议与事件驱动流程
  process.h           脱离父进程启动、等待退出与进程身份
  health.h            v2 ready/failure 认证 IPC 健康握手
  lock.h              单实例锁
  applier.h           ApplyPolicy、安装事务、回滚与 pending 恢复
  platform_signature.h macOS codesign/公证 CDHash、Windows WinVerifyTrust（Linux 返回不支持）
  ffi.h               C ABI：供其他语言宿主调用
  update_manager.h    主程序侧门面
  self_update.h       更新器自更新
  bootstrap.h         稳定 bootstrapper 选项与运行入口
src/                  对应实现；process/health 按平台编译
  transaction.cpp     目录/单文件共享的物化、换入、回滚与恢复矩阵
  transaction_apply.cpp 物化、换入、回滚与提交的实体操作
  applier.cpp         清单绑定、平台签名、健康与提交流程
  update_manager.cpp / update_manager_stage.cpp / update_manager_apply.cpp 主程序门面：check / stage / handoff
  self_update.cpp     更新器自更新验签、stage 与 ack/abort 交接
  bootstrap.cpp       supervisor 锁、worker 监督与 pending 恢复
  envelope.cpp        统一信封的规范 base64 校验、解析与组装
  health_common.cpp / health_posix.cpp / health_win.cpp  Unix socket / Windows named pipe 健康握手
  http_transport_mac.mm   macOS NSURLSession
  http_transport_win.cpp  Windows WinHTTP
  http_transport_linux.cpp Linux libcurl
app/
  demo_main.cpp       主程序示例：check → stage → handoff
  integration_main.cpp 应用内接入示例：后台线程 + 事件队列 + 取消
  relayup_main.cpp    更新器入口：ack/lock/wait/self-update/apply
  helper_main.cpp     macOS 特权助手：XPC Mach service 入口
  helper_main_win.cpp Windows 特权助手入口：一次性提权安装（可信 HelperConfig + UAC）；
                      SCM/控制台外壳与命名管道服务拆分于 helper_win_*.cpp
  helper_main_linux.cpp Linux 特权助手：systemd + Unix domain socket
  bootstrap_main.cpp  稳定 bootstrapper 入口：监督 worker、超时与兜底恢复
  sign_main.cpp       发布端密钥生成 / 签名 / 信封密封（seal）/ 验签工具
  delta_main.cpp      relayup_delta：生成 RLDP2 二进制补丁与清单元数据
assets/installer/     安装器本地页面（index.html + installer.css/js），随产物复制到 installer-ui/
platform/macos/       LaunchDaemon plist 模板与特权助手安装/卸载脚本
platform/windows/     SCM 服务/命名管道与提权安装器的安装/卸载脚本
platform/linux/       systemd unit 与特权助手安装/卸载脚本
tests/
  test_support.h      CHECK、临时目录、二进制/文本读写、签名/传输测试替身
  fake_http.h         假 HTTP 传输与本地测试服务器辅助
  fake_worker.cpp     健康握手/回滚 E2E 的假业务进程
  test_main_core.cpp / test_main_http.cpp / test_main_archive.cpp / test_main_apply.cpp
                      四个测试域的调度入口（用例按域拆成 core/http/archive/apply 四个二进制）
  test_core.cpp       SHA、JSON、journal、版本比较、锁、提交/回滚
  test_manager.cpp    状态机、Ed25519、统一信封签名、防降级
  test_manager_features.cpp Release Notes、跳过版本、自动检查、UI 流程、渠道/灰度
  test_webview_ui.cpp WebView 安装器协议、页面状态与流程转换
  test_helper_protocol.cpp 特权助手协议、配置校验与 journal 边界
  test_http.cpp       清单解析、多 CDN、续传、重试、TLS 策略
  test_archive_delta.cpp / test_archive_security.cpp 归档、文件级/二进制增量与归档安全
  test_delta_streaming.cpp  RLDP2 畸形输入、截断与资源边界
  test_tree_hash_vectors.cpp 与 relayup-rs 共享的树哈希向量
  test_platform_isolation.cpp 平台过滤、沙盒/提权/助手边界
  test_security.cpp   journal 签名绑定、C ABI、自更新验签
  test_apply_recovery.cpp 安装根校验、幂等、崩溃恢复、备份清理
  test_bootstrap.cpp  bootstrapper 监督、超时与 pending 恢复
  test_c_abi.c       纯 C 冒烟测试：仅含公开 ffi.h，校验 ABI 版本、check 与 stage
  c_abi_fixture.cpp  为 C 冒烟测试生成离线签名 feed
  run_c_abi_smoke.cmake / run_sdk_c_consumer.cmake C ABI 与安装后 SDK 冒烟
  e2e/                真实进程更新、HTTPS feed、Windows 服务命名管道/UAC/文件占用/跨卷的端到端脚本
  vectors/            vendored 共享向量（协议线格式、rollout 分桶、树哈希），与 relayup-rs 同步
  fuzz/               攻击面 fuzz harness：manifest 解析 / 归档解包 / RLDP2 补丁；
                      默认以确定性冒烟驱动进 ctest，RELAYUP_ENABLE_FUZZ=ON 构建 libFuzzer 目标
scripts/
  release-local.sh    本机三平台发布；package-macos.sh / package-sdk.* 打包
  preflight-release.sh 发布前硬门禁；bump-version.sh 版本号同步
  remote/             Linux/Windows 构建机与源码解包脚本
.github/workflows/
  ci.yml              macOS / Windows / Linux 构建、ctest 与 E2E
  release.yml         tag 构建 + 手动 dispatch 发布
  gitee-mirror.yml    GitHub → Gitee 镜像
```

---

## 4. 角色与更新时序

| 角色 | 职责 | 约束 |
|---|---|---|
| 主程序 + `UpdateManager` | 拉清单、验签、下载、校验、写 journal、启动更新器 | 不碰安装目录里正在运行的文件 |
| 更新器 `relayup_app` | 等主程序退出、复核、备份、替换、健康检查、回滚、重启 | 独立可执行文件，放在安装目录之外 |
| 清单 / 产物 | 版本、build、URL、size、SHA256、签名 | 公钥编译进二进制，不从清单动态获取 |

```
主程序                                 boot / 更新器
  check()
  download_and_stage()
  写 journal-<update_id>.json
  apply_and_relaunch() ── spawn ───────► 复核 update_id 与签名清单
  exit(0)                                等主程序 PID 退出
                                         payload 物化到安装卷 new 并重算哈希
                                         install → old；new → install（同卷 rename）
                                         启动新程序并记录 PID/启动标识
                                         等认证 IPC ready / failure
                                         ready → health_passed → committed
                                         失败 → rollback_pending → 恢复 old → rolled_back
```

`apply_and_relaunch()` 返回成功只代表更新器已拉起，调用方**必须**立刻结束进程。新应用必须在 UI/主循环真正可用后调用 `report_update_ready(build)` 并等待 ack；失败时不得继续提供服务。

---

## 5. 核心 API

```cpp
relayup::UpdateOptions options;
options.product = "myapp";
options.work_root = "/path/to/cache";
options.install_root = "/Applications/MyApp.app";
options.updater_exe = "/path/to/relayup_app";
options.relaunch_exe = "Contents/MacOS/MyApp";
options.health_timeout = std::chrono::seconds{30};
options.channel = "stable";              // 空表示接受所有渠道
options.device_id = "";                  // 留空时自动生成并持久化到 work_root/device-id
options.manifest_public_key = kPublicKeyBase64; // 写入 journal 签名绑定，并传给更新器复核
// 轮换期可改为多公钥（"id=base64" / "!id=base64" 表示吊销）：
// options.manifest_public_keys = {kKey2025Spec, kKey2026Spec};
options.require_platform_signature = true; // 更新器在替换后校验 codesign / Authenticode；Linux 请置 false
options.require_notarization = true;       // 仅 macOS：要求载荷 CDHash 出现在公证记录清单中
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
- 错误统一映射为 `ErrorCode`，区分可重试 / 永久失败 / 取消 / 需要用户操作。
- `manager.state()` 返回 `UpdateState`；非法调用顺序返回 `InvalidState`，`shutdown()` 后返回 `Cancelled`。
- `check()` 内置防降级：状态文件默认 `work_root/update-state.json`，可用 `UpdateOptions::state_file` 覆盖；
  清单 build 低于“已见最高 build”（取状态与当前 build 的较大值）时返回 `DowngradeRejected`。
- 渠道/灰度：清单 `channel` 与 `UpdateOptions::channel` 不匹配时视为 `UpToDate`；
  `rollout`（0-100，或 `{"percentage": n}`）按 `sha256(device_id|version|build)` 稳定分桶，未命中同样返回 `UpToDate`。
- 增量：清单 `artifact.delta` 或 `artifact.deltas`（多基线数组）声明 `base_build`、`files`、`deletes`；
  按当前 build 精确选择基线，没有匹配时回退全量 `artifact.url`。增量结果仍要匹配 `artifact.sha256`（目标目录树哈希）。
  `files` 条目支持两种模式：完整文件替换，或带 `base_sha256`/`result_sha256` 的 RLDP2 二进制补丁。
  生成器通过 `memory_budget` 限定索引、窗口和 literal 缓冲（默认 16 MiB），应用固定使用 64 KiB I/O 缓冲。
- `update_id` 由 product、签名清单原始字节和签名派生；交接文件为 `work_root/journal-<update_id>.json`，
  事务根默认放在与安装根**同卷**的 `work_root` 下，名为 `.relayup-<safe-product>-<update_id>`
  （`safe-product` 含规范化与 product 哈希后缀）；未设 `work_root` 或与之不同卷时回退到安装根旁。
  路径与启动参数只来自可信 `ApplyPolicy` / `HelperConfig`。
- work 与 install 可以跨文件系统：payload 先物化到安装卷事务 `new` 并复核哈希，之后的换入和回滚均为同卷 rename。
- 健康：新程序调用 `report_update_ready(build)` 并等待 ack，或调用 `report_update_failure(build, reason)`；
  nonce/update_id/build/PID 不匹配、早退、EOF 和超时均回滚。supervisor 重连不会重复启动存活应用。
- 归档：`archive=true` 必须在签名清单中声明准确的 `expanded_size`；解包在进程内使用 vendored
  libarchive 3.7.7 + zlib 1.3.1，并限制路径、文件类型、条目数、单文件、总字节和压缩比。
- Release Notes：清单 `release_notes`（别名 `notes`）与 `release_notes_url` 会进入 `UpdateInfo`，
  `format_release_notes` 可生成纯文本摘要。
- 跳过版本：`manager.skip(build)` 把 build 持久化到状态文件；之后同一 build 返回 `UpToDate`，更高 build 仍可下发。
- 自动检查：`AutoCheckScheduler` 按 `interval ± jitter` 在后台触发回调，支持 `check_on_start` 与手动 `trigger()`。
- 最小 UI：`run_update_flow(manager, version, build, prompt)` 串起 check → 询问 → 安装/跳过/稍后；
  `console_update_prompt` 是可直接运行的控制台实现。
- WebView 安装器：`InstallerUi` + `InstallerFlow` 提供与最小 UI 相同的状态机，页面资源在
  `assets/installer/`，宿主用 WKWebView / WebView2 加载并通过 JSON 协议驱动；详见 5.1 末节。
- 特权助手（macOS）：`relayup_helper` 提供 XPC Mach service，校验客户端签名和受保护的
  `HelperConfig`，再复核更新身份与签名清单；`platform/macos/` 提供 LaunchDaemon 安装/卸载脚本。
- Windows 提权安装器：`relayup_helper.exe` 嵌入 `requireAdministrator` manifest，只从受保护配置构造
  `ApplyPolicy`，校验客户端后以桌面用户令牌重启应用；安装脚本同时配置 `relayup_boot --recover-pending`。
- Linux 特权服务（实现参考，不在承诺范围）：`relayup_helper` + `relayup-helper.service` 以 systemd
  常驻，通过 Unix socket 和 `SO_PEERCRED` 校验客户端。helper protocol 4 请求只携带更新实体与 payload
  引用，不接受任意执行路径。Linux 唯一支持形态是用户级安装，系统级安装不受支持，见手册 9.2。
- 三个平台的 helper 都先把 payload 复制到特权事务目录，再对复制结果验签/哈希并安装；详见第 9 节。
- 平台过滤：清单 `minimum_os`（别名 `minimum_system_version`）与 `architectures`
  （别名 `supported_architectures`）不满足当前平台时不下发，`CheckResult::unavailable_reason` 给出原因。
- 隔离边界：`classify_install_privilege` 区分可写/需提权/沙盒受限；`ApplyPolicy` 校验安装根父目录、
  安全相对启动路径、链接/reparse point。特权模式还校验 HelperConfig 与目录所有者/权限并 fail closed。
- 平台签名：`require_platform_signature` 属于可信策略，更新器在新实体就位后、重启之前校验；失败自动回滚。
  0.3.1 起可用 `allow_untrusted_platform_signature` 显式降级：未签名/不受信只记录到 journal 与日志，
  清单 Ed25519 仍是硬门槛；默认保持严格。详见 [`docs/abi-contract.md`](docs/abi-contract.md#21-平台签名降级开关031)。
- journal 签名绑定：主程序把 `check()` 验过的清单**原始字节（信封 payload）+ 签名**写入 schema 4
  journal（清单以 `manifest_payload_b64` 规范 base64 落盘）；
  更新器用可信 `--public-key`（可重复）重新验签，并核对 update_id、版本、build、产物哈希和 key id。
  v3 起缺公钥、schema 非 4 或验签失败都会直接拒绝执行。
- 保留清单：`ApplyPolicy.preserved_paths`（C ABI 尾部字段、CLI `--preserve <relative>`、服务模式来自
  `HelperConfig` 上限）声明安装根内需跨换入保住旧内容的相对路径；只适用整树换入，单文件产物带清单即
  在 stage 判红。字段语义、两段式搬运与恢复矩阵见 [docs/v4-protocol.md](docs/v4-protocol.md)。
- 密钥轮换：清单信封可声明 `key_id`（`seal --key-id`），验签时只接受同 id 的可信密钥；缺省不声明时依次尝试所有未吊销密钥。
  发布端用 `relayup_sign keyid` 生成指纹、`keygen --id` 输出 `id=base64` 规格。完整流程见
  [docs/key-rotation.md](docs/key-rotation.md)。
- 完整状态机与恢复矩阵见 [docs/state-machine.md](docs/state-machine.md)；现行协议与成套升级步骤见
  [docs/v4-protocol.md](docs/v4-protocol.md)，v1/v2 数据拒绝与统一信封台阶见
  [docs/v3-protocol.md](docs/v3-protocol.md)。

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
- 重试：默认 4 次（含首次），按 URL 计额度；退避为 `500ms × 2^min(attempt,4)`，默认实际等待 500ms/1s/2s，公式封顶 8s；
  无抖动、不读取 `Retry-After`。可重试 408/425/429/5xx 与传输层标记 `retryable=true` 的 `Network`/`Timeout`；
  证书校验失败等 `retryable=false` 的网络错误不重试。短于自身 `Content-Length` 的响应即使有推进
  也计一次失败；`verify_downloaded_file` 的「未完成」分支为不可重试的 `InvalidState`。
- 多 CDN：`manifest_urls` 依次回退清单；产物清单可写 `mirrors` / `urls` 数组，网络、HTTP、404 或哈希失败时按序切换，
  本地磁盘/权限错误与取消不会触发切换。
- 附加请求头：`HttpProviderOptions::extra_headers` 会加到清单信封和产物两类请求上，适合私有源鉴权。
- 断点续传使用 `Range` + `If-Range`，支持 `206` 追加、`200` 覆盖、`416` 清空重试；`.part` 与 `.meta` 在 `cache_root` 中跨进程保留。
- 归档产物：清单里 `"archive": true` 时必须同时提供准确的 `expanded_size`。vendored libarchive/zlib 在进程内逐条解包，
  拒绝逃逸、绝对/越界链接、硬链接、特殊文件和规范化冲突，并按实际输出执行条目/字节/压缩比上限。
- 双哈希与展开大小：清单里的 SHA-256 对应归档文件；journal 的 `artifact_sha256` 是解包后的目录树哈希
  （单文件模式为文件哈希），`archive_sha256` 保留归档哈希，`archive_expanded_size` 绑定签名声明的展开总字节。
- TLS：由 NSURLSession / WinHTTP / libcurl 做证书校验，框架不允许关闭；HTTP 仅允许显式开启的 localhost 测试。
- 详细设计、状态码处理和与 Sparkle 的对照见 [docs/http-provider.md](docs/http-provider.md)；与 Sparkle 的完整设计对齐见 [docs/sparkle-alignment.md](docs/sparkle-alignment.md)。

### 5.3 其他语言接入（C ABI）

C++ 是 relayup 的主接口；其他语言不需要重写更新逻辑：`include/relayup/ffi.h` 提供稳定的 C ABI
（当前 `RELAYUP_ABI_VERSION` 为 5），复用同一套验签、journal 绑定、增量与回滚。

- 结构体带 `abi_version` 与 `struct_size`，调用方零初始化后逐字段填写；新增字段只追加、不重排。
- 字符串统一 UTF-8、以 NUL 结尾，仅在调用期间借用；返回的 `char *` 用对应的 `relayup_*_free` 释放。
- `relayup_manager` 不是线程安全的；只有 `relayup_manager_cancel` 可以在其他线程调用。
- 更新后的宿主调用 `relayup_report_update_ready` / `relayup_report_update_failure` 完成健康握手。

最小调用顺序：`relayup_manager_create` → `relayup_manager_check` → `relayup_manager_download_and_stage`
→ `relayup_manager_apply_and_relaunch`（成功后调用方必须尽快退出进程）。

Rust 用户可使用独立维护的 relayup-rs（独立的 Rust 实现，不是对本 C ABI 的绑定）；本仓库不再内置 Rust crate。
完整的字段演进规则、错误码、内存所有权与回调线程模型见 [C ABI 契约](docs/abi-contract.md)。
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
   --apply <work>/journal-<update_id>.json
   --product <可信 product>
   --payload <已暂存 payload>
   --relaunch-exe <安装根内相对路径>
   --wait-pid <主程序或旧更新器 pid>
   --work <work>
   --lock <work>/apply.lock
   --install-root <受信安装目录>
   --public-key <清单公钥 base64>
   --ack <ack 文件>
   --abort <abort 文件>
   --no-self-update
   ```
   旧更新器持有 `apply.lock`，等待 ack 最多 10 秒。product、install、payload、relaunch、公钥和资源策略
   都继续传递给新更新器，保证自更新不会改变可信安装策略。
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
| 旧更新器在 ack 后崩溃 | 新更新器等锁并继续；生产环境由 bootstrapper 覆盖监督窗口 |
| 新更新器拿到锁后崩溃 | 事务 journal 与实体保留；由 boot `--recover` / `--recover-pending` 继续 |
| 两个更新器同时启动 | POSIX `flock` / Windows 独占句柄，只有一个成功 |

### 6.5 生产建议：bootstrapper + worker

默认路径是“worker 自更新 + ack/abort/lock”；需要闭合“更新链整体死亡”窗口时，叠加稳定 bootstrapper：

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
- worker 失败或超时：只允许终止 relayup worker，再由 boot 在进程内复用 `apply_journal` 兜底；
  物化、换入、健康重连与回滚都走同一事务恢复矩阵，绝不强杀业务应用。
- journal 进入 `committed/rolled_back` 视为完成；`rollback_pending` 可由 `--recover` 或 `--recover-pending` 重试。
- `health_passed` 在 ready ack 前持久化；supervisor 崩溃后存活子进程重连，不重复启动。
- `apply.lock` / `supervisor.lock` 支持清理 pid 已不存在的陈旧锁，避免崩溃后永久卡死。

```cpp
options.bootstrap_exe = "/path/to/relayup_boot";
options.updater_exe = "/path/to/relayup_app";
```

```bash
./relayup_boot --apply <work>/journal-<update_id>.json --worker ./relayup_app \
  --product myapp --install-root <install> --payload <staged-payload> \
  --relaunch-exe <安装根内相对路径> --work <work> \
  --public-key "$RELAYUP_PUBLIC_KEY" --wait-pid <主程序 pid> \
  --apply-timeout-ms 300000 --max-attempts 2
```

macOS LaunchDaemon、Linux systemd helper 和 Windows 安装脚本已接入启动时 pending 恢复。
用户级安装仍需宿主配置登录触发；boot 只负责在被启动后推进事务，不会凭空获得常驻能力。

---

## 7. 安全模型

v3 已实现：

- 清单统一信封 Ed25519 验签（签名严格覆盖信封 payload 原始字节）、updater 自更新验签、产物签名与目录树/文件哈希复核。
- `update_id` 绑定 product、清单原始字节和签名；journal 不再是本地路径授权。
- `ApplyPolicy` 要求绝对安装根、非文件系统根、安装根父目录可写和安全相对 `relaunch_exe`，并检查链接/reparse point。
- helper protocol 4 只从受保护 HelperConfig 获取路径、公钥、降权身份、资源策略与保留清单上限；payload 先复制到特权事务目录再校验。
- payload 在安装卷物化并重算哈希，之后换入/备份/回滚全部同卷 rename；事务实体和 revision 用于崩溃恢复。
- 归档在进程内使用固定 vendored 依赖，拒绝路径逃逸、绝对/越界链接、硬链接、特殊文件和冲突，并限制条目、单文件、总字节和压缩比；
  签名清单的 `expanded_size` 必须精确匹配实际输出。
- 清单/签名在验签前读取，因此 HTTP 响应体、本地清单文件、JSON 嵌套层级都有硬上限；超限直接按非法清单拒绝。
- POSIX 上保留目标为相对路径且不逃逸安装根的符号链接，macOS `.app` 的 `Versions/Current` 等结构无需解引用；
  Windows 更新包仍拒绝符号链接/reparse point。
- 健康使用 nonce/update_id/build/PID/启动标识校验的 ready/failure IPC；错误握手、早退、EOF、超时进入回滚。
- 回滚采用 `install → rejected`、`old → install`，失败保留旧实体并维持可重试 `rollback_pending`，不强杀业务应用。
- `committed` 幂等；`ApplyPolicy::keep_backups=0` 时提交后清理 `old`，非零时保留本次旧实体，`rejected` 在提交时清理。
- 防降级、渠道/灰度、多 CDN、密钥轮换和最低系统/架构过滤不会降低签名与哈希要求。
- 更新器和 helper 在 `prepared` 阶段读取 `work_root/applied-build.json`，拒绝低于已成功提交 build 的安装，
  防止重放历史签名清单把系统级安装降级；该文件与 `update-state.json` 分离，只记录真正提交过的 build。
- 文件级增量逐文件校验，删除路径必须是安全相对路径；RLDP2 校验基线、结果大小/哈希、操作边界和尾随数据，
  生成与应用采用有界内存，最终目录树哈希继续兜底。
- 平台签名和身份一致性在重启前校验；失败不会启动未通过策略的新程序。

生产仍须注意：

1. 普通用户模式不承诺抵御同权限本地攻击者；该威胁模型必须使用特权 helper，并保护配置、事务目录和客户端身份。
2. 优先最小权限用户级安装；macOS/Windows 的系统级安装使用对应平台的 helper，不以广泛可写目录替代权限边界。
   Linux 只承诺用户级安装，系统级安装不在承诺范围。
3. 日志不要打印令牌、URL 签名参数或其他敏感信息。
4. 框架不强杀业务应用；发布前必须测试应用协作退出、pending 恢复与目标平台文件占用场景。

---

## 8. 构建、测试、demo

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Linux 需要 `libcurl` 开发包与支持 C++23 的编译器（Ubuntu/Debian：`sudo apt-get install libcurl4-openssl-dev`）。
Ubuntu 22.04 默认 GCC 11 不支持 `std::expected`，需安装 `g++-12` 并配置 `-DCMAKE_CXX_COMPILER=g++-12`；
Debian 13 默认 GCC 14 可直接使用，无需额外指定编译器。
`/etc/os-release` 的 `VERSION_ID` 用于 `minimum_os` 过滤。已在本机 Ubuntu 22.04（GCC 12.3）、Debian 13（GCC 14.2）与 Windows 11（MSVC 2022）完成构建和 `ctest`；CI 仍用于覆盖其余组合。

单测覆盖 SHA/JSON、schema 4 身份与 journal、版本/防降级、渠道/灰度、目录和单文件事务、故障注入恢复、
健康 ready/failure/重连、rollback_pending、Ed25519 与密钥轮换、updater 自更新、HTTP 续传/重试、
受控归档的路径/类型/冲突/截断/资源上限、RLDP2 畸形输入和有界内存、平台签名、helper 配置与权限边界、
C ABI 5 与纯 C 冒烟测试。

`ctest` 会自动运行 `relayup_c_abi_smoke`：先用 C++ 工具生成离线签名 feed，再由只包含
`include/relayup/ffi.h` 的 C 程序调用 `relayup_manager_create` / `check` / `download_and_stage`，
并断言 `RELAYUP_ABI_VERSION` 与 `relayup_version()` 和 CMake 工程版本一致。

### 发布端签名流程

发布清单使用**统一信封**：先写未签名的清单 JSON，再用 `relayup_sign seal` 封成
`{"relayup":1,"payload_b64","signature_b64","key_id"}` 形态的 `manifest.json`。签名严格覆盖
payload 的原始字节，不再有 detached `manifest.sig` 或 `signature_url`。客户端把公钥编译/配置
进程序，绝不从清单读取。信封可声明 `key_id` 选择签名密钥；轮换与吊销步骤见
[docs/key-rotation.md](docs/key-rotation.md)。

```bash
# 1. 生成密钥（secret 只留在发布机）
./build/relayup_sign keygen --out release-key

# 2. 写清单 payload（artifact.sha256 是产物哈希；目录产物为目录树哈希）
#    注意：签名覆盖的是 payload 的完整原始字节，seal 前不要再改一个空格或换行
./build/relayup_sign seal --key release-key.secret \
  --input feed/manifest.payload.json --output feed/manifest.json
```

清单 payload 示例（seal 后即成为 feed 中的 `manifest.json` 信封）：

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
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "<payload 目录树哈希>",
    "mirrors": ["https://cdn2.example.com/app/payload"]
  }
}
```

如果 `artifact.archive=true`，还必须在签名清单中加入 `"expanded_size": <解包后普通文件总字节>`；
缺字段或实际展开大小不一致都会拒绝安装。

增量清单 payload 示例（`artifact.sha256` 仍是**目标**目录树哈希；`url` 可省略表示没有全量回退）：

```json
{
  "version": "1.2.0",
  "build": 32,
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
./build/relayup_delta --old old/MyLib --new new/MyLib \
  --output feed/delta/MyLib.rdp --memory-budget 16777216
# {"format":"RLDP2","base_sha256":"...","result_sha256":"...",
#  "patch_sha256":"...","patch_size":20480,"memory_bytes":...}
```

发布时把 `patch_sha256`/`patch_size` 填到 `sha256`/`size`，`result_sha256`/`result_size` 照抄，
`base_sha256` 用旧版本文件哈希。补丁应用失败或结果哈希不符时先清理增量半成品；清单同时提供全量
`artifact.url` 时回退全量下载，没有全量回退时才整体失败。

### 发布：tag 构建 + 手动 dispatch 发布

CI 的 [release.yml](.github/workflows/release.yml) 明确分成两段：

- **推送 `v*` tag**：CI 构建源码包、Windows 与 Linux 产物及 SDK，执行 `ctest` 并上传 Actions artifacts；
  **不创建 GitHub/Gitee Release**。macOS 打包 job 保留为参考实现但置 `if: false`，不参与 CI 构建。
- **手动 `workflow_dispatch`，输入已构建成功的 tag**：下载该 tag 构建 run 的 `relayup-source`、
  `relayup-windows`、`relayup-linux` artifacts，不重复编译；macOS 产物与 macOS SDK 缺失时只记录
  notice 并继续，其余资产校验后创建 GitHub Release 并同步 Gitee。手动发布要求配置 `GITEE_TOKEN`，
  缺 token 直接失败，避免只发一半。

macOS 包统一在本机构建、签名与公证，不使用 GitHub macOS runner：该 runner 反复在排队约 15 分钟后
超时被取消。本机流程是在 tag 提交上运行 `scripts/package-macos.sh --version <tag> --output dist/<tag>`，
脚本默认做 Release 构建、逐二进制 `codesign`、生成 tar.gz/dmg、`notarytool submit --wait`、
`stapler staple` 并写出 `SHA256SUMS-macos.txt`；随后用 `gh release upload <tag> ...` 补传 macOS 资产，
再按 Gitee 发布流程补传。CI 的 `package-macos` job 只是这份流程的参考实现。

并发组：`ci.yml` 按 `github.ref` 分组并 `cancel-in-progress: true`，同一 ref 的新 run 会取消旧 run；
`release.yml` 按 tag 分组（手动 dispatch 取 `inputs.tag`）且 `cancel-in-progress: false`，tag 构建与
手动发布会在同一组内排队，不会把正在上传的发布打断。

本机 `scripts/release-local.sh` 仍是可选的本机发布路径，适合离线或需要人工检查的场景；它不是 CI 的前置条件。
本机脚本不会创建或推送 tag；`--build-only` 时从 HEAD 构建，因此打 tag 前需确认 HEAD 未变化。
`--dry-run` 只打印将执行的远程命令与发布请求；`--resume` 按阶段标记和已有产物跳过已完成步骤。
SSH 只走密钥（BatchMode），凭据只读 `GH_TOKEN` / `GITEE_TOKEN`。

产物（CI 与本机脚本同一命名）：

- 源码：`relayup-<tag>-source.tar.gz` 与 `SHA256SUMS-source.txt`，由 `git archive` 生成。
- macOS：`relayup-<tag>-macos-<arch>.tar.gz` 与同名 `.dmg`，由本机构建、签名、公证后补传；
  CI tag 构建 run 不含该资产（当前构建机为 arm64）。
- Windows：`relayup-<tag>-windows-x64.zip`（未做 Authenticode 签名时如实标注）。
- Linux：`relayup-<tag>-linux-x86_64.tar.gz`（不产出 deb/AppImage）。
- **SDK**：`relayup-<tag>-sdk-<platform>-<arch>.tar.gz`（Windows 为 `.zip`），包含
  `include/relayup/`、`librelayup_core` 与 vendored 静态库、`relayup_app`/`relayup_helper`、
  CMake package config、`VENDORED.json` 与全部授权文件。SDK 以 `ffi.h` 的 C ABI 为主要接入面，
  可用 `relayup_abi_version()` / `relayup_build_info()` 校验 ABI 与编译器标识。
- 三平台二进制包均含 `relayup_app`、`relayup_boot`、`relayup_demo`、`relayup_sign`、`relayup_delta`、
  `relayup_integration`、`relayup_helper`，以及 README、LICENSE、THIRD_PARTY_NOTICES 和 `SOURCE.txt`；
  各平台另有独立 SHA256SUMS。

发布顺序：

```bash
git tag -a v0.4.0 -m "relayup v0.4.0"
git push origin v0.4.0 && git push github v0.4.0
# 等待 release.yml 的 tag 构建 + 三平台 ctest 全绿
# 然后在 Actions 手动运行 release.yml，输入 tag=v0.4.0
```

**发布硬门禁**：所有对外 macOS 产物必须完成 Developer ID 签名 + `notarytool` 公证 + `stapler` 装订。
缺少证书、公证凭据或 `codesign`/`hdiutil`/`stapler`/`spctl` 任一工具时，`scripts/preflight-release.sh`
与本机 `scripts/package-macos.sh` 都会直接失败，不会产出可发布产物，也没有降级继续的开关。
CI 中保留的 macOS 打包 job 仅作参考实现（`if: false`），不参与实际发布。
本机自测只能用 `scripts/package-macos.sh --unsigned`：产物名带 `-UNSIGNED`，不生成 dmg 与发布校验和，
且禁止写入 `dist` 或上传为发行资产。

待办与明确不支持项（当前未实现，不要按已完成描述）：

- 本地 Windows Authenticode 签名未接入，发布物只有未签名 zip（已发布资产实测未签名）。证书吊销状态校验按产品裁定
  **不纳入范围**（`WTD_REVOKE_NONE`，见 [docs/abi-contract.md](docs/abi-contract.md) §2.1），不列为待验证项。
- 不提供 Windows Inno 安装包，仅分发 zip；Inno 列为**待恢复候选**，前置＝真实代码签名证书到位（issue #12）。
- 不提供 Linux deb / AppImage 与系统级安装，发布物只有 tar.gz：理由＝Linux 的服务账户与降权信任模型未定，
  且当前不在承诺范围（issue #13 块 2）。
- macOS 发布脚本只构建当前机器架构（arm64）；Intel／分架构产物是**已裁定的待实现项**（按分架构做，非 universal），
  落地并经 Intel 真机验证前保持"不提供"。

#### macOS：签名与公证

本地发布使用钥匙串中的 Developer ID 证书和 `notary-shared` 公证 profile（可用
`RELAYUP_SIGN_IDENTITY` / `RELAYUP_NOTARY_PROFILE` 覆盖），不需要下表 secrets；下表仅用于
手动 CI 构建这条可选路径。

| Secret | 用途 |
| --- | --- |
| `MACOS_CERT_P12` | base64 编码的 Developer ID Application `.p12` |
| `MACOS_CERT_PASSWORD` | `.p12` 密码 |
| `MACOS_SIGN_IDENTITY` | 证书标识，如 `Developer ID Application: Example Inc. (TEAMID)` |
| `MACOS_NOTARY_APPLE_ID` | Apple ID 邮箱 |
| `MACOS_NOTARY_TEAM_ID` | Apple Developer Team ID |
| `MACOS_NOTARY_PASSWORD` | App 专用密码（在 appleid.apple.com 生成） |

CI 手动构建时的行为（缺任一步即失败）：

1. `codesign --options runtime --timestamp` 签 7 个可执行文件（含 boot/helper）并 `--verify`；
2. 生成 `relayup-<version>-macos-<arch>.dmg`；
3. `notarytool submit --wait` 提交 DMG，成功后 `stapler staple` 装订；
4. 最后统一生成 SHA256。

（可选）CI 手动构建的凭据接入：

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

4. 手动运行 Release 工作流（或本机 `scripts/release-local.sh`），日志中应出现 `notarytool submit` 与 `stapler staple`。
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

- 公证只对 `.app` / `.dmg` / `.pkg` 生效，裸 Mach-O 无法装订，因此打包流程额外产出 DMG；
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

#### Windows：CI 手动构建的可选签名（本地发布未接入）

本地 `scripts/release-local.sh` 只产出未签名的 Windows zip，Authenticode 签名属于待办。
以下方式仅适用于手动 CI 构建，CI 按优先级选择一种：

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

   6. 运行 Release；工作流执行
      `signtool sign /sha1 <thumbprint> /fd SHA256 /tr <RFC3161> /td SHA256`。
      本地验证：

   ```powershell
   signtool verify /pa /all /v .\relayup_app.exe
   Get-AuthenticodeSignature .\relayup_app.exe | Format-List Status
   ```

   安全提示：日常发布请使用本地脚本；CI 发布 job 仅在手动运行并显式选择 tag ref 时执行。
   请限制 tag 推送权限，自托管 runner 不要执行不可信 PR 的代码。

3. **PFX 证书（兼容路径）**

   | Secret | 用途 |
   | --- | --- |
   | `WINDOWS_CERT_PFX_BASE64` | base64 编码的 `.pfx` |
   | `WINDOWS_CERT_PASSWORD` | `.pfx` 密码 |

   仅适用于可导出证书；多数 EV 证书不可导出，应使用上面两种方式。

macOS 签名使用 hardened runtime；Windows 统一 SHA-256 摘要 + RFC3161 时间戳。

本机生成可分发 macOS 产物（签名 + 公证硬门禁）：

```bash
scripts/package-macos.sh --version v0.4.0 --output dist/v0.4.0
```

完整三平台发布使用 `scripts/release-local.sh`；`--unsigned` 仅用于本机自测，
产物带 `-UNSIGNED` 且不可发布。

### 本地文件源 demo

`FileSystemProvider` 约定：

```
feed/
  manifest.json       # v3 统一信封（seal 产物，自包含签名）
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
  --apply /path/to/work/journal-<update_id>.json \
  --product myapp \
  --payload /path/to/work/stage-2.0.0/payload \
  --relaunch-exe MyApp \
  --work /path/to/work \
  --lock /path/to/work/apply.lock \
  --install-root /path/to/install \
  --updater-manifest /path/to/updater-update/manifest.json \
  --public-key "$(cat release-key.public)" \
  --current-updater-version 1.0.0 \
  --current-updater-build 1
```

更新器清单格式（同样使用统一信封，payload 如下，经 `relayup_sign seal` 封装）：

```json
{
  "version": "2.0.0",
  "build": 2,
  "artifact": {
    "url": "relayup_app",
    "size": 123456,
    "sha256": "<更新器文件 SHA-256>"
  }
}
```

`--updater-manifest` 旁边按文件名放置新更新器二进制，并把清单 seal 成 v3 信封文件。
缺少 `--public-key` 或验签失败时，旧更新器会记录日志并**跳过自更新**，继续用自身逻辑更新主程序。
旧更新器会把新二进制复制到 `work/relayup-2.0.0/`，交接成功后由新更新器继续执行同一个 journal。

---

## 9. 平台差异

**Windows**

- 使用 `OpenProcess(SYNCHRONIZE)` + `WaitForSingleObject` 等主程序退出。
- 开启 `require_platform_signature` 后，更新器在替换后、重启前调用 WinVerifyTrust 校验 `relaunch_exe` 的 Authenticode 签名；未签名或签名损坏会回滚。
- 运行中的 exe 不能覆盖但可以改名。v2 在安装卷事务中执行 `install → old/rejected` 与
  `new/old → install` rename；占用导致无法完成时保留可恢复实体和 `rollback_pending`，不自动强杀业务进程。
- 主程序如果把更新器放进“退出即杀”的 Job Object，更新器会被一起杀掉；需要
  `CREATE_BREAKAWAY_FROM_JOB` 或不要共用 Job。
- 普通用户级安装把更新器放在 `%LOCALAPPDATA%\Vendor\Product\updater\<version>\`；系统级 helper 场景使用机器级路径（示例为 `C:\ProgramData\relayup\bin\`）。两种位置都不得放进安装根。

已在 Windows 11 + VS 2022 BuildTools 上完成 Debug 构建、`ctest` 和 helper 安装脚本语法校验；
Windows 真机已验证服务命名管道真实替换（成功提交与健康失败回滚两案，全程无 UAC 同意弹窗）、
重启前的令牌特权启用（事务日志 `relaunch privilege acquire: …` + `relaunch api=create-process-as-user`）、
文件占用重试与恢复、真实跨卷（自建 VHD）和 helper profile 稳定性；服务侧缺权 fail-closed 已用临时账户
撤销 `SeAssignPrimaryToken` 主动构造并配同配置反证结清（拒绝文案点名 `不在令牌`、`rolled_back`、exit 8）。
事务落地实体的访问权定型同批真机闭环：换入根与映像带 `BUILTIN\Users:(I)(RX)`、审计行
`transaction acl staged: … users=0x001200a9` 且无 `failed=1`，撤掉安装根读控制权的负例 fail closed
（`failed=1 code=PermissionDenied`、终态停在 `materializing`、旧版原地仍可启动），真实跨卷的纯继承
来源整份重放 `entries=5/5 inherit=5`。真实 Authenticode 证书签名、杀毒软件锁文件和系统服务故障矩阵
仍需在发布目标环境验证。UAC 一次性提权路径的两条根因——令牌副本的 `DuplicateTokenEx` 掩码缺
`TOKEN_ADJUST_SESSIONID`（必要前提）与换入实体保留暂存区的受限访问权导致桌面用户读不到映像
（真机判据 2 的门，且同样影响服务模式的落地结果）——已随 v0.4.2（issue #6）修复并在服务模式实证，
2026-12-05 真人轮 `tests/e2e/run_windows_uac_once.ps1` 亦出 `UAC_ONCE_OK`（`relaunch api=create-process-with-token`
＋ `adjusted=1` ＋ journal `committed`），判据 1 与判据 B 同轮结清；该分支样本量一次、未进默认 CI，
且真机验收要求人处在显示器前点掉一次 UAC 同意（同意框满 120 秒被系统自动取消）。重启 API 选择规则见
[docs/win-relaunch-token-privileges.md](docs/win-relaunch-token-privileges.md)，落地文件访问权设计见
[docs/win-transaction-file-acl.md](docs/win-transaction-file-acl.md)。

**Windows 特权助手（服务优先 + 命名管道）**

`relayup_helper.exe --service` 注册为 SCM 服务，常驻托管命名管道 `\\.\pipe\relayup-helper`：

```powershell
# 管理员 PowerShell
.\platform\windows\install-helper.ps1 `
  -Helper .\build\Debug\relayup_helper.exe `
  -Boot .\build\Debug\relayup_boot.exe `
  -Product "myapp" `
  -InstallRoot "C:\Program Files\MyApp" `
  -RelaunchExe "MyApp.exe" `
  -ClientExe "C:\ProgramData\relayup\bin\relayup_app.exe" `
  -PublicKey $env:RELAYUP_PUBLIC_KEY
```

`-ClientExe` 指向更新器自身的可执行文件（helper 用它比对请求方进程的镜像路径并校验签名），
**该路径不得位于安装根内**：更新应用时安装根会被整体替换，放在其中的更新器会一起被覆盖，
helper 也就无法再信任一个会被应用更新改写的镜像。

`-Preserve "data\app.db"`（可重复）声明服务模式的保留清单上限：脚本把它写进受保护的
`relayup-helper.json`，并以同样的 `--preserve` 转发给 `relayup_boot --recover-pending` 计划任务。
两侧上限必须一致——boot 侧漏配会让重启后的恢复把 helper 已授权的 journal 判成越权。绝对、盘符/UNC
与 `.`/`..` 组件在写盘前拒，最终判定仍是 `relayup_helper --check`。

- 安装脚本创建专用本地低权账户（默认 `relayup-helper`，不在 Administrators），授予
  `SeServiceLogonRight`、`SeImpersonatePrivilege`、`SeAssignPrimaryTokenPrivilege`、
  `SeIncreaseQuotaPrivilege`；只对安装根与工作根授予写权限，helper 目录只读。
- 账户按名称复用，重跑安装脚本不会删除重建账户；账户 SID 的首个 profile 路径会被固定注册
  （无既有注册时使用 `%ProgramData%\relayup-profile`），因此多次更新复用同一个 profile 目录，
  不再生成 `C:\Users\relayup-helper.<主机>.NNN`。
- 旧版本遗留的 `C:\Users\relayup-helper*` profile 目录在安装提交（服务 Running 且管道自检
  通过）后按 `-KeepLegacyProfiles`（默认 3）保留最近 N 个；被加载/占用、reparse point 或删除
  失败的目录会跳过并写入 `%ProgramData%\relayup\install.log`，不阻断安装。可用
  `-SkipLegacyProfileCleanup` 关闭该清理。
- 服务启动类型 `auto`，失败动作 5s/10s/30s 自动重启；命名管道 DACL 只允许
  `Administrators` 与 `-ClientAccount`（默认当前用户），普通用户连接会被拒绝。
- 服务收到请求后模拟管道客户端令牌，以该桌面用户身份完成替换并重启新版本；journal 边界与
  Ed25519 校验仍由 helper 协议层完成。
- 更新器侧把 `--helper-service` 设为管道名 `relayup-helper`（不再传 exe 路径）；
  传绝对 exe 路径时保留原有 UAC 一次性模式作为兼容后备。
- helper 自身更新：重新运行安装脚本即可，脚本会停服 → 替换二进制/配置 → 启动；
  helper 不尝试替换自己正在运行的镜像。
- `-Mode Task` 为无服务控制权限环境的降级方案：同一低权账户的启动计划任务，功能等同但没有
  SCM 失败重启动作。
- 生产必须用 Authenticode 签名（EV 或 Azure Trusted Signing 均可）；开发可用 `-AllowUnsigned`。
- 卸载：`.\platform\windows\uninstall-helper.ps1`；账户与 profile 默认保留以便后续更新复用。
  传 `-RemoveAccount` 时删除账户，并尽力移除其 ProfileList 注册与 profile 目录（占用/锁定项跳过并记录日志）。
- 上述 ProfileList/CIM/ACL 行为在 macOS 开发机上无法真机验证；Windows 侧请运行
  `tests/e2e/test_windows_helper_profile.ps1`（无需管理员）和 `tests/e2e/run_windows_uac_helper.ps1`
  复核。

**macOS**

- 目录模式替换整个 `.app`：先物化到安装卷上的事务目录，再通过同卷 rename 换入；失败按事务实体恢复。
- `.app`/framework 内的安全相对符号链接（如 `Versions/Current`）会被保留并计入目录树哈希，无需在打包时解引用；
  绝对路径、含反斜杠或逃逸安装根的目标仍会被拒绝。
- 开启 `require_platform_signature` 后，更新器在替换后自动执行 `codesign --verify --deep --strict`；
  再做公证校验需开启 `require_notarization`，并提供发布时由公证 `ticketContents` 生成的 CDHash 记录清单
  （`notarized_cdhashes`；裸 Mach-O 没有可装订 ticket，因此不调用 `spctl`）。ad-hoc 签名只适合本地验证。
- 替换前后都要处理 quarantine / App Translocation。
- 更新器要放在 `.app` 之外，或先复制到临时目录再运行。

**macOS 特权助手（XPC + LaunchDaemon）**

`relayup_helper` 是常驻的 Mach service，用于系统级安装目录（如 `/Applications`）：

```bash
sudo platform/macos/install-helper.sh \
  --helper ./build/relayup_helper \
  --product myapp \
  --install-root /Applications/MyApp.app \
  --relaunch-exe Contents/MacOS/MyApp \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-identifier com.example.myapp \
  --client-team-id ABCDE12345
```

- 脚本先 `codesign --verify --strict`，再执行 `relayup_helper --check` 自检配置，
  然后复制到 `/Library/PrivilegedHelperTools/com.relayup.helper`，渲染
  `/Library/LaunchDaemons/com.relayup.helper.plist` 并 `launchctl bootstrap`。
- `--preserve data/app.db`（可重复）声明服务模式的保留清单上限，脚本把它与其它参数一起渲染进
  plist 的 `ProgramArguments`；形状在写盘前判，最终判定仍是 `relayup_helper --check`。
- plist 的 `MachServices` 注册服务名；`--relaunch-uid/gid` 由脚本按 `/dev/console`
  登录用户生成，避免助手以 root 身份启动 GUI。root 运行助手、普通用户运行应用。
- 每个 XPC 连接先用 Security 框架校验客户端 `identifier` / Team ID（`anchor apple generic`），
  再从可信配置构造策略并复核 update_id、payload 和签名清单。任一校验失败都拒绝，不执行策略之外的写入。
- 更新器侧无需 setuid；完整可信参数加 `--helper-service com.relayup.helper` 后，请求只把更新实体和
  payload 引用交给助手。助手完成事务替换并按配置的登录用户重启应用。
- 生产签名：`codesign --sign "Developer ID Application: ..." --options runtime --timestamp
  relayup_helper`，并对 helper 公证；宿主 App 与 helper 使用同一 Team ID。
- 卸载：`sudo platform/macos/uninstall-helper.sh`。

**Linux**

- HTTP 使用 `libcurl`：构建机需要 `libcurl` 开发包（Ubuntu/Debian：`libcurl4-openssl-dev`）。
- 支持**单文件事务替换**：清单 `artifact.archive=false` 且产物为普通文件时，`install_root` 是目录，
  `relaunch_exe` 是其中目标文件。payload 先物化到安装卷 `new`，旧文件改名 `old`，再同卷 rename 换入；
  健康失败通过 `rejected/old` 恢复，而不是先删除目标。
- 目录和单文件共享完整状态序列；`health_wait` 可重连存活子进程，`rollback_pending` 可重复恢复。
- 平台签名：Linux 没有统一的系统级可执行文件签名校验，开启 `require_platform_signature`
  会按失败处理；安全边界由清单 Ed25519 签名与产物 SHA-256 保证。
- 完整接入步骤、清单示例、回滚/崩溃恢复与排障见
  [docs/linux-single-file.md](docs/linux-single-file.md)。

**Linux 特权服务（实现参考，不在承诺范围）**

> Linux 只承诺用户级安装：安装根位于当前用户可写目录，不需要 root、systemd、helper 或 polkit agent。
> 系统级安装（`/opt` 等目录 + systemd 服务）当前不受支持；下面的脚本仅作实现参考，预检失败会明确
> 报错退出，写入阶段失败会回滚，详见手册 9.2。

```bash
sudo platform/linux/install-helper.sh \
  --helper ./build/relayup_helper \
  --product myapp \
  --install-root /opt/MyApp \
  --relaunch-exe MyApp \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-uid "$(id -u "$USER")" --client-gid "$(id -g "$USER")"
```

- 脚本安装 `/usr/local/libexec/relayup/relayup_helper`，写入 `/etc/relayup/helper.json`，
  安装 `relayup-helper.service` 并 `systemctl enable --now`；`RuntimeDirectory=relayup`
  创建 `/run/relayup`。
- `--preserve data/app.db`（可重复）声明服务模式的保留清单上限，写进 `helper.json` 的
  `preserved_paths`；形状在写盘前判，最终判定仍是 `relayup_helper --check --config`。
- 协议与 macOS/Windows 相同，只是传输改为 4 字节大端长度前缀 + JSON 的 Unix socket；
  默认 `/run/relayup/helper.sock`（配置里的 `service_name`）。
- 助手用 `SO_PEERCRED` 校验客户端 uid：允许 root 与配置的 `relaunch_uid`；
  socket 权限 `0660` 并 chown 到 `relaunch_gid`，其他用户无法连接。
- 更新器在完整 product/install/payload/relaunch 参数之外指定
  `--helper-service /run/relayup/helper.sock`；请求不接受任意 journal 路径作为权限来源。
- systemd 的加固项（`RestrictAddressFamilies=AF_UNIX`、`PrivateTmp`、`NoNewPrivileges`）
  不限制安装根写入；GUI 应用的 `DISPLAY`/`WAYLAND_DISPLAY` 需宿主自行注入或改用用户级服务。
- 卸载：`sudo platform/linux/uninstall-helper.sh`。
- 已在 Ubuntu 22.04（GCC 12.3）与 Debian 13（GCC 14.2）本机完成 CMake 构建与全量 `ctest`；
  CI（ubuntu-latest）另执行 Linux 构建、单测和 `platform/linux/smoke-test.sh` systemd helper smoke。

**所有平台**

- libarchive/zlib 以固定源码静态构建；Linux HTTP 仍依赖系统 libcurl，Windows MSVC CRT 由构建环境决定。
- work 与 install 可以位于不同文件系统。payload 先复制到安装卷事务 `new` 并复核哈希，
  `ready` 之后所有换入/回滚 rename 都发生在安装卷内。
- `keep_backups=0` 在提交时清理 `old`，非零保留本次旧实体；它不实现按时间或容量的备份配额。
- 系统级安装目录（macOS `/Applications`、Windows `Program Files`、Linux `/opt`）通常不可写：
  直接模式要求安装根父目录可写，否则应使用 macOS XPC/LaunchDaemon 或 Windows UAC helper。
  Linux 系统级安装不在承诺范围内，应把安装根放在当前用户可写目录做用户级安装。

---

## 10. 与现有应用的接入建议

1. 如果应用已有清单解析/版本比较逻辑，保留它作为 `UpdateProvider` 的策略实现，不必重写判定。
2. 新增独立的更新器可执行目标（例如 `MyAppUpdater.exe` 或 macOS 独立 helper），放在安装目录之外。
3. 主程序侧只新增 `UpdateManager` 门面，封装 `check → stage → handoff`。
4. 用当前 build 驱动 `check()` 和增量基线选择；交接以 `update_id` 绑定签名清单，不要再从旧 journal 路径或本地字段推导权限。
5. 先在一台真机上跑通“替换失败回滚”和“kill -9 恢复”，再开启增量、灰度与平台签名。

---

## 11. 已知限制 / 运维边界

- **v4 是破坏性协议升级**：journal schema 与 helper protocol 均升到 4，v1/v2/v3 的 journal 与
  helper 请求一律拒绝（`InvalidJournal` / `Unsupported`），不做兼容层；升级前在途的 schema 3 事务
  必须先进终态或重新 stage，且更新器与 helper 不得混部不同协议位。详见
  [v4-protocol.md](docs/v4-protocol.md) §1。
- **v3 是统一信封台阶**（0.4.0）：不再接受 v2 形态清单（内嵌 `signature` / `signature_url`），
  也不兼容 RLDP1 与旧健康文件；台阶记录见
  [v3-protocol.md](docs/v3-protocol.md)。这些都是明确的版本边界，不会静默回退。
- **保留清单只覆盖整树换入**：`preserved_paths` 的条目必须是安装根内安全相对路径规范形（形状
  判定跨平台同结论，不依赖原生 path 的绝对性视角），单文件产物带清单即在 stage 判红；服务模式
  的可申请集来自 `HelperConfig` 上限，由安装脚本的 `--preserve` / `-Preserve` 写入并同步转发给
  Windows 的 boot 恢复任务，见 [v4-protocol.md](docs/v4-protocol.md) §5。
- **同权限攻击者不在普通模式保证范围内**：本地路径由可信 ApplyPolicy 提供，但普通用户模式不能抵御同权限
  本地攻击者篡改进程、配置或 staging；需要该威胁模型时必须使用特权 helper。
- **单实例锁由内核释放**：POSIX 使用 `flock`，Windows 使用独占句柄；陈旧锁清理由恢复逻辑处理。
- **进程等待存在平台回退**：macOS 使用 kqueue，Linux 优先 pidfd；不支持时退回有界轮询。
- **AutoCheckScheduler 只负责定时**：`UpdateManager` 仍是同步 API；回调应投递到业务线程，
  `shutdown()` 前先 `scheduler.stop()` 并 join 工作线程。
- **业务进程不会被强杀**：占用或不协作退出会延长 `rollback_pending`，需要登录、服务启动或手工
  `--recover-pending` 等后续触发；这不是丢失旧版，但要求部署方配置恢复入口。
- **备份没有时间/容量配额**：`keep_backups=0` 提交时清理旧实体，非零保留本次旧实体；长期清理由宿主制定。
- **GUI 会话不由特权服务自动注入**：Linux `DISPLAY`/`WAYLAND_DISPLAY` 等仍需宿主处理；其他平台同理。
- **目标环境矩阵仍需执行**：Ubuntu 22.04、Debian 13 与 Windows 11 已完成本机构建和 `ctest`，
  三平台 CI 也执行真实进程 E2E；Windows 服务命名管道真实替换、重启前特权启用与缺权 fail-closed、
  文件占用与真实跨卷、事务落地实体的访问权定型已在 Windows 真机通过。剩余待验证：真实 Authenticode
  证书签名、杀毒软件锁文件、桌面会话和系统服务故障矩阵；UAC 一次性提权真实替换的两条根因（`WithToken`
  副本掩码与落地文件访问权）已随 v0.4.2（issue #6）修复并在服务模式实证，2026-12-05 真人轮
  `tests/e2e/run_windows_uac_once.ps1` 另出一次 `UAC_ONCE_OK`（样本量一次、未进默认 CI，验收仍要求
  真人点一次 UAC 同意）。
- **Rust 接入已迁移到独立仓库 relayup-rs**：本仓库只维护 C++ 核心与稳定 C ABI；relayup-rs 是独立的
  Rust 实现（不是本仓库 C ABI 的绑定），其 MSRV 与发布节奏由该仓库负责。
- **HTTP 边界**：代理配置（显式字段、`http_proxy`/`https_proxy`/`NO_PROXY` 与系统代理）和 SPKI pinning
  已实现，C ABI 字段见 [abi-contract.md](docs/abi-contract.md) §2.2，语义与平台差异见
  [http-provider.md](docs/http-provider.md) §5.2 / §5.3；HTTP/2 调优尚未实现。
- **符号链接边界**：POSIX 只保留目标为相对路径且不逃逸安装根的链接；Windows 更新包仍拒绝符号链接/reparse point，
  因此 Windows 产物不能携带链接，macOS `.app` framework 的 `Versions/Current` 等结构可直接打包。
- **清单资源上限**：信封文本默认 16 MiB（`kMaxEnvelopeBytes`）、解码 payload ≤ 8 MiB、
  签名 ≤ 64 KiB 且必须恰为 64 字节、JSON 嵌套 64 层；超过即按非法清单拒绝，
  HTTP 侧可通过 `HttpProviderOptions::max_manifest_bytes` 调整，但本地 `FileSystemProvider` 始终使用固定上限。

---

## 12. 许可证与对应源码

本项目使用 [MIT 许可证](LICENSE)，SPDX 标识为 **MIT**（2026-12-06 由 AGPL-3.0-only 变更；已按
AGPL-3.0-only 取得旧版本的使用者，其权利与义务仍按该许可计算）。
第三方固定版本、来源、本地修改和完整许可文本见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
与 [third_party/VENDORED.json](third_party/VENDORED.json)。

每个 release 都提供与 tag/commit 对应的 `relayup-<version>-source.tar.gz` 和 `SHA256SUMS-source.txt`，
包含全部构建输入、vendored 源码、平台脚本、LICENSE 和 notices。三平台二进制包中的
`SOURCE.txt` 给出 commit、源码包文件名和 SHA-256；源码也可从
[GitHub Releases](https://github.com/LinYuwei82/relayup/releases) 获取。
MIT 不要求随二进制分发完整对应源码；上述源码包发布属于项目工程实践与发布门件，不是许可义务。发布前由
项目所有者审核第三方合规清单；许可沿革详见 [docs/release-notes/README.md](docs/release-notes/README.md)。
