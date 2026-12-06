# relayup 用户手册（验证基线 v0.5.2）

relayup 是一个 C++23 软件更新框架：主程序负责检查更新、验签、下载和暂存，独立更新器负责在
主程序退出后替换文件、健康检查、失败回滚并重启。仓库同时提供命令行工具、演示程序、安装器页面
和稳定的 C ABI。

本手册面向第一次接入 relayup 的开发者，按“先本地跑通、再发布、再接入真实应用”的顺序编写。
所有示例都以真实执行结果为准；未验证的内容会在首页状态表中明确标注。

## 适用环境

- 手册验证基线：0.5.2（当前仓库版本）
- 命令行示例与截图：macOS 15.8.3（24H241），arm64；示例二进制为仓库 `build/` 下当日构建的
  macOS arm64 工具
- Windows/Linux 的运行时结论来自 `ci.yml` 的矩阵 E2E 与各自真机记录（Windows 11 / Ubuntu 22.04 /
  Debian 13），不代表逐条示例已在对应平台复跑
- 0.4.1 发布包已上线（GitHub Release + Gitee 镜像各 15 件，逐件 SHA-256 两端相同）：资产为 source、
  Windows x64、Linux x86_64、三平台 SDK 与 7 份 `SHA256SUMS-*.txt`。macOS arm64 的 tar.gz 与 dmg、
  macOS SDK 为本机在 tag 提交 `753d713` 上签名、公证、装订后补传，与两端发布的哈希三点同值。
  v0.4.0 发布包保留、不覆盖。平台签名与 helper 的真机结论见第 6、9 章
- 仓库已配置 `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET`，同仓 PR / push 会执行真实 HTTPS feed E2E；
  fork PR 拿不到 secrets，会跳过该作业

## 验证状态说明

| 标记 | 含义 |
| --- | --- |
| 已验证 | 有可复核依据：`ci.yml` 运行、`ctest`、E2E 脚本或真机记录 |
| 未验证 | 没有对应依据，并在表中写清缺什么 |
| 未通过 | 有真机或 E2E 依据且判定为失败，属已知缺陷，表中写明现象与修复计划 |
| 不支持 | 当前实现明确不支持 |

| 能力 | 状态 | 依据 / 缺口 |
| --- | --- | --- |
| `relayup_sign` 生成密钥、seal 信封、验签 | 已验证 | 第 3 章真机输出；`ci.yml` 三平台 E2E 每轮重新 keygen/seal/verify |
| keygen 私钥权限 | 已验证 | 创建即为 `0600`，见第 1、3 章真机输出 |
| 文件源 feed + `relayup_demo` 暂存 | 已验证 | 第 4 章真机输出 |
| `relayup_integration` 仅暂存模式 | 已验证 | `RELAYUP_APPLY=0`，见第 4 章 |
| 纯 C 冒烟（C ABI check + stage） | 已验证 | `ctest` 的 `relayup_c_abi_smoke`，`ci.yml` 三平台 |
| `relayup_delta` 生成 RLDP2 补丁 | 已验证 | 第 8 章真机输出 |
| RLDP2 补丁应用、结果哈希兜底 | 已验证 | `ctest` 的 `test_binary_delta_patch` / `test_delta_streaming` / `test_delta_update`，`ci.yml` 三平台；未覆盖真实网络大文件下载 |
| `relayup_helper --check` 配置自检 | 已验证 | 第 6.1 节真机输出 |
| 安装器页面的真实渲染 | 已验证 | 第 5 章，`assets/installer/index.html?demo=1` 在 Safari 中的实际渲染 |
| 原生 WebView 宿主集成 | 未验证 | 未在 WKWebView/WebView2 中运行；缺宿主嵌入与消息桥 E2E |
| 完整 `--apply` 替换、重启、健康握手、回滚 | 已验证 | `ci.yml` 三平台 Real-process E2E：提交、早退回滚、显式 failure 回滚、健康超时 → recover；macOS helper 真机提交与回滚见 [06-helper.md](06-helper.md) |
| 后台线程 + 事件队列接入模式 | 已验证 | [app/integration_main.cpp](../../app/integration_main.cpp) 为仓库内可运行示例；取消/状态机语义由 `ctest` core/apply 域覆盖；未做 GUI 宿主 E2E |
| 目录产物、归档、`expanded_size` | 已验证 | `ci.yml` https-e2e：`archive=true`、`expanded_size`、`tree_sha256` 经公网 HTTPS 拉取；另有 `ctest` 归档用例 |
| HTTP 远端源（真实 HTTPS） | 已验证 | `ci.yml` https-e2e：上传 OSS 后经 `https://dl.xiaotu.online` 拉取并完成 check/stage/apply |
| 多 CDN 故障转移、断点续传 | 未验证 | 只有假传输单测（`test_http.cpp` 的 `manifest_urls`/`mirrors`、`Range`/206/416）；缺真实网络下的多源切换与断点续传演练 |
| macOS LaunchDaemon helper 安装、更新 | 已验证 | [06-helper.md](06-helper.md)：本机安装/运行/卸载，以及 Mach service 成功提交、健康失败回滚、提前退出回滚 |
| Windows UAC helper（一次性提权） | 真机验证（2026-12-05 一轮通过，样本量一次、未进默认 CI） | [06-helper.md](06-helper.md)：v0.4.1 二进制上的现象（换入成功后重启应用落 `CreateProcessWithTokenW` 报 `ERROR_ACCESS_DENIED(5)`、事务 `rolled_back`、客户端 exit 8）两条根因已随 v0.4.2（issue #6）修复——`WithToken` 副本掩码缺 `TOKEN_ADJUST_SESSIONID`，以及换入实体继承受限访问权导致桌面用户读不到映像；两者均已真机实证，2026-12-05 真人轮 `tests/e2e/run_windows_uac_once.ps1` 出 `UAC_ONCE_OK`（`relaunch api=create-process-with-token`、`adjusted=1`、journal `committed`、客户端 exit 0）。仍开的口径：`run_windows_uac_helper.ps1` 三阶段已于 2026-12-05 真机跑通一轮（负例 exit 8 且日志带拒绝原因、正向 journal `committed` 与落地访问权审计），但该轮由已提权的计划任务投递、客户端继承提权令牌，**未出现同意框**；且该轮验收要求人处在显示器前——同意框满 120 秒被系统自动取消，与点「否」在客户端同为 exit 7。重启 API 选择规则见 [../win-relaunch-token-privileges.md](../win-relaunch-token-privileges.md)，落地文件访问权设计见 [../win-transaction-file-acl.md](../win-transaction-file-acl.md) |
| Windows 服务命名管道真实替换 | 已验证 | [06-helper.md](06-helper.md)：Windows 真机 `run_windows_service_pipe.ps1` 两案通过（成功案 journal `committed` 且 `health_passed`，失败案 `rolled_back` 加客户端 exit 8），全程无 UAC 同意弹窗；重启前特权启用（acquisition `adjusted=1` + `relaunch api=create-process-as-user`）与缺权 fail-closed（临时账户撤权负例＋同配置反证）同批转绿；服务安装、断 SSH 存活、ACL、自更新同批复验；事务落地实体的访问权定型同批复验（审计行 `transaction acl staged: … users=0x001200a9` 且无 `failed=1`、换入根与映像带 `Users:(I)(RX)`、撤权负例 fail closed 停在 `materializing`、真实跨卷的纯继承来源整份重放 `entries=5/5 inherit=5`） |
| Windows 文件占用与真实跨卷恢复 | 已验证 | [06-helper.md](06-helper.md)：`run_windows_file_lock.ps1`（占用 / 重试 / 健康失败回滚）与 `run_windows_cross_volume.ps1`（自建 VHD：commit / rollback / materialize）真机三案通过 |
| Linux systemd helper | 已验证 | [06-helper.md](06-helper.md)：Debian 13 安装/运行、伪签名拒绝、有效更新提交、卸载清理 |
| Windows/Linux 运行时更新 | 已验证 | `ci.yml` 三平台 E2E；Windows 服务命名管道真机替换（0.4.2 与 0.5.0 口径各有一轮，后者带 schema 4／helper 4 字段与保留条目）；Debian 13 helper 真实提交 |
| 更新器自更新 | 已验证：CI 三平台真实进程 E2E（非真机） | `tests/e2e/run_self_update_handoff.sh` 已接进 `ci.yml` 的 Real-process E2E 步，三平台各跑过（run `47530712640`）：正向 ack 交接（新侧回 ack → 旧 worker 让位 → 新侧提交）、交接窗口内硬杀旧 worker（journal 停 `prepared`、事务目录尚未建立、无 abort → `relayup_boot --apply <journal> --recover` 按 journal 接管提交，安装根全程保持旧版本）、不可执行映像与"合法但不认识 `--ack`"的静默映像两条超时降级（旧侧写 abort 后自办；后者是 Windows 上唯一能钉死 abort 分支的形状）、暂存的新 updater 映像正在被运行（占用形＝自更新降级而本次事务照常提交：Windows 拒写运行中映像＝sharing violation，该侧额外钉住映像字节未变且不产生 ack/abort；Linux 同样拒写＝`ETXTBSY`；macOS 允许覆写，故回落到静默映像的 ack 超时降级。POSIX 分支只断"不留截断半份映像"加事务终态。run `47532345732` 三平台各一轮）、交接后健康挂起 → `rollback_pending` → `--recover-pending` 回滚、以及 build 相等时不暂存不 ack 的反向锚。**边界**：证据等级是 CI 矩阵，未取真机样本；"ack 之后旧侧被杀"没有注入——旧侧一旦看到 ack 最多再活一个 50 ms 轮询周期，剧本每 tick 都要 spawn，吃不掉该窗口（见脚本头注释），ack 之后的接管由正向让位用例覆盖 |
| `relayup_boot` 恢复 | 已验证 | `ci.yml` 三平台 E2E 的健康超时用例：`rollback_pending` → `relayup_boot --recover-pending` → `rolled_back`；macOS 真机也执行过。0.5.0 口径另有 Windows 真机的**中断续跑**样本一轮：`preserve-copy` 崩溃点硬退出后由 `--recover-pending` 接手事务并续到 `committed`（见下条） |
| 保留清单 `preserved_paths`（整树换入保数据） | 已验证：协议面与带条目的 Windows 真机轮均已过 | 形状门禁（绝对形／盘符／UNC／`.` `..`／非规范形）、授权子集判定、两段式搬运与 `preserved re-carry` 补搬由 `ctest` 的 core/apply 域与 `ci.yml` 三平台覆盖（含 Windows 侧根相对路径负例，即 MSVC `path::is_absolute` 与 POSIX 各漏一半那一处）。**真机面（2026-12-05，0.5.0 口径二进制）**：服务模式命名管道 E2E 的 success 案登记一条安装根内条目，且负载里同路径给不同内容——实测换入后旧内容未被覆盖、未登记的同级文件仍被抹掉、提交后 old 侧副本摘除、上限进受保护配置并由 boot 恢复任务转发 `--preserve`，终态 journal 的 `preserved_paths`／`preserved_carried` 同时带条目（`schema: 4`、`committed`）；同一轮握手回帧带 `relayup: 4`＝helper protocol 4 的首个真机样本。三个 Windows 安装脚本与三个 E2E 剧本过真机 PS 5.1 `ParseFile`（0 错），并在同轮完成真实安装与卸载。**补搬分支也有 Windows 真机样本（2026-12-05，`tests/e2e/run_windows_v4_boundaries.ps1`）**：`RELAYUP_TEST_CRASH_POINT=preserve-copy` 让 updater 在"载体已复制、进度已落盘、第二段改名未做"处硬退出（journal 停 `applying`、`new/` 下暂名载体在位），再抹掉 `new/` 侧两个载体，`relayup_boot --recover-pending --preserve` 必须从 `old/` 重搬并记 `preserved re-carry: data/keep.txt`，终态 `committed` 且装上的仍是旧内容（`preserved_carried` 不产生重复项、old 侧原件在提交后才摘除）；同轮的两侧同失负例判红（`保留项的载体与原件均已丢失`、`rolled_back`、包内容没换入）。**边界**：各案样本量一轮，未进默认 CI。详见 [07-integration.md](07-integration.md) 与 [../v4-protocol.md](../v4-protocol.md) |

| 旧 journal schema 被拒（升级面） | 已验证：单测 + Windows 真机样本 | schema 按精确等值判定，非兼容窗口：0.5.0 二进制读到 schema 3 或 99 的交接文件即 `relayup_app --apply` 退出 5、`relayup.log` 给出「拒绝旧版或未知 journal schema」，安装根逐字节未动（`tests/e2e/run_windows_v4_boundaries.ps1`，2026-12-05 真机一轮；本机 macOS 同判据另有一轮）。含义见 [../v4-protocol.md](../v4-protocol.md)：升级前存在未提交／未恢复的事务必须在 0.5.0 重新 stage |
| 卸载后置核对与数据清理开关 | 部分验证：Windows 真机两轮绿，macOS／Linux 缺带 root 的轮 | 三平台卸载脚本统一在结尾输出 `uninstall post-check:` 计数行并逐条列出保留项，新增 `-PurgeData`／`--purge-data`（删数据目录前先备份安装日志），Windows 侧服务凭据改为无条件删除、仅在机上仍注册着其它 helper 服务时保留并说明。Windows 由 `tests/e2e/run_windows_uninstall_postcheck.ps1` 两轮验绿（真机 PS 5.1 `ParseFile` 0 错）；macOS／Linux 侧过 `bash -n`，带 root 的卸载轮需系统级安装的放行后才补证据。详见 [06-helper.md](06-helper.md) |

## 目录

1. [快速上手：30 分钟跑通一条更新链路](01-quick-start.md)
2. [核心概念：清单、feed、journal 与更新时序](02-concepts.md)
3. [签名与验签：发布端最小流程](03-signing.md)
4. [本地文件源：用 demo 和 integration 试运行](04-local-feed.md)
5. [安装器界面：页面状态与 WebView 协议](05-installer-ui.md)
6. [特权助手：系统级安装前的配置自检](06-helper.md)
7. [接入应用：C++、其他语言与健康握手](07-integration.md)
8. [增量更新：生成 RLDP2 补丁](08-delta.md)
9. [平台差异、限制与排障](09-platform-and-limits.md)
10. [异步接入：后台线程 + 事件队列模式](10-async.md)

## 按场景阅读

| 你的目标 | 建议顺序 |
| --- | --- |
| 第一次接入，先在本机跑通 | 第 1 章 → 第 3 章 → 第 4 章 → 第 7 章 |
| 已有应用，只想加更新入口 | 第 2 章 → 第 7 章 |
| GUI / async 运行时宿主（不阻塞主线程） | 第 7 章 → 第 10 章 |
| 做完整的安装器窗口 | 第 5 章 |
| 安装到系统目录 | 第 6 章 → 第 9 章 |
| 减小更新包体积 | 第 8 章 |
| 线上失败、回滚、排障 | 第 9 章 |

## 上手清单

按顺序完成以下检查项即可验证本机环境。详细命令见第 1 章。

- [ ] 能找到 `relayup_sign`、`relayup_demo`、`relayup_app`、`relayup_integration`、`relayup_delta`
- [ ] 生成一对 Ed25519 发布密钥，并确认 `public_key_spec` 可用于配置
- [ ] 写出清单 payload，用 `relayup_sign seal` 生成信封 `manifest.json`，客户端配好公钥
- [ ] 用 `relayup_demo` 对本地 feed 暂存成功，看到 `update available` 与 `dry run`
- [ ] 用 `relayup_integration` 以 `RELAYUP_APPLY=0` 跑通检查、下载、暂存
- [ ] 运行 `ctest`，确认 `relayup_c_abi_smoke` 通过（纯 C 调用 check + stage）
- [ ] 用 `relayup_delta` 生成补丁，并看懂 JSON 元数据
- [ ] 用 `relayup_helper --check` 通过一次配置自检
- [ ] 明确自己的安装根是否需要特权助手；需要时走第 6 章，不要直接用普通用户权限写系统目录

## 阅读约定

- 终端示例使用 `$` 表示普通用户提示符；输出为实际执行结果，路径和文件名可能因环境不同而变化。
- 截图来自真实终端窗口或仓库内安装器页面的实际渲染，不使用示意图或合成界面。
- 安装器界面截图为 `assets/installer/index.html?demo=1` 在 Safari 中的真实渲染，使用页面内置演示数据
  （当前 1.0.0 → 新版本 1.1.0）；原生 WebView 宿主集成未验证。
- 手册中的 `feed`、`install`、`work` 都是示例目录，实际项目请使用绝对路径并放在受控位置。

## 相关文档

- 仓库总览与 API（中文权威）：[README.zh-CN.md](../../README.zh-CN.md)；英文精简前门：
  [README.md](../../README.md)
- Linux 单文件更新：[docs/linux-single-file.md](../linux-single-file.md)
- 密钥轮换：[docs/key-rotation.md](../key-rotation.md)
- 现行协议（v4 保留清单、journal schema 4 / helper protocol 4）：[docs/v4-protocol.md](../v4-protocol.md)
- v3 统一信封协议（台阶记录）：[docs/v3-protocol.md](../v3-protocol.md)
- 发行说明：[docs/release-notes/README.md](../release-notes/README.md)
