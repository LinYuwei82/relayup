# relayup 用户手册（验证基线 v0.3.1）

relayup 是一个 C++23 软件更新框架：主程序负责检查更新、验签、下载和暂存，独立更新器负责在
主程序退出后替换文件、健康检查、失败回滚并重启。仓库同时提供命令行工具、演示程序、安装器页面
和稳定的 C ABI。

本手册面向第一次接入 relayup 的开发者，按“先本地跑通、再发布、再接入真实应用”的顺序编写。
所有示例都以真实执行结果为准，未在真机验证的内容会明确标注。

## 适用环境

- 手册验证基线：0.3.1（真机验证当时完成）；当前仓库版本：0.3.9，后续版本未逐章复验
- 示例验证环境：macOS 15.8.3（24H241），arm64
- 示例二进制：仓库 `build-release/` 下当日构建的 macOS arm64 工具；0.3.1 相对 0.3.0 新增
  Windows 平台签名降级开关（默认严格），C ABI 4 保持向后兼容（C ABI 4 对应 0.3.1–0.3.4，
  0.3.5 起 C ABI 升至 5，其余协议版本不变）
- 0.3.1 发布包同时包含 Windows x64 与 Linux x86_64 产物，但本手册的命令行示例没有在
  Windows/Linux 真机上执行，涉及这两个平台的内容均标注为“未验证”

## 验证状态说明

| 标记 | 含义 |
| --- | --- |
| 已验证 | 本次在 macOS 15.8.3 arm64 上真实执行，并使用了实际输出 |
| 未验证 | 来自源码、README 或发布脚本的描述，本次没有在真机执行 |
| 不支持 | 当前实现明确不支持 |

| 能力 | 状态 | 说明 |
| --- | --- | --- |
| `relayup_sign` 生成密钥、签名、验签 | 已验证 | 见第 3 章 |
| keygen 私钥权限 | 已验证 | 创建即为 `0600`，见第 1、3 章 |
| 文件源 feed + `relayup_demo` 暂存 | 已验证 | 见第 4 章 |
| `relayup_integration` 仅暂存模式 | 已验证 | `RELAYUP_APPLY=0`，见第 4 章 |
| 纯 C 冒烟（C ABI check + stage） | 已验证 | `relayup_c_abi_smoke`，见第 7 章 |
| `relayup_delta` 生成 RLDP2 补丁 | 已验证 | 见第 8 章 |
| `relayup_helper --check` 配置自检 | 已验证 | 见第 6 章 |
| 安装器页面的真实渲染 | 已验证 | 浏览器演示模式截图，见第 5 章 |
| 原生 WebView 宿主集成 | 未验证 | 没有在 WKWebView/WebView2 中运行 |
| 完整 `--apply` 替换、重启、健康握手、回滚 | 未验证 | 本手册只验证到暂存 |
| 目录产物、归档、`expanded_size` | 未验证 | 示例使用单文件产物 |
| HTTP 远端源、多 CDN、断点续传 | 未验证 | 示例使用本地文件源 |
| macOS LaunchDaemon helper 安装 | 未验证 | 只执行了 `--check` |
| Windows UAC helper、Linux systemd helper | 未验证 | 未在对应平台执行 |
| Windows/Linux 运行时更新 | 未验证 | 发布包构建完成，未做运行时验证 |
| 更新器自更新、`relayup_boot` 恢复 | 未验证 | 未在真机执行 |
| RLDP2 补丁应用 | 未验证 | 只验证了补丁生成 |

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

## 按场景阅读

| 你的目标 | 建议顺序 |
| --- | --- |
| 第一次接入，先在本机跑通 | 第 1 章 → 第 3 章 → 第 4 章 → 第 7 章 |
| 已有应用，只想加更新入口 | 第 2 章 → 第 7 章 |
| 做完整的安装器窗口 | 第 5 章 |
| 安装到系统目录 | 第 6 章 → 第 9 章 |
| 减小更新包体积 | 第 8 章 |
| 线上失败、回滚、排障 | 第 9 章 |

## 上手清单

按顺序完成以下检查项即可验证本机环境。详细命令见第 1 章。

- [ ] 能找到 `relayup_sign`、`relayup_demo`、`relayup_app`、`relayup_integration`、`relayup_delta`
- [ ] 生成一对 Ed25519 发布密钥，并确认 `public_key_spec` 可用于配置
- [ ] 写出一个 `manifest.json`，签名后 `relayup_sign verify` 返回 `signature ok`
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

- 仓库总览与 API：[README.md](../../README.md)
- Linux 单文件更新：[docs/linux-single-file.md](../linux-single-file.md)
- 密钥轮换：[docs/key-rotation.md](../key-rotation.md)
- v2 协议差异：[docs/v2-protocol.md](../v2-protocol.md)
- 发行说明：[docs/release-notes/README.md](../release-notes/README.md)
