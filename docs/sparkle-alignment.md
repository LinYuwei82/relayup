# 与 Sparkle 的设计对齐

relayup 的目标不是复刻 Sparkle 的 macOS 实现，而是沿用它在**信任模型**和**安装时序**上的结论，
再用 C++23、进程隔离和 journal 把它落到 macOS / Windows / Linux 三端。本文逐项说明哪些已对齐、哪些刻意不同、哪些仍是缺口。

## 1. 信任链

Sparkle 的核心不是“下载一个包再替换”，而是“只相信私钥签过的字节”。relayup 采用同样的结构：

| 信任点 | Sparkle 2 | relayup |
|---|---|---|
| 信任根 | EdDSA 公钥内置在 app 中 | `Ed25519Verifier` 公钥由宿主编译/注入，不从清单读取 |
| 清单签名 | appcast 的 EdDSA 签名 | `manifest.json` 的 `signature_url` 指向 detached 签名文件，覆盖**原始字节**，不做 JSON 规范化 |
| 产物完整性 | SHA-256 + 签名 | 清单 `artifact.sha256`（归档）+ `artifact.signature`（产物签名） |
| 解包后校验 | 安装器重新校验 | journal `artifact_sha256` = 解包后目录树哈希（单文件模式为文件哈希），更新器重算后比对 |
| 传输 | HTTPS + 系统证书 | HTTPS 强制，NSURLSession / WinHTTP / libcurl 系统证书校验，不 pin（见 [http-provider.md](http-provider.md) §5.1） |

关键约束：**清单签名覆盖原始字节，不覆盖解析后的结构**。因此清单必须先验签、再解析使用；
任何“字段级签名”或“重排 JSON 后仍能验签”的做法都会扩大攻击面，relayup 不做。

产物签名的覆盖对象分两种：主程序更新里 `artifact.signature` 签的是清单中的 `artifact.sha256` 字符串；
更新器自更新里 `artifact.signature` 签的是更新器文件字节。两者都必须先通过 SHA-256 校验，再使用签名结论。

## 2. 安装层自校验

Sparkle 的安装器不信任 driver 传来的路径和状态。relayup 的更新器同样只信 journal 里的绝对路径，
并在动手前重新验证：

1. 重新读取 journal，拒绝 `install_root` 为空、非绝对路径或文件系统根目录；
   并校验 `ApplyOptions::expected_install_root`（来自更新器命令行 `--install-root`），不一致直接拒绝。
2. 确认 `staging_root/payload` 是目录并重算目录树 SHA-256；单文件模式确认 `payload_file`
   是普通文件并重算文件 SHA-256。结果必须等于 journal 的 `artifact_sha256`。
3. 归档解包在下载阶段完成，解包前拒绝绝对路径、盘符、`..`，解包后拒绝符号链接和特殊文件。
4. 组装完整目录树：按当前 build 选择一条 `deltas` 基线，`files` 逐文件校验 SHA-256；
   二进制补丁还要求旧文件匹配 `base_sha256`、结果匹配 `result_sha256`；`deletes` 只允许安全相对路径；
   合并后重新计算目录树 SHA-256，必须等于清单 `artifact.sha256`。
5. 开启平台签名策略时，用 `codesign --verify --deep --strict` / WinVerifyTrust 校验 `relaunch_exe`；
   可选 `spctl --assess` 公证评估。Linux 没有平台签名实现，开启后按失败处理。
   失败按回滚处理，不启动未签名程序。
6. 备份 `install_root`（目录模式）或目标文件（单文件模式）→ 用 payload 替换 → 重启主程序 → 等健康文件。
7. 任一步失败或健康检查超时：恢复旧目录/旧文件、`state=rolled_back`。
8. 重启后如果发现 journal 停在 `applying/applied`，自动补做换入/启动/健康检查/回滚；
   `committed` 重复执行幂等，并顺带按 `keep_backups` 清理旧备份。

这与 Sparkle “driver 只负责下载和校验，installer 重新确认后再替换”的分层一致：
**下载层给出的哈希只是提示，安装层必须自己重算。**

## 3. 进程与时序

| 阶段 | Sparkle 2 | relayup |
|---|---|---|
| 检查 | appcast + 签名 | `UpdateManager::check`：签名 → 版本/build 比较 |
| 下载 | driver 下载、校验 | `HttpProvider`：Range 续传、重试、SHA-256、归档解包 |
| 交接 | 启动 installer，driver 退出 | 主程序写 journal → `spawn_detached` 更新器 → 主程序退出 |
| 安装 | installer 替换 bundle | `relayup_app --apply`：备份、替换、重启、健康检查 |
| 失败 | 安装器报错/回滚 | 自动回滚 + journal 状态可恢复 |
| 更新器自更新 | 独立 helper | `SelfUpdater`：验签、落盘、ack/abort 交接 |

relayup 把“等主程序退出”也放进契约：`--wait-pid` 保证更新器不会和运行中的进程抢文件；
自更新则用 `ack`/`abort` 两个标记避免新旧更新器双重执行。

## 4. 刻意不同的部分

- **增量粒度**：Sparkle 支持二进制 delta；relayup 同时支持文件级增量（替换/新增/删除）、
  多基线 `deltas` 和 RLDP1 二进制补丁（`base_sha256`/`result_sha256` 校验）。
  补丁算法是块级滚动哈希，不是 bsdiff，胜在跨平台、可审计、无第三方依赖。
- **无 XPC / 系统服务**：Sparkle 在 macOS 用 XPC 隔离；relayup 用普通独立进程 + 单实例目录锁，
  Windows 也能复用。`--xpc-helper` 提供助手侧边界校验（签名清单绑定 + 预配置安装根 + 启动路径不越界），
  但 Mach service / LaunchDaemon / UAC manifest 仍需宿主接入。
- **清单格式**：Sparkle 用 XML appcast，relayup 用 JSON，便于跨平台和严格字节签名。
- **归档格式**：relayup 依赖系统解包工具（`ditto`/`unzip`/`tar`、Windows `tar.exe`），Sparkle 用自有解包路径。
- **最低系统版本**：已支持 `minimum_os` / `architectures` 过滤；渠道与灰度继续由 `channel` / `rollout` 支持。

## 5. 尚未对齐的缺口

1. **本地路径未由密码学证明**：journal 绑定只覆盖签名清单中的版本、build 与产物哈希；
   `install_root` / `relaunch_exe` 仍依赖 `--install-root` 白名单与更新器运行权限。
   若威胁模型包含同权限本地攻击者，需要真正的特权分离或系统服务。
2. **没有完整安装器 UI**：框架提供 `ui.h` 的最小流程与控制台 prompt，但签名安装器界面、授权弹窗需宿主实现。
3. **系统级提权未内置**：`apply_and_relaunch` 会在安装目录不可写时提前拒绝；
   macOS 的 SMJobBless/LaunchDaemon、Windows 的 UAC 提权安装器与 Linux 的 systemd 服务需要宿主接入，
   可复用 `--xpc-helper` 边界。
4. **公证评估依赖发布环境**：`spctl` 路径已接线，但 CI/本地无法生成真实公证包，需在发布流水线验证。

已在本次迭代闭合的缺口：更新器自更新改为 Ed25519 验签（缺失公钥即跳过）、
install_root 白名单、崩溃恢复与提交幂等、备份自动清理、多 CDN 故障转移、
渠道/灰度、文件级与二进制增量、自动检查/跳过版本/Release Notes、
最低系统版本与架构过滤、macOS codesign / Windows Authenticode 安装后校验、
签名身份一致性、沙盒/提权探测与 `--xpc-helper`、journal 签名绑定（更新器复核签名清单）、
Linux 单文件覆盖更新。

## 6. 结论

对齐 Sparkle 的部分是**原则**：内置公钥、字节级签名、安装层重算、失败可回滚、更新器与主程序隔离。
不同的部分是**实现**：C++23、JSON 清单、独立进程 + journal、Windows 与 Linux 同等支持。
后续优先级：真正的 XPC/Mach 服务与系统级提权安装器（密钥轮换与多公钥已支持，见
[key-rotation.md](key-rotation.md)）。
