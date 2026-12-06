# 与 Sparkle 的设计对齐（relayup v3）

relayup 不复刻 Sparkle 的 macOS 实现，而是沿用其信任模型和安装时序，并用 C++23、跨平台进程隔离和持久化事务落实到 macOS / Windows / Linux。

## 1. 信任链

| 信任点 | Sparkle 2 | relayup v3 |
|---|---|---|
| 信任根 | app 内置 EdDSA 公钥 | 宿主注入 `Ed25519Verifier`，不从清单读取信任根 |
| 清单签名 | appcast EdDSA | 统一信封内 `signature_b64`，覆盖 payload（`manifest.json` 清单字节）原始字节，不做 JSON 规范化 |
| 产物完整性 | 签名和哈希 | 清单 SHA-256、可选产物签名，安装层重新计算 |
| 解包 | 安装器受控解包 | vendored libarchive/zlib 进程内解包，路径/类型/冲突/资源上限逐项检查 |
| 解包后校验 | 安装器复核 | 目录树/文件哈希 + 签名清单 `expanded_size` |
| 本地安装策略 | installer 的可信配置 | `ApplyPolicy`；特权 helper 只信受保护的 `HelperConfig` |
| 传输 | HTTPS + 系统证书 | NSURLSession / WinHTTP / libcurl，强制 TLS，可选 SPKI pin（多 pin/轮换），支持环境/系统代理 |

清单必须先验签再使用。主程序更新的 `artifact.signature` 签的是清单中的 `artifact.sha256` 字符串；更新器自更新的产物签名语义由 updater 清单路径处理。两者都不能替代实际字节哈希。

schema 4 journal 携带签名清单是为了让安装层复核同一更新身份，不是给本地路径签名。`install_root`、启动程序、参数和权限只来自可信策略；`update_id` 把 product、清单原始字节和签名绑定到事务与健康 IPC。

## 2. 安装层自校验

与 Sparkle 的 driver/installer 分层一致，relayup 安装层不会直接信任下载层给出的路径或结论：

1. 校验 journal schema、`update_id`、product 和签名清单绑定。
2. 校验 `ApplyPolicy`：安装根非根目录、父目录可写、relaunch 为安全相对路径，并拒绝链接/reparse point。
3. helper 把 payload 复制到特权事务目录后再校验，避免把用户可写 staging 直接换入系统目录。
4. 将任意工作卷的 payload 物化到安装卷 `new`，重算目录树/文件哈希后进入 `ready`。
5. 开启平台策略时执行 codesign（可选再比对公证 CDHash 记录）或 WinVerifyTrust，以及新旧签名身份比较；Linux 没有统一平台签名实现。
6. 通过同卷 rename 换入并启动新程序，使用带 nonce/update_id/build/PID 的 ready/failure IPC 判断健康。
7. 失败时把新实体改名为 `rejected`，再把 `old` rename 回去；无法立即完成时保持可重试 `rollback_pending`。

这与 Sparkle 的核心原则一致：下载结果只是候选，安装器必须独立确认。

## 3. 进程与时序

| 阶段 | Sparkle 2 | relayup v3 |
|---|---|---|
| 检查 | appcast + 签名 | `UpdateManager::check` |
| 下载 | driver 下载、校验 | Provider 下载/复制、Range 续传、受控解包、RLDP2 增量 |
| 交接 | 启动 installer，driver 退出 | 写 `journal-<update_id>.json`，启动 boot/worker，主程序退出 |
| 安装 | installer 替换 bundle | 安装卷物化、同卷换入、平台签名、健康握手 |
| 崩溃恢复 | installer 恢复 | revision 镜像 + 事务实体矩阵 + pending 扫描 |
| 更新器自更新 | 独立 helper | `SelfUpdater` 验签、ack/abort/lock 交接 |

`relayup_boot` 可以监督 worker 并在失败时兜底 apply。它只允许终止卡住的 relayup worker，不强杀业务应用。健康 supervisor 崩溃后，存活的新应用可重连而不被重复启动。

## 4. 刻意不同的部分

- **事务粒度**：目录和单文件共享同一事务状态机；work 与 install 可跨文件系统，因为换入前先物化到安装卷。
- **增量**：支持文件级多基线 `deltas` 和 RLDP2 二进制补丁。RLDP2 生成使用显式 `memory_budget`，应用固定 64 KiB I/O 缓冲；不读取 RLDP1。
- **健康语义**：不是健康标记文件，而是 POSIX Unix socket / Windows named pipe 的认证 ready/failure 握手。
- **特权模式**：macOS LaunchDaemon/XPC、Windows UAC helper + 恢复任务、Linux systemd/Unix socket 均有实现；Linux 系统级仅作实现参考、不在承诺范围，请求不接受任意 journal 路径作为授权。
- **清单与 UI**：使用 JSON 清单；同时提供最小 UI、控制台 prompt 和本地 WebView installer 资源。
- **发布形态**：本仓库发布 C++ 核心与 C ABI，release 同时提供对应源码包和校验值（发布实践，非 MIT 许可义务）；Rust 实现及发布由独立仓库 relayup-rs 负责。

## 5. 仍真实存在的边界

1. 普通用户模式不承诺抵御同权限本地攻击者；该威胁模型必须使用特权 helper 并保护配置、事务目录和客户端身份。
2. `HttpProvider` 已支持代理与 SPKI pinning；TLS 仍依赖系统信任库，pin 只是附加约束，Ed25519 仍是独立信任根。跨主机重定向时 pin 必须覆盖最终目标主机。
3. Linux 没有统一平台签名校验，不能模拟 codesign/Authenticode 的策略结论。
4. root/systemd/helper 重启 GUI 时不自动注入桌面会话环境；宿主需处理 `DISPLAY`、`WAYLAND_DISPLAY` 等。
5. 业务进程不协作退出时，回滚会保持 pending 并等待后续恢复，不以强杀换取“成功”。
6. Ubuntu 22.04、Debian 13 与 Windows 11 已完成本机构建和 `ctest`；Windows 服务命名管道真实替换、文件占用与跨卷（自建 VHD）已在 Windows 真机验证；杀毒软件占用、桌面会话和 UAC 一次性提权（v0.4.0 因提权令牌缺 `SeAssignPrimaryToken` 未通过）仍应在目标环境做发布前矩阵测试。
7. macOS 公证评估和 Windows 真实证书签名依赖发布凭据，不能由无凭据的本地构建替代。

## 6. 结论

已对齐的是原则：内置公钥、字节级签名、安装层重算、可信安装策略、失败可恢复以及主程序与更新器隔离。v3 把清单签名统一为自包含信封，并延续 v2 纳入同一事务协议的健康、跨卷物化、helper 权限和资源上限。详细状态和升级步骤见 [state-machine.md](state-machine.md) 与 [v4-protocol.md](v4-protocol.md)（v3 台阶见 [v3-protocol.md](v3-protocol.md)）。
