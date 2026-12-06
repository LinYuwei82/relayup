# 9. 平台差异、限制与排障

## 9.1 平台状态

| 项目 | macOS | Windows | Linux |
| --- | --- | --- | --- |
| 0.4.0 发布产物 | arm64 | x64 | x86_64 |
| 本机构建 + `ctest` | 已验证（macOS 15.8.3） | 已验证（Windows 11 / MSVC 2022） | 已验证（Ubuntu 22.04 / Debian 13） |
| CI 构建 + `ctest` + 真实进程 E2E | 已验证（`ci.yml` 矩阵） | 已验证（`ci.yml` 矩阵） | 已验证（`ci.yml` 矩阵） |
| 运行时更新（替换 / 健康握手 / 回滚） | 已验证（CI E2E；helper 真机提交与回滚） | 已验证（CI E2E；服务命名管道真机替换） | 已验证（CI E2E；Debian 13 helper 真实提交） |
| 系统级安装 | XPC + LaunchDaemon（已验证） | SCM 服务 + 命名管道（真机替换、重启特权启用与事务落地访问权定型已验证）；UAC 一次性提权已真机跑通一轮（2026-12-05，`relaunch api=create-process-with-token` ＋ journal `committed`；两条根因随 v0.4.2 / issue #6 修复。样本量一次、未进默认 CI，验收需人在同意框 120 秒窗口内点确认） | 不在承诺范围（唯一支持形态是用户级安装） |
| 平台签名 | codesign / 公证 CDHash（已验证） | Authenticode / WinVerifyTrust（真实证书签名未验证；已发布资产实测未签名；不做证书吊销状态校验，见 [abi-contract.md](../abi-contract.md) §2.1） | 无统一系统签名 |

平台签名行为：

- macOS：开启 `require_platform_signature` 后执行 `codesign --verify --deep --strict`；
  开启 `require_notarization` 后要求载荷 CDHash 出现在发布时生成的公证记录清单中（不调用 `spctl`）。ad-hoc 签名只适合本地验证。
- Windows：开启策略后在替换完成、重启前用 WinVerifyTrust 校验 `relaunch_exe` 的 Authenticode；
  未签名或损坏会回滚。
- Linux：没有统一的系统级可执行文件签名校验；开启 `require_platform_signature` 会按失败处理。
  安全边界由清单 Ed25519 签名与产物 SHA-256 保证。
- 降级模式（0.3.1）：显式开启 `allow_untrusted_platform_signature` 后，未签名或不受信的平台签名只记录不拒绝；
  journal 写入 `platform_signature_mode/status/code/reason`，日志写入 `work_root/relayup.log`。
  默认严格；清单 Ed25519 与签名身份一致性要求不受该开关影响。

## 9.2 安装根与权限

- 普通用户模式要求安装根是绝对路径、不是文件系统根，且父目录可写。
- `/Applications`、`C:\Program Files` 等系统目录通常不可写，必须使用 macOS/Windows 特权助手；
  Linux 的系统级安装不在承诺范围，见下。
- 不要用“把目录改成所有人可写”替代权限边界。
- 更新器必须放在安装目录之外，否则替换时可能把自己覆盖。

Linux 边界：只承诺用户级安装——安装根位于当前用户可写目录，不需要 root、systemd、
privileged helper 或 polkit agent。系统级安装（`/opt` 等目录 + systemd 服务）当前
不受支持、不在承诺范围内；`platform/linux/install-helper.sh` 仅作实现参考，预检不通过
会在写入任何系统路径前报错退出：

| 场景 | 报错 | 写入与回滚 |
|---|---|---|
| 非 root | `需要 root：请用 sudo 运行` | 退出码 1，不写任何文件 |
| `--helper` 缺失或不可执行 | `缺少可执行的 --helper` | 同上 |
| 系统没有 systemd（`systemctl` 不存在） | `系统没有 systemd；Linux 系统级安装不受支持（用户级安装无需 helper）` | 同上 |
| systemd 未运行（容器或非 systemd 环境） | `systemd 未运行（容器或非 systemd 环境）；Linux 系统级安装不受支持` | 同上 |
| 缺少 systemd 单元模板 | `缺少 systemd 单元模板：<路径>` | 同上 |
| 写入阶段失败（helper 自检、install、`systemctl enable/restart`、服务未 active、socket 未创建） | 对应命令错误，退出码非 0 | 停止并 disable 服务，删除 unit、配置与二进制，`daemon-reload`，并删除本次创建的 work_root 与空目录，不留半装状态 |

其余参数校验（`--product`、`--install-root`、`--work-root`、`--relaunch-exe`、`--socket`、
`--public-key`）同样在写入前失败。用户级安装不受这些预检与回滚逻辑影响。

## 9.3 已知限制

- 客户端不降级：线上清单的版本/build 严格低于本地时不会下载安装，`unavailable_reason`
  会明确写「线上版本低于本地」，与“已是最新”区分（手动检查、自动检查走同一路径）。
- 撤版必须发布更高版本号/build：把线上 `manifest` 指回旧版本不会让已升级的用户回退，
  只会让客户端停留在当前版本。
- v3 是破坏性协议升级，不兼容 v1/v2 journal/helper、RLDP1、旧健康文件与 v2 形态清单，必须成套升级。
- 普通用户模式不承诺抵御同权限本地攻击者；需要该威胁模型时使用特权 helper。
- 框架不会强杀业务进程；文件占用或不协作退出会延长 `rollback_pending`，需要恢复入口。
- 备份没有时间/容量配额；`keep_backups=0` 只在提交时清理旧实体。
- 特权服务不自动注入桌面会话的 `DISPLAY`/`WAYLAND_DISPLAY`。
- 真实 Authenticode 证书签名（已发布资产实测未签名）、杀毒软件锁文件与系统服务故障矩阵（后两块拆至 issue #20
  跟踪）、桌面会话仍需在目标环境验证；证书吊销状态校验按产品裁定不纳入范围（`WTD_REVOKE_NONE`，见
  [abi-contract.md](../abi-contract.md) §2.1），**不列为待验项**；
  Windows 服务命名管道真实替换、重启前令牌特权启用与缺权 fail-closed、文件占用与真实跨卷、
  事务落地实体的访问权定型已在 Windows 11 真机通过；UAC 一次性提权真实替换的两条根因
  （`WithToken` 副本掩码缺 `TOKEN_ADJUST_SESSIONID` 与换入实体继承受限访问权）已随 v0.4.2（issue #6）
  修复并在服务模式实证，该分支仍缺一次真人点同意的真机验收。设计见
  [../win-relaunch-token-privileges.md](../win-relaunch-token-privileges.md) 与
  [../win-transaction-file-acl.md](../win-transaction-file-acl.md)。
- Rust 用户请使用独立维护的 relayup-rs（独立的 Rust 实现，不是本仓库 C ABI 的绑定）；本仓库不再内置 crate。
- HTTP 代理与 SPKI pinning 已实现：C ABI 字段见 [abi-contract.md](../abi-contract.md) §2.2，
  语义与平台差异见 [http-provider.md](../http-provider.md) §5.2 / §5.3；HTTP/2 调优尚未实现。

## 9.4 常见错误与处理

### 签名验证失败

```text
signature invalid: Ed25519 签名验证失败（公钥不匹配或内容被改动）
```

处理：

1. 确认客户端公钥与签名私钥成对。
2. 确认信封 seal 后没有被编辑器改动（包括空格、换行、BOM，以及 `payload_b64`/`signature_b64` 的任何字符）。
3. 使用 `key_id` 时确认密钥存在。
4. 修改 payload 后用 `relayup_sign seal` 重新生成信封。

### helper 配置被拒绝

```text
invalid helper config: 助手必须配置 product 和绝对安装根
```

`--install-root` 必须是绝对路径，例如 `/Applications/MyApp.app`，不能写 `./MyApp.app`。

```text
invalid helper config: 助手未配置客户端身份
```

macOS 默认要求 `--client-identifier`；生产还需要 `--client-team-id`。不要用
`--allow-unsigned-client` 绕过。

### integration 缺少环境变量

```text
缺少环境变量：RELAYUP_FEED / RELAYUP_INSTALL / RELAYUP_WORK / RELAYUP_UPDATER / RELAYUP_PUBLIC_KEY
```

按第 4.3 节设置全部变量，并确认路径存在。

### 没有出现新版本

- 清单 `build` 是否大于当前 build（只改 `version` 不够）。
- `channel` 是否与客户端请求的渠道一致。
- `minimum_os` / `architectures` 是否过滤掉了当前系统。
- feed 的 `manifest.json`（统一信封）是否由最新 payload seal 生成。
- 是否已经跳过该 build。

### 安装根不可写

普通用户模式直接失败。改用用户级目录，或按第 6 章安装特权 helper。

### 更新后回滚或停在 pending

通常是新程序没有完成健康握手、启动即退出、或文件被占用。检查：

- 新程序是否在可用后调用 `report_update_ready(build)`。
- 启动参数、工作目录、环境变量是否与旧版本一致。
- 是否有进程仍占用安装目录文件。
- journal 状态是否为 `rollback_pending`。

恢复入口 `relayup_boot --recover-pending` 已由 CI 三平台 E2E 的健康超时用例
（`rollback_pending → recovered → rolled_back`）与 macOS 真机执行覆盖；登录、服务启动等自动触发
仍需在目标环境演练。不要手工删除事务目录或备份，以免破坏可恢复状态。

## 9.5 排障顺序

1. 用 `relayup_sign verify` 复现签名问题。
2. 用 `relayup_demo` 在临时目录复现检查/暂存问题，排除应用代码干扰。
3. 用 `relayup_integration` 复现应用接入问题（`RELAYUP_APPLY=0`）。
4. 检查 work 目录的 journal、stage 和锁文件。
5. 再进入 `--apply`、helper、回滚等更高风险路径，并在可回滚的测试机执行。

## 9.6 版本与兼容性

- 手册验证基线 0.5.2（当前仓库版本）；C ABI 版本 5；journal schema 4；helper protocol 4；
  health protocol 2；RLDP2。schema 4 与 helper protocol 4 自 0.5.0 起随二进制发布：0.4.2 及更早的二进制
  仍写 schema 3 / 发 helper v3 请求，与本代组件互拒，升级时主程序、更新器、helper 与配置需成套替换。
  0.5.1 与 0.5.2 都未改动任何协议位号，与 0.5.0 可直接互升。
- **验证等级要分开看**：v4 协议位（schema 4 / helper 4）的证据来自 CI 三平台矩阵与 `ctest`，并在
  2026-12-05 的 0.5.0 口径真机轮补齐首次握手样本——服务模式管道 E2E 的回帧带 `relayup: 4`，终态 journal
  带 `schema: 4` 且 `state: committed`。本手册表中标"真机"的更早 Windows 结论（落地访问权定型、服务模式
  判据 A/B/C、一次性 UAC 真人轮、三阶段剧本）取自 0.4.2 口径的二进制，不带 v4 字段；其中服务模式与一次性
  UAC 真人同意两轮已在 0.5.0 口径上重跑过，三阶段安装器剧本也重跑过，但该轮客户端在脚本内继承提权令牌、
  未触发同意框，不得与真人同意轮合并成"UAC 已验"。保留清单带条目的上限生效路径（安装脚本
  `-Preserve`/`--preserve` → helper 配置 → 换入后旧内容保留）已有真机样本，Windows 侧安装脚本与 E2E
  剧本的真机 PS 5.1 `ParseFile` 均为 0 错；各案样本量一轮且未进默认 CI。
  各能力的具体依据见手册首页的验收状态表。
- 更新器自更新的 ack 交接演练（正向让位、交接窗口崩溃注入后按 journal 恢复、两条超时降级、暂存映像被占用、反向锚）证据等级＝
  **CI 三平台矩阵**，尚无真机一轮。"正在运行的 updater 映像被锁"时的换入行为本身是平台分化的：Windows 与 Linux
  拒写运行中映像（Windows＝sharing violation，Linux＝`ETXTBSY`），macOS 允许覆写；共同不变量是自更新降级但本次事务照常提交，
  Windows 侧额外钉住"字节未变且无 ack/abort"，POSIX 侧只断"不留截断半份映像"加终态，不宣称三平台同一换入语义。
- **「新侧已回 ack 之后、旧侧或新侧在让位/接管途中被杀」这一形状不覆盖，且是有意裁定**（2026-12-06，issue #19）：
  旧 worker 一旦看见 ack 文件就立刻结束等待并让位，所以"已收到 ack 但还活着"的可观测区间不超过一个 50 ms 轮询周期
  （`src/self_update.cpp` 的 ack 轮询），而剧本每 tick 都要 spawn 一个观测进程，其自身成本已是同量级——击杀竞速
  在共享 runner 上必输。该面的承接链条是间接的：ack 之后新侧接管由正向让位用例覆盖，崩溃后不留下半新半旧由
  "journal 是唯一真源、`relayup_boot --recover-pending` 按 journal 重驱"这条机制覆盖。为此加一个时序测试缝属动产品码，
  已裁不做；不得把这一面写成"已验证"。
- v3/v4 不与 v1/v2 混用；升级时应同时更新主程序、更新器、helper 和配置。
- 发布包中的 `SOURCE.txt` 给出对应 commit、源码包文件名与 SHA-256。
