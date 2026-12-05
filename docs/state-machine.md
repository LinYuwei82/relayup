# relayup v4 状态机

本文描述主程序 `UpdateManager`、安装事务和更新器自更新三套状态。同步 API 通过 `UpdateState` 与互斥锁强制调用顺序；持久化安装状态则由 schema 4 journal 记录。现行协议规格与 journal 字段表见 [v4-protocol.md](v4-protocol.md)，历次台阶记录见 [v3-protocol.md](v3-protocol.md) 与 [v2-protocol.md](v2-protocol.md)。

## 1. 主程序 UpdateManager

### 1.1 状态图

```text
Idle ─check()→ Checking ─┬→ UpToDate
                         ├→ Available → Staging → Verifying → Staged
                         ├→ Failed                      Staged → HandingOff → Exited
                         └→ Cancelled

Idle/UpToDate/Available/Failed/Cancelled ─skip()→ UpToDate
任意未关闭状态 ─shutdown()→ Closed
```

| 状态 | 含义 | 允许的下一步 |
|---|---|---|
| `Idle` | 构造完成 | `check()` / `skip()` / `shutdown()` |
| `Checking` | 拉取并验签清单，比较版本和过滤条件 | `UpToDate` / `Available` / `Failed` / `Cancelled` |
| `UpToDate` | 没有可安装版本，或 `skip()` 成功 | 再次 `check()` / `skip()` / `shutdown()` |
| `Available` | 发现候选更新 | `download_and_stage(info)` / `check()` / `skip()` / `shutdown()` |
| `Staging` | 复制/下载全量或增量产物 | `Verifying` / `Failed` / `Cancelled` |
| `Verifying` | 校验大小、哈希和可选产物签名 | `Staged` / `Failed` |
| `Staged` | payload 和 schema 4 交接 journal 已落盘 | `apply_and_relaunch(staged)` / `shutdown()` |
| `HandingOff` | 正在启动 updater 或 bootstrap | `Exited` / `Failed` |
| `Exited` | 交接进程已启动 | 主程序必须退出 |
| `Failed` | 操作失败，错误含 `stage` | 重新 `check()` / `skip()` / `shutdown()` |
| `Cancelled` | stop token 触发 | 重新 `check()` / `skip()` / `shutdown()` |
| `Closed` | 管理器已关闭，所有 API 返回 `Cancelled` | 无 |

`skip()` 与 `check()` 共用同一份防降级状态文件：跳过只屏蔽指定 build，更高 build 仍会进入 `Available`。

### 1.2 转换守卫

- `check()` 对清单**原始字节**验签，然后执行版本/build 比较、防降级、渠道/灰度、跳过版本、最低系统和架构过滤。状态文件默认为 `work_root/update-state.json`；状态损坏 fail closed。清单解析前受响应体/文件大小与 JSON 嵌套深度上限约束。
- 更新器和 helper 处理 `prepared` journal 前读取 `work_root/applied-build.json`，目标 build 低于已提交 build 时拒绝；该状态在 `commit_transaction` 落 committed 前写入。
- `download_and_stage()` 只接受本次 `Available` 对应的信息。staging 位于 `work_root/stage-<version>`，每次从空目录开始。
- 全量目录重算 `sha256_tree`，普通文件重算 `sha256_file`。归档必须先通过签名清单的 `expanded_size` 和实际解包资源限制。
- 增量按当前 build 精确选择 `artifact.deltas` 基线；没有匹配基线时回退全量 `artifact.url`。文件替换、删除和 RLDP2 应用完成后必须匹配目标目录树哈希。
- 清单绑定启用时，journal 保存已验签的信封 payload 原始字节（wire 上为 `manifest_payload_b64` 规范 base64）、签名和实际 key id。现行安装（v3 起）必须提供可信公钥，没有“无签名旧 journal”分支。申请了保留清单时，`Staged` 的交接 journal 同时带 `preserved_paths`（归一后的申请集）。
- `apply_and_relaunch()` 要求 `Staged`、journal 和 updater/bootstrap 文件存在，并构造可信策略参数。成功只表示进程已拉起，不表示已经 committed；调用方必须立即退出。
- `shutdown()` 幂等。后台接入顺序为停止接收任务、request stop、join、释放。

### 1.3 撤版语义（客户端不降级）

- 只有「线上版本/build 严格高于本地」才会进入 `Available`。本地与线上相等时进入 `UpToDate`，`unavailable_reason` 为空（即“已是最新”）。
- 线上清单严格低于本地时同样不会触发更新，但 `unavailable_reason` 会明确写成
  「线上版本低于本地（…），客户端不降级；如需撤版请发布更高 build 的版本」，
  与“已是最新”可区分，便于日志和界面直接展示。
- `UpToDate` 不是 `Available`，`download_and_stage()` 会按状态机拒绝，因此这条分支
  不会触发下载；手动检查、`AutoCheckScheduler` 的启动/定时检查走的都是同一个
  `UpdateManager::check()`，语义一致。
- 服务端撤版必须发布更高版本号/build；把线上 manifest 指回旧版本不会让已升级的
  客户端回退，只会让它们停留在当前版本。

常见错误阶段包括 `check`、`download`、`stage`、`delta`、`apply`、`helper`、`platform-signature`、`journal-signature`、`journal`、`materialize`、`health`、`rollback` 和 `recover`。

## 2. 更新身份与可信策略

交接 journal 为 `work_root/journal-<update_id>.json`。`update_id` 由 product、签名清单原始字节和签名经带域分隔的 SHA-256 派生。

journal 只描述已签名更新和恢复状态，不授权本地执行路径。直接模式由 `UpdateOptions` / 更新器参数形成 `ApplyPolicy`；bootstrap 原样转发；helper 从受保护的 `HelperConfig` 构造。`relaunch_exe` 必须是安装根内安全相对路径，安装根父目录必须可写，根目录、符号链接/reparse point 和越界路径会被拒绝。安装根内部的 payload 允许 POSIX 安全相对符号链接，但绝对/越界目标会被拒绝。

helper protocol 4 请求只携带 `Journal + payload_path`。helper 先把 payload 复制到特权事务目录，再对复制结果验签/哈希并安装；用户可写 staging 不会直接 rename 到系统安装目录。

保留清单的授权面在受保护配置里：`HelperConfig.preserved_paths` 经 `helper_policy` 归一后成为 `ApplyPolicy` 的上限，journal 的 `preserved_paths` 只是事务自述，越权条目在打开事务时判红（含接手事务目录内已落盘 journal 的那一次复核）。

## 3. 安装事务状态

事务根默认放在与安装根同卷的 `work_root` 下（未设或不同卷时回退到安装根旁），名为 `.relayup-<safe-product>-<update_id>`，包含 `new`、`old`、`rejected` 和 `journal/journal.json`；恢复扫描覆盖两处放置位置。`safe-product` 会把非字母数字/`-`/`_` 字符替换为 `-`，截断到 48 字节并追加 `-<sha256(product) 前 8 位>`，避免不同 product 规范化后撞名。交接 journal 与事务 journal 通过递增 `revision` 镜像，打开事务时采用较新的实体；进入未终态事务还会递增 `recovery_count`，`rolled_back` 之后的同一更新会重新开始事务。

```text
prepared → materializing → ready → applying → applied
         → health_wait → health_passed → committed

applied/health_wait 失败 → rollback_pending → rolled_back
```

| state | 持久化含义 | 再次进入时的行为 |
|---|---|---|
| `prepared` | 交接已建立，尚未物化 | 校验身份和清单绑定，开始物化 |
| `materializing` | 正在复制 payload 到安装卷 `new` | 删除不完整 `new`，重新复制并复核哈希；保留项尚未搬运（`preserved_carried` 应为空，搬运只发生在 `applying`） |
| `ready` | 安装卷副本完整 | 执行同卷换入 |
| `applying` | 正在备份/换入（含保留项两段式搬运） | 根据 `new`、`old`、`rejected` 和安装实体恢复，不只信路径字符串；保留项按 `preserved_carried` 逐项判段补齐，载体全缺则从 `old/` 重搬 |
| `applied` | 新实体已就位，尚未确认健康 | 校验平台签名并进入健康握手 |
| `health_wait` | 已记录或即将记录子进程身份 | 子进程存活则等待重连；未通过便退出则回滚；不重复启动存活进程 |
| `health_passed` | ready 已验证并在 ack 前持久化 | 直接提交，处理 ack 丢失或 supervisor 崩溃窗口 |
| `rollback_pending` | 需要恢复旧版，可能被仍存活的业务进程阻塞 | 可重试恢复；进程未协作退出时保持 pending，不强杀业务应用 |
| `committed` | 新版本健康且提交完成 | 幂等；按策略清理旧实体；`old/` 内的保留项原件在 committed 落盘之后才摘除，重入只做这一步清理 |
| `rolled_back` | 旧版已恢复 | 终态；同一更新的新交接 journal 会重新开始事务，不受旧终态屏蔽。保留项无需逆向搬运：摘除只发生在 committed 之后，回滚时 `old/` 原件完整 |

`prepared/materializing` 的 payload 可以来自不同文件系统。物化完成后，`ready` 之后的替换和回滚全部是安装卷内 rename。目录和单文件共享同一状态序列。

### 3.1 换入与回滚不变量

- 目录换入：`install_root → old`，随后 `new → install_root`；恢复已有 `old` 时可把当前实体先移到 `rejected`。
- 单文件换入采用相同矩阵，只是目标为 `install_root/relaunch_exe`。
- 回滚不先删除安装根：先把当前新实体改名为 `rejected`，再把 `old` rename 回原位。第二步失败时旧版仍在事务目录。
- `rollback_pending` 是可恢复状态，不是人工终态。`relayup_boot --recover` 恢复指定事务，`--recover-pending` 扫描本产品所有未终态事务。
- bootstrap 只允许终止卡住的 relayup worker，绝不自动终止业务应用。
- 保留清单（`preserved_paths`）只在 `applying` 的"旧根已挪成 `old/`、`new` 尚未成为安装根"窗口内搬运：第一段 copy 到 `<rel>.relayup-preserved` 暂名即记入 `preserved_carried` 并落盘，第二段 rename 就位；包内同名条目让位给旧内容。`old_path/<rel>` 原件的删除**硬排在 `committed` 之后**，所以回滚仍是纯树改名，不需要反向搬运。搬运与 Windows 落地权定型同序（定型在前、保留项创建在后），保留项因此继承那份显式 ACE，不绕过重放。缺失项只记 `preserved missing: <rel>`，不判红也不记进度。字段定义与逐项状态矩阵见 [v4-protocol.md](v4-protocol.md) §3–§4。
- Windows 换入的实体在 `rename` 之前必须先落定访问权：同卷 `MoveFileExW` 保留对象自身的安全描述符、不按新父目录重算继承，而暂存区按部署策略刻意不授予桌面用户，因此物化出的新载体要在换入前把旧安装根 DACL 的 allow/deny 项**整份**按显式身份重放（含来源的继承项，只剥继承标记——写入是整份替换，未重放的项等于被删；真机探针证明纯继承安装根是主流形状，见 docs/win-transaction-file-acl.md §6）（tree 模式靠创建顺序让子项继承，不逐文件改写），读不到来源形状即 fail closed 回滚，绝不把"标准用户起不来"留给重启 API 的 `ERROR_ACCESS_DENIED`。设计与判据见 [win-transaction-file-acl.md](win-transaction-file-acl.md)。
- Windows 换入/回滚后的重启 API 由助手自身令牌的特权（§3.6 acquisition 之后的启用态）与所在会话决定：持 `SeAssignPrimaryToken` 用 `CreateProcessAsUserW`，否则仅在交互会话改用 `CreateProcessWithTokenW`；两者皆不可用即拒绝重启并按 `rollback_pending → rolled_back` 处理，不做静默降级（选择规则见 [win-relaunch-token-privileges.md](win-relaunch-token-privileges.md)）。部署期授权只让特权"存在于令牌"，`SeAssignPrimaryToken`/`SeIncreaseQuota` 由本进程在重启前后临时启用并还原，还原失败同样 fail closed 到 `rolled_back`。

## 4. 健康握手

新应用通过环境继承 endpoint、`update_id` 和 nonce，在真正可用后调用 `report_update_ready(build)` 并等待匹配 ack；明确失败可调用 `report_update_failure(build, reason)`。报告失败时宿主必须在提供服务前退出。客户端单次报告默认最多等 5s；POSIX 端点位于 `/tmp`（root supervisor 用 `/run/relayup`），Windows 使用带 ACL 的 named pipe，均按 `update_id` + nonce 派生。

服务端校验 health protocol 2、nonce、update_id、build、PID 和进程启动标识。以下情况进入回滚：

- 错误 nonce/build/进程身份；
- 显式 failure；
- 子进程提前退出；
- EOF、超时或无效消息。

等待期间每 100ms 轮询一次子进程存活情况：子进程崩溃或在报告前退出时立即回滚，不会等满
`health_timeout`（默认 30s）；若已收到健康报告则按报告判定，不受退出影响。

`health_passed` 在 ready ack 之前落盘，因此 ack 丢失不会导致已验证更新被误回滚。supervisor 重启后使用同一 endpoint，存活子进程可以重连。旧版重启时健康环境被清空，不会误连本次更新端点。

## 5. 更新器自更新交接

自更新仍是 worker 的验签交接子状态机：

```text
SelfCheck → StagingUpdater → WaitAck → ExitOld
                              └超时→ AbortAndApply
```

1. 旧 worker 验签 updater 清单并比较 build；失败则继续用旧 worker。
2. 新 worker 落到 `work_root/relayup-<version>/`，校验大小、SHA-256 和可选产物签名。
3. 旧 worker 传递同一个 `journal-<update_id>.json`、可信 product/install/payload/relaunch 参数、公钥、锁、ack/abort 和 `--no-self-update`，等待 ack 最多 10s。
4. 新 worker 先读 journal 并校验，再写 ack，然后获取 `apply.lock`（ack 非空时最多等 30s）、二次检查 abort、等 `--wait-pid` 退出，最后执行 apply。先 ack 后等锁用于打破「旧 worker 等 ack、新 worker 等锁」的死锁。
5. 旧 worker 等不到 ack 时写 abort 并继续自身安装；新 worker 发现 abort 后退出。

`relayup_boot` 监督 worker、处理超时并在需要时复用 `apply_journal` 兜底。它本身不参与自更新。macOS LaunchDaemon、Linux systemd helper 和 Windows 安装脚本可触发 pending 恢复；用户级安装仍需宿主配置合适的登录/启动触发。

## 6. 全局不变量

1. 同一事务同时只能有一个 apply/supervisor 锁持有者。
2. `apply_and_relaunch()` 成功后主程序必须退出。
3. 现行安装（v3 起）必须验证更新身份、签名清单和实际 payload；journal 中的路径字符串不是权限来源，journal 的保留清单同样只是自述——可搬运条目以可信策略的登记集为上限。
4. 进入 `ready` 前必须完成安装卷物化和哈希复核。
5. 未通过平台签名策略的新程序不得启动。
6. ready 未持久化前，任何失败都必须能回滚；恢复只依据事务实体和已验证状态。
7. 框架不强杀业务进程，无法安全恢复时保持可重试 pending。
8. 所有预期错误通过 `Result<T>` 返回，不跨 API 抛异常。

代码映射：`UpdateManager` 位于 `src/update_manager*.cpp`；事务位于 `src/transaction.cpp`、`src/applier.cpp`；健康握手位于 `src/health_*`；入口位于 `app/relayup_main.cpp` 与 `app/bootstrap_main.cpp`。
