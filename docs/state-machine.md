# relayup 状态机

本文描述三套状态机：

1. 主程序侧 `relayup::UpdateManager` 的逻辑状态；
2. 更新器侧写入 journal 的持久化状态；
3. 更新器自更新交接子状态机。

> 当前实现是同步 API。`UpdateManager` 已用 `UpdateState` + 互斥锁强制状态转换：
> 非法顺序返回 `InvalidState`，`shutdown()` 之后返回 `Cancelled`。
> 状态可以通过 `state()` 查询。

---

## 1. 主程序侧：UpdateManager

### 1.1 状态图

```
                    ┌──────────────┐
                    │     Idle     │
                    └──────┬───────┘
                           │ check()
                           ▼
                    ┌──────────────┐
          ┌─────────│   Checking   │─────────┐
          │         └──────┬───────┘         │
          │ 无新版本        │ 有新版本         │ 网络/验签/清单错误
          ▼                ▼                 ▼
   ┌────────────┐   ┌────────────┐    ┌──────────┐
   │  UpToDate  │   │ Available  │    │  Failed  │
   └────────────┘   └──────┬─────┘    └──────────┘
                           │ download_and_stage()
                           ▼
                    ┌──────────────┐
                    │   Staging    │
                    └──────┬───────┘
                           │ 下载/复制完成
                           ▼
                    ┌──────────────┐
                    │  Verifying   │
                    └──────┬───────┘
               哈希/签名通过 │ 哈希/签名失败
                           ▼
                    ┌──────────────┐
                    │    Staged    │
                    └──────┬───────┘
                           │ apply_and_relaunch()
                           ▼
                    ┌──────────────┐
                    │  HandingOff  │
                    └──────┬───────┘
               spawn 成功   │   spawn 失败
                           ▼
                    ┌──────────────┐
                    │    Exited    │  ← 调用方必须结束进程
                    └──────────────┘
```

`stop_token` 在 `Checking` / `Staging` 中触发时进入 `Cancelled`。
`shutdown()` 可从任何状态进入 `Closed`，之后所有操作返回 `Cancelled`。

### 1.2 状态表

| 状态 | 进入条件 | 允许的动作 | 主要退出 |
|---|---|---|---|
| `Idle` | 构造完成 | `check()` | `Checking` / `Closed` |
| `Checking` | 调用 `check()` | 拉清单、验签、比较版本 | `UpToDate` / `Available` / `Failed` / `Cancelled` |
| `UpToDate` | 远端版本不高于本地 | 可再次 `check()` | `Checking` |
| `Available` | 远端 `version/build` 更新 | `download_and_stage(info)` | `Staging` |
| `Staging` | 创建/清理 `work/stage-<ver>` 并复制产物 | provider 复制/下载 | `Verifying` / `Failed` / `Cancelled` |
| `Verifying` | 产物已落地 | 目录树/文件哈希、大小、产物签名 | `Staged` / `Failed` |
| `Staged` | journal 已写入、payload 就绪 | `apply_and_relaunch(staged)` | `HandingOff` |
| `HandingOff` | 已启动更新器 | 只等待 `spawn` 结果 | `Exited` / `Failed` |
| `Exited` | 更新器进程已拉起 | **无**；主程序必须退出 | 进程结束 |
| `Failed` | 任意步骤返回 `Error` | 读取 `error.stage`，重试或提示 | 可重新 `check()` |
| `Cancelled` | `stop_token` 或 `shutdown()` | 清理半成品（可选） | `Closed` |
| `Closed` | 调用 `shutdown()` | 无 | 终态 |

### 1.3 转换守卫

- `check()`：
  - `Checking` 内完成“拉清单 + 对清单原始字节验签 + 版本比较 + 防降级 + 渠道/灰度”。
  - 清单签名失败直接 `Failed(SignatureInvalid)`，不会进入 `Available`。
  - 远端版本不高于本地时 `UpToDate`，不自动下载。
  - 防降级：`work_root/update-state.json`（可由 `UpdateOptions::state_file` 覆盖）记录已见最高 build；
    清单 build 比当前新、却低于“已见最高 build”时返回 `Failed(DowngradeRejected)`。
    状态文件损坏时 fail closed；状态丢失时用当前 build 建立基线。
  - 渠道：`UpdateOptions::channel` 非空且清单声明了不同 `channel` 时，结果按 `UpToDate` 返回。
  - 灰度：`rollout < 100` 时按 `sha256(device_id|version|build)` 分桶；未命中返回 `UpToDate`。
    未显式配置 `device_id` 时会生成并持久化到 `work_root/device-id`。
  - 跳过版本：`skip(build)` 持久化 `skipped_build`；同一 build 返回 `UpToDate`，更高 build 不受影响。
  - 平台过滤：`minimum_os` / `architectures` 不满足当前平台时返回 `UpToDate`，
    原因写入 `CheckResult::unavailable_reason`。渠道/灰度/跳过同样会填这个字段。
  - 自动检查：`AutoCheckScheduler` 在后台线程按 `interval ± jitter` 调用 `check()`；
    它不改变状态机，仍受同一 `UpdateManager` 的 `InvalidState` 约束。
- `download_and_stage()`：
  - 只接受 `Available` 对应的 `UpdateInfo`；重复调用会先删除旧的 `stage-<ver>`。
  - `Failed` 之后必须先重新 `check()` 才能再次下载。
  - 产物签名（如果提供）在复制前校验；目录树/文件哈希在复制后校验。
  - 增量：`artifact.deltas`（或单个 `artifact.delta`）中 `base_build` 等于本次 `check()` 的当前 build
    且安装目录存在时，复制旧目录 → 逐文件下载校验 → 执行 `deletes` → 重算目录树哈希；
    没有匹配基线时回退全量 `artifact.url`。`files` 条目可以是完整文件，也可以是 RLDP1 二进制补丁：
    补丁要求旧文件哈希等于 `base_sha256`，应用后结果匹配 `result_sha256`/`result_size`。
  - 任一校验失败进入 `Failed(HashMismatch/SignatureInvalid)`，不会生成 `Staged`。
  - 取消时可能留下 `stage-<ver>`，由下一次调用清理。
- `apply_and_relaunch()`：
  - 要求 `Staged`、journal 存在、更新器二进制存在。
  - 安装目录存在但不可写时提前拒绝：沙盒进程返回 `Unsupported`，非提权进程返回 `PermissionDenied`；
    系统级安装需要宿主提供提权/特权助手。
  - 成功返回 `ApplyReceipt` 即进入 `Exited`；**不得**再调用 `check/download`，应立刻 `std::exit(0)`。
  - 启动失败进入 `Failed`，此时主程序仍在运行，可提示用户或重试。
- `shutdown()`：
  - 幂等；置 `shutting_down_`，之后新调用返回 `Cancelled`。
  - 接入后台线程后，顺序必须是：停止接收新任务 → `request_stop()` → `join()` → 释放资源 → 置 `Closed`。

### 1.4 错误阶段映射

所有错误都带 `stage`，便于日志和 UI 定位：

| `stage` | 来源 | 典型错误 |
|---|---|---|
| `check` | 拉清单、清单验签、版本比较、防降级、渠道/灰度、平台过滤 | `Network`、`HttpStatus`、`SignatureInvalid`、`InvalidManifest`、`DowngradeRejected` |
| `download` | 创建 staging、启动复制/下载 | `PermissionDenied`、`DiskFull`、`Network` |
| `stage` | 产物复制、哈希、大小、产物签名 | `HashMismatch`、`SignatureInvalid`、`InvalidManifest` |
| `delta` | 复制旧目录、下载增量文件、应用二进制补丁、删除、目标树哈希 | `HashMismatch`、`InvalidPatch`、`InvalidManifest`、`PermissionDenied` |
| `apply` | journal/更新器检查、权限/沙盒边界、`spawn` | `NotFound`、`PermissionDenied`、`Unsupported`、`Internal` |
| `helper` | `--xpc-helper` 的安装根/启动路径边界校验 | `InvalidJournal` |
| `platform-signature` | macOS codesign / Windows WinVerifyTrust；Linux 开启策略时直接拒绝 | `SignatureInvalid`、`NotFound` |
| `platform-notarization` | macOS `spctl --assess` | `SignatureInvalid` |
| `journal-signature` | journal 清单绑定验签与字段核对 | `InvalidJournal`、`SignatureInvalid` |
| `journal` | 读写/解析 journal | `InvalidJournal`、`PermissionDenied` |

### 1.5 取消与关闭

- `check/download_and_stage` 接受 `std::stop_token`；provider 必须分块检查。
- `apply_and_relaunch` **不可取消**：一旦更新器被拉起，所有权转移给更新器。
- `shutdown()` 之后不允许再触发回调；接入异步回调时用代次号/`weak_ptr` 防止访问已销毁对象。

---

## 2. 更新器侧：journal 持久化状态

journal 是主程序写给更新器的交接文件，更新器在关键节点回写 `state`。
它跨进程、跨重启存在，因此与 `UpdateManager` 的逻辑状态分开。

进入状态机之前，更新器会先做 **journal 签名绑定**校验：

- 主程序配置 `UpdateOptions::manifest_public_key` 或 `manifest_public_keys` 时，把 `check()` 验签通过的清单原始字节
  （`manifest_raw`）、签名（`manifest_signature`）与实际命中的密钥 id（`manifest_key_id`）写入 journal。
- 更新器用受信命令行 `--public-key`（可重复，支持 `id=base64` / `!id=base64`）重新验签：
  `manifest_key_id` 非空时只接受该 id，否则依次尝试全部未吊销密钥；随后核对 `to_version` / `to_build` /
  产物哈希（归档看 `archive_sha256`，否则看 `artifact_sha256`）。
- 旧 journal 没有绑定字段时保持兼容；有绑定但缺公钥、验签失败或字段不一致时拒绝执行。
- 该绑定只覆盖清单可证明的字段；`install_root` / `relaunch_exe` 仍由 `--install-root` 白名单约束。

### 2.1 状态图

```
[*] ──主程序写 journal──► prepared
                              │ 更新器拿锁、等主程序退出
                              ▼
                          applying
                     ┌────────┴────────┐
          备份/替换成功│                 │ 备份/替换失败
                     ▼                 ▼
                  applied          rolled_back
              ┌──────┴──────┐
     健康检查通过│             │健康检查失败/重启失败
              ▼             ▼
          committed      rolled_back
                              │
                              │ 回滚时新目录/新文件被占用或删除失败
                              ▼
                       rollback_blocked
```

### 2.2 状态表

| state | 含义 | 写入时机 | 再次进入 `apply_journal` 时的处理 |
|---|---|---|---|
| `prepared` | journal 已写，更新器尚未开始替换 | 主程序 `download_and_stage()` 末尾 | 常规流程：校验 payload → 备份 → 替换（目录 rename / 单文件覆盖） |
| `applying` | 已拿锁，可能已备份旧目录/旧文件 | 替换前（含最终 backup 路径） | 按目录或单文件恢复矩阵处理：backup 已存在且目标已是新内容 → 补做启动/健康检查；backup 存在但目标仍是旧内容 → 继续替换；backup 不存在 → 视为尚未开始，走常规流程 |
| `applied` | 新目录/新文件已就位，尚未确认健康 | 替换后、重启前 | 删除可能残留的健康文件，重新启动并等健康检查；失败自动回滚 |
| `committed` | 新程序健康检查通过 | 健康标记出现后 | **幂等**：不碰安装目标，只按 `keep_backups` 清理旧备份 |
| `rolled_back` | 旧目录/旧文件已恢复，旧程序已重启 | 回滚完成后 | 可作为新的更新起点重新尝试 |
| `rollback_blocked` | 回滚时新目录/新文件被占用或删除失败 | 回滚失败时 | **需要人工处理**，不要自动重试 |

### 2.3 当前实现的边界

- 更新器每次启动都会读取 journal；`applying/applied` 自动执行上面的恢复矩阵，`committed` 幂等返回。
- 崩溃恢复会把 `journal.backup_root` 作为唯一可信的备份路径：常规流程在备份目录重名时会把最终路径写回 journal。
- 恢复时先删除可能残留的 `health_file`，避免把旧版本写的健康标记误当成新版本成功。
- `rollback_blocked` 只记录状态，不提供自动解锁；需要用户退出占用进程后手工恢复。
- 提交后按 `ApplyOptions::keep_backups` 清理备份（默认 1；`<0` 全留；`0` 全删），按修改时间保留最近 N 份。
- 恢复路径同样受 `ApplyOptions::expected_install_root` 约束，不匹配直接拒绝。
- 平台签名：journal 记录 `require_platform_signature` / `require_notarization`，或由 `--require-platform-signature`
  / `--require-notarization` 强制开启。校验点在 `applied` 阶段：新目录/新文件已就位、重启之前；
  失败会恢复 backup、写入 `rolled_back`，不会启动未签名程序。Linux 没有平台签名实现，
  开启后按 `SignatureInvalid` 处理。
- journal 签名绑定：`manifest_raw` / `manifest_signature` / `manifest_key_id` 在进入状态机前验签；更新器即使被诱导执行
  被篡改的 journal，也无法把版本/build/产物哈希改成未签名清单之外的值。密钥轮换流程见
  [key-rotation.md](key-rotation.md)。
- 单文件模式（`journal.install_mode=file`）：`backup_root` 指向旧文件备份；替换使用目标目录内的
  临时文件 + `rename`，因此可跨文件系统；`applying` 恢复时按目标文件哈希判断继续覆盖还是补做健康检查。

---

## 3. 更新器自更新交接子状态机

### 3.1 状态图

```
[*] ──更新器启动──► SelfCheck
                         │
       无新版本/检查失败  │  有新版本
                         ▼
                     StagingUpdater
                         │
              落盘/验签失败│  成功
                         ▼
                     WaitAck
                    ┌────┴────┐
            收到 ack│         │超时
                    ▼         ▼
                ExitOld   AbortAndApply
                    │         │
                    │         └──► Applying（旧更新器继续）
                    ▼
              [*]（新更新器接手 → Applying）
```

### 3.2 关键文件与规则

| 文件/机制 | 作用 |
|---|---|
| `work/relayup-<ver>/relayup-<ver>` | 已校验的新更新器副本，位于安装目录之外 |
| `work/self-update-<id>.ack` | 新更新器成功启动的证明 |
| `work/self-update-<id>.abort` | 旧更新器放弃交接的通知 |
| `work/apply.lock` | 单实例锁；旧更新器持有到退出 |
| `--no-self-update` | 新更新器不再自更新，防止 A→B→C 递归 |

### 3.3 交接时序

1. 旧更新器读 journal、拿锁、等主程序退出。
2. 检查更新器清单：**先对原始字节做 Ed25519 验签**（`--public-key` 缺失或验签失败则跳过自更新），再比较 `build`。
3. 新更新器落到 `work/relayup-<ver>/`，校验 size、SHA-256、产物签名。
4. 旧更新器启动新更新器，参数带同一个 journal、`--wait-pid`、`--lock`、`--install-root`、`--ack`、`--abort`、`--no-self-update`。
5. 新更新器启动顺序：读 journal → 查 abort → 写 ack → 等锁（30s）→ 再查 abort → 等旧进程退出 → apply。
6. 旧更新器收到 ack → 退出并释放锁；新更新器接手。
7. 旧更新器等不到 ack → 写 abort → 继续用旧逻辑更新；新更新器拿不到锁或看到 abort 后退出。

### 3.4 失败矩阵

| 场景 | 结果 |
|---|---|
| 新更新器清单验签失败 | 旧更新器继续，不交接 |
| 新更新器哈希/大小错误 | 旧更新器继续，不交接 |
| 新更新器启动失败 | 等不到 ack → 写 abort → 旧更新器继续 |
| 新更新器读 journal 失败 | 不写 ack → 旧更新器超时继续 |
| 旧更新器 ack 后崩溃 | 新更新器等锁超时退出，更新未执行（需要 bootstrapper 兜底） |
| 新更新器拿锁后崩溃 | 主程序仍为旧版；下次启动重新检查 |
| 两个更新器同时启动 | 目录锁原子创建，只有一个成功 |

---

## 4. 不变量

1. 同一时刻只有一个进程持有 `apply.lock`。
2. `apply_and_relaunch()` 成功后，主程序不得再调用 `UpdateManager` 的任何更新方法，必须退出。
3. journal 必须在启动更新器之前落盘；更新器必须重新校验 payload，不信任 journal 里的路径之外的内容。
4. 任何预期错误都通过 `Result<T>` 返回，不跨 API 抛异常。
5. `shutdown()` 幂等，析构兜底调用。
6. 目录模式要求 `staging_root` 与 `install_root` 在同一文件系统，否则 `rename` 失败；
   单文件模式会先复制到目标目录再 `rename`，可以跨文件系统。
7. 更新器自身不得位于 `install_root` 内。
8. 替换失败必须能恢复 backup；健康检查失败必须回滚并重启旧版。
9. 开启平台签名策略时，未通过校验的新程序不得被启动；签名失败按回滚处理。
10. journal 带清单绑定时，未提供受信公钥或验签失败不得进入替换流程。

---

## 5. 代码映射

| 文档状态 | 代码位置 |
|---|---|
| `Idle/Checking/UpToDate/Available` | `relayup::UpdateManager::check()` |
| `Staging/Verifying/Staged` | `relayup::UpdateManager::download_and_stage()`、`FileSystemProvider` / `HttpProvider::stage_artifact()` |
| `HandingOff/Exited` | `relayup::UpdateManager::apply_and_relaunch()` |
| 状态查询 | `relayup::UpdateManager::state()`、`to_string(UpdateState)` |
| `Closed` | `relayup::UpdateManager::shutdown()` |
| `prepared/applying/applied/committed/rolled_back/rollback_blocked` | `relayup::apply_journal()`、`relayup::Journal::state` |
| 自更新 `SelfCheck/StagingUpdater/WaitAck` | `relayup::SelfUpdater::check/stage/handoff()` |
| 更新器入口状态顺序 | `app/relayup_main.cpp` |

---

## 6. 后续可增强

- 增加状态变化回调/事件，便于 UI 展示 `Checking/Staging/HandingOff`。
- 把 `rollback_blocked` 的恢复流程做成独立工具/命令。
- 给 journal 增加签名，进一步缩小本地篡改面。
- 备份清理支持按时间窗口/容量配额，而不只是份数。
