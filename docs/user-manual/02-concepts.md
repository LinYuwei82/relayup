# 2. 核心概念：清单、feed、journal 与更新时序

> 英文译稿：[docs/en/02-concepts.md](../en/02-concepts.md)。本文是权威版本，两者冲突时以本文为准。

## 2.1 四个角色

| 角色 | 职责 | 约束 |
| --- | --- | --- |
| 主程序 + `UpdateManager` | 拉清单、验签、下载、校验、写 journal、启动更新器 | 不碰安装目录里正在运行的文件 |
| 更新器 `relayup_app` | 等主程序退出、复核清单、备份、替换、健康检查、回滚、重启 | 独立可执行文件，放在安装目录之外 |
| 清单与产物 | 版本、build、URL、size、SHA-256、签名 | 公钥编译/配置进程序，不从清单动态获取 |
| 工作目录 `work/` | 暂存产物、journal、锁、备份事务 | 与安装目录可位于不同文件系统 |

## 2.2 更新时序

```text
主程序                                 更新器 / boot
  check()
  download_and_stage()
  写 journal-<update_id>.json
  apply_and_relaunch() ── spawn ───────► 复核 update_id 与签名清单
  exit(0)                               等主程序 PID 退出
                                        payload 物化到安装卷 new 并重算哈希
                                        install → old；new → install（同卷 rename）
                                        启动新程序并记录 PID/启动标识
                                        等认证 IPC ready / failure
                                        ready → health_passed → committed
                                        失败 → rollback_pending → 恢复 old → rolled_back
```

两个关键点：

1. `apply_and_relaunch()` 成功只表示更新器已经拉起，不代表安装完成。调用方必须立刻结束进程。
2. 新应用必须在主循环/界面真正可用后调用 `report_update_ready(build)`；失败时调用
   `report_update_failure(build, reason)` 并在提供服务前退出。否则更新器会按超时处理并回滚。

## 2.3 feed 的两种形态

### 单文件产物（本手册已验证）

```text
feed/
  manifest.json         # v3 统一信封（seal 产物）
  MyApp                 # artifact.url 指向的文件
```

清单中 `artifact.archive` 为 `false`，`install_root` 是一个目录，`relaunch_exe` 是目录内的相对路径。
macOS 上常见的 `.app` 内部可执行文件也属于这种形态。

### 目录产物（示例未覆盖）

```text
feed/
  manifest.json         # v3 统一信封（seal 产物）
  payload/              # 整个目录会成为 install_root
```

清单中 `artifact.url` 指向 `payload`。`artifact.sha256` 的含义随产物形态变化：目录产物是
**目录树哈希**，单文件产物是文件哈希，压缩包是压缩包本身的哈希。使用压缩包时还要设置
`artifact.archive=true`，并加入精确的 `expanded_size`；缺少字段或解包后总字节不一致都会被拒绝。
归档参与增量时另需 `artifact.tree_sha256`，用于复核解包/打补丁后的目标目录树。

## 2.4 清单字段

v3 清单是**自包含 JSON 信封**：`{"relayup":1,"payload_b64":...,"signature_b64":...,"key_id":...}`。
`signature_b64` 覆盖 `payload_b64` 解码后的原始字节；`key_id` 可选，声明后验签只接受同 id 的
可信公钥（用 `seal --key-id` 写入）。payload 根上不允许出现 `signature` / `signature_url` /
`key_id` 字段。下表描述 **payload** 内的字段：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `version` | 是 | 面向用户的版本号，如 `1.1.0` |
| `build` | 是 | 单调递增的整数，用于比较新旧和增量基线 |
| `channel` | 否 | 渠道名，如 `stable` |
| `rollout` | 否 | 灰度比例 0–100；客户端按 device_id、version、build 计算 sha256 稳定分桶过滤，100 表示全量 |
| `minimum_os` | 否 | 最低系统版本 |
| `architectures` | 否 | 允许的架构列表，如 `["arm64", "x86_64"]` |
| `release_notes` | 否 | 展示给用户的更新说明 |
| `release_notes_url` | 否 | 完整说明链接 |
| `artifact.url` | 条件 | 产物相对路径或 URL；纯增量清单可省略，表示没有全量回退 |
| `artifact.size` | 否 | 产物字节数；0 表示不单独校验大小（哈希仍必校验） |
| `artifact.sha256` | 是 | 文件哈希或目录树哈希 |
| `artifact.signature` | 否 | 产物字节上的独立 Ed25519 签名（与清单信封签名是两个不同签名域） |
| `artifact.archive` | 否 | 是否为压缩包；为真时必须提供 `expanded_size` |
| `artifact.expanded_size` | 条件 | 解包后普通文件总字节 |
| `artifact.mirrors` | 否 | 备用下载地址 |
| `artifact.deltas` | 否 | 增量补丁列表，见第 8 章 |

清单的 `sha256` 与 `size` 会被客户端重新计算并比对，不能只依赖签名。

## 2.5 journal 与工作目录

一次暂存会在 `work/` 下生成：

```text
work/
  journal-<update_id>.json    # 主程序与更新器的交接文件
  stage-1.1.0/                # 暂存后的产物
  apply.lock                  # 更新器单实例锁（更新时）
  update-state.json           # 防降级/跳过版本的持久化状态
  applied-build.json          # 最近一次成功提交的 product/build/version/update_id
  device-id                   # 未显式配置时自动生成的灰度分桶标识
  supervisor.lock             # 使用 relayup_boot 时的监督锁
```

`update_id` 绑定 product、清单原始字节和签名。更新器不会把 journal 里的本地路径当作权限来源，
而是重新校验清单、产物和安装根策略。

事务 journal 的 state 字符串完整序列为：

```text
prepared → materializing → ready → applying → applied
         → health_wait → health_passed → committed

applied/health_wait 失败 → rollback_pending → rolled_back
```

成功路径为 `prepared → materializing → ready → applying → applied → health_wait → health_passed → committed`；
失败进入 `rollback_pending → rolled_back`。失败时旧版本保留在事务目录中，更新器不会强杀业务进程；
需要登录、服务启动或 `relayup_boot --recover-pending` 等后续触发来继续恢复。
`relayup_boot --recover-pending` 已由 `ci.yml` 三平台 E2E 覆盖；登录、服务启动等自动触发尚未验证
（见[手册首页状态表](README.md)）。

## 2.6 安全边界

- 清单为统一信封，信封内 Ed25519 签名覆盖 payload 原始字节，公钥必须来自可信配置或编译进程序。
- journal 不能被用来扩大权限：安装根、启动路径和公钥都来自可信的 `ApplyPolicy` 或 helper 配置。
- 普通用户模式不承诺抵御同权限本地攻击者；macOS/Windows 的系统级安装应使用特权 helper，
  Linux 只承诺用户级安装（系统级不在承诺范围）。
- payload 在安装卷内物化并重新计算哈希，换入/回滚都使用同卷 rename。

更完整的威胁模型见仓库中文权威稿 [README.zh-CN.md](../../README.zh-CN.md) 第 7 节（英文
[README.md](../../README.md) 的第 6 节是其精简稿，覆盖较浅）。
