# relayup v4 保留清单协议与破坏性升级说明

v4 把"安装根内哪些路径是宿主数据、换入后必须仍是旧内容"变成事务的一等概念
（`preserved_paths`），并随之把 journal 与 helper 协议升版。对应版本为
**journal schema 4、helper protocol 3→4、health protocol 2（不变）、C ABI 5（不变，仅尾部追加字段）、
RLDP2（不变）、统一信封（不变）**。本批落在 **v0.5.0 里程碑**，版本号与发行说明已随发布链落地
（`CMakeLists.txt` 的 `project()` 版本 0.5.0、[release-notes/v0.5.0.md](release-notes/v0.5.0.md)）。

## 1. 破坏性变更与升级顺序

v4 **不读取 v3 journal，也不读取 v3 helper 请求**。旧数据会得到 `Unsupported` 或
`InvalidJournal`，不会静默回退，也不做兼容层。

- journal：`schema != 4` 一律拒绝（错误串点明"仅支持 journal schema 4"）。
- helper：`relayup != 4` 的请求/响应一律拒绝。
- 部署顺序与历次相同：先让在途事务进入 `committed` / `rolled_back` 终态，再成套替换宿主、
  `relayup_app`、`relayup_boot`、`relayup_helper` 与发布工具链。**updater 与 helper 必须同版本
  部署，不得混部**；在途的 schema 3 交接件在 0.5.0 下一律被拒，需要在 0.5.0 下重新 stage。

其余面（信封、清单 payload、health IPC、RLDP2、`update_id` 推导域串）与 v3 完全一致，
不需要重新发布既有清单：`update_id` 只吃 product、清单原始字节与签名，不吃 journal 结构。

## 2. `preserved_paths` 的语义边界

宿主声明"安装根内这些相对路径是数据，更新换入后必须仍是换入前的那份"。三条边界：

1. **只覆盖 tree 模式的整根改名换入**。`install_mode == "file"` 逐文件覆盖，没有"换入后仍是
   旧内容"的落点：带清单即在 staging（`inspect_staged_payload`）与 journal 双层判红，
   而不是静默忽略——静默会让宿主以为保住了。
2. **journal 记申请集，policy 授权**。`ApplyPolicy.preserved_paths`（服务模式由
   `HelperConfig` 经 `helper_policy` 归一后提供）是上限；journal 里的 `preserved_paths` 只是
   事务的自述与重入进度，不是授权面。越权条目在 `open_transaction` 判红，且在**任何挪动之前**
   ——包括接手事务目录里已落盘的旧 journal 时，按当前策略再核一遍。这与 `relaunch_args`
   一脉相承：执行路径与授权从不进 journal。
3. **条目必须是安装根内的安全相对路径规范形**。绝对、盘符/UNC、`..`、`.`、非规范形
   （含尾部分隔符）都拒；条目所在的父链带符号链接/reparse point 也拒（否则搬运穿链接）。
   **形状判定不依赖平台原生的 path 视角**：Windows 的 `is_absolute()` 把无盘符的 `/example`
   判成"相对当前盘"而非绝对，POSIX 的原生判定又看不出 `C:\x` 与 `\\server\x` 是绝对路径——
   两侧各漏一半，漏下来的差异会让同一申请在不同平台上得到不同的成败与不同的 journal 字节。
   所以绝对形先在字节层拒掉（前导 `/` 或 `\`、`X:` 盘符前缀），再叠加原生检查。
   单字母加冒号（`x:`）在 POSIX 本是合法文件名，这里按盘符一并拒，换的是跨平台同结论。
   错误消息只报下标不回显原文：条目是宿主可控串，含换行会污染 `relayup.log`。

## 3. journal schema 4

相对 schema 3 的唯一变化：新增两个数组字段，**缺省即不写键**。因此空清单的 journal 与
schema 3 时代除 `schema` 位以外逐字节一致（回归护栏由单测锁定）。

| 字段 | 类型 | 语义 |
|---|---|---|
| `preserved_paths` | 字符串数组 | 本次事务申请跨换入保留的相对路径（安装根内）。按字节字典序排序去重后落盘，保证同一申请两次序列化字节相同。 |
| `preserved_carried` | 字符串数组 | 已完成第一段复制的子集，即重入进度。必须是 `preserved_paths` 的子集。 |

写入侧严格、解析侧宽容：

- `write_journal` 拒绝任何未归一的数组（内存里写乱序或重复即不落盘），避免同一申请写出两种字节形。
- `parse_journal` 把线上乱序/重复在入库前归一，重序列化仍是规范形。
- 非数组、数组内含非字符串项、`preserved_carried` 越出申请集，都判 `InvalidJournal`。

## 4. 搬运时机与两段式

tree 模式下，保留项只能在"旧安装根已挪成 `old/`、新树尚未成为安装根"这个窗口里搬运
（`swap_transaction` 的 tree 分支）。每项两段，使崩溃点可判位：

```text
第一段 copy  ：old/<rel> -> new/<rel>.relayup-preserved，成功即追加进 preserved_carried 并落盘
第二段 rename：把 .relayup-preserved 就位为 new/<rel>（先摘掉同名项，包内同名条目按保留语义让位）
```

恢复（`apply_journal` 重入）按 `preserved_carried` 逐项判段，幂等补齐：

| 进度 | 现场 | 再入行为 |
|---|---|---|
| 未 carried | `old/<rel>` 在 | 从头搬（copy → rename） |
| 未 carried | `old/<rel>` 缺 | 记一行 `preserved missing: <rel>`，**不判红**（宿主首装或该数据尚未生成），也不记 carried |
| 已 carried | 暂名在 | 跳过第一段，只补第二段 rename |
| 已 carried | 就位项在、暂名已清 | 视为已完成，跳过 |
| 已 carried | 暂名与就位项都不在 | 进度不可信：记 `preserved re-carry: <rel>` 并从 `old/` 重搬；`old/` 原件也丢了才判红（否则装上的是包内容，等于把没保住伪装成保住） |

**`old_path/<rel>` 的删除硬排在 journal 进入 `committed` 之后**（`commit_transaction` 内的
`drop_preserved_sources`）。未提交前 old 侧原件绝不删——回滚就是把 `old/` 整体改回安装根，
原件必须原样在位，所以**回滚不需要逆向搬运**。`keep_backups > 0` 时备份树整体保留，但被
"保留"的那几项仍会从 `old/` 摘除，否则同一数据在备份里再存一份且永不回收；摘除失败只记
一行 `preserved source remove failed: <rel> sys=… reason=…`，不改变事务成败。

故障注入点：`preserve-copy`（第一段之后、第二段之前）与 `commit`（committed 落盘之后、
原件摘除之前）。

## 5. helper protocol 4

- 请求/响应的 `relayup` 版本字段为 4；请求内嵌 journal 必须是 schema 4。
- `HelperConfig` 新增 `preserved_paths`（服务模式保留清单上限）。它进策略即进授权面：
  `helper_policy` 归一后交给 `ApplyPolicy`，journal 只能申请其子集。
- 配置 JSON 始终写出该键（数组，与 `relaunch_args` 同风格），便于部署侧核对形状。
- **上限的写入方是部署配置，安装脚本已接通参数**：`install-helper.ps1 -Preserve`、
  `install-helper.sh --preserve`、`install-helper.sh`（macOS，`--preserve` 进 LaunchDaemon 参数）
  把它写进 `helper.json` 的 `preserved_paths` / 助手指命令行，`install-helper.ps1` 同时把同一份
  清单转发给 `relayup_boot --recover-pending` 计划任务——**boot 与 helper 的上限必须一致**，
  否则重启后的恢复会把 helper 已授权的 journal 判成越权。Windows 侧的读配置同样严判：
  `preserved_paths` 若退化成标量或含非字符串项，`helper --check` 当场红，不会静默丢成空上限。
  已装好的部署要改上限，仍按受保护配置手工编辑并重启 helper。
- 客户端与 helper 必须成套升级：旧 helper 直接拒绝新请求，新 helper 拒绝旧请求。

## 6. 与 Windows 落地权的关系

`preserved_*` 项写进 `new_path` 的时机在 `stage_landed_acl` **之后**（同一次 swap 内，定型在
换入前，搬运在定型之后）。这不是巧合而是不变量：同卷 rename 保留载体自身的安全描述符，
所以显式 ACE 必须在换入前落到 `new_path` 根上；保留项作为 `new_path` 之后创建的子项，创建时
即继承那份显式项，不需要也不得绕过 E 方案的重放单独定型。详见
[win-transaction-file-acl.md](win-transaction-file-acl.md)。

## 7. C ABI

`RELAYUP_ABI_VERSION` 仍为 **5**：`relayup_options` 按 `struct_size` 门控尾部追加
`preserved_paths`（`const char *const *`）与 `preserved_len`（`size_t`）。旧调用方
`struct_size` 截止到 `allow_untrusted_platform_signature` 仍然兼容，缺失字段按空清单处理，
即现有行为不变。

## 8. 跨语言实现要点

- 参考实现：`src/journal.cpp`（字段与校验）、`src/transaction.cpp`（授权子集）、
  `src/transaction_apply.cpp`（搬运与摘除）。
- 字节级期望值见 `tests/vectors/protocol_vectors.json`：helper/journal 部分随 schema 4 重生成
  （`relayup: 4`、`schema: 4`），并新增一个携带 `preserved_paths` / `preserved_carried` 的请求向量，
  锁定紧凑模式下"数组每项一行"的线上形状；health 向量不变。
- 归一化（剔除空串、字节字典序排序、去重）是协议的一部分，不是实现细节：两侧必须对同一申请
  产生同一份 journal 字节。
