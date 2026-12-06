# relayup v2 协议与破坏性升级说明

> **本文已被取代（0.4.0 起）。** 现行协议见 [v4-protocol.md](v4-protocol.md)（0.5.0 起，
> 台阶记录见 [v3-protocol.md](v3-protocol.md)）。
> v2 清单（内嵌 `signature` / `signature_url`）、journal schema 2 与 helper protocol 2
> 在 v3 中一律 fail closed，不再被读取。保留本文仅作历史设计记录。
> §8 的路径编码约定是跨台阶仍然有效的仓库级口径，0.5.0 起按「无 ACP 例外」更新。

v2 将安装授权、事务恢复、健康握手、归档资源限制和二进制补丁作为一个不可分割的协议升级。对应版本为：**journal schema 2、helper protocol 2、health protocol 2、C ABI 5、RLDP2（v2 适用至 0.3.9）**。

## 1. 破坏性变更与升级顺序

v2 **不读取或静默回退到 v1 journal、v1 helper 请求或 RLDP1 补丁**。旧数据会得到 `Unsupported`、协议版本或格式错误，不会按旧语义继续执行。旧健康文件不再是提交依据，`health_file` 配置字段也已删除。

部署时必须成套升级宿主、`relayup_app`、`relayup_boot` 与平台 `relayup_helper`：

1. 先让旧事务进入 `committed` 或 `rolled_back` 终态，不要在旧事务中途替换更新组件。
2. 同时部署 v2 组件；保留旧事务目录仅作诊断，不把旧 journal 交给 v2。
3. 宿主改用 v2 `UpdateOptions` / C ABI，并在应用真正可用后接入 ready 报告。
4. 特权安装重新运行 v2 helper 安装命令，写入包含 `product`、`relaunch_exe`、公钥和资源上限的可信配置。
5. 发布端将归档清单补上 `expanded_size`，并用 `relayup_delta` 重新生成 RLDP2 补丁。

C++ `UpdateOptions` 保留主程序门面职责；直接应用、更新器与 bootstrap 使用统一的 `ApplyPolicy`。特权 helper 只从 root/Administrator 所有的 `HelperConfig` 构造策略，不接受请求中的执行路径作为授权。

## 2. 更新身份与 journal

`update_id` 按以下带长度和域分隔的输入计算 SHA-256：

```text
SHA256(domain || len(product) || product ||
       len(manifest_raw) || manifest_raw ||
       len(manifest_signature) || manifest_signature)
```

长度是 64 位大端整数。`update_id` 同时用于事务目录、健康 IPC 端点和防重放身份。

主程序写出的交接 journal 位于：

```text
<work_root>/journal-<update_id>.json
```

schema 2 保存更新身份、签名清单及 key id、from/to 版本与 build、产物摘要（`artifact_sha256` / `artifact_size`、`archive_sha256` / `archive_size` / `archive_expanded_size`）、`install_mode`（`tree` / `file`）与 `payload_file`、事务状态、`revision`、健康 nonce/`health_passed`、子进程身份、恢复计数，以及 `platform_signature_mode/status/code/reason` 审计字段。它不保存 `install_root`、staging/backup/relaunch 路径或启动参数；这些均来自可信 `ApplyPolicy` / `HelperConfig`，或按 `update_id` 派生。

事务 journal 位于事务目录内。事务目录默认放在与安装根**同卷**的 `work_root` 下（那里是更新器/helper 已可写的工作区）；未设 `work_root` 或与之不同卷时回退到安装根旁：

```text
.relayup-<safe-product>-<update_id>/
  new/
  old/
  rejected/
  journal/journal.json
```

`<safe-product>` 会把非字母数字/`-`/`_` 字符替换为 `-`，截断到 48 字节并追加 `-<sha256(product) 前 8 位>`。交接 journal 与事务 journal 互为镜像，恢复时使用 `revision` 较新的实体；进入未终态事务会递增 `revision` 与 `recovery_count`。payload 可以先位于任意工作卷；进入 `ready` 前会流式物化到安装卷的 `new` 并重新计算哈希，之后的换入、备份和回滚均只在同卷 rename。

`work_root/applied-build.json` 记录最近一次**成功提交**的 product/build/version/update_id。更新器与 helper 在处理 `prepared` journal 前读取它，目标 build 更低时返回 `DowngradeRejected`；文件损坏或属于其他产品时 fail closed。它只记录已提交安装，不会因为“仅检查到更高版本”而阻止当前 build 的更新。

## 3. 可信 ApplyPolicy

`ApplyPolicy` 包含：

- `product`、`install_root`、`work_root`、可选 `staging_root` / `payload_path`；
- 可选 `transaction_root`，但必须与安装根同卷（换入/回滚依赖同卷 rename）；
- `relaunch_exe`（安装根内安全相对路径）、`relaunch_args`；
- 清单公钥、平台签名/签名身份策略（含签名降级开关），以及 macOS 可选的公证 CDHash 记录路径；
- 备份保留、健康超时、最大 payload 字节数和文件数；
- 特权模式所需的降权 uid/gid 或 Windows token、helper 边界校验开关与 Windows 服务账户 SID。

安装根不能是文件系统根，安装根**父目录**必须可写。策略校验拒绝越界路径、符号链接/reparse point；helper 还校验配置和相关目录的所有者与权限。普通用户模式不承诺抵御同权限本地攻击者；需要该威胁模型时必须使用特权 helper。

## 4. 事务状态与健康握手

持久化状态为：

```text
prepared → materializing → ready → applying → applied
         → health_wait → health_passed → committed
```

失败进入可重试的 `rollback_pending`，旧版恢复后进入 `rolled_back`。回滚先把当前新安装改名为 `rejected`，再把 `old` rename 回安装位置；第二步失败时旧版仍完整保留，下一次恢复可以继续。框架不强杀业务应用。

新进程在 UI/主循环真正可用后调用：

```cpp
#include "relayup/health.h"

auto ready = relayup::report_update_ready(APP_BUILD);
if (!ready) {
    // 在对外提供服务前退出；由 supervisor 回滚。
    return 1;
}
```

明确知道初始化失败时可调用 `report_update_failure(build, reason)`，随后同样退出。Rust 用户通过 relayup-rs 调用同一语义的 ready/failure 接口。没有更新交接环境时，普通启动不需要报告。客户端单次报告默认最多等 5s，服务端整体健康窗口由 `health_timeout`（默认 30s）控制。

updater/boot 通过继承环境传递 IPC endpoint、`update_id` 和随机 nonce，不把 nonce 放到命令行。POSIX 使用私有 Unix domain socket（路径按 `update_id` + nonce 派生，root supervisor 落在 `/run/relayup`），Windows 使用带 ACL 的 named pipe。服务端校验 protocol、nonce、update_id、build、PID 和进程启动标识，并在返回 ready ack 前持久化 `health_passed`。错误消息、显式 failure、提前退出、EOF 和超时都进入回滚。

supervisor 崩溃后会重建同一 endpoint：子进程仍存活时等待重连而不重复启动；已记录 `health_passed` 时直接 commit；子进程未通过健康检查就退出时回滚。无法与仍存活的新业务进程协作退出时保持 `rollback_pending`，等待下一次 `--recover` / `--recover-pending`。

## 5. 受控归档与 expanded_size

解包完全在进程内使用 vendored libarchive 3.7.7 + zlib 1.3.1，不调用系统 `tar` / `unzip` / `ditto`。只创建普通目录、文件，以及 POSIX 上目标为相对路径且不逃逸解包根目录的符号链接；写盘前拒绝绝对路径、盘符/UNC、`..`、反斜杠逃逸、绝对/越界链接、硬链接、特殊文件以及规范化后冲突。Windows 上继续拒绝所有符号链接/reparse point。

`archive=true` 的签名清单必须声明：

```json
{
  "artifact": {
    "url": "payload.tar.gz",
    "archive": true,
    "size": 123456,
    "expanded_size": 4567890,
    "sha256": "<archive-sha256>"
  }
}
```

实际展开普通文件总字节必须精确等于 `expanded_size`。`ExtractLimits` 同时限制条目数、单文件、总展开字节和压缩比，按实际输出计数，超限立即失败并清理半成品。解包后的 `sha256_tree` 仍是最终完整性校验，但不替代解包过程限制。

`sha256_tree` 对普通文件保持 `相对路径\0文件摘要\n`；符号链接写成 `相对路径\0link:目标\n`。无符号链接的目录树哈希与旧版本完全一致，因此已有清单不需要重算。

## 6. RLDP2 与 memory budget

RLDP2 包含 magic、old/new size、结果 SHA-256 和 copy/insert/EOF 操作流。应用使用固定 64 KiB I/O 缓冲，严格检查规范 varint、溢出、截断、copy 越界、最终大小、EOF 后尾随数据和结果哈希。RLDP1 没有兼容读取路径。

生成器使用显式 `memory_budget` 决定旧文件哈希索引槽位、新文件窗口和 literal 缓冲；默认预算 16 MiB。冲突只降低压缩率，不突破预算。新文件经过两遍扫描，补丁先写临时文件再原子替换：

```bash
./build/relayup_delta --old old/MyLib --new new/MyLib \
  --output feed/delta/MyLib.rdp --memory-budget 16777216
```

输出的 `format` 为 `RLDP2`；发布时仍把 `patch_sha256` / `patch_size` 填入清单文件的 `sha256` / `size`，并保留 `base_sha256`、`result_sha256`、`result_size`。

## 7. C ABI 与 AGPL 对应源码

本仓库只提供 C++ 核心与稳定 C ABI（`include/relayup/ffi.h`），Rust 实现由独立仓库
[relayup-rs](https://github.com/LinYuwei82/relayup-rs) 维护，不再随本仓库发布 crate。
`ctest` 中的 `relayup_c_abi_smoke` 用纯 C 程序验证 ABI 版本、`check` 与 `download_and_stage`。

项目继续采用 **AGPL-3.0-only**。release 的完整对应源码包与二进制使用同一 tag/commit，包含全部
vendored 源码、构建脚本、LICENSE 和第三方通知；二进制内的 `SOURCE.txt` 给出源码包名称、commit
与 SHA-256。详见根 `README.md` 和 `THIRD_PARTY_NOTICES.md`。

> **2026-12-06 追记：** 项目许可证已改为 **MIT**（`LICENSE`），本节标题与上段的 AGPL 表述作为本文
> 撰写时的原文保留、不回溯改写。源码包发布机制未变；现行口径见 `docs/release-notes/README.md`
> 的「许可证沿革」与根 `THIRD_PARTY_NOTICES.md`。

## 8. 路径编码约定（Windows 非 ASCII 安装根）

仓库内部以 `std::filesystem::path` 作为路径的权威表示，`std::string` 一律承载 **UTF-8**。
Windows 上 `path::string()` 返回的是 CP936 等系统 ANSI 字节，不能当 UTF-8 使用。

- 跨字符串边界必须走 `relayup/path_utf8.h` 的 `path_to_utf8` / `path_from_utf8`：
  子进程 argv、helper 配置与请求 JSON、journal 的 `payload_file`、C ABI、下载/缓存路径。
- 启动子进程（`spawn_detached_ex`）的 exe 与 cwd 直接使用宽字符 `path.wstring()`，
  不能再经过 `to_wide(path.string())`；`CreateProcess` 失败时错误信息带 `GetLastError` 数值。
- C ABI 的字符串参数一律按 UTF-8 解释。
- **不存在"窄字符即 ACP 字节"的输入面**（0.5.0 起统一口径，见
  [v4-protocol.md](v4-protocol.md) 与本仓 `docs/v0.5.0-feed-and-layout-hardening.md` §4）：
  Windows 应用入口一律 `wmain(int, wchar_t**)` 取宽参数，经 `relayup/argv_utf8.h` 转 UTF-8 后
  进入 CLI 解析（分词由 CRT 的 `wmain` 宽 argv 给出，与 `CommandLineToArgvW` 同一套引号/转义规则，
  未经 `CommandLineToArgvW` 也无需为此新增 `shell32` 链接）；含孤立代理对的
  参数直接拒绝，不再有"宿主自行把 CP936 转 UTF-8"这一步。归档入口在 Windows 上走
  `archive_read_open_filename_w`，POSIX 的窄串本就是 UTF-8 字节。
- 其余诊断信息仍可能用 `path::string()` 拼日志，在非 ASCII 路径下只影响可读性（不影响功能）；
  新增或修改跨边界代码时按上述约定处理。

