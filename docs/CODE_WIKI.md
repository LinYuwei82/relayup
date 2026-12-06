# relayup Code Wiki

> 面向开发者与维护者的代码知识库：覆盖架构、模块职责、关键类型与函数、依赖关系、核心流程、构建测试和扩展入口。
>
> - 仓库：`relayup`
> - 分析基线：`main` 分支提交 `84d8e49`，即 `v0.5.2` tag 所指提交
> - CMake 工程版本：`0.5.2`
> - 协议世代：journal schema **4**、helper protocol **4**、health protocol **2**、C ABI **5**、RLDP2、统一信封 v1
> - 文档日期：2026-12-05
>
> **版本注意（2026-12-05 发布链追记）**：上面的 `0.5.0` 是发布链 bump 之后的现行值——本文的分析基线提交 `e950c6f` 当时 `project(...)` 仍是 `0.4.2`，v4 改动已进 `main` 但未随该版发布。另需注意验证等级分层：v4 协议位（schema 4 / helper 4）的证据来自 CI 三平台与 `ctest`，手册里标"真机"的 Windows 结论（事务落地访问权定型、服务模式判据 A/B/C、一次性 UAC 真人轮、三阶段剧本）取自 0.4.2 口径的二进制，不带 v4 字段。v4 与旧 journal/helper 不兼容，升级时必须成套替换宿主、`relayup_app`、`relayup_boot` 和 `relayup_helper`。
>
> **版本注意（2026-12-05 v0.5.0 发布后追记）**：分析基线已从 `e950c6f` 移到 `3654907`，即 `v0.5.0` tag 所指提交；上一段中"未随该版发布"仅对旧基线时点成立，`3654907` 起版本号、发行说明与本文口径成套一致。分段中"真机结论取自 0.4.2 口径二进制"的分层**仍然成立**：v4 协议位至今没有真机样本，带 `preserved_paths` 条目的保留清单上限生效路径、schema 4 / helper 4 的首次真机握手都还缺，跟踪在 issue #8。本节后续更新本文时按新基线改写"分析基线"行，历史分段只追加不改写。
>
> **版本注意（2026-12-05 真机轮追记，issue #8 结清）**：上一段里"仍然成立"的分层已被后续事实取代，按追加留档——同一台 Windows 真机在 0.5.0 口径二进制上跑绿了三轮：服务模式命名管道 E2E（journal `schema: 4` 的 `committed` 终态、握手回帧 `relayup: 4`、带一条 `preserved_paths` 条目且负载同路径给不同内容的完整上限生效路径，含恢复任务 `--preserve` 转发与提交后 old 侧摘除）、一次性 UAC 真人同意轮（`api=create-process-with-token` + `adjusted=1` + `assign_primary=未授予`，同轮 `transaction acl staged: users=0x001200a9`）、三阶段安装器剧本（负例未签名客户端 `exit=8`、正向 ACL 定型、同一条 WithToken 审计，但该轮客户端继承提权令牌、未触发同意框）。因此 v4 协议位不再是"只有 CI 与 `ctest`"，WithToken 分支在 0.5.0 口径上也有了成功样本。边界保留：各案样本量一轮、未进默认 CI，三阶段轮不构成 UAC 同意证据，且**发布资产仍取自 tag `3654907`**——tag 之后的 `6507050`（`relaunch_exe` 按 UTF-8 建 path、`relaunch_args` 严判）不在这批资产里。分析基线随之移到 `844e62c`。
>
> **版本注意（2026-12-05 收口追记，勘上一段标题）**：上一段标题里的"issue #8 结清"当时仅指 **Windows 上限生效主路径**结清，逐项结算已发在 issue 评论里。该 issue 原列三项残证据，其中两项已在同日晚些的真机轮补上（`tests/e2e/run_windows_v4_boundaries.ps1`，0.5.0 口径二进制）：旧 schema 3／99 被拒＝`relayup_app --apply` 退出 5、`relayup.log` 给出「拒绝旧版或未知 journal schema」（精确等值判定，不是 JSON 解析失败）；`preserved re-carry` 注入＝`RELAYUP_TEST_CRASH_POINT=preserve-copy` 让 updater 硬退出后抹掉 `new/` 侧两个载体，`relayup_boot --recover-pending --preserve` 从 `old/` 侧补搬并记该行、终态 `committed` 且装上的仍是旧内容；两侧同失的负例同轮判红（`保留项的载体与原件均已丢失`、`rolled_back`、包内容未换入）。**仍缺的一项＝macOS／Linux 带 `--preserve` 条目的服务模式安装轮**（需系统级安装的放行）。另裁一条：`6507050` 随 **v0.5.1** 发布，`v0.5.0` 的 tag 与已发资产**不重切**，因此本文与发行说明中"发布资产取自 `3654907`"的口径长期成立。
>
> **版本注意（2026-12-05 v0.5.1 发布链追记）**：分析基线移到发布提交 `578204c`（annotated tag `v0.5.1` 所指，GitHub 与 Gitee 两端已核到同点），上面的工程版本行随之为 `0.5.1`。本版**不改任何协议位号**，改动面都在协议之外：`6507050` 把 `relaunch_exe` 在校验／换入／备份三条路径上共七处 `std::filesystem::path` 构造改走 `path_from_utf8`（Windows 码页下非 ASCII 目标会被解成另一条名字，且失败点在 journal 提交之后），并让助手配置的 `relaunch_args` 与 v0.5.0 的 `preserved_paths` 走同一条严判线（非数组／非字符串项从静默跳过改为判红并点名下标，显式 `null` 等同缺键）；`54e8523` 给三平台卸载脚本加固定的一行后置核对与数据清理开关（Windows `-PurgeData`、macOS／Linux `--purge-data`），服务凭据改为无条件删除，但当机仍注册着其它 relayup helper 服务时保留并写明原因——`install-helper.ps1` 为每个 helper 账户复用同一份机器级 DPAPI 文件。验证等级新增两处真机收口：v4 边界两案与卸载后置两轮均有 Windows 真机样本（各一轮、未进默认 CI）；仍缺 macOS／Linux 带 `--preserve` 条目的服务模式安装轮、两平台 `--purge-data` 的带 root 卸载轮，以及非 ASCII `relaunch_exe` 的 Windows 真机落盘样本。逐项口径见 [release-notes/v0.5.1.md](release-notes/v0.5.1.md) 与 issue #7／#8 的 dated 追记。
>
> **版本注意（2026-12-06 v0.5.2 发布链追记）**：分析基线移到 `84d8e49`（annotated tag `v0.5.2` 所指，GitHub 与 Gitee 两端已核到同点；首钉 `27d6a4c`／tag 对象 `3180254` 已剥除重钉为对象 `3b8f222`）。本版**不改任何协议位号**，产品码仍只有 `c60476e` 的 apply 侧一次性 `clog` 标记，其余是取证剧本族与门件；发布链本身另暴露并修掉一处打包缺陷：`bbcb0ef` 为「`codesign -dvvv` 对 fat 二进制只报本机运行架构那一片」而引入的逐架构取片，一律走 `lipo -thin`，但 Xcode 的 lipo 对**非 fat 输入是 fatal error**（`must be a fat file when the -thin option is specified`），而本机发布形状正是单架构 thin，于是 `scripts/package-macos.sh` 在「生成公证 CDHash 清单」这步整轮中止、签名与 dmg 零产出。`84d8e49` 改为按 `lipo -archs` 的片数分形（多于一片才 `-thin`，单片直接 `cp`），并保留「架构列表为空」与「清单为空」两道拒绝记账的护栏。取证＝离线 2×2 变异（thin：修补后 `entries=1 distinct=1`，一律 `-thin` 必红；fat＝`/bin/ls` 的 x86_64＋arm64e：修补后 `entries=2 distinct=2`，一律 `cp` 使 `distinct` 退化成 1，即 `bbcb0ef` 原本要堵的静默漏验）＋整脚本真跑（7 个 CDHash 全过公证、`stapler validate` 通过、`spctl` 判 `accepted source=Notarized Developer ID`）。**该缺陷能穿过全套本地门**：`tests/` 对 `scripts/package-macos.sh` 零覆盖，CI 矩阵里 macOS 打包作业是 `if: false`，所以 `ctest` 10/10 与静态门全绿都不构成它的正证据——只有按发布形状真跑一遍才算账。同理，任何打包脚本改动在合入前都应至少跑一次**本机实际发布形状**，而不是只验新逻辑面向的那个形状。

---

## 目录

1. [项目定位与设计目标](#1-项目定位与设计目标)
2. [技术栈、平台与协议版本](#2-技术栈平台与协议版本)
3. [整体架构](#3-整体架构)
4. [仓库目录导航](#4-仓库目录导航)
5. [核心数据模型与协议契约](#5-核心数据模型与协议契约)
6. [关键更新流程](#6-关键更新流程)
7. [模块详解与关键类函数](#7-模块详解与关键类函数)
8. [依赖关系与构建目标](#8-依赖关系与构建目标)
9. [构建、运行与安装](#9-构建运行与安装)
10. [发布端工具与 feed 格式](#10-发布端工具与-feed-格式)
11. [测试、E2E 与 CI](#11-测试e2e-与-ci)
12. [安全模型与信任边界](#12-安全模型与信任边界)
13. [运行时文件、日志与故障恢复](#13-运行时文件日志与故障恢复)
14. [扩展与二次开发指南](#14-扩展与二次开发指南)
15. [已知边界与未完成事项](#15-已知边界与未完成事项)
16. [推荐阅读顺序与文档索引](#16-推荐阅读顺序与文档索引)

---

## 1. 项目定位与设计目标

relayup 是一个用 **C++23** 编写的跨平台软件更新框架，同时提供稳定的 **C ABI**。它把一次更新拆成两个安全阶段：

1. **运行中的主程序**：检查清单、验证签名、下载/复制产物、处理增量、校验哈希、生成交接 journal。
2. **独立更新器 / boot / helper**：等待主程序退出，物化安装卷副本，替换安装目录或文件，启动新版本，执行健康握手，成功后提交，失败则回滚。

其核心目标是：

- 不覆盖正在运行的可执行文件或 `.app` bundle。
- 不把“启动更新器、等待、退出”的进程管理细节暴露给业务界面。
- 所有预期错误通过 `Result<T>` / `Error` 返回，不跨公开 API 抛异常。
- 更新器重新验证签名清单、更新身份、产物哈希和可信安装策略，不信任主程序传入的路径授权。
- 通过持久化 journal、revision、事务实体和锁，使进程崩溃后可以恢复或继续回滚。
- 支持更新器自身的更新，并通过 ack/abort/lock 防止新旧 worker 双重执行。
- 对系统级安装提供 macOS XPC、Windows 服务/UAC、Linux systemd helper 三类特权入口。

明确的非目标或边界：

- 不负责完整的桌面会话注入。Linux systemd、Windows 服务和 macOS LaunchDaemon 重启 GUI 应用时，宿主仍需处理会话环境。
- Linux 只承诺用户级安装，不支持系统级安装作为正式形态。
- 不是包管理器，不处理依赖解析、注册表、驱动安装或系统级包数据库。

---

## 2. 技术栈、平台与协议版本

### 2.1 实现栈

| 维度 | 选型 |
|---|---|
| 核心语言 | C++23，使用 `std::expected` 实现 `Result<T>`，无 C++20 回退 |
| C 接口 | C11 冒烟程序 + `extern "C"` ABI，当前版本 5 |
| 构建系统 | CMake ≥ 3.20；Windows 使用 MSVC，macOS 启用 Objective-C++ |
| JSON | 仓库自带的极简 JSON 解析/序列化，限制嵌套深度 64 |
| 签名 | Ed25519，vendored TweetNaCl；统一信封覆盖 payload 原始字节 |
| 哈希 | 自带 SHA-256 实现，支持流式文件哈希和稳定目录树哈希 |
| 归档 | 固定版本 libarchive 3.7.7 + zlib 1.3.1，进程内解包 |
| 二进制增量 | 自研 RLDP2，固定 I/O 缓冲，生成端有内存预算 |
| HTTP | macOS NSURLSession、Windows WinHTTP、Linux libcurl |
| 进程/锁/健康通信 | POSIX `fork/exec`、`flock`、Unix socket；Windows 进程/令牌 API、独占句柄、命名管道 |
| 安装器 UI | 本地 HTML/CSS/JavaScript + 宿主 WKWebView/WebView2 JSON 协议 |

### 2.2 平台

- **macOS**：Apple Foundation、Security、CFNetwork；XPC Mach service；codesign、公证 CDHash。
- **Windows**：WinHTTP、bcrypt、WinVerifyTrust、Authenticode、命名管道、SCM/UAC、令牌与 DACL 管理。
- **Linux**：libcurl、POSIX 进程和 Unix domain socket、systemd helper、`SO_PEERCRED`。
- 其他平台在 CMake 配置阶段直接报错。

### 2.3 协议矩阵

| 协议/接口 | 当前版本 | 关键位置 | 兼容性 |
|---|---:|---|---|
| journal schema | 4 | `include/relayup/journal.h` | 拒绝 schema ≠ 4；不读取 v1/v2/v3 |
| helper protocol | 4 | `include/relayup/helper_protocol.h` | 拒绝旧请求/响应，必须成套升级 |
| health protocol | 2 | `include/relayup/health.h` | 校验 nonce、update id、build、PID、启动标识 |
| C ABI | 5 | `include/relayup/ffi.h` | `abi_version + struct_size` 支持尾部追加字段 |
| 清单统一信封 | 1（`relayup: 1`） | `include/relayup/envelope.h` | 清单 payload 不再内嵌签名字段 |
| 二进制补丁 | RLDP2 | `include/relayup/binary_delta.h` | 校验操作边界、结果大小与哈希、尾随数据 |
| 灰度/树哈希共享向量 | 与 relayup-rs 同步 | `tests/vectors/` | 算法变更需同步向量 |

---

## 3. 整体架构

### 3.1 分层视图

```mermaid
flowchart TB
    subgraph Host["宿主与接入层"]
        APP["业务应用 / demo / integration"]
        C["C / 其他语言宿主<br/>ffi.h"]
        UI["控制台 UI / WebView Installer"]
    end

    subgraph Client["主程序侧更新编排"]
        UM["UpdateManager<br/>check / stage / handoff"]
        PROV["UpdateProvider<br/>FileSystemProvider / HttpProvider"]
        VER["SignatureVerifier<br/>Ed25519 / Keyring"]
        AUTO["AutoCheckScheduler"]
        STATE["update-state.json<br/>防降级 / 跳过版本"]
    end

    subgraph Payload["产物处理"]
        ARCH["受控归档解包"]
        DELTA["文件级增量 / RLDP2"]
        HASH["SHA-256 / 树哈希"]
    end

    subgraph Install["独立安装与恢复层"]
        APPLIER["apply_journal / applier.cpp"]
        TX["InstallTransaction<br/>物化 / 换入 / 回滚 / 提交"]
        JOURNAL["交接 journal + 事务 journal"]
        HEALTH["健康握手"]
        PROC["进程启动 / 等待 / 重启"]
        LOCK["apply.lock / supervisor.lock"]
        PLAT["平台签名 / ACL / 权限边界"]
    end

    subgraph Priv["监督与特权入口"]
        BOOT["relayup_boot<br/>监督与兜底恢复"]
        SELF["SelfUpdater<br/>worker 自更新交接"]
        HELPER["relayup_helper<br/>macOS / Windows / Linux"]
    end

    APP --> UM
    C --> UM
    UI --> UM
    AUTO --> UM
    UM --> PROV
    UM --> VER
    UM --> STATE
    UM --> ARCH
    UM --> DELTA
    UM --> HASH
    UM --> JOURNAL
    UM --> PROC

    BOOT --> SELF
    BOOT --> APPLIER
    SELF --> JOURNAL
    HELPER --> APPLIER
    APPLIER --> TX
    APPLIER --> VER
    APPLIER --> HEALTH
    APPLIER --> PROC
    APPLIER --> PLAT
    TX --> JOURNAL
    TX --> HASH
    TX --> LOCK
```

### 3.2 进程职责

| 进程/组件 | 是否接触安装目录 | 主要职责 | 不应承担的职责 |
|---|---|---|---|
| 业务进程 + `UpdateManager` | 只读取旧安装树用于增量；不换入运行文件 | 检查、验签、下载、暂存、生成交接件、拉起 updater | 不直接替换正在运行的 exe/app |
| `relayup_app` worker | 是 | 等主程序退出、自更新检查、提交 helper 请求或执行 `apply_journal` | 不信任 journal 中的执行路径授权 |
| `relayup_boot` | 通过 worker 或兜底 `apply_journal` | supervisor 锁、等待主程序、worker 超时/退出监控、恢复 | 不强杀业务应用，不参与自身自更新 |
| `relayup_helper` | 以特权身份执行 | 校验客户端和受保护配置、复制 payload、构造可信 policy、安装 | 不接受请求任意指定安装/启动路径 |
| 新业务进程 | 被安装对象 | 在 UI/主循环真正可用后报告 ready，失败时报告 failure | 未收到匹配 ack 前不应继续正常服务 |
| `relayup_sign` / `relayup_delta` | 发布机侧 | 密钥、签名、信封、补丁生成 | 不参与客户端运行时安装 |

### 3.3 一次更新的关键边界

- **网络输入不可信**：清单、信封、归档、补丁在验签前后都有尺寸和资源上限。
- **签名清单是更新身份来源**：版本、build、产物哈希、key id 与 journal 绑定。
- **journal 是恢复记录，不是路径授权**：安装根、work、payload、relaunch、资源上限来自 `ApplyPolicy` 或受保护的 `HelperConfig`。
- **同卷 rename 是原子换入/回滚基础**：跨卷下载先物化到安装卷事务 `new/`，之后的替换和回滚不再跨文件系统。
- **健康通过后才提交**：ready 在 ack 前持久化；失败、早退、EOF、错误身份或超时进入可恢复回滚。

---

## 4. 仓库目录导航

| 路径 | 内容 |
|---|---|
| `include/relayup/` | 全部公开 C++ API 与稳定 C ABI；SDK 安装的头文件 |
| `src/` | 核心实现；平台相关 HTTP、进程、健康、helper、ACL 分文件编译 |
| `app/` | worker、boot、demo、integration、签名、补丁和 helper 可执行入口 |
| `assets/installer/` | WebView 安装器 HTML/CSS/JavaScript 与演示模式 |
| `platform/` | 三平台 helper 安装、卸载、服务配置和 Linux smoke 脚本 |
| `tests/` | 四个测试域、C ABI、协议向量、故障恢复、fuzz、真实进程与平台 E2E |
| `third_party/` | vendored TweetNaCl、libarchive、zlib 及来源/哈希记录 |
| `cmake/` | 安装后的 CMake package config 模板 |
| `scripts/` | 版本同步、发布前检查、本机打包、远程构建与发布脚本 |
| `.github/workflows/` | CI、release、Gitee 镜像 |
| `docs/` | 协议、状态机、HTTP、密钥轮换、平台设计和用户手册 |
| `dist/` | 本地发布产物与校验信息；`/dist/` 被 `.gitignore` 忽略（已跟踪文件除外） |
| `build*/` | 本地构建目录，不属于源码架构 |

公开头文件可按用途进一步分组：

```text
基础类型     result.h / mini_json.h / base64.h / sha256.h / random.h
字符串边界   path_utf8.h / argv_utf8.h
安全         envelope.h / verifier.h / signer.h / platform_signature.h
更新源       provider.h / http.h / platform_info.h
主流程       update_manager.h / auto_check.h / ui.h / webview_ui.h
产物         archive.h / binary_delta.h
安装恢复     journal.h / applier.h / health.h / lock.h / process.h / isolation.h
监督升级     bootstrap.h / self_update.h
特权助手     helper_protocol.h
跨语言接口   ffi.h
```

---

## 5. 核心数据模型与协议契约

### 5.1 清单：`UpdateInfo`、`Artifact` 与统一信封

定义位置：[provider.h](../include/relayup/provider.h)、[envelope.h](../include/relayup/envelope.h)。

`UpdateInfo` 的主要字段：

| 字段 | 含义 |
|---|---|
| `version` / `build` | 发布版本字符串与单调构建号；`build` 必须为正数 |
| `channel` | 渠道；空表示对所有渠道可见 |
| `rollout` | 0–100 灰度百分比，按 `device_id|version|build` 的 SHA-256 稳定分桶 |
| `minimum_os` / `architectures` | 最低系统版本与支持架构过滤 |
| `release_notes` / `release_notes_url` | 更新说明与详情链接 |
| `artifact` | 主产物描述 |
| `updater` | 可选的更新器自更新产物 |
| `signature` / `key_id` | 由信封解析填入，不允许出现在 payload 内 |

`Artifact` 的主要字段：

| 字段 | 含义 |
|---|---|
| `url` / `mirrors` | 主地址与备用地址；FileSystemProvider 只接受安全相对路径，忽略 mirrors |
| `size` / `sha256` | 产物大小与哈希要求；`size == 0` 时部分本地路径不强制大小 |
| `signature` | 可选的产物签名；存在时必须通过同一个 verifier |
| `archive` | 是否在下载/复制后解包 |
| `expanded_size` | 归档展开后普通文件总字节；`archive=true` 时必填且必须精确匹配 |
| `tree_sha256` | 归档增量解包后的目标目录树哈希 |
| `deltas` | 多基线文件级增量，按 `base_build` 精确匹配，重复基线在解析期拒绝 |

清单线格式分两层：

```json
{
  "relayup": 1,
  "payload_b64": "<规范 base64 的清单原始字节>",
  "signature_b64": "<Ed25519 签名 base64>",
  "key_id": "<可选密钥 id>"
}
```

签名严格覆盖 `payload_b64` 解码后的字节，**不做 JSON 规范化**。因此 `seal` 之后不能再修改 payload 的空格、换行或字段顺序。`parse_manifest` 还会拒绝 payload 内出现 `signature`、`signature_url` 或 `key_id`。

### 5.2 `UpdateOptions`：主程序可信配置

定义位置：[update_manager.h](../include/relayup/update_manager.h)。

| 配置组 | 关键字段 | 说明 |
|---|---|---|
| 身份与路径 | `product`、`work_root`、`state_file`、`install_root` | `work_root` 用于 stage、journal、锁和设备 ID；`state_file` 可覆盖防降级状态路径 |
| 启动与交接 | `updater_exe`、`bootstrap_exe`、`relaunch_exe`、`relaunch_args` | `relaunch_exe` 必须是安装根内安全相对路径；配置 boot 后由 boot 监督 worker |
| 数据保留 | `preserved_paths` | 仅 tree 模式；文件模式带非空集合会在 staging 判红 |
| 健康与备份 | `health_timeout`、`keep_backups` | 默认健康超时 30 秒，默认保留 1 份旧备份 |
| 资源上限 | `max_payload_bytes`、`max_payload_files` | 用于安装期物化和检查；默认 8 GiB / 100000 项 |
| 分发策略 | `channel`、`device_id` | `device_id` 为空时生成并持久化到 `work_root/device-id` |
| 平台策略 | `require_platform_signature`、`require_notarization`、`require_signing_identity` | 默认不开启；生产应显式配置，Linux 不适用的平台签名应保持关闭 |
| 严格性降级 | `allow_untrusted_platform_signature` | 仅让未签名/不受信平台签名记录后继续；身份不一致仍拒绝，Ed25519 不降级 |
| 清单密钥 | `manifest_public_key`、`manifest_public_keys` | 用于 journal 绑定和 updater 二次验签；支持 `id=base64`、裸 base64、`!id=base64` 吊销形式 |
| worker 自更新 | `updater_manifest`、`updater_version`、`updater_build` | 主程序只负责传递，worker 自行检查和交接 |

注意：`work_root` 和 `state_file` 都为空时，`check()` 会在防降级状态读取阶段返回 `Internal`，不会静默关闭防降级。

### 5.3 `Journal`：更新身份、签名绑定和恢复状态

定义位置：[journal.h](../include/relayup/journal.h)，当前 `kJournalSchemaVersion = 4`。

journal 不是任意命令授权，主要记录：

- **身份**：`schema`、`product`、`update_id`。
- **版本**：`from_version/from_build`、`to_version/to_build`。
- **产物**：
  - `artifact_sha256` / `artifact_size`：安装后的目录树或单文件哈希/大小；
  - `archive_sha256` / `archive_size`：归档文件本身的哈希/大小；
  - `archive_expanded_size`：签名清单声明的展开字节数。
- **安装形态**：`install_mode = tree|file`、`payload_file`。
- **保留清单**：`preserved_paths` 是申请集，`preserved_carried` 是第一段复制已完成的进度。
- **签名绑定**：`manifest_raw`、`manifest_signature`、`manifest_key_id`。
- **恢复状态**：`state`、`revision`、`recovery_count`。
- **健康身份**：`health_nonce`、`child_pid`、`child_start_id`、`health_passed`。
- **平台审计**：签名模式、状态、原因码和说明。

`update_id` 由以下内容经带长度前缀和域分隔的 SHA-256 派生：

```text
product + 清单原始字节 + 清单签名
```

因此同一 product、同一清单和签名得到稳定 id；修改清单字节会改变 id。journal 路径为：

```text
<work_root>/journal-<update_id>.json
```

v4 对保留清单的要求：

- 写入前按字节字典序排序、去重；`write_journal` 拒绝未归一化数组。
- 解析外部 journal 时可宽容地归一化乱序/重复项。
- `preserved_carried` 必须是 `preserved_paths` 的子集。
- journal 中的集合只是事务自述；真正授权上限来自 `ApplyPolicy::preserved_paths` 或 `HelperConfig::preserved_paths`。

### 5.4 `ApplyPolicy`：唯一可信安装策略

定义位置：[applier.h](../include/relayup/applier.h)。

它包含安装根、work/staging/payload、可选事务根、relaunch 路径和参数、保留路径、公钥、平台签名策略、helper 边界、备份、健康超时、资源上限以及 POSIX/Windows 降权重启凭据。

`validate_apply_policy()` 的关键检查包括：

- `product` 非空，`install_root` 必须绝对路径且不能是文件系统根。
- `work_root`、`staging_root`、`payload_path`、事务根满足绝对路径和同卷约束。
- `work_root` / `staging_root` 不得位于 `install_root` 内，否则整根换入会把状态一起带走。
- `relaunch_exe` 必须是安全相对路径，父链不得穿越链接/reparse point。
- 保留路径必须是规范、安全的相对路径，父链不得含链接。
- 安装根父目录必须存在且可写；helper 模式还会校验目录所有者、权限或可信 SID。
- 资源上限必须大于零。

### 5.5 两套防降级状态

| 文件 | 写入者 | 语义 |
|---|---|---|
| `update-state.json` | 主程序 `UpdateManager` | 记录“见过的最高 build”和用户跳过的 build；见过不等于安装成功 |
| `applied-build.json` | 安装事务 | 记录真正提交成功的 product/build/update id；worker/helper 在 prepared 阶段拒绝重放更低 build |

二者分离，避免把“曾发现过的新版本”误当成“已安装版本”。

---

## 6. 关键更新流程

### 6.1 主程序检查与暂存

```mermaid
sequenceDiagram
    participant App as 业务程序
    participant UM as UpdateManager
    participant P as UpdateProvider
    participant V as SignatureVerifier
    participant FS as 文件系统

    App->>UM: check(current_version, current_build, token)
    UM->>P: fetch_manifest(token)
    P-->>UM: ManifestBundle(raw, info)
    UM->>V: verify_with_key_id(key_id, raw, signature)
    V-->>UM: 实际命中的 key id
    UM->>FS: 读取/更新 update-state.json
    UM->>UM: 版本比较、防降级、渠道、灰度、跳过、平台过滤
    UM-->>App: CheckResult(available/info/unavailable_reason)

    App->>UM: download_and_stage(info, token, progress)
    UM->>V: 可选产物签名验证
    alt 命中 base_build 且旧安装树存在
        UM->>UM: 复制旧树、下载文件/补丁、删除路径、验证目标树哈希
    else 全量或增量失败回退
        UM->>P: stage_artifact(artifact)
        P-->>UM: 已校验的文件、目录或解包后的 payload
    end
    UM->>UM: 重新计算文件/树哈希，识别 tree/file 模式
    UM->>FS: 写 schema 4 journal（prepared）
    UM-->>App: StagedUpdate(payload, journal, journal_path)
```

版本比较的实际代码语义位于 `src/update_manager.cpp`：

1. 先比较 `version` 的点分数字段，缺失段补 0，非数字段按 0。
2. `version` 相同再比较 `build`。
3. 只有候选版本严格更新才进入 `Available`；线上版本更低时通过 `unavailable_reason` 明确提示“不降级”。
4. 防降级还会比较候选 build 与“状态文件最高 build / 当前 build”的较大值。

`download_and_stage()` 只接受 `Available` 状态，并且只允许把最近一次检查中版本和 build 相同的验签清单写入绑定。每次 staging 先清理：

```text
<work_root>/stage-<version>/
```

全量产物规则：

- 目录产物复制为 `payload/`，校验稳定目录树哈希。
- 普通文件产物保留文件名；必须配置 `relaunch_exe` 作为安装根内覆盖目标。
- `archive=true` 时先校验归档文件哈希/大小，再受控解包为 `payload/`，并核对 `expanded_size`。
- HTTP 与本地 provider 都遵守清单尺寸、路径和哈希约束。

增量规则：

- 仅当 `current_build` 精确匹配某个 `DeltaInfo.base_build`，且安装目录存在时启用。
- 先复制旧安装树到 `payload/`，再执行完整文件替换、RLDP2 补丁和删除。
- 补丁要求旧文件 SHA-256 与 `base_sha256` 一致；结果哈希、可选结果大小必须匹配。
- 最终目标树哈希必须等于 `artifact.sha256`，归档增量则使用 `tree_sha256`。
- 非取消类增量失败且存在全量 `artifact.url` 时，清理半成品并回退全量；没有全量地址则失败。

### 6.2 交接与独立安装

`UpdateManager::apply_and_relaunch()`：

1. 要求状态为 `Staged`。
2. 检查安装根父目录可写，以及 updater/boot、journal、payload 存在。
3. 组装可信命令行参数，包括 product、安装根、work、payload、relaunch、公钥、资源上限、保留路径和平台策略。
4. 配置 `bootstrap_exe` 时拉起 boot，否则直接拉起 updater。
5. 成功返回 `ApplyReceipt{updater_pid, journal_path}`，状态进入 `Exited`。

成功仅代表进程已启动，**不代表安装已提交**。调用方必须立即停止业务并退出，使 worker 能等待 PID 结束并换入。

worker 的入口顺序见 `app/relayup_main.cpp`：

```text
解析参数 → 读取 journal → 检查 abort → 新 worker 写 ack
→ 获取 apply.lock（自更新交接时最多等 30s）→ 再次检查 abort
→ 等待 --wait-pid → 可选自更新 → helper 模式或 apply_journal
```

`apply_journal()` 的顺序：

1. `validate_journal_identity()`：schema、update id、版本、字段和保留进度。
2. `verify_manifest_binding()`：用可信 keyring 重新验签 `manifest_raw`，解析清单并核对 key id、版本/build、产物哈希。
3. `prepared` 状态执行 `enforce_no_downgrade()`。
4. `open_transaction()`：校验 policy、授权保留清单、选择事务根、合并 revision 更新的事务 journal。
5. 已 `committed` 走幂等清理；已 `rolled_back` 直接成功。
6. 物化、换入、平台签名检查、启动和健康握手。

### 6.3 事务状态与恢复

```mermaid
stateDiagram-v2
    [*] --> prepared
    prepared --> materializing
    materializing --> ready
    ready --> applying
    applying --> applied
    applied --> health_wait
    health_wait --> health_passed
    health_passed --> committed
    applied --> rollback_pending: 签名/启动失败
    health_wait --> rollback_pending: 失败/早退/超时
    applying --> rollback_pending: 换入失败
    rollback_pending --> rolled_back
    committed --> [*]
    rolled_back --> [*]
```

| 状态 | 持久化含义与重入行为 |
|---|---|
| `prepared` | 已建立交接；校验身份、签名和防降级后开始物化 |
| `materializing` | 正在复制到安装卷 `new/`；重入删除不完整 `new/` 后重做并重新哈希 |
| `ready` | 新载体完整；开始同卷换入 |
| `applying` | 正在备份/换入和搬运保留项；依据 `new/old/rejected` 实际实体恢复，而非只信路径 |
| `applied` | 新实体已就位；继续平台签名和健康流程 |
| `health_wait` | 已记录或即将记录子进程身份；存活则等待重连，不重复启动 |
| `health_passed` | ready 已验证且在 ack 前落盘；直接提交，处理 ack 丢失/supervisor 崩溃窗口 |
| `rollback_pending` | 回滚可能被仍存活的业务进程阻塞；可重试，不强杀业务进程 |
| `committed` | 幂等提交；按策略清理旧备份，并删除已提交的保留项 old 原件 |
| `rolled_back` | 旧版已恢复；同一更新的新 prepared 交接可重新开始事务 |

事务目录通常包含：

```text
<transaction-root>/
  new/                 # 安装卷上的新实体
  old/                 # 旧安装根或旧单文件备份
  rejected/            # 换入过程中被移走的当前/异常实体
  journal/journal.json # 事务内 journal，revision 较新者生效
```

事务根优先位于与安装根同卷的 `work_root`；不同卷或未配置时回退到安装根旁。恢复扫描同时覆盖这两类位置。

目录换入的基本矩阵：

```text
install_root → old
new          → install_root
```

若已有 `old` 或现场处于中间状态，恢复逻辑会先把当前实体移到 `rejected`，避免覆盖唯一备份。单文件模式对 `install_root/relaunch_exe` 执行同一套状态矩阵。

回滚不是直接删除新安装：

```text
当前新实体 → rejected
old        → install_root
```

若第二步失败，旧版仍在 `old/`，事务保持可重试的 `rollback_pending`。回滚成功后会重启旧版本，但不继承本次健康环境。

### 6.4 `preserved_paths` 两段式保留

仅 tree 模式支持。窗口位于“旧根已移到 `old/`，`new/` 尚未成为安装根”时：

1. 第一段：`old/<rel>` 复制到 `new/<rel>.relayup-preserved`，成功后把 `<rel>` 加入 `preserved_carried` 并落盘。
2. 第二段：临时载体 rename 为 `new/<rel>`；包内同名条目让位于旧数据。
3. `old/<rel>` 原件直到 journal 进入 `committed` 后才删除。

这样回滚仍可整树恢复，不需要逆向复制。旧数据缺失只记录 `preserved missing`，不判失败；已 carried 但载体和目标都丢失时会尝试从 `old/` 重搬，若 old 原件也丢失则判红，防止把“未保住”伪装成成功。

### 6.5 健康握手

新应用通过继承的环境变量得知 endpoint、update id 和 nonce，并在真正可用后调用：

```cpp
relayup::report_update_ready(build);   // 等待匹配 ack
relayup::report_update_failure(build, reason);
```

服务端校验：

- health protocol 版本；
- nonce、update id、目标 build；
- 子进程 PID 与启动标识；
- POSIX uid/gid 或 Windows 客户端身份；
- 消息完整性、EOF、超时和无效帧。

等待期间会轮询子进程是否提前退出。若尚未 ready 就崩溃、EOF、身份不匹配或超时，则回滚；收到并持久化 `health_passed` 后，即使 ack 丢失或 supervisor 重启，也不会误回滚已验证版本。

### 6.6 worker 自更新与 boot 监督

自更新涉及三类文件：

```text
work/relayup-<build 或 version>/   # 已校验的新 worker
self-update-<id>.ack               # 新 worker 成功启动并可读 journal 的证明
self-update-<id>.abort             # 旧 worker 放弃等待后的取消通知
```

交接顺序：

1. 旧 worker 验签 updater 清单并比较 build。
2. 下载/复制新 worker 到 work，校验大小、哈希、可选产物签名，POSIX 加执行权限。
3. 启动新 worker，传递同一 journal、可信 policy、公钥、ack/abort、lock 和 `--no-self-update`。
4. 新 worker 先读 journal，再写 ack，然后等待 `apply.lock`。
5. 旧 worker 收到 ack 后退出并释放锁；新 worker 拿锁后二次检查 abort，继续同一更新。
6. 旧 worker 超时未收到 ack，则写 abort 并继续用旧 worker 安装；新 worker 看到 abort 后退出。
7. `--no-self-update` 防止递归更新。

`relayup_boot` 是可选稳定监督层：

- 获取 `supervisor.lock`；已在运行时可幂等返回。
- 等待主程序退出，可选先升级 worker。
- 启动带 `--no-self-update` 的 worker，监视退出码和总超时。
- 只终止卡住的 relayup worker，不终止业务应用。
- worker 失败或超时后可再次尝试；最终在持有 `apply.lock` 时直接调用 `apply_journal()` 兜底。
- 支持 `--recover` 指定 journal 恢复，以及 `--recover-pending` 扫描本产品的未终态事务。

### 6.7 特权 helper 流程

```mermaid
sequenceDiagram
    participant W as relayup_app / 宿主
    participant H as relayup_helper
    participant FS as 特权事务目录
    participant A as apply_journal

    W->>H: protocol 4 {update: schema4 journal, payload: 绝对引用}
    H->>H: 校验客户端身份、受保护 HelperConfig、目录/所有者/ACL
    H->>H: validate_helper_journal + 公钥/版本/保留上限
    H->>FS: 复制用户可写 staging 中的 payload 到特权区域
    H->>H: 对复制结果重新验签/哈希/策略检查
    H->>A: helper_policy(config) + journal
    A-->>H: committed / rolled_back / error
    H-->>W: protocol 4 reply {ok, code, message}
```

平台差异：

| 平台 | 入口/通信 | 客户端与权限边界 |
|---|---|---|
| macOS | `helper_main.cpp`，XPC Mach service，LaunchDaemon | 校验客户端签名、bundle/team 身份；配置和目录必须受信任 |
| Windows | `helper_main_win.cpp` + `helper_win_pipe.cpp` / `helper_win_service.cpp` | 支持 SCM 服务、命名管道 DACL、一次性 UAC `runas`；处理桌面用户令牌、特权启用和文件 ACL |
| Linux | `helper_main_linux.cpp`，systemd + Unix socket | 使用 `SO_PEERCRED` 校验对端；root 运行；已有 systemd smoke 覆盖，但正式承诺仍仅用户级安装，系统级安装不在支持范围 |

`HelperConfig` 是授权来源，包含 product、安装根、work、relaunch、公钥、平台策略、资源上限、降权 uid/gid、Windows SID 和 `preserved_paths` 上限。`helper_policy()` 将其转换为 `ApplyPolicy`，并设置 `enforce_helper_boundary = true`。

`preserved_paths` 配置必须是字符串数组；显式 `null` 等同缺省空上限。每一项都通过 journal、ApplyPolicy 与 HelperConfig 共用的平台中立形状校验，拒绝绝对路径、盘符/UNC、`.`、`..` 和非规范路径，使错误能在 `helper --check` 阶段暴露，而不是等到实际安装时才失败。

---

## 7. 模块详解与关键类函数

### 7.1 基础类型与字符串安全

| 位置 | 符号 | 职责 |
|---|---|---|
| `result.h` | `ErrorCode`、`Error`、`Result<T>` | 统一错误码、错误阶段、retryable、系统错误；`Result<void>` 特化 |
| `result.h` | `make_error()` | 构造带 code/message/stage/retryable/sys_error 的错误 |
| `mini_json.h/.cpp` | `json::Value`、`json::parse()`、`json::dump()` | 清单、journal、配置和 UI 消息的 JSON 树；对象成员用 `key` 保存名称；最大嵌套深度 64 |
| `base64.h` | `base64_encode/decode()` | 标准带填充 base64；信封另做规范编码校验 |
| `sha256.h/.cpp` | `Sha256`、`sha256_hex/file/tree` | 流式哈希、文件哈希和稳定目录树哈希 |
| `random.h` | `random_hex(bytes)` | 系统 CSPRNG 生成 nonce/device id |
| `path_utf8.h` | `path_to_utf8/from_utf8/path_with_suffix` | UTF-8 字符串与 `std::filesystem::path` 的唯一边界；避免 Windows ANSI 代码页损坏中文路径 |
| `argv_utf8.h/.cpp` | `Utf8Args`、`utf8_args()` | Windows `wmain` 宽参数转 UTF-8，拒绝无效代理对 |

`sha256_tree()` 会排序相对路径，再把路径和文件内容哈希依次喂入 SHA-256。POSIX 允许不逃逸根目录的安全相对符号链接，并将链接目标计入哈希；Windows 拒绝链接。

### 7.2 签名、密钥与平台签名

| 位置 | 符号 | 职责 |
|---|---|---|
| `verifier.h` | `SignatureVerifier` | 抽象验签接口；`verify_with_key_id()` 支持密钥 id 约束 |
| `verifier.h` | `Ed25519Verifier` | 单公钥验签，`from_base64()` 解析 32 字节公钥 |
| `verifier.h` | `Ed25519Keyring` | 多公钥、id 精确匹配和吊销；未声明 key id 时依次尝试未吊销密钥 |
| `verifier.h` | `parse_ed25519_public_key()`、`make_ed25519_keyring()` | 解析 `[!][id=]base64` 规格并构造 keyring |
| `verifier.h` | `RejectingVerifier` | 未接入真实验签时 fail closed |
| `signer.h/.cpp` | `generate_ed25519_keypair()`、`ed25519_sign()` | 发布端密钥生成和原始字节签名 |
| `envelope.h/.cpp` | `parse_envelope()`、`serialize_envelope()` | 统一信封解析、规范 base64 校验和序列化 |
| `platform_signature.h/.cpp` | `verify_platform_signature()` | macOS codesign/公证 CDHash/身份一致性，Windows WinVerifyTrust/证书指纹；Linux 返回不支持 |
| `platform_signature.h` | `classify_windows_trust_status()` | 将信任状态码映射为稳定审计状态 |

关键安全语义：

- 公钥必须编译/配置在客户端，不能从清单或 HTTP 响应动态获取。
- 清单 Ed25519 是硬门槛；平台签名降级开关不会放宽它。
- `require_signing_identity` 比较新旧可执行文件的身份，避免仅因“签名有效”就接受另一个发布者。
- 验签发生在 JSON 语义信任之前，但响应体大小和 JSON 深度在解析时已经受限。

### 7.3 更新源与 HTTP

| 位置 | 符号 | 职责 |
|---|---|---|
| `provider.h` | `UpdateProvider` | `fetch_manifest()` 与 `stage_artifact()` 两个异步可取消契约 |
| `provider_file.cpp` | `parse_manifest()`、`parse_manifest_envelope()` | 严格解析 payload、artifact、delta、平台和灰度字段 |
| `provider_file.cpp` | `FileSystemProvider` | 本地 feed；拒绝 manifest/产物根为符号链接；复制目录/文件、校验哈希、按需解包 |
| `http.h` | `HttpTransport`、`HttpRequest`、`HttpResponse` | 一次请求/响应抽象；支持 body 或 output file、进度、超时、代理、SPKI pin |
| `http_provider.cpp` | `HttpProvider::fetch_manifest()` | 主/备清单地址依次回退，记录成功地址作为相对产物 URL 基址 |
| `http_provider.cpp` | `HttpProvider::stage_artifact()` | URL/mirror 候选、失败分类与换源，调用单 URL 下载流程 |
| `http_provider_download.cpp` | `stage_from_url()` | 下载、`.part/.meta` 续传、状态码处理、重试、哈希校验、归档展开 |
| `http_security.cpp` | URL 解析、代理匹配、SPKI pin | 只允许 http/https，校验重定向最终地址、`no_proxy` 和证书公钥固定 |
| `http_transport_mac.mm` / `_win.cpp` / `_linux.cpp` | `make_system_http_transport()` | 分别使用 NSURLSession、WinHTTP、libcurl 和系统 CA |

HTTP 行为要点：

- 默认 `require_https=true`；此时 HTTP 仅在显式开启 `allow_insecure_localhost` 且 host 为 localhost/127.0.0.1/[::1] 时放行。显式设置 `require_https=false` 会关闭 HTTPS-only 限制，只应在隔离测试环境使用。
- 默认 `max_attempts=4`，退避从 500ms 开始按 `2^min(attempt,4)` 增长。
- 可重试：408、425、429、5xx，以及 transport 标记 retryable 的 Network/Timeout。
- 不重试：证书/安全错误、SPKI pin 不匹配、代理认证失败、取消、权限/磁盘等本地错误。
- 多 CDN 对网络、HTTP、404、哈希失败等可转移错误切换；取消和不可转移错误立即返回。
- 断点续传依赖 `Range`、`If-Range`、206/200/416 处理，`.part` 与 `.meta.json` 必须匹配 URL 和 SHA-256 才复用。
- `extra_headers` 同时作用于清单和产物，可用于私有源认证。
- `ProxyConfig` 支持 Auto/Explicit/Direct；SPKI pin 支持多把以覆盖轮换期。

### 7.4 主程序编排、状态与 UI

| 位置 | 符号 | 职责 |
|---|---|---|
| `update_manager.h/.cpp` | `UpdateManager` | 主流程门面、状态守卫、验签清单缓存、版本/渠道/灰度/跳过/平台过滤 |
| `update_manager.cpp` | `is_newer_version()`、`detail::rollout_bucket()` | 版本比较和跨端一致的灰度分桶 |
| `update_manager_stage.cpp` | `download_and_stage()`、`stage_delta()` | 全量/增量、校验、tree/file 识别、构造和落盘 journal |
| `update_manager_apply.cpp` | `apply_and_relaunch()` | 权限与文件检查、参数构造、启动 worker/boot |
| `update_state.cpp` | `read/write_downgrade_state()` | 主程序防降级与跳过状态持久化 |
| `update_state.cpp` | `read/write_applied_build_state()` | 已提交 build 状态 |
| `auto_check.h/.cpp` | `AutoCheckScheduler` | `std::jthread` 定时调度，interval ± jitter、启动即检、手动 trigger、stop/join |
| `ui.h/.cpp` | `run_update_flow()` | check → prompt → skip/later/stage 的最小流程 |
| `ui.cpp` | `console_update_prompt()`、`format_release_notes()` | 控制台交互和 Release Notes 摘要 |
| `webview_ui.h/.cpp` | `InstallerUi` | 快照序列化、消息解析、JS render script、资源目录解析、互斥保护 |
| `webview_ui.cpp` | `InstallerFlow` | Checking/Available/Downloading/Ready/Failed 等页面流程，保存 staged update |

`UpdateState` 包含：

```text
Idle, Checking, UpToDate, Available, Staging, Verifying,
Staged, HandingOff, Exited, Failed, Cancelled, Closed
```

`begin()` 校验允许的前置状态；`shutdown()` 幂等并进入 `Closed`。`check()` 和 `download_and_stage()` 接受 `std::stop_token`，取消时进入 `Cancelled` 并清理/保留可重建的半成品。

接入线程模型：

- 不要让多个 UI 线程同时调用同一个 manager。
- 推荐将 manager 放在单一工作线程，UI 只消费事件。
- 退出时先停止接收新任务，再 `request_stop()`、`join()`，最后 `shutdown()`/释放 manager。
- `AutoCheckScheduler` 的回调在后台线程执行；回调应只投递任务，不直接操作 UI。
- WebView 的 JS sink 可能在工作线程触发，宿主必须切回 UI 线程执行。

### 7.5 归档与二进制增量

| 位置 | 符号 | 职责 |
|---|---|---|
| `archive.h/.cpp` | `ExtractLimits`、`ExtractResult` | 条目数、单文件、总字节、压缩比上限与展开统计 |
| `archive.cpp` | `extract_archive()` | ZIP/tar/tar.gz 受控解包，失败清理本次半成品 |
| `archive.cpp` | `normalize_entry()`、`check_conflict()` | 拒绝绝对路径、盘符、`..`、反斜杠、Windows 保留名、重复和文件/目录冲突 |
| `binary_delta.h/.cpp` | `create_binary_patch()` | 两遍扫描新文件，按 memory budget 建立旧文件索引，临时文件原子替换 |
| `binary_delta.cpp` | `apply_binary_patch()` | 64 KiB 流式应用 copy/insert/EOF，校验旧文件、边界、varint、尾随数据和结果 SHA-256 |
| `binary_delta_create.cpp` | 生成器内部索引/匹配逻辑 | 有界内存生成 RLDP2，统计操作数、复制/literal 字节和实际内存 |

默认值：

- 应用 I/O 缓冲：64 KiB。
- 生成器默认内存预算：16 MiB。
- 归档默认上限：100000 条目、单文件 1 GiB、总展开 8 GiB、压缩比 1000；调用方可用签名清单的 `expanded_size` 进一步收紧总大小。

### 7.6 安装事务、健康、进程与锁

| 位置 | 符号 | 职责 |
|---|---|---|
| `applier.cpp` | `apply_journal()` | 安装总入口、清单复核、防降级、事务调度、健康与回滚 |
| `applier.cpp` | `verify_manifest_binding()` | 公钥验签及 journal/清单身份一致性 |
| `applier.cpp` | `verify_platform()` | 平台签名/公证/身份策略，写审计字段 |
| `applier.cpp` | `finish_health()`、`wait_health()` | 启动新进程、持久化 PID/start id、等待报告、提交或回滚 |
| `transaction.cpp` | `validate_apply_policy()` | 可信路径、链接、权限、同卷、资源和 helper 边界检查 |
| `transaction.cpp` | `open_transaction()` | 打开/创建事务、合并 revision、保留授权复核、增加 recovery_count |
| `transaction.cpp` | `recover_pending_transactions()` | 扫描并继续未终态事务 |
| `transaction_apply.cpp` | `materialize_transaction()` | 从任意文件系统复制到安装卷 `new/`，fsync、ACL、重新哈希 |
| `transaction_apply.cpp` | `swap_transaction()` | tree/file 换入、备份、保留项搬运和崩溃点 |
| `transaction_apply.cpp` | `rollback_transaction()` | 可重试的 rejected/old 恢复 |
| `transaction_apply.cpp` | `commit_transaction()` | 写 applied-build、提交 journal、清理 old/rejected 和保留源 |
| `transaction_apply.cpp` | `transaction_executable()` 等 | 定位新/旧启动实体和判断子进程存活 |
| `journal.cpp` | `derive_update_id()`、`parse/read/write_journal()`、`is_safe_preserved_relative()` | schema 4 规范化、校验、原子替换、双 journal 镜像和跨平台保留路径形状判定 |
| `health_common.cpp`、`health_posix.cpp`、`health_win.cpp` | `report_update_ready/failure()`、`wait_for_health_report()` | Unix socket / Windows 命名管道健康协议 |
| `process.h` 与平台实现 | `spawn_detached_ex()`、`wait_for_exit()`、`process_start_id()` | 脱离父进程启动、PID + start id、等待、存活探测、受控终止 |
| `lock.cpp` | `ScopedLock` | POSIX `flock` / Windows 独占句柄；崩溃后由内核自动释放 |
| `isolation.cpp` | `classify_install_privilege()` | Writable / NeedsElevation / BlockedBySandbox |

### 7.7 自更新、boot 与 helper

| 位置 | 符号 | 职责 |
|---|---|---|
| `self_update.h/.cpp` | `SelfUpdater::check/stage/handoff` | 更新器清单验签、版本比较、副本暂存、ack/abort 交接 |
| `self_update.cpp` | `is_safe_updater_version()` | 防止版本串进入日志/参数时被解释为选项或路径；实际目录由 build 决定 |
| `bootstrap.h/.cpp` | `run_bootstrap()` | supervisor 锁、等待主程序、worker 升级/启动/监控、超时与 fallback apply |
| `helper_protocol.h/.cpp` | `HelperConfig`、`validate/parse/read_helper_config()` | 受保护配置模型、校验和序列化 |
| `helper_protocol.cpp` | `helper_policy()` | 将 helper 配置转换为可信 `ApplyPolicy` |
| `helper_protocol.cpp` | `parse/request/reply` 系列 | protocol 4 请求/响应 JSON；只接受 `apply` 动作 |
| `helper_protocol.cpp` | `validate_helper_journal()` | 核对 product、版本、公钥、更新身份和保留路径上限 |
| `helper_config_file.cpp` | `read_helper_config()`、`validate_helper_directory()` | no-follow 读取；POSIX 所有者/权限，Windows 所有者/DACL/可信 SID |
| `helper_client_mac.mm`、`helper_client_win.cpp`、`helper_client_linux.cpp` | `submit_update_to_helper()` | XPC、Windows 管道/UAC、Unix socket 客户端 |

### 7.8 C ABI

定义位置：[ffi.h](../include/relayup/ffi.h)，实现：[ffi.cpp](../src/ffi.cpp)。

核心对象与生命周期：

```text
relayup_manager_create / create_with_keys
  → relayup_manager_check
  → relayup_manager_download_and_stage
  → relayup_manager_apply_and_relaunch
  → relayup_manager_destroy
```

另有：

- `relayup_manager_cancel()`：唯一允许跨线程调用的 manager 方法。
- `relayup_manager_skip/state/shutdown/journal_path`。
- `relayup_report_update_ready/failure()`。
- `relayup_version/abi_version/build_info()`。
- `relayup_check_result_free()`、`relayup_error_free()` 释放库分配字符串。

ABI 规则：

- 结构体以 `abi_version` 和 `struct_size` 开头，调用方零初始化后填写。
- 新字段只能追加；库只读取 `struct_size` 覆盖范围内的字段。
- 字符串为 UTF-8 NUL 结尾，调用期间借用；返回字符串按指定 free 函数释放。
- 错误码和状态枚举值必须与 C++ 侧顺序保持一致，新增错误只能追加。
- `relayup_options` 尾部追加 `preserved_paths/preserved_len`，旧调用方无需修改。
- 纯 C 消费者只包含 `ffi.h`，但链接的是 C++ 静态核心；CMake package 会自动启用 CXX 链接器。

---

## 8. 依赖关系与构建目标

### 8.1 CMake 目标

```mermaid
flowchart LR
    CORE["relayup_core<br/>静态库"]
    UI["relayup_ui<br/>静态库"]
    ZLIB["relayup_zlib<br/>vendored zlib"]
    ARCH["archive_static<br/>vendored libarchive"]
    NACL["TweetNaCl<br/>直接编入 core"]

    APP["relayup_app"]
    BOOT["relayup_boot"]
    DEMO["relayup_demo"]
    INT["relayup_integration"]
    SIGN["relayup_sign"]
    DELTA["relayup_delta"]
    HELPER["relayup_helper"]
    TESTS["relayup_tests_* / C ABI / fuzz"]

    APP --> CORE
    BOOT --> CORE
    DEMO --> CORE
    INT --> CORE
    SIGN --> CORE
    DELTA --> CORE
    HELPER --> CORE
    UI --> CORE
    TESTS --> CORE
    TESTS --> UI
    CORE --> ARCH
    CORE --> ZLIB
    CORE --> NACL
    ARCH --> ZLIB
```

| 目标 | 类型 | 说明 |
|---|---|---|
| `relayup_core` | 静态库 | 更新、HTTP、签名、事务、helper 协议、C ABI 等核心；平台源文件按系统加入 |
| `relayup_ui` | 静态库 | `ui.cpp` 与 `webview_ui.cpp`，PUBLIC 链接 core；不需要 UI 的 worker/C ABI 可不链接 |
| `relayup_zlib` | 静态库 | 固定 vendored zlib，并以 `ZLIB::ZLIB` alias 提供给 libarchive |
| `archive_static` | 静态库 | 最小 reader 配置的 libarchive，仅 ZIP/tar/gzip 等读取能力 |
| `relayup_app` | 可执行 | 独立更新 worker |
| `relayup_boot` | 可执行 | 稳定监督/恢复进程 |
| `relayup_demo` | 可执行 | 本地/HTTP feed 示例，默认只 stage |
| `relayup_integration` | 可执行 | 后台线程、事件队列、取消、skip 的接入示例 |
| `relayup_sign` | 可执行 | keygen、keyid、sign、seal、verify |
| `relayup_delta` | 可执行 | RLDP2 补丁生成与元数据输出 |
| `relayup_helper` | 可执行 | 平台特权助手 |
| `relayup_fake_worker` | 测试可执行 | 健康握手、早退、失败和回滚 E2E 的假业务进程 |

`relayup_ui` 构建后会把 `assets/installer/` 复制到可执行文件目录旁的 `installer-ui/`。

### 8.2 第三方与系统依赖

| 依赖 | 版本/来源 | 用途 | 备注 |
|---|---|---|---|
| TweetNaCl | 20140427，vendored | Ed25519 | 直接编译 `tweetnacl.c`；第三方源码豁免 UBSan |
| libarchive | 3.7.7 | 受控归档读取 | 不查找系统 libarchive，关闭大量不需要的压缩/加密/写能力 |
| zlib | 1.3.1 | gzip/deflate 与 libarchive | 不查找系统 zlib |
| libcurl | 系统包，仅 Linux | HTTP/HTTPS | Ubuntu/Debian 需 `libcurl4-openssl-dev` |
| Foundation / Security / CFNetwork | macOS 系统框架 | HTTP、钥匙串/安全、XPC 等 | CMake `find_library` 必需 |
| winhttp / bcrypt / wintrust / crypt32 / advapi32 / shell32 / userenv | Windows 系统库 | HTTP、随机数、签名、服务、令牌与进程 | 由 CMake 链接 |
| C++ 标准库 | C++23 | `std::expected`、`std::jthread`、`std::stop_token` | GCC 12+ / 新版 Clang / MSVC 2022 已验证 |

`third_party/VENDORED.json` 记录上游地址、SHA-256 和本地修改。发布 SDK 同时安装 vendored 库和授权文件。

---

## 9. 构建、运行与安装

### 9.1 环境要求

- 支持 C++23 的编译器：
  - macOS：Xcode Command Line Tools 与较新 Apple Clang；
  - Windows：Visual Studio 2022 / MSVC；
  - Linux：GCC 12+ 或等价工具链。Ubuntu 22.04 的 GCC 11 不支持 `std::expected`，需安装 `g++-12` 并显式指定；Debian 13 的 GCC 14 可直接使用。
- CMake ≥ 3.20。
- Linux：

```bash
sudo apt-get update
sudo apt-get install -y libcurl4-openssl-dev
```

运行完整本地 E2E 时，CI 还安装 `zip`、`unzip`、`openssl`；真实 HTTPS E2E 使用 `curl` 和 `ossutil`。

### 9.2 构建全部目标

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Windows 多配置生成器建议：

```powershell
cmake -S . -B build
cmake --build build --config Debug --parallel 4
ctest --test-dir build -C Debug --output-on-failure
```

只构建某个工具：

```bash
cmake --build build --target relayup_demo relayup_sign relayup_app
cmake --build build --target relayup_integration
cmake --build build --target relayup_boot relayup_helper
```

构建产物默认位于 `build/`；Windows Debug 配置通常位于 `build/Debug/`。

### 9.3 常用 CMake 配置

| 配置 | 默认 | 作用 |
|---|---|---|
| `CMAKE_BUILD_TYPE` | 生成器默认 | Debug/Release 等；单配置生成器使用 |
| `CMAKE_CXX_COMPILER` | 系统默认 | 指定 GCC 12 等编译器 |
| `RELAYUP_ENABLE_FUZZ` | `OFF` | 为 manifest/archive/delta 额外构建 Clang libFuzzer 目标；普通 fuzz smoke 始终构建 |
| `RELAYUP_ROLLOUT_VECTORS` | `tests/vectors/rollout_buckets.json` | 覆盖灰度共享向量路径 |
| `RELAYUP_TREE_HASH_VECTORS` | `tests/vectors/tree_hash_vectors.json` | 覆盖树哈希共享向量；显式指定但文件缺失时测试失败 |
| `CMAKE_C_FLAGS` / `CMAKE_CXX_FLAGS` | 空 | CI 用于 ASan/UBSan 插桩 |
| `RELAYUP_MINIMAL_READER` | 强制 `ON` | 只构建归档 reader 所需源码，不建议关闭 |

Clang 深度 fuzz 示例：

```bash
cmake -S . -B build-fuzz -DRELAYUP_ENABLE_FUZZ=ON \
  -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_C_COMPILER=clang
cmake --build build-fuzz --target relayup_fuzz_manifest \
  relayup_fuzz_archive relayup_fuzz_delta
./build-fuzz/relayup_fuzz_manifest corpus-manifest -max_total_time=30
```

### 9.4 本地最小运行路径

完整、带实际输出的 30 分钟教程见 [01-quick-start.md](user-manual/01-quick-start.md)。最小命令序列如下：

```bash
# 1. 生成发布密钥；私钥创建时 POSIX 权限即为 0600
./build/relayup_sign keygen --out release-key --id local-demo

# 2. 准备 feed、模拟安装目录和 work
mkdir -p /tmp/relayup-demo/{feed,install,work}
cp /path/to/new/app /tmp/relayup-demo/feed/MyApp
cp /path/to/old/app /tmp/relayup-demo/install/MyApp

# 3. 计算产物 size / sha256，编写不含签名字段的 manifest payload
#    然后对 payload 原始字节密封：
./build/relayup_sign seal --key release-key.secret \
  --input /tmp/relayup-demo/feed/manifest.payload.json \
  --output /tmp/relayup-demo/feed/manifest.json --key-id local-demo

# 4. 只检查和暂存，不替换安装目录
./build/relayup_demo \
  --source /tmp/relayup-demo/feed \
  --install /tmp/relayup-demo/install \
  --work /tmp/relayup-demo/work \
  --updater ./build/relayup_app \
  --current-version 1.0.0 --current-build 1 \
  --relaunch MyApp \
  --public-key "$(cat release-key.public)"
```

确认 journal 和 payload 后，添加 `--apply` 才会启动真实 updater。手工演示时，新启动程序需要实现健康报告，否则 updater 会在超时后回滚；若只想验证完整提交/回滚，优先使用仓库的 `tests/e2e/run_local_update.sh`，它会构建/使用 `relayup_fake_worker` 模拟健康行为。

### 9.5 `relayup_integration` 运行

该示例通过环境变量配置：

| 变量 | 必填 | 说明 |
|---|---|---|
| `RELAYUP_FEED` | 是 | 本地 feed 目录或 HTTP(S) manifest URL |
| `RELAYUP_INSTALL` | 是 | 安装根；macOS `.app` 可指向 bundle |
| `RELAYUP_WORK` | 是 | 暂存、journal、状态和缓存目录 |
| `RELAYUP_UPDATER` | 是 | `relayup_app` 路径，应位于安装根之外 |
| `RELAYUP_PUBLIC_KEY` | 是 | base64 或 `id=base64` 公钥规格 |
| `RELAYUP_APPLY` | 否 | `0` 只 stage；默认非 0 会交接并退出 |
| `RELAYUP_SKIP` | 否 | `1` 发现更新后调用 `skip()` |

```bash
RELAYUP_FEED=./feed \
RELAYUP_INSTALL=./MyApp.app \
RELAYUP_WORK=/tmp/myapp-update \
RELAYUP_UPDATER=./build/relayup_app \
RELAYUP_PUBLIC_KEY="$RELAYUP_PUBLIC_KEY" \
RELAYUP_APPLY=0 \
./build/relayup_integration
```

### 9.6 安装 SDK 与 CMake 接入

```bash
cmake --install build --prefix /path/to/relayup-sdk
```

当前 install 规则包含：

- `include/relayup/` 全部公开头文件；
- `relayup_core`、`relayup_ui`、`relayup_zlib`、`archive_static`；
- `relayup_app`、`relayup_helper`；
- CMake package config、版本文件、vendored 来源和授权文件。

`relayup_boot`、`relayup_demo`、`relayup_sign`、`relayup_delta`、`relayup_integration` 不在当前 `install(TARGETS ...)` 列表中；发布脚本可另行打包这些工具。

消费端：

```cmake
find_package(relayup CONFIG REQUIRED)
target_link_libraries(MyApp PRIVATE relayup::relayup_core)
# 需要控制台/WebView UI 流程时：
# target_link_libraries(MyApp PRIVATE relayup::relayup_ui)
```

package config 会在纯 C 工程中自动启用 CXX，Linux 下通过 `find_dependency(CURL)` 查找传输依赖。也可以直接：

```cmake
add_subdirectory(third_party/relayup)
target_link_libraries(MyApp PRIVATE relayup_core)
```

### 9.7 关键可执行入口

| 命令 | 用途 |
|---|---|
| `relayup_demo --source ... --install ... --work ... --updater ... --public-key ...` | 检查、暂存；`--apply` 交接 |
| `relayup_integration` | 通过环境变量运行后台线程接入示例 |
| `relayup_app --apply <journal> --product ... --install-root ... --payload ... --relaunch-exe ...` | 独立 worker；通常由 manager 生成参数，不建议手工拼接 |
| `relayup_boot --apply <journal> --worker <relayup_app> ...` | 监督 worker |
| `relayup_boot --recover-pending --product ... --install-root ... --relaunch-exe ...` | 扫描并恢复未终态事务 |
| `relayup_helper --check` | 校验受保护配置；具体其他参数见各平台入口 |
| `relayup_sign keygen/seal/verify/keyid` | 发布密钥与清单信封 |
| `relayup_delta --old ... --new ... --output ...` | 生成 RLDP2 补丁，stdout 输出清单可用元数据 |

---

## 10. 发布端工具与 feed 格式

### 10.1 `relayup_sign`

```bash
relayup_sign keygen --out release-key [--id key-id]
relayup_sign keyid --public-key <base64>
relayup_sign sign --key <secret> --input <file> [--output <sig>]
relayup_sign verify --public-key <base64> --input <file> --signature <file>
relayup_sign seal --key <secret> --input manifest.payload.json \
  [--key-id id] [--output manifest.json]
```

- `keygen` 输出公钥、私钥、key id 和 `public_key_spec`。
- `seal` 是当前清单发布主路径；旧的 detached signature 不再被清单 payload 接受。
- 密钥轮换使用多公钥和 `key_id`，流程见 [key-rotation.md](key-rotation.md)。

### 10.2 清单 payload 示例

```json
{
  "version": "1.2.0",
  "build": 32,
  "channel": "stable",
  "rollout": 100,
  "minimum_os": "12.0",
  "architectures": ["arm64", "x86_64"],
  "release_notes": "修复问题并提升稳定性",
  "release_notes_url": "https://example.com/notes/1.2.0",
  "artifact": {
    "url": "payload",
    "mirrors": ["https://cdn2.example.com/app/payload"],
    "size": 0,
    "sha256": "<目标目录树哈希；archive 时为归档文件哈希>",
    "archive": false
  }
}
```

字段注意：

- `size` 对目录树不是总展开大小；目录哈希由 `sha256_tree` 定义。
- `archive=true` 时，`sha256` 是归档文件哈希，且必须提供准确的 `expanded_size`；`archive=false` 时不得出现该字段。
- 归档若再声明增量，`tree_sha256` 表示解包后的目标树哈希。
- 清单中可写 `artifact.deltas` 数组，每个基线包含 `base_build`、`files`、`deletes`。
- 每个 delta file 可用 `base_sha256/result_sha256/result_size` 表明 URL 内容是 RLDP2 补丁。

### 10.3 生成 RLDP2 补丁

```bash
./build/relayup_delta --old old/MyLib --new new/MyLib \
  --output feed/delta/MyLib.rdp --memory-budget 16777216
```

stdout 是 JSON 元数据，包含：

- `format=RLDP2`；
- `base_sha256`、`result_sha256`、`patch_sha256`；
- `patch_size`、`result_size`；
- 操作数、复制/literal 字节、内存预算和索引槽位等统计。

发布时把 `patch_sha256` / `patch_size` 填入 delta file 的 `sha256` / `size`，并填写 `base_sha256`、`result_sha256` 和 `result_size`。

---

## 11. 测试、E2E 与 CI

### 11.1 CTest 测试域

CMake 将单元测试拆成四个可执行文件，便于并行和故障隔离：

| 测试目标 | 主要源文件 | 覆盖范围 |
|---|---|---|
| `relayup_tests_core` | `test_main_core.cpp`、`test_core.cpp`、`test_manager.cpp`、`test_manager_features.cpp`、`test_security.cpp`、`test_bootstrap.cpp`、`test_helper_protocol.cpp`、`test_webview_ui.cpp`、共享向量测试等 | SHA/JSON、journal schema 4、版本/防降级、渠道/灰度、签名/keyring、状态机、skip、自动检查、UI、helper 协议、bootstrap、C ABI 安全绑定、协议向量 |
| `relayup_tests_http` | `test_main_http.cpp`、`test_http.cpp`、`archive_fixtures.cpp` | 清单解析、多 CDN、重试、Range/续传、TLS/代理/pin、HTTP 增量 |
| `relayup_tests_archive` | `test_main_archive.cpp`、`test_archive_delta.cpp`、`test_archive_security.cpp`、`test_delta_streaming.cpp` | 归档路径/类型/冲突/截断/压缩比、RLDP2 正常与畸形输入、流式资源边界 |
| `relayup_tests_apply` | `test_main_apply.cpp`、`test_apply_recovery.cpp`、`test_relaunch_api.cpp`、`test_transaction_acl.cpp` | tree/file 事务、故障注入、崩溃恢复、备份清理、健康/回滚、relaunch 和 Windows ACL |

其他注册测试：

- `relayup_c_abi_smoke`：C++ fixture 生成离线签名 feed，纯 C 程序验证 ABI 版本、版本号、check 和 stage。
- `relayup_sdk_c_consumer`：UNIX 安装后创建纯 C CMake 消费者，验证 package config 和链接；sanitizer 构建自动跳过。
- `relayup_fuzz_smoke_manifest/archive/delta`：确定性畸形输入冒烟，无需 Clang。
- Windows 额外注册 helper profile PowerShell 测试与 `relayup_windows_install_helper_reset_parse`
  （安装脚本 ACL 重置的吞错/载体授权静态门，纯 AST＋文本断言，见 §11.3 末段）。

当前 macOS 构建可用 `ctest --test-dir build -N` 查看实际测试列表。

### 11.2 测试支持设施

| 文件 | 作用 |
|---|---|
| `tests/test_support.h` | `CHECK` 断言、临时目录、文本/二进制读写、签名和测试辅助 |
| `tests/fake_http.h` | 假传输、响应脚本和本地测试服务器 |
| `tests/fake_worker.cpp` | 可控 ready/failure/早退/重连的新业务进程 |
| `tests/archive_fixtures.cpp` | 构造 ZIP/tar 等归档测试样本 |
| `tests/c_abi_fixture.cpp` | 为纯 C 冒烟生成签名 feed |
| `tests/vectors/*.json` | 协议消息、rollout 分桶和树哈希的跨实现共享向量 |
| `src/fault.h` | `fail_point` / `crash_point` 故障注入，覆盖 rename、commit、spawn、保留项复制等关键点 |

### 11.3 真实进程与平台 E2E

`tests/e2e/run_local_update.sh` 是 CI 三平台主 E2E，覆盖：

- 签名清单 → demo/integration 暂存；
- updater 真实换入；
- 健康 ready、显式 failure、提前退出和超时；
- committed、rolled_back、篡改拒绝；
- `relayup_boot --recover-pending` 恢复。

常用脚本：

| 脚本 | 平台/场景 |
|---|---|
| `run_local_update.sh` | 本地真实进程更新主链路 |
| `run_https_update.sh` | 公网 HTTPS feed、归档和真实 TLS |
| `run_windows_file_lock.ps1` | Windows 文件占用、重试、健康失败回滚 |
| `run_windows_cross_volume.ps1` | 真实跨卷物化、提交/回滚 |
| `run_windows_service_pipe.ps1` | Windows 服务命名管道、令牌重启和 ACL |
| `run_windows_uac_helper.ps1` / `run_windows_uac_once.ps1` | UAC 一次性提权路径 |
| `test_windows_helper_profile.ps1` | helper profile 复用和清理 |
| `test_windows_install_helper_reset_parse.ps1` | 安装脚本 ACL 重置的吞错门、载体显式授权门与安装根父目录孤儿 ACE 回收腿门（读产品脚本的 AST，写权限位表/账户形筛/空 DACL 地板都跑产品自己的代码，不复制被检逻辑） |

运行本地 E2E 前通常设置：

```bash
export RELAYUP_BIN_DIR="$PWD/build"             # macOS/Linux
# Windows CI: $PWD/build/Debug
bash tests/e2e/run_local_update.sh
```

Windows 脚本代系统执行外部命令时一律传 argv 数组（`& exe @args`、`Start-Process -ArgumentList @(...)`），
不得拼成单个字符串：拼接串会被重新解析成**另一组**参数，被调工具不会对着你以为的目标失败。
2026-12-06 的 #16 取证轮就以此踩出一次事故——`Start-Process -ArgumentList '<拼好的串>'` 调
`icacls /reset /T`，目标解析丢失后转而对 junction 环路的伪路径（`C:\Documents and Settings\…`、
`Application Data\Application Data\…`）递归改 ACL，46 MB stderr 后才 `taskkill /T /F` 收停
（只读核对判定无损伤：icacls 只打印失败项，首 4000 行全是失败行、受保护哨兵 DACL 逐条未变）。
同轮实测的另一条更容易踩：`icacls` 对**真不存在**的目标 `exit=0` 且回"已成功处理 0 个文件"，
`/C` 只保证"继续跑"不保证"跑成功"——**没红不等于路径对了**；逐路径失败只在流里，
见 `install-helper.ps1` 的 `Reset-RootAcl`。
同族还有一条：`icacls` 对**不可解析**的 SID 既 `/remove` 也 `/grant` 都回 **1332 `ERROR_NONE_MAPPED`**
且零效果（`/grant "*S-1-5-21-…-1111:(OI)(CI)M"` 同样失败），所以合成或清除孤儿 ACE 只能走 .NET
（`FileSystemAccessRule` ＋ `SetAccessControl`、`PurgeAccessRules(SecurityIdentifier)`）——取证脚本若用
`icacls` 注入，会得到"注了却没注上"的假前提。另一条在权限位上：Windows PowerShell 5.1 的
`[Security.AccessControl.FileSystemRights]` 里 **`GenericWrite`／`GenericAll`／`GenericRead`／
`ChangeControl` 不存在**，`[Int64]` 强转**静默得 0**，用"全命名 enum"组合访问掩码会把掩码无声缩小；
组合前必须逐个断言非零（门件里的 `named-enum-member-casts-to-zero`），而 Win32 的泛权限位
（0x10000000/0x40000000）与 `WRITE_DAC`（0x40000）只能显式写出来。

### 11.4 CI 与发布

`.github/workflows/ci.yml` 包含：

1. `build-and-test`：macOS、Windows、Ubuntu 构建、CTest、真实进程 E2E；Linux 额外 systemd helper smoke。
2. `sanitize`：Ubuntu ASan + UBSan；TweetNaCl 局部豁免，SDK consumer 子构建跳过，LSan 关闭。
3. `https-e2e`：同仓 PR/push 在 OSS 凭据存在时执行真实 HTTPS feed；fork PR 或缺少凭据时跳过。
4. `source-package`：从 `git archive` 源码包独立构建，检查授权文件完整。

`.github/workflows/release.yml` 将 tag 构建与手动发布分开；`.github/workflows/gitee-mirror.yml` 负责镜像。发布脚本位于 `scripts/`，其中 `preflight-release.sh` 和 `package-macos.sh` 对 macOS Developer ID 签名、公证和装订实施硬门禁。

---

## 12. 安全模型与信任边界

### 12.1 信任链

```text
发布机私钥
  └─ 对清单 payload 原始字节做 Ed25519 签名
       └─ 客户端内置/配置公钥与 keyring 验签
            └─ update_id + manifest_raw/signature 绑定进 journal
                 └─ updater/helper 再次验签并核对版本和产物哈希
                      └─ 物化后重算文件/树/归档展开哈希
                           └─ 平台签名、公证和新旧身份一致性（可选但生产推荐）
                                └─ 健康握手通过后提交
```

### 12.2 已实现的主要防护

- 公钥只来自可信配置；支持 id、多 key 和吊销。
- 清单和信封在 JSON 解析前有响应体/文件大小上限，JSON 嵌套深度受限。
- 归档拒绝路径逃逸、绝对路径、越界链接、硬链接、特殊文件、重复/冲突条目，并限制条目、字节和压缩比。
- 增量路径必须安全，父链不得穿越链接；补丁校验基线、结果、操作边界和尾随数据。
- `ApplyPolicy` 校验安装根、work/staging、relaunch、保留路径、链接和安装根父目录。
- helper 只从受保护配置取得路径、公钥、启动参数、降权身份和保留上限；请求中的 journal 不授权任意执行路径。
- 用户可写 payload 不直接 rename 到特权安装目录；helper 先复制到特权事务区，再校验和物化。
- 事务根和 rename 父目录防止符号链接替换；POSIX 使用 no-follow 打开父目录和 `renameat`。
- Windows 换入前重放旧安装根 DACL，避免同卷 rename 保留暂存区安全描述符导致桌面用户无法读取；无法读取来源权限时 fail closed。
- 健康报告绑定 nonce、update id、build、PID/start id 和平台身份。
- `applied-build.json` 阻止历史签名清单在安装阶段重放降级。
- 锁由内核管理，崩溃后自动释放，避免仅靠 PID 文件判断造成永久卡死。

### 12.3 威胁模型限制

- 普通用户模式不承诺抵御同权限恶意进程；需要强边界时应使用特权 helper，并保护配置、客户端身份、work 和事务目录。
- 不要把敏感令牌、签名 URL、nonce 或私钥写入日志。
- 框架不强杀业务应用；应用必须实现协作退出和健康报告，发布前需验证文件占用与 pending 恢复。
- 平台签名是额外身份/完整性层，不替代清单 Ed25519 和产物哈希。
- 沙盒应用不能直接执行整根 rename，应走 XPC/特权助手。

---

## 13. 运行时文件、日志与故障恢复

### 13.1 工作目录常见内容

| 路径/模式 | 产生阶段 | 用途 |
|---|---|---|
| `device-id` | 灰度检查 | 稳定设备标识；优先使用 `UpdateOptions::device_id` |
| `update-state.json` | `check()` / `skip()` | highest build 与 skipped build |
| `applied-build.json` | 事务提交 | 已成功安装的 build，供安装期防降级 |
| `stage-<version>/` | 下载/暂存 | 每次重建；包含 payload、下载临时文件等 |
| `journal-<update_id>.json` | stage 完成 | 主程序与 updater 的交接 journal |
| `http-cache/.part`、`.meta.json` | HTTP 下载 | 断点续传数据及 URL/hash 元数据 |
| `apply.lock` | worker/boot/applier | 同一 work/事务的 apply 单实例锁 |
| `supervisor.lock` | boot | 防止多个 supervisor 同时推进 |
| `relayup.log` | updater/applier/helper/boot | 尽力追加的安装、平台签名和重启审计日志 |
| `.relayup-<product>-<update_id>/` | 安装事务 | `new/old/rejected/journal` 实体与恢复记录 |
| `self-update-*.ack/.abort` | worker 自更新 | 新旧 worker 交接和取消竞态 |

### 13.2 排障入口

1. 看主程序返回的 `Error::stage`：常见值包括 `check`、`download`、`verify`、`delta`、`apply`、`journal-signature`、`materialize`、`rename`、`platform-signature`、`health`、`rollback`、`recover`。
2. 看 `journal-<update_id>.json` 的 `state`、`revision`、`health_passed`、`recovery_count` 和平台签名字段。
3. 看事务内 `journal/journal.json`，它通常比外部交接件更新。
4. 检查事务目录的 `new/old/rejected` 是否存在，不要手工删除唯一的 `old` 备份。
5. 检查 `work_root/relayup.log` 与平台服务日志；Windows 还可查看 relaunch API 和 privilege acquisition 审计行。
6. 对 `rollback_pending` 使用：

```bash
relayup_boot --recover-pending \
  --product <product> \
  --install-root <install-root> \
  --relaunch-exe <relative-exe> \
  --work <work-root> \
  --public-key '<trusted-key-spec>'
```

或对指定交接 journal 使用 `--recover` / `--apply`。参数应由可信部署配置生成，不要把用户输入直接拼成命令行。

---

## 14. 扩展与二次开发指南

### 14.1 自定义更新源

实现 `UpdateProvider`：

```cpp
class MyProvider : public relayup::UpdateProvider {
public:
    relayup::Result<relayup::ManifestBundle> fetch_manifest(
        std::stop_token token) override;

    relayup::Result<std::filesystem::path> stage_artifact(
        const relayup::Artifact &artifact,
        const std::filesystem::path &staging_root,
        const relayup::ProgressCallback &progress,
        std::stop_token token) override;
};
```

契约：

- `fetch_manifest()` 返回签名覆盖的原始 payload，而不是重新序列化后的 JSON。
- `stage_artifact()` 将目录统一放到 `staging_root/payload`，普通文件保留文件名。
- provider 负责响应/文件尺寸、size 和 SHA-256 校验；manager 还会在安装前重新检查 payload。
- 必须响应 stop token，预期失败返回 `Error`，不要跨接口抛异常。
- 自定义 provider 仍需遵守 `artifact.url` 的安全语义，不能把清单路径当作任意本地文件授权。

### 14.2 自定义验签器

实现 `SignatureVerifier`。若不支持 key id，可只实现 `verify()`；需要轮换时应覆写 `verify_with_key_id()`。生产环境优先复用 `Ed25519Keyring`，不要从清单加载公钥，也不要在验签失败时返回成功。

### 14.3 自定义 HTTP 传输

`HttpProvider` 构造时可注入 `std::unique_ptr<HttpTransport>`，用于测试或接入宿主网络栈。实现必须：

- 对确定性证书错误使用 `Security` 且 `retryable=false`；
- 对 SPKI pin 和代理认证分别使用 `PinMismatch`、`ProxyAuthRequired`；
- 对瞬时网络/超时设置 `retryable=true`；
- 遵守 `max_body_bytes`、输出文件、超时、取消、代理和 pin 配置；
- 对重定向后的最终 URL 做安全策略约束。

### 14.4 接入自己的 UI

- 控制台或原生对话框：使用 `run_update_flow()` 和 `UpdatePrompt`。
- 自动检查：`AutoCheckScheduler` 只负责触发，回调中投递检查任务。
- WebView：使用 `InstallerUi` 的消息/快照协议和 `InstallerFlow`；页面资源可直接从 `InstallerUi::assets_directory()` 加载，也可用 `RELAYUP_INSTALLER_ASSETS` 覆盖。
- 其他语言：优先走 C ABI，不要手工模仿 journal 或自行启动 updater 参数。

### 14.5 修改协议时的检查清单

1. 更新 `kJournalSchemaVersion` / `kHelperProtocolVersion` / `RELAYUP_ABI_VERSION` / health 或 envelope 版本。
2. 保持旧版本拒绝策略，除非明确实现兼容层；不得静默按新格式解释旧协议。
3. 同步 `tests/vectors/protocol_vectors.json` 及跨实现向量。
4. 更新公开头文件、序列化/解析、参数转发、boot/self-update/helper 和 C ABI。
5. 对 C ABI 只追加字段，并使用 `struct_size` 门控。
6. 增加故障注入和恢复测试，覆盖崩溃点、旧 journal、越权路径和重复请求。
7. 成套发布主程序 SDK、worker、boot 和 helper，避免混部。

---

## 15. 已知边界与未完成事项

以下内容来自当前代码与项目手册，使用时应按最新 CI/真机记录复核：

- journal schema 4 与 helper protocol 4 属于 v0.5.0 里程碑的破坏性协议变更；发布链已落地（`project(...)` 版本 `0.5.0`、`docs/release-notes/v0.5.0.md`），不能再按 0.4.2 的行为解读，也不存在跨版本混部——0.4.2 及更早的二进制仍写 schema 3 / 发 helper v3 请求，与本代组件互拒。其后的 `0.5.1` 是同协议位号的修复版（见 [release-notes/v0.5.1.md](release-notes/v0.5.1.md)），不改变本文对该世代的任何判定。
- 原生 WKWebView/WebView2 宿主嵌入和消息桥 E2E 在手册中标记为未完全验证；浏览器 `?demo=1` 只能证明页面本身。
- 更新器自更新的旧 worker → 新 worker ack 交接已有 CI 三平台真实进程 E2E（`tests/e2e/run_self_update_handoff.sh`：正向让位、交接窗口崩溃注入后由 boot 按 journal 恢复、两条超时降级、暂存映像被占用、反向锚）；仍缺真机一轮。其中"暂存的新 updater 映像正在运行"是平台分化形状：Windows 拒写＝sharing violation（该侧额外钉住映像字节未变、无 ack/abort），Linux 拒写＝`ETXTBSY`，macOS 允许覆写因此回落成静默映像的 ack 超时降级；POSIX 分支只断"不把暂存映像写成截断半份"加事务终态。三侧共同不变量是自更新降级但本次事务照常 `committed`。**已 ack 之后的进程死亡面为有意不覆盖**（2026-12-06 裁，issue #19）：`SelfUpdater::handoff` 在 `src/self_update.cpp:255-257` 一看见 ack 就 `return true` 让位，可观测窗口 ≤ 一个 50 ms 轮询周期，小于剧本每 tick spawn 观测进程自身的成本，击杀竞速在共享 runner 上必输（首笔 `c2aa92b` 的 mac/windows 红即红在这条自设竞速）；该面由"正向让位用例＋journal 唯一真源的 `--recover-pending` 重驱"间接承接，加时序测试缝需动产品码，已裁不做。
- 多 CDN 故障转移和真实网络断点续传主要由假传输单测覆盖，真实公网演练不足。
- Windows Authenticode 真实证书签名尚未完整验证，且**已发布资产实测未签名**：前轮对已发布 PE 的证书目录实测 7/7 为 `RVA=0x0 size=0`（签名 blob 不存在），发布链的 Windows 签名步全部由 secrets 门控（`HAS_PFX`／`HAS_EV_TOKEN`／`HAS_AZURE_SIGNING`），未配置即不执行。证书吊销状态校验按产品裁定**不纳入范围**（`WTD_REVOKE_NONE`，见 [abi-contract.md](abi-contract.md) §2.1），不列为待验证项。杀毒软件锁文件矩阵与系统服务故障矩阵已拆至 issue #20 跟踪，同样尚未完整验证；UAC 一次性提权虽已有真机成功记录，但样本和场景仍有限。
- Windows 不提供 Inno 安装包，仅分发 zip；Inno 列为**待恢复候选**，前置＝issue #12 的真实代码签名证书到位（否则安装包自身的签名口径无法解决）。
- 不提供 Linux deb / AppImage 与系统级安装：理由＝Linux 的服务账户与降权信任模型未定，且当前不在承诺范围（与下条"不承诺 Linux 系统级安装"一致）。出 deb 会连带 `relayup_helper` 的 systemd 单元与 `relayup` 用户/组的打包语义，属设计决策而非脚本工作。
- macOS 发布脚本构建本机 arm64；Intel／分架构产物是**已裁定的待实现项**（按分架构做，非 universal），落地并经 Intel 真机验证前保持"不提供"。
- 不提供完整桌面会话集成，不承诺 Linux 系统级安装。
- `applier.h` 中“执行 v2 事务”的注释属于历史文字，实际 `Journal` 当前只接受 schema 4；阅读时以 `journal.h` 和解析代码为准。

---

## 16. 推荐阅读顺序与文档索引

### 16.1 按目标阅读代码

**第一次理解主更新链路：**

1. [README.zh-CN.md](../README.zh-CN.md)（中文权威稿）的目标、角色和 API 示例；[README.md](../README.md)
   是它的英文精简前门，两者冲突时以中文为准。
2. [update_manager.h](../include/relayup/update_manager.h)：Options、状态和四个主方法。
3. [update_manager.cpp](../src/update_manager.cpp)：check、过滤和状态守卫。
4. [update_manager_stage.cpp](../src/update_manager_stage.cpp)：全量/增量、payload 和 journal。
5. [update_manager_apply.cpp](../src/update_manager_apply.cpp)：进程交接。
6. [relayup_main.cpp](../app/relayup_main.cpp)：worker 启动顺序。
7. [applier.cpp](../src/applier.cpp) 与 [transaction.cpp](../src/transaction.cpp)：可信策略和事务。
8. [transaction_apply.cpp](../src/transaction_apply.cpp)：物化、换入、回滚、提交。
9. [health.h](../include/relayup/health.h) 与 `src/health_*`：健康握手。

**研究网络与产物安全：**

1. [provider.h](../include/relayup/provider.h)
2. [provider_file.cpp](../src/provider_file.cpp)
3. [http.h](../include/relayup/http.h)
4. [http_provider.cpp](../src/http_provider.cpp) / [http_provider_download.cpp](../src/http_provider_download.cpp)
5. [archive.cpp](../src/archive.cpp)
6. [binary_delta.cpp](../src/binary_delta.cpp) / [binary_delta_create.cpp](../src/binary_delta_create.cpp)
7. [verifier.cpp](../src/verifier.cpp) / [envelope.cpp](../src/envelope.cpp)

**研究特权与恢复：**

1. [state-machine.md](state-machine.md)
2. [v4-protocol.md](v4-protocol.md)
3. [helper_protocol.h](../include/relayup/helper_protocol.h) / `.cpp`
4. [helper_config_file.cpp](../src/helper_config_file.cpp)
5. [bootstrap.cpp](../src/bootstrap.cpp)
6. [self_update.cpp](../src/self_update.cpp)
7. [lock.cpp](../src/lock.cpp)、[process.h](../include/relayup/process.h)
8. Windows 专题：[win-relaunch-token-privileges.md](win-relaunch-token-privileges.md)、[win-transaction-file-acl.md](win-transaction-file-acl.md)

### 16.2 现有文档地图

| 文档 | 适用内容 |
|---|---|
| [README.zh-CN.md](../README.zh-CN.md) | 项目总览、API 示例、构建、签名、发布和平台状态（**中文权威版本**） |
| [README.md](../README.md) | 上述内容的英文精简前门；与中文冲突时以中文为准，未覆盖的深层文档见本表其余行 |
| [用户手册](user-manual/README.md) | 面向接入开发者的分步教程与验证状态 |
| [state-machine.md](state-machine.md) | 主管理器、事务、健康、自更新状态和恢复矩阵 |
| [v4-protocol.md](v4-protocol.md) | schema 4、helper protocol 4、保留清单和破坏性升级 |
| [v3-protocol.md](v3-protocol.md) | 统一信封与历史协议台阶 |
| [v2-protocol.md](v2-protocol.md) | 旧协议历史资料，不代表当前可读取 |
| [abi-contract.md](abi-contract.md) | C ABI 字段演进、错误码、所有权和线程模型 |
| [http-provider.md](http-provider.md) | HTTP 重试、续传、状态码和 TLS 设计 |
| [key-rotation.md](key-rotation.md) | 密钥 id、多公钥、轮换和吊销 |
| [linux-single-file.md](linux-single-file.md) | Linux 单文件覆盖形态 |
| [sparkle-alignment.md](sparkle-alignment.md) | 与 Sparkle 更新理念的对照 |
| [release-notes/](release-notes/) | 各版本变更记录 |

---

## 附录 A：一次更新的最小 C++ 调用骨架

```cpp
relayup::UpdateOptions options;
options.product = "myapp";
options.work_root = "/path/to/work";
options.install_root = "/path/to/MyApp.app";
options.updater_exe = "/path/to/relayup_app";
options.relaunch_exe = "Contents/MacOS/MyApp";
options.manifest_public_keys = {"key-id=<base64-public-key>"};

auto keyring = relayup::make_ed25519_keyring(options.manifest_public_keys);
if (!keyring) {
    // 公钥配置错误：不要继续。
    return;
}

relayup::UpdateManager manager(
    options,
    std::make_unique<relayup::FileSystemProvider>("/path/to/feed"),
    std::make_shared<relayup::Ed25519Keyring>(keyring.take()));

auto checked = manager.check("1.0.0", 1);
if (!checked || !checked->available) {
    return;
}

auto staged = manager.download_and_stage(
    checked->info, {}, [](std::uint64_t done, std::uint64_t total) {
        // 投递进度到 UI；不要在工作线程直接操作界面。
        (void)done;
        (void)total;
    });
if (!staged) {
    return;
}

auto receipt = manager.apply_and_relaunch(*staged);
if (receipt) {
    // 更新器/boot 已接管，业务进程必须立即退出。
    std::exit(0);
}
```

新版本启动并完成 UI/主循环初始化后：

```cpp
#include "relayup/health.h"

auto ready = relayup::report_update_ready(/* current build */ 2);
if (!ready) {
    // 未获得健康 ack：不要继续提供服务，退出以触发更新器回滚。
    std::exit(1);
}
```

---

## 附录 B：错误码速查

| 错误码 | 典型含义 |
|---|---|
| `Network` / `HttpStatus` / `Timeout` | 网络、HTTP 状态或超时；是否 retryable 取决于具体错误 |
| `Security` / `PinMismatch` / `ProxyAuthRequired` | TLS/系统信任、SPKI pin、代理认证的确定性失败 |
| `HashMismatch` / `SignatureInvalid` | 产物、树、补丁结果或清单签名不匹配 |
| `InvalidManifest` / `InvalidJournal` | 清单或 journal 字段、身份、协议、保留进度非法 |
| `DowngradeRejected` | 命中主程序或安装阶段的防降级策略 |
| `InvalidState` | manager 调用顺序、policy 或 staging 形态不合法 |
| `Cancelled` | stop token 触发或 manager 已关闭 |
| `PermissionDenied` / `FileLocked` / `DiskFull` | 本地权限、占用、空间或 ACL 问题 |
| `NotFound` / `AlreadyRunning` | 文件/目录缺失或锁已被其他 supervisor 持有 |
| `Unsupported` | 平台或协议不支持，例如沙盒直接安装、旧协议版本 |
| `InvalidPatch` | RLDP2 补丁格式、操作或边界非法 |
| `Internal` | 状态损坏、未初始化、持久化失败或其他内部错误 |

排障时同时使用 `Error::stage`、`Error::retryable`、`Error::sys_error` 和 `Error::message`，不要只根据错误码决定是否自动重试。
