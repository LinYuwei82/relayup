# relayup C ABI 契约

适用版本：`RELAYUP_ABI_VERSION` 5（见 `include/relayup/ffi.h`）。

C ABI 是 relayup 面向 C++ 之外语言的稳定边界：调用方只依赖本文件的约定，
不依赖 C++ 类型、内部头文件或实现细节。

## 1. 稳定性承诺

- 同一 `RELAYUP_ABI_VERSION` 内只做加法：新增函数、新增字段、新增枚举值。
- 删除函数、修改字段语义/类型/顺序、缩小取值范围都属于破坏性变更，必须递增 `RELAYUP_ABI_VERSION`。
- 枚举 `relayup_error_code`、`relayup_state`、`relayup_provider_kind` 与 C++ 侧
  `ErrorCode` / `UpdateState` 的数值保持一致；新增值只能追加在末尾。

## 2. 结构体与字段演进

- 所有带 `abi_version` 的结构体都必须由调用方零初始化，再逐字段填写；
  `abi_version` 填 `RELAYUP_ABI_VERSION`，`struct_size` 填 `sizeof(结构体)`。
- 新增字段一律追加到结构体末尾，不重排、不改变已有字段的类型与语义；保留字段保持 0。
- 读取方按 `struct_size` 判断调用方提供了多少字段；调用方结构体较旧时，新字段按默认值处理。
  因此调用方不能依赖“结构体大小相等”来判定兼容性。
- 字符串统一 UTF-8、以 NUL 结尾；长度另以 `*_len` 给出的数组与字符串指针仅在调用期间借用。

### ABI 5 破坏性变更（0.3.5）

`relayup_options.updater_build`、`relayup_task_info.build`、`relayup_check_result.build` 以及
`relayup_manager_check` / `relayup_manager_skip` / `relayup_report_update_*` 的 build 参数从
`int32_t` 改为 `int64_t`，支持 `202612011501` 这类日期式大数。结构体布局随之变化：宿主必须用
ABI 5 的头文件重新编译，不能复用 ABI 4 时代的二进制结构体；`relayup_abi_version()` 返回 5，
头文件与二进制不一致时启动即被拒绝。

### 与 v3 清单信封（0.4.0）的关系

C ABI 保持 5 不变：`relayup_options` 只暴露 `manifest_url` / `manifest_urls`，清单本身是
v3 统一信封（见 [v3-protocol.md](v3-protocol.md)）还是旧形态都不穿透 ABI。宿主侧无需改动
ABI 调用代码，但发布 feed 必须整套换成信封形态的 `manifest.json`。

0.5.0 的 v4 协议（journal schema 4 / helper protocol 4）同样不动 ABI 位，只在
`relayup_options` 尾部追加保留清单字段，见 §2.3。

## 2.1 平台签名降级开关（0.3.1）

`relayup_options.allow_untrusted_platform_signature`（`int32_t`，追加在结构体末尾）控制平台签名校验模式：

| 取值 | 模式 | 行为 |
|---|---|---|
| 0（默认） | `strict` | 平台签名校验失败即回滚，不启动新版本 |
| 1 | `log_only` | 平台签名校验失败只写入日志与 journal，继续启动新版本 |

- 仅在 `require_platform_signature != 0` 或 `require_signing_identity != 0` 时生效；两者都为 0 时记录为 `disabled`。
- 降级只覆盖“签名本身不可用/不受信”：Windows `0x800B0100`（未签名）、`0x800B0109`（根证书不受信）、
  `0x800B0101`（过期）、`0x800B010C`（吊销）及其他 WinVerifyTrust 失败；macOS `codesign`/公证失败；
  Linux 的“不支持平台签名”。
- **Windows 侧不做证书吊销状态校验**（2026-12-06 产品裁定，issue #12 判据 1 的 A 分支）：平台签名校验以
  `WTD_REVOKE_NONE` 运行（`src/platform_signature.cpp:178`），所以上面的 `0x800B010C`（吊销）只在降级枚举里
  占位，产品路径不会产出该状态。理由＝更新器须在离线或 CRL 拉取失败的环境继续工作；真实风险由清单 Ed25519
  与产物 SHA-256 承担。该项**不列为待验证**，也不得写成"已验吊销"。
- **清单 Ed25519 校验始终是硬门槛**；`require_signing_identity` 要求的证书/Identifier/Team 不一致
  仍然直接失败，不因该开关降级。
- journal 新增四个字段供批次审计：
  `platform_signature_mode`（`disabled`/`strict`/`log_only`）、
  `platform_signature_status`（`verified`/`unsigned`/`untrusted`/`expired`/`revoked`/
  `invalid`/`unsupported`/`not_checked`）、
  `platform_signature_code`（Windows 十六进制码，如 `0x800B0100`）、
  `platform_signature_reason`（可读原因）。同样的内容会写入 `work_root/relayup.log`。
- 风险：开启后，未签名或被篡改的可执行文件仍会被启动，安全性完全依赖清单 Ed25519 公钥与产物 SHA-256。
  仅在供应商没有 Windows 代码签名证书时显式开启；默认必须保持 `strict`。
- 旧调用方的 `struct_size` 截止到 `max_payload_files` 时仍兼容；库只读取 `struct_size` 覆盖的字段。

## 2.2 HTTP 代理与 SPKI pin（ABI 5 追加）

以下字段追加在 `relayup_provider_options` 末尾，旧调用方 `struct_size` 截止到
`request_timeout_ms` 时仍兼容；缺失字段按默认值处理。

| 字段 | 默认 | 含义 |
|---|---|---|
| `spki_pins` / `spki_pins_len` | 空 | SPKI pin 列表；每项为 base64 或 64 位 hex 的 SHA-256(DER SubjectPublicKeyInfo)。任一匹配即通过，支持轮换期多 pin 并存 |
| `proxy_mode` | 0 | 0=Auto（显式字段 > 环境变量 > 系统代理），1=Explicit（仅显式字段），2=Direct（强制直连） |
| `use_system_proxy` | 1 | Auto 模式在无显式/环境代理时是否回退系统代理（macOS/Windows） |
| `http_proxy` / `https_proxy` | 空 | 显式代理地址，格式 `http://host:port`，可内嵌 `user:password@` |
| `no_proxy` | 空 | 逗号分隔的绕过列表，支持 `*`、精确主机、域名后缀、可选端口与 IPv4/IPv6 字面量 |

失败语义：

- pin 不匹配返回 `RELAYUP_ERROR_PIN_MISMATCH`，`retryable=0`；不重试、不换源。
- 代理要求认证返回 `RELAYUP_ERROR_PROXY_AUTH_REQUIRED`，`retryable=0`；框架不做交互式认证。
- 代理不可达为 `RELAYUP_ERROR_NETWORK`（`retryable=1`），按 provider 的重试参数处理。
- 非法代理或非法 pin 配置为 `RELAYUP_ERROR_UNSUPPORTED`，不会静默直连/跳过 pin。

## 2.3 保留清单（0.5.0 追加）

`relayup_options` 末尾追加两个字段，语义与 C++ `ApplyPolicy.preserved_paths` 一致
（协议面见 [v4-protocol.md](v4-protocol.md) §2–§4）：

| 字段 | 类型 | 默认 | 含义 |
|---|---|---|---|
| `preserved_paths` | `const char *const *` | `NULL` | 安装根内需跨换入保留的相对路径（UTF-8）。数组与字符串只在本调用期间借用，库内部复制 |
| `preserved_len` | `size_t` | `0` | 数组长度；`NULL`/`0` 即现有行为 |

- **ABI 位仍是 5**：只做尾部追加，旧调用方 `struct_size` 截止到
  `allow_untrusted_platform_signature` 仍然兼容，缺失字段按空清单处理。
- 条目形状与链接拒绝发生在策略校验：绝对/盘符/UNC、`..`、`.`、非规范形（含尾部分隔符）
  返回 `RELAYUP_ERROR_INVALID_STATE`；条目父链含符号链接/reparse point 同样拒绝。
- 单文件产物（清单 `artifact` 是普通文件、`install_mode=file`）带保留清单即在 stage 阶段判红：
  逐文件覆盖没有"换入后仍是旧内容"的落点，不能静默忽略。
- 库在落盘前把清单归一（剔除空串、字节字典序排序、去重），因此同一申请两次写出的 journal 字节
  相同；宿主无需自行排序。
- 服务模式（helper）里可申请集的上限来自受保护配置 `HelperConfig.preserved_paths`，不由 ABI
  调用方或 journal 决定；越权条目在打开事务时判红。

## 3. 错误码

`relayup_error.code` 取值：

| 值 | 名称 | 含义 | 建议处理 |
|---|---|---|---|
| 0 | `RELAYUP_ERROR_NONE` | 成功 | — |
| 1 | `RELAYUP_ERROR_NETWORK` | 网络失败 | 可重试（看 `retryable`） |
| 2 | `RELAYUP_ERROR_HTTP_STATUS` | 非 2xx 响应 | 可重试时看 `retryable`；否则检查 `sys_error` 与日志 |
| 3 | `RELAYUP_ERROR_HASH_MISMATCH` | 哈希不一致 | 不重试，排查源 |
| 4 | `RELAYUP_ERROR_SIGNATURE_INVALID` | 签名/公钥不匹配 | 不重试，检查公钥与清单 |
| 5 | `RELAYUP_ERROR_DISK_FULL` | 磁盘空间不足 | 清理后重试 |
| 6 | `RELAYUP_ERROR_PERMISSION_DENIED` | 权限不足 | 提权或换安装目录 |
| 7 | `RELAYUP_ERROR_FILE_LOCKED` | 文件被占用 | 关闭占用进程后重试 |
| 8 | `RELAYUP_ERROR_TIMEOUT` | 超时 | 可重试（看 `retryable`） |
| 9 | `RELAYUP_ERROR_CANCELLED` | 已取消 | 用户主动取消，不重试 |
| 10 | `RELAYUP_ERROR_DOWNGRADE_REJECTED` | 拒绝降级 | 检查版本号 |
| 11 | `RELAYUP_ERROR_INVALID_MANIFEST` | 清单无效 | 修复清单 |
| 12 | `RELAYUP_ERROR_INVALID_JOURNAL` | journal 无效/损坏 | 走恢复流程 |
| 13 | `RELAYUP_ERROR_INVALID_STATE` | 状态不允许该操作 | 修正调用顺序 |
| 14 | `RELAYUP_ERROR_NOT_FOUND` | 资源不存在 | 检查路径/URL |
| 15 | `RELAYUP_ERROR_ALREADY_RUNNING` | 已有实例在运行 | 等待或复用 |
| 16 | `RELAYUP_ERROR_UNSUPPORTED` | 当前平台/配置不支持 | 降级能力 |
| 17 | `RELAYUP_ERROR_INTERNAL` | 内部错误 | 上报日志 |
| 18 | `RELAYUP_ERROR_INVALID_PATCH` | 增量补丁无效 | 回退全量 |
| 19 | `RELAYUP_ERROR_SECURITY` | TLS 证书校验失败（确定性错误） | 不重试，检查系统时间、CA 信任库与证书链 |
| 20 | `RELAYUP_ERROR_PIN_MISMATCH` | SPKI pin 不匹配（确定性安全错误） | 不重试、不换源；检查 pin 配置与证书轮换 |
| 21 | `RELAYUP_ERROR_PROXY_AUTH_REQUIRED` | 代理要求认证（407 / 登录失败） | 不重试；配置代理凭据或放行网络 |

- `relayup_error.retryable != 0` 表示同一输入可安全重试。
- `relayup_error.stage` 标识失败阶段（如 check/download/stage/apply），便于打点。
- `sys_error` 保存底层系统错误码（若可用），不保证跨平台含义一致。
- `message` 与 `stage` 归调用方所有，必须用 `relayup_error_free` 释放。

## 4. 内存所有权

- 入参指针（字符串、数组、回调 `user_data`）仅在调用期间借用；库内部会复制，
  调用返回后不得再被库访问。
- 输出中的 `char *`（`relayup_error.message/stage`、`relayup_check_result` 内各字符串）
  由库分配，必须用对应的 `relayup_error_free` / `relayup_check_result_free` 释放；
  不得用 `free()`，也不得跨 ABI 混用分配器。
- `relayup_manager_journal_path` 返回的指针在 manager 销毁或下一次 stage 前有效；
  需要长期保存时必须自行复制。
- `relayup_manager_destroy` 释放管理器及其派生资源；销毁后所有指针失效。

## 5. 回调与线程模型

- `relayup_manager` 不是线程安全的：同一时刻只允许一个线程调用除
  `relayup_manager_cancel` 之外的接口。
- `relayup_manager_cancel` 可从任意线程调用，幂等；用于打断进行中的 check/download。
- `relayup_progress_fn` 在下载执行线程上同步触发：
  - 不得在回调里阻塞（如等待 UI、加锁等待主线程）；
  - 不得重入 manager，也不得在回调中销毁 manager；
  - 需要更新界面时把进度投递到 UI 事件队列。
- 健康握手 `relayup_report_update_ready` / `relayup_report_update_failure` 在新版本进程内调用；
  应在主循环可用后调用一次，并等待返回码。

## 6. 健康握手

- 新版本真正可用后调用 `relayup_report_update_ready(build)`，收到匹配 ack 才返回成功。
- 明确失败时调用 `relayup_report_update_failure(build, reason)`，并在提供服务前退出。
- 错误握手、提前退出、EOF 或超时都会触发回滚；不要用“进程已启动”代替“应用可用”。

## 7. 导出函数清单

`ffi.h` 目前导出以下函数；新增函数只能追加，不得改变已有签名。

| 函数 | 作用 | 所有权与线程 |
|---|---|---|
| `relayup_manager_create` | 单公钥创建管理器 | 返回指针需 `relayup_manager_destroy`；manager 非线程安全 |
| `relayup_manager_create_with_keys` | 多公钥创建管理器（轮换期） | 同上 |
| `relayup_manager_destroy` | 销毁管理器及其派生资源 | 销毁后所有派生指针失效 |
| `relayup_manager_state` | 读取当前 `relayup_state` | 仅同一调用线程 |
| `relayup_manager_cancel` | 取消进行中的 check/download | 可从任意线程调用，幂等 |
| `relayup_manager_check` | 检查更新并填充 `relayup_check_result` | 结果需 `relayup_check_result_free` |
| `relayup_manager_download_and_stage` | 下载并暂存最近一次 check 结果 | 进度回调在下载线程同步触发 |
| `relayup_manager_skip` | 跳过指定 build | 成功后需重新 check |
| `relayup_manager_apply_and_relaunch` | 拉起更新器交接安装 | 成功后调用方必须尽快退出 |
| `relayup_manager_shutdown` | 释放后台资源，保留管理器对象 | 仅同一调用线程 |
| `relayup_manager_journal_path` | 读取最近一次 stage 的 journal 路径 | 借用指针，manager 销毁或下次 stage 前有效 |
| `relayup_version` | 返回库版本字符串 | 静态存储，与 CMake `project()` 的 `VERSION` 一致 |
| `relayup_abi_version` | 返回编译进二进制的 ABI 版本 | 与头文件 `RELAYUP_ABI_VERSION` 比较 |
| `relayup_build_info` | 返回版本/ABI/编译器/平台/架构构建标识 | 静态存储，供宿主校验 SDK 与目标平台 |
| `relayup_report_update_ready` | 新版本可用后报告 ready 并等待 ack | 新版本进程主循环可用后调用一次 |
| `relayup_report_update_failure` | 明确失败时报告并退出 | 同上 |
| `relayup_check_result_free` | 释放 check 结果内字符串 | 只能释放库分配的结果 |
| `relayup_error_free` | 释放 `relayup_error.message/stage` | 只能释放库分配的错误 |

## 8. 变更检查清单

- 新增字段：追加到末尾、置 0、更新本文件与 `ffi.h` 注释、补兼容测试。
- 新增函数：追加到本文件清单与 `ffi.h`，并在 `tests/test_c_abi.c` 或 C++ C ABI 用例中覆盖。
- 新增错误码：只追加数值，更新错误码表。
- 修改既有字段语义/类型/顺序或删除函数：递增 `RELAYUP_ABI_VERSION` 并给出迁移说明。
- 每次 ABI 变更后，运行 `tests/test_security.cpp` 的 C ABI 用例与 `ctest` 中的
  `relayup_c_abi_smoke`，验证结构体、错误码、回调与生命周期约束。
