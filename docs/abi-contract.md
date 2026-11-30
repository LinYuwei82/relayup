# relayup C ABI 契约

适用版本：`RELAYUP_ABI_VERSION` 4（见 `include/relayup/ffi.h`）。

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

## 3. 错误码

`relayup_error.code` 取值：

| 值 | 名称 | 含义 | 建议处理 |
|---|---|---|---|
| 0 | `RELAYUP_ERROR_NONE` | 成功 | — |
| 1 | `RELAYUP_ERROR_NETWORK` | 网络失败 | 可重试（看 `retryable`） |
| 2 | `RELAYUP_ERROR_HTTP_STATUS` | 非 2xx 响应 | 检查 `sys_error` 与日志 |
| 3 | `RELAYUP_ERROR_HASH_MISMATCH` | 哈希不一致 | 不重试，排查源 |
| 4 | `RELAYUP_ERROR_SIGNATURE_INVALID` | 签名/公钥不匹配 | 不重试，检查公钥与清单 |
| 5 | `RELAYUP_ERROR_DISK_FULL` | 磁盘空间不足 | 清理后重试 |
| 6 | `RELAYUP_ERROR_PERMISSION_DENIED` | 权限不足 | 提权或换安装目录 |
| 7 | `RELAYUP_ERROR_FILE_LOCKED` | 文件被占用 | 关闭占用进程后重试 |
| 8 | `RELAYUP_ERROR_TIMEOUT` | 超时 | 可重试 |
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

## 7. 变更检查清单

- 新增字段：追加到末尾、置 0、更新本文件与 `ffi.h` 注释、补兼容测试。
- 新增错误码：只追加数值，更新错误码表。
- 修改既有字段语义/类型/顺序或删除函数：递增 `RELAYUP_ABI_VERSION` 并给出迁移说明。
- 每次 ABI 变更后，用 `tests/test_security.cpp` 中 C ABI 用例验证结构体与回调约束。
