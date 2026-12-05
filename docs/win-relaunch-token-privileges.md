# Windows 重启令牌特权选择（v0.4.1 设计）

对应缺陷：[relayup#2](https://github.com/LinYuwei82/relayup/issues/2)。

一次性 UAC 提权路径在 apply 换入成功后，以桌面用户身份重启应用必然
`CreateProcessAsUserW → ERROR_PRIVILEGE_NOT_HELD(1314)`，事务秒级 `rolled_back`、客户端 exit 8。
本文件定义修复设计：**按调用方令牌特权与会话选择重启 API，二者皆不可用时 fail closed**。

范围与不变更项：journal schema 3、helper protocol 3、health protocol 2、C ABI 5、RLDP2 全部不变；
协议兼容性零影响，属纯缺陷修复版本 **v0.4.1**（裁决见 §7）。

> 追记（2026-12-05）：这份「不变更项」只对 v0.4.1/v0.4.2 成立。0.5.0 的 #5 把 journal schema 升到 4、
> helper protocol 升到 4（新增 `preserved_paths` / `preserved_carried`），本文的重启 API 选择与
> acquisition 逻辑不受影响；规格见 [v4-protocol.md](v4-protocol.md)。

## 1. 根因回顾

`app/helper_main_win.cpp` 的一次性路径经 `ShellExecuteEx("runas")` 起的是**标准 Administrators 过滤
提升令牌**：真机取证（`C:\relayup-verify-2026-12-05\uac-priv.log`）显示该令牌 `SeImpersonatePrivilege`
已启用、`SeIncreaseQuota` 存在但禁用、`SeAssignPrimaryTokenPrivilege` 与 `SeTcb` **完全不在令牌中**。
LSA 授权无法注入 UAC 过滤令牌，故任何"部署期授予特权"的做法（方案 C）在该路径上不成立。

服务路径不受影响：`platform/windows/install-helper.ps1:279` 在 `sc.exe start` 之前经 LSA 授予
`SeImpersonate/SeAssignPrimaryToken/SeIncreaseQuota`，登录令牌带特权，`CreateProcessAsUserW` 可用。

> **dated 复核（2026-12-04，§5.2 判据 3 真机首跑）：上一段的前提被实测推翻。**
> LSA 实时存储确认服务账户五权齐备（`LsaEnumerateAccountRights` 返回
> `SeServiceLogonRight/SeBatchLogonRight/SeImpersonate/SeAssignPrimaryToken/SeIncreaseQuota`），
> 但服务进程令牌里 `SeAssignPrimaryTokenPrivilege` 的 `LUID_AND_ATTRIBUTES` **不含
> `SE_PRIVILEGE_ENABLED`**——"已授予、存在但未启用"。"登录令牌带特权"不等于"特权已启用"，
> `CreateProcessAsUserW` 要求后者。判据 3 因此落到 §2 第 3 行拒绝：客户端 exit 8、journal
> `rolled_back`、helper 日志 `SeAssignPrimaryToken 存在但未启用、SeImpersonate 已启用、会话 0`。
> 补设计见 §3.6。
>
> 取证口径同批修正：`secedit /export` 的 `User Rights` 段对这两个账户**条目缺失**，与 LSA 实时存储
> 直接矛盾（它同时把 `SeImpersonate` 归给 `S-1-5-6`/`S-1-5-32-544`，与实时存储一致），即导出是
> 部分过期快照。特权类取证一律以 `LsaEnumerateAccountRights`（授权侧）+ 令牌属性位（生效侧）为准，
> 不得以 `secedit` 导出判定"授权没生效"。

## 2. 选择规则

探测对象是 **helper 自身进程令牌**，不是被复制的桌面用户令牌。

| # | `SeAssignPrimaryToken` | `SeImpersonate` | 调用方会话 | 选择 |
|---|---|---|---|---|
| 1 | 已启用 | — | 任意 | `CreateProcessAsUserW`（现路径，含子进程显式 SD） |
| 2 | 不在/未启用 | 已启用 | **≠ 0** | `CreateProcessWithTokenW`（一次性 UAC 新路径） |
| 3 | 不在/未启用 | 已启用 | **= 0** | **拒绝**（裁决：fail closed，不回落） |
| 4 | 不在/未启用 | 不在/未启用 | 任意 | **拒绝** |

第 3 行拒绝的理由：`CreateProcessWithTokenW` 的子进程**留在调用方会话**，会话 0 的 GUI 应用成为
无桌面孤儿；④ 修复期已实测服务上下文走该 API 返回 `ERROR_ACCESS_DENIED(5)`。宁可让更新显式失败并
回滚，也不产出"已提交但用户看不见"的状态。第 1 行优先于第 2 行：服务令牌两权齐备，继续走已真机闭环的
管道路径，修复面不波及服务模式。

两条拒绝分支都不做静默降级，也不改事务语义：仍走 `rollback_with_error` → `rolled_back`。

> **dated 修正（2026-12-04）：表的两个特权列读的是 acquisition 之后的状态**，即"已启用"可由
> "已授予但禁用 → §3.6 启用成功"达成，不再只读令牌初始属性位。选择规则本身（四行、优先级、
> 第 3 行拒绝）不变。

## 3. 实现设计

### 3.1 新增内部编译单元

`src/spawn_token_internal.h` + `src/spawn_token_win.cpp`，在 `CMakeLists.txt:120` 的 `WIN32`
分支 `target_sources(relayup_core PRIVATE ...)` 注册。`src/process_win.cpp` 已 386 行，按职责另开文件。

```cpp
namespace relayup::detail {

enum class RelaunchApi { kAsUser, kWithToken, kUnsupported };

// 纯函数：不碰 WinAPI，单测可穷举矩阵（§5.1）
constexpr RelaunchApi select_relaunch_api(bool assign_primary_enabled,
                                         bool impersonate_enabled,
                                         bool caller_interactive);

// GetTokenInformation(TokenPrivileges) + LookupPrivilegeValueW；
// 只有 Attributes 含 SE_PRIVILEGE_ENABLED 才算"已启用"（存在但禁用按 false）
Result<bool> token_privilege_enabled(HANDLE token, LPCWSTR name);

// ProcessIdToSessionId(GetCurrentProcessId(), &sid)；失败按非交互会话处理（fail closed）
Result<bool> caller_in_interactive_session();

// WithToken 分支专用：复制主令牌并改写其默认 DACL（§3.3）
Result<HANDLE> prepare_token_for_with_token(HANDLE primary, const std::wstring &child_sddl);

// 把 select 结果翻译成人类可读拒绝原因，供 §3.5 的错误与日志共用
std::string relaunch_api_unavailable_message(bool assign_primary_enabled,
                                            bool impersonate_enabled,
                                            bool caller_interactive);

} // namespace relayup::detail
```

`caller_interactive` 用 kernel32 的 `ProcessIdToSessionId` 判定，不引入 `wtsapi32` 链接依赖
（`CMakeLists.txt:126` 的 `winhttp bcrypt wintrust crypt32 advapi32 shell32 userenv` 不变）。

### 3.2 `spawn_detached_ex` 的 token 分支

替换 `src/process_win.cpp:261-286` 的无条件 `CreateProcessAsUserW`：

```cpp
if (credentials.windows_token != nullptr) {
    auto sddl = child_process_sddl(static_cast<HANDLE>(credentials.windows_token));  // :172，两分支共用
    if (!sddl) return sddl.error();

    auto api = choose_relaunch_api();                       // §3.1 三件套组合
    if (api == RelaunchApi::kUnsupported)
        return make_error(ErrorCode::PermissionDenied, relaunch_api_unavailable_message(...),
                          "spawn", false, static_cast<int>(ERROR_PRIVILEGE_NOT_HELD));

    startup.lpDesktop = const_cast<LPWSTR>(L"winsta0\\Default");   // 两分支都保留
    if (api == RelaunchApi::kAsUser) {
        // 现状原样：ConvertStringSecurityDescriptorTo... + SECURITY_ATTRIBUTES + CreateProcessAsUserW
    } else {
        auto dup = prepare_token_for_with_token(static_cast<HANDLE>(credentials.windows_token),
                                               sddl.value());
        if (!dup) return dup.error();
        created = CreateProcessWithTokenW(dup.value(), 0, absolute_exe.wstring().c_str(),
                                         command_line.data(), flags, environment_pointer,
                                         cwd.empty() ? nullptr : cwd.c_str(), &startup, &process);
        // 该 API 签名中没有 lpProcessAttributes / lpThreadParameters，故安全主体只能来自 §3.3
    }
}
```

`relaunch_old`（`src/applier.cpp:88`，回滚后重启旧版）与健康等待期的重启共用本函数，无需单独改；
`spawn_detached_ex` 的签名与 POSIX 侧不变，调用点零改动。分支内在 `choose_relaunch_api()` 之前构造
§3.6 的 `EnabledPrivileges` guard，并让 `choose_relaunch_api()` 读 guard 的 acquisition 后状态。

### 3.3 默认 DACL 补偿（WithToken 分支的必要条件）

④ 修复（commit `57d8268`）解决的是"跨用户重启后，服务账户对子进程连
`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` 都被拒"，手段是 `CreateProcessAsUserW` 的显式
`SECURITY_ATTRIBUTES`。`CreateProcessWithTokenW` 没有该参数，子进程对象的 DACL 回落到令牌默认 DACL，
健康侧 `process_start_id()`（`src/process_win.cpp:198`）与 `transaction_child_alive` 会重演同一失败。

补偿做法：把 `child_process_sddl()` 的同一份描述符（`SYSTEM GA` / 桌面用户 GA / helper 自身 SID
`0x101001` = 终止|同步|受限查询）经 `SetTokenInformation(dup, TokenDefaultDacl, ...)` 写入
**复制出来的令牌副本**，再传给 `CreateProcessWithTokenW`。

硬约束：

- **只改副本**，`app/helper_main_win.cpp:desktop_user_token()` 返回的原句柄不得被写默认 DACL；
  单测与真机取证都要断言这一点（§5）。
- `TokenDefaultDacl` 的 `TOKEN_DEFAULT_DACL` 结构持有的安全描述符生命周期必须覆盖
  `CreateProcessWithTokenW` 调用之后（该信息按指针引用，不是拷贝语义），局部对象需保活到分支结束。
- 一次性路径通常 helper 与桌面用户是同一账户（`GA` 已覆盖），副本 DACL 的价值在"另一管理员账号点同意"
  场景；不因此省略。

### 3.4 令牌访问权与 `dwLogonFlags`

`app/helper_main_win.cpp:106` 现在以 `MAXIMUM_ALLOWED` 复制令牌。改为显式掩码，让两条 API 的前置条件在
源头固定且可审计：

```
TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT
| TOKEN_ADJUST_SESSIONID | TOKEN_IMPERSONATE
```

`DuplicateTokenEx` 的 `SecurityImpersonation` + `TokenPrimary` 保持不变（`TokenDefaultDacl` 写入与
`CreateEnvironmentBlock` 都需要这两项性质）。`TOKEN_ADJUST_DEFAULT` 是 §3.3 的必需权，缺失时
`SetTokenInformation` 失败即按拒绝处理并报错，不得跳过 DACL 改写继续启动。

**`dwLogonFlags` 传 `0`（裁决）**：不加 `LOGON_WITH_PROFILE`。用户环境变量已由
`src/process_win.cpp:88-116` 的 `CreateEnvironmentBlock` 以"临时 impersonate 该用户读自己的 hive"方式取得
（低权服务账户直接读注册表环境会 `ERROR_ACCESS_DENIED`），profile 加载只会额外索取特权并引入
`ERROR_LOGON_FAILURE` 风险。若真机验收发现 MyApp 依赖 profile 副作用，再单独裁决翻这个开关，不在本笔顺带。

**同分支的环境块兜底**：现逻辑只在 `environment` 非空时构造环境块（`src/process_win.cpp:239`），
否则子进程继承 helper 自身（提升）环境。一次性路径的 `health_environment()` 恒有 2 项，实际不落空，
但"提升环境泄入 medium IL 应用"是原则问题：本笔把条件改为
`credentials.windows_token != nullptr || !environment.empty()` 一律构造块；构造失败 fail closed。
两分支同时生效，属同一语义收紧，不改变已通过的 service/pipe 路径行为（该路径本就非空）。

> **dated 复核（2026-12-04 19:25，判据 2 轮）**：上面固定的掩码是 `desktop_user_token()` 的**源句柄**权；
> §3.3 复制副本时另有一份 `DuplicateTokenEx` 权（`src/spawn_token_win.cpp:257-260`，现
> `TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT`），当时未照
> `CreateProcessWithTokenW` 的前置条件逐项核。真机二分证其不足：**缺 `TOKEN_ADJUST_SESSIONID` 时该 API 一律
> `ERROR_ACCESS_DENIED(5)`**，补这一位即成功；`TOKEN_QUERY_SOURCE` 单独加无效（`0x9B` 仍 5），补标准
> rights 也无效（`0xF009B` 仍 5）。副本仍需保留 `TOKEN_ADJUST_DEFAULT`——`SetTokenInformation`
> (`TokenDefaultDacl`) 在现掩码下已实测成功，失败点在其后的 spawn。修复按用户裁决**留 v0.4.2（不入 v0.4.1）**，
> 取证细节见 §5.2 同轮块与 §8 风险表新增行。
>
> **dated 闭环（2026-12-04 21:40，v0.4.2 / issue #6 修复轮）**：上面「当时未照 `CreateProcessWithTokenW`
> 逐项核」的副本掩码已补齐——`src/spawn_token_win.cpp:duplicate_token_with_default_dacl()` 的内联四位
> 抽成 `spawn_token_internal.h` 的 `inline constexpr DWORD kWithTokenDuplicateAccess`，其五位掩码即
> §3.3 二分里的成功值 `0x18B`（逐位理由写在该常量的注释里）。仍**不含** `TOKEN_QUERY_SOURCE`（单独加 `0x9B` 实测仍 5）与
> `StandardRightsRequired`（`0xF009B` 实测仍 5），逐位理由写进常量注释。CI 侧两道编译期锚点：
> 位包含断言 `& TOKEN_ADJUST_SESSIONID != 0` 与整值 `== 0x18B`（`tests/test_relaunch_api.cpp` 的
> `#ifdef _WIN32` 段），掩码被回退即 Windows 构建直接失败，不再等真机重启暴露。

### 3.5 错误与取证

两条拒绝分支的 message 必须让真人一眼看出缺哪条特权，例如：

```
提权令牌缺少重启桌面应用所需特权（需 SeAssignPrimaryToken，或交互会话中的 SeImpersonate）；
当前：SeAssignPrimaryToken 不可用、SeImpersonate 已启用、会话 0
```

`ErrorCode::PermissionDenied`、stage `"spawn"`、`detail` 填 `ERROR_PRIVILEGE_NOT_HELD(1314)`。
同时写 `std::cerr` 与 `append_platform_log()`（`src/applier.cpp:114`）——管道路径的经验是消息只落
`<work>/relayup.log`、`*>` 重定向的 client.log 是 0 字节，真人看不到等于没证据。

两分支各打一行启动审计到 `relayup.log`：`relaunch api=create-process-as-user` /
`relaunch api=create-process-with-token`。验收时若日志缺这行，等于该分支未被验证。

> **dated 补记（2026-12-04 21:40，v0.4.2 / issue #6 修复轮）**：上面「缺这行等于该分支未被验证」在
> **失败态**无法区分「未被选中」与「选中但起不来」——`append_relaunch_audit` 只在 spawn 成功后调用，
> §5.2 的 19:25 轮就因此拿不到阶段 3 的 api 行，只能手工重建 v3 请求重放才看到 stderr。本轮按裁决 甲
> 补齐（结构改动，非日志级掩盖）：
> - 选中分支之后的三处失败返回（副本 `duplicate_token_with_default_dacl` 被拒、`CreateProcess*` 未起来、
>   特权还原 fail closed）在 `src/process_win.cpp` 统一追加 `（<api 名>；relaunch privilege acquire: …）`
>   身份后缀，错误串自身即带分支与 acquisition 现场。
> - `src/applier.cpp` 的 `relaunch_old` 与 apply 两处 spawn 失败点在 `return` 之前经
>   `append_relaunch_failure()` 落一行 `relaunch failed: <stage>: <message>` 到 `relayup.log`。
>   失败态从此在平台日志里可复盘，不再只有返回值一条出路。

### 3.6 令牌特权启用（acquisition，2026-12-04 补设计）

Windows 不把 `SeAssignPrimaryToken` / `SeIncreaseQuota` 作为登录时默认启用的特权下发（对照实测：
`ALL SERVICES` 组持有 `SeImpersonate`，故服务令牌里它是已启用的；该组不持有 `SeAssignPrimaryToken`）。
所以**部署期授权只让特权"存在于令牌"，是否启用要进程自己争取**。§3.1 的探测保持只读（纯观测，供审计与
单测），本笔在选择之前插入一步 acquisition。新增符号全在 `src/spawn_token_win.cpp` +
`src/spawn_token_internal.h`（§3.1 已开的两个内部文件），不另开编译单元：

```cpp
namespace relayup::detail {

// 单条特权的采集结果。before/after 都是令牌属性位的实读值（不信 AdjustTokenPrivileges 返回值）；
// requested 表示本次是否请求该权（会话 0 不请求 SeImpersonate）；enabled_by_us 表示由本次启用，
// 必须还原。AdjustTokenPrivileges(token, FALSE, desired, size, &previous, &returned)。
// 绝不尝试启用不在令牌里的权——那属于策略授权，是 install-helper.ps1 的部署期职责，运行期不越界。
// ERROR_NOT_ALL_ASSIGNED 不算调用失败：逐权状态照常返回，由调用方按三态判定。
struct PrivilegeAcquisitionEntry {
    PrivilegeState before = PrivilegeState::kMissing;
    PrivilegeState after = PrivilegeState::kMissing;
    bool requested = false;
    bool enabled_by_us = false;
    std::uint32_t last_error = 0;   // 启用被拒时的 GetLastError，0=无错误
};

struct PrivilegeAcquisition {
    PrivilegeAcquisitionEntry assign_primary;
    PrivilegeAcquisitionEntry increase_quota;
    PrivilegeAcquisitionEntry impersonate;
    // 任一条被本次启用即需要还原；全为原状即 adjusted=0。
    bool adjusted() const noexcept;
};

// 三态文案 + 审计串生成都是纯函数（不含 WinAPI 类型），任意平台可断言。
// 未请求的权用 §3.1 的两态措辞（不在令牌/存在但未启用/已启用）；
// 请求过的权用 未授予 / 已授予→已启用 / 已授予但启用失败（GetLastError=N） / 已启用。
std::string privilege_state_label(const PrivilegeAcquisitionEntry &);
std::string privilege_acquire_audit(const PrivilegeAcquisition &);

// RAII：成功路径必须显式 restore() 并判定返回值（fail closed，见硬约束）；析构只是提前
// 返回路径的兜底——那些路径本就以失败收尾，兜底再失败不改变判定，只追加日志。
class EnabledPrivileges {
public:
    // 只动"已授予但未启用"的权；names 顺序即启用顺序，还原按逆序。
    // owns_token 为真时本对象负责 CloseHandle，且时机在析构还原之后——先关句柄就没法还原。
    static Result<EnabledPrivileges> acquire(HANDLE process_token, std::span<const LPCWSTR> names,
                                             bool owns_token);
    // 生产入口：打开当前进程令牌（TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES），按下面的
    // 两步集合规则启用，返回时 capability() 已是 acquisition 后判定。
    static Result<EnabledPrivileges> acquire_for_relaunch();
    // 选择逻辑读这份 acquisition 后状态，替代 §3.1 probe 的只读观测值。
    const PrivilegeAcquisition &acquisition() const noexcept;
    // acquisition 后状态 + 自身会话组合出的 §2 判定结果。
    const RelaunchCapability &capability() const noexcept;
    std::string audit_text() const;   // relaunch privilege acquire: 之后的部分
    Result<void> restore();           // 幂等；未改写过任何权时直接成功
    EnabledPrivileges(EnabledPrivileges &&) noexcept;
    EnabledPrivileges(const EnabledPrivileges &) = delete;
    EnabledPrivileges &operator=(EnabledPrivileges &&) = delete;
    ~EnabledPrivileges();

private:
    // unconditional 先启；启完仍拿不到 assign_primary 且 fallback 非空（交互会话）才启 fallback。
    // acquire / acquire_for_relaunch 都收敛到这一个实现，观测→启用→重读只走一遍。
    static Result<EnabledPrivileges> build(HANDLE process_token, bool owns_token,
                                          std::span<const LPCWSTR> unconditional,
                                          std::span<const LPCWSTR> fallback);
};

} // namespace relayup::detail
```

`build` 与 §3.1 `probe_relaunch_capability()` 同族：一次 `OpenProcessToken`、启用前后各一次
`GetTokenInformation` 快照，不逐权重穿 LSA；判定与探测共用同一个 `make_capability()`，避免真机
分支和 §5.1 矩阵漂移。

启用集合与顺序，全部落在 §3.2 的 `credentials.windows_token != nullptr` 分支内、
`choose_relaunch_api()` **之前**，guard 存活到两条 `CreateProcess*` 调用返回：

1. 无条件尝试 `SeAssignPrimaryTokenPrivilege` + `SeIncreaseQuotaPrivilege`（后者是
   `CreateProcessAsUserW` 建新登录会话时的配额权，缺它同样以特权类错误失败）。
2. 第 1 步后若 `assign_primary` 仍非"已启用"，且 `caller_in_interactive_session()` 为真，
   再尝试 `SeImpersonatePrivilege`，为 §2 第 2 行 WithToken 创造条件。会话 0 **不启用**
   `SeImpersonate`：§2 第 3 行的语义是"会话 0 只有 Impersonate 也不给重启"，多开一个常驻特权
   只会扩大服务令牌的能力面，不改变判定结果。
3. 两 API 都不可用即按 §3.5 拒绝，`rollback_with_error` 路径不变。

硬约束：

- **只启用、只还原，不强改他人状态**：还原基准是 `PreviousState`，不是"全部置回禁用"。
  本实现只启用 `before=kDisabled` 的权，故还原动作等价于把该权属性位写回 0（仍在令牌、未启用），
  不会用 `SE_PRIVILEGE_REMOVED` 把权从令牌里摘掉。
- **服务模式必须还原**：`app/helper_win_service.cpp` 是常驻进程，反复接客户端；把
  `SeAssignPrimaryToken` 长期开在令牌里等于给服务进程常驻一项跨会话启动能力。本方案的立项前提
  是"不新增任何常驻组件"（§8），令牌能力面同理应按需存在、用完即收。
- **还原失败 fail closed（用户裁定 2026-12-04）**：`CreateProcess*` 返回后必须显式 `restore()`
  并重读属性位确认已回到 `before`。还原失败即把本次重启判为失败：`start_with_user_token` 返回
  `PermissionDenied`，事务照 §3.5 收敛为 `rolled_back` + 客户端 exit 8，日志带
  `relaunch privilege restore failed`。**已接受的代价**：项目立场"绝不强杀业务进程"不变，故新
  进程已经起来时不会被回收，会出现新旧并存在桌面上一段时间，由真人按 §9 处理——宁可用一次可见的
  共存换"服务令牌不残留提权"，不把特权残留当成可忽略的日志噪音。
- 三态必须可判定，`relaunch_api_unavailable_message()` 的文案从现两态（可用/不可用）改为三态：
  `未授予` / `已授予但启用失败（GetLastError=N）` / `已启用`。判据 3 这次能一眼定位，靠的就是
  "存在但未启用"这句；文案退化回布尔就等于把取证难度还回去。
- acquisition 只影响**选择**，不影响事务语义：拒绝仍收敛为 `rolled_back` + exit 8，绝不静默降级。
- 会话 0 不启用 `SeImpersonate`（用户裁定 1）、判据 4 用新建最小权限临时服务账户复现（用户裁定 3）：
  两者都只影响取证形态，不改变 §2 的判定表。

审计行在 §3.5 那条 `relaunch api=` 之前追加一行（同落 `<work>/relayup.log` 与 `std::cerr`）：

```
relaunch privilege acquire: assign_primary=已授予→已启用 increase_quota=已启用 impersonate=未授予 adjusted=1
```

`adjusted=0` 表示令牌原状态即满足（服务模式首次安装后为 1，特权已启用的进程为 0）。§5.2 判据 3 的
取证要求据此扩一条：日志里必须同时有 `relaunch privilege acquire:` 与 `relaunch api=create-process-as-user`，
缺前者等于该分支未被验证。

协议与 ABI 零影响：新增类型（`EnabledPrivileges` / `PrivilegeAcquisition*`）与纯函数都在
`relayup::detail` 内部头，不进 `include/relayup/` 公共面，也不碰 C ABI。唯一的外溢是审计串要经
`spawn_detached_ex` 交给 `applier.cpp` 落 `relayup.log`，沿用 §3.2 已开的 `SpawnedProcess` 取证字段
模式，在同结构追加 `relaunch_privilege_audit`（POSIX 侧留空；纯 C++ 结构，不影响导出符号）。

## 4. 契约与注释变更

- `include/relayup/process.h:22-25`：现有注释断言"`CreateProcessWithTokenW` 只会把子进程放进服务自己的
  会话 0，不可用"。这句在交互会话中不成立，改写为 §2 的选择规则，并保留"服务（会话 0）不可用"作为
  第 3 行的说明。`windows_token` 字段语义不变。
- `include/relayup/process.h:22-25`：注释需补 §3.6——服务模式的 `CreateProcessAsUserW` 依赖**运行期启用**
  特权，部署期授权只保证特权出现在令牌里。原注释把"已授予"当作"可用"描述服务路径，是判据 3 首次真跑
  才暴露的措辞漏洞。
- `docs/state-machine.md`：重启段补"重启 API 由调用方令牌特权（§3.6 acquisition 之后的启用态）与会话决定，
  两权皆缺即回滚"。
- `app/helper_win_common.cpp` 新增 `narrow_utf8`，替换 `app/helper_win_pipe.cpp:50,259` 与
  `app/helper_main_win.cpp:166` 的逐字符窄化（MSVC C4244 的根因，非本轮引入，因这批 TU 重编才暴露）：
  管道名与 SID 当前虽是 ASCII，窄化路径本身是错的，非 ASCII 名字会在日志里被打碎成不可复原的字节串，
  取证时反而对不上真实对象。转换失败返回空串，不抛异常——日志与 `--pipe-check` 输出不应因编码而失败。
- 真机结论倒置修正：**已闭环于 `0b45fc9`**（本笔复核：`README.md:11-14` 与
  `docs/user-manual/06-helper.md:12-16` 已写明"服务命名管道真实替换已验证 / UAC 一次性在 v0.4.0
  未通过（1314）"）。本笔不再重复回写；判据 1 转绿后再单独更新 UAC 那两句的结论态。

## 5. 测试设计

### 5.1 单元测试（进 `relayup_tests_apply`）

`select_relaunch_api` 的 8 组合全矩阵（`(assign, impersonate, interactive)` → 期望枚举），
按 `tests/test_apply_recovery.cpp:116` 既有做法用 `#ifdef _WIN32` 门控，非 Windows 编译单元内为空断言。

Windows 专属断言（真机与 windows-latest CI 跑）：

- `token_privilege_enabled` 对当前进程令牌：`SeChangeNotify` 之类必然存在的权返回 true；
  不存在的权返回 false 且不报错；句柄非法时报错而非误判。
- 提升/非提升两种自身令牌下 `caller_in_interactive_session()` 均为 true（CI 的 windows-latest 是
  交互会话，须实测确认；若 CI 会话形态不符，该断言只作日志不作门禁）。
- `prepare_token_for_with_token`：副本 default DACL 含 helper SID 且 ACE 掩码为 `0x101001`；
  **原句柄的 default DACL 逐字节未变**。

§3.6 acquisition 专属断言（同为 Windows 门控）：

- 三态各自可判：目标权不在令牌 → `kMissing` 且不报错、属性位无变化；已启用 → `adjusted=false`；
  已授予但禁用 → 启用后 `kEnabled` 且 `adjusted=true`。**断言必须重新读回令牌属性位**，
  不接受只看 `AdjustTokenPrivileges` 返回值——`ERROR_NOT_ALL_ASSIGNED` 是部分成功的正常形态。
- 还原不变量：guard 构造前抓基线快照，析构后逐条比对属性位相等；未改动的权不得被回写。
- 不新增能力：acquire 一个不在令牌里的权名之后，令牌的 `PrivilegeCount` 必须不变。
- 载体特权须在测试进程里实测存在（CI 与真机的令牌形态不同，如 `SeIncreaseQuota` 在非提升令牌里可能
  根本不存在）；找不到可用载体时该断言降级为日志并显式记 skipped，不计入绿。
- WithToken 一侧的覆盖（该分支在真机一次性 UAC 上仍是默认落点——提升令牌的 assign 常属"不在令牌"，
  acquisition 无从启用，见 §5.2 的 19:25 块；但 CI 的 ctest 上下文只给非交互判定，故仍需自己造场景）：
  - 纯判定侧（跨平台，`check_with_token_selection`）：构造"只有 `SeImpersonate` 由本次启用、`SeAssignPrimaryToken` 启用被拒(1300)"
    的 acquisition，钉住 `adjusted=1`、审计串原文、以及 acquisition 后位值的判定结果
    （交互 → `kWithToken`，会话 0 → `kUnsupported`）。
  - 令牌侧（Windows 门控，`check_with_token_carrier`）：在进程令牌的 **TokenPrimary 副本**上先把
    `SeImpersonate` 压回未启用（人为造载体），再走完整的启用→acquisition 后判定→还原，断言
    `PrivilegeCount` 前后相等、还原终点即启用前观测值，并**重开真实进程令牌比对状态不变**
    （副本动作不外溢）。这样三步在非交互会话下也被真实执行，而不是落到 skipped 分支。

> **dated 实现说明（2026-12-04）**：三态文案与审计串是纯函数（`privilege_state_label` /
> `privilege_acquire_audit` / 基于 acquisition 的 `relaunch_api_unavailable_message` 重载），
> 断言放在跨平台段，macOS 本机即可跑；`check_privilege_acquisition` 才进 `#ifdef _WIN32`。
> 采集集合是封闭的三条（观测集 = 判定两条 + `SeIncreaseQuota`），传集合外的名字按编程错误报错而非
> 静默忽略，测试用 `SeChangeNotifyPrivilege` 钉住这一点。`PrivilegeCount` 前后相等 + 逐权属性位回到
> 基线 + `restore()` 幂等，是"不新增能力、只还原自己动过的权"的可判定形式。
>
> 2026-12-04 真机补测（Windows 真机，ssh 会话 0，二进制 `relayup_tests_apply.exe`）：
> `with-token carrier: exercised session=non-interactive count=24/24`——启用/判定/还原三步首次在真实
> 令牌对象上跑通（副本载体，`PrivilegeCount` 不变）；同轮的
> `privilege acquisition: skipped carrier (assign=不在令牌 quota=已启用)` 仍说明**生产主令牌**没有可用
> 载体，那条分支要等 §5.2 的判据 3 或会话 1 run 才算覆盖。
>
> **dated 补记（2026-12-04 21:40，v0.4.2 / issue #6 修复轮）**：20:06 轮明确记过「WithToken 载体用例
> 并不真的调用 `CreateProcessWithTokenW`，副本掩码缺陷不可能被 ctest 捕获」。本轮补上这段空白，仍按同一
> 口径分两层：
> - **编译期**（`#ifdef _WIN32`）：`kWithTokenDuplicateAccess` 的 SESSIONID 位包含断言与整值 `== 0x18B`
>   断言，`windows-latest` 一编译就生效，是 CI 门禁。
> - **真启动**（`check_with_token_spawn`，同 `#ifdef _WIN32`）：以 `caller_in_interactive_session()`
>   为门，非交互会话显式记 skipped 不计入绿（CI 的 windows-latest 会话形态未定，故不作门禁）。交互态下
>   正例走生产 `duplicate_token_with_default_dacl` + `CreateProcessWithTokenW` 起 `cmd.exe /c exit 0`，
>   **只有正例是硬断言**（掩码回退即红）。负例用
>   `kWithTokenDuplicateAccess & ~TOKEN_ADJUST_SESSIONID` 复制同样带默认 DACL 的副本，唯一变量是
>   SESSIONID 那一位，结果**只记日志不作门禁**：这里的启动令牌是本进程自己的副本，与真机那个跨用户桌面
>   令牌不同源，"环境没复现位表"不该把测试判红；必要性的证据仍归 §3.3/§8 的真机二分表。

### 5.2 真机验收（对应 issue 判据 1-3）

1. `tests/e2e/run_windows_uac_once.ps1` 出 `UAC_ONCE_OK`：journal `committed`、`new.txt` 换入、
   MyApp 以桌面用户 medium IL 运行（`whoami` / 完整性级别核验）、无残留计划任务，且 `relayup.log` 里
   出现 `relaunch privilege acquire:`，其 `relaunch api=` 取值与该行记录的 acquisition 后状态按 §2
   表自洽。~~固定期望 `create-process-with-token`~~（§3.6 落地后失效，见下方 dated 复核）。
2. `tests/e2e/run_windows_uac_helper.ps1` 三阶段全过出 `WINDOWS_UAC_HELPER_OK`；**并补齐 v0.4.0 那轮
   正向 exit 8 的确因结论**（抓 helper 侧 stderr/relayup.log 原文）——若并非 1314 同根因，另立 issue，
   不在本笔顺手改。
3. 服务路径回归：`tests/e2e/run_windows_service_pipe.ps1` 保持 `SERVICE_PIPE_OK`，且日志显示
   `relaunch api=create-process-as-user`（证明选择规则未波及服务模式）；机器全量 `ctest` 绿。
4. 失败分支也要有一次实测：临时以非交互会话触发第 3 行拒绝（或在能复现的最低配置下核对错误文案），
   确认 fail closed 的落点是 `rolled_back` + exit 8 + 可读日志。

> **dated 复核（2026-12-04，二进制＝本笔 HEAD，源码 1920/1920 SHA-256 与仓内清单一致）**
>
> - 判据 3：**未通过**（结论已由下方 18:47 复核结清）。`run_windows_service_pipe.ps1` 的 `success` 案客户端 exit 8、journal
>   `rolled_back`、无 `relaunch api=` 行；helper 日志给出 §2 第 3 行拒绝原文（"存在但未启用"）。
>   同轮 `case=failure` 报 `install/new.txt disappeared`，**尚未单独归因**，待判据 3 转绿后复看（已复看，见下）。
>   该 run 里 `助手协议版本不匹配` 一行来自剧本自带的帧格式负向探针（`run_windows_service_pipe.ps1:295-305`
>   故意发 `{}`），不计入失败。
>   转绿判据在本笔后扩为：同一次 run 的 `<work>/relayup.log` 里**同时**出现
>   `relaunch privilege acquire:` 与 `relaunch api=create-process-as-user`，且机器全量 `ctest` 绿。
> - 判据 4：**已有一次真实命中，但它是判据 3 故障的副产物**（非主动构造的最低配置），四要素齐
>   （拒绝文案可读 + `rolled_back` + exit 8 + 日志落盘）。按"意外命中须标注污染"的口径，本条**不判结**：
>   §3.6 落地后仍需主动构造一次——服务账户不授予 `SeAssignPrimaryToken`，只留 `ALL SERVICES` 带来的
>   `SeImpersonate`，在非交互会话触发。该构造要临时动本机权限策略，**单独放行**。
> - 判据 1 与判据 2：**未跑**。判据 1 的同意框在安全桌面，须真人处在时间窗内点确认；判据 2 的三阶段与
>   v0.4.0 正向 exit 8 归因待 §3.6 之后一并做。
> - 一次性 UAC 路径的令牌入口不受 §3.6 波及，本轮回读源码确认：其令牌源只有
>   `app/helper_main_win.cpp:93-121` 的 `GetShellWindow()`，会话 0 拿不到 shell 窗口即在 `:203-207`
>   exit 7，**在到达重启 API 选择之前就 fail closed**；全仓 `WTSQueryUserToken` / `LogonUser` 零命中，
>   无第二条令牌入口。管道路径的令牌则来自连接方（`app/helper_win_pipe.cpp:55-86`），与会话窗口无关，
>   这正是判据 3 能走到选择逻辑的原因。
> - **§3.6 落地后对判据 1 的连带影响（实现当日回写，覆盖上面"波及"一说的适用范围）**：acquisition
>   落在 `src/process_win.cpp` 的共享分支里，交互会话的一次性 UAC 助手同样会走。默认策略下
>   `SeAssignPrimaryToken` 授予 Administrators，提升令牌里它是"存在但未启用"，启用后 §2 第 1 行成立，
>   一次性路径因此改走 `create-process-as-user`；`create-process-with-token` 只在 assign 未授予
>   （或启用被拒）且持 SeImpersonate 的交互令牌里才被选中。判据 1 的期望随之改为"审计行与 api 自洽"
>   而非固定值，WithToken 分支的真机覆盖另见 §8 风险行。
> - **载体 run 记账（2026-12-04，§3.6 实现轮，待办不因单测转绿而消解）**：acquisition 的启用/还原分支
>   目前只在**令牌副本**载体上被真跑（§5.1）。生产形态的载体 run 仍缺，判据是日志出现 `adjusted=1`
>   （而非 `carrier=skipped`），二者任一即可结：
>   ① 判据 3 的服务账户 run——服务令牌里 `SeAssignPrimaryToken`/`SeIncreaseQuota` 已授予但未启用；
>   ② 交互会话 1 里手跑 `relayup_tests_apply.exe`——提升令牌里 assign 同样"存在但未启用"。
>   在这之前，判据 3 的 `relaunch privilege acquire:` 门禁只证明"审计行存在"，**不证明启用发生过**；
>   WithToken 的 `api=create-process-with-token` 实测同理需要一次会话 1 且 assign 起不来的 run，
>   §8 风险行给的是它的构造方式，不与本条合并结算。

> **dated 复核（2026-12-04 18:47，判据 3 转绿轮；`relayup_helper.exe` 18:31:28 `4e4d4ce9…`）**
>
> - 判据 3：**通过**。`run_windows_service_pipe.ps1` 出 `SERVICE_PIPE_OK`，`success-result.json`
>   `Problems=[]`、`ClientExit=0`，`case=success PASS`（`states=committed`、无 UAC 同意框）且
>   `case=failure PASS`（`states=rolled_back`、`exit=8`）。本 run 的 `<work>/relayup.log` 里两行同现，
>   审计行为三态 full 文案且带 **`adjusted=1`**：
>   `relaunch privilege acquire: assign_primary=已授予→已启用 increase_quota=已授予→已启用 impersonate=已启用 adjusted=1`
>   ＋ `relaunch api=create-process-as-user`。
> - **载体 run 记账结清（按上面条件 ①）**：生产形态的服务主令牌确实走完了启用与还原，`adjusted=1`
>   而非 `carrier=skipped`；条件 ②（会话 1 手跑 `relayup_tests_apply.exe`）因此不再必需，剩余单测侧
>   记账只有 WithToken 的真机 `api=create-process-with-token`，仍按 §8 风险行单独结算，不与本条合并。
> - **回滚分支同获覆盖（本轮新增观测）**：`helper-work/relayup.log` 里审计对出现**两次**，第二对来自
>   failure 案回滚后的那次重启，内容同为 `adjusted=1` + `create-process-as-user`——§2 的"换入后重启"
>   与"回滚后重启"两条分支的启用/还原都被真机跑过。evidence 内日志副本与源文件哈希不同即源于此：
>   副本是 success 案的时点快照，源文件随后被 failure 案追加，属快照口径差异，不是取证失真。
> - **`install/new.txt disappeared` 归因结清**：该断言（`tests/e2e/run_windows_service_pipe.ps1:646`）
>   检查的是 **success 案**的安装根（`:60` 的 `$install`）。上一轮 success 案自身 `rolled_back`，
>   `new.txt` 从未产生，于是报"消失"——是判据 3 变红的连带产物，非独立缺陷；本轮 success committed
>   后同一条断言直接 PASS，不另立 issue。
> - 判据 1 / 2 / 4 状态不变（未跑 / 未跑 / 待主动构造），§7 的 bump 与 tag 门仍在其后。

> **dated 复核（2026-12-04 19:25，判据 2 轮；`relayup_helper.exe` 同 18:47 轮的 `4e4d4ce9…`，
> `run_windows_uac_helper.ps1` 零改动、远端 sha `e7e8f725…` 与仓内一致）**
>
> - 判据 2：**未通过**。三阶段跑在同一台机的会话 1 提升上下文（`admin-role=True`、`shell-window=65932`、
>   全程无同意框）：阶段 1 安装 OK；阶段 2 负例 OK（客户端 `helper rejected: 提权安装器退出码 6`）；
>   阶段 3 正向 exit 8＝`helper rejected: 提权安装器退出码 1`（apply 失败），journal
>   `state=rolled_back child_pid=0 revision=8`、`install/new.txt=False`、`install/old.txt=True`。
> - **v0.4.0 那轮正向 exit 8 的确因结清：属 1314 同根因族，不另立**。重放当时的 v3 请求得原文
>   `apply 失败: CreateProcess 失败（GetLastError=1314）；回滚前原因：spawn: CreateProcess 失败（GetLastError=1314）`，
>   同轮 `whoami /priv` 的 raw log 副本显示该提升令牌里没有 `SeAssignPrimaryToken` 行、`SeImpersonate` 已启用
>   → §2 第 2 行选中 + §3.5 的 1314 语义，与判据 3 首跑同族。
> - **本轮的新确因不是 1314**：acquisition 在一次性提升令牌上真跑通
>   （`relaunch privilege acquire: assign_primary=未授予 increase_quota=已授予→已启用 impersonate=已启用 adjusted=1`），
>   失败点是 `CreateProcessWithTokenW 失败（GetLastError=5）`＝`ERROR_ACCESS_DENIED`。按第 2 条判据的口径
>   「若并非 1314 同根因，另立 issue，不在本笔顺手改」→ **另立 issue #6，修复落 v0.4.2**（用户裁决）。
> - **这同时证伪 12:22 块"一次性 UAC 路径 acquisition 后改走 `create-process-as-user`"的预期**：本机提升令牌的
>   `SeAssignPrimaryToken` 是三态里的**"不在令牌"**（非"存在但未启用"），acquisition 无从启用，故一次性路径
>   恒落 WithToken。判据 1 与判据 2 因此同被上面这条新缺陷阻塞；判据 3 结论不受影响（服务令牌含 assign，走 AsUser）。
> - **确因定位到 §3.3 的副本掩码缺一位，非环境问题**（scratch 探针二分，未碰仓内代码，数据见 §3.4 末块与 §8 新增行）。
>   同轮排除"令牌用户对目标 exe 无 RX"假设：`install\app.exe` 的 DACL 含 `BUILTIN\Users:(I)(RX)` 且非提权
>   `OpenRead` 成功。
> - **取证缺口（本笔不改，随 issue 走）**：`append_relaunch_audit` 只在 spawn 成功之后调用
>   （`src/applier.cpp:96-102`），spawn 失败时**没有** `relaunch api=` 行，于是 §3.5"缺这行等于该分支未被验证"
>   在失败态无法区分"未被选中"与"选中但起不来"；本轮只能靠手工重建 v3 请求重放才拿到 stderr，而阶段 3 自身的
>   工作树又被剧本 `finally` 删除。改进方向：acquisition/api 审计在**选择之后、spawn 之前**先落一行。

> **dated 复核（2026-12-04 20:06，机器全量 `ctest` 轮；未重编，`relayup_helper.exe` 仍是判据轮的 `4e4d4ce9…`）**
>
> - **结果：9/9 Passed，`Total Test time (real) = 62.77 sec`**，逐条为 `relayup_windows_helper_profile` 0.56s、
>   `relayup_tests_core` 4.25s、`relayup_tests_http` 0.56s、`relayup_tests_archive` 2.25s、
>   `relayup_tests_apply` 8.84s、`relayup_c_abi_smoke` 0.16s、`relayup_fuzz_smoke_manifest` 0.07s、
>   `relayup_fuzz_smoke_archive` 22.12s、`relayup_fuzz_smoke_delta` 23.93s。**不引 run 级结论，只引逐条行。**
> - **验证口径的三件前置（源码＝目标提交、跑的是新产物、测试确实被发现）逐项做齐**：① 源码版本＝目标提交——机上 `src` 的 165 个构建相关文件
>   （`CMakeLists.txt`/`src`/`include`/`app`/`tests`/`platform`/`cmake`/`scripts`）sha256 与本地 `cd7d156`
>   **逐字节 0 失配、0 缺失**，且 `83914f2..cd7d156` 只含本文档（`git diff --name-only` 实核），故该树代码即 v0.4.1 目标；
>   ② 跑的是当时产物——本轮**没有重编**，`relayup_helper.exe=4e4d4ce9…`、`relayup_app.exe=54ec39b7…` 与判据 2 轮相同，
>   18:31 之后树里唯一变化的文件是 `tests/e2e/run_windows_service_pipe.ps1`（18:46，运行期读取、非编译输入，哈希＝仓内版）；
>   ③ 测试确实被发现——`cd build && ctest -N -C Release` 报 `Total Tests: 9`（不在源码根跑，VS 生成器下会假报 0）。
> - **9 项就是 Windows 全集，不是被裁过的子集**：`relayup_sdk_c_consumer` 只在 `if(UNIX)` 注册
>   （`CMakeLists.txt:313`），本机缓存 `RELAYUP_ENABLE_FUZZ=OFF` 只关掉 libFuzzer 目标，`CMakeLists.txt:340` 的
>   三个 fuzz smoke 照常注册并实际执行（archive/delta 各 22–24s 即回放语料的耗时）。
> - **覆盖边界（关键，别把 9/9 当 e2e）**：单独跑 `relayup_tests_apply.exe`（`rc=0`、尾行 `all apply tests passed`）
>   的 stderr 标记为 `relaunch capability: session=0 interactive=false assign_primary=不在令牌 impersonate=已启用 api=`
>   ＋ `privilege acquisition: skipped carrier (assign=不在令牌 …)` ＋ `carrier=skipped count=24/24`
>   ＋ `with-token carrier: exercised session=non-interactive count=24/24`。即：会话 0 里 acquisition 的载体子检查
>   **按设计 skipped**（与上面 19:25 块"提升令牌里 assign 不在令牌"同向），而 WithToken 载体那条虽然 executed，
>   却如 §8 与 issue #6 所记**并不真的调用 `CreateProcessWithTokenW`**——副本掩码缺陷不可能被 ctest 捕获。
>   所以本条只结 §7 的"机器全量 ctest"门，**判据 1 / 判据 2 的验收不因它转绿**。
> - **取证已双处归档**（关账删树前先保住，路径按 §6 口径只留在验证目录与本机证据目录）：机上
>   `C:\relayup-verify-2026-12-05\{ctest-full.log, ctest-N.txt, apply-stdout.txt, apply-stderr.txt, local-manifest.txt, remote-manifest.txt}`；
>   本机 `~/relayup-evidence/win-ctest-cd7d156/`（`ctest-full.log` 1085 B、sha256 前缀 `73f6a869`，与机上大小一致）。
>   PS5.1 的 `2>` 重定向写成 UTF-16，回读须双解码——老坑重现，不当新证据用。

> **dated 复核（2026-12-04 20:31，判据 4 主动构造轮；未重编，产物仍是判据 3 轮的 `4e4d4ce9…`）**
>
> - **放行范围（用户四项全放行）**：① 新建临时账户 `relayup-p4` + 临时服务；② 只对该 SID 撤
>   `SeAssignPrimaryTokenPrivilege`；③ 接受安装器重置 `C:\ProgramData\relayup` 的 DACL；④ 同配置反证复跑。
>   撤权不走 `secedit`/GPO，用 `LsaRemoveAccountRights`（scratch `p4-rights.ps1`，`LsaOpenPolicy` 掩码
>   `0x00F0FFF` 取自 `platform/windows/install-helper.ps1:203` 的已验证值）——按 §8 首行口径，授权只认 LSA 实时存储。
> - **仓内剧本未改**：诊断副本 `run_p4_case.ps1` ＝ `HEAD:tests/e2e/run_windows_service_pipe.ps1` 逐字节相同 +
>   在 `Start-Transcript` 之前**纯插入 11 行**（`diff -u` 一条 hunk `@@ -442,6 +442,17 @@`，11 增 0 删；两端 sha256 同
>   `a68b3736…`、BOM `EF BB BF` 保留、PS5.1 `ParseFile` 0 错）。插入位置在 install 与 ACL 段之后，故除撤权外
>   与正常 run 同序。副本只落在机上验证树的 `tests/e2e/`（剧本按 `$PSScriptRoot` 找 `write_windows_journal.py`，
>   放别处会在参数解析阶段就退出，那一次未进安装、机器状态未变）。
> - **负例＝期望的判红**：`remove_winerror=0` → 独立复枚举 `count=4`（`SeAssignPrimaryTokenPrivilege` 不在列）→
>   `Restart-Service` → 客户端（Medium IL `S-1-16-8192`、会话 1、`WRITE_DENIED`）**`exit=8`**、journal
>   **`state=rolled_back` / `child_pid=0` / `health_passed=false`（schema 3）**、`consent=False`，helper 日志拒绝原文：
>   `apply failed via pipe: 提权令牌缺少重启桌面应用所需特权（需 SeAssignPrimaryToken，或交互会话中的 SeImpersonate）；`
>   `当前：SeAssignPrimaryToken 不在令牌、SeImpersonate 已启用、会话 0；回滚前原因：spawn: …`。工作树未被改动
>   （`install/new.txt` 从未产生、`old.txt` 仍在），`summary.json` 的 11 条 `SuccessProblems` 全是 success 断言的反面。
>   同轮 `case=failure` 报 `install/new.txt disappeared`＝18:47 块已结清的连带产物（新树根本没建），非新缺陷。
> - **反证＝同配置只换是否撤权**：同一 `-ServiceName relayup-p4 -ServiceAccount relayup-p4`、全新
>   `$Root p4ctrl`、同一段插入位置与同一 `Restart-Service`，语义差异只有"对 SID 执行 `LsaRemoveAccountRights`
>   与否"（反证轮只查询断言权还在；另修了我那条断言的写法，见末条，不改机器状态）→ 复枚举 `count=5`、`case=success PASS states=committed exit=0`、
>   `case=failure PASS states=rolled_back exit=8`、**`SERVICE_PIPE_OK`**；事务 `relayup.log` 出
>   `relaunch privilege acquire: assign_primary=已授予→已启用 increase_quota=已授予→已启用 impersonate=已启用 adjusted=1`
>   ＋ `relaunch api=create-process-as-user`。
> - **因果闭合**：两轮同为会话 0 服务、同剧本、同账户生命周期，唯一变量是 `SeAssignPrimaryToken` 在不在令牌里，
>   结果从 `create-process-as-user`＋`committed` 翻到拒绝＋`rolled_back`。因此本轮的拒绝**归因于缺权**，
>   不是会话 0 非交互性顺带挡住——§2 第 3 行与 §3.5 的 fail-closed 链（拒绝原文可读→回滚→`child_pid=0`→exit 8）
>   在真机成立。**判据 4 通过**。反证同时复验了判据 3 的 acquisition 分支在临时账户下仍为 `adjusted=1`。
> - **拒绝态的取证边界（新事实，别与 19:25 块的缺口重复记账）**：拒绝路径**不落** `relaunch privilege acquire:`
>   与 `relaunch api=` 两行——`src/process_win.cpp:231-232` 的 acquisition 串只写 `std::cerr`，进事务日志要靠
>   `src/applier.cpp:83-88` 的 `append_relaunch_audit`，而它只在 spawn 成功返回后被调（`src/applier.cpp:99`）。
>   所以 relayup.log 侧看不到任何特权字样，判据 4 的日志证据只有 helper 日志那行拒绝原文＋LSA 复枚举。
>   审计前移（选择之后、spawn 之前先落一行）仍按 19:25 块的口径随 issue #6 一并做，本笔不改代码。
> - **两态与三态文案是两条路径，不是矛盾**：拒绝消息走 `RelaunchCapability::unavailable_message()` 的 2 参重载
>   （`requested=false`，`src/spawn_token_internal.h:151-159`）→ 用 §2 的两态措辞 **`不在令牌`**；
>   acquisition 审计走 `privilege_state_label()` 的三态分支。本轮实测两行都按此呈现，验收时不要把
>   "拒绝消息为何不写`未授予`"当成不一致。
> - **卸场（回滚步骤按卸载脚本的真实默认值核过）**：剧本 `finally` 的自动卸载不带 `-ServiceName`
>   （`tests/e2e/run_windows_service_pipe.ps1:716` 只传 `-Destination`，默认名 `relayup-helper`）→ 对
>   `relayup-p4` 无效；且服务在跑时二进制被锁、`Remove-Item` 抛错被 `catch` 吞掉，`C:\Program Files\relayup`
>   与服务都还在——即 lesson「清理脚本自打完成标记不算数」的重现。故手工
>   `uninstall-helper.ps1 -ServiceName relayup-p4`（**不带 `-RemoveAccount`**：那会删共享 `service.credential`
>   与整个 `C:\ProgramData\relayup-profile` 根）。后置对照基线快照：`relayup*` 服务 0、本地账户只剩
>   `relayup-helper`/`relayup-helper2`、`relayup_helper` 进程 0、`C:\Program Files\relayup` 已删（回到基线的"不存在"）、
>   `C:\Users\relayup-p4` 的 ProfileList 注册随账户移除、`icacls C:\ProgramData\relayup` 仍是
>   `NT AUTHORITY\SYSTEM:(F)` + `BUILTIN\Administrators:(F)`（与基线同，故 ③ 实为空操作）、
>   `service.credential` 仍 `98eaf073…214b`/262 B 未动、两个既有账户各 5 条 LSA 权与基线逐条相同。
>   **残项**：`C:\Users\relayup-p4` 与按机器名后缀的第二份画像目录，因 `UsrClass.dat` 被画像缓存占用删不掉，
>   移入 §9。
> - **本轮我自己的剧本自伤（不掩盖）**：反证脚本首跑误抛 `p4 control: right unexpectedly missing`，根因是把
>   `$array -notmatch 'x'` 当谓词用——它是过滤器，返回未匹配的那批元素即真值；证据文件本身显示 `count=5` 含该权，
>   产品侧无异常。改成 `-not ($array -match 'x')` 后复跑才拿到上面的绿。首跑的 `p4c` 目录只到"安装＋服务 Running"，
>   未跑任何用例，已随卸载清场。
> - **归档**：机上 `C:\relayup-verify-2026-12-05\{p4-negative.out.txt, p4-control2.out.txt}` 与
>   `p4\success\evidence\*`、`p4ctrl\success\evidence\*`（含 `p4-revoke.txt`、`p4-verify.txt`）；本机
>   `~/relayup-evidence/win-p4-judgment4/`（`relayup-helper.log` sha256 `5264152c…`、`journal.json` `6a550195…`、
>   `summary.json` `852bf89c…`）与 `~/relayup-evidence/win-p4-control/`（`relayup-helper.log` `cabe1ed4…`、
>   `journal.json` `c0baa43f…`）。原文一律以 UTF-8 取回本地读，不用 cp936 控制台回显。

> **dated 复核（2026-12-05，判据 2 归因翻案轮；产品码与机器权限策略均未动）**：19:25 块把判据 2 的红归到
> #6 的副本掩码，本轮同上下文二分**推翻该归因的充分性**——`0x18B` 是必要前提，不是判据 2 的门。
>
> - **参数轴无残留问题**：同一提权会话 1、同一令牌来源（`S-1-16-12288`、`elevationType=2`、assign
>   `未授予`/`gle=1300`），14 组 `DuplicateTokenEx` 掩码 × `dwLogonFlags` 组合全部 `ok=True gle=0`；
>   链路轴两例（`LOGON_WITH_PROFILE` 与不带）亦全绿。位→gle 对照表与两块剧本输出已归档
>   （`~/relayup-evidence/win-p7-bisect/`，含 `MANIFEST.txt` 与失败/假红轮原文）。
> - **真因在映像可读性**：事务换入的新载体带的是**暂存区（`work_root`）的受限 DACL**——桌面用户在里头
>   没有读执行位，`CreateProcessWithTokenW` 在映像映射阶段即 `ERROR_ACCESS_DENIED(5)`。干净 ACL 轴四态
>   实测：`无用户 ACE→5` / `仅 0x200a9→5` / `0x1200a9 RX→0` / `icacls /reset 继承→0`。
>   产品侧真实现场同形：`helper --config --request` 报 `CreateProcessWithTokenW 失败（GetLastError=5）`，
>   换入的 `rejected\app.exe` DACL 无 Users 项。
> - **AsUser 与 WithToken 一绿一红的差异已结清（19:25 块留的未解项）**：e2e 剧本在 `install-helper`
>   把 work root 锁成"服务可写、用户不可读"（`platform/windows/install-helper.ps1:339`）之后，又给暂存区的
>   祖先补了 `Users:(OI)(CI)RX`（`tests/e2e/run_windows_service_pipe.ps1:435`），`Set-Acl` 把它传播进
>   `helper-work`，于是暂存树白拿 Users。**生产没有这一步**，所以服务模式在真机上同样会落地一棵
>   标准用户起不来的树——此前每一轮"服务模式绿"都被这层掩盖。严重度因此高于原判据 2 本身。
>   其中"服务模式换入后起进程失败 → 回滚"这一形态是按机制推断，**尚待剥掉掩盖的判据 A 首跑坐实**
>   （掩盖机制本身有 `install-helper.ps1` 的 `$AllowUsersRead` 分支与 §4 现场 ACL 佐证，不是猜测）。
> - **归属**：修复在 applier/事务放置侧，不在重启 API 与权限策略；设计与判据见
>   [win-transaction-file-acl.md](win-transaction-file-acl.md)（判据 0 只读探针先于实现验收）。
>   #6 保持 open，两条 dated 追加：`#issuecomment-7416800213`（归因翻案，当时留的 AsUser 未解项）与
>   `#issuecomment-7418805096`（结清 AsUser＝剧本掩盖、服务模式生产影响、纯继承来源的设计修订）。
>
> 本块只改**归因与范围**：判据 3（acquisition）与判据 4（服务侧 fail-closed）的绿不受影响，
> v0.4.1 已发布的事实也不受影响——被改写的是"判据 1/2 只等 #6 掩码"这一条预期。

Windows 侧无法在 macOS 交叉编译验证（`ring`/MSVC 依赖同理），上述分支的首次真跑以真机与
windows-latest CI 为准；本地只做 `cmake --build` 语法级确认。

## 6. 脚本与剧本

`run_windows_uac_once.ps1` / `run_windows_uac_helper.ps1` 的 BOM 与非 ASCII 修复已在 `165bd74` 落仓，
本笔**只有 `run_windows_service_pipe.ps1` 改了取证门禁**：success 案的 `successProblems` 追加两条
（`relaunch privilege acquire:` 与 `relaunch api=create-process-as-user` 必须同现于本 run 的日志集合），
并把事务 work 目录递归找到的 `relayup.log` 一并复制进 evidence（按事务目录名重命名，避免同名覆盖）。
判据 3 因此由脚本判绿而非人眼读日志——按"以产物判绿"的口径，取证要求写进判定才算数。
`run_windows_uac_once.ps1` / `run_windows_uac_helper.ps1` 零改动（判据 1 的期望改在本文，不改剧本）。
若为取证需要临时导出 `whoami /priv`，只在 evidence 目录留文件、不改判定逻辑。
PS5.1 的三条老坑照旧适用：子脚本 `exit 1` 不中断父脚本、以产物而非退出码判绿、含中文的 .ps1 必须
UTF-8 带 BOM（本笔编辑后已复核脚本首三字节仍为 `EF BB BF`；剧本语法只能在 Windows 侧 `ParseFile`
实测，macOS 本机无 PowerShell）。

> **dated 补记（2026-12-04，判据 3 两轮实测）**
>
> - **`ParseFile` 语法通过 ≠ 运行时正确**：首跑红的直接原因不是产品，而是本笔为取证新增的取证语句本身——
>   `@(Get-ChildItem -LiteralPath … -Recurse -Filter relayup.log` 换行后接 `-ErrorAction SilentlyContinue)`，
>   PS5.1 在 `@(...)` 里不把它当续行，运行时把 `-ErrorAction` 当新命令报 `CommandNotFoundException`，
>   于是 `success-result.json` 没写出、failure 案整段没执行（`e2e-exit=1` 但日志只到 success 案）。
>   Windows 侧 `ParseFile` 当时报 `parse-errors=0`。教训：**多行管道/参数一律收成单行**，剧本改动以
>   产物（结果 JSON 存在且 `Problems` 为空）判绿，退出码与语法检查都不算。本笔已改回单行并重传校验哈希。
> - **三态语义只在 raw log 副本里保真**：`Convert-SafeText`（`:90-93`）把非 ASCII 净化为 `?`，所以
>   `success-result.json` 内嵌的 `RelaunchAudit` 中文三态全部变成问号。读判据必须看随 evidence 复制的
>   `*-relayup.log` 原始副本——只读 JSON 会把 `已授予→已启用` 与 `已启用` 混成同一串 `?`，判定失效。
>   控制台同理：ssh/PowerShell 输出层的乱码不代表日志字节坏了，本轮已以 scp 取回后按 UTF-8 校验。

## 7. v0.4.1 发布计划（裁决：进 v0.4.1）

协议零变更，故 v0.4.1 是纯补丁版，升级顺序与 v0.4.0 相同（同版本协议，直接换二进制即可；已安装的
系统级 helper 无需因协议重装，但建议随二进制更新）。

1. 代码与设计文档分两 commit；提交与推送仅在明示用词时执行，且双推 gitee(origin) + github。
2. `scripts/bump-version.sh` 把 `CMakeLists.txt:3` 的 `VERSION 0.4.0` 升到 `0.4.1`，并同步
   `README.md:5` 与 `.github/workflows/ci.yml` 中的版本声明（`scripts/preflight-release.sh:97`
   `check_version_refs` 会核这三处；bump 不改写示例与历史锚点，`README.md:761` / `:949` 的历史发布示例
   保持 v0.4.0）。
3. 新增 `docs/release-notes/v0.4.1.md`：只写"一次性 UAC 提权路径重启失败（1314）修复 + 重启 API 选择
   规则"，并注明协议版本不变、产物清单同 v0.4.0（Windows 仍为未签名 zip，Authenticode 待办状态不变）。
4. `scripts/preflight-release.sh` 需 0 失败/0 警告后再打 tag。
5. 发布链沿用既有主路径：推 `v0.4.1` tag → `release.yml` 构建段全绿 → 按预授权
   `workflow_dispatch` publish（macOS 产物按设计 skip）→ 本机 `scripts/package-macos.sh
   --version v0.4.1 --output dist/v0.4.1` 后 `gh release upload` 补传三件 → Gitee 镜像资产核对补齐。
6. 真机验收（§5.2）必须先于 tag：v0.4.0 的 Windows 资产不含本修复，发布说明不应让人误以为已含。

> **dated 复核（2026-12-04）**：判据 3 首跑未过（§5.2），根因见 §3.6。**§3.6 未落地并复跑判据 3 转绿之前，
> 不 bump、不 tag、不写 v0.4.1 发布说明**。第 3 条的发布说明范围届时需从"一次性 UAC 重启失败修复"扩为
> "一次性 UAC 与服务模式重启特权启用（acquisition）"，两处路径同属"令牌持有特权但未启用"这一类根因。
>
> **dated 复核（2026-12-04 18:47）**：§3.6 已落地（`7ffb9c2`，设计回写 `4439c51`），判据 3 已转绿并结清
> 载体 run 记账（§5.2）。发布说明范围因此按上面第 3 条扩写执行。**剩余门只剩判据 1（真人点击同意框）、
> 判据 2（三阶段 + v0.4.0 正向 exit 8 归因）、判据 4（最低配置主动构造，需单独放行改权限策略）**；
> 三条未结之前仍不 bump、不 tag、不写发布说明。

> **dated 复核（2026-12-04 19:25）**：判据 2 未过，且确因是一条**新缺陷**（WithToken 副本掩码缺
> `TOKEN_ADJUST_SESSIONID`，见 §5.2 与 §8）。按用户裁决该修复**留 v0.4.2、不入 v0.4.1**，于是 §5.2 的
> 判据 1/2 在 v0.4.1 口径下不可能转绿。发布范围待裁，二选一：
> ① v0.4.1 继续等 WithToken 修复（判据 1/2 保持为门，bump/tag 顺延）；
> ② 把 v0.4.1 的交付范围收缩为"服务模式 acquisition（判据 3 已绿）＋ §2 选择规则"，判据 1/2 与该修复一并
> 移入后续版本，同时改写第 3 条发布说明口径并显式声明**一次性 UAC 提权路径在 v0.4.1 仍未闭环**（否则发布
> 说明会让人误以为 §1 根因在全路径已修）。
> 裁定之前照旧：**不 bump、不 tag、不写发布说明**；第 6 条"真机验收先于 tag"不因收缩而豁免——收缩只改变**宣称范围**，不会把未验的分支记成已验。
>
> **dated 裁决（2026-12-04 19:40）**：上面两案选 **② 收缩**，WithToken 掩码修复落 **v0.4.2**（issue #6）。
> 据此本节的门与范围改为：
>
> - **v0.4.1 交付范围**＝服务模式（系统级 helper / 命名管道）重启特权 acquisition + §2 选择规则。验收门留
>   判据 3（已绿）、判据 4（服务侧 fail-closed 主动构造，仍需单独放行改权限策略）、机器全量 `ctest`；
>   **只有判据 1 / 判据 2 连同 #6 移入 v0.4.2**（二者同落 WithToken 路径，被该缺陷阻塞），不再是 v0.4.1 的
>   bump/tag 前置。
> - **第 3 条发布说明口径按此改写**：不得写"一次性 UAC 提权路径重启失败（1314）修复"——该路径在 v0.4.1
>   仍不通（acquisition 之后落 `CreateProcessWithTokenW` 的 5，见 §5.2）。改为"服务模式重启令牌特权启用
>   （acquisition）修复 + 重启 API 选择规则"，并显式加一条已知问题：**一次性 UAC 提权路径的重启在
>   v0.4.1 仍未闭环，修复与验收随 v0.4.2（#6）**。#2 因此保持 open 到 v0.4.2，不在本轮关单。
> - 第 6 条"真机验收先于 tag"按 ② 的解释执行：收缩的是**宣称范围**，判据 3 已真机验收的事实不变；未验的
>   分支从"门"改记为"已知问题"，不是把未验当已验。
> - 本轮结清：判据 2 的 v0.4.0 正向 exit 8 归因（1314 同根因族，§5.2）。仍开：判据 4 主动构造（**仍属
>   v0.4.1 门**，需单独放行改权限策略）、#6 修复与判据 1/2（v0.4.2）、§9 关账清理。

> **dated 复核（2026-12-04 20:06，"机器全量 `ctest`"门结清）**：19:40 裁决块所列三门的现状＝判据 3 已绿（18:47 轮）、
> **机器全量 `ctest` 已绿（Windows 真机 9/9，明细与覆盖边界见 §5.2 末块）**、判据 4 仍待放行。因此
> **v0.4.1 的 bump/tag 前置只剩判据 4 一项**；`ctest` 绿只结这一道门，不给判据 1/2 背书（§5.2 末块已写明
> WithToken 载体的单测并不实际调用 `CreateProcessWithTokenW`，掩码缺陷归 #6 与真机 e2e）。
> 另记一处**勘误**：19:25 块的末句在 `cd7d156` 转写时被截断（停在"收缩只是把"），本轮补全为"收缩只改变宣称范围，
> 不把未验记成已验"——语义与该块本意、19:40 块第 3 点一致，属断句修复，不改任何范围裁定。

> **dated 复核（2026-12-04 20:31，"判据 4 主动构造"门结清）**：19:40 裁决块所列三门至此全绿——判据 3（18:47 轮）、
> 机器全量 `ctest`（20:06 轮，Win 真机 9/9）、**判据 4（本轮，临时账户撤 `SeAssignPrimaryToken` 的负例＋同配置反证）**。
> 构造与卸场的逐项证据、取证边界、残项见 §5.2 末块。**因此 v0.4.1 的 bump/tag 前置已无未结门。**
> 范围照旧收缩，本条不扩张宣称：判据 4 结的是"服务侧缺权 fail-closed 链"，**不给 `api=create-process-with-token`
> 背书**（该分支至今无成功样本，与判据 1/2 同阻塞于 issue #6，落 v0.4.2）；发布说明仍不得写"一次性 UAC 已修"。
> 下一步＝版本号、发布说明、资产，按 §7 既有顺序走，提交与推送另等指令。

> **dated 复核（2026-12-04 21:11–21:21，发布闭环记账）**：三门全绿后按本节顺序执行到资产补齐，逐条对账：
>
> - **第 2 条的 bump 走工具**，产出 4 处声明（`CMakeLists.txt:3`、`README.md:5`、手册首页标题与
>   「手册验证基线」）。工具本身先单独修了一笔 `7758d7d`：它原先要求改写 `docs/v2-protocol.md` 的
>   「当前版本 0.3.9」——该文件第 3 行已声明「本文已被取代（0.4.0 起）」，那句是 v2 适用末版的历史锚，
>   不是仓库现行版本声明；手册侧匹配串写作文件中不存在的「当前仓库版本：X」。两处叠加使脚本必然
>   `exit 1` 且不写任何文件——对照结果：0.4.0 的版本串是折在 feat 提交 `1bde92a` 里的（其正文第 15 行
>   「版本 0.3.9→0.4.0」），没有独立 bump 提交，`7758d7d` 之前该工具也没有能跑通的迹象。
>   历史锚已改述为「RLDP2（v2 适用至 0.3.9）」消掉歧义来源。
> - **第 1 条的两 commit 分笔**：`7758d7d`（bump 工具，code）＋ `753d713`（版本号、发行说明、
>   Windows 状态口径 8 处，docs）。双推后两端 `ls-remote --heads` 同为 `753d713`。
> - **第 4 条满足**：正式 `scripts/preflight-release.sh` 失败 0 / 警告 0（此前的两条警告就是未提交与
>   未推送本身）。annotated tag `v0.4.1` 对象 `dc8cf6f65a8980a7b876cfd82e0be47b3ae71f66` → 提交
>   `753d713669eb6db881a7e4eb39aed1d852e3919b`，双推后 GitHub 与 Gitee 两个 SHA 逐字节相同。
> - **CI 按 per-job 判读**（不以 run 级结论收口）：tag 构建 run `47339174380` 的
>   `corresponding source` / `package (windows)` / `package (linux)` success，`publish (manual)` 与
>   `package (macos)` 按 `release.yml` 设计 skipped；main 的 CI run `47339081695` 6/6 success
>   （含真实 HTTPS feed E2E、ASan+UBSan、独立源码包归档构建）。
> - **第 5 条的 dispatch**：run `47340491446` 的 `publish (manual)` success → GitHub Release 非草稿、
>   `publishedAt=2026-12-04T13:06:38Z`，正文与 `docs/release-notes/v0.4.1.md` 逐字节等值
>   （唯一差异是 `gh ... --jq '.body'` 在取回端补的结尾换行）。
> - **第 5 条「补传三件」按实际资产面更正为 5 件**：CI 那批只有 10 件（source / windows / linux 三产物 +
>   `sdk-linux` / `sdk-windows` + 各自 SUMS），macOS 侧缺 `relayup-v0.4.1-macos-arm64.tar.gz`、
>   `relayup-v0.4.1-macos-arm64.dmg`、`SHA256SUMS-macos.txt`、`relayup-v0.4.1-sdk-macos-arm64.tar.gz`、
>   `SHA256SUMS-sdk-macos.txt`。**照「三件」执行会停在 13 件**，与 v0.4.0 的 15 件资产集不齐平——
>   漏的是 macOS SDK 那一组两件。SDK 用 `scripts/package-sdk.sh --no-build --version v0.4.1
>   --platform macos --output dist/v0.4.1` 复用同一次 Release 构建产出，脚本自带
>   `SHA256SUMS-sdk-macos.txt`；须在 `package-macos.sh` 结束后再跑（两者共用 `build-release`）。
> - 本机公证链留痕：`package-macos.sh` 打出「公证记录校验通过：7 个 CDHash」、`stapler` staple+validate
>   通过、`spctl` 判 `accepted source=Notarized Developer ID`；上传后 GitHub 侧共 **15 件**
>   （CI 10 + macOS 5），与 v0.4.0 的资产名集合完全齐平，且 macOS 5 件尺寸与本机产物逐件相符。
> - Gitee 镜像：release id `1407733`。正文文字与仓内说明相同，唯一差异是少文件末尾那个换行
>   （`gitee-mirror.yml` 用 `body=$(… | python3 -c 'print(...)')` 取值，命令替换会剥掉结尾换行）；
>   GitHub 侧正文则与 `docs/release-notes/v0.4.1.md` 逐字节相同。
> - **镜像由 `gitee-mirror.yml` 异步执行，且附件清单在它自己下载那一刻定死**：本次 dispatch
>   run `47340585122` 的 `Download published assets` 于 `13:06:57Z→13:06:59Z` 完成，而 macOS 5 件
>   是 `13:07:29–30Z` 才落到 GitHub，所以那一轮 `dist/` 只有 CI 的 10 件，跑到结束也只会有 10 件。
>   该脚本对同名同大小附件直接 `skip`（文件级续传，幂等），故 macOS 补传的正确做法是等这轮结束后
>   **按同一 tag 再 dispatch 一次** `gitee-mirror.yml`，由它只补缺失的 5 件，而不是本机另走一套上传。
>   dispatch 只需 `GITEE_TOKEN` 已在仓库 secrets 里（本机凭据在 `~/.config/release/gitee.env`，0600，
>   不入库、不入日志）。收口判据取「两端各 15 件」。对照：v0.4.0 的 Gitee 镜像最终为 15 件
>   （含 10 MB 级 `source.tar.gz`）。**入库件数递增需要时间**（Gitee 上传吞吐实测 10 MiB 约
>   17–38 KiB/s），某次查询少于预期不等于同步失败。
> - 本节三门与第 1-6 条至此结清。**仍开**：判据 1/2 与 #6 修复（v0.4.2）、§9 关账清理。
> - **dated 台账（2026-12-04 21:25）**：GitHub 里程碑 `v0.4.2`（编号 `#1`；建之前 `milestones` 列表为空，
>   v0.4.1 无里程碑）挂入 `#2 / #3 / #4 / #5 / #6`，回读 open=5。**未设 `due_on`**——仓内没有对 v0.4.2 的
>   时间承诺记录，不凭空造期限。issue #2 标题按 acquisition 之后的现状收窄为「换入后重启应用失败
>   （1314 成因已由 §3.6 acquisition 结清，残项归 #6）」，并追加一条 dated 评论（指针式，取证真源仍是
>   本文件 §5.2 与 §7，不在 issue 里复制正文）；#2 保持 open，其验收判据 1/2 随 #6 关闭。
>   #3 / #4 / #5 归入该里程碑属本轮台账裁决，交付边界仍以各条正文与后续裁决为准。
> - **dated 复核（2026-12-04 21:55，两端资产齐平与哈希核平）**：发布链收口。
>   - **齐平判据达成**：GitHub 15 件，Gitee `attach_files` 15 件，两端名字集合完全相同（无重名、
>     无单侧多缺件），逐件字节数相同。第二轮镜像 run `47346832611` completed success；两轮之间
>     没有任何本机手工上传，全部由工作流按同名同大小跳过后续传缺失件。
>   - **件数只能取 `attach_files`，读 `release.assets` 会假绿**：Gitee 的 `releases/tags/<tag>` 里
>     `assets` 混入平台自动生成的 `v<tag>.tar.gz` / `v<tag>.zip`（`browser_download_url` 指向
>     `/archive/refs/tags/`），且该端点的 `size` 为 `null`。实测对照：v0.4.0 齐平时 `assets=17` /
>     `attach_files=15`；v0.4.1 在只传完 13 件时 `assets` 就读到 15，看着像齐平。齐平终态是
>     `attach_files=15` 且 `assets=17`。
>   - **哈希三点闭合，且不必回拉 GitHub**：GitHub 资产 API 带服务端 `digest` 字段，15 件都有取值。
>     其中 8 件二进制的 digest 与各自 `SHA256SUMS-*.txt` 的内文声明逐件相等；两个 SDK 在「平台 SUMS」
>     与「SDK SUMS」里的声明也互相一致（`4f4c953f…` / `6a748149…`）。Gitee 侧则逐件下载实算 SHA-256，
>     15 件（含 7 份 SUMS 本体）全部与 GitHub digest 相同、字节数与 API `size` 相同，无失败件。
>     macOS 三件因此是本机产物 → GitHub → Gitee 三点同值：`relayup-v0.4.1-macos-arm64.tar.gz`
>     `c3d6a0fba35f9d34…`、`relayup-v0.4.1-macos-arm64.dmg` `1eff9dc5601739c6…`、
>     `relayup-v0.4.1-sdk-macos-arm64.tar.gz` `9c2cff3c79ec0312…`。**本条把上文「macOS 5 件尺寸与本机
>     产物逐件相符」升级为哈希级结论**，原句保留作为当时的取证强度记录。
>   - **Release 与 tag 的口径**：GitHub Release 的 `target_commitish` 记的是创建时所用分支（`main`），
>     不随 tag 收紧；权威 linkage 是 annotated tag 对象 `dc8cf6f65a8980a7b876cfd82e0be47b3ae71f66`
>     （`git cat-file -t` = `tag`）→ 提交 `753d713669eb6db881a7e4eb39aed1d852e3919b`，两端一致。
>     `v0.4.1` 之后 main 上的四笔文档提交（`6eb9254` / `2825244` / `0767363` / `1a8986f`）不入本发布物。
>   - 取证口径附记：首轮用 `curl -sSL -o` 批量取 7 份 SUMS，其中 2 份**静默没落盘而整条命令退出 0**，
>     一度被误读成「linux/windows 产物没有校验和声明」；按产物存在性与件数判绿才发现。校验脚本自身
>     也要按产物判，不能按退出码判。
>   - 发布链至此全部结清。**仍开**：判据 1/2 与 #6 修复（已挂里程碑 v0.4.2 `#1`）、§9 关账清理。

> **dated 复核（2026-12-05，v0.4.2 发布链准备轮；本笔不改代码）**
>
> - 判据 2 的门已由 §8「换入实体保留暂存区受限 DACL」一行结清：#6 的副本掩码修复经真机同上下文二分
>   判为**必要非充分**（补齐后 `CreateProcessWithTokenW` 仍报 5，14 组掩码 × `dwLogonFlags` 全绿而
>   产品现场仍红）；真因在 applier/放置侧，修复与验收见
>   [win-transaction-file-acl.md](win-transaction-file-acl.md) §4/§5/§7——服务模式换入实体现已带
>   `BUILTIN\Users:(I)(RX)`、审计 `users=0x001200a9` 且无 `failed=1`，撤权负例停在 `materializing`，
>   真实跨卷的纯继承来源整份重放。**本节 §5.2 的判据 2 三阶段本身仍未跑过**：门清了不等于分支绿。
> - 判据 1 与判据 2（＝ACL 稿的判据 B）塌缩为同一轮真人操作：会话 1、由人点掉一次性 UAC 同意，
>   读盘期望＝审计行与所选 api 自洽（一次性提升令牌的 assign 属「不在令牌」，acquisition 无从启用，
>   故期望仍落 `relaunch api=create-process-with-token`）＋ journal `committed`＋客户端 exit 0。
>   该行至今零成功样本，因此 v0.4.2 发布说明显式不宣称一次性 UAC 已修，§8 的 WithToken 两行按此口径
>   保持开账。**tag 未创建**：等这一轮真机绿。上述读盘期望现已写进
>   `tests/e2e/run_windows_uac_once.ps1` 的 Finish 段（审计行、`relaunch api=`、privilege acquire、
>   换入根与 exe 的 `BUILTIN\Users` 四项断言），该轮由剧本自行判红判绿，不再靠肉眼读日志。
> - 交付边界沿用 2026-12-04 21:25 的里程碑裁决：v0.4.2 门＝#6 验收（判据 A/C 与跨卷已绿、B/1 待真人）
>   ＋发布链；#2/#3/#4/#5 归 v0.4.3，不阻塞本版。**2026-12-05 13:5x 版本位改裁**：同轮评审把
>   #5 的保留清单 `preserved_paths` 与 #3 的 app 层 argv 收口**一并纳入本批**，两者带来
>   journal schema 3→4 与 helper protocol 升版两项**不兼容**改动，故该批载体由 v0.4.3 改为 **v0.5.0**，
>   设计稿随之改名 [v0.5.0-feed-and-layout-hardening.md](v0.5.0-feed-and-layout-hardening.md)；
>   v0.4.2 的交付边界本身不变（仍是 #6 验收＋发布链，已闭环），原文保留。

> **dated 复核（2026-12-05 11:42，判据 B/1 真机转绿；本笔不改代码）**
>
> - 上面「该行至今零成功样本」已过期：Windows 真机在真人点掉一次性 UAC 同意后跑通，剧本 Finish 段自行
>   判结输出 `UAC_ONCE_OK`，四项断言全过——`transaction acl staged: source=install-root
>   users=0x001200a9 entries=3/3 inherit=0`（无 `failed=1`、无 `users=absent`）、
>   `relaunch api=create-process-with-token`、`relaunch privilege acquire: assign_primary=未授予
>   increase_quota=已授予→已启用 impersonate=已启用 adjusted=1`、换入根 `BUILTIN\Users:(OI)(CI)(RX)`
>   与 `MyApp.exe` 的 `BUILTIN\Users:(I)(RX)`。终态 journal `committed`（revision 9）、客户端 exit 0、
>   `install/new.txt` 就位且 `old.txt` 已挪进事务目录。§8 的 WithToken 两行据此从「没有成功样本」
>   改口为「选中与成功均已实测」，原文保留作取证强度记录。
>   同一节的字面要求"MyApp 以桌面用户 medium IL 运行"取自换入侧落盘的 `whoami /groups`（剧本只采集
>   不断言，`tests/e2e/run_windows_uac_once.ps1:237`）：`Mandatory Label\Medium Mandatory Level` 且
>   `BUILTIN\Administrators` 呈"只用于拒绝的组"，即过滤后的桌面令牌——这一条是人工核读项，不是绿标记的一部分。
> - 这一轮的载体是真机重编后的 0.4.2 二进制（版本证明＝`relayup_c_abi_smoke` 对
>   `RELAYUP_EXPECTED_VERSION` 的断言随全量 ctest 9/9 通过，而非字符串 grep），故成功样本直接归属 v0.4.2
>   交付物，不需要再以「源码相同但宏未翻」打折。
> - 前两轮红的三次投法（11:21 / 11:25 / 11:31）形状相同，归因保留在 §5.2：同意框满 120 秒被 Windows 自动取消，
>   与人工点「否」在产品码同为 `Cancelled`→exit 7。本轮把 Prepare 与点击的间隔压到秒级才区分开——
>   **判据 1 的验收前提是真人已在屏幕前，不是先投任务再喊人**。
> - v0.4.2 的 #6 验收门（ACL 稿判据 A/B/C 与跨卷）连同本节判据 1 至此结清，发布链已成套双推。**tag 已在
>   本地建好**指向 `26b4c01`，**仍未推**——推 tag 即触发 `release.yml` 构建段，等明令再走；推完才回头写
>   本节与 §7 的发布状态。
> - 口径边界，别把本轮读成"§5.2 判据 2 结清"：ACL 稿把判据 B 标注成"即原判据 2"，取的是**实质**
>   （WithToken 分支的成功样本），而本节判据 2 的字面载体 `run_windows_uac_helper.ps1` 三阶段
>   （`install-helper.ps1` 安装＋未签名客户端负例＋正向提交）**至今未跑过**。二者是否同一道门属待裁项，
>   不在本笔顺手收口；判据 2 里"补齐 v0.4.0 正向 exit 8 确因"的半条已另行结清（1314 同根因）。
> - **2026-12-05 12:1x 追记：上面那条"待裁"已由用户裁定，且三阶段字面载体已真机跑通一轮。** 裁定＝
>   `run_windows_uac_helper.ps1` 三阶段算 v0.4.2 的门；载体换到第二台 Windows 真机，剧本修掉两处自查缺陷
>   （`Stop` 下原生命令 stderr 变终止错误、journal 只在安装树内查找而事务按 `work_root` 落在
>   `%ProgramData%`）后终轮出 `WINDOWS_UAC_HELPER_OK`：负例 `helper rejected: 提权安装器退出码 6` 加
>   客户端 exit 8、被拒根未被碰，正向 journal `committed` 加审计 `users=0x001200a9`。于是判据 2 的字面
>   载体与 ACL 稿判据 B 的实质样本不再分叉。仍保留的边界只有一条：该轮按最高权限投递、客户端继承提权
>   令牌，**全程没有同意框**，"真人点同意"的证据仍只有按受限权限投递的 `run_windows_uac_once.ps1` 一轮，
>   两者不得合并写成"UAC 全流程已验"。
> - 取证现场（含各日志、快照与逐文件清单）只留在本机私有归档目录，不入库；归档里的日志原文带机器本地
>   账户 SID 与完整路径，引用本文时不得复制那些字段。

## 8. 风险与未决

| 项 | 处置 |
|---|---|
| 服务令牌里 `SeAssignPrimaryToken` **已授予但未启用**（2026-12-04 真机命中，判据 3 因此红） | §3.6 acquisition 运行期启用 + 还原；`secedit /export` 不可作授权判据（与 LSA 实时存储矛盾），取证只认 `LsaEnumerateAccountRights` + 令牌属性位 |
| `AdjustTokenPrivileges` 对不含该权的令牌必然失败，不能被当作"授权丢失"重试 | 只启用已存在于令牌中的权；三态文案区分 `未授予` / `已授予但启用失败(N)` / `已启用`，失败即 §3.5 拒绝，不循环不降级 |
| 常驻服务长期持有 `SeAssignPrimaryToken` 扩大能力面 | `EnabledPrivileges` 是 RAII，`CreateProcess*` 返回即按 `PreviousState` 逆序还原并实读属性位复核；还原失败 fail closed（本次重启判失败 → `rolled_back` + exit 8），已在桌面的新进程按"绝不强杀业务进程"不回收，代价见 §3.6 |
| `CreateProcessWithTokenW` 对 `TokenPrimary` + `SecurityImpersonation` 副本是否报 `ERROR_BAD_IMPERSONATION_LEVEL` | §3.4 已固定掩码；列为真机首验项，若失败则副本改 `SecurityImpersonation`→按 API 文档要求的级别重取，不改变选择规则。**2026-12-04 判据 2 轮实测：不报 1346**——副本复制与 `SetTokenInformation(TokenDefaultDacl)` 均成功，失败在其后的 `CreateProcessWithTokenW`，错码 5 |
| **WithToken 的副本 `DuplicateTokenEx` 掩码不足**（2026-12-04 判据 2 轮真机命中，`src/spawn_token_win.cpp:257-260`） | 缺 `TOKEN_ADJUST_SESSIONID` 时 `CreateProcessWithTokenW` 恒 `ERROR_ACCESS_DENIED(5)`；实测二分：`0x8B`/`0x9B`(+QUERY_SOURCE)/`0xAB`/`0xBB`/`0xDB`/`0x9F`/`0xF009B` 全失败，`0x18B` 起成功，`TOKEN_ALL_ACCESS` 与叠加 `LOGON_WITH_PROFILE` 亦成功 → 最小充分集即补 `TOKEN_ADJUST_SESSIONID` 一位。修复**落 v0.4.2（issue #6）、不入 v0.4.1**（用户裁决），本笔不改代码；影响面＝一次性 UAC 路径的判据 1/2 全阻塞，服务模式 AsUser 分支不受波及。**2026-12-04 21:40 更新（v0.4.2 修复轮）**：代码已落——副本掩码抽成 `detail::kWithTokenDuplicateAccess`（`0x18B`），配 §3.4 末块的编译期位断言与 §5.1 `check_with_token_spawn` 的真启动正/负例；本行为当时记录，保留原文。**真机 `api=create-process-with-token` 成功样本仍未取**，判据 1/2 待该轮验收。**2026-12-05 归因翻案**：该行"最小充分集即补 `TOKEN_ADJUST_SESSIONID` 一位"只成立到"必要"为止——同上下文二分证明补齐后 `CreateProcessWithTokenW` 仍 `gle=5`，14 组掩码 × `dwLogonFlags` 全绿而产品现场仍红，门在下面的"落地文件访问权"一行；#6 的修复本身保留（缺它连副本都建不出来），但发布说明与 issue 措辞不得把判据 2 的绿记在它名下。**2026-12-05 11:42 成功样本已取**：一次性 UAC 同轮出现 `relaunch api=create-process-with-token` ＋ `adjusted=1` ＋ journal `committed`（§7 末块），上面「仍未取」一句就此结清；判据 B 的绿仍归落地文件访问权那一行，不归本掩码修复名下 |
| **换入实体保留暂存区（`work_root`）的受限 DACL，桌面用户无读执行位**（2026-12-05 同上下文二分命中，判据 2 的真因；亦即服务模式的生产缺陷） | 同卷 `MoveFileExW` 保留对象自身安全描述符、不按新父重算继承，而 `install-helper.ps1:339` 故意不给 work root 授予 Users → 落地树无 Users。修复在 applier/事务放置侧：换入前把旧安装根的显式 DACL 重放到新载体，设计、判据与验收见 [win-transaction-file-acl.md](win-transaction-file-acl.md)；e2e 祖先 `Users:(OI)(CI)RX` 的掩盖同批拆除。**不改 `install-helper.ps1` 的授权形状、不给 `work_root` 放宽** |
| `SetTokenInformation(TokenDefaultDacl)` 在提升令牌上是否被拒 | 需 `TOKEN_ADJUST_DEFAULT`；被拒即 fail closed 并给明确文案，绝不"跳过 DACL 直接启动" |
| 不带 profile 时 MyApp 依赖 session 侧副作用 | 观察 §5.2 第 1 案；有依赖再单独裁决 `LOGON_WITH_PROFILE` |
| acquisition 让一次性 UAC 路径也满足 §2 第 1 行，`CreateProcessWithTokenW` 分支失去默认真机覆盖 | 覆盖范围显式收窄：WithToken 只在"assign 未授予/启用被拒 + 持 SeImpersonate"的交互令牌里被选中，属可选分支。§3.3 的副本 DACL 改写由 §5.1 `check_token_duplicate_dacl` 在 CI 与真机双覆盖；本笔不为它保留第二条默认真机路径，也不为此推迟 AsUser 修复。若验收要求实测 WithToken，须按判据 4 的方式另建一个不授 `SeAssignPrimaryToken` 的交互账户，单独放行。**2026-12-04 更新**：单测侧已补 §5.1 的 WithToken 两例（纯判定 + 令牌副本载体），保证该分支不会被静默丢证；真机 `api=create-process-with-token` 仍需一次会话 1 且 assign 起不来的 run，见 §5.2 载体 run 记账。**2026-12-04 判据 2 轮更新**：该分支的"选中"已在真机确证（一次性提升令牌的 assign 属"不在令牌"，acquisition 无从启用，故恒落 WithToken），但停在上面那行新缺陷，`api=create-process-with-token` 至今**没有成功样本**；判据 1/2 与之同因阻塞。**2026-12-05 11:42 更新**：该分支的选中与成功都已实测——一次性 UAC 真人轮出 `UAC_ONCE_OK`，同轮审计为 `api=create-process-with-token` ＋ `assign_primary=未授予` ＋ `adjusted=1`，journal `committed`、客户端 exit 0；"没有成功样本"这句就此过期，原文保留 |
| windows-latest CI 无法覆盖 UAC 交互会话 | 该分支只能真机验；CI 覆盖编译与 §5.1 单测矩阵 |
| 一次性路径与"不装服务、不建常驻件"的设计宣称 | 本方案不新增任何常驻组件（方案 B 的 SYSTEM 代跑被否决即为此） |

## 9. 关账后清理（用户已裁"关账再说"）

- Win 真机：本地账户 `relayup-helper` 与 `C:\Users\relayup-helper.*` 画像目录、
  `C:\Program Files\relayup` 空目录。
- Win 真机（判据 4 轮新增残项，2026-12-04 20:31 记账）：`C:\Users\relayup-p4` 与按机器名后缀的第二份
  画像目录因 `UsrClass.dat` 被画像缓存占用删不掉（账户与 ProfileList 注册已随卸载移除，注册表侧无残留），
  需等缓存释放或重启后删；机上 scratch 集合 `C:\relayup-verify-2026-12-05\{p4-rights.ps1, p4-teardown.ps1,
  run_p4_case.ps1, p4-negative.out.txt, p4-control*.out.txt, p4\, p4c\, p4ctrl\}` 与验证树内的两个剧本副本
  `src\tests\e2e\run_p4_{case,ctrl}.ps1`（证据已双处归档，删前不必再留）。
- Debian13 真机：`~/relayup-https-165` 构建目录与 ossutil。
- 凭据：RAM 子用户 `relayup-e2e` 的 AccessKey 禁用/删除（v0.4.0 https-e2e 已闭环，AK/SK 全程 env 注入
  未落盘）。
- 手册截图 `docs/user-manual/images/02-sign-verify.png` 仍是 v2 时代形态，需真人终端重拍。
- 手册终端截图（`01-keygen` / `02-sign-verify` / `03-demo` / `04-delta` / `05-integration` /
  `06-helper` / `12-sign-invalid`）的像素里带本机用户名＋主机名与构建路径，2026-12-05 已按位图模板
  打码（遮盖提示符里的本机用户名＋主机名，以及构建目录的绝对路径串，含 `export PATH=` 与
  `RELAYUP_UPDATER=` 两行赋值）。**重拍仍是终态**：打码只保证字节级与像素级都读不出这两类串，不改变截图仍是真机事实。
  未遮盖项按性质保留：`--client-team-id` 是随发布产物公开的 Team ID，`/tmp/relayup-manual-*` 是手册
  示例目录，均不属本机指纹。四张 `NN-ui-*.png` 是安装器页面渲染，无终端文本。

## 10. §9 清理执行状态（2026-12-05 13:2x–13:5x 追记，本笔不改代码）

- **第一台 Windows 真机：§9 上面前两行的 Win 残项已执行清理**。7 个 `relayup-e2e-*` 计划任务、12 个
  scratch/验证目录（含 `C:\relayup-verify-2026-12-03` 与 §9 第二行记的 `C:\relayup-verify-2026-12-05`
  集合）、`C:\Program Files\relayup`、2 个 `%ProgramData%\relayup*` 目录、2 个本机服务账户全部移除；
  后置盘点 `tasks=0 / users=0 / svc=0 / c_root=0 / d_root=0 / programdata=0`，本轮部署的取证与清理剧本
  也一并撤走（机侧无残留脚本）。327 件取证（约 435 KB）与 `%ProgramData%\relayup` 残段只在机外私有归档，
  **不入库**；`service.credential` 故意不归档。该机上一处与本项目无关的虚拟磁盘未触碰，只读核实仍在。
- **残项收缩为一类：4 个画像目录需重启后才能删**。`C:\Users\relayup-helper*` 与
  `C:\Users\relayup-p4*` 的 `NTUSER.DAT`（含 `.LOG1/.LOG2`、`.TM.blf`）由系统持有，三级尝试均被拒——
  `Remove-CimInstance Win32_UserProfile` 报占用、`takeown /r` + `icacls /reset /t` + `\\?\` 前缀仍
  `STILL`、**SYSTEM 上下文的 `reg unload HKU\<sid>` 也返回「拒绝访问」**。结论：本机不可解，只能重启后
  `rmdir`；不做进程强杀换取可删性。顺带清掉 15 条 `ProfileList` 僵尸条目（目录已不存在者，按
  `ProfileImagePath` 反查），注册表侧剩 2 条与在世画像对应。附带的方法坑：`\\?\` 前缀是删 AppleDouble
  尾点名（`._.`）的唯一可行路径；`robocopy /MIR` 空镜像回退必须显式 `/R:0 /W:0`，否则默认百万次重试挂死；
  非交互提权会话里 `Get-ChildItem HKU:\` 会空枚举，判 hive 是否挂载要认 `Win32_UserProfile.Loaded`。
- **第二台 Windows 真机：仅 `%ProgramData%\relayup` 两文件未清**（`install.log` 89 B、
  `service.credential` 262 B），无账户/任务/服务/画像目录。未删，等明令。这两件是卸载器在 v0.4.2
  之外的小残留，属 0.5.0 候选项（[v0.5.0-feed-and-layout-hardening.md](v0.5.0-feed-and-layout-hardening.md)
  §5 的落点与提交切分未含，若要收需先裁进范围）。

> **追记（2026-12-05 晚，0.5.0 口径二进制）**：上面 §8 两行里"成功样本"的记账再补一格——同一台 Windows
> 真机换成 0.5.0 口径（journal schema 4 / helper protocol 4）重编后，一次性 UAC 真人同意轮再次给出
> `relaunch privilege acquire: assign_primary=未授予 … adjusted=1` ＋ `relaunch api=create-process-with-token`
> ＋ journal `committed`（`schema: 4`、`revision 9`、客户端 exit 0），同轮 `transaction acl staged:
> source=install-root users=0x001200a9 entries=3/3 inherit=0`；三阶段安装器剧本也重跑绿并带同一条 WithToken
> 审计，但那轮客户端在脚本内继承提权令牌、`consent` 全程为 0，不构成同意框证据。判据归属不变：WithToken
> 分支的成功同时依赖 #6 的副本掩码与事务落地文件的访问权（后者见 win-transaction-file-acl.md），单记其一
> 都会把另一条链的验收丢掉。
