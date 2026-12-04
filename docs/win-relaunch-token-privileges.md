# Windows 重启令牌特权选择（v0.4.1 设计）

对应缺陷：[relayup#2](https://github.com/LinYuwei82/relayup/issues/2)。

一次性 UAC 提权路径在 apply 换入成功后，以桌面用户身份重启应用必然
`CreateProcessAsUserW → ERROR_PRIVILEGE_NOT_HELD(1314)`，事务秒级 `rolled_back`、客户端 exit 8。
本文件定义修复设计：**按调用方令牌特权与会话选择重启 API，二者皆不可用时 fail closed**。

范围与不变更项：journal schema 3、helper protocol 3、health protocol 2、C ABI 5、RLDP2 全部不变；
协议兼容性零影响，属纯缺陷修复版本 **v0.4.1**（裁决见 §7）。

## 1. 根因回顾

`app/helper_main_win.cpp` 的一次性路径经 `ShellExecuteEx("runas")` 起的是**标准 Administrators 过滤
提升令牌**：真机取证（`C:\relayup-verify-2026-12-05\uac-priv.log`）显示该令牌 `SeImpersonatePrivilege`
已启用、`SeIncreaseQuota` 存在但禁用、`SeAssignPrimaryTokenPrivilege` 与 `SeTcb` **完全不在令牌中**。
LSA 授权无法注入 UAC 过滤令牌，故任何"部署期授予特权"的做法（方案 C）在该路径上不成立。

服务路径不受影响：`platform/windows/install-helper.ps1:279` 在 `sc.exe start` 之前经 LSA 授予
`SeImpersonate/SeAssignPrimaryToken/SeIncreaseQuota`，登录令牌带特权，`CreateProcessAsUserW` 可用。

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

`relaunch_old`（`src/applier.cpp:78`，回滚后重启旧版）与健康等待期的重启共用本函数，无需单独改；
`spawn_detached_ex` 的签名与 POSIX 侧不变，调用点零改动。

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

## 4. 契约与注释变更

- `include/relayup/process.h:22-25`：现有注释断言"`CreateProcessWithTokenW` 只会把子进程放进服务自己的
  会话 0，不可用"。这句在交互会话中不成立，改写为 §2 的选择规则，并保留"服务（会话 0）不可用"作为
  第 3 行的说明。`windows_token` 字段语义不变。
- `docs/state-machine.md`：重启段补"重启 API 由调用方令牌特权与会话决定，两权皆缺即回滚"。
- 真机结论倒置修正（上一轮已闭环但未回写，与本笔同批）：
  - `README.md:11-12`——服务命名管道真实替换**已验证**（pipe9 + commit `57d8268`）；
    文件占用与真实跨卷**已验证**（FILE_LOCK_OK / CROSS_VOLUME_OK）；UAC 一次性提权在 v0.4.0 二进制上
    **未通过**，本笔修复后重验。
  - `docs/user-manual/06-helper.md:14`、`docs/user-manual/09-platform-and-limits.md:11`、
    `docs/user-manual/README.md:48` 状态表同步。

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

### 5.2 真机验收（对应 issue 判据 1-3）

1. `tests/e2e/run_windows_uac_once.ps1` 出 `UAC_ONCE_OK`：journal `committed`、`new.txt` 换入、
   MyApp 以桌面用户 medium IL 运行（`whoami` / 完整性级别核验）、无残留计划任务，且 `relayup.log` 里
   出现 `relaunch api=create-process-with-token`。
2. `tests/e2e/run_windows_uac_helper.ps1` 三阶段全过出 `WINDOWS_UAC_HELPER_OK`；**并补齐 v0.4.0 那轮
   正向 exit 8 的确因结论**（抓 helper 侧 stderr/relayup.log 原文）——若并非 1314 同根因，另立 issue，
   不在本笔顺手改。
3. 服务路径回归：`tests/e2e/run_windows_service_pipe.ps1` 保持 `SERVICE_PIPE_OK`，且日志显示
   `relaunch api=create-process-as-user`（证明选择规则未波及服务模式）；机器全量 `ctest` 绿。
4. 失败分支也要有一次实测：临时以非交互会话触发第 3 行拒绝（或在能复现的最低配置下核对错误文案），
   确认 fail closed 的落点是 `rolled_back` + exit 8 + 可读日志。

Windows 侧无法在 macOS 交叉编译验证（`ring`/MSVC 依赖同理），上述分支的首次真跑以真机与
windows-latest CI 为准；本地只做 `cmake --build` 语法级确认。

## 6. 脚本与剧本

`run_windows_uac_once.ps1` / `run_windows_uac_helper.ps1` 的 BOM 与非 ASCII 修复已在 `165bd74` 落仓，
本笔预期**剧本零改动**。若为取证需要临时导出 `whoami /priv`，只在 evidence 目录留文件、不改判定逻辑。
PS5.1 的三条老坑照旧适用：子脚本 `exit 1` 不中断父脚本、以产物而非退出码判绿、含中文的 .ps1 必须
UTF-8 带 BOM。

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

## 8. 风险与未决

| 项 | 处置 |
|---|---|
| `CreateProcessWithTokenW` 对 `TokenPrimary` + `SecurityImpersonation` 副本是否报 `ERROR_BAD_IMPERSONATION_LEVEL` | §3.4 已固定掩码；列为真机首验项，若失败则副本改 `SecurityImpersonation`→按 API 文档要求的级别重取，不改变选择规则 |
| `SetTokenInformation(TokenDefaultDacl)` 在提升令牌上是否被拒 | 需 `TOKEN_ADJUST_DEFAULT`；被拒即 fail closed 并给明确文案，绝不"跳过 DACL 直接启动" |
| 不带 profile 时 MyApp 依赖 session 侧副作用 | 观察 §5.2 第 1 案；有依赖再单独裁决 `LOGON_WITH_PROFILE` |
| windows-latest CI 无法覆盖 UAC 交互会话 | 该分支只能真机验；CI 覆盖编译与 §5.1 单测矩阵 |
| 一次性路径与"不装服务、不建常驻件"的设计宣称 | 本方案不新增任何常驻组件（方案 B 的 SYSTEM 代跑被否决即为此） |

## 9. 关账后清理（用户已裁"关账再说"）

- Win 真机：本地账户 `relayup-helper` 与 `C:\Users\relayup-helper.*` 画像目录、
  `C:\Program Files\relayup` 空目录。
- Debian13 真机：`~/relayup-https-165` 构建目录与 ossutil。
- 凭据：RAM 子用户 `relayup-e2e` 的 AccessKey 禁用/删除（v0.4.0 https-e2e 已闭环，AK/SK 全程 env 注入
  未落盘）。
- 手册截图 `docs/user-manual/images/02-sign-verify.png` 仍是 v2 时代形态，需真人终端重拍。
