# Windows 事务落地文件的访问权放置（v0.4.2 设计）

对应缺陷：[relayup#6](https://github.com/LinYuwei82/relayup/issues/6) 判据 2 归因（dated 追加 2026-12-05）。
姊妹文档：[win-relaunch-token-privileges.md](win-relaunch-token-privileges.md)（重启 API 选择与令牌特权）。

一次性 UAC 提权路径在令牌副本掩码补齐（`0x18B`，已落 `81fb5f2`）之后，真机仍必然
`CreateProcessWithTokenW → ERROR_ACCESS_DENIED(5)`。本文件定义另一半充分条件的修复设计：
**换入后的应用实体必须携带"安装根应然的访问权"，而不是暂存区（`work_root`）的访问权**。

范围与不变更项：journal schema 3、helper protocol 3、health protocol 2、C ABI 5、RLDP2 全部不变；
不动重启 API 选择逻辑（§2 of 姊妹文档）；**不改 Windows 权限策略、不改 `install-helper.ps1` 的部署期 ACL 契约**。

> 追记（2026-12-05）：上面这份「不变更项」只对 v0.4.2 那一笔成立。0.5.0 的 #5 把 journal schema 升到
> 4、helper protocol 升到 4（新增 `preserved_paths` / `preserved_carried`），health 2、C ABI 5、RLDP2
> 与统一信封仍不变；E 方案的定型顺序不变量对新字段同样成立（见 §2 I4）。

## 1. 根因链（逐环节锚到代码）

1. **事务目录优先落在 `work_root`**：`src/transaction.cpp:145-155` 的 `transaction_root_for` 在
   `work_root` 与安装根同卷时返回 `work_root / ".relayup-<product>-<update_id>"`（`:152`）。这是
   `165bd74` 那笔为解决"安装根父目录只读"而定的放置规则，本身正确。
2. **部署期 `work_root` 按设计不含 Users ACE**：`platform/windows/install-helper.ps1:339`
   `Set-DirectoryAcl $resolvedWorkRoot $serviceAccountSid $false $true`——第三参
   `$AllowUsersRead=$false`，且函数内部先 `/inheritance:r` 再只授三条显式 ACE
   （`Administrators:(OI)(CI)F`、`SYSTEM:(OI)(CI)F`、`服务账户:(OI)(CI)M`，`:83-90`）。
   对照：安装根走的是同一函数的 `$true` 分支（`:338`），所以**安装根有 Users RX、暂存区没有**——
   这是刻意的（`work_root` 含 journal、日志与口令邻接），不是遗漏。
3. **物化阶段在 Windows 上不写任何对象访问权**：`src/transaction_apply.cpp` 里所有权限设定都在
   `#ifndef _WIN32` 分支（`:212` 单文件 `0755`、`:229` `new` 目录 `0755`、`:276-285`
   按源可执行位选 `0755/0644`）。POSIX 侧那句注释正是本问题的镜像："copy_file 生成的权限受更新进程
   umask 影响……避免 root helper 产出的应用无法被降权进程执行"——**Windows 侧没有对应维度**：
   `copy_file` 出来的实体继承的是暂存区的 DACL（无 Users），而产品代码里根本没有
   `SetFileSecurity`/`SetNamedSecurityInfo` 的调用点（全仓 WinSecurity 只作用在令牌默认 DACL、
   命名管道与进程/线程对象：`src/spawn_token_win.cpp:241`、`src/process_win.cpp:214`、
   `src/health_win.cpp:186`、`app/helper_win_pipe.cpp:224`、`src/helper_config_file.cpp:99`）。
4. **同卷重命名不重算继承**：换入用 `MoveFileExW`（`src/transaction_apply.cpp:37`，调用点
   `:417` tree 模式、`:448` file 模式）。NTFS 上"移动保留对象既有安全描述符、不会按新父重算继承
   ACE"（与"复制才继承新父"相反），所以 `new` 树一旦被重命名成安装根，就**顶替**了部署期精心
   设置的安装根 DACL。真机直接证据：2026-12-05 判据 2 二分轮回滚现场
   `…\p7-*\.relayup-…\rejected\app.exe` 的 DACL 是 `服务账户:(I)(M) + SYSTEM:(I)(F) +
   Administrators:(I)(F)`——三条全带 `(I)` 标记、来源是暂存区祖先，而它当时所在安装根的父目录
   明明授予了 `Users:(OI)(CI)RX`。
5. **失败表现落在重启 API**：`CreateProcessWithTokenW` 要求副本令牌用户对目标映像具备读/执行，
   桌面用户没有 ⇒ `gle=5`。换入本身已成功（文件在位、哈希对、journal 推进到 applied），
   失败却发生在"起进程"这一步，所以归因极易被误读到令牌/特权上——这正是 issue #6 前期判读走偏的原因。

**服务/管道路径同样受影响**，只是既有验收剧本看不见：`tests/e2e/run_windows_service_pipe.ps1:423`
先跑 `install-helper.ps1`（把 `helper-work` 锁成无 Users 的显式策略），`:435` 随后对
`$success`（`helper-work` 的父）施加含 `Users:(OI)(CI)RX` 的规则，父目录变更会向已有子项重传播
⇒ 暂存区实际带上了 Users RX ⇒ 换入树也带上 ⇒ `CreateProcessAsUserW` 的映像检查通过、
判据 3/4 两轮 `SERVICE_PIPE_OK`。**姊妹文档 §5.2 判据 4 那条"AsUser 反证轮与 WithToken 轮同放置却
一绿一红"的未结项，就此以代码行号解释完毕**：差异不在 API，而在两轮暂存区的祖先是否恰好有 Users ACE；
生产默认部署（`%ProgramData%\relayup\work`，`install-helper.ps1:339`）属"无 Users"一侧。

## 2. 不变式

- **I1（本设计要立的）**：换入完成后，安装卷内的目标应用实体对将要运行它的用户可 RX，
  且该结论**不依赖**"部署脚本恰好在暂存区祖先留了 Users ACE"这种巧合。
- **I2（不得为了 I1 牺牲）**：`work_root` 保持服务私有，不放宽给普通用户。
- **I3（fail closed）**：落地授权做不到就明确拒绝并回滚，附可读归因；不得留给重启 API 抛
  `gle=5` 让人反推（§5.2 判据 4 的取证教训：解释性审计行只在动作成功后写＝失败态无取证）。
- **I4（0.5.0 追加）**：事务在 `new_path` 内创建的**任何**实体都必须在定型之后创建，从而继承那份
  显式 ACE。#5 的保留清单搬运（`carry_preserved`：写 `new_path/<rel>` 与 `.relayup-preserved` 暂名）
  与 `stage_landed_acl` 处于同一次 swap、且排在定型之后，正落在 I4 之内：保留项不需要、也不得
  绕过重放单独定型。字段语义见 [v4-protocol.md](v4-protocol.md) §6。

## 3. 候选方案

| 方案 | 做法 | 判定 |
| --- | --- | --- |
| A 落地后清 DACL 取新父继承 | 换入后对安装根实体执行"等价 `icacls /reset`" | **不成立**：§1 第 4 环节，重命名不重算继承；且 `/reset` 语义要求先剥掉随对象进来的继承项，等于仍要显式改写 |
| B 产品里硬编码部署策略 | 物化时直接写 `SY F / BA F / 服务 M / Users RX` | 语义确定，但把 `install-helper.ps1` 的策略复制进 C++，两处必然漂移；且"服务 M"对应用运行并非必要 |
| C 事务目录回退放安装根旁 | 回到 `install_root.parent_path()` 放置 | **不成立**：那里继承虽对，但父目录（`C:\Program Files`）对服务账户不可写，正是 `165bd74` 要摆脱的前提 |
| D 给 `work_root` 加 Users RX | 改 `install-helper.ps1:339` 传 `$true` | 违反 I2（暂存区含 journal/日志/口令邻接），且把掩盖固化成契约 |
| **E 复制"换入前安装根的访问权"到暂存实体** | 重命名**之前**读取 `install_root` 的 DACL，把应然 ACE 显式写到 `transaction.new_path`（tree 模式的目录根与 file 模式的那个可执行文件本身，两者都是 helper 自己创建的载体；不写 `target.parent_path()`——目录形状本来就对，需要修的是随 rename 进来的实体），子实体靠继承获得 | **推荐**：语义＝"更新不改变安装根的权限面貌"；不动部署脚本；作用对象是 helper 自己创建的实体（owner 隐含 `WRITE_DAC`），绕开"服务账户对安装根只有 `M`、无 `WRITE_DAC`"的死结；无需递归改写子项 |

E 的缺口只在**首次安装**（安装根尚不存在，无旧策略可复制）：回落到"读取
`install_root.parent_path()` 的可继承 ACE 并显式物化"，即人工在该目录新装时本应得到的形状；
两者都取不到有效形状时按 I3 拒绝。

## 4. 设计要点（已按本文实现，落点见 §7）

1. **分层与落点**：新增内部头 + Windows TU（沿用 `src/spawn_token_internal.h` / `spawn_token_win.cpp`
   的写法：纯判定部分跨平台可单测，WinAPI 探测只在 `#ifdef _WIN32` 实现；POSIX 侧 no-op，
   因 `chmod` 分支已覆盖）。纯函数职责单一：
   *从一份已保存的 DACL 中挑出"应当显式落到新载体"的 ACE 集合*——保留 allow/deny 两类
   （**含继承项**，2026-12-05 修订见 §6）、剥掉 `INHERITED_ACE` 使其成为显式项、目录目标保留
   OI/CI 而文件目标清零、保留 deny 项次序、忽略完整性级别标签（只动 DACL，不动 SACL/label/owner）。
   这一段必须能在 mac 上穷举断言。
   初稿写的是"只重放非继承项"，理由（不把祖先策略冻进安装树）站不住：写入是**整份 DACL 替换**，
   而换入用的同卷 rename 不重算继承，于是"没抄的项"不等于"由新祖先重算"，等于**被删除**——
   纯继承形状的载体（真机实测占多数，见 §6 修订块）会连 SYSTEM/Administrators 一起丢。
2. **时序**：在 `copy_payload` 建好 `new_path`（tree 模式 `create_directories`、file 模式
   `copy_file` 之后）立刻施加，再复制任何子项（顺序敏感：先设 `(OI)(CI)` 显式集，
   后续 `copy_file` 的子项才自动继承，无需递归）。
   `swap_transaction` 在 `rename_same_volume(new_path → 安装位)` 之前**再施加一次**：
   恢复路径可以接手旧版本 materialize 出的载体（状态已是 `ready`，本轮不重跑 `copy_payload`），
   不变量必须对每次换入成立；该次调用对已定型的载体幂等。
   这次施加的位置在**旧根被挪走之前**（下面第 3 点），不是紧贴 `new → install` 那行：
   实现初稿把钩子放在 `install → old/rejected` 之后，那一刻 `install_root` 已不存在，
   定型只能回落 `parent`（形状与旧根不同源，还可能无可重放项而 fail closed 把可用更新判死）；
   现已上移到挪动之前，副作用是定型失败时安装根仍在位，回滚起点更干净。
   `rejected_path`/`old_path` 不定型：它们是"旧安装根整体搬进事务根"，安全描述符随对象走，
   形状与在位时相同；给事务根补 Users 反而会把桌面用户引进备份树，违反 I2。
   写入后重读复核显式条目数，形状不符即按 I3 拒绝。
   复核成立的前提是**重放集先按"剥继承位后的四元组（类型/标志/掩码/SID）"去重**：被换入定型过的
   安装根，其 DACL 是"显式项 + 父目录传播的同形项"两份（真机 2026-12-05 实测 4 显式 + 3 继承），
   整份抄写会得到带重复的 7 条，而 `SetNamedSecurityInfoW` 只落 4 条显式——不去重则第二次更新
   永远复核不过，落地权本身却完全正确（详见 §7 的判据 A 首跑记账）。
3. **快照来源生命周期**：旧安装根的 `GetNamedSecurityInfoW` 必须在
   `rename_same_volume(install → old/rejected)` 之前完成（`src/transaction_apply.cpp:406/412`
   tree、`:437/443` file），否则来源自己已被移走。恢复路径（`recover_pending_transactions` 续跑 pending 事务）同样要能在
   "旧根已不在位"时成立——此时回落父继承集，并在审计行标明来源，两种来源不得混同。
4. **审计行（成功与失败都写）**：
   `transaction acl staged: source=<install-root|parent> users=<0x 定宽 8 位掩码|absent> entries=<重放数/来源读数> inherit=<来源继承项数>`
   落 `<work>/relayup.log`（并同步 stderr），与姊妹文档 §3.5 的 `relaunch api=` / §3.6 的
   `relaunch privilege acquire:` 同规则：**缺行等于该分支未被验证**，失败态不得只在成功路径留痕。
   失败行形如 `source=unknown users=absent entries=0/0 inherit=0 failed=1 code=<ErrorCode> sys=<GetLastError> reason=<内层错误原文>`。
   失败态拿不到来源与掩码（错误可能出自读、选、写任一环节），故标 `unknown` 而非 `none`——
   `none` 会被误读成"没有来源"；`reason=` 原样带上内层消息（含失败环节的路径与 `GetLastError`），
   与客户端可见错误同源，判据 C 的"客户端可读拒绝原因"以此为准。
   `inherit=` 用来把两支来源分开记账：helper 部署的显式策略（`inherit=0`）与"整份从祖先冻下来"
   （`inherit=n`）——两者都要重放，但真机日志必须能看出落地形状是哪种。
   `users=` 取**十六进制定宽掩码**而不是 `<rx|absent>` 二值：判据 2 二分轮证明
   `0x200a9`（RX 少 `SYNCHRONIZE`）与 `0x1200a9` 在"是否有读执行位"上无法区分，实测却一绿一红；
   审计位必须能把这类差异显式出来，不充当"能否启动"的判定。
5. **安全边界**：写 ACL 的目标路径必须已通过既有 `reject_symlinks`（`src/transaction.cpp:113-141`）；
   不得跟随 reparse point；只接受绝对路径；从 DACL 复制 ACE 时**不得**把来源对象的 owner/SACL 一并带过；
   `install_root` 的边界校验（`validate_helper_directory`）不受影响（只改 DACL 不改 owner）。
6. **不做的事**：不改 `install-helper.ps1` 的任何 `Set-DirectoryAcl` 调用；不给 `work_root` 放宽；
   不动 §2 重启 API 选择；不引入 `icacls.exe` 外部进程（产品侧走 WinAPI，避免控制台与 GBK 依赖）。

## 5. 验收判据

- **判据 0（只读探针，先于实现）**：真机按生产默认部署（`-WorkRoot %ProgramData%\relayup\work`，
  剧本侧**不得**再给祖先加 Users RX）取三份事实——① `icacls` 暂存事务目录的实际 DACL；
  ② 换入后安装根实体的实际 DACL（预期无 Users）；③ helper 服务账户对安装根的有效权限是否含
  `WRITE_DAC`（预期不含，佐证 §3 的 E 优于 F 的取舍）。任一与预期不符，本文 §1 的链条要改写。
  - **2026-12-05 只读探针：③ 已答且与预期一致**。安装根形状为 owner＝`BUILTIN\Administrators`、
    DACL 四条全显式（SYSTEM 与 Administrators 各 `FullControl`、Users `ReadAndExecute|Synchronize`、
    helper 服务账户同样只有 `ReadAndExecute|Synchronize`）⇒ helper 账户既非 owner 也无 `WRITE_DAC`，
    F 方案（让 applier 改安装根自身的 DACL）在这套形状下必然 `ACCESS_DENIED`；E 写的是 helper 在
    `work_root` 下自建的 `new_path`，创建者即 owner、天然可改自己对象的 DACL——§6 第一条风险就此结清。
    同一探针还读到 `%ProgramData%\relayup` 只有 SYSTEM 与 Administrators 两条 `FullControl`（无 Users），
    与二分轮的根因链一致。**② 本轮取不到**：探针时该机上既无 `relayup*` 服务也无 `work` 目录（上轮卸场干净），
    存量安装根是部署期形状而非"换入后"形状 ⇒ ② 改由判据 A 首跑时剧本 dump 的 `install-acl-after.txt`
    与 `install-exe-acl-after.txt` 落地，不再单独补跑。取证口径提醒：`Get-Acl` 对象的
    `.DiscretionaryAcl.ToString()` 在这两个目录上抛"不能对 Null 值表达式调用方法"，而 `.Access` 枚举完整
    ⇒ 结论以 `.Access` 为准（或改读 `Sddl` 属性），别把该异常误读成"DACL 为空"。
- **判据 A（服务模式，回归 + 新面）**：`run_windows_service_pipe.ps1` 在**去掉祖先 Users RX 掩盖**的
  布置下 `case=success PASS`，且换入实体 `icacls` 含 Users RX、日志仍为
  `relaunch api=create-process-as-user` + `adjusted=1`。
- **判据 B（即原判据 2）**：一次性 UAC 路径同树取
  `relaunch privilege acquire: … adjusted=1` + `relaunch api=create-process-with-token` 的**成功样本**，
  `journal.state=committed`。判据 1（真人点同意）与 B 同轮可一并取。
- **判据 C（负例）**：人为把"来源 DACL 读取"置空/让写 ACL 失败（scratch 副本，不进仓）时，
  必须看到 `transaction acl staged:` 失败行 + `rolled_back` + 客户端可读拒绝原因，而不是 `gle=5`。
  - **2026-12-05 真机收口，两处形态按实测改述（原文保留不删）**：
    ① **注入主体换成无特权旁路的账户**。本地用户模式跑不通：该机的 ssh/提权令牌上
    `SeBackupPrivilege`/`SeRestorePrivilege`/`SeSecurityPrivilege` 均处于启用态，备份/还原语义绕过 DACL，
    同一条 `icacls /deny` 加在安装根上**完全不生效**——探针读到拒绝项在位（`type=0x01` 首条）而
    `GetNamedSecurityInfoW` 仍返回 0、用例照样 `committed`，负例是纯假绿。服务模式才是可判的主体：
    helper 服务账户不在 Administrators、无备份特权。落点＝服务剧本的 scratch 副本，在 success 案派发前
    `icacls <安装根> /deny "*<服务 SID>:(RC)"`，只撤 `READ_CONTROL`，目录列举与读执行不受影响，
    于是任何拒绝唯一归因到 §3 的来源 DACL 读取（`stage_transaction_dacl` 在来源**读取失败**时立即返回错误，
    不回落父目录——回落只存在于"安装根不存在"那一支）。
    ② **终态是 `materializing` 而非 `rolled_back`**：定型在换入之前，安装根从未被改动，此刻没有可回的对象，
    `rollback_transaction` 不适用（与 §7 判据 A 那条 `materializing` 自纠同源）。拒绝现场的实测形状：
    `install/old.txt` 仍在位、`install/new.txt` 不存在、落地哈希仍是旧值、事务 `old/` 备份目录未创建、
    客户端 exit 8。原文的 `rolled_back` 预期作废。
- **单测**：§4 第 1 点的纯函数在任意平台穷举（含空 DACL、NULL DACL、仅 deny、无继承位、超上限 ACE 数）；
  Windows-only 的施加路径按姊妹文档惯例编译期断言锁常量，`windows-latest` Build 步骤出现该 TU
  的编译行才算覆盖（本地 mac 绿不算）。
- **剧本防掩盖（必须同批落）**：e2e 断言"换入实体的 Users RX 来自产品逻辑而非祖先传播"。
  `tests/e2e/run_windows_service_pipe.ps1` 的落地做法：`Set-DirAcl $success` 之后按生产 work_root
  形状重设 `$helperWork`（`/inheritance:r` 语义，剥掉 `$success` 传播进来的 Users），并在同处断言
  暂存根**不含**任何 Users 允许项（含即 `throw`＝本轮无效）；success 案在换入后 dump
  `install-acl-after.txt` 与 `install-exe-acl-after.txt`，并断言落地 `MyApp.exe` 带 Users 允许项、
  日志含 `transaction acl staged:` 且无 `failed=1`/`users=absent`。
  本轮的教训正是：一个方便脚本的祖先 ACE 会让整条验收链对生产形状失真。
  - **2026-12-05 复核补两处防空转**：读剧本时发现两条断言可以静默通过。① 跨卷剧本的
    `Get-ReadExecuteSidSet` 在 `Get-Acl` 失败时返回空集，而"丢失 RX"是 before/after 集合差——
    before 也为空时 `lost*` 与 Users 条款全部空转，故补 before 集非空即红（本 harness 的安装根
    继承自临时祖先，天然至少含 SYSTEM/Administrators 的 RX，空只可能是探针失败）。② 服务剧本的
    `users=absent` 判定写作 `if ($m.Success -and $m.Value -eq 'absent')`，正则漂移时 `$m.Success`
    为假即静默放行，等价于"只要写了那行就算过"，故补 `users=` 取不出来即红。服务剧本原本就是
    朝红形状（`$landedUsers.Count -eq 0` 即算问题），这两条把另两支对齐。
- **CI 承接（本地用户模式，2026-12-05 落）**：`tests/e2e/run_local_update.sh` 在四个终态用例
  （commit、rollback、failure、timeout 走 recover 之后）各调一次 `assert_acl_audit`，审计行缺失或含
  `failed=1` 即整轮红；非 Windows 打 `acl-audit: skipped platform=…` 后跳过——跳过必须可见，否则该变量
  一旦因执行器换型被误判成 posix，断言就静默退化成假绿。
  通道事实决定断言落点：updater 以 `DETACHED_PROCESS` 启动（`src/process_win.cpp:402`），stderr 没有读者，
  所以 `$ROOT/logs/*.log` 里永远看不到这行；唯一可靠实读点是 `report_transaction_acl` 追加写的
  `<work>/relayup.log`。
  **CI 侧的判据强度低于服务模式**：不要求 `users!=absent`，也不要求换入实体带 Users 允许项——runner 的
  安装根在临时根之下（真机实测 explicit=0、纯继承形状），Users 位本来就可能不存在，而本地用户模式的重启
  由同一用户完成、不依赖它。那两条属判据 A 的契约，混进 CI 只会稳定假红。
  因此这条断言证明的是"定型分支被真实走到且没有 fail closed"与"审计通道完好"，**不**证明桌面用户起得来；
  服务模式的落地权面仍只能由真机判据 A 结清。

## 6. 风险与未决

- **owner 隐含 `WRITE_DAC` 的适用面**：helper 是暂存实体的创建者，按 Windows 规则所有者总可改 DACL；
  但若 `new_path` 的创建路径上出现"继承来的 `CREATOR OWNER` 被剥掉"的布置（`/inheritance:r` 正是剥继承），
  仍需判据 0 实测坐实，别把它当公理。
  - **2026-12-05 判据 0 ③ 已实测，本条按 E 的施加点结清**：安装根侧 helper 服务账户确实无 `WRITE_DAC`
    （见 §5 判据 0 的 dated 块）⇒ 若把施加点放在安装根上，本条就是硬阻塞；E 的施加点是 helper 自建的
    `new_path`，`SetNamedSecurityInfoW` 走的是创建者对自己对象的隐式 `WRITE_DAC`，与祖先是否被剥继承无关。
    剧本首跑（判据 A）仍以日志出现 `transaction acl staged: … failed=` 缺失为准——**若真出现因所有权被拒，
    表现就是该行 `failed=1`＋随即 `rolled_back`，而不是静默起不来**，这正是把施加点留在 `new_path` 的取证收益。
- **tree 模式的既有子项**：`new_path` 下若存在上一轮残留（`remove_entity` 已清，`:310`），
  施加时机必须晚于清理，否则子项按旧形状继承。
- **复制旧根策略的"过宽"风险**：若运维手工收紧过安装根 DACL，E 会把收紧结果原样带进新版本文件——
  这是设计意图（不擅自放宽），但要在发布说明里写明"更新保留安装根权限面貌"。
- **来源 Users 授予若是继承型，E 不覆盖**：初稿的 §4 第 1 点只重放显式项，继承项交给新位置重算。
  真机若某部署的安装根**完全没有**显式 Users 项（读执行位纯从 `C:\Program Files` 之类祖先继承），
  换入载体拿不到 Users，`transaction acl staged:` 会显式记成 `entries=<少一条>/n`，物化随即失败回滚
  （fail closed，不是静默起不来）。判据 0 的 ① 必须带 `(I)` 标记列，就是为量出这一支存不存在；
  真存在再议"是否允许重放特定 well-known 继承项"（届时别顺手写死掩码，§3-B 的理由仍然成立）。
  - **2026-12-05 只读探针后本条已改设计，不再是"再议"**：真机 `icacls` 三份事实——
    ① `C:\Program Files\relayup`（`install-helper.ps1` 部署根）`explicit=4 / inherited=0`
    （SYSTEM、Administrators、`BUILTIN\Users` RX、服务账户 RX 全显式）；
    ② `C:\Program Files\Git`（第三方安装器产物）`explicit=0 / inherited=13`，`Users` 读执行位
    纯继承；③ 临时根（`%TEMP%` 与本仓跨卷剧本遗留的 `…\cross\cases\commit\app\install`）
    同样 `explicit=0`，且 Temp 的继承集里**根本没有 `BUILTIN\Users`**（只有 SYSTEM/Administrators/属主）。
    ②③ 说明"纯继承"不是边缘部署而是主流形状，且 ③ 正是 CI 的 `windows-latest` E2E
    （`tests/e2e/run_local_update.sh` 在临时目录做真换入）与跨卷剧本的现场。
  - 因此按初稿实现会有两个后果：纯继承根被 fail closed，**回归直接变红**；而混合根只抄显式项时，
    整份替换会把未重放的继承型 SYSTEM/Administrators 删掉（同卷 rename 不会补回来）。
    选择器改为**allow/deny 整份重放、只剥 `INHERITED_ACE`**（§4 第 1 点），审计新增 `inherit=`
    把两支来源分开记账；单测相应改成三条夹具（helper 显式支 / Git 纯继承支 / 掩码为 0 的不可投影支）。
  - 判据 0 的进度：① 与"安装根形状"已由本探针答完（两支都存在）；③ 亦由 2026-12-05 的
    `Get-Acl` 只读探针答完（helper 服务账户对安装根**无** `WRITE_DAC`，见 §5 判据 0 dated 块）；
    只剩 ② **换入后落地实体的实际 DACL**——必须带新码跑一轮才有，且本轮探针时该机已无在役服务与
    `work` 目录，存量安装根是部署期形状不是换入后形状，故 ② 并入判据 A 首跑的剧本 dump，不单独补跑。
- **`SetNamedSecurityInfoW` 的传播语义**：它会把可继承 ACE 往**已存在**的子项推。`copy_payload`
  的施加在子项创建之前，故不依赖该行为；`swap_transaction` 的再施加发生在子项已存在之后，
  此时它会把显式集推给整棵暂存树——这正是恢复路径（旧版本 materialize 的载体）需要的效果，
  但也意味着子项上的锁（占用文件）能让这一步失败，按 I3 回滚，不得吞掉。
- **`rejected`/`old` 备份留在 `work_root`**：不授权、形状不变；`keep_backups` 语义不受影响。
- **跨卷 payload 与 VHD 场景**（`run_windows_cross_volume.ps1`）：物化在 `staging_root`，
  换入仍在安装卷；E 的作用点在换入卷的暂存实体。**同形状断言已落该剧本（2026-12-05）**：
  换入前后各 dump 一次 `icacls`（`install-acl-{before,after}.txt` 与 `install-exe-acl-*.txt`），
  并按 SID 比对"带读执行位的身份集合"——落地实体不得丢掉旧安装根原本拥有的任何读执行身份
  （含 `S-1-5-32-545`），同时要求日志出现 `transaction acl staged:` 且无 `failed=1`。
  该剧本的安装根正是探针 ③ 那种纯继承形状，因此它同时是"修订后选择器不会 fail closed"的回归位。
  剧本侧无 relaunch，故 DACL 本身就是判据；PS 5.1 已在真机 `ParseFile` 过且读执行集合函数现场跑过
  （Git/Temp/relayup 三份形状的集合与预期一致），但**整剧本带新二进制的真跑仍待放行**。
  - **2026-12-05 真跑已完成**（三案全绿、审计 `entries=5/5 inherit=5` 且无 `failed=1`，见 §7 末条）：
    本条设的"回归位"预期成立——纯继承来源在修订后的选择器下不再被 fail closed。上一句的"仍待放行"作废，
    原文保留不删。
- **剧本取证卫生（未决，不属本方案缺陷）**：跨卷剧本的 `evidence\` 按 `-Root` 复用且**不自我清理**，
  多次运行的 journal 快照、`relayup.log` 与 `FAILED.txt` 会堆在同一目录；`run.log` 也是追加式。
  实测同一根下共存过四次运行，其中两份 12-04 的 `FAILED.txt` 与 12-05 的全绿结论同处一树——
  只看目录里有没有 `FAILED.txt` 会把旧轮的失败误读成本轮红，反过来只看文件名也会把旧轮快照当新证据。
  收敛方向（留给后续剧本改动）：每轮开一个带时间戳的子目录，或在准备阶段清 `evidence`；
  取证侧的临时办法是按文件时间戳过滤后再归档。
- **与 issue #2 的关系**：#2 的特权选择结论不变、不需要重开；本文只补"映像可读性"这一维。

## 7. 版本归属与记账

- 归属：v0.4.2 与 #6 掩码修复同批（掩码是必要前提，本文是其充分条件补齐）；是否再拆一版由用户裁。
- 评审结论（2026-12-05）：设计通过，归属 v0.4.2，与 #6 掩码修复同批（掩码是必要前提，
  本文是其充分条件补齐）。
- 实现落点：`src/transaction_acl_internal.h`（纯判定 + `_WIN32` 声明与常量对齐断言）、
  `src/transaction_acl_win.cpp`（DACL 读取/显式重放/重读复核）、
  `src/transaction_apply.cpp`（`copy_payload` 两分支 + `swap_transaction` 两分支施加并写审计行）、
  `tests/test_transaction_acl.cpp`（纯函数穷举，挂 `relayup_tests_apply`）。
  与本文 §4 第 2 点的初稿差异：不再给 `rejected_path` 与事务根定型（理由见该点），
  swap 二次定型的位置从"紧贴 `new → install`"上移到"旧根挪走之前"（理由见该点与第 3 点），
  审计 `users=` 由二值改为定宽掩码（理由见 §4 第 4 点）。
- **评审后修订（2026-12-05，只读真机探针驱动，非顺手改）**：选择器由"只重放显式项"改为
  "allow/deny 整份重放、剥 `INHERITED_ACE`"，审计新增 `inherit=` 位，file 模式的写入对象明确为
  `transaction.new_path` 本身（不是 `target.parent_path()`）。触发点是探针实测：纯继承安装根
  （第三方安装器产物与所有临时根）在新写法下会被 fail closed 或丢掉继承型 SYSTEM/Administrators，
  CI 的 `windows-latest` E2E 与跨卷剧本正落在这一支——证据与推理见 §6 同条修订块。
  §4 第 1 点、§4 第 4 点、§3-E 行已按实现改写，初稿口径以"初稿"字样保留在文内。
- §6「tree 模式的既有子项」这条风险已核掉：`materialize_transaction` 的 `remove_entity(new_path)`
  在 `copy_payload` 之前，施加点在 `create_directories` / `copy_file` 之后，顺序满足要求。
- **首条 `windows-latest` 编译红（run 47388044737，Build 步骤）与修复（`2fed520`）**：该 TU 首次进
  MSVC 即失败，两层根因都属"`_WIN32` 段本机编译不到"的账。① `transaction_acl_internal.h` 把
  `#ifdef _WIN32` 的 windows.h 包含写在了 `namespace relayup::detail` 内部——哨位在命名空间里被消耗，
  包含方后续的全局包含变空操作，于是全局 `HANDLE`/`MoveFileExW`/`GetLastError` 全线未声明，SDK 自身的
  `rpcdce.h`/`rpcasync.h` 还报 `UUID`/`ULONG_PTR` 不认识；这层崩解**掩盖了同批的其它错误**。
  ② `SE_INHERITED_ACE` 是 `accctrl.h` 的 ACL 编辑器别名，`WIN32_LEAN_AND_MEAN` 下 windows.h 不拉它，
  `AceFlags` 的正名是 `winnt.h` 的 `INHERITED_ACE`（同值 0x10，断言语义不变）；文中与注释里的旧名已一并
  改正。①修好后真机又暴露两处纯签名错：`GetNamedSecurityInfoW` 八个参数（漏传 `ppSacl`）、
  `GetSecurityDescriptorControl` 第二参是 `PSECURITY_DESCRIPTOR_CONTROL`（`typedef WORD`）不是 `DWORD`。
  三处契约均按机上 SDK 头核实（`um/aclapi.h:175`、`um/securitybaseapi.h:837`、`um/winnt.h:11167`/`:11500`）。
  修复后的本机证据：真机 MSVC Release `relayup_core` 编译过且 0 警告、机器全量 ctest 9/9（58.88s）、
  mac ctest 9/9。**这只结清"能不能编译"，不结清"行为对不对"**——八参里两个 `_Out_opt_` 传 `nullptr`、
  重放后重读复核的真实效果，仍由判据 A/B/C 真机轮验收；§5 的「首跑前置门」至此第一次被真正满足。
- 本地证据：mac `ctest` 9/9 绿（纯函数层跨平台；`_WIN32` 段本机不编译，
  Windows 侧只认 `windows-latest` 的 Build 行与真机判据，见 §5「单测」）。断言有效性用变异校验过
  （把夹具期望值改坏必红，改回必绿）；期间踩到一次 `mv` 恢复旧 mtime 让 CMake 跳过重编、
  测试跑的是上一个二进制——恢复后必须 `touch` 再重编才算数。
- 已落地的公开记账：issue #6 dated 追加两条——`#issuecomment-7416800213`（归因翻案轮：参数轴 14/14、
  干净 ACL 轴四态、AsUser 差异当时未解）与 `#issuecomment-7418805096`（2026-12-05 第二轮：AsUser 差异
  结清为剧本掩盖、**服务模式在生产形状下的影响面**、纯继承来源导致的选择器修订、以及"Windows 侧
  未编译"的状态声明）；本轮证据归档
  `~/relayup-evidence/win-p7-bisect/`（本机私有，含机名与路径，不进仓）；只读访问权探针另存
  `~/relayup-evidence/win-acl-probe-20261205/`（同上，含 `MANIFEST.txt`）；经验蒸馏已提交 lin-notes
  `b35a26f`（未推）。
- 回写已随本批 docs 落：`docs/win-relaunch-token-privileges.md` §5.2 追加"判据 2 归因翻案"dated 块、
  §8 改 #6 掩码行为"必要非充分"并新增落地权一行；`docs/state-machine.md` §3.1 补换入前落定访问权的
  不变量；README 的 Windows 状态段同步改成两条根因口径。历史 dated 块一律保留不删。
- **`windows-latest` 全绿与首条编译实证（`71285c2`＝run 47390734735）**：逐 job
  判读 6/6 success。windows-latest 的 Build 步骤日志出现 `transaction_acl_win.cpp`（17:52:46Z）与
  `test_transaction_acl.cpp` 两行——§5「单测」那条"必须出现该 TU 的编译行"的门至此有据可查；
  ctest 9/9；Real-process E2E 走 `run_local_update.sh` 的本地用户模式，五态（commit/rollback/failure/
  timeout/tamper）全过。**该次 E2E 里定型分支实际被走到过**（`stage_landed_acl` 的调用点在
  `src/transaction_apply.cpp:208/:223/:401/:432`，只按 `_WIN32` 分叉、不按服务模式分叉，而 swap 一旦
  fail closed 就到不了 `committed`），但审计行当时无处可读，故 §5 新增「CI 承接」一条把这条断言钉进剧本。
  记账一条自纠：本轮曾把本地后台任务 id 误当 CI job id 报过"全绿"，且据其误判出"CI 缺
  `source-archive.sh`"这一不存在的缺陷（仓内与三条 workflow 全文无此名，`ci.yml` 的 `source-package`
  用内联 `git archive`）——报 CI 结论前一律先 `gh run list` 取真 run id 再逐 job 读。
- 待办：判据 A/B/C 真机轮（含 §5「剧本防掩盖」的新断言首跑）；判据 0 的 ①③ 两支已由只读探针结清
  （① 与安装根形状见 §6，③ 与"helper 无 `WRITE_DAC`"见 §5），② 已并入判据 A 的剧本 dump 不再单独补跑；
  跨卷剧本的同形状断言已随本批落（见 §6 末条），待真机跑一轮。
  - **2026-12-05 复核：上述「判据 A 首跑」已完成并收口**（两轮，第二轮 success＋failure 双绿，
    见本节末条）；本条的 ② 两支（`install-acl-after.txt` 与 `install-exe-acl-after.txt`）随之落地。
    剩余真机轮＝判据 B（需人到显示器前点一次性 UAC 同意，与判据 1 同轮）与判据 C（撤权负例），
    外加跨卷剧本带新二进制真跑。历史待办原文保留不删。
  - **2026-12-05 二次复核：判据 C 已收口、跨卷真跑已完成**（服务模式负例真机取到
    `failed=1 code=PermissionDenied sys=5` 加内层 `reason=`，跨卷三案带新二进制全绿，均见本节末条；
    §5 原文的 `rolled_back` 预期按实测改述为 `materializing`）。
    剩余真机轮＝判据 B 与判据 1（同轮，需人到显示器前点一次性 UAC 同意）。
    判据 B 的取证已落进剧本：`tests/e2e/run_windows_uac_once.ps1` 的 Finish 段现断言审计行存在且
    无 `failed=1`、`users≠absent`、`relaunch api=create-process-with-token`、privilege acquire 行，
    以及换入根与 `install\MyApp.exe` 带 `BUILTIN\Users`；该轮跑完由剧本自己判结，不再手工读日志。
  - **2026-12-05 三次复核：判据 B 与判据 1 同轮转绿，本稿三门（A/B/C）连同跨卷真跑全部结清**。
    一次性 UAC 真人轮剧本自判 `UAC_ONCE_OK`：审计两行 `transaction acl staged: source=install-root
    users=0x001200a9 entries=3/3 inherit=0`（无 `failed=1`、无 `users=absent`）、
    `relaunch privilege acquire: assign_primary=未授予 … adjusted=1`、`relaunch api=create-process-with-token`；
    换入安装根实读 `BUILTIN\Users:(OI)(CI)(RX)` 显式加继承项、`install\MyApp.exe` 带 `BUILTIN\Users:(I)(RX)`；
    终态 journal `committed`、客户端 exit 0、`new.txt` 换入且 `old.txt` 进事务目录。载体是真机重编的 0.4.2
    二进制（版本证明走 `relayup_c_abi_smoke` 的编译期期望串断言 ＋ 全量 ctest 9/9，不是字符串 grep）。
    形状差异记账：`entries=` 是 `replay/origin`（`src/transaction_acl_internal.h:148`）。本轮安装根由剧本
    `Set-DirectoryPolicy` 以 `/inheritance:r` 铺成三条显式（Administrators/SYSTEM/Users）⇒ `3/3`、`inherit=0`；
    判据 A 那轮来源是部署期形状的七条（4 显式＋3 继承）重放成四条 ⇒ `4/7`、`inherit=3`。两侧数字不同属
    来源 DACL 形状不同，不是第四处缺陷。
    投法教训：同意框满 120 秒被系统自动取消，与人工点「否」在产品码同为
    `Cancelled`→exit 7、journal 留 `prepared`、helper 从未启动——**必须真人已在屏幕前再投 Prepare**，
    前两次红即栽在此。取证现场只留本机私有归档目录（日志含机器本地账户 SID 与完整路径，不入库）。
  **首跑前置门已满足**（run 47390734735 的 Build 步骤含该 TU 编译行，见上条）：该 TU 受 `_WIN32` 隔离，
  mac 本机从未编译过，本地绿不构成任何 Windows 侧证据；真机轮之前仍须以此为准，不得因"CI 绿"跳过 §5 的
  服务模式判据。
- **判据 A 首跑（2026-12-05，Windows 真机）：success 分支转绿并取到交付核心证据，failure 分支红＝
  本方案自己的第二处缺陷，已修**。
  - success 侧：布置满足防掩盖前提（暂存根 `helper-work` 的 DACL 只有 SYSTEM/Administrators/服务账户三条
    显式，**无 Users**）；换入后安装根为 4 条显式（含 `BUILTIN\Users` 的 `0x1200a9` 读执行）加 3 条继承，
    落地可执行文件带 `BUILTIN\Users:(I)(RX)`；审计行 `transaction acl staged: source=install-root
    users=0x001200a9 entries=4/4 inherit=0`，同轮另有 `relaunch privilege acquire: … adjusted=1` 与
    `relaunch api=create-process-as-user`。
  - failure 侧的拒绝出自 `write_file_dacl` 的显式条目数复核，而不是任何权限不足：该用例是同一安装根的
    **第二次**更新，来源已被第一轮定型过，DACL 呈"4 显式 + 3 与暂存父目录传播项同形的继承项"；初稿
    `select_replay_entries` 连继承项整份重放且不去重 ⇒ 提交 7 条、系统只落 4 条显式（另 3 条重新带上
    `INHERITED_ACE`）⇒ `4 >= 7` 永不成立。**换入载体的实际 DACL 与目标形状逐条相同**（只读探针读失败
    载体实证），即拒绝是误判：任何第二次更新都会被自己的复核 fail closed。
  - 修复落点＝纯判定层去重（`acl_entry_same` + `select_replay_entries`），不改施加点、不改复核强度；
    单测新增 `check_duplicate_entries_replay_once`，以真机形状构造 4/7 与 `inherit=3`，并断言输出去重后
    两两不同。**该红否经变异实测**：临时关掉去重 ⇒ 7 条 CHECK 红，开回即绿，不是推理必红。
  - 归因边界：`entries=` 已去重仍复核不符的情形本轮未观察到；success 轮实证"与父目录传播项同形的**显式**
    项不会被折叠"（提交 4 条含 3 条同形，仍落 4 条显式），故只按提交集内部重复处理。若真机后续出现去重后
    仍差一截，须回本节改写归因，而不是放宽复核。
  - 同轮自纠一条疑案：`materialize_transaction` 在 `copy_payload` 失败后留在 `materializing`（非终态），
    一度疑为滞留缺陷；读 `apply_journal`（`src/applier.cpp:308-310`）与恢复扫描后**否定**——旧安装根仍在位、
    下次尝试先 `remove_entity(new_path)` 再重来，`rollback_transaction` 不适用此刻，无需改。
  - 失败行取证性同步补强（§4 第 4 点）：`source=none` 改 `source=unknown` 并新增 `reason=`，客户端可见
    错误带上内层原因——判据 C 要求"客户端可读拒绝原因"，初稿把内层消息整个丢弃。
  - 未证边界：上述两处改动中，`stage_landed_acl` 属 `_WIN32` 分支，mac 本机不参与编译；终证仍是
    `windows-latest` 出现该 TU 的编译行 + 判据 A 重跑（success 与 failure 两支都要求无 `failed=1`）。
- **判据 C 负例（2026-12-05，Windows 真机服务模式）：来源 DACL 读不到时确实 fail closed，且拒绝可归因**。
  - 布置：scratch 副本＝服务剧本原文加 9 行插桩（success 案派发前对安装根显式拒绝服务账户的 `(RC)`，
    不带 OI/CI），插桩前后各 dump 一次 `icacls`。拒绝项落在 DACL 首位、先于该账户自身的 `(OI)(CI)(M)`
    允许项，因此只有 `READ_CONTROL` 被遮蔽——读目录、读文件、换入本身不受影响。
  - 审计现场（helper 侧 work 目录 `relayup.log`）字段依次为 `source=unknown`、`users=absent`、
    `entries=0/0`、`inherit=0`、`failed=1`、`code=PermissionDenied`、`sys=5`、
    `reason=读取访问权表失败：<安装根>（GetLastError=5）`。§4 第 4 点补的 `reason=` 在真机第一次被读到，
    且内层消息确实随客户端可见错误一起出来：`无法为事务落地文件定型访问权：<new 树>（原因：读取访问权表失败：
    <安装根>（GetLastError=5））`——判据 C 的"客户端可读拒绝原因"由这条满足。
  - 拒绝发生在换入之前：`install/old.txt` 仍在位、`install/new.txt` 不存在、安装根可执行文件哈希仍是旧值、
    事务 `old/` 备份目录未创建、客户端 exit 8、journal 停在 `materializing`。即 §5 ② 改述的形态。
  - 同配置反证＝同日判据 A 重跑（同机、同一次构建产物、未插桩的原剧本）：同一条来源读取成功、
    `users=0x001200a9`、无 `failed=1`、success 案 `committed`。两轮唯一变量就是那条拒绝 ACE，
    故 `sys=5` 归因于撤权而非环境或构建漂移。
  - 本轮 failure 案同时变红**不是回归**：拒绝项在 success 案之后未撤销，failure 案也停在 `materializing`，
    预期的同卷 rename 失败根本没机会发生；判据 A 的 failure 支仍以插桩前那轮为准，本节不据此改写。
  - 假绿/假红排除：helper 日志里 `apply failed via pipe: 助手协议版本不匹配` 来自 success 案的管道成帧探针
    （客户端主动发 `{}`，由 `$Probe` 开关控制，failure 案不带），判据 A 对照轮同样出现该行且随后
    `apply committed via pipe`，与本负例无关。
  - 一轮作废的尝试记在 §5 ①：同样的注入先在**本地用户模式**做过，结果是"拒绝项逐条在位但读取仍成功、
    用例照绿"——提权令牌的备份/还原特权绕过 DACL，那轮不构成任何交付证据，只作为主体选择的成因记录。
    现场取证归档留在机外私有目录（含真机主机名与账户名，不入仓）。
- **跨卷真跑（2026-12-05，带本轮二进制）：三案全绿，并首次实证"纯继承来源整份重放"这一支**。
  - `run_windows_cross_volume.ps1` 自建 VHD、挂载 `V:\`、跑完卸载：`case=commit PASS`（
    `materializing>ready>health_wait>health_passed>committed`）、`case=rollback PASS`、
    `case=materialize PASS`（`fail_point=rename` → `rolled_back`），末尾 `CROSS_VOLUME_OK`、剧本退出码 0。
  - 这一支的形状与服务模式轮相反：跨卷用例的安装根是**零显式条目、全部继承**的临时祖先形状
    （`Administrators`/`SYSTEM`/`Users`/`Authenticated Users` 全带 `(I)`），正是 §4 第 1 点"整份重放"
    要覆盖的那一支——只抄显式项会把这份 DACL 清空。三案审计均为
    `transaction acl staged: source=install-root users=0x001200a9 entries=5/5 inherit=5`、无 `failed=1`；
    换入后安装根带 3 条显式（含 `Users` 的 RX），落地 `MyApp.exe` 仍带 `Users:(I)(RX)`，
    before/after 读执行集合无主体丢失（§5 防空转的 before 集非空断言同轮生效）。
  - 取证边界（本轮踩到，记下来防误读）：跨卷剧本的证据目录**按 Root 复用且不自我清理**，同一个
    `evidence\` 会堆叠多次运行的快照与 `FAILED.txt`。本次该根下共存四次运行（含二进制修复前那轮
    的 `case=commit FAIL: final state rolled_back != committed`），归档时按文件时间戳滤掉了 19 个旧文件，
    只留 08:33 一轮——判绿以 `run.log` 里带时间戳的 verdict 行为准，不看目录里是否残留 `FAILED.txt`。
    这条不属于本方案的缺陷，是取证卫生，已单列进 §6 末条供后续剧本收敛（清理或按运行分目录）。
- **v0.4.2 发布链（2026-12-05）**：版本号 0.4.1→0.4.2 由 `scripts/bump-version.sh` 产出共 4 处
  （`CMakeLists.txt:3`、README 版本声明、手册首页标题、「手册验证基线」）；新增
  `docs/release-notes/v0.4.2.md`，宣称范围严格照本节收口结果——落地访问权修复（含去重那处第二缺陷）
  与 #6 的副本掩码修复记入「修复」，服务模式成功案/负例与跨卷三案记入已知问题的**已验**部分，
  **不写「一次性 UAC 已修」**，改为显式声明 `api=create-process-with-token` 零成功样本、本发布不背书。
  状态口径随实现回写：README 三处、user-manual 首页状态表两行（UAC 行由「未通过（已知缺陷）」改
  「未验证（修复已落，缺真机一轮）」）、06-helper 首页注、09-platform-and-limits 两处。
  **tag 仍未创建**：判据 B 与判据 1 需人到显示器前点一次 UAC 同意，该轮绿了才 `git tag -a v0.4.2`
  并走 `release.yml` 的构建段＋手动发布段。
  - **2026-12-05 11:42 判据 B/1 转绿后的口径回写（本节上面两句随之过期，原文保留作当时的宣称边界）**：
    真机轮 `UAC_ONCE_OK` 取到 `api=create-process-with-token` 成功样本，发布说明、README、user-manual
    首页状态表 UAC 行、06-helper 注与 09-platform-and-limits 系统级安装格五处同批改口为「已真机跑通一轮」，
    并保留三条边界——样本量一次、未进默认 CI、`run_windows_uac_helper.ps1` 三阶段仍未跑。
    `v0.4.2` 标注 tag 已在本地建好指向 `26b4c01`，**仍未推**（推即触发 `release.yml` 构建段），等明令。
  - **2026-12-05 12:1x 三阶段真机转绿，上面三条边界中的第三条就此撤销**：用户裁定
    `run_windows_uac_helper.ps1` 三阶段算 v0.4.2 的门，载体是第二台 Windows 真机。三轮投递，前两轮红在
    剧本自身——一是 `$ErrorActionPreference='Stop'` 下原生命令的 stderr 被升级成终止错误，二是 journal
    只在安装树内查找，而事务按 helper 配置的 `work_root` 落在 `%ProgramData%` 下（产品侧恢复日志自己
    列出两个扫描根）。终轮绿：负例 `helper rejected: 提权安装器退出码 6` 且客户端 exit 8、被拒安装根的
    DACL 仍只剩继承项（未被碰），正向 journal `committed` 且 `health_passed`、审计两条
    `transaction acl staged: source=install-root users=0x001200a9 entries=4/4 inherit=0`、换入根实读带显式
    `BUILTIN\Users:(OI)(CI)(RX)`、映像带 `BUILTIN\Users:(I)(RX)`，终行 `WINDOWS_UAC_HELPER_OK`，取证里的
    脚本哈希与落库版本同值。**该轮全程没有同意框**：剧本要求管理员权限、任务按最高权限投递，客户端继承
    提权令牌，`ShellExecuteEx("runas")` 直接成功；真人点同意那一环的证据仍只来自按受限权限投递的
    `run_windows_uac_once.ps1`。样本量一次、未进默认 CI 两条边界不变。

- **2026-12-06 issue #16 的 (a)(b)(c) 落地（不改本文契约，只补载体那条腿）**：
  `platform/windows/install-helper.ps1` 新增 `Get-NativeAclRefusals`（`:108-124`）与 `Reset-RootAcl`
  （`:126-172`），重置循环（`:411-414`）改走后者——`/C` 下 `takeown`/`icacls` 退出码恒 0，逐路径失败只在
  流里，所以按盘符前缀取被拒路径（文件名不允许冒号，故切第一个 `": "`，说明文字里可以有），并打印
  退出码与非路径错误行；三条 `Set-DirectoryAcl`（`:416-418`）之后对 `%ProgramData%\relayup\work` 下的
  `relayup-helper.log`／`relayup.log` 逐个走 `Set-ProtectedFileAcl`（`:425-430`，不下 `/T`），把"载体靠
  目录继承传播救回来"这条副作用腿换成显式授权。**work 根仍不含 Users ACE**，本文 §1 第 2 条与 §3 D 行的
  契约未破；上层防线同步：`app/helper_win_common.cpp:86` 的 `log_line` 与 `src/applier.cpp:139` 的
  `append_platform_log` 不再静默丢弃打不开的载体，各报一次到 stderr/clog。
  引用位移一条：本文多处写的 `install-helper.ps1:339` 指 work 根那条 `Set-DirectoryAcl`，现位于 `:417`
  （改动前该引用就已偏 14 行——本批父提交里它在 `:353`）；历史 dated 块按原样保留不追改。
  验证等级：真机 PS 5.1 `Parser::ParseFile` 0 错（脚本 `bd35d7f1…`）、新注册的
  `relayup_windows_install_helper_reset_parse` 机上 `VERDICT PASS`（`2792a6ac…`），且四条变异锚
  （重新吞错／分隔符改回 `LastIndexOf`／整段退回父提交的裸 `| Out-Null` 循环／删掉一个载体）各自必红；
  `Reset-RootAcl` 另有真机运行形状样本（干净树 `takeown=0 icacls=0 refused=0`、缺目标 `takeown=1`
  且只落一条错误行——PS 5.1 把结尾空 stderr 行变成"消息为空、文本＝异常类型名"的记录，已按空消息过滤）。
  `relayup_helper` 目标 MSVC Release `BUILD-EXIT=0` 0 警、`src/applier.cpp` 过本机
  `clang++ -std=c++23 -fsyntax-only`、CMake configure 后 mac `ctest -N` 仍 9（PS 门按 `if(WIN32)` 注册，
  mac 不发现）。**尚未跑真机安装轮**，所以本文与手册的 Windows 部署结论一律不升级，"永久冻住"分支
  仍按 #16 追评记为"理论存在、无实机复现件（控制组 I 空断言已作废）"。
  本批**未**加旧 SID ACE 回收：脚本对安装根父目录零引用（`grep -nE 'parent|Split-Path'` 无命中），
  三个自管根由 `/inheritance:r` 整份剥显式项，跨轮不累积；真会累积的是画像目录，归 #7 的
  `Remove-RelayupHelperProfiles -Keep 3`。取证与门件证据：`~/relayup-evidence/win-p16-20261206/`
  （62 件＋`MANIFEST-20261206.txt`）与 `~/relayup-evidence/win-p16-fix-20261206/`（门件输出）。
  - **2026-12-06 S1 真机轮（H255）＋ refusal 改带原始原因（本块上面的行号、哈希与「尚未跑真机安装轮」
    三处随此过期，原文保留作当时的边界）**：
    改动一处——`Get-NativeAclRefusals` 从「只吐路径」改为返回 `{Path, Reason}`：同一行按第一个 `": "`
    切分，右侧整段留作原因；换行压平成空格（takeown/icacls 的文本不归我们塑形，原始换行会在操作者管道
    下游伪造条目）；同路径保留首次出现的原因。打印腿随之变成
    `acl reset refused: <路径> reason: <原始文本>`，调用方变量 `refusedPath`→`refusedEntries`（只取
    `.Count`，汇总行文案不变以保持可 grep 契约）。
    引用位移：`Get-NativeAclRefusals`（`:108-124`→`:108-133`）、`Reset-RootAcl`（`:126-172`→
    `:135-186`）、重置循环（`:411-414`→`:425-428`）、三条 `Set-DirectoryAcl`（`:416-418`→`:430-432`）、
    载体显式授权腿（`:425-430`→`:439-444`）；本块上面写的「work 根那条 `Set-DirectoryAcl` 现位于 `:417`」
    再位移到 **`:431`**。脚本 `bd35d7f1…`→`a00bd3f7…`（608 行）、门件 `2792a6ac…`→`8151ffd8…`。
    门件加两条锚（`refusal-line-drops-reason`／`path-only-refusal-shape-still-present`）与两个用例
    （原因含冒号、原因含换行、重复路径保首因），H255 PS 5.1 **变异实测**：baseline `VERDICT PASS`；
    M1 打印腿删 reason → `FAIL refusal-line-drops-reason`；M2 提取结果 `Reason=''` → 5 条
    `extraction-case-*` 全红；M3 退回旧 path-only 形状 → 两条锚同红；还原后 PASS，注册用例
    `ctest -R relayup_windows_install_helper_reset_parse` 1/1。
    真机一轮（本轮把「尚未跑真机安装轮」结掉，版本口径按 `CMakeLists.txt` 的
    `project(relayup VERSION 0.5.1)` ＋ `relayup_c_abi_smoke` Passed，`ctest -C Release` 10/10）：
    **(a)** A 轮用未改的脚本跑，work 根**有机命中**本 issue 抓到的形状——`takeown=0 icacls=0
    refused=2 stderr_lines=2` ＋ 两条逐路径拒绝 ＋ `carriers granted explicitly`，而 `icacls` 退出码
    依旧为 0、安装照常完成；旧实现把两路流 `| Out-Null`，同一次失败无痕。
    **(b)** 轮后两个载体与配置的 DACL 全为显式（`Inherited=False`：SYSTEM/Admins Full ＋
    `H255\relayup-helper` Modify，配置为服务账户 ReadAndExecute），载体随后前进 1530→1831→2054 B、
    mtime 前进——「先剥继承再等 `/T` 传播」的零 ACE 窗被文件级显式授权取代。
    **(c)** 以 `FileShare.None` 独占真载体后跑新构建的前台 `--serve`（独立管道名，不动服务态），
    stderr 打出一次性 marker `cannot append to …; runtime log lines are not being persisted`，载体
    `size`/`sha16`/`mtime` 三项未动；释放锁后同参数反证轮 marker 为 False 且两行落盘。
    **对上面那段「未加回收」的前提有一处冲击**：三个自管根确实不累积，但**安装根父目录**不在覆盖内，
    且能跨轮留一份孤儿 SID 显式 ACE——H255 上 `C:\relayup-051-20261205\p16` 带
    `S-1-5-21-…-1007 | Modify | Inherited=False`，该 SID `Translate(NTAccount)` 失败（当期
    `service_account_sid` 是 …-1008），五棵根含递归扫描唯此一处。清它时 `icacls /remove "*S-1-5-…-1007"`
    回 **1332 `ERROR_NONE_MAPPED`**、什么都没剥掉，须走 .NET `PurgeAccessRules(SecurityIdentifier)`。
    清后以**同一条命令行**重跑（B 轮）：三根全 `refused=0`，且服务重启块不再打
    `pending recovery: 助手配置允许非特权 SID 写入`——单变量证明该边界拒绝的成因就是这条父目录孤儿 ACE。
    回收腿要不要写、以及 (a) 是否翻成判红，仍待裁。
    取证：H255 `C:\Users\lin\relayup-evidence\win-s1-20261206\{build,probe_c,roundA,roundB}\`、本机
    UTF-8 原件副本 `~/relayup-evidence/s1-win-h255-20261206/`、台账追评
    `LinYuwei82/relayup#16` 的 `issuecomment-7449351214`。
    两条边界不变：reason 腿目前只有注入样本之外的**空窗**（B 轮 `refused=0`，A 轮的拒绝发生在加原因之前，
    成因仍未定），要拿活样本需补一轮注入锁；手册首页「保留清单」行与 §9.6 的 Windows 部署宣称**仍未升级**
    （#15 未结清，本轮面只覆盖 helper 安装／载体授权，不含更新链）。
  - **2026-12-06 注入轮 C ＋ 回收腿回修 ＋ R1/R2 真机轮（上面「回收腿要不要写」待裁随此结清，原文保留）**：
    裁定落地为「refused 不判红但必须留痕」，回收腿已写进 `install-helper.ps1`：
    `Get-SidAccountStatus`（`:218`）、`Test-AccountSidForm`（`:242`）、`Test-OrphanWriteRight`（`:250`）、
    `Select-OrphanSids`（`:269`）、`Remove-OrphanSidAclEntries`（`:290-433`），调用点取安装根父目录
    （`:681`）并把条数汇总进 install.log（`:704-708`）；`Reset-RootAcl` 的拒绝行同时落 install.log
    （`:204`）。脚本 `a00bd3f7…`→`b4d45267…`（608→867 行）、profile `f7b096d7…`→`37981cf0…`、
    门件 `8151ffd8…`→`75ec5726…`（117→501 行，57 条命名锚）。
    **注入轮 C 抓到的两处缺陷（都是回收腿自己的，不是 #16 的）**：① 解析哨兵极性反转——生产侧「空串＝可解析」
    与消费侧「空串＝孤儿」读法相反，把 SYSTEM／Administrators／Users／当期服务 SID 全判成孤儿并 purge，
    受保护父目录 DACL 被清空后安装 2 秒中止，`residual_write=0` 是「全清」的假绿；② 手抄位表把
    `FILE_READ_EA (0x8)` 当 WriteExtendedAttributes，`BUILTIN\Users: ReadAndExecute (0x200A9)` 被算可写。
    回修形状：状态对象同行携带 Name＋Reason（无从反转）、只碰账户形 SID、写权限取 `FileSystemRights::Write`
    复合 ＋ `WRITE_DAC` ＋ 两个 Win32 泛权限位，Delete/WRITE_OWNER 有意排除；再加一条**空 DACL 地板**
    （`:373`，早于 `:400` 的 `SetAccessControl`）——若 purge 会让受保护 DACL 一个显式 Allow 都不剩，
    拒绝写盘并按 `orphan acl refused: … reason: would-empty-dacl` 留痕。
    门件工程升级一处：不再注入假 resolver，而是从产品文本取出 resolver 块**点源后真跑**（已知账户判 0 孤儿、
    幽灵账户判 1 且命中的正是它），位表 18 例逐位判定、账户形 11 例，另把「PS 5.1 上 `GenericWrite`／
    `GenericAll`／`GenericRead`／`ChangeControl` 强转静默为 0」钉成运行期断言。H255 PS 5.1 变异电池
    M12–M20 **九条各自命中点名锚**、还原后 PASS；电池同时抓到门件两处自身缺陷：`@()` 包裹让
    `if (@(0) -eq 0)` 永假、地板的 `return` 锚被同形的 `if (-not $changed) { return $reported }` 顶替成
    真空断言（改为只认守卫块内），两处都已修。
    R1（`icacls C:\relayup-051-20261205\p16 /reset /T /C`）：受保护空 DACL 回到 5 条继承项、写探针由
    `拒绝访问` 变 OK（`exit=0`，7 个对象 0 失败）。R2（同 `b4d45267` 脚本、round B 参数、服务态安装）
    的判据：夹具父目录先按生产形态重建（`.NET SetAccessControl` 塞 SYSTEM/Administrators/Users 显式项 ＋
    一个账户形不可解析 SID 持 Modify），轮后控制台
    `explicit=4 orphan_sids=1 orphan_write=1 report_only=0 form_skipped=0` →
    `orphan acl purged: … sid=S-1-5-21-…-1111`（**只有这一条**）→ `residual_write=0 residual_nonaccount=0`，
    盘上 `NAMED-SURVIVES S-1-5-18/32-544/32-545 = True`、`UNRESOLVABLE-EXPLICIT=0`；install.log 的
    拒绝留痕计数 1→3、并新增 `orphan acl reclaimed root: … count: 1`。闭环：服务 `Running/Automatic`、
    `pipe ok`（`PIPECHECK-EXIT=0`）、work 根与两个载体/配置的显式授权恢复（SYSTEM/Admins ＋
    `H255\relayup-helper`）、载体 mtime 前进、映像 sha16 `CE394852…`/`94E6C6A9…`。
    **仍缺两件正样本**（需各补一轮，注入手法只能走 .NET）：`form_skipped>0`（非账户形的不可解析写项被形筛留下）与
    `would-empty-dacl` 地板真的拦下一次写盘；另有 R2 顺带暴露的夹具边界——父目录若不当期服务 SID
    写权，helper 运行期打 `pending recovery: 安装根父目录不可写`。它与 B 轮那条
    `助手配置允许非特权 SID 写入` **不是同一判定的两支，而是同一段前置校验里前后相邻的两道门**：
    `src/transaction.cpp:232` 的 `is_directory_writable(parent)`（写性探针）先红，
    通过后才轮到 `:236` 的 `validate_helper_directory(parent, …)`，其不可信写 ACE 分支落在
    `src/helper_config_file.cpp:158`。两道都属布局口径而非本批缺陷。
    取证：H255 `C:\Users\lin\relayup-evidence\win-s1-20261206\{roundC,roundD}\` 与
    `C:\relayup-gate-r2\{battery_r3,gate_r5,roundD,r1}.log`、本机
    `~/relayup-evidence/s1-win-h255-20261206/{gate-r3,roundD,roundC}\`；手册首页「保留清单」行与 §9.6
    的 Windows 部署宣称**仍未升级**（#15 未结清）。
  - **2026-12-06 合流复核补记：回收腿的一条已知残口（口径缺口，非本轮判红）**：不可解析 ≠ 已删除。
    `Select-OrphanSids` 把 resolver 抛出的任何异常都记成孤儿（`install-helper.ps1:280`），而
    `Get-SidAccountStatus` 把 `Translate()` 的失败统一收进「`Name` 空 ＋ `Reason` 原文」
    （`:233-238`），回收体交给判定的正是这个 `Name`（`:316-319`），`Reason` 只用于留痕（`:382`）。
    形筛（`:247`）放行的是**机器账户与域账户同形**的 `S-1-5-21-authority-rid`；脚本既没有拿本机
    SID 前缀做比较，也没有 `LookupAccountSid` 取账户域名再判可达（两者在本文件 0 命中）。于是安装根
    父目录上若挂着**域账户**的显式写 ACE，而那个域当前不可达（离线、信任缺失、DC 不可用），它会被当作
    已删账户 purge。三条护栏限的是误删的**范围**（只碰账户形、只碰写权、`would-empty-dacl` 地板），
    不改变「瞬时不可达」与「永久已删」在此判定里不可区分这一点。**本批无样本**：两台真机都是工作组机，
    该分支既没复现也没反证。后果面只说得到证据支持的那半步——被 purge 的若是 helper 运行所需的写权，
    下一轮由 `src/transaction.cpp:232` 的写性探针显式打成
    `pending recovery: 安装根父目录不可写`（即上面 R2 段末那条边界），属可修复的拒绝而非静默失效；
    若那条写权属于第三方客户端账户，本批没有任何取证说明它如何表现。收口选项（**未做，需裁定**）＝
    按本机 authority 前缀收窄候选，或对带域名的账户先验可达再 purge。

