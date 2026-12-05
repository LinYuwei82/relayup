# 6. 特权助手：系统级安装前的配置自检

普通用户模式要求安装根父目录可写，适合用户级安装。安装到 `/Applications`、
`C:\Program Files`、`/opt` 等系统目录时，应使用各平台的特权助手：

| 平台 | 传输与权限边界 | 安装脚本 |
| --- | --- | --- |
| macOS | XPC Mach service + LaunchDaemon，校验客户端 identifier / Team ID | `platform/macos/install-helper.sh` |
| Windows | SCM 服务 + 命名管道（管理员组 + 客户端账户 ACL），专用低权账户 | `platform/windows/install-helper.ps1` |
| Linux | systemd 服务 + Unix socket，`SO_PEERCRED` 校验 uid | `platform/linux/install-helper.sh` |

> Windows 侧已在真机上验证服务安装、断 SSH 存活、重启自启、停起后管道可用、非管理员连接被拒、
> helper 自更新停服替换、计划任务降级模式与 helper profile 稳定性（`test_windows_helper_profile.ps1`
> 23 断言 0 失败），并已由 `run_windows_service_pipe.ps1` **经服务命名管道完成一次真实替换**：
> 成功案 journal `committed` 且 `health_passed`、客户端 exit 0，失败案 `rolled_back`、客户端 exit 8，
> 全程无 UAC 同意弹窗。`run_windows_file_lock.ps1`（占用 / 重试 / 健康失败回滚）与
> `run_windows_cross_volume.ps1`（自建 VHD：commit / rollback / materialize）也各三案通过。
> 服务模式的重启前**令牌特权启用（acquisition）**同批转绿：事务日志给出 `relaunch privilege acquire: …`
> 与 `relaunch api=create-process-as-user`；缺权时的 fail-closed 链已用临时账户撤销
> `SeAssignPrimaryToken` 主动构造（拒绝文案点名 `不在令牌`、事务 `rolled_back`、客户端 exit 8），并配
> 「同配置唯一变量＝该权在不在」的反证排除会话非交互这一并列成因。
> 事务落地实体的访问权定型同批真机闭环：换入根与 `app.exe` 带 `BUILTIN\Users:(I)(RX)`、审计行
> `transaction acl staged: … users=0x001200a9` 且无 `failed=1`；撤掉安装根读控制权的负例 fail closed
> （拒绝带内层原因、终态停在 `materializing`、旧版原地仍可启动）；真实跨卷的纯继承来源整份重放
> （`entries=5/5 inherit=5`）。详见 [../win-transaction-file-acl.md](../win-transaction-file-acl.md)。
> **非提权客户端经 UAC 一次性提权的真实替换已取到真机成功样本（2026-12-05）**：v0.4.1 上该路径落
> `CreateProcessWithTokenW` 报 `ERROR_ACCESS_DENIED(5)`——一次性提升令牌的 `SeAssignPrimaryToken` 属
> 「不在令牌」（LSA 授权无法注入 UAC 过滤令牌），acquisition 无从启用，故恒落 WithToken 分支。
> 根因两条，都随 v0.4.2（issue #6）修复：令牌副本 `DuplicateTokenEx` 掩码缺 `TOKEN_ADJUST_SESSIONID`
> （必要前提，缺它连副本都建不出来），以及上面那条换入实体继承受限访问权（真机判据 2 的门，
> 掩码补齐后该 API 仍报 5）。真人轮 `tests/e2e/run_windows_uac_once.ps1` 出 `UAC_ONCE_OK`，同轮
> `relaunch api=create-process-with-token` ＋ `relaunch privilege acquire: assign_primary=未授予 … adjusted=1`
> ＋ journal `committed` ＋ 客户端 exit 0，换入根带 `BUILTIN\Users:(OI)(CI)(RX)`、`install\MyApp.exe` 带
> `BUILTIN\Users:(I)(RX)`。口径边界：样本量一次、载体是验证用假应用、未进默认 CI，且验收要求人处在显示器
> 前——同意框满 120 秒被系统自动取消，其结果与人工点「否」在客户端同为 exit 7；
> `run_windows_uac_helper.ps1` 三阶段（`install-helper.ps1` 安装＋未签名客户端负例＋正向提交）已于
> 2026-12-05 真机跑通一轮：负例 `helper rejected: 提权安装器退出码 6` 且客户端 exit 8，正向 journal
> `committed`、审计 `transaction acl staged: … users=0x001200a9`、终行 `WINDOWS_UAC_HELPER_OK`。
> 该轮以已提权的计划任务投递，客户端继承提权令牌，因此**全程没有出现同意框**——真人点同意这一环仍只有
> `run_windows_uac_once.ps1` 一轮证据。重启 API 选择规则与真机判据见
> [../win-relaunch-token-privileges.md](../win-relaunch-token-privileges.md)。
> macOS 已在本机验证 LaunchDaemon 安装/运行/卸载，以及经 Mach service 完成真实更新
> （成功提交、健康失败回滚、提前退出回滚，客户端与重启进程均以 `501:20` 运行）；
> 并验证 Developer ID 签名 + 公证装订的 dmg、Team ID 客户端签名校验、平台签名
> `strict/verified`。`--require-notarization` 对裸可执行文件的限制见 6.2。
> Linux 已在 Debian 13 验证 systemd + Unix socket 安装、伪签名拒绝与有效更新提交。

## 6.1 先用 --check 自检配置

`--check` 只解析参数、校验配置并打印服务名和安装根，不启动服务：

```bash
relayup_helper --product demo \
  --install-root /tmp/relayup-manual-demo/install \
  --relaunch-exe MyApp \
  --public-key "$(cat release-key.public)" \
  --check \
  --client-identifier com.example.demo \
  --client-team-id BMCUC4B6XX
```

![helper 配置自检](images/06-helper.png)

实际输出：

```text
helper config ok: com.relayup.helper -> "/tmp/relayup-manual-demo/install"
```

`install-root` 必须是绝对路径。传相对路径会得到：

```text
invalid helper config: 助手必须配置 product 和绝对安装根
```

macOS 默认要求客户端身份；缺少 `--client-identifier` 时：

```text
invalid helper config: 助手未配置客户端身份
```

`--allow-unsigned-client` 仅用于开发调试，不能用于生产。

## 6.2 macOS 安装

```bash
sudo platform/macos/install-helper.sh \
  --helper ./build/relayup_helper \
  --product myapp \
  --install-root /Applications/MyApp.app \
  --relaunch-exe Contents/MacOS/MyApp \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-identifier com.example.myapp \
  --client-team-id ABCDE12345
```

脚本会依次：

1. `codesign --verify --strict` 校验 helper；
2. 执行 `relayup_helper --check` 自检；
3. 复制到 `/Library/PrivilegedHelperTools/com.relayup.helper`；
4. 渲染 LaunchDaemon plist，先 `launchctl enable` 再 `launchctl bootstrap`
   （卸载脚本会 disable 该 label，先 enable 才不会返回 EIO）。

更新器侧在完整可信参数之外指定 `--helper-service com.relayup.helper`。生产环境要求使用
Developer ID 签名并公证 helper，宿主与 helper 使用同一 Team ID。

卸载：

```bash
sudo platform/macos/uninstall-helper.sh
```

默认保留数据与日志目录（`/Library/Application Support/com.relayup.helper` 与
`/Library/Logs/relayup-helper.log`）：服务模式把 work root 放在数据目录下，未提交或未恢复的事务
可能还在里面。脚本结尾固定输出一行后置核对（`daemon/plist/binary/data-root/log`），保留项逐条列出；
`--purge-data` 连数据目录与日志一并删除，删除前先把日志复制到 `/tmp` 备查。

**验证等级（2026-12-05）**：脚本过 `bash -n` 与形状复核；**带 root 的卸载轮尚无真机证据**（需要
系统级安装的放行），同一后置核对契约在 Windows 侧已实机验绿。

本安装/卸载流程与 Mach service 更新链路已在本机 macOS 15.8.3 验证（开发模式 `--allow-unsigned`）：

- 安装：`launchctl print` 显示 `state = running`、`type = LaunchDaemon`、
  `program = /Library/PrivilegedHelperTools/com.relayup.helper`；helper 进程 `ps` 为 `root 0:0`，
  plist 与 helper 为 `root:wheel`（0644/0755），`plutil -lint` 通过。
- 成功链路：客户端（`lin 501:20`）经 `--helper-service com.relayup.helper` 提交 journal，
  helper 完成物化与同卷换入（安装根与事务目录 device 相同），以 `501:20` 重启新进程
  （`ps` 实测 `lin 501 20`）；ready 握手后 journal 先落盘 `health_passed=true`，最终
  `state=committed`、客户端 exit 0；安装根 `new.txt` 出现、`old.txt` 消失、`app` 为新实体哈希。
- 健康失败回滚：新程序显式报告失败，journal 依次经过 `health_wait → rollback_pending →
  rolled_back`，客户端 exit 8，helper 日志为 `新程序显式报告更新失败：fake failure`；
  `old.txt` 与旧 `app` 哈希回位，`new.txt` 不存在。
- 提前退出回滚：新程序在健康检查前退出，journal 经过 `health_wait → rollback_pending →
  rolled_back`，客户端 exit 8，helper 日志为 `新程序在健康报告前退出`（立即回滚，不等
  health_timeout），旧实体同样回位。
- 平台签名未启用，journal 中 `platform_signature_status=not_checked`。

重装缺陷：卸载脚本会把 label 置为 disabled，旧版安装脚本在 `bootstrap` 之后才 `enable`，
导致“装过—卸载—再安装”返回 `Bootstrap failed: 5: Input/output error`。现已改为
`bootstrap` 前先 `launchctl enable`。

Developer ID 与公证（本机证书 `Developer ID Application: Yuwei Lin (BMCUC4B6XX)`）：

- 发布 dmg 由发布脚本签名、公证并装订：notarytool submission `29a166a8-643d-46c1-90a2-9b29d0eb0814`
  状态 `Accepted`，`xcrun stapler validate` 通过，`spctl --type open` 为
  `accepted / source=Notarized Developer ID`。
- 从该 dmg 取出已签名 helper 安装后，`codesign` 显示
  `Authority=Developer ID Application: ... (BMCUC4B6XX)`、`TeamIdentifier=BMCUC4B6XX`、
  带安全时间戳；helper 与客户端均以 hardened runtime 签名。
- 签名客户端：helper 配置 `--client-identifier relayup_app --client-team-id BMCUC4B6XX` 时，
  来自该 dmg 的签名客户端通过校验并完成提交；把 team 改成错误值后客户端被拒
  （`客户端签名不满足要求（OSStatus -67050）`），安装根未改动。
- 平台签名：同一份签名 helper 以 `--require-platform-signature` 安装，Developer ID 签名的
  worker 载荷使 journal 记录 `platform_signature_mode=strict`、`platform_signature_status=verified`，
  `state=committed`、客户端 exit 0。

公证校验（按 CDHash 记录）：

- 安装时追加 `--require-notarization --notarized-cdhashes <包内清单>`；安装脚本把清单复制到
  `/Library/Application Support/com.relayup.helper/notarized-cdhashes.txt`（root:wheel 0644）。
- `--require-notarization` 不再调用 `spctl`，改为读取该清单，把载荷
  `codesign -dvvv` 的 CDHash 与清单逐行比对。清单由 `scripts/package-macos.sh` 在
  公证 `Accepted` 后用 `notarytool log` 的 `ticketContents` 核对，对裸可执行文件同样有效。
- 实测（submission `736dab87-…` 的 `ticketContents`，worker CDHash `8fa19c90…`）：
  记录内 CDHash → journal `strict/verified`、`committed`、客户端 exit 0；
  已签名但未公证的 CDHash（`54812454…`）→ `invalid`、`rolled_back`、exit 8，
  helper 日志 `载荷 CDHash 不在公证记录中`；
  未配置记录 → 事务创建前拒绝（exit 7，日志 `未配置公证 CDHash 记录`）。
- 清单由安装脚本以 `root:wheel 0644` 安装；缺失即失败，不会静默放行。
- 发布侧的「生成清单 → 公证 Accepted → `ticketContents` 逐项核对」已在 v0.3.5 真实发布中
  端到端执行；任一 CDHash 对不上即中止发布。v0.3.2 产物与 Release 资产不重发、不覆盖。
- 公证凭据保存在 Keychain profile `relayup-notary`，App 专用密码未写入仓库或日志。

查进程时注意：`ps -axo user,pid,comm | grep -F '[com.relayup.helper]'` 查不到属预期，
`-F` 把方括号当作字面量，实际在找带方括号的字符串；应使用
`ps -axo user,pid,comm | grep -F 'com.relayup.helper'` 或 `pgrep -f com.relayup.helper`。

## 6.3 Windows 安装

管理员 PowerShell：

```powershell
.\platform\windows\install-helper.ps1 `
  -Helper .\build\Debug\relayup_helper.exe `
  -Boot .\build\Debug\relayup_boot.exe `
  -Product "myapp" `
  -InstallRoot "C:\Program Files\MyApp" `
  -RelaunchExe "MyApp.exe" `
  -ClientExe "C:\ProgramData\relayup\bin\relayup_app.exe" `
  -PublicKey $env:RELAYUP_PUBLIC_KEY
```

`-ClientExe` 指向更新器自身的可执行文件（helper 用它比对请求方进程的镜像路径并校验签名），
**该路径不得位于安装根内**：更新应用时安装根会被整体替换，放在其中的更新器会一起被覆盖，
helper 也就无法再信任一个会被应用更新改写的镜像。

脚本校验 helper/boot 的 Authenticode 签名，创建专用低权账户，复制二进制到
`%ProgramFiles%\relayup\`，写入受保护配置，注册并启动 `relayup-helper` 服务；同时保留
`relayup_boot --recover-pending` 启动任务。命名管道只允许 Administrators 与 `-ClientAccount`
连接。服务失败会按 SCM 恢复动作自动重启；helper 自身更新通过重跑脚本完成（停服 → 替换 → 启动）。

**账户与 profile 生命周期**

- 账户只在首次安装时创建，之后按名称复用；重跑安装脚本不会删除或重建账户，SID 保持稳定。
  请保持 `-ServiceAccount` 不变（默认 `relayup-helper`）；每次更新传入带版本号的新账户名会重新
  引入账户/profile 累积，保留清理也只按当前账户名匹配。
- Windows 在账户首次“加载 profile 的登录”时创建 `C:\Users\<账户>`；若该目录不可复用（例如账户被
  删除后重建、旧 profile 残留），会依次退化为 `C:\Users\<账户>.<主机>`、
  `<账户>.<主机>.000`、`.001`……这就是旧版本累积目录的来源。
- 本脚本在 SID 没有既有注册时，把 `ProfileImagePath` 固定注册到
  `%ProgramData%\relayup-profile`（目录 ACL：Administrators/System/服务账户 Full），后续更新
  始终复用这一路径；已有注册（包括旧版在 `C:\Users` 下的目录）只复用、不改写，避免搬动正在使用
  的 profile。服务模式还会显式设置 `LoadUserProfile=0`，helper 本身不依赖 HKCU。
- 安装提交后（服务 Running 且 `--pipe-check` 通过）才执行保留清理：只保留最近
  `-KeepLegacyProfiles`（默认 3）个旧 `C:\Users\relayup-helper*` 目录，活动 profile 永不删除；
  正在加载/被占用、reparse point 或删除失败的项目会跳过并写入
  `%ProgramData%\relayup\install.log`。清理失败只记录，不影响已经完成的安装。
- 如需完全关闭该清理：`-SkipLegacyProfileCleanup`。

权限与占用风险：注册 ProfileList、修改 profile 目录 ACL、删除 `C:\Users` 下的目录都需要管理员权限
（脚本本身已要求）；被加载的 profile 无法删除，脚本通过 `Win32_UserProfile.Loaded` 和删除异常双重
跳过；无法可靠枚举加载状态时整轮跳过清理；不会改写在用 profile 的 `ProfileImagePath`。上述注册表/CIM/ACL
行为在 macOS 开发机上无法真机验证，Windows 侧需运行 `tests/e2e/test_windows_helper_profile.ps1` 与
`tests/e2e/run_windows_uac_helper.ps1` 复核。

无服务权限时用 `-Mode Task` 注册启动计划任务作为降级方案。生产必须使用 Authenticode 签名；
`-AllowUnsigned` 只用于开发。

服务安装后的验证要点（Windows 真机实测）：

```powershell
Get-Service relayup-helper                      # Running / Automatic
Get-Process relayup_helper | Select SessionId   # 0，断开 SSH 后仍在
& "$env:ProgramFiles\relayup\relayup_helper.exe" --pipe-check relayup-helper
# 非管理员账户应连接失败；管理员应成功
```

helper 自更新：重跑安装脚本即可，脚本会停服、替换、重启，无需手工 kill。

卸载：

```powershell
.\platform\windows\uninstall-helper.ps1
```

默认保留账户与 profile，便于下次更新复用；`%ProgramData%\relayup` 作为服务模式默认 work root 同样
保留（未提交或未恢复的事务可能在里面），保留内容会在结尾逐条列出。需要彻底删除时使用
`-RemoveAccount`：脚本会删除账户，并尽力删除其 ProfileList 注册和 profile 目录（占用/锁定项跳过并
记录日志）；`-PurgeData` 连数据目录一并删除，删除前先把 `install.log` 复制到 `%TEMP%`，否则purged
的那轮不留任何"卸载到底做了什么"的痕迹。

服务凭据 `%ProgramData%\relayup\service.credential` 的删除**不再只跟随 `-RemoveAccount`**：安装脚本
为它创建的每个 helper 账户复用同一份机器级 DPAPI 文件，所以凭据必须无条件清理；但当机上仍注册着
其它 relayup helper 服务时脚本改为保留并写明原因——此时删掉它等于把另一个账户的口令 strand 掉。

卸载结尾固定输出一行后置核对，把"卸载失败"与"按设计保留"分开（此前只能靠人工逐目录翻找）：

```text
uninstall post-check: service=0 account=1 tasks=0 install-root=0 data-root=1 credential=0 profile-dir=2
```

`profile-dir` 非零时脚本另给一行原因：账户已删但系统仍持有该画像的 `NTUSER.DAT`/`UsrClass.dat`
hive，`Remove-Item` 与 SYSTEM 身份的 `reg unload` 都会拒绝，只能重启后再清——这属 OS 约束，
不是卸载失败。

**验证等级（2026-12-05）**：以上行为在一台 Windows 真机（0.5.0 口径二进制）由
`tests/e2e/run_windows_uninstall_postcheck.ps1` 两轮验绿：默认轮断言 `credential=0`、账户与数据根
按设计保留且逐条报告、空安装根被移除；`-RemoveAccount -PurgeData` 轮断言计数全 0 且日志已备份。
剧本自身在真机 PowerShell 5.1 过 `ParseFile`（0 错）。样本量各一轮、未进默认 CI。

**默认 CI 到底覆盖了哪一层（2026-12-05 读 job log 实核，run `47523761102`／提交 `f482748`，逐 job 6/6 success）**：
`windows-latest` 的 Build 步带 `transaction_acl_win.cpp` 编译行 1 条，Test 步 `100% tests passed out of 9`（57.14s），
Real-process E2E 步执行 `tests/e2e/run_local_update.sh`，四轮 `acl-audit: ok`（`case=commit`／`rollback`／
`failure`／`timeout`）之后落 `RELAYUP_E2E_OK`。但**上一段的真机结论不在 CI 里**：同一份日志中
`install-helper`、`uninstall-helper`、`run_windows_uninstall_postcheck.ps1`、`run_windows_v4_boundaries.ps1`、
`run_windows_uac_once.ps1`、`probe_windows_stale_helper_log.ps1` 全部 0 命中——这些是需要真机与单独放行的
取证件，`ci.yml` 在 Windows 侧只调 `run_local_update.sh`（Linux 侧另跑 `platform/linux/smoke-test.sh`）。
所以 CI 绿证明的是事务与落地访问权判定在 windows-latest 上成立，**不等于**本节安装/卸载脚本的行为被 CI 复现过。

## 6.4 Linux 安装（不在承诺范围）

> **边界说明**：Linux 只承诺用户级安装（安装根在当前用户可写目录，不需要 root、systemd、
> helper 或 polkit agent）。本节的系统级安装脚本仅作为实现参考，**不受支持、不在承诺范围内**，
> 请勿把它当作生产部署路径。预检不通过（非 root、缺少 helper、没有 systemd、systemd 未运行、
> 缺少 unit 模板）会直接报错退出；写入阶段失败会回滚 unit、配置、服务与本次创建的目录，
> 不会留下半装状态。六种情形的具体报错与回滚见
> [9.2 安装根与权限](09-platform-and-limits.md#92-安装根与权限)。

```bash
sudo platform/linux/install-helper.sh \
  --helper ./build/relayup_helper \
  --product myapp \
  --install-root /opt/MyApp \
  --relaunch-exe MyApp \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-uid "$(id -u "$USER")" --client-gid "$(id -g "$USER")"
```

脚本安装 `/usr/local/libexec/relayup/relayup_helper`，写入 `/etc/relayup/helper.json`，安装并启动
`relayup-helper.service`。默认 socket 为 `/run/relayup/helper.sock`，权限 `0660`。

保留清单（`preserved_paths`，见 [../v4-protocol.md](../v4-protocol.md)）在服务模式下由这份受保护配置决定
上限：安装脚本用 `--preserve <relative>`（Windows 为 `-Preserve`，可重复）写这个键，条目是安装根内的
安全相对路径；已装好的部署要改上限，仍按受保护配置手工编辑 `/etc/relayup/helper.json`（Windows 为安装
目录下的 `relayup-helper.json`）并重启 helper。请求方 journal 里的同名数组只是事务自述，超出配置上限即判红。

更新器侧指定 `--helper-service /run/relayup/helper.sock`。GUI 会话的
`DISPLAY`/`WAYLAND_DISPLAY` 需要宿主自行处理。

卸载：

```bash
sudo platform/linux/uninstall-helper.sh
```

默认保留数据目录 `/var/lib/relayup`（服务模式 work root，可能有未恢复事务），结尾的后置核对行
（`unit/active/binary/config/data-root`）会列出保留内容；`--purge-data` 连数据目录与
`/run/relayup` 一并清理。**验证等级（2026-12-05）**：脚本过 `bash -n` 与形状复核；带 root 的卸载轮
尚无真机证据（需要系统级安装的放行），同一后置核对契约在 Windows 侧已实机验绿。

已在 Debian 13（kernel 6.12、systemd 257）验证：脚本安装并启动 `relayup-helper.service`，
`/run/relayup/helper.sock` 就绪；伪签名 journal 被拒绝，有效更新完成换入、健康握手并提交；
卸载后服务、socket、配置、二进制与 unit 文件均被清理。

## 6.5 安全清单

- [ ] helper、更新器、主程序使用正式签名；生产环境完成公证/时间戳
- [ ] macOS 配置 `--client-identifier` 与 `--client-team-id`，不使用 `--allow-unsigned-client`
- [ ] Windows 配置 `-ClientExe`（更新器自身的绝对路径，且不在安装根内），helper 据此校验请求方镜像路径
- [ ] Linux 配置最小权限的 `--client-uid` / `--client-gid`
- [ ] 安装根使用绝对路径，且不在可被普通用户随意改写的目录
- [ ] 公钥通过受保护配置提供，helper 不会接受请求方临时传入的公钥
