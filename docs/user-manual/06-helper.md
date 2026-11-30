# 6. 特权助手：系统级安装前的配置自检

普通用户模式要求安装根父目录可写，适合用户级安装。安装到 `/Applications`、
`C:\Program Files`、`/opt` 等系统目录时，应使用各平台的特权助手：

| 平台 | 传输与权限边界 | 安装脚本 |
| --- | --- | --- |
| macOS | XPC Mach service + LaunchDaemon，校验客户端 identifier / Team ID | `platform/macos/install-helper.sh` |
| Windows | SCM 服务 + 命名管道（管理员组 + 客户端账户 ACL），专用低权账户 | `platform/windows/install-helper.ps1` |
| Linux | systemd 服务 + Unix socket，`SO_PEERCRED` 校验 uid | `platform/linux/install-helper.sh` |

> Windows 侧已在 12600K 上验证服务安装、断 SSH 存活、重启自启、停起后管道可用、非管理员连接被拒、
> helper 自更新停服替换，以及计划任务降级模式。经命名管道执行一次真实替换尚未验证；
> macOS/Linux 的服务安装与客户端身份校验本次未重新执行。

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
4. 渲染 LaunchDaemon plist 并 `launchctl bootstrap`。

更新器侧在完整可信参数之外指定 `--helper-service com.relayup.helper`。生产环境要求使用
Developer ID 签名并公证 helper，宿主与 helper 使用同一 Team ID。

卸载：

```bash
sudo platform/macos/uninstall-helper.sh
```

以上安装/卸载流程本次未验证。

## 6.3 Windows 安装

管理员 PowerShell：

```powershell
.\platform\windows\install-helper.ps1 `
  -Helper .\build-release\relayup_helper.exe `
  -Boot .\build-release\relayup_boot.exe `
  -Product "myapp" `
  -InstallRoot "C:\Program Files\MyApp" `
  -RelaunchExe "MyApp.exe" `
  -ClientExe "C:\Program Files\MyApp\relayup_app.exe" `
  -PublicKey $env:RELAYUP_PUBLIC_KEY
```

脚本校验 helper/boot 的 Authenticode 签名，创建专用低权账户，复制二进制到
`%ProgramFiles%\relayup\`，写入受保护配置，注册并启动 `relayup-helper` 服务；同时保留
`relayup_boot --recover-pending` 启动任务。命名管道只允许 Administrators 与 `-ClientAccount`
连接。服务失败会按 SCM 恢复动作自动重启；helper 自身更新通过重跑脚本完成（停服 → 替换 → 启动）。

无服务权限时用 `-Mode Task` 注册启动计划任务作为降级方案。生产必须使用 Authenticode 签名；
`-AllowUnsigned` 只用于开发。

服务安装后的验证要点（12600K 实测）：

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

## 6.4 Linux 安装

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

更新器侧指定 `--helper-service /run/relayup/helper.sock`。GUI 会话的
`DISPLAY`/`WAYLAND_DISPLAY` 需要宿主自行处理。

卸载：

```bash
sudo platform/linux/uninstall-helper.sh
```

本次未验证。

## 6.5 安全清单

- [ ] helper、更新器、主程序使用正式签名；生产环境完成公证/时间戳
- [ ] macOS 配置 `--client-identifier` 与 `--client-team-id`，不使用 `--allow-unsigned-client`
- [ ] Windows 配置 `-ClientExe`，helper 据此校验请求方镜像路径
- [ ] Linux 配置最小权限的 `--client-uid` / `--client-gid`
- [ ] 安装根使用绝对路径，且不在可被普通用户随意改写的目录
- [ ] 公钥通过受保护配置提供，helper 不会接受请求方临时传入的公钥
