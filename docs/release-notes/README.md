# 发行说明（Release Notes）

每个版本一个文件：`vX.Y.Z.md`，文件名必须与 Git tag 完全一致（含 `v` 前缀）。

发布时按以下顺序取正文：

1. 本目录下的 `vX.Y.Z.md`（首选，面向用户，人工维护）；
2. 缺失时用 `git log --no-merges v<上一个 tag>..vX.Y.Z` 自动生成（仅兜底，不面向用户）。

GitHub 与 Gitee 必须使用同一份正文，不要依赖平台自动生成，否则两端内容会不一致。

发布分两段，CI 行为固定为：

1. 推 `v*` tag 触发 `.github/workflows/release.yml` 的构建段：三平台构建 + `ctest` +
   源码包 / 预编译产物 / SDK 打包，生成各平台校验和并上传 Actions artifacts。
   **不创建或更新 GitHub/Gitee Release。**
2. 手动 `workflow_dispatch` 运行同一工作流并输入已构建成功的 tag：发布 job 通过 GitHub API
   找到该 tag 的构建 run，下载其 artifacts（不重复编译），校验源码包与三平台 SDK 后创建
   GitHub Release，并把同一批资产同步到 Gitee。**源码包、预编译产物与 SDK 属于发版必需附件，
   必须同批上传**；AGPL 对应源码与 SDK 分开缺失时发布失败。手动发布要求配置 `GITEE_TOKEN`。

本机 `scripts/release-local.sh` 是可选的本机发布路径，用于本机签名/公证、补发或 `--dry-run` 预演。
两个入口都不创建也不推送 tag：tag 需人工 `git tag -a vX.Y.Z` 后推送到 Gitee 与 GitHub 两个远端。
也可以先用 `--build-only` 在当前 HEAD 构建，打 tag 后再用 `--resume` 续跑发布。

## 发布门禁

macOS 产物必须完成 Developer ID 签名 + `notarytool` 公证 + `stapler` 装订后才能作为发行资产。
`scripts/preflight-release.sh` 缺少证书、公证凭据或 `codesign`/`hdiutil`/`stapler`/`spctl` 任一工具时直接阻断，
没有降级开关。
`--unsigned` 自测包（文件名带 `-UNSIGNED`、无 dmg、无发布校验和）不得上传，也不得写进本目录「产物」列表。

`package-macos.sh` 新增的「生成 `notarized-cdhashes.txt` → 公证 `Accepted` → 用 `notarytool log`
的 `ticketContents` 逐项核对」流程尚未端到端真跑，将在下一次发版首次执行。任一二进制 CDHash
未出现在 `ticketContents` 中即中止发布，不产出可发布 dmg。该约定不回溯 v0.3.2：既有 v0.3.2
产物与 Release 资产不重发、不覆盖。

## 提交范围

发版提交必须按路径显式添加（`git add <file> ...`），禁止使用 `git add -A` / `git add .` 盲加整个工作区。
工作区常含 `dist/` 发布产物、构建目录与临时文件；`dist/` 已加入 `.gitignore`，不得进入版本库，
否则会把历史二进制带进 release 的对应源码包。

## 远程源码分发

Windows 构建机不使用系统 `tar` 解包源码，改为 zip + PowerShell `Expand-Archive`
（`scripts/remote/extract-source.ps1`），并在解包前校验 SHA256、解包后校验 `CMakeLists.txt`
与文件总数；Linux 侧流式解包后同样校验文件数。目的：

- 避免不同 bsdtar/GNU tar 版本在参数、长路径和编码上的行为差异；
- 解包不完整时立即失败，而不是等到 CMake configure 中途才报错；
- 长时间远程构建使用 SSH keepalive，网络抖动不会静默带走构建进程。

## 写法

- 第一行标题固定为 `# relayup vX.Y.Z`，第二行写发布日期（`YYYY-MM-DD`）。
- 按「新增 / 修复 / 变更 / 升级注意 / 产物」分组，没有内容的组直接省略。
- 只写用户可感知的变化，不写内部重构细节或纯测试改动。
- 「升级注意」必须写清协议版本（journal schema / helper protocol / health protocol /
  C ABI / RLDP）、最低系统版本、是否需要重装 helper。
- 「产物」列出本次发布的文件名，便于与 Release 资产逐一核对。

## 模板

```markdown
# relayup vX.Y.Z

YYYY-MM-DD

## 新增
- ...

## 修复
- ...

## 升级注意
- 协议不变：journal schema 2、helper protocol 2、health protocol 2、C ABI 5、RLDP2。
- ...

## 产物
- macOS arm64：`relayup-vX.Y.Z-macos-arm64.tar.gz`、`.dmg`
- Windows x64：`relayup-vX.Y.Z-windows-x64.zip`
- Linux x86_64：`relayup-vX.Y.Z-linux-x86_64.tar.gz`
- SDK：`relayup-vX.Y.Z-sdk-macos-arm64.tar.gz`、`...-sdk-linux-x86_64.tar.gz`、`...-sdk-windows-x64.zip`
- 源码：`relayup-vX.Y.Z-source.tar.gz`

校验：随发布附 `SHA256SUMS-*.txt`。

SDK 包含 `include/relayup/`、静态库、`relayup_app`/`relayup_helper`、CMake package config、
`VENDORED.json` 与授权文件；以 `ffi.h` 的 C ABI 为主要接入面。源码包与 SDK 必须在同一发布批次上传。
```
