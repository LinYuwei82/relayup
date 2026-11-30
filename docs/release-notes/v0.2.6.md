# relayup v0.2.6

2026-11-30

## 变更

- 发布编排在生成汇总校验和前，先用 `shasum -c` 复核 mac/windows/linux/source 四份
  SHA256SUMS；产物损坏或被替换时直接中止。
- `--resume` 的构建状态绑定 commit：已有产物与当前 tag commit 不一致时重新构建，
  不再复用陈旧产物。
- Gitee 上传不再自动重试非幂等 POST；上传失败后由 `--resume` 先删除同名附件再重传。
- Linux 产物架构改为从构建机 `uname -m` 读取（可用 `RELAYUP_LINUX_ARCH` 覆盖），
  不再硬编码 `x86_64`。
- Windows zip 保留顶层目录，与 macOS/Linux 包结构一致。
- `bump-version.sh` 只替换已知版本声明位置，不再全局替换相同版本字符串。
- `--unsigned` 输出路径做规范化判断，`dist/`、`dist` 子目录等写法都会被拒绝。
- README 与 docs 的发布说明对齐本地脚本入口、手动 tag 与当前待办项。

## 修复

- 预检按版本声明位置校验 README/docs/ci.yml 的版本号，并拒绝旧版本残留；此前示例行
  含当前版本号会掩盖版本声明未更新。
- Gitee 删除同名附件失败不再被忽略，非 200/204/404 直接中止发布。
- macOS 打包统一解析 `spctl` 路径，PATH 受限时不会等到公证完成后才失败。

## 升级注意

- 协议不变：journal schema 2、helper protocol 2、health protocol 2、C ABI 4、RLDP2；
  Rust crate 版本为 0.2.6。
- 本次只涉及发布脚本与文档，无运行时行为变化，不需要重装 helper。

## 产物

- macOS arm64：`relayup-v0.2.6-macos-arm64.tar.gz`、`relayup-v0.2.6-macos-arm64.dmg`
  （已签名、公证并装订）
- Windows x64：`relayup-v0.2.6-windows-x64.zip`
- Linux x86_64：`relayup-v0.2.6-linux-x86_64.tar.gz`
- 源码：`relayup-v0.2.6-source.tar.gz`（AGPL-3.0 对应源码）

校验：随发布附 `SHA256SUMS-macos.txt`、`SHA256SUMS-windows.txt`、
`SHA256SUMS-linux.txt`、`SHA256SUMS-source.txt` 与 `SHA256SUMS-all.txt`。
