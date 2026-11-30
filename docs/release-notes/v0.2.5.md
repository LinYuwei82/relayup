# relayup v0.2.5

2026-11-30

## 新增

- Windows helper 强制校验调用方（更新器）的 Authenticode 签名，并支持通过
  `client_identifier` 固定签名证书的 SHA-1 指纹：未签名、签名无效或指纹不匹配的客户端
  会被拒绝执行。
- 安装脚本在非 `-AllowUnsigned` 模式下同时校验客户端签名，并把证书指纹写入 helper 配置。

## 变更

- 发布入口改为本机三平台编排；macOS 产物统一完成 Developer ID 签名、公证与装订，
  CI Release 工作流只保留手动触发，推 tag 不再自动发布。

## 修复

- 配置缺少 `client_exe`、无法获取更新器 PID 或读取镜像路径时，helper 明确拒绝执行，
  不再默认放行。

## 升级注意

- 协议不变：journal schema 2、helper protocol 2、health protocol 2、C ABI 4、RLDP2；
  Rust crate 版本为 0.2.5。
- Windows 需重新运行 `platform/windows/install-helper.ps1` 才能让已安装的 helper 获得新的
  签名校验逻辑；macOS 与 Linux 无需重装 helper。

## 产物

- macOS arm64：`relayup-v0.2.5-macos-arm64.tar.gz`、`relayup-v0.2.5-macos-arm64.dmg`
  （已签名、公证并装订）
- Windows x64：`relayup-v0.2.5-windows-x64.zip`
- Linux x86_64：`relayup-v0.2.5-linux-x86_64.tar.gz`
- 源码：`relayup-v0.2.5-source.tar.gz`（AGPL-3.0 对应源码）

校验：随发布附 `SHA256SUMS-macos.txt`、`SHA256SUMS-windows.txt`、
`SHA256SUMS-linux.txt`、`SHA256SUMS-source.txt` 与 `SHA256SUMS-all.txt`。
