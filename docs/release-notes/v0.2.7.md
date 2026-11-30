# relayup v0.2.7

2026-11-30

## 变更

- `relayup_sign keygen` 生成的私钥文件在创建时即为 `0600`（`-rw-------`），不再依赖事后
  `chmod`；覆盖已存在的旧私钥文件时也会收紧权限。
- 新增图文用户手册 `docs/user-manual/`：上手清单、签名与本地 feed、安装器界面、特权助手、
  C++/Rust 接入、增量更新、平台限制与排障；截图和命令输出均来自真实运行，未验证项已标注。
- 手册补充 Windows 说明：Windows 没有 POSIX 权限位，私钥文件继承父目录 ACL，发布机应限制
  密钥目录访问。

## 修复

- 修正 `keygen` 私钥默认权限为 `0644` 的问题；生成即限制为 `0600`，避免密钥短暂可读。

## 升级注意

- 协议不变：journal schema 2、helper protocol 2、health protocol 2、C ABI 4、RLDP2；
  Rust crate 版本为 0.2.7。
- 已有密钥文件不会被自动改权限；如需收紧，可重新执行 `keygen` 覆盖，或手动调整权限。
- 本次不涉及运行时更新逻辑，不需要重装 helper。

## 产物

- macOS arm64：`relayup-v0.2.7-macos-arm64.tar.gz`、`relayup-v0.2.7-macos-arm64.dmg`
  （已签名、公证并装订）
- Windows x64：`relayup-v0.2.7-windows-x64.zip`
- Linux x86_64：`relayup-v0.2.7-linux-x86_64.tar.gz`
- 源码：`relayup-v0.2.7-source.tar.gz`（AGPL-3.0 对应源码）

校验：随发布附 `SHA256SUMS-macos.txt`、`SHA256SUMS-windows.txt`、
`SHA256SUMS-linux.txt`、`SHA256SUMS-source.txt` 与 `SHA256SUMS-all.txt`。
