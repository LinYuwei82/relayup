# 3. 签名与验签：发布端最小流程

发布端只需要三件事：生成密钥、把清单 seal 成签名信封、在发布前自检。客户端只保存公钥，绝不允许从清单里
读取公钥。

## 3.1 生成密钥

```bash
relayup_sign keygen --out release-key --id manual-demo
```

![keygen 实际输出](images/01-keygen.png)

- `public_key`：Base64 公钥，配置到客户端的 `ApplyPolicy` / C ABI 选项 / helper 配置。
- `key_id`：密钥标识。seal 时可用 `--key-id manual-demo` 把它声明进信封来选择密钥。
- `public_key_spec`：`manual-demo=<base64>`，用于同时配置多把公钥。
- `secret_file`：私钥，只留在发布机。

私钥文件在创建时即为 `0600`（本次用 `umask 022` 实测，覆盖旧文件也会收紧），无需再执行
`chmod`。Windows 没有 POSIX 权限位，私钥继承父目录 ACL，需要发布机把密钥目录限制为仅发布
账户可访问。

不要把 `release-key.secret` 提交到仓库或放进构建机缓存。发布机失窃时应按
[docs/key-rotation.md](../key-rotation.md) 轮换密钥；轮换期客户端可同时信任新旧两把公钥。

## 3.2 写清单

单文件产物的最小清单 payload（v3 payload 根上不得出现 `signature` / `signature_url` / `key_id`）：

```json
{
  "version": "1.1.0",
  "build": 2,
  "channel": "stable",
  "release_notes": "用户手册演示版本",
  "artifact": {
    "url": "MyApp",
    "size": 37,
    "sha256": "8677e9c0440bf1caaf6c7266d898313e68328d7f3a94d5f5f3f5abe16b1b44eb",
    "archive": false
  }
}
```

`artifact.sha256` 是产物哈希，不是清单自身的哈希。目录产物应填目录树哈希；压缩包还要填
`expanded_size`。清单字段完整说明见第 2.4 节。

## 3.3 密封信封（seal）

```bash
relayup_sign seal --key release-key.secret \
  --input feed/manifest.payload.json --output feed/manifest.json
```

seal 对 payload 文件的**原始字节**做 Ed25519 签名，输出自包含信封
`{"relayup":1,"payload_b64":...,"signature_b64":...,"key_id":...}`；需要按密钥 id 绑定时显式加
`--key-id manual-demo`，缺省不声明 `key_id`。不再有 detached `manifest.sig` 文件：
feed 中的 `manifest.json` 本身就是信封。

![签名与验签实际输出](images/02-sign-verify.png)

> 注：此截图拍摄于 v3 之前，展示的是 `sign`/`verify` 的原始字节签名流程（命令与格式未变），
> 尚未改为 `seal` 的实际输出；待重拍。以下为 v3 `seal` 的真实终端输出：

```text
$ relayup_sign seal --key release-key.secret \
    --input feed/manifest.payload.json --output feed/manifest.json
$ cat feed/manifest.json
{
  "payload_b64": "eyJ2ZXJzaW9uIjoiMS4xLjAiLCJidWlsZCI6MiwiY2hhbm5lbCI6InN0YWJsZSIsInJlbGVhc2Vfbm90ZXMiOiLnlKjmiLfmiYvlhozmvJTnpLrniYjmnKwiLCJhcnRpZmFjdCI6eyJ1cmwiOiJNeUFwcCIsInNpemUiOjM3LCJzaGEyNTYiOiI4Njc3ZTljMDQ0MGJmMWNhYWY2YzcyNjZkODk4MzEzZTY4MzI4ZDdmM2E5NGQ1ZjVmM2Y1YWJlMTZiMWI0NGViIiwiYXJjaGl2ZSI6ZmFsc2V9fQo=",
  "relayup": 1,
  "signature_b64": "RwfV4EYjcktKyrWZIBIsqToUfg3Nj0el0bqttMl1rzT9BJ1pyZusOkmltAZZ1D5jg19lTa2Y+5m+5RIBKyWpAA=="
}
```

加上 `--key-id manual-demo` 后，信封多一个声明的 `key_id`，其余字段不变：

```text
{
  "key_id": "manual-demo",
  "payload_b64": "eyJ2ZXJzaW9uIjoiMS4xLjAiLCJidWlsZCI6MiwiY2hhbm5lbCI6...（同上）",
  "relayup": 1,
  "signature_b64": "RwfV4EYjcktKyrWZIBIsqToUfg3Nj0el0bqttMl1rzT9BJ1pyZusOkmltAZZ1D5jg19lTa2Y+5m+5RIBKyWpAA=="
}
```

`sign` / `verify` 子命令仍可用于产物字节等其它原始字节的 detached 签名与自检。

签名域严格是 payload 的完整原始字节（以及信封 base64 的规范拼写）：seal 后替换信封中的任何
字符，客户端验签都会失败。

## 3.4 验证签名失败

以 payload 字节域为例：把 payload 复制一份并追加一个空格，用原签名验签：

```bash
relayup_sign sign --key release-key.secret \
  --input feed/manifest.payload.json --output /tmp/payload.sig
cp feed/manifest.payload.json tampered.json
printf ' ' >> tampered.json
relayup_sign verify --public-key "$(cat release-key.public)" \
  --input tampered.json --signature /tmp/payload.sig
```

![签名失败实际输出](images/12-sign-invalid.png)

实际输出与退出码：

```text
signature invalid: Ed25519 签名验证失败（公钥不匹配或内容被改动）
```

```text
rc=1
```

客户端遇到验签失败会拒绝安装，不会回退到“无签名继续”。

## 3.5 多密钥与轮换

轮换期可以同时配置多把公钥：

```text
--public-key "old-key=<base64>"
--public-key "new-key=<base64>"
```

信封声明的 `key_id` 会选择对应公钥。完整的生成、发布、观察期、吊销步骤见
[docs/key-rotation.md](../key-rotation.md)。

## 3.6 发布前检查清单

- [ ] payload 已定稿，`manifest.json` 由 `relayup_sign seal` 从它生成，之后未再手改信封
- [ ] `artifact.size` 与 `artifact.sha256` 来自最终产物
- [ ] `build` 大于线上当前 build
- [ ] 公钥与客户端配置一致，且不来自清单
- [ ] `release-key.secret` 权限已收紧，未进入版本库
- [ ] 需要按密钥绑定时，seal 已带 `--key-id` 且与客户端公钥规格一致
