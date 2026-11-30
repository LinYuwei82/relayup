# 3. 签名与验签：发布端最小流程

发布端只需要三件事：生成密钥、对清单签名、在发布前自检。客户端只保存公钥，绝不允许从清单里
读取公钥。

## 3.1 生成密钥

```bash
relayup_sign keygen --out release-key --id manual-demo
```

![keygen 实际输出](images/01-keygen.png)

- `public_key`：Base64 公钥，配置到客户端的 `ApplyPolicy` / Rust `UpdateOptions` / helper 配置。
- `key_id`：密钥标识。清单可写 `"key_id": "manual-demo"` 选择密钥。
- `public_key_spec`：`manual-demo=<base64>`，用于同时配置多把公钥。
- `secret_file`：私钥，只留在发布机。

私钥文件在创建时即为 `0600`（本次用 `umask 022` 实测，覆盖旧文件也会收紧），无需再执行
`chmod`。Windows 没有 POSIX 权限位，私钥继承父目录 ACL，需要发布机把密钥目录限制为仅发布
账户可访问。

不要把 `release-key.secret` 提交到仓库或放进构建机缓存。发布机失窃时应按
[docs/key-rotation.md](../key-rotation.md) 轮换密钥；轮换期客户端可同时信任新旧两把公钥。

## 3.2 写清单

单文件产物的最小清单：

```json
{
  "version": "1.1.0",
  "build": 2,
  "channel": "stable",
  "signature_url": "manifest.sig",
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

## 3.3 签名与验签

```bash
relayup_sign sign --key release-key.secret \
  --input feed/manifest.json --output feed/manifest.sig

relayup_sign verify --public-key "$(cat release-key.public)" \
  --input feed/manifest.json --signature feed/manifest.sig
```

![签名与验签实际输出](images/02-sign-verify.png)

实际输出：

```text
signature ok
```

签名文件是 base64 编码的 Ed25519 detached 签名，覆盖 `manifest.json` 的完整原始字节。
签名后即使只多一个空格或换行，验证都会失败。

## 3.4 验证签名失败

把清单复制一份并追加一个空格，再验签：

```bash
cp feed/manifest.json tampered.json
printf ' ' >> tampered.json
relayup_sign verify --public-key "$(cat release-key.public)" \
  --input tampered.json --signature feed/manifest.sig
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

清单里的 `key_id` 会选择对应公钥。完整的生成、发布、观察期、吊销步骤见
[docs/key-rotation.md](../key-rotation.md)。

## 3.6 发布前检查清单

- [ ] `manifest.json` 已定稿，签名后没有再改动
- [ ] `artifact.size` 与 `artifact.sha256` 来自最终产物
- [ ] `build` 大于线上当前 build
- [ ] 公钥与客户端配置一致，且不来自清单
- [ ] `release-key.secret` 权限已收紧，未进入版本库
- [ ] `relayup_sign verify` 返回 `signature ok`
