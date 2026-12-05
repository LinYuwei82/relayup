# Ed25519 签名密钥轮换

relayup 的公钥必须内置在客户端与更新器中，绝不从清单动态获取。轮换的目标是在**不破坏旧客户端**
的前提下，让新清单逐步改用新密钥，并在需要时吊销旧密钥。

## 1. 概念

| 名称 | 含义 |
| --- | --- |
| `key_id` | 密钥标识，声明在清单**信封**层（`seal --key-id`），不在 payload 内。发布端与客户端都可见，不是秘密。 |
| `id=base64` | 传给客户端/更新器的公钥规格；`id` 对应信封声明的 `key_id`。 |
| `!id=base64` | 已吊销密钥：保留在列表中用于给出明确错误，但不再接受其签名。 |
| `base64` | 不带 id 的旧规格，仅用于兼容旧部署。 |

推荐用公钥指纹作为 id：`relayup_sign keyid --public-key <base64>` 输出
`SHA-256(32 字节公钥)` 的前 32 个十六进制字符。也可以用可读别名（如 `release-2026-b`）。

## 2. 验签策略

1. 信封声明了 `key_id`：只接受**同 id** 的可信密钥；id 不存在 → 拒绝；id 已吊销 → 拒绝。
2. 信封未声明 `key_id`：按顺序尝试所有未吊销密钥，任一匹配即通过。
3. 全部密钥都已吊销：直接拒绝，不会退化为“无签名可用”。

schema 4 journal 会记录验签实际命中的 `manifest_key_id`。更新器重新验签时：
- 字段非空 → 只接受该 id 的密钥，并与信封中的 `key_id` 交叉核对；
- 字段为空 → 表示信封未选择带 id 的密钥，按顺序尝试全部未吊销可信密钥；
- v1/v2 journal 不由 v3 兼容读取，不能按旧行为继续安装。

## 3. 生成本地密钥

```bash
# 新密钥；--id 可省略，省略时输出指纹
relayup_sign keygen --out keys/release-2026 --id release-2026-b
# public_key=...
# key_id=release-2026-b
# public_key_spec=release-2026-b=<base64>
# secret_file=keys/release-2026.secret

# 已有公钥反查指纹
relayup_sign keyid --public-key "$(cat keys/release-2025.public)"
```

## 4. 发布清单

密钥 id 只在信封层声明：payload 不携带 `key_id`（出现即拒绝），seal 时传 `--key-id` 写入信封：

```json
{
  "version": "2.0.0",
  "build": 200,
  "artifact": { "url": "payload", "sha256": "..." }
}
```

```bash
relayup_sign seal --key keys/release-2026.secret \
  --input dist/manifest.payload.json --output dist/manifest.json \
  --key-id release-2026-b
```

缺省不传 `--key-id` 时信封不带 `key_id`，表示接受 keyring 中任一可信公钥。

## 5. 客户端轮换步骤

以“旧密钥 A → 新密钥 B”为例：

1. **准备期**：客户端只内置 A。先用 A 继续签清单，确保存量客户端正常。
2. **重叠期**：发布内置 `{A, B}` 的版本。该版本仍然接受 A 签名的清单，
   同时可以验 B。清单信封此时仍声明 `key_id=A`。
3. **切换签名**：确认重叠期版本覆盖率达标后，把信封的 `key_id` 改为 `B`
   （`seal --key-id B`）并用 B 签名。
   未升级的客户端会验签失败，因此切换前必须确保旧版本已被覆盖或允许其停留在旧清单。
4. **收尾**：下一个版本只内置 `{B}`；如需让旧客户端得到可读错误，可继续保留
   `!A=<base64>` 一段时间。
5. **吊销**：完全移除 A，或保留 `!A=<base64>` 以区分“密钥已吊销”和“未知密钥”。

对应的客户端/更新器配置：

```cpp
// 重叠期：check() 与 journal 绑定都同时信任新旧密钥
options.manifest_public_keys = {
    "release-2025-a=" + kPublicKeyA,
    "release-2026-b=" + kPublicKeyB,
};

auto keyring = relayup::make_ed25519_keyring(options.manifest_public_keys);
relayup::UpdateManager manager(options, std::move(provider),
                               std::make_shared<relayup::Ed25519Keyring>(keyring.take()));
```

更新器与 bootstrapper 的 `--public-key` 可以重复传入，轮换期把新旧规格都带上：

```bash
relayup_app --apply /work/journal-<update_id>.json \
  --product myapp --install-root /opt/myapp \
  --payload /work/stage-2.0.0/payload --relaunch-exe myapp --work /work \
  --public-key "release-2025-a=$KEY_A" \
  --public-key "release-2026-b=$KEY_B"
```

C ABI 使用 `relayup_manager_create_with_keys(options, provider, keys, len, &error)`；
旧的 `relayup_manager_create` 仍然可用。Rust 用户通过独立仓库 relayup-rs 的对应入口传入多公钥。

## 6. 自更新清单

更新器自身的清单同样以统一信封流转、同样支持 `key_id`，验签走同一套策略。轮换更新器时：
- 旧更新器必须已经内置新密钥（通常随重叠期版本一起发布）；
- 交接给新更新器时，`handoff` 会把全部 `--public-key` 继续传下去。

## 7. 注意事项

- 私钥不要进入构建产物或客户端；签名在发布流程中完成（本机 `scripts/release-local.sh`，或手动运行的 CI 工作流）。
- `key_id` 必须唯一；重复 id 会让 keyring 构造直接失败。
- 不要仅依赖 `key_id` 做安全判断：它只是选择密钥的提示，真正的信任来自客户端内置公钥。
- 防降级、产物哈希与 journal 绑定仍独立生效；轮换不会放宽这些校验。
