# relayup v3 统一信封协议与破坏性升级说明

> **本文已被取代（0.5.0 起）。** 现行协议见 [v4-protocol.md](v4-protocol.md)。
> v4 把 journal schema 升到 4、helper protocol 升到 4；本文所述的 schema/协议位与
> 「`schema != 3` 一律拒绝」等断言仅作 v3 台阶（0.4.0）的历史记录保留，正文未按 v4 改写。

v3 把清单的签名承载方式统一为**自包含信封**，并把 journal 与 helper 协议随之升版。对应版本为：
**journal schema 3、helper protocol 2→3、health protocol 2（不变）、C ABI 5（不变）、RLDP2（不变）；当前版本 0.4.0**。

## 1. 破坏性变更与升级顺序

v3 **不读取 v2 journal、v2 helper 请求，也不再接受 v2 形态的清单**（内嵌 `signature` 字段或
`signature_url` detached 签名）。旧数据会得到 `Unsupported` 或 `InvalidManifest`，不会静默回退。

- journal：`schema != 3` 一律拒绝；wire 上出现 `manifest_raw` 字段视为非法（v2 拼写）。
- helper：`relayup != 3` 的请求/响应一律拒绝。
- 清单：payload 根上出现 `signature` / `signature_url` / `key_id` 一律拒绝——签名与密钥声明
  只存在于信封层，二者是不同的字节域。

部署顺序与 v2 相同的原则：先让旧事务进入 `committed` / `rolled_back` 终态，再成套替换
宿主、`relayup_app`、`relayup_boot`、`relayup_helper` 与发布工具链；不要把 v2 journal 交给
v2 之外的组件。

## 2. 统一信封（envelope）

所有清单——应用 `manifest.json`、更新器自更新清单——都以同一 JSON 信封流转：

```json
{
  "relayup": 1,
  "payload_b64": "<清单原始字节的规范 base64>",
  "signature_b64": "<Ed25519 签名的规范 base64>",
  "key_id": "<可选，签名密钥 id>"
}
```

规则：

- **签名域严格是 `payload_b64` 解码后的原始字节**（Ed25519，64 字节）。不再有"签名覆盖
  含签名字段的文件本身"这类自指歧义。
- `payload_b64` / `signature_b64` 必须是**规范 base64**：解码再编码后与去除空白的输入完全
  一致。任何非规范拼写（多余空白以外的长度非 4 倍数、填充位残留比特、非法填充位置）都被
  拒绝，保证下游哈希输入（`update_id`）的表示唯一。
- `key_id` 可选。声明后验签只接受同 id 的可信公钥；缺省表示接受 keyring 中任一可信公钥。
- 大小上限：信封文本 16 MiB（`kMaxEnvelopeBytes`）；解码后的 payload ≤ 8 MiB
  （`kMaxManifestBytes`）、签名 ≤ 64 KiB（`kMaxSignatureBytes`，且必须恰为 64 字节）。
- 解析入口：`parse_envelope(text)`（原语层，include/relayup/envelope.h）与
  `parse_manifest_envelope(text)`（provider 层）。`parse_manifest(raw)` 只解析 payload
  本体，用于 journal 重解析等内部路径。

### 发布流程（工具链）

```console
$ relayup_sign keygen --out signing-key                 # 一次性
$ relayup_sign seal --key signing-key.secret \
    --input manifest.payload.json --output feed/manifest.json
```

`seal` 对 payload 文件的**原始字节**签名并输出信封。需要按密钥 id 绑定时显式传
`--key-id <id>`（与宿主 `--public-key <id>=<base64>` 规格对应）；缺省不声明 `key_id`。

## 3. 清单 payload

v2 清单中的以下字段在 v3 被彻底移除，出现即拒绝：

| 字段 | v2 语义 | v3 去向 |
|---|---|---|
| `signature`（根） | 内嵌签名，覆盖含自身的文件字节（密码学自指，实际不可用） | 信封 `signature_b64` |
| `signature_url`（根） | detached 签名文件 / 资源 | 删除，无对应物 |
| `key_id`（根） | 声明签名密钥 id | 信封 `key_id` |

`artifact.signature` **保留**：它是产物字节域上的独立签名（base64 文本），与清单信封签名
是两个不同的签名域，不构成自指。

## 4. journal schema 3

与 schema 2 的唯一变化：清单原始字节以 **`manifest_payload_b64`（规范 base64）** 落盘，
取代把任意 JSON 字节直接塞进 JSON 字符串字段的 `manifest_raw`。这消除了转义层歧义，并允许
清单字节不再受 JSON 字符串编码约束。

C++ 结构体字段仍名 `Journal::manifest_raw`（保存解码后的字节）。

`update_id` 推导**保持不变**（域串仍为 `"relayup-update-v2"`，避免与 relayup-rs 双侧
同时改动身份域）：

```text
SHA256(domain || len(product) || product ||
       len(manifest) || manifest ||
       len(signature) || signature)
```

其中 `manifest` 是清单原始字节，`signature` 是签名的 base64 文本（现在必然是规范拼写）。
其余 journal 字段、禁止字段（`install_root` 等执行路径）与健康/恢复语义同 v2。

## 5. helper protocol 3

请求/响应的 `relayup` 版本字段为 3；请求内嵌 journal 必须是 schema 3。客户端与 helper
必须成套升级，旧 helper 会直接拒绝新请求，反之亦然。

## 6. 不变的部分

- **health protocol 2**：独立信封式 IPC——每条消息自包含
  `{"relayup":2, action, update_id, nonce, build, pid}` 并独立验签，传输层是 4 字节大端
  长度前缀 + JSON（帧上限 16 KiB），无会话协商。v3 未触碰。
- **C ABI 5**：`relayup_options` 只暴露 `manifest_url(s)`，清单形态变化不穿透 ABI。
- **RLDP2** 二进制补丁格式与校验规则不变。

## 7. 跨语言实现要点

- 与 v2 数据的兼容性为零：任何解析器遇到旧拼写必须 fail closed。
- base64 规范化是协议的一部分，不是实现细节：两侧必须对同一字节序列产生同一 `update_id`。
- 参考实现：`src/envelope.cpp`；字节级期望值见 `tests/vectors/protocol_vectors.json`
  （helper/journal 部分随 schema 3 重生成，health 向量不变）。
