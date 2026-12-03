# 8. 增量更新：生成 RLDP2 补丁

relayup 支持文件级增量和二进制补丁。二进制补丁格式为 RLDP2：生成端输出补丁文件和一段 JSON
元数据，发布端把元数据填进清单的 `artifact.deltas`。

> 本手册验证了补丁生成和元数据输出；补丁应用、增量下载、失败回退未在真机验证。

## 8.1 生成补丁

准备旧文件和新文件：

```bash
mkdir -p /tmp/relayup-manual-delta
cd /tmp/relayup-manual-delta
printf 'relayup manual demo v1\n%.0s' {1..500} > old.bin
cp old.bin new.bin
printf 'relayup manual demo v2\n' >> new.bin
```

生成：

```bash
relayup_delta --old old.bin --new new.bin --output demo.rdp
```

![delta 生成实际输出](images/04-delta.png)

实际输出：

```json
{"format":"RLDP2","base_sha256":"be16a24c1480b257ba49a1d5c7f29888cc70e0b2b3cddf52d406de551d75e40c","result_sha256":"46de5171eee6148db3d6c0bad0ba928d8456bad181e0deb80f2cf03fb3927f1a","patch_sha256":"35414a147da7c256074cce6f582ae090f459ce72b44b95cbc3f346ac62c2010d","patch_size":71,"result_size":11523,"op_count":2,"copied_bytes":11500,"literal_bytes":23,"memory_budget":16777216,"memory_bytes":12845120,"index_slots":524288}
```

字段说明：

| 字段 | 含义 |
| --- | --- |
| `format` | 固定为 `RLDP2` |
| `base_sha256` | 旧文件哈希，应用前校验基线 |
| `result_sha256` | 应用补丁后的新文件哈希 |
| `patch_sha256` | 补丁文件哈希 |
| `patch_size` | 补丁字节数 |
| `result_size` | 应用后的文件大小 |
| `op_count` / `copied_bytes` / `literal_bytes` | 复制与字面量操作统计 |
| `memory_budget` / `memory_bytes` / `index_slots` | 有界内存参数与实际占用 |

本示例中新旧文件只有 23 字节差异，因此 71 字节的补丁即可表示 11,523 字节的结果。

## 8.2 调整内存预算

```bash
relayup_delta --old old.bin --new new.bin --output demo.rdp \
  --memory-budget 16777216
```

`--memory-budget` 是字节数。生成和应用都使用有界内存；预算过小会增加穷举成本或失败，
具体下限由实现与输入规模决定，本次未做边界测试。

## 8.3 写进清单

以下是清单 payload（经 `relayup_sign seal` 封装成信封后即 feed 的 `manifest.json`）：

```json
{
  "version": "1.2.0",
  "build": 32,
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "<目标目录树哈希>",
    "deltas": [
      {
        "base_build": 31,
        "files": [
          {
            "path": "Contents/MacOS/MyLib",
            "url": "delta/MyLib.rdp",
            "size": 71,
            "sha256": "<补丁哈希>",
            "base_sha256": "<旧文件哈希>",
            "result_sha256": "<新文件哈希>",
            "result_size": 11523
          }
        ],
        "deletes": ["Contents/Resources/old.txt"]
      }
    ]
  }
}
```

规则：

- `base_build` 必须与客户端当前 build 一致，否则回退到全量 `url`。
- `sha256` / `size` 填补丁文件自身的哈希和大小。
- `result_sha256` / `result_size` 填应用后的新文件信息。
- `base_sha256` 填旧文件哈希。
- 同一清单可放多个基线；`base_build` 重复会在解析阶段被拒绝。
- 补丁应用失败或结果哈希不符时，先清理增量半成品；清单同时提供全量 `artifact.url` 时回退全量下载，
  没有全量回退时才整体失败。

## 8.4 验证状态

- 补丁生成、JSON 元数据：已验证。
- 补丁应用、目录树最终哈希兜底、下载失败回退全量：已验证（`ctest` 的 `test_binary_delta_patch` /
  `test_delta_update` / `test_delta_streaming`，`ci.yml` 三平台）；真实网络下的增量下载未单独演练。
- 增量清单的签名与全量清单相同，签完不要改字节。

生产前至少验证：

- [ ] 旧版本目录与 `base_build` 匹配
- [ ] 补丁下载完整、哈希正确
- [ ] 应用后的文件哈希与 `result_sha256` 一致
- [ ] 补丁损坏时能回退全量或明确失败
- [ ] 目录产物最终仍通过目录树哈希校验
