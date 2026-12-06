# 1. 快速上手：30 分钟跑通一条更新链路

> 英文译稿：[docs/en/01-quick-start.md](../en/01-quick-start.md)。本文是权威版本，两者冲突时以本文为准。

本章目标：不替换任何真实安装目录，只在临时目录里完成“生成密钥 → 写清单 → 签名 → 暂存更新”。
完成后你会得到一份可检查的 journal 和暂存目录，理解 relayup 的核心数据流。

## 1.1 准备二进制

发布包里包含以下工具：

| 工具 | 用途 |
| --- | --- |
| `relayup_sign` | 生成 Ed25519 密钥、签名/密封统一信封清单、验签 |
| `relayup_demo` | 用本地目录模拟一次“检查 → 下载 → 暂存” |
| `relayup_app` | 独立更新器，负责替换、回滚、重启 |
| `relayup_integration` | 应用内接入示例：后台线程 + 事件队列 |
| `relayup_delta` | 生成 RLDP2 二进制补丁 |
| `relayup_helper` | 特权助手，用于系统级安装目录 |
| `relayup_boot` | 稳定 bootstrapper，负责监督更新器与恢复 |

本手册使用仓库内已构建的 macOS arm64 二进制：

```text
build/relayup_app
build/relayup_demo
build/relayup_sign
build/relayup_delta
build/relayup_integration
build/relayup_helper
build/relayup_boot
```

从源码构建的命令如下（来自仓库 README；本次手册没有重新执行）：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Linux 需要 `libcurl` 开发包；Ubuntu 22.04 的 GCC 11 不支持 `std::expected`，需要 `g++-12`。

## 1.2 建立临时工作区

下面所有示例都在 `/tmp/relayup-manual-demo` 下完成，不会写系统目录。`$RELAYUP_REPO` 是你的
仓库检出绝对路径，本手册后续示例沿用同一个变量：

```bash
mkdir -p /tmp/relayup-manual-demo/{feed,install,work}
cd /tmp/relayup-manual-demo
RELAYUP_REPO="$HOME/src/relayup"
export PATH="$RELAYUP_REPO/build:$PATH"
```

目录含义：

- `feed/`：更新源，放 `manifest.json`（v3 统一信封）和产物
- `install/`：模拟的应用安装目录
- `work/`：暂存、journal、锁文件等工作目录

## 1.3 生成发布密钥

```bash
relayup_sign keygen --out release-key --id manual-demo
```

实际输出（截图中的文件名是 `release-key-shot2`，实际操作时文件名可自定）：

![keygen 实际输出](images/01-keygen.png)

输出字段：

| 字段 | 含义 |
| --- | --- |
| `public_key` | Base64 Ed25519 公钥，配置进客户端 |
| `key_id` | 密钥标识，用于轮换和信封声明（`seal --key-id`） |
| `public_key_spec` | `id=base64` 形式，便于同时配置多把公钥 |
| `public_file` / `secret_file` | 公钥/私钥文件路径 |

私钥文件在创建时就是 `0600`（`-rw-------`），不需要先生成再 `chmod`。本次用 `umask 022`
重新执行 `keygen` 后实测：

```text
-rw------- newkey.secret
-rw-r--r-- newkey.public
```

覆盖已存在的旧私钥文件时也会收紧为 `0600`。Windows 没有 POSIX 权限位，私钥文件继承父目录
ACL；发布机应把密钥目录限制为仅发布账户可访问。私钥只留在发布机。

## 1.4 准备一个单文件产物

为了不依赖目录树哈希，快速上手使用单文件产物：

```bash
cat > feed/MyApp <<'EOF'
#!/bin/sh
echo "MyApp 1.1.0 running"
EOF
chmod +x feed/MyApp

# 模拟旧版本
cat > install/MyApp <<'EOF'
#!/bin/sh
echo "MyApp 1.0.0 running"
EOF
chmod +x install/MyApp
```

计算产物大小和 SHA-256：

```bash
stat -f%z feed/MyApp
shasum -a 256 feed/MyApp
```

在 macOS 上得到 37 字节、SHA-256 为：

```text
8677e9c0440bf1caaf6c7266d898313e68328d7f3a94d5f5f3f5abe16b1b44eb
```

## 1.5 写清单并 seal 成信封

清单 payload `feed/manifest.payload.json`（v3 清单不再包含 `signature` / `signature_url` 字段）：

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

用 `seal` 对 payload 原始字节签名，输出自包含信封 `feed/manifest.json`：

```bash
relayup_sign seal --key release-key.secret \
  --input feed/manifest.payload.json --output feed/manifest.json
```

![签名与验签实际输出](images/02-sign-verify.png)

信封形态为 `{"relayup":1,"payload_b64":...,"signature_b64":...,"key_id":...}`，签名严格覆盖
`payload_b64` 解码后的原始字节。需要按密钥 id 绑定时加 `--key-id manual-demo`；客户端只用内置/配置的
公钥验签。改动清单后的实际错误见第 3 章。

此时 feed 目录结构：

```text
feed/
  manifest.json       # seal 产物：统一信封
  MyApp
```

## 1.6 暂存一次更新

```bash
relayup_demo --source feed --install install --work work \
  --updater relayup_app --current-version 1.0.0 --current-build 1 \
  --relaunch MyApp --public-key "$(cat release-key.public)"
```

![demo 暂存实际输出](images/03-demo.png)

输出说明：

- `update available: 1.1.0 build 2`：清单版本高于当前版本
- `staged 37/37 bytes`：产物已下载到暂存目录并完成哈希校验
- `journal: ...`：交给更新器的交接文件
- `payload: ...`：暂存后的产物路径
- `dry run; pass --apply to hand off to the updater`：没有传 `--apply`，只暂存，不启动更新器

查看暂存结果：

```bash
find work -maxdepth 2 -type f | sort
cat work/stage-1.1.0/MyApp
```

## 1.7 下一步

- 想理解清单字段、journal 和状态机：读第 2 章。
- 想接入自己的应用：读第 4 章（本地 feed）、第 7 章（C++/其他语言接入）。
- 想使用完整安装器窗口：读第 5 章。
- 安装根在 `/Applications`、`Program Files`：先读第 6 章的特权助手。
- Linux 请使用用户级安装（安装根在当前用户可写目录）；`/opt` 等系统级安装不在承诺范围。
- 需要增量更新：读第 8 章。

`--apply` 会启动更新器并替换安装目录，本手册的示例只执行到暂存；完整替换、健康握手与回滚
由 `ci.yml` 三平台真实进程 E2E 和 helper 真机记录覆盖（见[手册首页状态表](README.md)）。
接入真实应用前，请先阅读第 7 章的健康握手要求。
