# 4. 本地文件源：用 demo 和 integration 试运行

`FileSystemProvider` 用一个本地目录充当更新源，适合接入前自测，也适合离线环境。
本章示例都在第 1 章建立的 `/tmp/relayup-manual-demo` 中执行。

## 4.1 准备 feed

```text
feed/
  manifest.json
  manifest.sig
  MyApp
```

如果你还没有这些文件，按第 1.4 到 1.5 节生成。清单中的 `artifact.url` 是相对 feed 的路径。

## 4.2 用 relayup_demo 暂存

```bash
relayup_demo --source feed --install install --work work \
  --updater relayup_app --current-version 1.0.0 --current-build 1 \
  --relaunch MyApp --public-key "$(cat release-key.public)"
```

![demo 暂存实际输出](images/03-demo.png)

实际输出：

```text
update available: 1.1.0 build 2
  staged 37/37 bytes
journal: "work/journal-e2101cdefe6aeb0a8140fbffc9739e4bf3ea356e4d5450dde79febcfd295ac97.json"
payload: "work/stage-1.1.0/MyApp"
dry run; pass --apply to hand off to the updater
```

`relayup_demo` 的默认行为是只暂存；`--apply` 才会把 journal 交给 `relayup_app`。本手册示例没有执行
`--apply`；完整替换、重启、健康握手和回滚由 `ci.yml` 三平台 E2E 与 helper 真机记录覆盖，见
[手册首页状态表](README.md)。

## 4.3 用 relayup_integration 模拟应用内接入

`relayup_integration` 演示后台线程 + 事件队列，把检查、下载进度、暂存结果以 `[ui]` 行打印出来。

准备一个 `.app` 形态的安装目录（单文件产物写入 `Contents/MacOS/MyApp`）：

```bash
W=/tmp/relayup-manual-integration
mkdir -p "$W/feed/bin" "$W/MyApp.app/Contents/MacOS" "$W/work-shot"
cp feed/MyApp "$W/feed/bin/MyApp"
cp install/MyApp "$W/MyApp.app/Contents/MacOS/MyApp"
```

为这个目录生成清单：`artifact.url` 指向 `bin/MyApp`，`install_root` 指向 `MyApp.app`，
`relaunch_exe` 为 `Contents/MacOS/MyApp`。

```bash
SIZE=$(stat -f%z "$W/feed/bin/MyApp")
SHA=$(shasum -a 256 "$W/feed/bin/MyApp" | awk '{print $1}')
cat > "$W/feed/manifest.json" <<EOF
{
  "version": "1.1.0",
  "build": 2,
  "channel": "stable",
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "bin/MyApp",
    "size": $SIZE,
    "sha256": "$SHA",
    "archive": false
  }
}
EOF
relayup_sign sign --key release-key.secret \
  --input "$W/feed/manifest.json" --output "$W/feed/manifest.sig"
```

签名后设置环境变量并运行：

```bash
export RELAYUP_FEED=/tmp/relayup-manual-integration/feed
export RELAYUP_INSTALL=/tmp/relayup-manual-integration/MyApp.app
export RELAYUP_WORK=/tmp/relayup-manual-integration/work-shot
export RELAYUP_UPDATER=/Users/lin/Projects/relayup/build-release/relayup_app
export RELAYUP_PUBLIC_KEY=$(cat /tmp/relayup-manual-demo/release-key.public)
export RELAYUP_APPLY=0

relayup_integration
```

![integration 暂存实际输出](images/05-integration.png)

实际输出：

```text
[ui] 正在检查更新…
[ui] 发现新版本 1.1.0 (build 2)，渠道 stable
[ui] 下载进度 100%（41/41）
[ui] 已暂存，journal=/tmp/relayup-manual-integration/work-shot/journal-da8655aa803f03ebbf3af3a01966d86c93bb93ffa16803f5a1a28c34e75ce2f1.json
```

环境变量：

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `RELAYUP_FEED` | 是 | 本地 feed 目录 |
| `RELAYUP_INSTALL` | 是 | 安装根；目录产物为目录，`.app` 时指向 `.app` |
| `RELAYUP_WORK` | 是 | 工作目录 |
| `RELAYUP_UPDATER` | 是 | 更新器可执行文件，放在安装目录之外 |
| `RELAYUP_PUBLIC_KEY` | 是 | 发布公钥，Base64 或 `id=base64` |
| `RELAYUP_APPLY` | 否 | `0` 只暂存；默认/非 0 会尝试交接，未在本手册验证 |
| `RELAYUP_SKIP` | 否 | `1` 发现更新后记录跳过，不下载 |

## 4.4 已是最新版本

把清单的 `version`/`build` 改成与当前程序相同，重新签名后再运行：

```text
[ui] 正在检查更新…
[ui] 当前已是最新版本
```

这是实际执行结果。注意 `build` 是主要比较依据，只改 `version` 不够。

## 4.5 跳过某个版本

用可更新的 feed，并设置 `RELAYUP_SKIP=1`：

```text
[ui] 正在检查更新…
[ui] 发现新版本 1.1.0 (build 2)，渠道 stable
[ui] 已跳过 1.1.0 (build 2)
```

跳过后，后续只有在出现更高 `build` 时才会再次提示；跳过记录写入 `work/update-state.json`，与防降级状态共用同一文件。

## 4.6 常见失败

- `缺少环境变量：RELAYUP_FEED / ...`：integration 没有设置齐环境变量。
- `update available` 不出现：检查清单 `build` 是否大于当前 build，以及 `channel`/`architectures`/`minimum_os` 过滤。
- 验签失败：确认客户端公钥与签名私钥匹配，清单签名后没有被改动。
- 安装根不可写：普通用户模式要求安装根父目录可写；系统级目录改用第 6 章的 helper。

`--apply` 完整流程需要应用配合健康握手，见第 7 章；未完成握手时更新器会回滚。
