# Linux 单文件覆盖更新

本文说明如何在 Linux 上使用 relayup 更新“单个可执行文件”形态的应用。
目录/资源包形态仍使用整目录替换，见 [README](../README.md) 与 [状态机](state-machine.md)。

## 1. 适用场景

- 应用只有一个可执行文件（或只需要替换其中一个文件），没有需要整体替换的资源目录。
- 不想引入版本目录 + `current` 符号链接，希望原地覆盖。
- 需要保留失败回滚能力：健康检查不通过时恢复旧文件。

单文件模式是自动判定的：清单 `artifact.archive` 为 `false`，且 Provider 暂存下来的产物是
**普通文件**时，`UpdateManager` 会把 journal 写成 `install_mode=file`，更新器走单文件覆盖流程。
产物是目录时仍然走整目录替换。

| 对比项 | 目录模式 | 单文件模式 |
| --- | --- | --- |
| 产物 | 目录 / 归档解包后的目录 | 单个普通文件 |
| `artifact.sha256` | 目录树哈希 | 文件 SHA-256 |
| 替换方式 | 目录 rename | 备份旧文件 + 目标目录内临时文件 rename |
| 增量（delta） | 支持 | 不支持，使用全量文件 |
| 跨文件系统 | 要求 staging 与 install 同盘 | 支持（先复制到目标目录） |

## 2. 前置条件

构建：

- CMake ≥ 3.20，C++23 编译器（Linux 已验证 GCC 12.3）
- `libcurl` 开发包：Ubuntu/Debian `libcurl4-openssl-dev`
- 归档测试需要 `zip`、`unzip`、`openssl`

运行：

- 系统已安装 `libcurl` 运行库（通常随开发包或系统基础包提供）
- 更新器进程对 `install_root` 和 `work_root` 有写权限；安装到 `/opt` 时通常需要 root 或同用户服务

## 3. 推荐目录布局

```text
/opt/myapp/
  myapp                  # 被更新的单文件，relaunch_exe = "myapp"
  relayup_app            # 更新器（与目标文件分开）
/var/lib/myapp/          # work_root：staging、journal、锁、备份、日志
```

新版本启动成功后必须写入健康标记，默认是 `install_root/update-health`，也可以通过
`UpdateOptions::health_file` 指定绝对路径。更新器只有在标记出现后才提交新版本，否则回滚。

## 4. 发布清单

单文件产物直接给文件 URL，`sha256` 是**文件哈希**，不是目录树哈希：

```json
{
  "version": "1.2.0",
  "build": 42,
  "channel": "stable",
  "rollout": 100,
  "minimum_os": "22.04",
  "architectures": ["x86_64", "aarch64"],
  "signature_url": "manifest.sig",
  "release_notes": "修复启动崩溃",
  "artifact": {
    "url": "bin/myapp",
    "size": 12345678,
    "sha256": "<sha256sum bin/myapp 的结果>",
    "archive": false
  }
}
```

不要为单文件清单配置 `artifact.deltas`：增量是按目录树设计的，声明后可能退回目录模式。
发布前用仓库里的 `relayup_sign` 给清单签名：

```bash
./build/relayup_sign sign --key release-key.secret \
  --input feed/manifest.json --output feed/manifest.sig
```

## 5. 客户端接入

```cpp
#include "relayup/update_manager.h"
#include "relayup/verifier.h"

relayup::UpdateOptions options;
options.product = "myapp";
options.work_root = "/var/lib/myapp";
options.install_root = "/opt/myapp";      // 安装目录，不是文件路径
options.updater_exe = "/opt/myapp/relayup_app";
options.relaunch_exe = "myapp";           // install_root 内要被覆盖的文件
options.health_file = "update-health";    // 新版本启动后写入这个文件
options.manifest_public_key = kPublicKeyBase64;

// Linux 没有平台签名校验，保持关闭；安全边界依赖清单 Ed25519 + 产物 SHA-256。
options.require_platform_signature = false;
options.require_notarization = false;
options.require_signing_identity = false;

auto key = relayup::Ed25519Verifier::from_base64(kPublicKeyBase64);
if (!key)
    return;

relayup::UpdateManager manager(
    options,
    std::make_unique<relayup::HttpProvider>(std::move(http_options)),
    std::make_shared<relayup::Ed25519Verifier>(key.take()));

auto checked = manager.check("1.1.0", 41);
if (checked && checked.value().available) {
    auto staged = manager.download_and_stage(checked.value().info);
    if (!staged)
        return;
    auto receipt = manager.apply_and_relaunch(staged.value());
    if (receipt) {
        // 更新器已拉起，业务进程必须马上退出，释放目标文件。
        std::exit(0);
    }
}
```

关键约束：

- `install_root` 必须是目录，且更新目标必须是它内部的普通文件。
- `relaunch_exe` 可以是相对路径（推荐）或 `install_root` 内的绝对路径；不允许越出安装目录。
- 更新器覆盖后会设置 `0755` 权限。
- 主程序退出后更新器才执行替换；`apply_and_relaunch()` 返回成功表示交接完成，不是更新完成。
- 新版本启动后要写健康标记；没有标记会在 `health_timeout` 后回滚。

## 6. 执行流程

1. `check()` 验签、渠道/灰度/平台过滤、防降级。
2. `download_and_stage()` 下载单文件到 `work_root/staging`，校验 SHA-256，写 journal：
   `install_mode=file`、`payload_file=<文件名>`。
3. `apply_and_relaunch()` 写入 `prepared`，拉起更新器，主程序退出。
4. 更新器取得单实例锁、等待主进程退出，复核 payload 哈希。
5. 保存 `applying` → 备份旧文件到 `backup_root` → 复制到目标目录内的临时文件 →
   `rename` 覆盖目标 → 保存 `applied`。
6. 启动新文件，等待健康标记。
7. 标记出现：保存 `committed`，清理超出 `keep_backups` 的旧备份。
8. 启动失败或超时：恢复备份，保存 `rolled_back`，重新启动旧版本。

状态与崩溃恢复：

| journal 状态 | 恢复行为 |
| --- | --- |
| `prepared` | 正常执行备份与覆盖 |
| `applying` + 备份存在 + 目标已是新哈希 | 补做启动与健康检查 |
| `applying` + 备份存在 + 目标仍是旧文件 | 复用备份继续覆盖 |
| `applied` | 补做启动与健康检查 |
| `committed` | 幂等返回，只清理旧备份 |
| `rolled_back` | 保留现状，等待下一次更新 |

如果备份恢复也失败，会写入 `rollback_blocked`，需要人工处理。

## 7. 限制与注意事项

- **平台签名**：Linux 没有统一的系统级可执行文件签名校验。开启
  `require_platform_signature` 会按签名失败处理，请使用清单 Ed25519 签名。
- **增量更新**：单文件请使用全量产物；`artifact.deltas` 是目录粒度机制。
- **目标类型**：目标必须是普通文件，不能是目录或符号链接；目标必须在 `install_root` 内。
- **归档**：`artifact.archive=true` 会解包成目录并进入目录模式；单文件不要声明 archive。
- **多文件应用**：请使用目录模式，不要拆成多次单文件更新。
- **回滚不保留运行中状态**：回滚只恢复可执行文件内容，业务数据需由应用自行管理。

## 8. 在 Linux 上构建与验证

```bash
sudo apt-get install -y libcurl4-openssl-dev zip unzip openssl
cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_COMPILER=gcc-12 -DCMAKE_CXX_COMPILER=g++-12
cmake --build build-linux -j
ctest --test-dir build-linux --output-on-failure
```

单文件路径由以下测试覆盖：

- `test_manager_single_file_stage`：文件产物暂存、journal 写入 `install_mode=file`
- `test_apply_single_file_commit`：备份、覆盖、健康检查、`committed`
- `test_apply_single_file_rollback`：健康检查失败、恢复旧文件、`rolled_back`

## 9. 故障排查

- 查看 `work_root/relayup.log` 与 `journal.json` 的 `state`。
- `单文件 payload 不存在`：staging 被清理或 journal 被移动，重新 stage。
- `更新器复核单文件 payload 哈希失败`：下载产物损坏或清单哈希不匹配。
- 健康检查超时：确认新版本会写 `health_file`，且路径可写。
- `Linux 不支持平台签名校验`：关闭 `require_platform_signature`，改用清单签名。
- `单文件覆盖目标必须位于 install_root 内`：检查 `relaunch_exe` 是否为绝对路径且越界。
