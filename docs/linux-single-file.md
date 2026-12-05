# Linux 单文件覆盖更新（v3）

本文说明 Linux 上更新单个可执行文件的方式。目录/资源包仍使用整目录事务替换，通用协议见 [v4-protocol.md](v4-protocol.md) 与 [state-machine.md](state-machine.md)（统一信封台阶见 [v3-protocol.md](v3-protocol.md)）。

## 1. 适用场景与差异

单文件模式在 `artifact.archive=false` 且 Provider 暂存结果为普通文件时自动启用。journal 的 `install_mode=file`，`payload_file` 只记录产物文件名；实际 payload 和安装路径来自可信 `ApplyPolicy`。

| 对比项 | 目录模式 | 单文件模式 |
| --- | --- | --- |
| 产物 | 目录 / 受控解包后的目录 | 单个普通文件 |
| `artifact.sha256` | 目录树哈希 | 文件 SHA-256 |
| 安装卷物化 | 复制到事务 `new` 目录 | 复制为事务 `new` 文件 |
| 换入 | 旧目录与 `new` 同卷 rename | 旧目标文件与 `new` 同卷 rename |
| 文件级/RLDP2 增量 | 支持 | 不支持，使用全量文件 |
| work 与 install 跨文件系统 | 支持，先物化到安装卷 | 支持，先物化到安装卷 |

两种模式共享 `prepared → materializing → ready → applying → applied → health_wait → health_passed → committed` 和可重试回滚。

## 2. 前置条件

构建需要 CMake ≥ 3.20、支持 C++23 的编译器、libcurl 开发包。Ubuntu 22.04 默认 GCC 11 不支持 `std::expected`，需安装 `g++-12`；Debian 13 默认 GCC 14 可直接使用。Ubuntu/Debian 可安装：

```bash
# Ubuntu 22.04
sudo apt-get install -y g++-12 libcurl4-openssl-dev zip unzip openssl
cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=g++-12
# Debian 13 使用默认 g++-14，可省略 -DCMAKE_CXX_COMPILER
cmake --build build-linux --parallel 4
ctest --test-dir build-linux --output-on-failure
```

归档解包运行时不依赖 zip/unzip/tar；上述 zip/unzip/openssl 只用于部分测试或发布工具。已在 Ubuntu 22.04（GCC 12.3、CMake 3.22）与 Debian 13（GCC 14.2、CMake 3.31）本机完成构建与 `ctest`；三平台 CI 与 Linux helper smoke 由 `.github/workflows/ci.yml` 执行。

直接模式要求更新器对安装根父目录和事务目录有写权限。Linux 只承诺用户级安装：安装根应位于当前用户
可写目录，不需要 root、systemd、helper 或 polkit agent。`/opt` 等系统目录的系统级安装不受支持，
`platform/linux/install-helper.sh` 仅作实现参考；六种失败场景的报错与回滚行为见
[user-manual/09-platform-and-limits.md §9.2](user-manual/09-platform-and-limits.md#92-安装根与权限)。

## 3. 推荐布局

> 下面的 `/opt`、`/var/lib` 仅作路径结构示意。Linux 承诺的用户级安装不使用系统目录，应替换为
> 当前用户可写目录，例如 `~/.local/opt/myapp` 与 `~/.local/state/myapp`。

```text
/opt/myapp/
  myapp                       # relaunch_exe = "myapp"
/opt/relayup/
  relayup_app                 # 独立 worker
  relayup_boot                # 稳定 supervisor / 恢复入口
/var/lib/myapp/
  stage-<version>/            # 下载/暂存
  journal-<update_id>.json    # 外部交接 journal
  update-state.json
  apply.lock
/opt/.relayup-<safe-product>-<update_id>/
  new                         # 安装卷内的新文件
  old                         # 旧文件备份
  rejected                    # 回滚时暂存被拒绝的新文件
  journal/journal.json        # 安装事务镜像
```

更新器和 boot 建议放在被更新应用目录之外。事务根由可信策略按 `update_id` 派生（`safe-product` 包含规范化与 product 哈希后缀，避免撞名），不从 journal 接受任意 backup/staging 路径。

## 4. 发布清单

清单 payload（经 `relayup_sign seal` 封成信封后即为 `feed/manifest.json`）：

```json
{
  "version": "1.2.0",
  "build": 42,
  "channel": "stable",
  "minimum_os": "22.04",
  "architectures": ["x86_64", "aarch64"],
  "artifact": {
    "url": "bin/myapp",
    "size": 12345678,
    "sha256": "<文件 SHA-256>",
    "archive": false
  }
}
```

单文件不要配置 `artifact.deltas`。发布端签名（seal 自包含信封，不再产出 detached 签名文件）：

```bash
./build/relayup_sign seal --key release-key.secret \
  --input feed/manifest.payload.json --output feed/manifest.json
```

如果产物声明 `archive=true`，会进入目录模式，且必须在签名清单中提供与实际普通文件总字节一致的 `expanded_size`。

## 5. 客户端接入

```cpp
#include "relayup/health.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"

relayup::UpdateOptions options;
options.product = "myapp";
options.work_root = "/var/lib/myapp";
options.install_root = "/opt/myapp";       // 安装目录，不是文件路径
options.updater_exe = "/opt/relayup/relayup_app";
options.bootstrap_exe = "/opt/relayup/relayup_boot"; // 推荐
options.relaunch_exe = "myapp";            // 安装根内相对路径
options.manifest_public_key = kPublicKeyBase64;
options.require_platform_signature = false; // Linux 无统一平台签名实现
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
    if (receipt)
        std::exit(0); // 只表示交接成功，业务进程必须释放目标文件
}
```

更新后的 `myapp` 在主循环真正可用后报告健康：

```cpp
auto ready = relayup::report_update_ready(42);
if (!ready)
    return 1; // 在提供服务前退出，让 supervisor 回滚
```

初始化失败可调用 `report_update_failure(42, reason)` 后退出。普通非更新启动没有健康交接环境，不需要调用。不要创建安装目录健康标记文件；v3 只接受认证 IPC ready/failure。

## 6. 执行与恢复流程

1. `check()` 验签并执行版本、防降级、渠道/灰度和平台过滤。
2. `download_and_stage()` 下载单文件、校验 SHA-256，派生 `update_id` 并写 `journal-<update_id>.json`。
3. `apply_and_relaunch()` 传递可信 product/install/payload/relaunch 策略并拉起 boot/worker，主程序退出。
4. 更新器复核清单绑定，把 payload 复制到安装卷事务 `new`，重算文件哈希后进入 `ready`。
5. 旧目标 rename 为 `old`，`new` rename 覆盖目标，进入 `applied`。
6. 启动新文件并记录 PID/启动标识，进入 `health_wait`。
7. 收到匹配 ready 后先持久化 `health_passed`，再 ack 并进入 `committed`。
8. failure、早退、EOF 或超时进入 `rollback_pending`；当前新文件改名为 `rejected`，`old` 恢复为目标，然后重启旧版。

supervisor 崩溃后，存活的新进程可以重连同一 endpoint，不会重复启动。若新业务进程仍存活且无法协作退出，事务保持 `rollback_pending`，不会强杀它；可在退出后执行：

```bash
./build/relayup_boot --recover-pending \
  --product myapp --install-root /opt/myapp \
  --relaunch-exe myapp --work /var/lib/myapp \
  --public-key "$RELAYUP_PUBLIC_KEY"
```

指定单个事务时使用 `--apply <journal> --recover`，并提供对应 `--payload`。用户级安装应优先复用宿主自己的登录/启动恢复入口，不要手工放宽策略。

## 7. systemd 特权 helper（实现参考，不在承诺范围）

> Linux 系统级安装不受支持。本节脚本仅作实现参考，请勿当作生产部署路径；用户级安装不需要 helper。
> 预检失败与写入失败回滚的细节见
> [user-manual/09-platform-and-limits.md §9.2](user-manual/09-platform-and-limits.md#92-安装根与权限)。

```bash
sudo platform/linux/install-helper.sh \
  --helper ./build/relayup_helper \
  --product myapp \
  --install-root /opt/myapp \
  --work-root /var/lib/relayup/work \
  --relaunch-exe myapp \
  --public-key "$RELAYUP_PUBLIC_KEY" \
  --client-uid "$(id -u "$USER")" --client-gid "$(id -g "$USER")"
```

脚本安装 helper、受保护的 `/etc/relayup/helper.json` 和 `relayup-helper.service`。helper protocol 4 请求只提交更新实体和 payload 引用；安装根、启动路径、公钥、资源上限、降权身份和保留清单上限只来自 root 所有的配置。helper 先复制 payload 到特权事务目录，再对复制结果校验并安装。

直接调用更新器时，v3 CLI 至少需要：

```bash
./build/relayup_app --apply /var/lib/myapp/journal-<update_id>.json \
  --product myapp --install-root /opt/myapp \
  --payload /var/lib/myapp/stage-1.2.0/myapp --relaunch-exe myapp \
  --work /var/lib/myapp --public-key "$RELAYUP_PUBLIC_KEY" \
  --helper-service /run/relayup/helper.sock
```

## 8. 仍存在的限制与排障

- Linux 没有统一的系统级可执行文件签名校验；开启 `require_platform_signature` 会失败。信任根是清单 Ed25519 和产物哈希。
- 单文件更新不支持目录增量；多文件应用应使用目录模式。
- 回滚只恢复可执行文件，不回滚业务数据。
- 业务进程占用或未协作退出会延长 `rollback_pending`，需要后续恢复触发，而不是由框架强杀。
- GUI 应用的 `DISPLAY` / `WAYLAND_DISPLAY` 不由 root systemd 服务自动注入，需宿主处理。
- 查看 `work_root/relayup.log`、交接 `journal-<update_id>.json` 和事务 `journal/journal.json` 的 `state` / `revision`。
- 健康超时先确认新版本调用了 ready/failure，且没有被错误 nonce、build 或进程身份拒绝。
