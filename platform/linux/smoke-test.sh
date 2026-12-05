#!/bin/bash
# Linux 特权助手端到端 smoke：
#   1) 安装 systemd 服务（Unix socket）；
#   2) 无效签名的 journal → 结构化拒绝；
#   3) 有效签名 + 真实 payload → 助手完成换入、降权重启、健康握手并提交。
# 需要 root（CI 用 sudo 运行安装/卸载，客户端仍以当前用户身份提交）。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# 不用 /tmp：systemd 单元启用 PrivateTmp，助手看不到调用方的 /tmp。
ROOT="$(mktemp -d "${ROOT_DIR}/.linux-helper-smoke.XXXXXX")"
# 助手要求安装根位于 root 拥有的受保护目录，因此成功路径放在 /opt 下。
SUCCESS_ROOT="/opt/relayup-helper-smoke-$$"
PRODUCT="linux-helper-smoke"
cleanup() {
  local status=$?
  sudo "${ROOT_DIR}/platform/linux/uninstall-helper.sh" >/dev/null 2>&1 || true
  if [[ "${RELAYUP_SMOKE_KEEP:-0}" == "1" ]]; then
    echo "保留调试目录：$SUCCESS_ROOT 与 $ROOT" >&2
  else
    sudo rm -rf "$SUCCESS_ROOT"
    rm -rf "$ROOT"
  fi
  return "$status"
}
trap cleanup EXIT

mkdir -p "$ROOT/install" "$ROOT/work" "$ROOT/payload" "$ROOT/work-ok"
if [[ -n "${SUDO_USER:-}" ]]; then
  CLIENT_UID="$(id -u "$SUDO_USER")"
  CLIENT_GID="$(id -g "$SUDO_USER")"
else
  CLIENT_UID="$(id -u)"
  CLIENT_GID="$(id -g)"
fi
KEY="$(cd "$ROOT" && "${ROOT_DIR}/build/relayup_sign" keygen --id ci |
  sed -n 's/^public_key_spec=//p')"
[[ -n "$KEY" ]] || { echo "keygen failed" >&2; exit 1; }

# 成功路径的安装根与 payload：root 拥有、其他用户只读。
sudo rm -rf "$SUCCESS_ROOT"
sudo install -d -m 755 -o root -g root "$SUCCESS_ROOT" "$SUCCESS_ROOT/install" \
  "$SUCCESS_ROOT/payload"
sudo install -m 755 -o root -g root "${ROOT_DIR}/build/relayup_fake_worker" \
  "$SUCCESS_ROOT/install/app"
printf 'old\n' | sudo tee "$SUCCESS_ROOT/install/old.txt" >/dev/null
sudo chmod 644 "$SUCCESS_ROOT/install/old.txt"
sudo install -m 755 -o root -g root "${ROOT_DIR}/build/relayup_fake_worker" \
  "$SUCCESS_ROOT/payload/app"
printf 'new\n' | sudo tee "$SUCCESS_ROOT/payload/new.txt" >/dev/null
sudo chmod 644 "$SUCCESS_ROOT/payload/new.txt"

sudo "${ROOT_DIR}/platform/linux/install-helper.sh" \
  --helper "${ROOT_DIR}/build/relayup_helper" \
  --product "$PRODUCT" \
  --install-root "$SUCCESS_ROOT/install" \
  --work-root "$SUCCESS_ROOT/helper-work" \
  --relaunch-exe app \
  --public-key "$KEY" \
  --health-timeout-ms 15000 --keep-backups 1 \
  --client-uid "$CLIENT_UID" --client-gid "$CLIENT_GID"

for _ in $(seq 1 30); do
  [[ -S /run/relayup/helper.sock ]] && break
  sleep 0.5
done
[[ -S /run/relayup/helper.sock ]] || {
  sudo journalctl -u relayup-helper -n 50 --no-pager || true
  echo "helper socket not ready" >&2
  exit 1
}

write_journal() { # $1=输出路径；$2=清单 payload 原始字节；$3=签名 base64（信封内规范拼写）
  python3 - "$1" "$PRODUCT" "$2" "$3" <<'PY'
import base64
import hashlib
import json
import struct
import sys

path, product, manifest, signature = sys.argv[1:]
identity = b"relayup-update-v2\0"
for value in (product, manifest, signature):
    encoded = value.encode()
    identity += struct.pack(">Q", len(encoded)) + encoded
info = json.loads(manifest)
journal = {
    "schema": 4,
    "product": product,
    "update_id": hashlib.sha256(identity).hexdigest(),
    "from_version": "1.0.0",
    "from_build": 1,
    "to_version": info["version"],
    "to_build": info["build"],
    "artifact_sha256": info["artifact"]["sha256"],
    "artifact_size": 0,
    "install_mode": "tree",
    "payload_file": "",
    "manifest_payload_b64": base64.b64encode(manifest.encode()).decode("ascii"),
    "manifest_signature": signature,
    "manifest_key_id": "ci",
    "state": "prepared",
    "revision": 0,
    "health_nonce": "",
    "child_pid": 0,
    "child_start_id": "",
    "health_passed": False,
    "recovery_count": 0,
}
with open(path, "w", encoding="utf-8") as output:
    json.dump(journal, output)
PY
}

# 阶段 1：无效签名必须被助手拒绝（exit 8）。
INVALID_MANIFEST='{"version":"1.1.0","build":2,"artifact":{"url":"payload","size":0,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}'
write_journal "$ROOT/journal.json" "$INVALID_MANIFEST" "invalid"

set +e
"${ROOT_DIR}/build/relayup_app" --apply "$ROOT/journal.json" --work "$ROOT/work" \
  --product "$PRODUCT" --install-root "$SUCCESS_ROOT/install" --payload "$ROOT/payload" \
  --relaunch-exe app --public-key "$KEY" --no-self-update \
  --helper-service /run/relayup/helper.sock --helper-timeout-ms 5000
code=$?
set -e

if [[ $code -ne 8 ]]; then
  sudo journalctl -u relayup-helper -n 80 --no-pager || true
  cat "$ROOT/work/relayup.log" 2>/dev/null || true
  echo "unexpected updater exit: $code" >&2
  exit 1
fi
grep -q "helper rejected:" "$ROOT/work/relayup.log"
echo "LINUX_SYSTEMD_HELPER_REJECT_OK"

# 阶段 2：有效签名 + 真实 payload 必须完成安装与健康提交。
mkdir -p "$ROOT/feed"
python3 - "$SUCCESS_ROOT/payload" "$ROOT/feed" <<'PY'
import hashlib
import json
import os
import sys

payload, feed = sys.argv[1:]
names = sorted(name for name in os.listdir(payload)
               if os.path.isfile(os.path.join(payload, name))
               and not os.path.islink(os.path.join(payload, name)))
hasher = hashlib.sha256(b"updater-tree-v1\n")
for name in names:
    with open(os.path.join(payload, name), "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    hasher.update(name.encode())
    hasher.update(b"\0")
    hasher.update(digest.encode())
    hasher.update(b"\n")
manifest = json.dumps({
    "version": "1.1.0",
    "build": 2,
    "artifact": {"url": "payload", "size": 0, "sha256": hasher.hexdigest()},
}, separators=(",", ":"))
with open(os.path.join(feed, "manifest.payload.json"), "w", encoding="utf-8") as output:
    output.write(manifest)
PY
"${ROOT_DIR}/build/relayup_sign" seal --key "$ROOT/relayup-signing-key.secret" \
  --key-id ci --input "$ROOT/feed/manifest.payload.json" \
  --output "$ROOT/feed/manifest.json" >/dev/null
payload_text="$(python3 -c 'import base64,json,sys;print(base64.b64decode(json.load(open(sys.argv[1]))["payload_b64"]).decode())' "$ROOT/feed/manifest.json")"
signature_text="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["signature_b64"])' "$ROOT/feed/manifest.json")"
write_journal "$ROOT/journal-ok.json" "$payload_text" "$signature_text"

set +e
"${ROOT_DIR}/build/relayup_app" --apply "$ROOT/journal-ok.json" --work "$ROOT/work-ok" \
  --product "$PRODUCT" --install-root "$SUCCESS_ROOT/install" \
  --payload "$SUCCESS_ROOT/payload" \
  --relaunch-exe app --public-key "$KEY" --no-self-update \
  --helper-service /run/relayup/helper.sock --helper-timeout-ms 60000
code=$?
set -e
if [[ $code -ne 0 ]]; then
  cat "$ROOT/work-ok/relayup.log" 2>/dev/null || true
  sudo journalctl -u relayup-helper -n 80 --no-pager || true
  echo "有效的更新被助手拒绝（exit $code）" >&2
  exit 1
fi

# 事务目录与 helper work 根由 root 创建（0700），非 root 运行脚本时
# glob 无法展开，必须在 root 下检查。事务按同卷 work_root 优先放置，
# 回退才在安装根旁，所以递归查找两种布局（与 tests/e2e 保持一致）。
journal_committed() {
  sudo bash -c 'find "$1" -path "*/.relayup-*/journal/journal.json" -exec grep -qs "\"state\": \"committed\"" {} + >/dev/null' \
    _ "$SUCCESS_ROOT"
}

for _ in $(seq 1 60); do
  journal_committed && break
  sleep 0.5
done
if ! journal_committed; then
  sudo journalctl -u relayup-helper -n 80 --no-pager || true
  sudo bash -c 'find "$1" -path "*/.relayup-*/journal/journal.json" -exec cat {} + 2>/dev/null' \
    _ "$SUCCESS_ROOT" || true
  echo "helper 未提交事务" >&2
  exit 1
fi
[[ -f "$SUCCESS_ROOT/install/new.txt" ]] || { echo "缺少新版本文件" >&2; exit 1; }
[[ -f "$SUCCESS_ROOT/install/app" ]] || { echo "缺少新版本可执行文件" >&2; exit 1; }
[[ ! -f "$SUCCESS_ROOT/install/old.txt" ]] || { echo "旧版本文件残留" >&2; exit 1; }
sudo bash -c 'grep -qs "\"state\": \"committed\"" "$1"/helper-work/journal-*.json' _ "$SUCCESS_ROOT" ||
  { echo "交接 journal 未提交" >&2; exit 1; }
echo "LINUX_SYSTEMD_HELPER_OK"
