#!/bin/bash
# Linux 特权助手端到端 smoke：安装 systemd 服务 → 通过 Unix socket 提交 journal →
# 助手完成边界校验并返回结构化拒绝。需要 root（CI 用 sudo 运行安装/卸载）。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# 不用 /tmp：systemd 单元启用 PrivateTmp，助手看不到调用方的 /tmp。
ROOT="$(mktemp -d "${ROOT_DIR}/.linux-helper-smoke.XXXXXX")"
cleanup() {
  sudo "${ROOT_DIR}/platform/linux/uninstall-helper.sh" >/dev/null 2>&1 || true
  rm -rf "$ROOT"
}
trap cleanup EXIT

mkdir -p "$ROOT/install" "$ROOT/work" "$ROOT/payload"
PRODUCT="linux-helper-smoke"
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

sudo "${ROOT_DIR}/platform/linux/install-helper.sh" \
  --helper "${ROOT_DIR}/build/relayup_helper" \
  --product "$PRODUCT" \
  --install-root "$ROOT/install" \
  --work-root "$ROOT/helper-work" \
  --relaunch-exe app \
  --public-key "$KEY" \
  --health-timeout-ms 10000 --keep-backups 1 \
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

python3 - "$ROOT/journal.json" "$PRODUCT" <<'PY'
import hashlib
import json
import struct
import sys

path, product = sys.argv[1:]
manifest = json.dumps({
    "version": "1.1.0",
    "build": 2,
    "artifact": {"url": "payload", "size": 0, "sha256": "0" * 64},
}, separators=(",", ":"))
signature = "invalid"
identity = b"relayup-update-v2\0"
for value in (product, manifest, signature):
    encoded = value.encode()
    identity += struct.pack(">Q", len(encoded)) + encoded
journal = {
    "schema": 2,
    "product": product,
    "update_id": hashlib.sha256(identity).hexdigest(),
    "from_version": "1.0.0",
    "from_build": 1,
    "to_version": "1.1.0",
    "to_build": 2,
    "artifact_sha256": "0" * 64,
    "artifact_size": 0,
    "install_mode": "tree",
    "payload_file": "",
    "manifest_raw": manifest,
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

set +e
"${ROOT_DIR}/build/relayup_app" --apply "$ROOT/journal.json" --work "$ROOT/work" \
  --product "$PRODUCT" --install-root "$ROOT/install" --payload "$ROOT/payload" \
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
echo "LINUX_SYSTEMD_HELPER_OK"
