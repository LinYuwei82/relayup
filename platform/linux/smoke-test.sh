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

mkdir -p "$ROOT/install" "$ROOT/work"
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
  --install-root "$ROOT/install" \
  --public-key "$KEY" \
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

cat > "$ROOT/journal.json" <<EOF
{
  "version": "1.1.0",
  "build": 2,
  "install_root": "$ROOT/install",
  "staging_root": "$ROOT/staging",
  "to_version": "1.1.0",
  "artifact_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "relaunch_exe": "app",
  "manifest_raw": "{}",
  "manifest_signature": "invalid",
  "state": "staged",
  "artifacts": []
}
EOF

set +e
"${ROOT_DIR}/build/relayup_app" --apply "$ROOT/journal.json" --work "$ROOT/work" \
  --no-self-update --helper-service /run/relayup/helper.sock --helper-timeout-ms 5000
code=$?
set -e

if [[ $code -ne 8 ]]; then
  sudo journalctl -u relayup-helper -n 80 --no-pager || true
  cat "$ROOT/work/relayup.log" 2>/dev/null || true
  echo "unexpected updater exit: $code" >&2
  exit 1
fi
grep -q "helper rejected update" "$ROOT/work/relayup.log"
echo "LINUX_SYSTEMD_HELPER_OK"
