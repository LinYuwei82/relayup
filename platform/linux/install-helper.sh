#!/bin/bash
# 安装 Linux 特权助手：复制 relayup_helper、写入 /etc/relayup/helper.json、
# 安装并启动 relayup-helper.service（Unix socket）。
set -euo pipefail

HELPER=""
INSTALL_ROOT=""
CONFIG_PATH="/etc/relayup/helper.json"
SOCKET_PATH="/run/relayup/helper.sock"
DEST="/usr/local/libexec/relayup/relayup_helper"
UNIT_DIR="/etc/systemd/system"
CLIENT_UID=""
CLIENT_GID=""
KEYS=()
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
用法: sudo $0 --helper <relayup_helper> --install-root </opt/MyApp> \\
       --public-key <base64|id=base64> [--public-key ...] \\
       [--client-uid <uid>] [--client-gid <gid>] [--socket <path>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --helper) HELPER="${2:-}"; shift 2 ;;
    --install-root) INSTALL_ROOT="${2:-}"; shift 2 ;;
    --public-key) KEYS+=("${2:-}"); shift 2 ;;
    --client-uid) CLIENT_UID="${2:-}"; shift 2 ;;
    --client-gid) CLIENT_GID="${2:-}"; shift 2 ;;
    --socket) SOCKET_PATH="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }
[[ -n "$HELPER" && -x "$HELPER" ]] || { echo "缺少可执行的 --helper" >&2; exit 1; }
[[ -n "$INSTALL_ROOT" && "$INSTALL_ROOT" = /* && -d "$INSTALL_ROOT" ]] || {
  echo "--install-root 必须是存在的绝对路径" >&2; exit 1;
}
[[ ${#KEYS[@]} -gt 0 ]] || { echo "至少需要一个 --public-key" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "系统没有 systemd" >&2; exit 1; }

if [[ -z "$CLIENT_UID" && -n "${SUDO_USER:-}" ]]; then
  CLIENT_UID="$(id -u "$SUDO_USER")"
  CLIENT_GID="$(id -g "$SUDO_USER")"
fi
if [[ -z "$CLIENT_UID" || -z "$CLIENT_GID" ]]; then
  echo "警告: 未提供 --client-uid/--client-gid；服务只接受 root 客户端，应用无法降权重启" >&2
fi

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"
  printf '%s' "$value"
}

KEY_JSON=""
for key in "${KEYS[@]}"; do
  [[ -n "$KEY_JSON" ]] && KEY_JSON+=","
  KEY_JSON+="\"$(json_escape "$key")\""
done

CONFIG_TMP="$(mktemp)"
trap 'rm -f "$CONFIG_TMP"' EXIT
{
  printf '{\n'
  printf '  "install_root": "%s",\n' "$(json_escape "$INSTALL_ROOT")"
  printf '  "service_name": "%s",\n' "$(json_escape "$SOCKET_PATH")"
  printf '  "public_keys": [%s],\n' "$KEY_JSON"
  # Linux 的调用方校验走 SO_PEERCRED + socket ACL，不使用代码签名身份。
  printf '  "require_signed_client": false,\n'
  if [[ -n "$CLIENT_UID" ]]; then
    printf '  "relaunch_uid": %s,\n' "$CLIENT_UID"
    printf '  "relaunch_gid": %s\n' "$CLIENT_GID"
  else
    printf '  "relaunch_uid": 0,\n'
    printf '  "relaunch_gid": 0\n'
  fi
  printf '}\n'
} > "$CONFIG_TMP"

"$HELPER" --check --config "$CONFIG_TMP"

install -d -m 755 "$(dirname "$DEST")"
install -m 755 -o root -g root "$HELPER" "$DEST"
install -d -m 750 -o root -g root "$(dirname "$CONFIG_PATH")"
install -m 644 -o root -g root "$CONFIG_TMP" "$CONFIG_PATH"
install -d -m 755 "$UNIT_DIR"
install -m 644 -o root -g root "$SCRIPT_DIR/relayup-helper.service" \
  "$UNIT_DIR/relayup-helper.service"

systemctl daemon-reload
systemctl enable relayup-helper.service
systemctl restart relayup-helper.service
systemctl is-active --quiet relayup-helper.service

echo "已安装 relayup-helper.service"
echo "  助手:   $DEST"
echo "  配置:   $CONFIG_PATH"
echo "  socket: $SOCKET_PATH"
echo "  更新器: relayup_app --apply <journal> --helper-service \"$SOCKET_PATH\""
