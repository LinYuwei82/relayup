#!/bin/bash
# 卸载 Linux 特权助手：停止并移除 systemd 服务、配置与二进制。
set -euo pipefail

CONFIG_PATH="/etc/relayup/helper.json"
DEST="/usr/local/libexec/relayup/relayup_helper"
UNIT_DIR="/etc/systemd/system"

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }

systemctl disable --now relayup-helper.service >/dev/null 2>&1 || true
rm -f "$UNIT_DIR/relayup-helper.service"
systemctl daemon-reload

rm -f "$DEST" "$CONFIG_PATH"
rmdir --ignore-fail-on-non-empty "$(dirname "$DEST")" 2>/dev/null || true
rmdir --ignore-fail-on-non-empty "$(dirname "$CONFIG_PATH")" 2>/dev/null || true
echo "已卸载 relayup-helper.service"
