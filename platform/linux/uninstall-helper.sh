#!/bin/bash
# 卸载 Linux 特权助手：停止并移除 systemd 服务、配置与二进制。
# 默认保留数据目录（work root 下可能还有未恢复的事务）并在后置核对里显式列出；
# --purge-data 连数据目录一并删除，删除前先把 relayup 状态目录名打印出来备查。
set -euo pipefail

CONFIG_PATH="/etc/relayup/helper.json"
DEST="/usr/local/libexec/relayup/relayup_helper"
UNIT_DIR="/etc/systemd/system"
UNIT="relayup-helper.service"
DATA_ROOT="/var/lib/relayup"
RUN_ROOT="/run/relayup"
PURGE_DATA=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge-data) PURGE_DATA=1; shift ;;
    -h|--help) echo "用法: sudo $0 [--purge-data]"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }

systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
rm -f "$UNIT_DIR/$UNIT"
systemctl daemon-reload

rm -f "$DEST" "$CONFIG_PATH"
rmdir --ignore-fail-on-non-empty "$(dirname "$DEST")" 2>/dev/null || true
rmdir --ignore-fail-on-non-empty "$(dirname "$CONFIG_PATH")" 2>/dev/null || true
if [[ $PURGE_DATA -eq 1 ]]; then
  rm -rf "$DATA_ROOT"
  rmdir --ignore-fail-on-non-empty "$RUN_ROOT" 2>/dev/null || true
fi

active="$(systemctl is-active "$UNIT" 2>/dev/null || true)"
[[ -n "$active" ]] || active="unknown"
u=$( [[ -e "$UNIT_DIR/$UNIT" ]] && echo 1 || echo 0 )
b=$( [[ -e "$DEST" ]] && echo 1 || echo 0 )
c=$( [[ -e "$CONFIG_PATH" ]] && echo 1 || echo 0 )
d=$( [[ -d "$DATA_ROOT" ]] && echo 1 || echo 0 )
echo "已卸载 $UNIT"
echo "uninstall post-check: unit=$u active=$active binary=$b config=$c data-root=$d"
if [[ $d -eq 1 && $PURGE_DATA -eq 0 ]]; then
  echo "  kept: $DATA_ROOT（服务模式默认 work root，可能有未恢复事务；--purge-data 可删）"
  find "$DATA_ROOT" -mindepth 1 -maxdepth 1 -exec basename {} \; 2>/dev/null | sed 's/^/    - /' || true
fi
