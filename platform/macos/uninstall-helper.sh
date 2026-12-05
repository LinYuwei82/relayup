#!/bin/bash
# 卸载 macOS 特权助手：停止 LaunchDaemon 并删除 helper 与 plist。
# 默认保留数据/日志目录（work root 下可能还有未恢复的事务）并在后置核对里显式列出；
# --purge-data 连数据目录与日志一并删除，删除前先把 install 日志复制到 /tmp 备查。
set -euo pipefail

LABEL="com.relayup.helper"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --label) LABEL="${2:-}"; shift 2 ;;
    --purge-data) PURGE_DATA=1; shift ;;
    -h|--help) echo "用法: sudo $0 [--label com.relayup.helper] [--purge-data]"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

PURGE_DATA="${PURGE_DATA:-0}"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"
HELPER_PATH="/Library/PrivilegedHelperTools/${LABEL}"
DATA_ROOT="/Library/Application Support/${LABEL}"
LOG_PATH="/Library/Logs/relayup-helper.log"

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }

launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
launchctl disable "system/${LABEL}" >/dev/null 2>&1 || true
rm -f "$PLIST" "$HELPER_PATH"

retained_log=""
if [[ $PURGE_DATA -eq 1 ]]; then
  if [[ -f "$LOG_PATH" ]]; then
    retained_log="/tmp/relayup-uninstall-$(date +%Y%m%d%H%M%S).log"
    cp "$LOG_PATH" "$retained_log"
  fi
  rm -rf "$DATA_ROOT"
  rm -f "$LOG_PATH"
fi

loaded=0
if launchctl print "system/${LABEL}" >/dev/null 2>&1; then loaded=1; fi
p=$( [[ -e "$PLIST" ]] && echo 1 || echo 0 )
b=$( [[ -e "$HELPER_PATH" ]] && echo 1 || echo 0 )
d=$( [[ -d "$DATA_ROOT" ]] && echo 1 || echo 0 )
l=$( [[ -e "$LOG_PATH" ]] && echo 1 || echo 0 )
echo "已卸载 ${LABEL}"
echo "uninstall post-check: daemon=$loaded plist=$p binary=$b data-root=$d log=$l"
if [[ $d -eq 1 || $l -eq 1 ]] && [[ $PURGE_DATA -eq 0 ]]; then
  echo "  kept: $DATA_ROOT 与 $LOG_PATH（服务模式 work root，可能有未恢复事务；--purge-data 可删）"
  [[ $d -eq 1 ]] && find "$DATA_ROOT" -mindepth 1 -maxdepth 1 -exec basename {} \; 2>/dev/null | sed 's/^/    - /' || true
fi
[[ -n "$retained_log" ]] && echo "  install log preserved: $retained_log" || true
