#!/bin/bash
# 卸载 macOS 特权助手：停止 LaunchDaemon 并删除 helper 与 plist。
set -euo pipefail

LABEL="com.relayup.helper"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --label) LABEL="${2:-}"; shift 2 ;;
    -h|--help) echo "用法: sudo $0 [--label com.relayup.helper]"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

PLIST="/Library/LaunchDaemons/${LABEL}.plist"
HELPER_PATH="/Library/PrivilegedHelperTools/${LABEL}"

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }

launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
launchctl disable "system/${LABEL}" >/dev/null 2>&1 || true
rm -f "$PLIST" "$HELPER_PATH"
echo "已卸载 ${LABEL}"
