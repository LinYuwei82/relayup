#!/bin/bash
# 安装 macOS 特权助手：复制 relayup_helper 到 /Library/PrivilegedHelperTools，
# 生成 LaunchDaemon plist 并通过 launchd 启动 Mach service。
set -euo pipefail

LABEL="com.relayup.helper"
SERVICE="com.relayup.helper"
HELPER=""
INSTALL_ROOT=""
CLIENT_IDENTIFIER=""
CLIENT_TEAM_ID=""
CONSOLE_USER=""
ALLOW_UNSIGNED=0
DRY_RUN=0
KEYS=()
EXTRA=()

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/com.relayup.helper.plist.in"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"
HELPER_PATH="/Library/PrivilegedHelperTools/${LABEL}"
LOG_PATH="/Library/Logs/relayup-helper.log"

usage() {
  cat <<EOF
用法: sudo $0 --helper <relayup_helper> --install-root <MyApp.app> \\
       --public-key <base64|id=base64> [--public-key ...] \\
       --client-identifier <bundle-id> [--client-team-id <team-id>] \\
       [--console-user <user>] [--label <label>] [--service <mach-service>] \\
       [--require-platform-signature] [--require-notarization] \\
       [--require-signing-identity] [--allow-unsigned] [--dry-run]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --helper) HELPER="${2:-}"; shift 2 ;;
    --install-root) INSTALL_ROOT="${2:-}"; shift 2 ;;
    --public-key) KEYS+=("${2:-}"); shift 2 ;;
    --client-identifier) CLIENT_IDENTIFIER="${2:-}"; shift 2 ;;
    --client-team-id) CLIENT_TEAM_ID="${2:-}"; shift 2 ;;
    --console-user) CONSOLE_USER="${2:-}"; shift 2 ;;
    --label) LABEL="${2:-}"; shift 2 ;;
    --service) SERVICE="${2:-}"; shift 2 ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --require-platform-signature|--require-notarization|--require-signing-identity)
      EXTRA+=("$1"); shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

PLIST="/Library/LaunchDaemons/${LABEL}.plist"
HELPER_PATH="/Library/PrivilegedHelperTools/${LABEL}"

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }
[[ -n "$HELPER" && -x "$HELPER" ]] || { echo "缺少可执行的 --helper" >&2; exit 1; }
[[ -n "$INSTALL_ROOT" && "$INSTALL_ROOT" = /* ]] || {
  echo "--install-root 必须是绝对路径" >&2; exit 1;
}
[[ -d "$INSTALL_ROOT" ]] || { echo "安装目录不存在: $INSTALL_ROOT" >&2; exit 1; }
[[ ${#KEYS[@]} -gt 0 ]] || { echo "至少需要一个 --public-key" >&2; exit 1; }
[[ -f "$TEMPLATE" ]] || { echo "缺少 plist 模板: $TEMPLATE" >&2; exit 1; }
if [[ -z "$CLIENT_IDENTIFIER" && $ALLOW_UNSIGNED -ne 1 ]]; then
  echo "必须提供 --client-identifier（或显式 --allow-unsigned 仅用于开发）" >&2
  exit 1
fi

if [[ -z "$CONSOLE_USER" ]]; then
  CONSOLE_USER="$(stat -f %Su /dev/console 2>/dev/null || true)"
fi
[[ -n "$CONSOLE_USER" && "$CONSOLE_USER" != "root" ]] || {
  echo "无法确定登录用户，请用 --console-user 指定重启应用的用户" >&2
  exit 1
}
CONSOLE_UID="$(id -u "$CONSOLE_USER")"
CONSOLE_GID="$(id -g "$CONSOLE_USER")"

if [[ $ALLOW_UNSIGNED -eq 0 ]]; then
  if ! codesign --verify --strict --deep "$HELPER" >/dev/null 2>&1; then
    echo "助手签名校验失败；请用 Developer ID 签名后重试（开发可用 --allow-unsigned）" >&2
    exit 1
  fi
fi

CHECK_ARGS=(--check --service "$SERVICE" --install-root "$INSTALL_ROOT"
            --relaunch-uid "$CONSOLE_UID" --relaunch-gid "$CONSOLE_GID")
[[ -n "$CLIENT_IDENTIFIER" ]] && CHECK_ARGS+=(--client-identifier "$CLIENT_IDENTIFIER")
[[ -n "$CLIENT_TEAM_ID" ]] && CHECK_ARGS+=(--client-team-id "$CLIENT_TEAM_ID")
for key in "${KEYS[@]}"; do CHECK_ARGS+=(--public-key "$key"); done
for flag in "${EXTRA[@]}"; do CHECK_ARGS+=("$flag"); done
"$HELPER" "${CHECK_ARGS[@]}"

xml_escape() {
  local value="$1"
  value="${value//&/&amp;}"
  value="${value//</&lt;}"
  value="${value//>/&gt;}"
  printf '%s' "$value"
}

TEAM_ARGS=""
if [[ -n "$CLIENT_TEAM_ID" ]]; then
  TEAM_ARGS="<string>--client-team-id</string><string>$(xml_escape "$CLIENT_TEAM_ID")</string>"
fi

PUBLIC_KEY_ARGS=""
for key in "${KEYS[@]}"; do
  PUBLIC_KEY_ARGS+="<string>--public-key</string><string>$(xml_escape "$key")</string>"
done

EXTRA_ARGS=""
for flag in "${EXTRA[@]}"; do
  EXTRA_ARGS+="<string>$(xml_escape "$flag")</string>"
done

CONTENT="$(<"$TEMPLATE")"
CONTENT="${CONTENT//@LABEL@/$(xml_escape "$LABEL")}"
CONTENT="${CONTENT//@SERVICE_NAME@/$(xml_escape "$SERVICE")}"
CONTENT="${CONTENT//@HELPER_PATH@/$(xml_escape "$HELPER_PATH")}"
CONTENT="${CONTENT//@INSTALL_ROOT@/$(xml_escape "$INSTALL_ROOT")}"
CONTENT="${CONTENT//@CLIENT_IDENTIFIER@/$(xml_escape "$CLIENT_IDENTIFIER")}"
CONTENT="${CONTENT//@TEAM_ARGS@/$TEAM_ARGS}"
CONTENT="${CONTENT//@RELAUNCH_UID@/$CONSOLE_UID}"
CONTENT="${CONTENT//@RELAUNCH_GID@/$CONSOLE_GID}"
CONTENT="${CONTENT//@PUBLIC_KEY_ARGS@/$PUBLIC_KEY_ARGS}"
CONTENT="${CONTENT//@EXTRA_ARGS@/$EXTRA_ARGS}"
CONTENT="${CONTENT//@LOG_PATH@/$(xml_escape "$LOG_PATH")}"

if [[ $DRY_RUN -eq 1 ]]; then
  printf '%s\n' "$CONTENT"
  exit 0
fi

install -d -m 755 -o root -g wheel /Library/PrivilegedHelperTools
install -m 755 -o root -g wheel "$HELPER" "$HELPER_PATH"
printf '%s\n' "$CONTENT" > "$PLIST"
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
touch "$LOG_PATH"
chown root:wheel "$LOG_PATH"
chmod 640 "$LOG_PATH"

launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST"
launchctl enable "system/${LABEL}"
launchctl kickstart -k "system/${LABEL}"
launchctl print "system/${LABEL}" >/dev/null

echo "已安装 ${LABEL}"
echo "  助手: ${HELPER_PATH}"
echo "  plist: ${PLIST}"
echo "  日志: ${LOG_PATH}"
echo "  服务: ${SERVICE}（重启应用用户: ${CONSOLE_USER} ${CONSOLE_UID}:${CONSOLE_GID}）"
