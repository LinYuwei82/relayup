#!/bin/bash
# 安装 macOS 特权助手：复制 relayup_helper 到 /Library/PrivilegedHelperTools，
# 生成 LaunchDaemon plist 并通过 launchd 启动 Mach service。
set -euo pipefail

LABEL="com.relayup.helper"
SERVICE="com.relayup.helper"
HELPER=""
PRODUCT=""
INSTALL_ROOT=""
WORK_ROOT=""
RELAUNCH_EXE=""
CLIENT_IDENTIFIER=""
CLIENT_TEAM_ID=""
CONSOLE_USER=""
KEEP_BACKUPS=1
NOTARIZED_CDHASHES=""
HEALTH_TIMEOUT_MS=30000
MAX_PAYLOAD_BYTES=8589934592
MAX_PAYLOAD_FILES=100000
ALLOW_UNSIGNED=0
DRY_RUN=0
KEYS=()
RELAUNCH_ARGS=()
PRESERVED=()
EXTRA=()

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/com.relayup.helper.plist.in"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"
HELPER_PATH="/Library/PrivilegedHelperTools/${LABEL}"
LOG_PATH="/Library/Logs/relayup-helper.log"

usage() {
  cat <<EOF
用法: sudo $0 --helper <relayup_helper> --product <name> --install-root <MyApp.app> \\
       --relaunch-exe <relative-path> --public-key <base64|id=base64> [--public-key ...] \\
       --client-identifier <bundle-id> [--client-team-id <team-id>] \\
       [--work-root <dir>] [--relaunch-arg <arg>] [--preserve <relative>]... \\
       [--console-user <user>] \\
       [--label <label>] [--service <mach-service>] [--keep-backups <n>] \\
       [--health-timeout-ms <n>] [--max-payload-bytes <n>] [--max-payload-files <n>] \\
       [--require-platform-signature] [--require-notarization] \\
       [--notarized-cdhashes <file>] \\
       [--require-signing-identity] [--allow-unsigned] [--dry-run]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --helper) HELPER="${2:-}"; shift 2 ;;
    --product) PRODUCT="${2:-}"; shift 2 ;;
    --install-root) INSTALL_ROOT="${2:-}"; shift 2 ;;
    --work-root) WORK_ROOT="${2:-}"; shift 2 ;;
    --relaunch-exe) RELAUNCH_EXE="${2:-}"; shift 2 ;;
    --relaunch-arg) RELAUNCH_ARGS+=("${2:-}"); shift 2 ;;
    --preserve) PRESERVED+=("${2:-}"); shift 2 ;;
    --public-key) KEYS+=("${2:-}"); shift 2 ;;
    --client-identifier) CLIENT_IDENTIFIER="${2:-}"; shift 2 ;;
    --client-team-id) CLIENT_TEAM_ID="${2:-}"; shift 2 ;;
    --console-user) CONSOLE_USER="${2:-}"; shift 2 ;;
    --label) LABEL="${2:-}"; shift 2 ;;
    --service) SERVICE="${2:-}"; shift 2 ;;
    --keep-backups) KEEP_BACKUPS="${2:-}"; shift 2 ;;
    --health-timeout-ms) HEALTH_TIMEOUT_MS="${2:-}"; shift 2 ;;
    --max-payload-bytes) MAX_PAYLOAD_BYTES="${2:-}"; shift 2 ;;
    --max-payload-files) MAX_PAYLOAD_FILES="${2:-}"; shift 2 ;;
    --notarized-cdhashes) NOTARIZED_CDHASHES="${2:-}"; shift 2 ;;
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

if [[ $DRY_RUN -eq 0 && ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "需要 root：请用 sudo 运行" >&2
  exit 1
fi
[[ -n "$HELPER" && -x "$HELPER" ]] || { echo "缺少可执行的 --helper" >&2; exit 1; }
[[ -n "$PRODUCT" ]] || { echo "缺少 --product" >&2; exit 1; }
[[ -n "$INSTALL_ROOT" && "$INSTALL_ROOT" = /* ]] || {
  echo "--install-root 必须是绝对路径" >&2; exit 1;
}
[[ -d "$INSTALL_ROOT" ]] || { echo "安装目录不存在: $INSTALL_ROOT" >&2; exit 1; }
[[ -n "$RELAUNCH_EXE" && "$RELAUNCH_EXE" != /* ]] || {
  echo "--relaunch-exe 必须是相对安装根的路径" >&2; exit 1;
}
if [[ -z "$WORK_ROOT" ]]; then
  WORK_ROOT="/Library/Application Support/${LABEL}/work"
fi
[[ "$WORK_ROOT" = /* ]] || { echo "--work-root 必须是绝对路径" >&2; exit 1; }
[[ ${#KEYS[@]} -gt 0 ]] || { echo "至少需要一个 --public-key" >&2; exit 1; }
[[ -f "$TEMPLATE" ]] || { echo "缺少 plist 模板: $TEMPLATE" >&2; exit 1; }
if [[ -z "$CLIENT_IDENTIFIER" && $ALLOW_UNSIGNED -ne 1 ]]; then
  echo "必须提供 --client-identifier（或显式 --allow-unsigned 仅用于开发）" >&2
  exit 1
fi

# 保留清单是服务模式授权面的上限，写错等于整条链判红，所以在落盘前先拒一眼能看懂的形状。
# 只报下标不回显原文（与库里同规则）；权威判定仍在下面 "$HELPER" --check：它红即脚本在
# 写任何系统文件之前退出，这里漏掉的中间层 ".." 之类形状同样挡得住。
if [[ ${#PRESERVED[@]} -gt 0 ]]; then
  for index in "${!PRESERVED[@]}"; do
    case "${PRESERVED[$index]}" in
      ""|/*|\\*|[A-Za-z]:*)
        echo "--preserve 第 $index 项必须是安装根内的相对路径（绝对、盘符与 UNC 形一律拒）" >&2
        exit 1 ;;
    esac
    case "/${PRESERVED[$index]}/" in
      *//*|*/.[/]*|*/..[/]*)
        echo "--preserve 第 $index 项不得含空组件、. 或 .. 组件、尾部分隔符" >&2
        exit 1 ;;
    esac
  done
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

RECORD_DIR="/Library/Application Support/${LABEL}"
NOTARIZED_RECORD="${RECORD_DIR}/notarized-cdhashes.txt"
if [[ -n "$NOTARIZED_CDHASHES" ]]; then
  [[ "$NOTARIZED_CDHASHES" = /* && -f "$NOTARIZED_CDHASHES" ]] || {
    echo "--notarized-cdhashes 必须是可读的绝对路径文件" >&2; exit 1;
  }
fi

if [[ $ALLOW_UNSIGNED -eq 0 ]]; then
  if ! codesign --verify --strict --deep "$HELPER" >/dev/null 2>&1; then
    echo "助手签名校验失败；请用 Developer ID 签名后重试（开发可用 --allow-unsigned）" >&2
    exit 1
  fi
fi

HELPER_ARGS=(--service "$SERVICE" --product "$PRODUCT" --install-root "$INSTALL_ROOT"
             --work-root "$WORK_ROOT" --relaunch-exe "$RELAUNCH_EXE"
             --keep-backups "$KEEP_BACKUPS" --health-timeout-ms "$HEALTH_TIMEOUT_MS"
             --max-payload-bytes "$MAX_PAYLOAD_BYTES" --max-payload-files "$MAX_PAYLOAD_FILES"
             --relaunch-uid "$CONSOLE_UID" --relaunch-gid "$CONSOLE_GID")
[[ -n "$CLIENT_IDENTIFIER" ]] && HELPER_ARGS+=(--client-identifier "$CLIENT_IDENTIFIER")
[[ -n "$CLIENT_TEAM_ID" ]] && HELPER_ARGS+=(--client-team-id "$CLIENT_TEAM_ID")
[[ $ALLOW_UNSIGNED -eq 1 ]] && HELPER_ARGS+=(--allow-unsigned-client)
[[ -n "$NOTARIZED_CDHASHES" ]] && HELPER_ARGS+=(--notarized-cdhashes "$NOTARIZED_RECORD")
if [[ ${#RELAUNCH_ARGS[@]} -gt 0 ]]; then
  for arg in "${RELAUNCH_ARGS[@]}"; do HELPER_ARGS+=(--relaunch-arg "$arg"); done
fi
if [[ ${#PRESERVED[@]} -gt 0 ]]; then
  for entry in "${PRESERVED[@]}"; do HELPER_ARGS+=(--preserve "$entry"); done
fi
for key in "${KEYS[@]}"; do HELPER_ARGS+=(--public-key "$key"); done
if [[ ${#EXTRA[@]} -gt 0 ]]; then
  for flag in "${EXTRA[@]}"; do HELPER_ARGS+=("$flag"); done
fi
"$HELPER" "${HELPER_ARGS[@]}" --check >&2

xml_escape() {
  local value="$1"
  value="${value//&/&amp;}"
  value="${value//</&lt;}"
  value="${value//>/&gt;}"
  printf '%s' "$value"
}

PROGRAM_ARGS=""
for arg in "$HELPER_PATH" "${HELPER_ARGS[@]}"; do
  PROGRAM_ARGS+="<string>$(xml_escape "$arg")</string>"
done

CONTENT="$(<"$TEMPLATE")"
CONTENT="${CONTENT//@LABEL@/$(xml_escape "$LABEL")}"
CONTENT="${CONTENT//@SERVICE_NAME@/$(xml_escape "$SERVICE")}"
CONTENT="${CONTENT//@PROGRAM_ARGS@/$PROGRAM_ARGS}"
CONTENT="${CONTENT//@LOG_PATH@/$(xml_escape "$LOG_PATH")}"

if [[ $DRY_RUN -eq 1 ]]; then
  printf '%s\n' "$CONTENT"
  exit 0
fi

install -d -m 755 -o root -g wheel /Library/PrivilegedHelperTools
install -m 755 -o root -g wheel "$HELPER" "$HELPER_PATH"
if [[ -n "$NOTARIZED_CDHASHES" ]]; then
  install -d -m 755 -o root -g wheel "$RECORD_DIR"
  install -m 644 -o root -g wheel "$NOTARIZED_CDHASHES" "$NOTARIZED_RECORD"
fi
"$HELPER_PATH" "${HELPER_ARGS[@]}" --check
printf '%s\n' "$CONTENT" > "$PLIST"
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
plutil -lint "$PLIST" >/dev/null
touch "$LOG_PATH"
chown root:wheel "$LOG_PATH"
chmod 640 "$LOG_PATH"

launchctl bootout "system/${LABEL}" >/dev/null 2>&1 || true
# 卸载脚本会 disable 该 label；必须先 enable，否则 bootstrap 返回 EIO（5）。
launchctl enable "system/${LABEL}"
launchctl bootstrap system "$PLIST"
launchctl kickstart -k "system/${LABEL}"
launchctl print "system/${LABEL}" >/dev/null

echo "已安装 ${LABEL}"
echo "  助手: ${HELPER_PATH}"
echo "  plist: ${PLIST}"
echo "  日志: ${LOG_PATH}"
echo "  服务: ${SERVICE}（重启应用用户: ${CONSOLE_USER} ${CONSOLE_UID}:${CONSOLE_GID}）"
