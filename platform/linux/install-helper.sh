#!/bin/bash
# 安装 Linux 特权助手：复制 relayup_helper、写入 /etc/relayup/helper.json、
# 安装并启动 relayup-helper.service（Unix socket）。
set -euo pipefail

HELPER=""
PRODUCT=""
INSTALL_ROOT=""
WORK_ROOT="/var/lib/relayup/work"
RELAUNCH_EXE=""
CONFIG_PATH="/etc/relayup/helper.json"
SOCKET_PATH="/run/relayup/helper.sock"
DEST="/usr/local/libexec/relayup/relayup_helper"
UNIT_DIR="/etc/systemd/system"
CLIENT_UID=""
CLIENT_GID=""
KEEP_BACKUPS=1
HEALTH_TIMEOUT_MS=30000
MAX_PAYLOAD_BYTES=8589934592
MAX_PAYLOAD_FILES=100000
REQUIRE_PLATFORM_SIGNATURE=0
REQUIRE_NOTARIZATION=0
REQUIRE_SIGNING_IDENTITY=0
KEYS=()
RELAUNCH_ARGS=()
PRESERVED=()
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
用法: sudo $0 --helper <relayup_helper> --product <name> --install-root </opt/MyApp> \\
       --relaunch-exe <relative-path> --public-key <base64|id=base64> [--public-key ...] \\
       [--work-root <dir>] [--relaunch-arg <arg>] [--preserve <relative>]... \\
       [--client-uid <uid>] [--client-gid <gid>] \\
       [--socket <path>] [--keep-backups <n>] [--health-timeout-ms <n>] \\
       [--max-payload-bytes <n>] [--max-payload-files <n>] \\
       [--require-platform-signature] [--require-notarization] [--require-signing-identity]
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
    --client-uid) CLIENT_UID="${2:-}"; shift 2 ;;
    --client-gid) CLIENT_GID="${2:-}"; shift 2 ;;
    --socket) SOCKET_PATH="${2:-}"; shift 2 ;;
    --keep-backups) KEEP_BACKUPS="${2:-}"; shift 2 ;;
    --health-timeout-ms) HEALTH_TIMEOUT_MS="${2:-}"; shift 2 ;;
    --max-payload-bytes) MAX_PAYLOAD_BYTES="${2:-}"; shift 2 ;;
    --max-payload-files) MAX_PAYLOAD_FILES="${2:-}"; shift 2 ;;
    --require-platform-signature) REQUIRE_PLATFORM_SIGNATURE=1; shift ;;
    --require-notarization) REQUIRE_NOTARIZATION=1; shift ;;
    --require-signing-identity) REQUIRE_SIGNING_IDENTITY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "需要 root：请用 sudo 运行" >&2; exit 1; }
[[ -n "$HELPER" && -x "$HELPER" ]] || { echo "缺少可执行的 --helper" >&2; exit 1; }
[[ -n "$PRODUCT" ]] || { echo "缺少 --product" >&2; exit 1; }
[[ -n "$INSTALL_ROOT" && "$INSTALL_ROOT" = /* && -d "$INSTALL_ROOT" ]] || {
  echo "--install-root 必须是存在的绝对路径" >&2; exit 1;
}
[[ -n "$WORK_ROOT" && "$WORK_ROOT" = /* ]] || {
  echo "--work-root 必须是绝对路径" >&2; exit 1;
}
[[ -n "$RELAUNCH_EXE" && "$RELAUNCH_EXE" != /* ]] || {
  echo "--relaunch-exe 必须是相对安装根的路径" >&2; exit 1;
}
[[ -n "$SOCKET_PATH" && "$SOCKET_PATH" = /* ]] || {
  echo "--socket 必须是绝对路径" >&2; exit 1;
}
[[ ${#KEYS[@]} -gt 0 ]] || { echo "至少需要一个 --public-key" >&2; exit 1; }
# Linux 系统级安装不在承诺范围（唯一支持形态是用户级安装）。下面的检查必须在
# 写任何文件之前完成：缺少 systemd 或 systemd 未运行时明确拒绝，而不是装入一半。
command -v systemctl >/dev/null || {
  echo "系统没有 systemd；Linux 系统级安装不受支持（用户级安装无需 helper）" >&2; exit 1;
}
[[ -d /run/systemd/system ]] || {
  echo "systemd 未运行（容器或非 systemd 环境）；Linux 系统级安装不受支持" >&2; exit 1;
}
UNIT_TEMPLATE="$SCRIPT_DIR/relayup-helper.service"
[[ -f "$UNIT_TEMPLATE" ]] || {
  echo "缺少 systemd 单元模板：$UNIT_TEMPLATE" >&2; exit 1;
}

if [[ -z "$CLIENT_UID" && -n "${SUDO_USER:-}" ]]; then
  CLIENT_UID="$(id -u "$SUDO_USER")"
  CLIENT_GID="$(id -g "$SUDO_USER")"
fi
if [[ -z "$CLIENT_UID" || -z "$CLIENT_GID" ]]; then
  echo "警告: 未提供 --client-uid/--client-gid；服务只接受 root 客户端，应用无法降权重启" >&2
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
RELAUNCH_ARGS_JSON=""
if [[ ${#RELAUNCH_ARGS[@]} -gt 0 ]]; then
  for arg in "${RELAUNCH_ARGS[@]}"; do
    [[ -n "$RELAUNCH_ARGS_JSON" ]] && RELAUNCH_ARGS_JSON+=","
    RELAUNCH_ARGS_JSON+="\"$(json_escape "$arg")\""
  done
fi
PRESERVED_JSON=""
if [[ ${#PRESERVED[@]} -gt 0 ]]; then
  for entry in "${PRESERVED[@]}"; do
    [[ -n "$PRESERVED_JSON" ]] && PRESERVED_JSON+=","
    PRESERVED_JSON+="\"$(json_escape "$entry")\""
  done
fi
json_bool() {
  if [[ "$1" -eq 1 ]]; then printf 'true'; else printf 'false'; fi
}

CONFIG_TMP="$(mktemp)"
trap 'rm -f "$CONFIG_TMP"' EXIT
{
  printf '{\n'
  printf '  "product": "%s",\n' "$(json_escape "$PRODUCT")"
  printf '  "install_root": "%s",\n' "$(json_escape "$INSTALL_ROOT")"
  printf '  "work_root": "%s",\n' "$(json_escape "$WORK_ROOT")"
  printf '  "relaunch_exe": "%s",\n' "$(json_escape "$RELAUNCH_EXE")"
  printf '  "relaunch_args": [%s],\n' "$RELAUNCH_ARGS_JSON"
  printf '  "preserved_paths": [%s],\n' "$PRESERVED_JSON"
  printf '  "service_name": "%s",\n' "$(json_escape "$SOCKET_PATH")"
  printf '  "public_keys": [%s],\n' "$KEY_JSON"
  printf '  "client_identifier": "",\n'
  printf '  "client_team_id": "",\n'
  printf '  "client_exe": "",\n'
  # Linux 的调用方校验走 SO_PEERCRED + socket ACL，不使用代码签名身份。
  printf '  "require_signed_client": false,\n'
  printf '  "require_platform_signature": %s,\n' "$(json_bool "$REQUIRE_PLATFORM_SIGNATURE")"
  printf '  "require_notarization": %s,\n' "$(json_bool "$REQUIRE_NOTARIZATION")"
  printf '  "require_signing_identity": %s,\n' "$(json_bool "$REQUIRE_SIGNING_IDENTITY")"
  printf '  "keep_backups": %s,\n' "$KEEP_BACKUPS"
  printf '  "health_timeout_ms": %s,\n' "$HEALTH_TIMEOUT_MS"
  printf '  "max_payload_bytes": %s,\n' "$MAX_PAYLOAD_BYTES"
  printf '  "max_payload_files": %s,\n' "$MAX_PAYLOAD_FILES"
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

# 从这里开始会写系统路径：任何一步失败都要回滚，避免出现「装了 unit 没装 socket」
# 或「改了 /opt 回滚不净」这类半装状态。
WORK_ROOT_CREATED=0
[[ -d "$WORK_ROOT" ]] || WORK_ROOT_CREATED=1
ROLLBACK_NEEDED=0
rollback() {
  local status=$?
  trap - EXIT
  rm -f "$CONFIG_TMP"
  if [[ "$ROLLBACK_NEEDED" -eq 1 ]]; then
    echo "安装失败（退出码 ${status}），回滚本次写入的文件…" >&2
    systemctl stop relayup-helper.service >/dev/null 2>&1 || true
    systemctl disable relayup-helper.service >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/relayup-helper.service"
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f "$CONFIG_PATH" "$DEST"
    if [[ "$WORK_ROOT_CREATED" -eq 1 ]]; then
      rm -rf "$WORK_ROOT"
    fi
    rmdir "$(dirname "$CONFIG_PATH")" 2>/dev/null || true
    rmdir "$(dirname "$DEST")" 2>/dev/null || true
  fi
  exit "$status"
}
trap rollback EXIT
ROLLBACK_NEEDED=1

install -d -m 755 "$(dirname "$DEST")"
install -m 755 -o root -g root "$HELPER" "$DEST"
install -d -m 700 -o root -g root "$(dirname "$CONFIG_PATH")"
install -m 600 -o root -g root "$CONFIG_TMP" "$CONFIG_PATH"
install -d -m 700 -o root -g root "$WORK_ROOT"
"$DEST" --check --config "$CONFIG_PATH"
install -d -m 755 "$UNIT_DIR"
install -m 644 -o root -g root "$UNIT_TEMPLATE" \
  "$UNIT_DIR/relayup-helper.service"

systemctl daemon-reload
systemctl enable relayup-helper.service
systemctl restart relayup-helper.service
if ! systemctl is-active --quiet relayup-helper.service; then
  echo "relayup-helper.service 未能进入 active 状态" >&2
  systemctl status relayup-helper.service --no-pager -l >&2 || true
  exit 1
fi
for _ in $(seq 1 50); do
  [[ -S "$SOCKET_PATH" ]] && break
  sleep 0.1
done
if [[ ! -S "$SOCKET_PATH" ]]; then
  echo "服务已启动但没有创建 socket：$SOCKET_PATH" >&2
  exit 1
fi

ROLLBACK_NEEDED=0

echo "已安装 relayup-helper.service"
echo "  助手:   $DEST"
echo "  配置:   $CONFIG_PATH"
echo "  socket: $SOCKET_PATH"
echo "  更新器: relayup_app --apply <journal> --helper-service \"$SOCKET_PATH\""
