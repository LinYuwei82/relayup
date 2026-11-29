#!/usr/bin/env bash
# relayup 真实进程端到端验证。
#
# 覆盖：Ed25519 签名清单 → demo 检查/下载/暂存 → 独立 updater 进程换入
#       → 新进程健康握手 → 提交；以及健康失败回滚、清单篡改拒绝。
#
# 所有输入通过环境变量提供，脚本不含任何凭据或证书：
#   RELAYUP_BIN_DIR      构建产物目录（必填，含 relayup_demo/relayup_app/
#                        relayup_sign/relayup_fake_worker）
#   RELAYUP_E2E_ROOT     工作根目录（默认使用临时目录）
#   RELAYUP_E2E_KEEP     设为 1 时保留工作目录
#   RELAYUP_E2E_TIMEOUT  单步等待秒数（默认 40）
set -euo pipefail

: "${RELAYUP_BIN_DIR:?请设置 RELAYUP_BIN_DIR 指向构建产物目录}"
KEEP="${RELAYUP_E2E_KEEP:-0}"
TIMEOUT="${RELAYUP_E2E_TIMEOUT:-40}"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) SUFFIX=".exe" ;;
  *) SUFFIX="" ;;
esac

# Git Bash 下把 POSIX 路径转成 C:/ 形式，避免原生进程参数解析歧义。
to_native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

BIN_DIR="$(to_native_path "${RELAYUP_BIN_DIR%/}")"
if [ -n "${RELAYUP_E2E_ROOT:-}" ]; then
  ROOT="$RELAYUP_E2E_ROOT"
  mkdir -p "$ROOT"
else
  ROOT="$(mktemp -d "${TMPDIR:-/tmp}/relayup-e2e.XXXXXX")"
fi
ROOT="$(to_native_path "$ROOT")"
mkdir -p "$ROOT/logs"

fail() { printf 'E2E FAILED: %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    for log in "$ROOT"/logs/*; do
      [ -f "$log" ] || continue
      printf -- '--- %s ---\n' "$log"
      tail -n 40 "$log"
    done
  fi
  if [ "$KEEP" != "1" ]; then
    rm -rf "$ROOT" 2>/dev/null || true
  fi
  return "$status"
}
trap cleanup EXIT

bin() { printf '%s/%s%s' "$BIN_DIR" "$1" "$SUFFIX"; }
for tool in relayup_demo relayup_app relayup_sign relayup_fake_worker; do
  [ -x "$(bin "$tool")" ] || fail "缺少构建产物：$(bin "$tool")"
done

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 与 src/sha256.cpp 的 sha256_tree 一致：updater-tree-v1\n + 每个相对路径\0摘要\n。
# 用例里的 payload 保持扁平结构，避免依赖 std::filesystem::path 的比较规则，
# 也避免在 Windows 上误用系统自带的 find.exe。
tree_sha256() {
  local dir="$1" tmp path rel digest
  tmp="$(mktemp "${TMPDIR:-/tmp}/relayup-tree.XXXXXX")"
  printf 'updater-tree-v1\n' > "$tmp"
  LC_ALL=C
  for path in "$dir"/*; do
    [ -f "$path" ] || continue
    rel="${path##*/}"
    digest="$(sha256_of "$path")"
    printf '%s\0%s\n' "$rel" "$digest" >> "$tmp"
  done
  sha256_of "$tmp"
  rm -f "$tmp"
}

journal_state_is() {
  local case_dir="$1" state="$2" journal
  for journal in "$case_dir"/.relayup-demo-*/journal/journal.json; do
    [ -f "$journal" ] || continue
    grep -q "\"state\": \"$state\"" "$journal" && return 0
  done
  return 1
}

wait_for_state() {
  local case_dir="$1" state="$2" deadline
  deadline=$(( $(date +%s) + TIMEOUT ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    journal_state_is "$case_dir" "$state" && return 0
    sleep 0.2
  done
  return 1
}

prepare_case() {
  local case_dir="$1"
  rm -rf "$case_dir"
  mkdir -p "$case_dir/feed/payload" "$case_dir/install" "$case_dir/work"
  cp "$(bin relayup_fake_worker)" "$case_dir/install/MyApp$SUFFIX"
  printf 'old\n' > "$case_dir/install/old.txt"
  cp "$(bin relayup_fake_worker)" "$case_dir/feed/payload/MyApp$SUFFIX"
  printf 'new\n' > "$case_dir/feed/payload/new.txt"
}

sign_manifest() {
  local case_dir="$1" digest
  digest="$(tree_sha256 "$case_dir/feed/payload")"
  cat > "$case_dir/feed/manifest.json" <<JSON
{
  "version": "2.0.0",
  "build": 2,
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "$digest"
  }
}
JSON
  "$(bin relayup_sign)" sign --key "$ROOT/signing-key.secret" \
    --input "$case_dir/feed/manifest.json" --output "$case_dir/feed/manifest.sig" \
    >> "$ROOT/logs/sign.log" 2>&1
  "$(bin relayup_sign)" verify --public-key "$PUBLIC_KEY" \
    --input "$case_dir/feed/manifest.json" --signature "$case_dir/feed/manifest.sig" \
    >> "$ROOT/logs/sign.log" 2>&1
}

run_demo() {
  local case_dir="$1"; shift
  "$(bin relayup_demo)" \
    --source "$case_dir/feed" \
    --install "$case_dir/install" \
    --work "$case_dir/work" \
    --updater "$(bin relayup_app)" \
    --relaunch "MyApp$SUFFIX" \
    --current-version 1.0.0 \
    --current-build 1 \
    --public-key "$PUBLIC_KEY" "$@"
}

KEYGEN_OUTPUT="$("$(bin relayup_sign)" keygen --out "$ROOT/signing-key")"
PUBLIC_KEY="$(printf '%s\n' "$KEYGEN_OUTPUT" | sed -n 's/^public_key=//p' | head -n 1)"
[ -n "$PUBLIC_KEY" ] || fail "relayup_sign keygen 未输出公钥"

# 1) 正常更新：提交后安装目录为新 payload，旧文件消失，journal 处于 committed。
COMMIT_DIR="$ROOT/commit"
prepare_case "$COMMIT_DIR"
sign_manifest "$COMMIT_DIR"
RELAYUP_FAKE_MODE=ready run_demo "$COMMIT_DIR" --apply > "$ROOT/logs/commit.log" 2>&1 ||
  fail "commit 用例交接失败"
wait_for_state "$COMMIT_DIR" "committed" || fail "commit 用例未在 ${TIMEOUT}s 内提交"
[ -f "$COMMIT_DIR/install/new.txt" ] || fail "commit 用例缺少新版本文件"
[ ! -f "$COMMIT_DIR/install/old.txt" ] || fail "commit 用例残留旧版本文件"
printf 'E2E commit: ok\n'

# 2) 新进程健康失败：回滚到旧版本，旧文件恢复且新文件不残留。
ROLLBACK_DIR="$ROOT/rollback"
prepare_case "$ROLLBACK_DIR"
sign_manifest "$ROLLBACK_DIR"
RELAYUP_FAKE_MODE=early-exit run_demo "$ROLLBACK_DIR" --apply > "$ROOT/logs/rollback.log" 2>&1 ||
  fail "rollback 用例交接失败"
wait_for_state "$ROLLBACK_DIR" "rolled_back" || fail "rollback 用例未在 ${TIMEOUT}s 内回滚"
[ -f "$ROLLBACK_DIR/install/old.txt" ] || fail "rollback 用例旧版本未恢复"
[ ! -f "$ROLLBACK_DIR/install/new.txt" ] || fail "rollback 用例新版本残留"
printf 'E2E rollback: ok\n'

# 3) 清单签名后被篡改：检查阶段必须拒绝，不产生任何暂存。
TAMPER_DIR="$ROOT/tamper"
prepare_case "$TAMPER_DIR"
sign_manifest "$TAMPER_DIR"
printf ' ' >> "$TAMPER_DIR/feed/manifest.json"
if run_demo "$TAMPER_DIR" > "$ROOT/logs/tamper.log" 2>&1; then
  fail "篡改后的清单未被拒绝"
fi
if grep -q '"committed"' "$TAMPER_DIR"/.relayup-demo-*/journal/journal.json 2>/dev/null; then
  fail "篡改清单产生了事务提交"
fi
printf 'E2E tamper: rejected\n'

printf 'RELAYUP_E2E_OK\n'
