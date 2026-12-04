#!/usr/bin/env bash
# relayup 真实进程端到端验证。
#
# 覆盖：Ed25519 签名清单 → demo 检查/下载/暂存 → 独立 updater 进程换入
#       → 新进程健康握手 → 提交；以及健康失败回滚、显式 failure 回滚、
#       健康超时回滚、清单篡改拒绝；Windows 另加事务落地权审计行复核（非 Windows 显式打印跳过）。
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
  MINGW*|MSYS*|CYGWIN*) SUFFIX=".exe"; PLATFORM="windows" ;;
  *) SUFFIX=""; PLATFORM="posix" ;;
esac

# Windows 原生进程不在 MSYS 进程表里，Git Bash 的 kill 无法结束它们（会静默失败），
# 必须用 taskkill；存活判断同理改用 tasklist。
process_alive() {
  local pid="$1"
  if [ "$PLATFORM" = "windows" ]; then
    tasklist //FI "PID eq $pid" //NH 2>/dev/null | grep -q "[[:space:]]$pid[[:space:]]"
  else
    kill -0 "$pid" 2>/dev/null
  fi
}

kill_process() {
  local pid="$1"
  if [ "$PLATFORM" = "windows" ]; then
    taskkill //F //T //PID "$pid" >/dev/null 2>&1 || true
  else
    kill -9 "$pid" 2>/dev/null || true
  fi
}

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

ts() { date '+%H:%M:%S'; }
stage() { printf '[%s] stage: %s\n' "$(ts)" "$*"; }

fail() { printf 'E2E FAILED: %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  stage "cleanup 开始（status=${status}）"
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
  # 事务目录可能在安装根旁（回退）或同卷 work 下，递归查找两种布局。
  while IFS= read -r journal; do
    [ -f "$journal" ] || continue
    grep -q "\"state\": \"$state\"" "$journal" && return 0
  done < <(find "$case_dir" -path '*/.relayup-demo-*/journal/journal.json' 2>/dev/null)
  return 1
}

latest_journal() {
  local case_dir="$1" journal
  journal="$(find "$case_dir" -path '*/.relayup-demo-*/journal/journal.json' 2>/dev/null | head -1 || true)"
  [ -n "$journal" ] && { printf '%s\n' "$journal"; return 0; }
  return 1
}

# 超时或失败时把「卡在哪一步」直接打出来：journal 状态、updater 自己的
# work/relayup.log、以及仍然存活的 updater 进程。
dump_case_state() {
  local case_dir="$1" journal log
  stage "dump: case=$(basename "$case_dir")"
  if journal="$(latest_journal "$case_dir")"; then
    printf -- '--- journal: %s ---\n' "$journal"
    grep -E '"state"|"child_pid"' "$journal" | head -3
  else
    printf -- '--- journal: 尚未创建 ---\n'
  fi
  if [ -f "$case_dir/work/relayup.log" ]; then
    printf -- '--- updater log: %s ---\n' "$case_dir/work/relayup.log"
    tail -n 20 "$case_dir/work/relayup.log"
  fi
  if [ "$PLATFORM" = "windows" ]; then
    tasklist //FI "IMAGENAME eq relayup_app$SUFFIX" //NH 2>/dev/null | head -5 || true
  else
    ps -ef | grep -F "relayup_app" | grep -v grep | head -5 || true
  fi
}

# 本地用户模式的落地权审计（docs/win-transaction-file-acl.md §5）：这一行只有一条可靠通道。
# updater 由 DETACHED_PROCESS 启动（src/process_win.cpp:402），stderr 无处可去，所以
# $ROOT/logs/*.log 里永远看不到它；唯一实读点是 report_transaction_acl 追加写的
# work_root/relayup.log。缺这行＝定型分支根本没被走到，按 §5「验收时缺这行等于该分支未被
# 验证」判失败而不是跳过。判据只锁"行在且未 failed=1"：安装根形状由 runner 环境决定
# （真机实测临时根 explicit=0、纯继承），users=/entries= 不作要求——那是服务模式剧本的契约。
assert_acl_audit() {
  local case_dir="$1" log
  if [ "$PLATFORM" != "windows" ]; then
    # 跳过必须可见：换用非 Git Bash 的执行器时 PLATFORM 会被判成 posix，静默 return 等于假绿。
    stage "acl-audit: skipped platform=$PLATFORM case=$(basename "$case_dir")"
    return 0
  fi
  log="$case_dir/work/relayup.log"
  [ -f "$log" ] || fail "$(basename "$case_dir") 用例缺少 $log（落地权审计无从复核）"
  grep -q "transaction acl staged:" "$log" ||
    fail "$(basename "$case_dir") 用例无 transaction acl staged 审计行（定型分支未被走到）"
  grep -q "transaction acl staged:.*failed=1" "$log" &&
    fail "$(basename "$case_dir") 用例落地权定型 fail closed（审计行含 failed=1）"
  stage "acl-audit: ok case=$(basename "$case_dir")"
}

wait_for_any_state() {
  local case_dir="$1"; shift
  local started now elapsed state
  started=$(date +%s)
  stage "wait: $(basename "$case_dir") -> [$*] (timeout ${TIMEOUT}s)"
  while :; do
    for state in "$@"; do
      if journal_state_is "$case_dir" "$state"; then
        stage "wait: $(basename "$case_dir") -> $state 达成，用时 $(( $(date +%s) - started ))s"
        return 0
      fi
    done
    now=$(date +%s)
    elapsed=$(( now - started ))
    if [ "$elapsed" -ge "$TIMEOUT" ]; then
      stage "wait: $(basename "$case_dir") 超时 ${elapsed}s，未到达: $*"
      dump_case_state "$case_dir"
      return 1
    fi
    sleep 0.2
  done
}

# 按文档契约收尾 rollback_pending：不强制结束业务进程，等测试子进程退出后
# 用 relayup_boot --recover-pending 完成回滚。
recover_pending() {
  local case_dir="$1" journal pid recovered
  journal="$(latest_journal "$case_dir")" || fail "$(basename "$case_dir") 用例缺少 journal"
  pid="$(sed -n 's/^[[:space:]]*"child_pid":[[:space:]]*\([0-9][0-9]*\),*$/\1/p' "$journal" | head -1)"
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then
    kill_process "$pid" || true
    for _ in $(seq 1 50); do
      process_alive "$pid" && sleep 0.1 || break
    done
  fi
  recovered=0
  for _ in $(seq 1 10); do
    # --work 必传：事务目录在同卷 work_root 优先放置，省略时 boot 只扫安装根父目录，
    # 会扫到 0 个 pending 并静默返回成功。
    if "$(bin relayup_boot)" --recover-pending \
        --product demo --install-root "$case_dir/install" --work "$case_dir/work" \
        --relaunch-exe "MyApp$SUFFIX" --public-key "$PUBLIC_KEY" > "$ROOT/logs/$(basename "$case_dir")-recover.log" 2>&1; then
      recovered=1
      break
    fi
    sleep 0.5
  done
  [ "$recovered" = "1" ] || fail "$(basename "$case_dir") 用例 recover-pending 失败"
  # 恢复必须给出"在扫描根发现事务"的小结：静默返回成功或只报"未发现事务"，
  # 都是扫描根与事务放置不一致的表征（本用例曾因缺 --work 扫到 0 个而空转 40s）。
  grep -q "recover: 扫描根" "$ROOT/logs/$(basename "$case_dir")-recover.log" ||
    fail "$(basename "$case_dir") 用例 recover 未在扫描根发现事务（检查 --work 与事务放置是否一致）"
  wait_for_state "$case_dir" "rolled_back" || fail "$(basename "$case_dir") 用例恢复后未回滚"
}

wait_for_state() {
  local case_dir="$1" state="$2" started now elapsed current
  started=$(date +%s)
  stage "wait: $(basename "$case_dir") -> $state (timeout ${TIMEOUT}s)"
  while :; do
    if journal_state_is "$case_dir" "$state"; then
      stage "wait: $(basename "$case_dir") -> $state 达成，用时 $(( $(date +%s) - started ))s"
      return 0
    fi
    now=$(date +%s)
    elapsed=$(( now - started ))
    if [ "$elapsed" -ge "$TIMEOUT" ]; then
      current="$(latest_journal "$case_dir" 2>/dev/null || true)"
      if [ -n "$current" ]; then
        stage "wait: 超时 ${elapsed}s，当前状态: $(grep -o '"state": "[^"]*"' "$current" | head -1)"
      else
        stage "wait: 超时 ${elapsed}s，journal 尚未创建"
      fi
      dump_case_state "$case_dir"
      return 1
    fi
    sleep 0.2
  done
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
  # v3：先写未签名的清单 payload，再用 relayup_sign seal 封成统一信封 manifest.json。
  # 信封内 signature 覆盖 payload 原始字节，不再需要 detached manifest.sig。
  cat > "$case_dir/feed/manifest.payload.json" <<JSON
{
  "version": "2.0.0",
  "build": 2,
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "$digest"
  }
}
JSON
  "$(bin relayup_sign)" seal --key "$ROOT/signing-key.secret" \
    --input "$case_dir/feed/manifest.payload.json" \
    --output "$case_dir/feed/manifest.json" \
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
stage "case=commit 进入"
prepare_case "$COMMIT_DIR"
sign_manifest "$COMMIT_DIR"
RELAYUP_FAKE_MODE=ready run_demo "$COMMIT_DIR" --apply > "$ROOT/logs/commit.log" 2>&1 ||
  fail "commit 用例交接失败"
stage "case=commit 已交接，等待 committed"
wait_for_state "$COMMIT_DIR" "committed" || fail "commit 用例未在 ${TIMEOUT}s 内提交"
[ -f "$COMMIT_DIR/install/new.txt" ] || fail "commit 用例缺少新版本文件"
[ ! -f "$COMMIT_DIR/install/old.txt" ] || fail "commit 用例残留旧版本文件"
assert_acl_audit "$COMMIT_DIR"
printf 'E2E commit: ok\n'

# 2) 新进程健康失败：回滚到旧版本，旧文件恢复且新文件不残留。
ROLLBACK_DIR="$ROOT/rollback"
stage "case=rollback 进入"
prepare_case "$ROLLBACK_DIR"
sign_manifest "$ROLLBACK_DIR"
RELAYUP_FAKE_MODE=early-exit run_demo "$ROLLBACK_DIR" --apply > "$ROOT/logs/rollback.log" 2>&1 ||
  fail "rollback 用例交接失败"
stage "case=rollback 已交接，等待 rolled_back"
wait_for_state "$ROLLBACK_DIR" "rolled_back" || fail "rollback 用例未在 ${TIMEOUT}s 内回滚"
[ -f "$ROLLBACK_DIR/install/old.txt" ] || fail "rollback 用例旧版本未恢复"
[ ! -f "$ROLLBACK_DIR/install/new.txt" ] || fail "rollback 用例新版本残留"
assert_acl_audit "$ROLLBACK_DIR"
printf 'E2E rollback: ok\n'

# 3) 新进程明确报告 failure：回滚到旧版本，不进入 committed。
FAILURE_DIR="$ROOT/failure"
stage "case=failure 进入"
prepare_case "$FAILURE_DIR"
sign_manifest "$FAILURE_DIR"
RELAYUP_FAKE_MODE=failure run_demo "$FAILURE_DIR" --apply > "$ROOT/logs/failure.log" 2>&1 || true
stage "case=failure 已交接，等待显式失败回滚"
# updater 只在 500ms 协作窗口内等子进程退出；窗口外按设计停在 rollback_pending。
# 两条路径都算通过，后者用 recover-pending 按文档契约收尾。
wait_for_any_state "$FAILURE_DIR" "rolled_back" "rollback_pending" ||
  fail "failure 用例未在 ${TIMEOUT}s 内进入回滚"
if journal_state_is "$FAILURE_DIR" "rollback_pending"; then
  stage "case=failure 停在 rollback_pending，走 recover-pending"
  recover_pending "$FAILURE_DIR"
fi
[ -f "$FAILURE_DIR/install/old.txt" ] || fail "failure 用例旧版本未恢复"
[ ! -f "$FAILURE_DIR/install/new.txt" ] || fail "failure 用例新版本残留"
assert_acl_audit "$FAILURE_DIR"
printf 'E2E explicit failure rollback: ok\n'

# 4) 新进程健康握手超时（默认 30s）：按设计不强制结束业务进程，先把事务保持在
#    rollback_pending；测试进程退出排队后，用 relayup_boot --recover-pending 完成回滚。
TIMEOUT_DIR="$ROOT/timeout"
prepare_case "$TIMEOUT_DIR"
sign_manifest "$TIMEOUT_DIR"
RELAYUP_FAKE_MODE=hang run_demo "$TIMEOUT_DIR" --apply > "$ROOT/logs/timeout.log" 2>&1 || true
wait_for_state "$TIMEOUT_DIR" "rollback_pending" || fail "timeout 用例未检测到 rollback_pending"
recover_pending "$TIMEOUT_DIR"
[ -f "$TIMEOUT_DIR/install/old.txt" ] || fail "timeout 用例旧版本未恢复"
[ ! -f "$TIMEOUT_DIR/install/new.txt" ] || fail "timeout 用例新版本残留"
assert_acl_audit "$TIMEOUT_DIR"
printf 'E2E health timeout -> rollback_pending -> recover: ok\n'

# 5) 清单封存后被篡改：改动信封内 payload，签名不再覆盖新字节，检查阶段必须拒绝。
TAMPER_DIR="$ROOT/tamper"
prepare_case "$TAMPER_DIR"
sign_manifest "$TAMPER_DIR"
# 把 payload_b64 开头（`{\n ` 的 base64 前缀 ewog）改一个字符：仍是规范 base64、
# 信封可正常解析，但解码出的清单字节与签名不一致，验签必然失败。
sed 's/ewog/ewoh/' \
  "$TAMPER_DIR/feed/manifest.json" > "$TAMPER_DIR/feed/manifest.tampered" ||
  fail "篡改脚本执行失败"
if ! cmp -s "$TAMPER_DIR/feed/manifest.json" "$TAMPER_DIR/feed/manifest.tampered"; then
  mv "$TAMPER_DIR/feed/manifest.tampered" "$TAMPER_DIR/feed/manifest.json"
else
  fail "篡改未生效（payload 前缀未命中）"
fi
if run_demo "$TAMPER_DIR" > "$ROOT/logs/tamper.log" 2>&1; then
  fail "篡改后的清单未被拒绝"
fi
tamper_committed=0
while IFS= read -r journal; do
  grep -q '"committed"' "$journal" && tamper_committed=1
done < <(find "$TAMPER_DIR" -path '*/.relayup-demo-*/journal/journal.json' 2>/dev/null)
if [ "$tamper_committed" -eq 1 ]; then
  fail "篡改清单产生了事务提交"
fi
printf 'E2E tamper: rejected\n'

printf 'RELAYUP_E2E_OK\n'
