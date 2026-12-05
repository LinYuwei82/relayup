#!/usr/bin/env bash
# 更新器自更新：旧 worker → 新 worker 的 ack 交接真实进程演练（issue #10）。
#
# 覆盖 handoff 协议在真实进程链上的以下形态（含崩溃注入、映像占用与反向锚）：
#   1) handoff          旧 worker 检出更新的 updater → 暂存 → 拉起新映像 → 新侧回 ack
#                       → 旧侧自行让位 → 新侧完成事务提交
#   2) old-killed       暂存换成永不回 ack 的静默映像 → 旧侧停在 10s 等待窗口
#                       → 窗口内硬杀旧 worker → 无人执行事务 → boot --recover-pending 接管提交
#   3) no-ack           暂存映像不可执行 → 新侧永远回不了 ack → 旧侧超时降级自办
#   3b) no-ack-silent   暂存换成本不认识 --ack 的合法映像：进程起得来、永不回 ack，
#                       两侧都必须走满超时（跨平台一致的 abort 分支）
#   4) handoff-rollback 交接后新侧健康握手挂起 → rollback_pending
#                       → relayup_boot --recover-pending 认出交接后的事务并回滚
#   4b) locked-image    暂存位置上的映像正在运行（issue #10 判据 3）：Windows 的
#                       copy_file(overwrite_existing) 必然 sharing violation → 自更新降级、
#                       应用事务照常提交；POSIX 两侧结论不同，只断言"不留截断映像"这条不变量
#   5) negative         --updater-build 与清单 build 相等 → 不暂存、不 ack、不拉起新映像
#                       （证明 1–4 的 ack/暂存产物确实来自交接路径，而非普通更新顺带留下）
#
# 已知不可断言的面：handoff 在 work/relayup.log 里不留任何行（append_log 只有 [boot] 前缀那几条），
# 所以归属证据是「ack 文件 + 暂存映像 + 旧 pid 的死法」，不是日志文本。
#
# 注入窗口的形状：SelfUpdater::handoff 用 10s 超时 + 50ms 轮询（src/self_update.cpp:253），
# 旧侧一旦看见 ack 就 return 0 让位，所以「ack 之后旧侧仍活着」的可观测区间 ≤50ms；剧本每 tick
# 都要 spawn（Windows 的 tasklist、find 计数）能吃掉同等量级，击杀竞速在共享 runner 上必输。
# 因此本剧本不在 ack 之后注入：ack 后的接管由用例 1（旧侧自行让位）覆盖，用例 2 借静默映像
# 把窗口撑到 10s，在确定成立的区间内硬杀旧侧。
#
# 输入全部来自环境变量，脚本不含凭据：
#   RELAYUP_BIN_DIR      构建产物目录（必填，含 relayup_demo/relayup_app/relayup_boot/
#                        relayup_sign/relayup_fake_worker）
#   RELAYUP_E2E_ROOT     工作根目录（默认临时目录）
#   RELAYUP_E2E_KEEP     设为 1 时保留工作目录
#   RELAYUP_E2E_TIMEOUT  单步等待秒数（默认 60，用例 4 含 30s 健康超时）
set -euo pipefail

: "${RELAYUP_BIN_DIR:?请设置 RELAYUP_BIN_DIR 指向构建产物目录}"
KEEP="${RELAYUP_E2E_KEEP:-0}"
TIMEOUT="${RELAYUP_E2E_TIMEOUT:-60}"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) SUFFIX=".exe"; PLATFORM="windows" ;;
  *) SUFFIX=""; PLATFORM="posix" ;;
esac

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

to_native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

BIN_DIR="$(to_native_path "${RELAYUP_BIN_DIR%/}")"
if [ -n "${RELAYUP_E2E_ROOT:-}" ]; then
  ROOT="$RELAYUP_E2E_ROOT"
  mkdir -p "$ROOT"
else
  ROOT="$(mktemp -d "${TMPDIR:-/tmp}/relayup-selfupdate-e2e.XXXXXX")"
fi
ROOT="$(to_native_path "$ROOT")"
mkdir -p "$ROOT/logs"

ts() { date '+%H:%M:%S'; }
stage() { printf '[%s] stage: %s\n' "$(ts)" "$*"; }
fail() { printf 'SELF-UPDATE E2E FAILED: %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  stage "cleanup 开始（status=${status}）"
  if [ "$status" -ne 0 ]; then
    for log in "$ROOT"/logs/*; do
      [ -f "$log" ] || continue
      printf -- '--- %s ---\n' "$log"
      tail -n 40 "$log"
    done
    for case_dir in "$ROOT"/*/; do
      [ -d "${case_dir}work" ] || continue
      if [ -f "${case_dir}work/relayup.log" ]; then
        printf -- '--- updater log: %s ---\n' "${case_dir}work/relayup.log"
        tail -n 20 "${case_dir}work/relayup.log"
      fi
    done
  fi
  if [ "$KEEP" != "1" ]; then
    # 用例 4b 会在失败路径上留下挂起的暂存映像，Windows 下它会钉住整个目录树。
    if [ "$PLATFORM" = "windows" ]; then
      taskkill //F //IM "relayup-2$SUFFIX" >/dev/null 2>&1 || true
    else
      pkill -x relayup-2 2>/dev/null || true
    fi
    rm -rf "$ROOT" 2>/dev/null || true
  fi
  return "$status"
}
trap cleanup EXIT

bin() { printf '%s/%s%s' "$BIN_DIR" "$1" "$SUFFIX"; }
for tool in relayup_demo relayup_app relayup_boot relayup_sign relayup_fake_worker; do
  [ -x "$(bin "$tool")" ] || fail "缺少构建产物：$(bin "$tool")"
done

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 与 src/sha256.cpp 的 sha256_tree 一致（应用 payload 是目录树）。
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

# 更新器产物是单文件：SelfUpdater::stage 用 sha256_file 逐字节比对，不是树摘要。
latest_journal() {
  local case_dir="$1" journal
  journal="$(find "$case_dir" -path '*/.relayup-demo-*/journal/journal.json' 2>/dev/null | head -1 || true)"
  [ -n "$journal" ] && { printf '%s\n' "$journal"; return 0; }
  return 1
}

journal_state_is() {
  local case_dir="$1" state="$2" journal
  while IFS= read -r journal; do
    [ -f "$journal" ] || continue
    grep -q "\"state\": \"$state\"" "$journal" && return 0
  done < <(find "$case_dir" -path '*/.relayup-demo-*/journal/journal.json' 2>/dev/null)
  return 1
}

dump_case_state() {
  local case_dir="$1" journal
  stage "dump: case=$(basename "$case_dir")"
  if journal="$(latest_journal "$case_dir")"; then
    printf -- '--- journal: %s ---\n' "$journal"
    grep -E '"state"|"child_pid"|"schema"' "$journal" | head -4
  else
    printf -- '--- journal: 尚未创建 ---\n'
  fi
  stage "case=$(basename "$case_dir") ack=$(count_marker "$case_dir" ack) abort=$(count_marker "$case_dir" abort) staged=$(staged_dir "$case_dir")"
  if [ "$PLATFORM" = "windows" ]; then
    tasklist //FI "IMAGENAME eq relayup_app$SUFFIX" //NH 2>/dev/null | head -5 || true
    tasklist //FI "IMAGENAME eq relayup-2$SUFFIX" //NH 2>/dev/null | head -5 || true
  else
    ps -ax -o pid=,comm= 2>/dev/null | grep -E "relayup_app|relayup-2" | grep -v grep | head -5 || true
  fi
}

wait_for_state() {
  local case_dir="$1" state="$2" started now elapsed
  started=$(date +%s)
  stage "wait: $(basename "$case_dir") -> $state (timeout ${TIMEOUT}s)"
  while :; do
    journal_state_is "$case_dir" "$state" && return 0
    now=$(date +%s); elapsed=$(( now - started ))
    if [ "$elapsed" -ge "$TIMEOUT" ]; then
      stage "wait: $(basename "$case_dir") 超时 ${elapsed}s，未到达 $state"
      dump_case_state "$case_dir"
      return 1
    fi
    sleep 0.2
  done
}

wait_for_any_state() {
  local case_dir="$1"; shift
  local started now elapsed state
  started=$(date +%s)
  stage "wait: $(basename "$case_dir") -> [$*] (timeout ${TIMEOUT}s)"
  while :; do
    for state in "$@"; do
      journal_state_is "$case_dir" "$state" && return 0
    done
    now=$(date +%s); elapsed=$(( now - started ))
    if [ "$elapsed" -ge "$TIMEOUT" ]; then
      stage "wait: $(basename "$case_dir") 超时 ${elapsed}s，未到达: $*"
      dump_case_state "$case_dir"
      return 1
    fi
    sleep 0.2
  done
}

# handoff 的握手文件都落在 work_root：self-update-<parent_pid>-<steady_clock>.{ack,abort}
count_marker() {
  local case_dir="$1" kind="$2" n
  n="$(find "$case_dir/work" -maxdepth 1 -name "self-update-*.${kind}" 2>/dev/null | wc -l | tr -d ' ')"
  printf '%s' "${n:-0}"
}

wait_for_ack() {
  local case_dir="$1" started now elapsed
  started=$(date +%s)
  while :; do
    [ "$(count_marker "$case_dir" ack)" != "0" ] && return 0
    now=$(date +%s); elapsed=$(( now - started ))
    [ "$elapsed" -ge "$TIMEOUT" ] && return 1
    sleep 0.02
  done
}

staged_dir() { printf '%s' "$1/work/relayup-2"; }
staged_exe() { printf '%s/relayup-2%s' "$(staged_dir "$1")" "$SUFFIX"; }

assert_committed_content() {
  local case_dir="$1" label="$2"
  [ -f "$case_dir/install/new.txt" ] || fail "$label 新版本文件缺失（半新半旧）"
  [ ! -f "$case_dir/install/old.txt" ] || fail "$label 旧版本文件残留（半新半旧）"
}

assert_rolled_back_content() {
  local case_dir="$1" label="$2"
  [ -f "$case_dir/install/old.txt" ] || fail "$label 旧版本未恢复"
  [ ! -f "$case_dir/install/new.txt" ] || fail "$label 新版本残留"
}

# 事务目录可能在安装根旁或同卷 work 下，按既有剧本的递归查找处理。
recover_pending() {
  local case_dir="$1" journal pid recovered log
  journal="$(latest_journal "$case_dir")" || fail "$(basename "$case_dir") 用例缺少 journal"
  pid="$(sed -n 's/^[[:space:]]*"child_pid":[[:space:]]*\([0-9][0-9]*\),*$/\1/p' "$journal" | head -1)"
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then
    kill_process "$pid" || true
    for _ in $(seq 1 50); do
      process_alive "$pid" && sleep 0.1 || break
    done
  fi
  log="$ROOT/logs/$(basename "$case_dir")-recover.log"
  recovered=0
  for _ in $(seq 1 10); do
    # --work 必传：省略时 boot 只扫安装根父目录，会扫到 0 个 pending 并静默返回成功。
    if "$(bin relayup_boot)" --recover-pending \
        --product demo --install-root "$case_dir/install" --work "$case_dir/work" \
        --relaunch-exe "MyApp$SUFFIX" --public-key "$PUBLIC_KEY" > "$log" 2>&1; then
      recovered=1
      break
    fi
    sleep 0.5
  done
  [ "$recovered" = "1" ] || fail "$(basename "$case_dir") 用例 recover-pending 失败"
  grep -q "recover: 扫描根" "$log" ||
    fail "$(basename "$case_dir") 用例 recover 未在扫描根发现事务（检查 --work 与事务放置是否一致）"
}

# 交接前的 journal 落在 work/journal-<hash>.json（事务目录尚未建立），--recover-pending 的
# 扫描根只认事务目录，因此这一段必须走 boot 的按 journal 收尾分支 --recover。
work_journal() { find "$1/work" -maxdepth 1 -name 'journal-*.json' 2>/dev/null | head -1; }

staged_payload() { find "$1/work" -maxdepth 2 -type d -name payload 2>/dev/null | head -1; }

work_journal_state() {
  local journal
  journal="$(work_journal "$1")"
  [ -n "$journal" ] || return 0
  sed -n 's/.*"state": "\([^"]*\)".*/\1/p' "$journal" | head -1
}

recover_journal() {
  local case_dir="$1" journal log payload recovered
  journal="$(work_journal "$case_dir")"
  [ -n "$journal" ] || fail "$(basename "$case_dir") 用例找不到交接 journal"
  # prepared 态还没物化，载荷路径属于宿主可信策略：journal 不自带，必须由 --payload 给出。
  payload="$(staged_payload "$case_dir")"
  [ -n "$payload" ] || fail "$(basename "$case_dir") 用例找不到暂存载荷（--recover 需要可信策略载荷路径）"
  log="$ROOT/logs/$(basename "$case_dir")-recover.log"
  recovered=0
  for _ in $(seq 1 10); do
    if "$(bin relayup_boot)" --apply "$journal" --recover --payload "$payload" \
        --product demo --install-root "$case_dir/install" \
        --relaunch-exe "MyApp$SUFFIX" --public-key "$PUBLIC_KEY" > "$log" 2>&1; then
      recovered=1
      break
    fi
    sleep 0.5
  done
  [ "$recovered" = "1" ] || fail "$(basename "$case_dir") 用例 boot --recover 收尾失败"
}

# 暂存位置上的映像名（relayup-2）在每个用例目录里同名，按进程名清会跨目录命中——
# 本剧本的用例串行、且只有本用例把该映像跑起来，所以按名回收是安全的。
staged_running() {
  if [ "$PLATFORM" = "windows" ]; then
    tasklist //FI "IMAGENAME eq relayup-2$SUFFIX" //NH 2>/dev/null | grep -q "relayup-2"
  else
    pgrep -x relayup-2 >/dev/null 2>&1
  fi
}

kill_staged_updater() {
  if [ "$PLATFORM" = "windows" ]; then
    taskkill //F //IM "relayup-2$SUFFIX" >/dev/null 2>&1 || true
  else
    pkill -x relayup-2 2>/dev/null || true
  fi
  for _ in $(seq 1 50); do
    staged_running || return 0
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

sign_feed_manifest() {
  local case_dir="$1" digest
  digest="$(tree_sha256 "$case_dir/feed/payload")"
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

# 更新器清单：kind=good 用 relayup_app 自身的副本（同字节、新版本串）；
# kind=silent 用 fake_worker——合法可执行但不认识 --ack，起得来也永不回 ack；
# kind=garbage 用一段合法摘要但不可执行的字节——stage 只验摘要，落地后永远起不来。
sign_updater_manifest() {
  local case_dir="$1" kind="$2" digest size
  local artifact="$case_dir/feed/relayup-artifact"
  case "$kind" in
    good) cp "$(bin relayup_app)" "$artifact" ;;
    silent) cp "$(bin relayup_fake_worker)" "$artifact" ;;
    *) printf 'this-is-not-an-executable-image\n' > "$artifact" ;;
  esac
  digest="$(sha256_of "$artifact")"
  size="$(wc -c < "$artifact" | tr -d ' ')"
  cat > "$case_dir/feed/updater.payload.json" <<JSON
{
  "version": "2.0.0",
  "build": 2,
  "artifact": {
    "url": "relayup-artifact",
    "size": $size,
    "sha256": "$digest"
  }
}
JSON
  "$(bin relayup_sign)" seal --key "$ROOT/signing-key.secret" \
    --input "$case_dir/feed/updater.payload.json" \
    --output "$case_dir/feed/updater.json" \
    >> "$ROOT/logs/sign.log" 2>&1
  printf '%s' "$digest"
}

run_demo_self_update() {
  local case_dir="$1" current_updater_build="$2" log="$3"; shift 3
  "$(bin relayup_demo)" \
    --source "$case_dir/feed" \
    --install "$case_dir/install" \
    --work "$case_dir/work" \
    --updater "$(bin relayup_app)" \
    --relaunch "MyApp$SUFFIX" \
    --current-version 1.0.0 \
    --current-build 1 \
    --public-key "$PUBLIC_KEY" \
    --updater-manifest "$case_dir/feed/updater.json" \
    --updater-version 1.0.0 \
    --updater-build "$current_updater_build" \
    "$@" > "$log" 2>&1
}

updater_pid_from_log() {
  sed -n 's/^updater launched pid=\([0-9][0-9]*\).*/\1/p' "$1" | head -1
}

KEYGEN_OUTPUT="$("$(bin relayup_sign)" keygen --out "$ROOT/signing-key")"
PUBLIC_KEY="$(printf '%s\n' "$KEYGEN_OUTPUT" | sed -n 's/^public_key=//p' | head -n 1)"
[ -n "$PUBLIC_KEY" ] || fail "relayup_sign keygen 未输出公钥"

# 1) 正向交接：旧 worker 暂存新映像 → 新映像回 ack → 旧侧自行让位 → 新侧提交。
HANDOFF_DIR="$ROOT/handoff"
stage "case=handoff 进入"
prepare_case "$HANDOFF_DIR"
sign_feed_manifest "$HANDOFF_DIR"
ARTIFACT_SHA="$(sign_updater_manifest "$HANDOFF_DIR" good)"
run_demo_self_update "$HANDOFF_DIR" 1 "$ROOT/logs/handoff.log" --apply ||
  fail "handoff 用例交接失败"
wait_for_ack "$HANDOFF_DIR" || fail "handoff 用例新侧未回 ack（交接窗口未走到）"
[ "$(count_marker "$HANDOFF_DIR" abort)" = "0" ] || fail "handoff 用例同时出现 abort，交接判定不自洽"
[ -f "$(staged_exe "$HANDOFF_DIR")" ] || fail "handoff 用例缺少暂存映像 $(staged_exe "$HANDOFF_DIR")"
[ "$(sha256_of "$(staged_exe "$HANDOFF_DIR")")" = "$ARTIFACT_SHA" ] ||
  fail "handoff 用例暂存映像与清单摘要不一致"
OLD_PID="$(updater_pid_from_log "$ROOT/logs/handoff.log")"
[ -n "$OLD_PID" ] || fail "handoff 用例没解析到旧 worker pid，无法判定让位"
for _ in $(seq 1 200); do
  process_alive "$OLD_PID" || break
  sleep 0.05
done
process_alive "$OLD_PID" && fail "handoff 用例旧 worker(pid=$OLD_PID) ack 后未让位"
stage "case=handoff 旧 worker 已让位"
wait_for_state "$HANDOFF_DIR" "committed" || fail "handoff 用例未在 ${TIMEOUT}s 内提交"
assert_committed_content "$HANDOFF_DIR" "handoff"
printf 'E2E self-update handoff ack: ok\n'

# 2) 交接窗口内硬杀旧 worker：把暂存的新映像换成"合法但永不回 ack"的静默字节，旧侧只能停在
#    10s ack 轮询里——注入窗口从一次 50ms 竞速变成秒级确定区间。旧侧死在超时之前 ⇒ abort 永不
#    产生、无人执行事务，journal 必须停在 prepared 且安装根仍是完整旧版本，再由
#    relayup_boot --apply <journal> --recover 按 journal 接管完成提交。
#    与用例 3b 的唯一变量＝旧侧在超时前死掉（3b 让它活到写 abort 并自办）。
KILLED_DIR="$ROOT/old-killed"
stage "case=old-killed 进入"
prepare_case "$KILLED_DIR"
sign_feed_manifest "$KILLED_DIR"
sign_updater_manifest "$KILLED_DIR" silent >/dev/null
run_demo_self_update "$KILLED_DIR" 1 "$ROOT/logs/old-killed.log" --apply ||
  fail "old-killed 用例应用侧未交接"
OLD_PID="$(updater_pid_from_log "$ROOT/logs/old-killed.log")"
[ -n "$OLD_PID" ] || fail "old-killed 用例没解析到旧 worker pid"
sleep 1
# 暂存发生在旧 worker 里（应用侧只负责拉起它），所以要等一拍再断言窗口已建立。
[ -f "$(staged_exe "$KILLED_DIR")" ] || fail "old-killed 用例缺少暂存的静默映像（窗口未建立）"
# 静默映像不可能回 ack，此时旧侧还活着＝窗口成立；若它已退出＝没有 ack 也让位，是真缺陷，显式红。
process_alive "$OLD_PID" ||
  fail "old-killed 用例旧 worker 在无 ack 的等待窗口内自行退出（无 ack 让位＝注入窗口未建立）"
kill_process "$OLD_PID"
for _ in $(seq 1 100); do
  process_alive "$OLD_PID" || break
  sleep 0.05
done
process_alive "$OLD_PID" && fail "old-killed 用例旧 worker 未被杀死"
stage "case=old-killed killed_while_alive=1 pid=$OLD_PID"
# 标记只在注入落地、终态确认后读：旧侧死在超时前，abort 不该出现；静默映像也不该回 ack。
[ "$(count_marker "$KILLED_DIR" abort)" = "0" ] || fail "old-killed 用例旧侧已死却出现 abort"
[ "$(count_marker "$KILLED_DIR" ack)" = "0" ] || fail "old-killed 用例静默映像回了 ack，窗口前提不成立"
state="$(work_journal_state "$KILLED_DIR")"
[ -n "$state" ] || fail "old-killed 用例注入后读不到交接 journal（非终态断言会退化成空断言）"
case "$state" in
  committed|rolled_back) fail "old-killed 用例无人执行事务却已终态（state=$state）" ;;
esac
# 交接窗口内没有任何落盘动作，崩溃点的安装根必须仍是完整旧版本，不得半新半旧。
[ -f "$KILLED_DIR/install/old.txt" ] || fail "old-killed 用例注入后旧版本文件丢失"
[ ! -f "$KILLED_DIR/install/new.txt" ] || fail "old-killed 用例注入后出现新版本残留（半新半旧）"
stage "case=old-killed 注入后 journal 停在非终态 state=$state 事务目录=$(find "$KILLED_DIR" -path '*/.relayup-demo-*/journal/journal.json' 2>/dev/null | wc -l | tr -d ' ')"
recover_journal "$KILLED_DIR"
for _ in $(seq 1 50); do
  [ "$(work_journal_state "$KILLED_DIR")" = "committed" ] && break
  sleep 0.2
done
state="$(work_journal_state "$KILLED_DIR")"
[ "$state" = "committed" ] || fail "old-killed 用例 boot --recover 未接管提交（state=$state）"
assert_committed_content "$KILLED_DIR" "old-killed"
printf 'E2E self-update old-side crash -> boot recover: ok\n'

# 3) 新侧永远回不了 ack：暂存映像被换成合法摘要但不可执行的字节。
#    POSIX 的 fork 总是成功、子进程 exec 才 ENOEXEC，所以旧侧走满 10s ack 超时再写 abort；
#    Windows 的 CreateProcessW 在父进程就失败，handoff 直接返回错误、不产生 abort。
#    两条都必须降级为"旧 worker 自办"，不得留下半新半旧或悬挂事务。
NOACK_DIR="$ROOT/no-ack"
stage "case=no-ack 进入"
prepare_case "$NOACK_DIR"
sign_feed_manifest "$NOACK_DIR"
sign_updater_manifest "$NOACK_DIR" garbage >/dev/null
run_demo_self_update "$NOACK_DIR" 1 "$ROOT/logs/no-ack.log" --apply ||
  fail "no-ack 用例交接失败"
# 标记只能在事务终态后读：abort 是旧侧等满超时才写的，提前数会数到 0。
wait_for_state "$NOACK_DIR" "committed" || fail "no-ack 用例旧侧未降级自办"
[ "$(count_marker "$NOACK_DIR" ack)" = "0" ] || fail "no-ack 用例不可执行映像竟然回了 ack"
if [ "$PLATFORM" = "posix" ]; then
  [ "$(count_marker "$NOACK_DIR" abort)" != "0" ] ||
    fail "no-ack 用例（posix）未写 abort＝旧侧没走满 ack 超时"
fi
stage "case=no-ack abort=$(count_marker "$NOACK_DIR" abort)"
assert_committed_content "$NOACK_DIR" "no-ack"
[ -f "$(staged_exe "$NOACK_DIR")" ] || fail "no-ack 用例暂存映像缺失（stage 只验摘要，应在其后失败）"
printf 'E2E self-update no-ack -> old-side fallback: ok\n'

# 3b) 把"起不来"换成"起得来但不认识 --ack"：用 fake_worker 当更新器产物。
#     它在 --apply 分支里直接返回，永不回 ack，因此两侧都必须走满超时并写 abort——
#     这是唯一在 Windows 上也能钉死 abort 分支的形状。
SILENT_DIR="$ROOT/no-ack-silent"
stage "case=no-ack-silent 进入"
prepare_case "$SILENT_DIR"
sign_feed_manifest "$SILENT_DIR"
sign_updater_manifest "$SILENT_DIR" silent >/dev/null
run_demo_self_update "$SILENT_DIR" 1 "$ROOT/logs/no-ack-silent.log" --apply ||
  fail "no-ack-silent 用例交接失败"
wait_for_state "$SILENT_DIR" "committed" || fail "no-ack-silent 用例旧侧未降级自办"
[ "$(count_marker "$SILENT_DIR" ack)" = "0" ] || fail "no-ack-silent 用例竟然回了 ack"
[ "$(count_marker "$SILENT_DIR" abort)" != "0" ] || fail "no-ack-silent 用例未写 abort＝没走满 ack 超时"
stage "case=no-ack-silent abort=$(count_marker "$SILENT_DIR" abort)"
[ -f "$(staged_exe "$SILENT_DIR")" ] || fail "no-ack-silent 用例暂存映像缺失"
assert_committed_content "$SILENT_DIR" "no-ack-silent"
printf 'E2E self-update silent updater -> ack timeout -> abort: ok\n'

# 4) 交接后的事务停在 rollback_pending：boot 必须认出由"新 updater"落下的事务并收尾。
RECOVER_DIR="$ROOT/handoff-rollback"
stage "case=handoff-rollback 进入"
prepare_case "$RECOVER_DIR"
sign_feed_manifest "$RECOVER_DIR"
sign_updater_manifest "$RECOVER_DIR" good >/dev/null
RELAYUP_FAKE_MODE=hang run_demo_self_update "$RECOVER_DIR" 1 "$ROOT/logs/handoff-rollback.log" --apply || true
wait_for_ack "$RECOVER_DIR" || fail "handoff-rollback 用例新侧未回 ack"
OLD_PID="$(updater_pid_from_log "$ROOT/logs/handoff-rollback.log")"
if [ -n "$OLD_PID" ] && process_alive "$OLD_PID"; then
  kill_process "$OLD_PID"
  stage "case=handoff-rollback killed_while_alive=1 pid=$OLD_PID"
else
  # 旧侧往往已自行让位：本用例的证据因此是"新 updater 落下的 pending 事务被 boot 认出"，
  # 不是"交接窗口崩溃"。窗口崩溃由用例 2 负责，两者不合并表述。
  stage "case=handoff-rollback old_side=self_yielded pid=${OLD_PID:-未解析}"
fi
wait_for_any_state "$RECOVER_DIR" "rolled_back" "rollback_pending" ||
  fail "handoff-rollback 用例未进入回滚"
if journal_state_is "$RECOVER_DIR" "rollback_pending"; then
  stage "case=handoff-rollback 停在 rollback_pending，走 recover-pending"
  recover_pending "$RECOVER_DIR"
  wait_for_state "$RECOVER_DIR" "rolled_back" || fail "handoff-rollback 用例恢复后未回滚"
fi
assert_rolled_back_content "$RECOVER_DIR" "handoff-rollback"
printf 'E2E self-update handoff -> rollback_pending -> recover: ok\n'

# 4b) 更新器映像自身被锁（issue #10 判据 3）：先把一份"跑起来就挂住"的映像放进暂存落点
#     work/relayup-<build>/relayup-<build> 并启动它，再触发同 build 的自更新检查。
#     Windows：运行中映像占住文件 ⇒ SelfUpdater::stage 的 copy_file(overwrite_existing) 必然
#     sharing violation，旧 worker 按设计降级为"跳过自更新、照常装应用"，映像字节保持不变。
#     POSIX：Linux 写运行中映像回 ETXTBSY、macOS 允许覆写，两侧结论本就不同，因此只断言不变量＝
#     字节要么完整是旧的、要么完整是新的（绝不截断半份），且应用事务必须走到终态提交。
LOCKED_DIR="$ROOT/locked-image"
stage "case=locked-image 进入"
prepare_case "$LOCKED_DIR"
sign_feed_manifest "$LOCKED_DIR"
NEW_UPDATER_SHA="$(sign_updater_manifest "$LOCKED_DIR" good)"
mkdir -p "$(staged_dir "$LOCKED_DIR")"
cp "$(bin relayup_fake_worker)" "$(staged_exe "$LOCKED_DIR")"
chmod +x "$(staged_exe "$LOCKED_DIR")" 2>/dev/null || true
LOCKED_SHA="$(sha256_of "$(staged_exe "$LOCKED_DIR")")"
RELAYUP_FAKE_MODE=hang "$(staged_exe "$LOCKED_DIR")" --apply >/dev/null 2>&1 &
for _ in $(seq 1 50); do
  staged_running && break
  sleep 0.2
done
staged_running || fail "locked-image 用例没能把暂存映像跑起来（占用前提未建立）"
stage "case=locked-image 占用中 image=relayup-2$SUFFIX"
run_demo_self_update "$LOCKED_DIR" 1 "$ROOT/logs/locked-image.log" --apply ||
  fail "locked-image 用例应用侧未交接"
wait_for_state "$LOCKED_DIR" "committed" || fail "locked-image 用例未提交（映像被占用把整次更新打挂）"
assert_committed_content "$LOCKED_DIR" "locked-image"
AFTER_SHA="$(sha256_of "$(staged_exe "$LOCKED_DIR")")"
if [ "$PLATFORM" = "windows" ]; then
  [ "$AFTER_SHA" = "$LOCKED_SHA" ] ||
    fail "locked-image 用例（windows）运行中的映像被覆写＝占用没被 stage 拒掉"
  [ "$(count_marker "$LOCKED_DIR" ack)" = "0" ] ||
    fail "locked-image 用例（windows）出现 ack＝stage 失败后仍走完了交接"
  [ "$(count_marker "$LOCKED_DIR" abort)" = "0" ] ||
    fail "locked-image 用例（windows）出现 abort＝映像占用退化成了 ack 超时分支"
  stage "case=locked-image 降级确认：映像字节未变、无 ack/abort、事务 committed"
else
  case "$AFTER_SHA" in
    "$LOCKED_SHA") stage "case=locked-image posix 结果＝stage 被拒（ETXTBSY），事务照常提交" ;;
    "$NEW_UPDATER_SHA") stage "case=locked-image posix 结果＝覆写成功（macOS 允许写运行中映像），事务照常提交" ;;
    *) fail "locked-image 用例暂存映像被写坏（既非旧字节也非新字节＝截断半份）" ;;
  esac
fi
kill_staged_updater || fail "locked-image 用例回收挂起映像失败（会把后续目录清理挡住）"
printf 'E2E self-update locked updater image -> degrade: ok\n'

# 5) 反向锚：清单 build 不大于当前 build 时不得发生任何交接动作。
NEGATIVE_DIR="$ROOT/negative"
stage "case=negative 进入"
prepare_case "$NEGATIVE_DIR"
sign_feed_manifest "$NEGATIVE_DIR"
sign_updater_manifest "$NEGATIVE_DIR" good >/dev/null
run_demo_self_update "$NEGATIVE_DIR" 2 "$ROOT/logs/negative.log" --apply ||
  fail "negative 用例交接失败"
wait_for_state "$NEGATIVE_DIR" "committed" || fail "negative 用例未在 ${TIMEOUT}s 内提交"
[ "$(count_marker "$NEGATIVE_DIR" ack)" = "0" ] || fail "negative 用例竟然产生 ack（用例 1–4b 的归属不成立）"
[ "$(count_marker "$NEGATIVE_DIR" abort)" = "0" ] || fail "negative 用例竟然产生 abort"
[ ! -e "$(staged_dir "$NEGATIVE_DIR")" ] || fail "negative 用例竟然暂存了更新器映像"
assert_committed_content "$NEGATIVE_DIR" "negative"
printf 'E2E self-update negative control: no handoff\n'

printf 'RELAYUP_SELFUPDATE_E2E_OK\n'
