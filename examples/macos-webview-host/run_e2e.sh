#!/usr/bin/env bash
# relayup macOS WKWebView 宿主端到端剧本（#9 判据 1 与判据 3）。
#
# 覆盖：
#   判据 1 双向桥 —— 页面 -> WKScriptMessageHandler(relayupInstaller)，
#            宿主 -> evaluateJavaScript(window.relayupInstaller.render)；
#            每次渲染后回读真实 DOM 文本，证明页面确实消费了宿主状态。
#   判据 1 取消 —— 样例 provider 在指定字节数处挂住（结构性挡门，不抢毫秒余量），
#            页面点「取消」→ 宿主 request_stop → 下载真的中断 → 页面进 deferred。
#   判据 1 进度回传与终态 —— downloading 多次渲染；available / ready-to-install /
#            installed / skipped / deferred / up-to-date / failed 各有 DOM 文本断言。
#   判据 3 生命周期 —— 页面销毁后事务继续推进并暂存成功；宿主在下载中被终止后安装根
#            未被触碰且 relayup_boot --recover-pending 报「未发现事务」；更新器在换入
#            途中被崩溃点打断后，relayup_boot --recover-pending 发现 pending 并收尾到终态。
#
# 不覆盖（结论必须保留）：Windows WebView2 面属另一载体与真机轮；键盘可访问性、
#   多语言文案不在本剧本断言集内。
#
# 输入环境变量：
#   RELAYUP_BIN_DIR     构建产物目录（必填，含 relayup_sign/relayup_app/relayup_boot/
#                       relayup_fake_worker）
#   RELAYUP_HOST_BIN    宿主样例可执行文件（默认 examples/macos-webview-host/bin/...）
#   RELAYUP_ASSETS      安装器页面目录（默认 <repo>/assets/installer）
#   RELAYUP_E2E_CASES   逗号分隔的用例过滤（默认全跑）
#   RELAYUP_E2E_ROOT    工作根目录（默认临时目录）
#   RELAYUP_E2E_KEEP    1 时保留工作目录
#   RELAYUP_E2E_TIMEOUT 单步等待秒数（默认 40）
#   RELAYUP_E2E_EVIDENCE_DIR  把桥证据日志与恢复日志复制到该目录（删树之前）
set -euo pipefail

: "${RELAYUP_BIN_DIR:?请设置 RELAYUP_BIN_DIR 指向构建产物目录}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
HOST_BIN="${RELAYUP_HOST_BIN:-$HERE/bin/relayup_host_macos}"
ASSETS="${RELAYUP_ASSETS:-$REPO_ROOT/assets/installer}"
TIMEOUT="${RELAYUP_E2E_TIMEOUT:-40}"
KEEP="${RELAYUP_E2E_KEEP:-0}"
CASES_FILTER="${RELAYUP_E2E_CASES:-}"
PRODUCT="webview-host-demo"

BIN_DIR="${RELAYUP_BIN_DIR%/}"
if [ -n "${RELAYUP_E2E_ROOT:-}" ]; then
  ROOT="$RELAYUP_E2E_ROOT"
  mkdir -p "$ROOT"
else
  ROOT="$(mktemp -d "${TMPDIR:-/tmp}/relayup-host-e2e.XXXXXX")"
fi
mkdir -p "$ROOT/logs"

ts() { date '+%H:%M:%S'; }
stage() { printf '[%s] %s\n' "$(ts)" "$*"; }
fail() { printf 'HOST E2E FAILED: %s\n' "$*" >&2; exit 1; }

dump_case() {
  local case_dir="$1"
  local log
  for log in "$case_dir"/bridge.jsonl "$case_dir"/host.log "$case_dir"/recover*.log; do
    [ -f "$log" ] || continue
    printf -- '--- %s ---\n' "$log"
    tail -n 40 "$log"
  done
  printf -- '--- install ---\n'
  ls -la "$case_dir/install" 2>&1 || true
}

cleanup() {
  local status=$?
  if [ -n "${RELAYUP_E2E_EVIDENCE_DIR:-}" ]; then
    mkdir -p "$RELAYUP_E2E_EVIDENCE_DIR"
    cp -R "$ROOT/." "$RELAYUP_E2E_EVIDENCE_DIR/" 2>/dev/null || true
    printf 'evidence copied to %s\n' "$RELAYUP_E2E_EVIDENCE_DIR" >&2
  fi
  if [ "$status" != "0" ]; then
    printf 'work root kept for triage: %s\n' "$ROOT" >&2
  elif [ "$KEEP" != "1" ]; then
    rm -rf "$ROOT" 2>/dev/null || true
  fi
  return "$status"
}
trap cleanup EXIT

for tool in relayup_sign relayup_app relayup_boot relayup_fake_worker; do
  [ -x "$BIN_DIR/$tool" ] || fail "缺少构建产物：$BIN_DIR/$tool"
done
[ -x "$HOST_BIN" ] || fail "缺少宿主样例：$HOST_BIN（先跑 examples/macos-webview-host/build.sh）"
[ -f "$ASSETS/index.html" ] || fail "缺少安装器页面：$ASSETS/index.html"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# 与 src/sha256.cpp 的 sha256_tree 一致：updater-tree-v1\n + 每个相对路径\0摘要\n。
tree_sha256() {
  local dir="$1" tmp path rel digest
  tmp="$(mktemp "${TMPDIR:-/tmp}/relayup-host-tree.XXXXXX")"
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

KEY_OUTPUT="$("$BIN_DIR/relayup_sign" keygen --out "$ROOT/signing-key")"
PUBLIC_KEY="$(printf '%s\n' "$KEY_OUTPUT" | sed -n 's/^public_key=//p' | head -n 1)"
[ -n "$PUBLIC_KEY" ] || fail "relayup_sign keygen 未输出公钥"

prepare_case() {
  local case_dir="$1"
  rm -rf "$case_dir"
  mkdir -p "$case_dir/feed/payload" "$case_dir/install" "$case_dir/work"
  cp "$BIN_DIR/relayup_fake_worker" "$case_dir/install/MyApp"
  printf 'old\n' > "$case_dir/install/old.txt"
  cp "$BIN_DIR/relayup_fake_worker" "$case_dir/feed/payload/MyApp"
  printf 'new\n' > "$case_dir/feed/payload/new.txt"
  # 2 MiB 填充：让样例 provider 的分块复制产生多个真实进度事件。
  head -c 2097152 /dev/zero > "$case_dir/feed/payload/filler.bin"
}

sign_feed() {
  # $1=case_dir $2=version $3=build $4=digest
  local case_dir="$1" version="$2" build="$3" digest="$4"
  cat > "$case_dir/feed/manifest.payload.json" <<JSON
{
  "version": "$version",
  "build": $build,
  "channel": "stable",
  "release_notes": "修复窗口在深色模式下对比度不足的问题。",
  "release_notes_url": "https://example.com/releases/$version",
  "artifact": {
    "url": "payload",
    "size": 0,
    "sha256": "$digest"
  }
}
JSON
  "$BIN_DIR/relayup_sign" seal --key "$ROOT/signing-key.secret" \
    --input "$case_dir/feed/manifest.payload.json" \
    --output "$case_dir/feed/manifest.json" \
    >> "$ROOT/logs/sign.log" 2>&1
}

journal_file() {
  find "$1" -path "*/.relayup-$PRODUCT-*/journal/journal.json" 2>/dev/null | head -1 || true
}

# 事务目录只在交接时创建（暂存落在 work/stage-<version>/payload），
# 所以下载中途退出/取消的轮次必须一个都没有。
transaction_dirs() {
  find "$1" -type d -name ".relayup-$PRODUCT-*" 2>/dev/null || true
}

# 事务目录由被交接的更新器异步建立，宿主退出时未必已落盘：先等它出现再取证。
wait_journal_file() {
  local case_dir="$1" started journal
  started=$(date +%s)
  while :; do
    journal="$(journal_file "$case_dir")"
    if [ -n "$journal" ]; then
      printf '%s\n' "$journal"
      return 0
    fi
    [ $(( $(date +%s) - started )) -ge "$TIMEOUT" ] && return 1
    sleep 0.2
  done
}

journal_state_is() {
  local journal
  journal="$(journal_file "$1")"
  [ -n "$journal" ] || return 1
  grep -q "\"state\": \"$2\"" "$journal"
}

wait_journal_state() {
  local case_dir="$1" state="$2" started now
  started=$(date +%s)
  while :; do
    if journal_state_is "$case_dir" "$state"; then
      stage "wait -> $state 达成，用时 $(( $(date +%s) - started ))s"
      return 0
    fi
    now=$(date +%s)
    if [ $(( now - started )) -ge "$TIMEOUT" ]; then
      stage "wait 超时 ${TIMEOUT}s，未到达 $state"
      return 1
    fi
    sleep 0.2
  done
}

wait_journal_any_state() {
  local case_dir="$1" started now state
  shift
  started=$(date +%s)
  while :; do
    for state in "$@"; do
      if journal_state_is "$case_dir" "$state"; then
        stage "wait -> $state 达成，用时 $(( $(date +%s) - started ))s"
        return 0
      fi
    done
    now=$(date +%s)
    if [ $(( now - started )) -ge "$TIMEOUT" ]; then
      stage "wait 超时 ${TIMEOUT}s，未到达任一期望终态"
      return 1
    fi
    sleep 0.2
  done
}

expect_log() {
  local case_dir="$1" pattern="$2" label="$3"
  grep -Eq "$pattern" "$case_dir/bridge.jsonl" || {
    printf '断言失败：%s（模式 %s 未在桥证据里命中）\n' "$label" "$pattern" >&2
    dump_case "$case_dir"
    return 1
  }
  stage "assert ok: $label"
}

expect_absent() {
  local case_dir="$1" pattern="$2" label="$3"
  if grep -Eq "$pattern" "$case_dir/bridge.jsonl"; then
    printf '反向断言失败：%s（模式 %s 不该出现）\n' "$label" "$pattern" >&2
    dump_case "$case_dir"
    return 1
  fi
  stage "assert ok: $label"
}

# 计数断言：先证取值通道非空，再判数量，避免"分支没走"被当成通过。
expect_count() {
  local case_dir="$1" pattern="$2" min="$3" label="$4" actual
  actual="$(grep -Ec "$pattern" "$case_dir/bridge.jsonl" 2>/dev/null || true)"
  actual="${actual:-0}"
  if [ "$actual" -lt "$min" ]; then
    printf '计数断言失败：%s 命中 %s，期望 >= %s\n' "$label" "$actual" "$min" >&2
    dump_case "$case_dir"
    return 1
  fi
  stage "assert ok: $label（命中 $actual）"
}

run_host() {
  # $1=case_dir $2=scenario $3..=额外 KEY=VALUE（导出给宿主，崩溃点靠继承落到更新器）
  local case_dir="$1" scenario="$2"
  shift 2
  : > "$case_dir/bridge.jsonl"
  local rc pair
  (
    cd "$case_dir"
    export RELAYUP_FEED="$case_dir/feed"
    export RELAYUP_INSTALL="$case_dir/install"
    export RELAYUP_WORK="$case_dir/work"
    export RELAYUP_UPDATER="$BIN_DIR/relayup_app"
    export RELAYUP_BOOTSTRAP="$BIN_DIR/relayup_boot"
    export RELAYUP_PUBLIC_KEY="$PUBLIC_KEY"
    export RELAYUP_INSTALLER_ASSETS="$ASSETS"
    export RELAYUP_BRIDGE_LOG="$case_dir/bridge.jsonl"
    export RELAYUP_HOST_SCENARIO="$scenario"
    export RELAYUP_HOST_TIMEOUT_MS="$(( TIMEOUT * 1000 ))"
    for pair in "$@"; do
      export "${pair?}"
    done
    "$HOST_BIN" > "$case_dir/host.log" 2>&1
  )
  rc=$?
  printf '%s\n' "$rc" > "$case_dir/host.exit"
  printf 'host-exit=%s scenario=%s log=%s\n' "$rc" "$scenario" "$case_dir/bridge.jsonl"
}

host_exit() { cat "$1/host.exit"; }

process_alive() { kill -0 "$1" 2>/dev/null; }

recover_pending() {
  # $1=case_dir $2=输出后缀 $3=期望在 boot 输出里命中的小结模式（可省略）
  local case_dir="$1" suffix="${2:-recover}" expect="${3:-}"
  local journal pid attempt log="$case_dir/$suffix.log"
  # --work 必传：事务目录优先放在同卷 work_root，省略时 boot 只扫安装根父目录，
  # 会扫到 0 个 pending 并静默返回成功。
  # 崩溃轮可能仍有子进程占着 apply.lock，boot 对此静默返回且不打印小结：
  # 先等有界等子进程退场，再按小结重试，空日志不能算恢复链被考验过。
  journal="$(journal_file "$case_dir")"
  if [ -n "$journal" ]; then
    pid="$(sed -n 's/^[[:space:]]*"child_pid":[[:space:]]*\([0-9][0-9]*\),*$/\1/p' "$journal" | head -1)"
    if [ -n "$pid" ] && [ "$pid" != "0" ]; then
      for _ in $(seq 1 50); do
        process_alive "$pid" || break
        sleep 0.1
      done
    fi
  fi
  attempt=0
  while [ "$attempt" -lt 10 ]; do
    attempt=$(( attempt + 1 ))
    "$BIN_DIR/relayup_boot" --recover-pending \
      --product "$PRODUCT" \
      --install-root "$case_dir/install" \
      --work "$case_dir/work" \
      --relaunch-exe MyApp \
      --public-key "$PUBLIC_KEY" \
      > "$log" 2>&1
    if [ -s "$log" ] && { [ -z "$expect" ] || grep -q "$expect" "$log"; }; then
      printf 'recover attempts=%s rc-seen=ok\n' "$attempt" > "$case_dir/$suffix.attempts"
      return 0
    fi
    sleep 0.5
  done
  printf 'recover attempts=%s rc-seen=exhausted\n' "$attempt" > "$case_dir/$suffix.attempts"
  return 1
}

case_selected() {
  [ -z "$CASES_FILTER" ] && return 0
  case ",$CASES_FILTER," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

bridge_common() {
  local case_dir="$1"
  expect_log "$case_dir" '"event":"page_to_host".*"action":"ready".*"protocol":1' "页面经桥发出 ready"
  expect_log "$case_dir" '"event":"host_to_page".*"js_ok":true' "宿主渲染脚本执行成功"
  expect_log "$case_dir" '"event":"dom_readback".*"dom":\{' "DOM 回读通道非空"
}

# ---------------------------------------------------------------- 判据 1
if case_selected full; then
  CASE_DIR="$ROOT/full"
  stage "case=full 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  set +e
  run_host "$CASE_DIR" "full"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"available".*"title":"发现新版本"' \
    "available 页标题经 DOM 落地"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"currentVersion":"当前 1.0.0 \(1\)","newVersion":"2.0.0","channel":"stable"' \
    "清单版本与渠道经 DOM 落地"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"notes":"修复窗口在深色模式下对比度不足的问题。"' \
    "清单更新说明经 DOM 落地"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"notesVisible":true,"notesUrl":"https://example.com/releases/2.0.0"' \
    "更新说明区块可见且详情页链接落在 dataset.url（页面把打开动作交给宿主）"
  expect_log "$CASE_DIR" '"event":"click_injected".*"result":"clicked:install"' "页面按钮真实触发 install"
  expect_count "$CASE_DIR" '"event":"dom_readback".*"page":"downloading"' 2 "downloading 多次渲染（进度回传）"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"percent":"[1-9][0-9]%"' "进度百分比落在页面上"
  expect_log "$CASE_DIR" '"event":"flow_staged","state":"Staged","page":"ready-to-install","error_code":""' \
    "下载完成且核心状态机进入 Staged"
  # 暂存树必须保留权限位：丢了 +x 的话换入后主程序 exec 失败，健康交接必红，
  # 而页面只会停在 installed 一瞬——这条把成因钉在暂存阶段。
  [ -x "$CASE_DIR/work/stage-2.0.0/payload/MyApp" ] ||
    fail "full 用例暂存结果丢失可执行位（provider 复制未搬运权限）"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"ready-to-install"' "ready-to-install 页落地"
  expect_log "$CASE_DIR" '"event":"click_injected".*"result":"clicked:apply"' "页面按钮真实触发 apply"
  expect_log "$CASE_DIR" '"event":"flow_journal","journal":"[^"]*journal-[0-9a-f]+\.json"' \
    "暂存 journal 文件路径来自核心（宿主按产品契约在 apply 后取走）"
  expect_log "$CASE_DIR" '"event":"flow_apply_render_barrier","installed_rendered":true' \
    "交接前页面已呈现 installed（渲染屏障成立）"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"installed".*"title":"正在安装"' \
    "installed 终态页落地"
  expect_log "$CASE_DIR" '"event":"flow_handed_off".*"updater_pid":[1-9]' "更新器已拉起（pid 非 0）"
  expect_absent "$CASE_DIR" '"event":"host_to_page_skipped"' "正常轮不存在被跳过的渲染"
  wait_journal_state "$CASE_DIR" "committed" || fail "full 用例未提交"
  [ -f "$CASE_DIR/install/new.txt" ] || fail "full 用例缺少新版本文件"
  [ ! -f "$CASE_DIR/install/old.txt" ] || fail "full 用例残留旧版本文件"
  # 已提交事务再走恢复链必须是幂等的：发现但跳过，不动安装根。
  set +e
  recover_pending "$CASE_DIR" "recover-committed" "已终态跳过 1"
  recover_rc=$?
  set -e
  [ "$recover_rc" = "0" ] || { dump_case "$CASE_DIR"; fail "full 用例提交后 recover-pending 非 0"; }
  grep -q "发现 1 个事务，继续 0，已终态跳过 1" "$CASE_DIR/recover-committed.log" ||
    { dump_case "$CASE_DIR"; fail "full 用例恢复链未把已终态事务判为跳过"; }
  [ -f "$CASE_DIR/install/new.txt" ] || fail "full 用例恢复链破坏了已提交安装根"
  printf 'HOST E2E full: ok\n'
fi

if case_selected cancel; then
  CASE_DIR="$ROOT/cancel"
  stage "case=cancel 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  set +e
  # 复制满 256 KiB 后挂住，只轮询 stop_token：下载"确实在途中"成为稳态。
  run_host "$CASE_DIR" "cancel" "RELAYUP_HOST_HOLD_AFTER_BYTES=65536" "RELAYUP_HOST_HOLD_MAX_MS=20000"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"provider_hold".*"moved":' "样例 provider 进入挂起（下载在途中）"
  expect_log "$CASE_DIR" '"event":"click_injected".*"result":"clicked:cancel"' "页面按钮真实触发 cancel"
  expect_log "$CASE_DIR" '"event":"page_to_host".*"action":"cancel"' "取消动作经桥到达宿主"
  expect_log "$CASE_DIR" '"event":"host_stop_requested"' "宿主按下 stop_token"
  expect_log "$CASE_DIR" '"event":"provider_hold_release".*"stop_requested":true' "在途下载确实被中断"
  expect_log "$CASE_DIR" '"event":"flow_dispatch".*"action":"cancel"' "取消动作在工作线程串行派发"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"deferred"' "取消后 deferred 终态页落地"
  expect_absent "$CASE_DIR" '"event":"flow_staged"' "取消轮不得产出暂存"
  [ -z "$(transaction_dirs "$CASE_DIR")" ] ||
    fail "cancel 用例留下了事务目录：$(transaction_dirs "$CASE_DIR")"
  [ -f "$CASE_DIR/install/old.txt" ] || fail "cancel 用例旧文件丢失"
  [ ! -f "$CASE_DIR/install/new.txt" ] || fail "cancel 用例残留半成品新版本文件"
  printf 'HOST E2E cancel: ok\n'
fi

if case_selected skip; then
  CASE_DIR="$ROOT/skip"
  stage "case=skip 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  set +e
  run_host "$CASE_DIR" "skip"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"click_injected".*"result":"clicked:skip"' "页面按钮真实触发 skip"
  expect_log "$CASE_DIR" '"event":"page_to_host".*"action":"skip"' "skip 动作经桥到达宿主"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"skipped".*"title":"已跳过此版本"' \
    "skipped 终态页标题落地"
  printf 'HOST E2E skip: ok\n'
fi

if case_selected later; then
  CASE_DIR="$ROOT/later"
  stage "case=later 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  set +e
  run_host "$CASE_DIR" "later"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"click_injected".*"result":"clicked:later"' "页面按钮真实触发 later"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"deferred".*"title":"稍后提醒"' \
    "deferred 终态页标题落地"
  printf 'HOST E2E later: ok\n'
fi

if case_selected uptodate; then
  CASE_DIR="$ROOT/uptodate"
  stage "case=uptodate 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  # build 与当前相同：check 判为无可用更新。
  sign_feed "$CASE_DIR" "1.0.0" 1 "$DIGEST"
  set +e
  run_host "$CASE_DIR" "uptodate"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"up-to-date".*"title":"已是最新版本"' \
    "up-to-date 终态页标题落地"
  expect_absent "$CASE_DIR" '"event":"click_injected"' "无更新轮不应出现按钮点击"
  printf 'HOST E2E uptodate: ok\n'
fi

if case_selected badhash; then
  CASE_DIR="$ROOT/badhash"
  stage "case=badhash 进入"
  prepare_case "$CASE_DIR"
  # 清单声明一个合法十六进制但错误的树哈希（只翻转末位十六进制位）：
  # 失败必须归因于暂存后的哈希比对，而不是"形状非法被清单校验挡掉"。
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  if [ "${DIGEST: -1}" = "0" ]; then
    WRONG="${DIGEST%?}1"
  else
    WRONG="${DIGEST%?}0"
  fi
  sign_feed "$CASE_DIR" "2.0.0" 2 "$WRONG"
  set +e
  run_host "$CASE_DIR" "badhash"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"click_injected".*"result":"clicked:install"' "失败轮同样经页面按钮发起安装"
  expect_log "$CASE_DIR" '"event":"flow_not_staged","state":"Failed","page":"failed","error_code":"[^"]' \
    "核心拒绝了哈希不符的产物并带回错误码"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"failed".*"title":"更新失败"' \
    "failed 终态页标题落地"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"failed".*"message":"[^"]' \
    "失败原因文案落到页面"
  expect_log "$CASE_DIR" '"event":"dom_readback".*"page":"failed".*"secondary":"关闭"' \
    "失败页给出关闭按钮（页面按状态自己接线）"
  [ ! -f "$CASE_DIR/install/new.txt" ] || fail "badhash 用例竟然换入了新版本"
  printf 'HOST E2E badhash: ok\n'
fi

# ---------------------------------------------------------------- 判据 3
if case_selected destroy; then
  CASE_DIR="$ROOT/destroy"
  stage "case=destroy 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  set +e
  # 页面销毁后不再有人点取消：挂起窗口只用于确保"销毁时下载确实在途中"。
  run_host "$CASE_DIR" "destroy" "RELAYUP_HOST_HOLD_AFTER_BYTES=65536" "RELAYUP_HOST_HOLD_MAX_MS=3000"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"provider_hold".*"moved":' "销毁点前下载已在途中"
  expect_log "$CASE_DIR" '"event":"page_destroy_begin"' "宿主销毁 WebView"
  expect_log "$CASE_DIR" '"event":"page_destroy_end"' "WebView 销毁完成（含摘除消息处理器）"
  expect_count "$CASE_DIR" '"event":"host_to_page_skipped"' 1 "销毁后的渲染被显式跳过而非打给死对象"
  expect_log "$CASE_DIR" '"event":"flow_staged","state":"Staged","page":"ready-to-install"' \
    "页面销毁后事务仍完成暂存"
  expect_log "$CASE_DIR" '"event":"staged_after_page_destroy"' "暂存完成发生在页面销毁之后"
  expect_absent "$CASE_DIR" '"event":"flow_handed_off"' "页面销毁未触发交接"
  [ -z "$(transaction_dirs "$CASE_DIR")" ] ||
    fail "destroy 用例留下了事务目录：$(transaction_dirs "$CASE_DIR")"
  [ "$(host_exit "$CASE_DIR")" = "0" ] || { dump_case "$CASE_DIR"; fail "destroy 用例宿主非 0 退出"; }
  printf 'HOST E2E destroy: ok\n'
fi

if case_selected killmid; then
  CASE_DIR="$ROOT/killmid"
  stage "case=killmid 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  set +e
  run_host "$CASE_DIR" "killmid" "RELAYUP_HOST_HOLD_AFTER_BYTES=65536"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"provider_hold".*"moved":' "退出点前下载已在途中"
  expect_log "$CASE_DIR" '"event":"host_exit_mid_download".*"progress_events":([2-9]|[1-9][0-9])' "宿主在下载中退出"
  expect_absent "$CASE_DIR" '"event":"flow_handed_off"' "宿主中途退出未产生交接"
  [ "$(host_exit "$CASE_DIR")" = "7" ] || { dump_case "$CASE_DIR"; fail "killmid 用例退出码不是 7"; }
  [ -f "$CASE_DIR/install/old.txt" ] || fail "killmid 用例旧文件丢失"
  [ ! -f "$CASE_DIR/install/new.txt" ] || fail "killmid 用例换入了半成品"
  [ -z "$(transaction_dirs "$CASE_DIR")" ] ||
    fail "killmid 用例留下了事务目录：$(transaction_dirs "$CASE_DIR")"
  set +e
  recover_pending "$CASE_DIR" "recover-nopending" "未发现事务"
  rc=$?
  set -e
  [ "$rc" = "0" ] || { dump_case "$CASE_DIR"; fail "killmid 用例 recover-pending 非 0"; }
  grep -q "未发现事务" "$CASE_DIR/recover-nopending.log" ||
    { dump_case "$CASE_DIR"; fail "killmid 用例恢复链未给出未发现事务的小结"; }
  [ -f "$CASE_DIR/install/old.txt" ] || fail "killmid 用例恢复链动过安装根"
  printf 'HOST E2E killmid: ok\n'
fi

if case_selected crashrecover; then
  CASE_DIR="$ROOT/crashrecover"
  stage "case=crashrecover 进入"
  prepare_case "$CASE_DIR"
  DIGEST="$(tree_sha256 "$CASE_DIR/feed/payload")"
  sign_feed "$CASE_DIR" "2.0.0" 2 "$DIGEST"
  # 崩溃点由宿主环境继承给更新器：在换入的 rename 处 _Exit，留下非终态事务。
  set +e
  run_host "$CASE_DIR" "full" "RELAYUP_TEST_CRASH_POINT=rename"
  set -e
  bridge_common "$CASE_DIR"
  expect_log "$CASE_DIR" '"event":"flow_handed_off".*"updater_pid":[1-9]' "WebView 宿主完成交接"
  journal="$(wait_journal_file "$CASE_DIR")" || journal=""
  [ -n "$journal" ] || { dump_case "$CASE_DIR"; fail "crashrecover 用例交接后未留下事务 journal"; }
  stage "crashrecover 事务 journal: $(basename "$journal")"
  if journal_state_is "$CASE_DIR" "committed"; then
    dump_case "$CASE_DIR"
    fail "crashrecover 用例的崩溃点未生效（已直接 committed，恢复链没被考验）"
  fi
  stage "crashrecover 中断态：$(grep -o '"state": "[^"]*"' "$journal" | head -1)"
  set +e
  recover_pending "$CASE_DIR" "recover-pending" "发现 1 个事务"
  rc=$?
  set -e
  printf 'recover rc=%s\n' "$rc" > "$ROOT/logs/crashrecover-recover.rc"
  grep -q "发现 1 个事务" "$CASE_DIR/recover-pending.log" ||
    { dump_case "$CASE_DIR"; fail "crashrecover 用例恢复链未在扫描根发现 pending 事务"; }
  wait_journal_any_state "$CASE_DIR" committed rolled_back ||
    { dump_case "$CASE_DIR"; fail "crashrecover 用例恢复后未落到终态"; }
  # 终态决定安装根应呈现哪一侧：两条分支都必须自洽，不能只认提交。
  if journal_state_is "$CASE_DIR" "committed"; then
    [ -f "$CASE_DIR/install/new.txt" ] || fail "crashrecover 用例提交后缺少新版本文件"
    [ ! -f "$CASE_DIR/install/old.txt" ] || fail "crashrecover 用例提交后残留旧版本文件"
    stage "crashrecover 恢复链收尾为 committed"
  else
    [ -f "$CASE_DIR/install/old.txt" ] || fail "crashrecover 用例回滚后旧版本丢失"
    [ ! -f "$CASE_DIR/install/new.txt" ] || fail "crashrecover 用例回滚后仍残留新版本"
    stage "crashrecover 恢复链收尾为 rolled_back"
  fi
  printf 'HOST E2E crashrecover: ok\n'
fi

printf 'HOST E2E: 全部选中用例通过\n'
