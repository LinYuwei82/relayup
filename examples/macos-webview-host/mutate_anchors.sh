#!/usr/bin/env bash
# relayup macOS WKWebView 宿主样例的变异锚剧本（#9 判据证据）。
#
# 目的：证明 run_e2e.sh 的每条关键断言"改坏就红"，而不是恒绿空断言。
# 形状约束：变异只改值/字符串，不删引用，变异体必须仍可编译且不带新警告。
# 每条锚先证"刀落上"（源码相对备份确有变化）再构建，随后跑对应用例并期望非 0 退出，
# 且红因必须落在该锚点名的那条断言上（红在别处＝锚没打中要害）。
#
# 用法：bash examples/macos-webview-host/mutate_anchors.sh
# 环境变量：
#   RELAYUP_BIN_DIR     构建产物目录（同 run_e2e.sh，必填）
#   RELAYUP_MUTATE_OUT  变异台账输出目录（默认 examples/macos-webview-host/mutation-logs）
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/host_main.mm"
BAK="$SRC.mutation-backup"
OUT="${RELAYUP_MUTATE_OUT:-$HERE/mutation-logs}"

: "${RELAYUP_BIN_DIR:?请设置 RELAYUP_BIN_DIR 指向构建产物目录}"
export RELAYUP_BIN_DIR="$RELAYUP_BIN_DIR"

mkdir -p "$OUT"
LEDGER="$OUT/mutation-anchors.log"
: > "$LEDGER"

ts() { date '+%H:%M:%S'; }
say() { printf '[%s] %s\n' "$(ts)" "$*" | tee -a "$LEDGER"; }
restore() { [ -f "$BAK" ] && cp "$BAK" "$SRC"; return 0; }
die() {
  printf 'MUTATE ABORT: %s\n' "$*" | tee -a "$LEDGER" >&2
  restore
  exit 1
}
trap restore EXIT INT TERM

# apply_mutation <锚名> <perl 表达式> <用例> <期望红断言>
apply_mutation() {
  local name="$1" expr="$2" case="$3" expect_red="$4"
  local run_log="$OUT/$name-run.log" rc

  perl -0777 -pi -e "$expr" "$SRC" || die "$name: perl 失败"
  cmp -s "$SRC" "$BAK" && die "$name: 刀未落上（源码无变化）"
  say "anchor=$name 变异已落盘（源码相对备份不同）"

  if ! bash "$HERE/build.sh" > "$OUT/$name-build.log" 2>&1; then
    tail -n 20 "$OUT/$name-build.log" | tee -a "$LEDGER"
    die "$name: 变异体不可编译（违反改值不删引用）"
  fi
  grep -q "warning:" "$OUT/$name-build.log" && die "$name: 变异体引入新警告，形状不干净"
  say "anchor=$name 变异体编译通过（无新警告）"

  RELAYUP_E2E_CASES="$case" bash "$HERE/run_e2e.sh" > "$run_log" 2>&1
  rc=$?
  if [ "$rc" = "0" ]; then
    grep "assert ok" "$run_log" | tail -n 8 | tee -a "$LEDGER"
    die "$name: 变异后用例仍绿（断言是空的）"
  fi
  grep -E "HOST E2E FAILED|断言失败" "$run_log" | head -n 3 | tee -a "$LEDGER" || true
  grep -q "$expect_red" "$run_log" ||
    die "$name: 红因未落在点名断言上（期望「$expect_red」）"
  say "anchor=$name 必红确认：$expect_red（用例 $case，exit=$rc）"

  restore
  cmp -s "$SRC" "$BAK" || die "$name: 还原失败"
}

cp "$SRC" "$BAK"
say "变异锚开始：先建基线"
bash "$HERE/build.sh" > "$OUT/baseline-build.log" 2>&1 || die "基线构建失败"
say "基线构建通过"

# A1：桥名注册错——页面 postMessage 到不存在的处理器，按契约静默落回 DEMO。
#     红在"ready 经桥发出"，钉住"处理器名写错不会报错，只会没有桥消息"这一坑。
apply_mutation "a1-handler-name" \
  's/\@"relayupInstaller"/\@"relayupInstallerBroken"/g' \
  "full" "页面经桥发出 ready"

# A2：DOM 回读拿错元素——标题读到副标题文本，证明"标题经 DOM 落地"真在区分元素，
#     而不是靠"JS 抛错导致回读为空"这种粗粒度红。
apply_mutation "a2-dom-readback" \
  's/title:document\.getElementById\(\x27title\x27\)/title:document.getElementById(\x27subtitle\x27)/' \
  "full" "available 页标题经 DOM 落地"

# A3：取消不按 stop_token——在途下载不会被中断，红在 provider_hold_release。
apply_mutation "a3-cancel-stop" \
  's/stop_source_\.request_stop\(\);/(void)0;/' \
  "cancel" "在途下载确实被中断"

# A4：宿主在 Install 后即取走暂存——违反 InstallerFlow 的 apply 前置条件，
#     installed 页不再渲染，apply 分支也无暂存可交接。
apply_mutation "a4-early-take-staged" \
  's/if \(message\.action == relayup::InstallerAction::Install\) \{/if (message.action == relayup::InstallerAction::Install) { (void)flow_->take_staged();/' \
  "full" "暂存 journal 文件路径来自核心（宿主按产品契约在 apply 后取走）"

# A5：provider 在途进度恒报 0——页面只剩 0% 与 100% 两端，中段百分比消失。
#     （先把"分块改大"当锚试过：核心自己也会报进度里程碑，64 MiB 分块仍有 5 次
#      downloading 渲染，所以"多次渲染"计数测的是核心而非分块节奏，不能当这条锚。）
apply_mutation "a5-progress-zero" \
  's/^                    progress\(moved, total\);/                    progress(0, total);/m' \
  "full" "进度百分比落在页面上"

# A6：provider 不搬运权限位——暂存树里的可执行文件失去执行位（真机回滚的成因）。
#     变异取"与上 owner_read"而不是直接丢掉 src_perms，后者会让变量未被使用而撞新警告。
apply_mutation "a6-perm-drop" \
  's/std::filesystem::permissions\(target, src_perms,/std::filesystem::permissions(target, src_perms \& std::filesystem::perms::owner_read,/' \
  "full" "full 用例暂存结果丢失可执行位"

say "六条锚全部必红：还原并重跑全量用例"
bash "$HERE/build.sh" > "$OUT/restored-build.log" 2>&1 || die "还原后构建失败"
bash "$HERE/run_e2e.sh" > "$OUT/restored-run.log" 2>&1
rc=$?
[ "$rc" = "0" ] || { tail -n 30 "$OUT/restored-run.log" | tee -a "$LEDGER"; die "还原后用例未回到全绿"; }
say "还原后全量用例回到全绿（断言 $(grep -c 'assert ok' "$OUT/restored-run.log") 条）"
printf 'MUTATION ANCHORS: ok\n' | tee -a "$LEDGER"
