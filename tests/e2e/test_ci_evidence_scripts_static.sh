#!/usr/bin/env bash
# S3 取证剧本静态门（离线、可在默认 CI 跑）：
#   - bash 语法过；含中文的 .ps1 必须 UTF-8 带 BOM（mac 侧唯一能抓 BOM 丢失的自动化点）；
#   - SRC-LITERAL 交叉核对：剧本声明"断言文案来自产品代码"的每一条，必须能在
#     src/ app/ 里 grep -F 到原文——凭空想象的期望串会在这里红；
#   - 取证先于删树 / 恢复在 finally 的结构性锚；
#   - 哨兵可 grep（case= 形状与 *_OK 收束行）；
#   - 凭据字面量禁令（只允许环境变量插值）；
#   - 真机剧本不得进默认 CI（CMakeLists 不得出现它们的 add_test/-File 注册）。
# 用法：bash test_ci_evidence_scripts_static.sh [repo_root]
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
E2E="$ROOT/tests/e2e"
FAILURES=0

note() { printf '%s\n' "$*"; }
red() { FAILURES=$(( FAILURES + 1 )); printf 'ANCHOR-RED: %s\n' "$*"; }

expect_zero() { # desc cmd...
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    note "ok: $desc"
  else
    red "$desc"
  fi
}

expect_nonzero() { # desc cmd...
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    red "$desc (expected nonzero)"
  else
    note "ok: $desc"
  fi
}

MIRROR_SH="$E2E/run_mirror_failover.sh"
FAULT_PS="$E2E/run_windows_service_fault.ps1"
LOCK_PS="$E2E/run_windows_file_lock.ps1"
GATE_SH="$E2E/test_ci_evidence_scripts_static.sh"
for f in "$MIRROR_SH" "$FAULT_PS" "$LOCK_PS" "$GATE_SH"; do
  [ -f "$f" ] || { printf 'missing gate input: %s\n' "$f"; exit 1; }
done

# ---------------------------------------------------------------- 1. bash 语法
expect_zero "bash -n run_mirror_failover.sh" bash -n "$MIRROR_SH"
expect_zero "bash -n 自身" bash -n "$GATE_SH"

# ---------------------------------------------------------------- 2. BOM 锚
# 含非 ASCII 的 .ps1 必须 UTF-8 带 BOM（PS5.1 无 BOM 按 ANSI 读，中文断言全废）。
has_bom() { [ "$(head -c 3 "$1" | od -An -tx1 | tr -d ' \n')" = "efbbbf" ]; }
for ps in "$FAULT_PS" "$LOCK_PS"; do
  if has_bom "$ps"; then
    note "ok: BOM present $(basename "$ps")"
  else
    red "BOM missing $(basename "$ps")"
  fi
done

# ---------------------------------------------------------------- 3. SRC-LITERAL 交叉核对
# 剧本里每条 "# SRC-LITERAL <文案>" 都必须在 src/ 或 app/ 的源码中原文存在。
# 不得放进命令替换（子 shell 会把 FAILURES 计数吞掉）。
LIT_COUNT=0
crosscheck_literals() {
  local script="$1" line text
  while IFS= read -r line; do
    text="${line#*SRC-LITERAL }"
    [ -n "$text" ] || continue
    LIT_COUNT=$(( LIT_COUNT + 1 ))
    if LC_ALL=C grep -RqF -- "$text" "$ROOT/src" 2>/dev/null ||
       LC_ALL=C grep -RqF -- "$text" "$ROOT/app" 2>/dev/null; then
      note "ok: SRC-LITERAL [$text]"
    else
      red "SRC-LITERAL not found in product sources: [$text] ($script)"
    fi
  done < <(LC_ALL=C grep -a '^# SRC-LITERAL ' "$script" || true)
}
before="$LIT_COUNT"; crosscheck_literals "$MIRROR_SH"; n_mirror=$(( LIT_COUNT - before ))
before="$LIT_COUNT"; crosscheck_literals "$FAULT_PS"; n_fault=$(( LIT_COUNT - before ))
before="$LIT_COUNT"; crosscheck_literals "$LOCK_PS";  n_lock=$(( LIT_COUNT - before ))
# 每条剧本至少要有 3 条 SRC-LITERAL 声明（否则等于没交叉核对——锚的锚）。
for pair in "run_mirror_failover.sh:$n_mirror" "run_windows_service_fault.ps1:$n_fault" \
            "run_windows_file_lock.ps1:$n_lock"; do
  n="${pair#*:}"
  if [ "${n:-0}" -ge 3 ]; then
    note "ok: SRC-LITERAL density ${pair%%:*} ($n)"
  else
    red "SRC-LITERAL density too low for ${pair%%:*} ($n < 3)"
  fi
done

# ---------------------------------------------------------------- 4. 结构性锚
# 取证先于删树（mirror 剧本）：失败日志归档动作必须出现在 WORK 删除之前。
dump_line="$(LC_ALL=C grep -n 'EVIDENCE/logs/' "$MIRROR_SH" | head -1 | cut -d: -f1 || true)"
rm_line="$(LC_ALL=C grep -n 'rm -rf "\$WORK"' "$MIRROR_SH" | head -1 | cut -d: -f1 || true)"
if [ -n "${dump_line:-}" ] && [ -n "${rm_line:-}" ] && [ "$dump_line" -lt "$rm_line" ]; then
  note "ok: evidence-before-delete ordering (dump@$dump_line < rm@$rm_line)"
else
  red "evidence-before-delete ordering broken in run_mirror_failover.sh (dump=$dump_line rm=$rm_line)"
fi

# 恢复必须在 finally（fault 剧本）：Restore-ServiceBaseline 定义 1 处 + 外层 finally 调用 ≥1，
# 且外层（列 0）finally 块内必须真的调用它（Ctrl-C 紧急路径的静态投影）。
restore_refs="$(LC_ALL=C grep -c 'Restore-ServiceBaseline' "$FAULT_PS" 2>/dev/null || echo 0)"
finally_blocks="$(LC_ALL=C grep -Ec '^[[:space:]]*finally[[:space:]]*\{' "$FAULT_PS" 2>/dev/null || echo 0)"
if [ "${restore_refs:-0}" -ge 2 ] && [ "${finally_blocks:-0}" -ge 5 ] &&
   LC_ALL=C awk '/^finally[[:space:]]*\{/{inF=1} inF && /Restore-ServiceBaseline/{ok=1} END{exit ok?0:1}' "$FAULT_PS"; then
  note "ok: restore baseline wired ($restore_refs refs / $finally_blocks finally blocks, outer finally calls it)"
else
  red "restore-in-finally anchor broken ($restore_refs refs, $finally_blocks finally; need >=2/>=5 + outer call)"
fi
# 每个故障形状都要落盘 case 证据（含原样拒绝文本）。
case_ev="$(LC_ALL=C grep -c 'Write-CaseEvidence' "$FAULT_PS" || true)"
if [ "${case_ev:-0}" -ge 5 ]; then
  note "ok: per-case evidence wired ($case_ev)"
else
  red "Write-CaseEvidence coverage broken ($case_ev < 5)"
fi
# 命名管道占管脚本必须"永不接受连接"（残留端点同形性的关键）——只查非注释行。
if LC_ALL=C sed 's/^[[:space:]]*#.*//' "$FAULT_PS" | LC_ALL=C grep -q 'WaitForConnection'; then
  red "stale-endpoint holder must never WaitForConnection (would answer the client)"
else
  note "ok: stale-endpoint holder never accepts"
fi
# 采样器 here-string 不得直接嵌套 here-string（列0 的 '@ 会提前终止外层——本剧本族曾被这个坑红过一次）。
here_ph="$(LC_ALL=C grep -c 'HEREOPEN\|HERECLOSE' "$LOCK_PS" 2>/dev/null || echo 0)"
if [ "${here_ph:-0}" -ge 4 ]; then
  note "ok: nested here-string uses placeholder rewrite ($here_ph markers)"
else
  red "sampler generator lost HEREOPEN/HERECLOSE placeholder (nested here-string trap)"
fi

# ---------------------------------------------------------------- 5. 哨兵可 grep
expect_zero "mirror sentinel" grep -q "echo 'MIRROR_FAILOVER_OK'" "$MIRROR_SH"
expect_zero "mirror case= sentinels" grep -q "case=%s %s" "$MIRROR_SH"
expect_zero "fault sentinel" grep -q "SERVICE_FAULT_OK" "$FAULT_PS"
expect_zero "fault case= sentinels" grep -q "case=\$Name PASS" "$FAULT_PS"
expect_zero "lock sentinel" grep -q "FILE_LOCK_OK" "$LOCK_PS"
expect_zero "lock case= sentinels" grep -q "case=locked PASS" "$LOCK_PS"

# ---------------------------------------------------------------- 6. 凭据字面量禁令
# ossutil 配置只允许 \$VAR 插值；密码只允许来自变量（Get-Content/DPAPI/随机）。
if LC_ALL=C grep -E 'accessKey(ID|Secret)=[^$[:space:]]' "$MIRROR_SH" >/dev/null 2>&1; then
  red "literal credential in ossutil config lines"
else
  note "ok: no literal OSS credentials"
fi
if LC_ALL=C grep -inE "(convertto-securestring|password)[^=]*=[[:space:]]*'[^']{6,}'|convertto-securestring[[:space:]]+'[^']{6,}'" \
   "$FAULT_PS" "$LOCK_PS" "$MIRROR_SH" >/dev/null 2>&1; then
  red "literal password string detected"
else
  note "ok: no literal password strings"
fi

# ---------------------------------------------------------------- 7. 真机剧本不进默认 CI
for name in run_windows_service_fault run_mirror_failover; do
  if LC_ALL=C grep -q "$name" "$ROOT/CMakeLists.txt" 2>/dev/null; then
    red "$name registered in CMakeLists (must stay out of default CI)"
  else
    note "ok: $name not in default CI"
  fi
done

# ---------------------------------------------------------------- 汇总
if [ "$FAILURES" -ne 0 ]; then
  printf 'CI_EVIDENCE_STATIC_GATE FAIL (%d anchors red)\n' "$FAILURES"
  exit 1
fi
printf 'CI_EVIDENCE_STATIC_GATE OK\n'
