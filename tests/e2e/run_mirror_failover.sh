#!/usr/bin/env bash
# 真实公网链路"镜像回退 / 断点续传 / Range 兼容"演练（issue #11 的实链半边收敛）。
# 手动一次性剧本：不进默认 CI（依赖真实公网与 OSS 写凭据；脚本内不写任何凭据，
# 凭据只来自环境变量，ossutil 配置只落临时目录，退出即删）。
#
# 三条判据（各在真实链路至少验证一次）：
#   1) 首选源不可达/中途被杀/错误状态 → 按清单镜像列表切换，digest 与
#      expanded_size 逐条核对（case=unreachable / unreachable-solo / http404 / truncated）；
#   2) 大归档下载被杀 → sha256 + 全树哈希一致，无半文件假通过
#      （case=truncated 自然杀 + case=resume 种态续传 + case=resume-tampered 反向锚）；
#   3) 服务器无视 Range（总是 200）与服务器 416：两条续传兼容路径各验证一次
#      （case=norange 需 RELAYUP_NORANGE_URL，case=http416 走 Range 兼容的 OSS）。
#
# 用法示例：
#   RELAYUP_BIN_DIR=/path/to/build/bin \
#   OSS_ACCESS_KEY_ID=... OSS_ACCESS_KEY_SECRET=... \
#   RELAYUP_NORANGE_URL=https://<某忽略Range的服务器>/path/big.zip \
#   ./tests/e2e/run_mirror_failover.sh
#
# RELAYUP_NORANGE_URL 的对象必须是"顶层为普通文件"的 zip（本剧本的全树摘要
# 配方与 feed 侧一致，只覆盖顶层文件）；否则请换扁平对象。
#
# 续传种态说明（审计结论，勿删）：relayup 的 .part/.meta 只在完整传输轮结束后
# 落盘（chunk→part 合并于 update_download_progress），真实链路上"杀进程"恰好
# 不留下可续传状态——自然杀验证的是"残片不假通过 + 重跑全量正确"；真正的
# Range 续传字节必须用与 src/http_provider_download.cpp 缓存布局一致的种态
# （cache_root/<sha256[0:16]>-<sanitized filename>.part|.meta.json）来验证。
#
# 断言文案全部来自源码字面量（标 SRC-LITERAL），平台相关文案不做字面断言：
# DNS 失败消息随平台而异（macOS 为 NSError.localizedDescription），solo 负例
# 只断 demo 的稳定前缀。
set -euo pipefail

: "${RELAYUP_BIN_DIR:?需要 RELAYUP_BIN_DIR}"
: "${OSS_ACCESS_KEY_ID:?缺少 OSS_ACCESS_KEY_ID}"
: "${OSS_ACCESS_KEY_SECRET:?缺少 OSS_ACCESS_KEY_SECRET}"
: "${OSS_ENDPOINT:=oss-cn-shenzhen.aliyuncs.com}"
: "${OSS_BUCKET:=xiaotu-update-sz}"
: "${OSS_PUBLIC_BASE_URL:=https://dl.xiaotu.online}"
: "${OSSUTIL:=ossutil}"
# 判据 3a 的外部端点：必须"忽略 Range、总是 200"。无默认值——未提供则脚本在
# 任何注入动作之前如实退出（不是跳过：该判据必须有人真跑过一次）。
: "${RELAYUP_NORANGE_URL:?缺少 RELAYUP_NORANGE_URL（忽略 Range 的真实 HTTPS 对象）}"
# 大归档体积（MiB）：要给"中途被杀"留出窗口，默认 64MiB。
: "${RELAYUP_FAILOVER_MB:=64}"

BIN="$RELAYUP_BIN_DIR"
PFX="relayup-ci/failover-$(date -u +%Y%m%dT%H%M%SZ)-$$"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/relayup-failover.XXXXXX")"
# 取证目录独立于 WORK：trap 删 WORK 之前，所有证据已逐案落盘到这里。
EVIDENCE="${RELAYUP_EVIDENCE_DIR:-$WORK.evidence}"
CFG="$WORK/ossutilconfig"
mkdir -p "$EVIDENCE"
BASE="$OSS_PUBLIC_BASE_URL/$PFX"
FAILED=0
RUN_RC=0
SEED_PART=''

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
mark_failed() { FAILED=1; }

cleanup() {
  set +e
  # 失败时把 WORK 内所有 relayup.log 追加归档，再做任何删除动作。
  if [ "$FAILED" -ne 0 ]; then
    mkdir -p "$EVIDENCE/logs"
    find "$WORK" -name 'relayup.log' -print0 2>/dev/null |
      while IFS= read -r -d '' f; do
        cp "$f" "$EVIDENCE/logs/$(printf '%s' "$f" | tr '/' '_')" 2>/dev/null
      done
  fi
  if [ -f "$CFG" ]; then
    "$OSSUTIL" rm -r -f -c "$CFG" "oss://$OSS_BUCKET/$PFX/" >/dev/null 2>&1
  fi
  rm -rf "$WORK"
  log "证据目录：$EVIDENCE"
}
trap 'rc=$?; cleanup; exit $rc' EXIT

digest_of() { shasum -a 256 "$1" | awk '{print $1}'; }

# 与 src/sha256.cpp 的 sha256_tree 一致：updater-tree-v1\n + 每个相对路径\0摘要\n。
tree_digest() {
  local dir="$1" out f
  out="$(mktemp)"
  printf 'updater-tree-v1\n' >"$out"
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    printf '%s\0%s\n' "${f##*/}" "$(digest_of "$f")" >>"$out"
  done
  digest_of "$out"
  rm -f "$out"
}

# 逐文件判等 + 全树摘要：payload 目录必须与期望目录每一条文件同名同摘要。
verify_payload_tree() {
  local payload="$1" expected_dir="$2" want_tree="$3" base f a b
  [ -d "$payload" ] || { log "  payload 目录不存在: $payload"; return 1; }
  for f in "$expected_dir"/*; do
    [ -f "$f" ] || continue
    base="${f##*/}"
    [ -f "$payload/$base" ] || { log "  缺文件: $base"; return 1; }
    a="$(digest_of "$f")"; b="$(digest_of "$payload/$base")"
    [ "$a" = "$b" ] || { log "  摘要不符: $base"; return 1; }
  done
  if [ "$(tree_digest "$payload")" != "$want_tree" ]; then
    log "  全树摘要不符"
    return 1
  fi
  return 0
}

# filename_from_url 的 bash 复刻（src/http_provider_internal.h）：截 query/锚点、
# 取最后一段、非 [a-zA-Z0-9._-] 归一为下划线，空/./.. 退 artifact.bin。
filename_from_url() {
  local u="${1%%\?*}"; u="${u%%\#*}"
  local n="${u##*/}"
  n="$(printf '%s' "$n" | LC_ALL=C sed 's/[^a-zA-Z0-9._-]/_/g')"
  case "$n" in ''|.|..) n='artifact.bin' ;; esac
  printf '%s' "$n"
}

# 种一份与运行态同布局的续传缓存（结果路径写入 SEED_PART）。meta 键与
# ResumeMeta 读写一致（url/etag/last_modified/sha256/total）。
seed_part() {
  local work="$1" url="$2" sha="$3" total="$4" part_bytes="$5" mode="$6"
  local cache stem etag lm
  cache="$work/work/http-cache"; mkdir -p "$cache"
  stem="$(printf '%s' "$sha" | cut -c1-16)-$(filename_from_url "$url")"
  SEED_PART="$cache/$stem.part"
  local meta="$cache/$stem.meta.json"
  etag="$(curl -sI --max-time 30 "$url" | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2; exit}')"
  lm="$(curl -sI --max-time 30 "$url" | tr -d '\r' | awk '
    { line = $0 }
    tolower($1) == "last-modified:" { sub(/^[^:]+: */, "", line); print line; exit }')"
  case "$mode" in
    real) curl -fsS --max-time 600 -r "0-$((part_bytes - 1))" -o "$SEED_PART" "$url" ;;
    junk) head -c "$part_bytes" /dev/urandom >"$SEED_PART" ;;
    *)    log "seed_part: unknown mode $mode"; return 1 ;;
  esac
  printf '{"url":"%s","etag":"%s","last_modified":"%s","sha256":"%s","total":%s}\n' \
    "$url" "$etag" "$lm" "$sha" "$total" >"$meta"
  log "  seeded $SEED_PART ($part_bytes bytes, mode=$mode)"
}

CASES=''
record() { # name PASS|FAIL [note] —— 可 grep 哨兵同时进 stdout 与 sentinels.txt
  local name="$1" verdict="$2" note="${3:-}"
  CASES="$CASES $name=$verdict"
  if [ "$verdict" != PASS ]; then
    mark_failed
  fi
  if [ -n "$note" ]; then
    printf 'case=%s %s (%s)\n' "$name" "$verdict" "$note" | tee -a "$EVIDENCE/sentinels.txt"
  else
    printf 'case=%s %s\n' "$name" "$verdict" | tee -a "$EVIDENCE/sentinels.txt"
  fi
}

# SRC-LITERAL stage failed:
# SRC-LITERAL check failed:
# SRC-LITERAL payload:
# SRC-LITERAL 下载产物失败：HTTP
# SRC-LITERAL 产物 SHA-256 不匹配
# SRC-LITERAL 归档实际展开大小与 expanded_size 不一致
run_demo() { # name manifest_url case_work [extra flags...] -> $RUN_RC + $EVIDENCE/<name>-demo.log
  local name="$1" murl="$2" cwork="$3"; shift 3
  mkdir -p "$cwork/work" "$cwork/install"
  printf 'old\n' >"$cwork/install/old.txt"
  if [ -f "$BIN/relayup_fake_worker" ]; then
    cp "$BIN/relayup_fake_worker" "$cwork/install/MyApp"
    chmod 755 "$cwork/install/MyApp"
  fi
  set +e
  "$BIN/relayup_demo" --source "$murl" --install "$cwork/install" --work "$cwork/work" \
    --updater "$BIN/relayup_app" --relaunch MyApp --current-version 1.0.0 \
    --current-build 1 --public-key "$PK" "$@" \
    >"$EVIDENCE/$name-demo.log" 2>&1
  RUN_RC=$?
  set -e
  log "  $name: demo rc=$RUN_RC"
}

payload_line_of() { # name -> 从 demo 日志取 staged payload 路径
  local f="$EVIDENCE/$1-demo.log"
  [ -f "$f" ] || return 1
  sed -n 's/^payload: //p' "$f" | tail -1
}

# ------------------------------------------------------------------ 资源准备
[ -x "$BIN/relayup_demo" ] || { log "缺 $BIN/relayup_demo"; exit 1; }
[ -x "$BIN/relayup_sign" ] || { log "缺 $BIN/relayup_sign"; exit 1; }
if ! command -v "$OSSUTIL" >/dev/null 2>&1 && [ ! -x "$OSSUTIL" ]; then
  log "缺 ossutil（可用 OSSUTIL= 指定路径）"
  exit 1
fi

mkdir -p "$WORK/feed/payload" "$WORK/keys"
printf 'new\n' >"$WORK/feed/payload/new.txt"
cp "$BIN/relayup_fake_worker" "$WORK/feed/payload/MyApp"
chmod 755 "$WORK/feed/payload/MyApp"
dd if=/dev/urandom of="$WORK/feed/payload/big.bin" bs=1048576 count="$RELAYUP_FAILOVER_MB" 2>/dev/null
# -0 存储：随机数据不可压，zip 体积≈对象体积，给中途杀留出足够时间窗。
( cd "$WORK/feed/payload" && zip -qr0 ../payload.zip . )
ZIP="$WORK/feed/payload.zip"
ZIP_SIZE="$(wc -c <"$ZIP" | tr -d ' ')"
ZIP_SHA="$(digest_of "$ZIP")"
TREE_SHA="$(tree_digest "$WORK/feed/payload")"
EXPANDED=0
for f in "$WORK/feed/payload"/*; do
  if [ -f "$f" ]; then
    EXPANDED=$(( EXPANDED + $(wc -c <"$f" | tr -d ' ') ))
  fi
done
HALF=$(( ZIP_SIZE / 2 ))
log "payload.zip size=$ZIP_SIZE sha=${ZIP_SHA:0:12}... expanded=$EXPANDED"

( cd "$WORK/keys" && "$BIN/relayup_sign" keygen --id ci >key.out )
PK="$(sed -n 's/^public_key=//p' "$WORK/keys/key.out" | head -n 1)"
[ -n "$PK" ] || { log "keygen 失败"; exit 1; }
KEY="$(ls "$WORK"/keys/*.secret | head -1)"

cat >"$CFG" <<EOF
[Credentials]
language=EN
endpoint=$OSS_ENDPOINT
accessKeyID=$OSS_ACCESS_KEY_ID
accessKeySecret=$OSS_ACCESS_KEY_SECRET
EOF

# 主对象 + 镜像对象（同一字节，两条前缀）。
for slot in main mirror; do
  "$OSSUTIL" cp -f -c "$CFG" "$ZIP" "oss://$OSS_BUCKET/$PFX/$slot/payload.zip" >/dev/null
  "$OSSUTIL" set-acl -c "$CFG" "oss://$OSS_BUCKET/$PFX/$slot/payload.zip" public-read >/dev/null
done
MAIN_URL="$BASE/main/payload.zip"
MIRROR_URL="$BASE/mirror/payload.zip"
for u in "$MAIN_URL" "$MIRROR_URL"; do
  st="$(curl -s -o /dev/null --max-time 30 -w '%{http_code}' "$u")"
  [ "$st" = "200" ] || { log "上传回读失败 $u status=$st"; exit 1; }
done

# 不可达首选源：RFC 2606 .invalid 域，DNS 必失败（Network 类错误，can_failover 覆盖）。
DEAD_URL='https://relayup-failover-probe.invalid/main/payload.zip'

write_manifest() { # path first_url size [mirror_url]
  local path="$1" url="$2" size="$3" mirror="${4:-}"
  {
    printf '{\n  "version": "2.0.0",\n  "build": 2,\n  "artifact": {\n'
    printf '    "url": "%s",\n' "$url"
    if [ -n "$mirror" ]; then
      printf '    "mirrors": ["%s"],\n' "$mirror"
    fi
    printf '    "size": %s,\n' "$size"
    printf '    "sha256": "%s",\n' "$ZIP_SHA"
    printf '    "archive": true,\n'
    printf '    "expanded_size": %s,\n' "$EXPANDED"
    printf '    "tree_sha256": "%s"\n' "$TREE_SHA"
    printf '  }\n}\n'
  } >"$path"
  "$BIN/relayup_sign" seal --key "$KEY" --input "$path" --output "$path.sealed" >/dev/null
  mv "$path.sealed" "$path"
  printf '%s' "$path"
}

upload_manifest() { # path name -> echoes manifest URL
  local file="$1" name="$2"
  "$OSSUTIL" cp -f -c "$CFG" "$file" "oss://$OSS_BUCKET/$PFX/manifest/$name" >/dev/null
  "$OSSUTIL" set-acl -c "$CFG" "oss://$OSS_BUCKET/$PFX/manifest/$name" public-read >/dev/null
  printf '%s/manifest/%s' "$BASE" "$name"
}

# ---------------------------------------------------------------- case=unreachable
# 判据 1：首选源 DNS 失败 → artifact.mirrors 切换成功；--apply 走完整链。
write_manifest "$WORK/m-unreach.json" "$DEAD_URL" "$ZIP_SIZE" "$MIRROR_URL"
MU="$(upload_manifest "$WORK/m-unreach.json" unreach.json)"
run_demo unreachable "$MU" "$WORK/case-unreachable" --apply
ok=0
if [ "$RUN_RC" = "0" ]; then
  PAYLOAD="$(payload_line_of unreachable || true)"
  if [ -n "$PAYLOAD" ] && verify_payload_tree "$PAYLOAD" "$WORK/feed/payload" "$TREE_SHA"; then
    ok=1
  fi
fi
deadline=$(( $(date +%s) + 120 ))
while [ ! -f "$WORK/case-unreachable/install/new.txt" ] || [ -f "$WORK/case-unreachable/install/old.txt" ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then break; fi
  sleep 0.5
done
if [ "$ok" = "1" ] && [ -f "$WORK/case-unreachable/install/new.txt" ] &&
   [ ! -f "$WORK/case-unreachable/install/old.txt" ]; then
  record unreachable PASS 'mirror list used; tree + expanded verified; apply committed'
else
  record unreachable FAIL 'see unreachable-demo.log'
fi

# ------------------------------------------------------------ case=unreachable-solo
# 故障注入有效性反向锚：同一死源、无镜像 → 必须失败（证明 unreachable 的绿
# 确实来自镜像切换而不是死源其实可达）。失败消息随平台而异，不做字面断言，
# 只断 demo 的稳定前缀。
# SRC-LITERAL stage failed:
write_manifest "$WORK/m-deadsolo.json" "$DEAD_URL" "$ZIP_SIZE"
MD="$(upload_manifest "$WORK/m-deadsolo.json" deadsolo.json)"
run_demo deadsolo "$MD" "$WORK/case-deadsolo"
if [ "$RUN_RC" != "0" ] && grep -q 'stage failed:' "$EVIDENCE/deadsolo-demo.log"; then
  record unreachable-solo PASS 'no-mirror run failed as required'
else
  record unreachable-solo FAIL 'dead source did not fail without mirror — injection invalid'
fi

# -------------------------------------------------------------------- case=http404
# 判据 1 的"错误状态"形态：HTTP 404 不在 retryable_status，必须原样上抛
# "下载产物失败：HTTP 404"（src/http_provider_download.cpp check_http_status）。
# SRC-LITERAL 下载产物失败：HTTP
write_manifest "$WORK/m-404.json" "$BASE/absent/payload.zip" "$ZIP_SIZE"
M4="$(upload_manifest "$WORK/m-404.json" absent404.json)"
run_demo http404 "$M4" "$WORK/case-404"
if [ "$RUN_RC" != "0" ] &&
   grep -qF '下载产物失败：HTTP 404' "$EVIDENCE/http404-demo.log"; then
  record http404 PASS 'literal HttpStatus rejection observed'
else
  record http404 FAIL 'expected 下载产物失败：HTTP 404'
fi

# ------------------------------------------------------------------- case=truncated
# 判据 2（自然杀）：下载中途 SIGKILL。杀完断言：日志没有 payload:（无半文件
# 假通过）；随后重跑必须全量成功且逐条摘要一致。杀进程那一轮通常不留 .part/
# .meta（合并于轮末），重跑是干净全量下载——这正是"无续传态时不许假装续传"。
write_manifest "$WORK/m-main.json" "$MAIN_URL" "$ZIP_SIZE"
M2="$(upload_manifest "$WORK/m-main.json" main.json)"
CACHE="$WORK/case-truncated/work/http-cache"
mkdir -p "$CACHE" "$WORK/case-truncated/install"
printf 'old\n' >"$WORK/case-truncated/install/old.txt"
if [ -f "$BIN/relayup_fake_worker" ]; then
  cp "$BIN/relayup_fake_worker" "$WORK/case-truncated/install/MyApp"
  chmod 755 "$WORK/case-truncated/install/MyApp"
fi
KILL_TARGET=$(( ZIP_SIZE / 4 ))
if [ "$KILL_TARGET" -gt $(( 16 * 1048576 )) ]; then
  KILL_TARGET=$(( 16 * 1048576 ))
fi
set +e
"$BIN/relayup_demo" --source "$M2" --install "$WORK/case-truncated/install" \
  --work "$WORK/case-truncated/work" --updater "$BIN/relayup_app" --relaunch MyApp \
  --current-version 1.0.0 --current-build 1 --public-key "$PK" \
  >"$EVIDENCE/truncated-kill-demo.log" 2>&1 &
DPID=$!
killed=0
watch_deadline=$(( $(date +%s) + 300 ))
while kill -0 "$DPID" 2>/dev/null && [ "$(date +%s)" -lt "$watch_deadline" ]; do
  got="$(cat "$CACHE"/*.part "$CACHE"/*.chunk 2>/dev/null | wc -c | tr -d ' ')"
  got="${got:-0}"
  if [ "$got" -ge "$KILL_TARGET" ] && [ "$got" -lt "$ZIP_SIZE" ]; then
    kill -9 "$DPID" 2>/dev/null
    killed=1
    log "  truncated: killed at $got/$ZIP_SIZE bytes"
    break
  fi
  sleep 0.05
done
wait "$DPID" 2>/dev/null
kill_rc=$?
set -e
{
  echo "kill_rc=$kill_rc killed=$killed target=$KILL_TARGET zip_size=$ZIP_SIZE"
  tail -n 5 "$EVIDENCE/truncated-kill-demo.log" 2>/dev/null
  ls -l "$CACHE" 2>/dev/null
} >"$EVIDENCE/truncated-kill-notes.txt" 2>&1
truncated_kill_ok=0
if [ "$killed" = "1" ] && [ "$kill_rc" != "0" ] &&
   ! grep -q '^payload: ' "$EVIDENCE/truncated-kill-demo.log"; then
  truncated_kill_ok=1
fi
if [ "$truncated_kill_ok" = "1" ]; then
  # 重跑必须成功（新 work 目录，避免被残片状态混淆归因）。
  run_demo truncated-retry "$M2" "$WORK/case-truncated-retry"
  PAYLOAD="$(payload_line_of truncated-retry || true)"
  if [ "$RUN_RC" = "0" ] && [ -n "$PAYLOAD" ] &&
     verify_payload_tree "$PAYLOAD" "$WORK/feed/payload" "$TREE_SHA"; then
    record truncated PASS 'mid-stream kill left no false pass; rerun tree+expanded verified'
  else
    record truncated FAIL 'rerun after kill not clean'
  fi
else
  record truncated FAIL "kill window not exercised (rc=$kill_rc killed=$killed) — raise RELAYUP_FAILOVER_MB"
fi

# ---------------------------------------------------------------------- case=resume
# 判据 2（续传字节）：种真实前缀 .part + 匹配 .meta（url/sha/total），demo 必须
# 以 Range: bytes=<existing>- 续传：progress 回调 done=existing+received
# （src/http_provider_download.cpp build_download_request），所以首条进度行
# done ≥ 种入字节数是 Range 生效的行为学证明。
mkdir -p "$WORK/case-resume/work"
seed_part "$WORK/case-resume" "$MAIN_URL" "$ZIP_SHA" "$ZIP_SIZE" "$HALF" real
run_demo resume "$M2" "$WORK/case-resume"
FIRST_DONE="$(sed -n 's/^  staged \([0-9]*\)\/[0-9]* bytes$/\1/p' "$EVIDENCE/resume-demo.log" | head -1)"
FIRST_DONE="${FIRST_DONE:-0}"
PAYLOAD="$(payload_line_of resume || true)"
if [ "$RUN_RC" = "0" ] && [ "$FIRST_DONE" -ge "$HALF" ] && [ -n "$PAYLOAD" ] &&
   verify_payload_tree "$PAYLOAD" "$WORK/feed/payload" "$TREE_SHA"; then
  record resume PASS "range resume from ${HALF}B; first progress=${FIRST_DONE}B"
else
  record resume FAIL "rc=$RUN_RC first_done=$FIRST_DONE expected>=${HALF}"
fi

# ----------------------------------------------------------- case=resume-tampered
# 判据 2 的反向锚：种被改写过的"真实前缀"——续传合并后 sha256 必须拦下，
# 半文件不得假通过（verify_downloaded_file 的字面量）。用无镜像清单，确保
# HashMismatch 之后没有第二条链兜底干扰归因。
# SRC-LITERAL 产物 SHA-256 不匹配
write_manifest "$WORK/m-nomirror.json" "$MAIN_URL" "$ZIP_SIZE"
M2S="$(upload_manifest "$WORK/m-nomirror.json" main-nomirror.json)"
mkdir -p "$WORK/case-tamper/work"
seed_part "$WORK/case-tamper" "$MAIN_URL" "$ZIP_SHA" "$ZIP_SIZE" "$HALF" real
printf 'T' | dd of="$SEED_PART" bs=1 seek=1024 count=1 conv=notrunc 2>/dev/null
run_demo tampered "$M2S" "$WORK/case-tamper"
if [ "$RUN_RC" != "0" ] && grep -qF '产物 SHA-256 不匹配' "$EVIDENCE/tampered-demo.log"; then
  record resume-tampered PASS 'tampered resume bytes rejected by sha256'
else
  record resume-tampered FAIL 'expected 产物 SHA-256 不匹配 on tampered seed'
fi

# -------------------------------------------------------------------- case=norange
# 判据 3a：服务器无视 Range（总是 200）。先探测端点形状，不符即红（不许默默
# 把判据 3a 偷换成普通 206 轮）。对象字节自取，与 OSS 主链无关。
probe_status="$(curl -s -o /dev/null --max-time 30 -w '%{http_code}' -H 'Range: bytes=0-1023' "$RELAYUP_NORANGE_URL")"
log "  norange probe: status=$probe_status (要求 200=忽略 Range)"
if [ "$probe_status" = "206" ]; then
  record norange FAIL 'RELAYUP_NORANGE_URL answers 206 — endpoint honors Range, cannot verify criterion 3a'
elif [ "$probe_status" != "200" ]; then
  record norange FAIL "unexpected probe status $probe_status"
else
  curl -fsS --max-time 600 -o "$WORK/nrange.bin" "$RELAYUP_NORANGE_URL"
  NR_SHA="$(digest_of "$WORK/nrange.bin")"
  NR_SIZE="$(wc -c <"$WORK/nrange.bin" | tr -d ' ')"
  NR_HALF=$(( NR_SIZE / 2 ))
  mkdir -p "$WORK/nrange-extract"
  unzip -qo "$WORK/nrange.bin" -d "$WORK/nrange-extract"
  NR_TREE="$(tree_digest "$WORK/nrange-extract")"
  NR_EXPANDED=0
  for f in "$WORK/nrange-extract"/*; do
    if [ -f "$f" ]; then
      NR_EXPANDED=$(( NR_EXPANDED + $(wc -c <"$f" | tr -d ' ') ))
    fi
  done
  # 用同一公钥封该对象的清单；size 用真实值——200 全量替换后仍要求全等。
  {
    printf '{\n  "version": "2.0.0",\n  "build": 2,\n  "artifact": {\n'
    printf '    "url": "%s",\n' "$RELAYUP_NORANGE_URL"
    printf '    "size": %s,\n' "$NR_SIZE"
    printf '    "sha256": "%s",\n' "$NR_SHA"
    printf '    "archive": true,\n'
    printf '    "expanded_size": %s,\n' "$NR_EXPANDED"
    printf '    "tree_sha256": "%s"\n' "$NR_TREE"
    printf '  }\n}\n'
  } >"$WORK/m-norange.json"
  "$BIN/relayup_sign" seal --key "$KEY" --input "$WORK/m-norange.json" \
    --output "$WORK/m-norange.json.sealed" >/dev/null
  mv "$WORK/m-norange.json.sealed" "$WORK/m-norange.json"
  MN="$(upload_manifest "$WORK/m-norange.json" norange.json)"
  mkdir -p "$WORK/case-norange/work"
  seed_part "$WORK/case-norange" "$RELAYUP_NORANGE_URL" "$NR_SHA" "$NR_SIZE" "$NR_HALF" real
  run_demo norange "$MN" "$WORK/case-norange"
  PAYLOAD="$(payload_line_of norange || true)"
  # 种入前缀必须被证明"没有直接当数用"：服务器回 200 全量，客户端走
  # merge_response_body 的 replace 分支。最终 payload 全树 + 逐条摘要一致即证据。
  if [ "$RUN_RC" = "0" ] && [ -n "$PAYLOAD" ] &&
     verify_payload_tree "$PAYLOAD" "$WORK/nrange-extract" "$NR_TREE"; then
    record norange PASS '200-answers-Range handled as full replace; tree verified'
  else
    record norange FAIL "rc=$RUN_RC — full-replace path did not produce valid payload"
  fi
fi

# --------------------------------------------------------------------- case=http416
# 判据 3b：服务器 416。种一份"比对象还大"的垃圾 .part（artifact.size=0 以避开
# init 的本地预丢弃，让真实 416 在链路上发生）；check_http_status 收到 416 应
# discard_partial 并全量重下，最终 sha256/expanded 全等。成功本身即 416 分支
# 走通的证明：若不丢弃，垃圾前缀 + 后续追加必然哈希不匹配。
st416="$(curl -s -o /dev/null --max-time 30 -w '%{http_code}' -H "Range: bytes=$(( ZIP_SIZE + 8192 ))-" "$MAIN_URL")"
log "  416 probe: status=$st416"
write_manifest "$WORK/m-416.json" "$MAIN_URL" 0
M416="$(upload_manifest "$WORK/m-416.json" oversize.json)"
mkdir -p "$WORK/case-416/work"
seed_part "$WORK/case-416" "$MAIN_URL" "$ZIP_SHA" "$ZIP_SIZE" "$(( ZIP_SIZE + 8192 ))" junk
run_demo http416 "$M416" "$WORK/case-416"
PAYLOAD="$(payload_line_of http416 || true)"
if [ "$st416" != "416" ]; then
  record http416 FAIL "probe endpoint answered $st416 not 416 — criterion not exercised on real chain"
elif [ "$RUN_RC" = "0" ] && [ -n "$PAYLOAD" ] &&
     verify_payload_tree "$PAYLOAD" "$WORK/feed/payload" "$TREE_SHA"; then
  record http416 PASS 'server rejected seeded range with 416; client discarded and re-downloaded clean'
else
  record http416 FAIL "rc=$RUN_RC — 416 recovery did not yield valid payload"
fi

# ------------------------------------------------------------------------ 汇总
{
  echo "cases:$CASES"
  echo "evidence=$EVIDENCE"
  echo "prefix=$PFX"
} >"$EVIDENCE/summary.txt"
if [ "$FAILED" -ne 0 ]; then
  log "存在 FAIL 判据：$CASES"
  exit 1
fi
log "全部判据绿：$CASES"
echo 'MIRROR_FAILOVER_OK'
