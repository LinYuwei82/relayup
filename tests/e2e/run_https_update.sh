#!/usr/bin/env bash
# 真实 HTTPS feed 端到端：上传带时间戳前缀的测试产物到 OSS，经公网域名拉取并完成
# check/stage/apply，最后清理前缀。凭据只来自环境变量，配置文件放临时目录。
set -euo pipefail

: "${RELAYUP_BIN_DIR:?需要 RELAYUP_BIN_DIR}"
: "${OSS_ACCESS_KEY_ID:?缺少 OSS_ACCESS_KEY_ID}"
: "${OSS_ACCESS_KEY_SECRET:?缺少 OSS_ACCESS_KEY_SECRET}"
: "${OSS_ENDPOINT:=oss-cn-shenzhen.aliyuncs.com}"
: "${OSS_BUCKET:=xiaotu-update-sz}"
: "${OSS_PUBLIC_BASE_URL:=https://dl.xiaotu.online}"
: "${OSSUTIL:=ossutil}"

BIN="$RELAYUP_BIN_DIR"
PFX="relayup-ci/$(date -u +%Y%m%dT%H%M%SZ)-$$"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/relayup-https.XXXXXX")"
CFG="$WORK/ossutilconfig"

cleanup() {
  set +e
  if [ -f "$CFG" ]; then
    "$OSSUTIL" rm -r -f -c "$CFG" "oss://$OSS_BUCKET/$PFX/" >/dev/null 2>&1
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$WORK/feed/payload" "$WORK/install" "$WORK/work" "$WORK/keys"
printf 'old\n' >"$WORK/install/old.txt"
cp "$BIN/relayup_fake_worker" "$WORK/install/MyApp"
chmod 755 "$WORK/install/MyApp"

printf 'new\n' >"$WORK/feed/payload/new.txt"
cp "$BIN/relayup_fake_worker" "$WORK/feed/payload/MyApp"
chmod 755 "$WORK/feed/payload/MyApp"

( cd "$WORK/feed/payload" && zip -qr ../payload.zip . )
ZIP_SIZE="$(wc -c <"$WORK/feed/payload.zip" | tr -d ' ')"
ZIP_SHA="$(shasum -a 256 "$WORK/feed/payload.zip" | awk '{print $1}')"
# 与 src/sha256.cpp 的 sha256_tree 一致：updater-tree-v1\n + 每个相对路径\0摘要\n。
TREE_TMP="$WORK/tree-digest.txt"
printf 'updater-tree-v1\n' >"$TREE_TMP"
EXPANDED=0
for path in "$WORK/feed/payload"/*; do
  [ -f "$path" ] || continue
  printf '%s\0%s\n' "${path##*/}" "$(shasum -a 256 "$path" | awk '{print $1}')" >>"$TREE_TMP"
  EXPANDED=$((EXPANDED + $(wc -c <"$path" | tr -d ' ')))
done
TREE_SHA="$(shasum -a 256 "$TREE_TMP" | awk '{print $1}')"

( cd "$WORK/keys" && "$BIN/relayup_sign" keygen --id ci >key.out )
PK="$(sed -n 's/^public_key=//p' "$WORK/keys/key.out" | head -n 1)"
[ -n "$PK" ] || { echo "keygen 失败" >&2; exit 1; }
KEY="$(ls "$WORK"/keys/*.secret | head -1)"

cat >"$WORK/feed/manifest.json" <<JSON
{
  "version": "2.0.0",
  "build": 2,
  "signature_url": "manifest.sig",
  "artifact": {
    "url": "payload.zip",
    "size": $ZIP_SIZE,
    "sha256": "$ZIP_SHA",
    "archive": true,
    "expanded_size": $EXPANDED,
    "tree_sha256": "$TREE_SHA"
  }
}
JSON
"$BIN/relayup_sign" sign --key "$KEY" --input "$WORK/feed/manifest.json" \
  --output "$WORK/feed/manifest.sig"
"$BIN/relayup_sign" verify --public-key "$PK" --input "$WORK/feed/manifest.json" \
  --signature "$WORK/feed/manifest.sig"

cat >"$CFG" <<EOF
[Credentials]
language=EN
endpoint=$OSS_ENDPOINT
accessKeyID=$OSS_ACCESS_KEY_ID
accessKeySecret=$OSS_ACCESS_KEY_SECRET
EOF

for name in payload.zip manifest.json manifest.sig; do
  "$OSSUTIL" cp -f -c "$CFG" "$WORK/feed/$name" "oss://$OSS_BUCKET/$PFX/$name"
  "$OSSUTIL" set-acl -c "$CFG" "oss://$OSS_BUCKET/$PFX/$name" public-read
done

BASE="$OSS_PUBLIC_BASE_URL/$PFX"
for name in manifest.json payload.zip; do
  curl -fsS --max-time 30 --tlsv1.2 -o /dev/null "$BASE/$name"
done
echo "HTTPS 拉取通过：$BASE/manifest.json"

"$BIN/relayup_demo" \
  --source "$BASE/manifest.json" \
  --install "$WORK/install" \
  --work "$WORK/work" \
  --updater "$BIN/relayup_app" \
  --relaunch MyApp \
  --current-version 1.0.0 \
  --current-build 1 \
  --public-key "$PK" \
  --apply

deadline=$(( $(date +%s) + 60 ))
while [ ! -f "$WORK/install/new.txt" ] || [ -f "$WORK/install/old.txt" ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "apply 未在 60s 内完成" >&2
    exit 1
  fi
  sleep 0.5
done
JOURNAL="$(find "$WORK/install" "$WORK/work" -path '*/.relayup-*/journal/journal.json' 2>/dev/null | head -1 || true)"
if [ -n "$JOURNAL" ]; then
  grep -q '"state": "committed"' "$JOURNAL"
fi
echo "HTTPS E2E 通过（check/stage/apply + 健康提交）"
