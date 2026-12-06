#!/usr/bin/env bash
# macOS 打包：Release 构建 → Developer ID 逐二进制签名 → tar.gz + dmg
# → notarytool 公证 → stapler 装订 → SHA256。
#
# 发布硬门禁：对外产物必须签名并公证；--unsigned 仅供本机自测，
# 文件名带 -UNSIGNED，不生成 dmg 与发布用校验和，不得放入 dist。
# 公证凭据只从 Keychain profile 读取，不写入仓库、脚本或日志。
# 默认 profile 为 notary-shared（可用 RELAYUP_NOTARY_PROFILE 覆盖）；
# 首次配置：
#   xcrun notarytool store-credentials notary-shared \
#     --apple-id <AppleID> --team-id <TEAMID> --password <App 专用密码>
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/package-macos.sh [选项]

发布必须签名并公证；缺失凭据或工具会直接失败，没有降级路径。

选项:
  --unsigned         仅本机自测：产物名带 -UNSIGNED，不生成 dmg/发布校验和，不可发布
  --no-build         复用已有 build-release，不重新构建
  --output DIR       产物目录（默认 dist；--unsigned 时必须显式指定且不能是 dist）
  --profile NAME     notarytool Keychain profile（默认 $RELAYUP_NOTARY_PROFILE 或 notary-shared）
  --identity NAME    codesign 标识（默认自动选择 Developer ID Application）
  --version NAME     产物文件名使用的版本（默认 v<CMakeLists project VERSION>，与 tag 一致）
  --keep-stage       保留临时打包目录，便于排查
  -h, --help         显示帮助

产物（签名+公证）:
  <output>/relayup-<版本>-macos-<架构>.tar.gz
  <output>/relayup-<版本>-macos-<架构>.dmg
  <output>/SHA256SUMS-macos.txt
  <output>/notarize-<版本>.log（公证日志）
EOF
}

UNSIGNED=0
NO_BUILD=0
OUTPUT="dist"
KEEP_STAGE=0
IDENTITY="${RELAYUP_SIGN_IDENTITY:-}"
PROFILE="${RELAYUP_NOTARY_PROFILE:-notary-shared}"
VERSION_ARG=""

while [ $# -gt 0 ]; do
  case "$1" in
    --unsigned) UNSIGNED=1 ;;
    --no-build) NO_BUILD=1 ;;
    --output) OUTPUT="${2:?--output 缺少参数}"; shift ;;
    --profile) PROFILE="${2:?--profile 缺少参数}"; shift ;;
    --identity) IDENTITY="${2:?--identity 缺少参数}"; shift ;;
    --version) VERSION_ARG="${2:?--version 缺少参数}"; shift ;;
    --keep-stage) KEEP_STAGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

die() { echo "错误: $*" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "此脚本只能在 macOS 上运行"
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || die "请在 git 仓库内运行"
cd "$ROOT"

VERSION="$(awk '/^project\(relayup([[:space:]]|$)/{f=1} f && /^[[:space:]]*VERSION[[:space:]]/{print $2; exit}' CMakeLists.txt)"
[ -n "$VERSION" ] || die "无法从 CMakeLists.txt 读取 project() VERSION"
RELEASE_VERSION="${VERSION_ARG:-v$VERSION}"
ARCH="$(uname -m)"
STAGE_NAME="relayup-${RELEASE_VERSION}-macos-${ARCH}"
case "$OUTPUT" in
  /*) OUT_DIR="$OUTPUT" ;;
  *) OUT_DIR="$ROOT/$OUTPUT" ;;
esac

if [ "$UNSIGNED" = 1 ]; then
  out_check="$OUT_DIR"
  while [ -n "$out_check" ] && [ "${out_check%/}" != "$out_check" ]; do
    out_check="${out_check%/}"
  done
  out_check="$(perl -MFile::Spec -e 'print File::Spec->canonpath($ARGV[0])' "$out_check")"
  if out_parent="$(cd "$(dirname "$out_check")" 2>/dev/null && pwd -P)"; then
    out_check="$out_parent/$(basename "$out_check")"
  fi
  DIST_ABS="$(cd "$ROOT" && pwd -P)/dist"
  case "$out_check" in
    "$DIST_ABS"|"$DIST_ABS"/*)
      die "--unsigned 仅用于本机自测，不能写入发布目录 dist；请显式指定 --output（如 /tmp/relayup-selftest）" ;;
  esac
fi

BINARIES=(relayup_app relayup_boot relayup_demo relayup_sign relayup_delta relayup_integration relayup_helper)

echo "==> relayup ${VERSION} / macOS ${ARCH}"

if [ "$UNSIGNED" = 0 ]; then
  command -v codesign >/dev/null || die "缺少 codesign"
  command -v xcrun >/dev/null || die "缺少 xcrun"
  command -v hdiutil >/dev/null || die "缺少 hdiutil"
  xcrun --find stapler >/dev/null 2>&1 || die "缺少 xcrun stapler"
  if command -v spctl >/dev/null 2>&1; then
    SPCTL="$(command -v spctl)"
  elif [ -x /usr/sbin/spctl ]; then
    SPCTL=/usr/sbin/spctl
  else
    die "缺少 spctl"
  fi

  if [ -z "$IDENTITY" ]; then
    IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null \
      | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -1)"
  fi
  [ -n "$IDENTITY" ] || die "未找到 Developer ID Application 证书；可先用 security find-identity -v -p codesigning 查看"
  security find-identity -v -p codesigning 2>/dev/null | grep -Fq "$IDENTITY" \
    || die "签名证书不存在: $IDENTITY"
  echo "    签名: $IDENTITY"

  xcrun notarytool history --keychain-profile "$PROFILE" >/dev/null 2>&1 \
    || die "notarytool profile '$PROFILE' 不可用。配置命令：
  xcrun notarytool store-credentials $PROFILE --apple-id <AppleID> --team-id <TEAMID> --password <App专用密码>"
  echo "    公证: profile $PROFILE"
else
  echo "    警告: --unsigned 仅生成本机自测包（文件名带 -UNSIGNED，不生成 dmg/校验和），禁止发布" >&2
fi

if [ "$NO_BUILD" = 0 ]; then
  echo "==> 构建 Release"
  cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
  cmake --build build-release --parallel "$(sysctl -n hw.ncpu)"
else
  echo "==> 复用 build-release（--no-build）"
fi

for bin in "${BINARIES[@]}"; do
  [ -x "build-release/$bin" ] || die "缺少构建产物 build-release/$bin"
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/relayup-macos.XXXXXX")"
cleanup() {
  if [ "$KEEP_STAGE" = 1 ]; then
    echo "临时目录保留: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

STAGE="$WORK/$STAGE_NAME"
mkdir -p "$STAGE/installer-ui" "$STAGE/macos" "$OUT_DIR"

echo "==> 暂存产物"
cp README.md README.zh-CN.md LICENSE THIRD_PARTY_NOTICES.md "$STAGE/"
for bin in "${BINARIES[@]}"; do
  cp "build-release/$bin" "$STAGE/"
done
cp assets/installer/* "$STAGE/installer-ui/"
cp platform/macos/com.relayup.helper.plist.in \
   platform/macos/install-helper.sh platform/macos/uninstall-helper.sh "$STAGE/macos/"

COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
cat > "$STAGE/SOURCE.txt" <<EOF
relayup $RELEASE_VERSION
Commit: $COMMIT
License: MIT
Complete corresponding source: relayup-${RELEASE_VERSION}-source.tar.gz
The source archive is published with this release and records the same commit.
EOF

if [ "$UNSIGNED" = 0 ]; then
  echo "==> 签名二进制"
  for bin in "${BINARIES[@]}"; do
    codesign --force --options runtime --timestamp --sign "$IDENTITY" "$STAGE/$bin"
    codesign --verify --strict --verbose=2 "$STAGE/$bin"
  done
  echo "==> 生成公证 CDHash 清单（逐架构切片）"
  CDHASH_RECORD="$STAGE/notarized-cdhashes.txt"
  : > "$CDHASH_RECORD"
  # 对 universal（fat）二进制，`codesign -dvvv` 只报本机运行架构那一片的 CDHash；
  # 另一片是独立签名、必须单独记账，否则末尾的 ticket 核对会静默漏验非本机那一片。
  # 因此按 `lipo -archs` 逐片取各自 CDHash。取片要分形：`lipo -thin` 对非 fat 输入是
  # fatal error，而本机发布形状正是单架构 thin，一律 thin 会让整条打包链在记账步中止。
  for bin in "${BINARIES[@]}"; do
    slice_dir="$(mktemp -d "${TMPDIR:-/tmp}/relayup-cdhash.XXXXXX")"
    archs="$(lipo -archs "$STAGE/$bin")" || die "无法读取 $bin 的架构列表"
    [ -n "$archs" ] || die "$bin 的架构列表为空，拒绝按零切片记账"
    read -r -a arch_list <<< "$archs"
    for arch in "${arch_list[@]}"; do
      if [ "${#arch_list[@]}" -gt 1 ]; then
        lipo "$STAGE/$bin" -thin "$arch" -output "$slice_dir/$bin.$arch" \
          || die "无法拆出 $bin 的 $arch 切片"
      else
        cp "$STAGE/$bin" "$slice_dir/$bin.$arch" \
          || die "无法取出 $bin 的单架构切片: $bin"
      fi
      hash="$(codesign -dvvv "$slice_dir/$bin.$arch" 2>&1 | sed -n 's/^CDHash=//p' | head -1)"
      [ -n "$hash" ] || die "无法读取 $bin（$arch）的 CDHash"
      printf '%s\n' "$hash" >> "$CDHASH_RECORD"
    done
    rm -rf "$slice_dir"
  done
  [ -s "$CDHASH_RECORD" ] || die "CDHash 清单为空，公证核对将退化成空断言"
fi

if [ "$UNSIGNED" = 1 ]; then
  SELF_TEST_NAME="${STAGE_NAME}-UNSIGNED"
  echo "==> 生成自测 tar.gz（不可发布）"
  tar -C "$WORK" -czf "$OUT_DIR/${SELF_TEST_NAME}.tar.gz" "$STAGE_NAME"
  cat > "$OUT_DIR/UNSIGNED-BUILD.txt" <<EOF
relayup $VERSION macOS $ARCH 本机自测包
本产物未签名、未公证、未装订，禁止上传为发行资产，也不得放入 dist。
EOF
  echo
  echo "完成（本机自测，不可发布）:"
  ls -lh "$OUT_DIR/${SELF_TEST_NAME}.tar.gz" "$OUT_DIR/UNSIGNED-BUILD.txt"
  exit 0
fi

echo "==> 生成 tar.gz 与 dmg"
tar -C "$WORK" -czf "$OUT_DIR/$STAGE_NAME.tar.gz" "$STAGE_NAME"
hdiutil create -volname "relayup $VERSION" -srcfolder "$STAGE" \
  -ov -format UDZO "$OUT_DIR/$STAGE_NAME.dmg" >/dev/null

echo "==> 签名 dmg"
codesign --force --timestamp --sign "$IDENTITY" "$OUT_DIR/$STAGE_NAME.dmg"
codesign --verify --verbose=2 "$OUT_DIR/$STAGE_NAME.dmg"

NOTARY_LOG="$OUT_DIR/notarize-${VERSION}.log"
echo "==> 公证 dmg（notarytool --wait）"
if ! xcrun notarytool submit "$OUT_DIR/$STAGE_NAME.dmg" \
    --keychain-profile "$PROFILE" --wait >"$NOTARY_LOG" 2>&1; then
  cat "$NOTARY_LOG" >&2
  die "公证失败；用 xcrun notarytool log <submission-id> --keychain-profile $PROFILE 查看原因"
fi
if ! grep -q "status: Accepted" "$NOTARY_LOG"; then
  cat "$NOTARY_LOG" >&2
  die "公证未通过（日志 ${NOTARY_LOG}）"
fi

echo "==> 核对公证记录中的 CDHash"
SUBMISSION_ID="$(sed -n 's/^ *id: //p' "$NOTARY_LOG" | head -1)"
[ -n "$SUBMISSION_ID" ] || die "无法从公证日志解析 submission id"
NOTARY_JSON="$OUT_DIR/notarize-${VERSION}.json"
xcrun notarytool log "$SUBMISSION_ID" --keychain-profile "$PROFILE" >"$NOTARY_JSON"
python3 - "$CDHASH_RECORD" "$NOTARY_JSON" <<'PY' || die "公证记录与本地 CDHash 不一致"
import json, sys
record = [line.strip().lower() for line in open(sys.argv[1]) if line.strip()]
if not record:
    print("本地 CDHash 清单为空，无法证明逐架构切片都过了公证", file=sys.stderr)
    sys.exit(1)
log = json.load(open(sys.argv[2]))
known = {entry.get("cdhash", "").lower()
         for entry in log.get("ticketContents", []) if entry.get("cdhash")}
missing = [hash for hash in record if hash not in known]
if missing:
    print("公证记录缺少 CDHash: " + ", ".join(missing), file=sys.stderr)
    sys.exit(1)
print("公证记录校验通过：%d 个 CDHash" % len(record))
PY

echo "==> 装订并校验"
xcrun stapler staple "$OUT_DIR/$STAGE_NAME.dmg"
xcrun stapler validate "$OUT_DIR/$STAGE_NAME.dmg"
"$SPCTL" --assess --type open --context context:primary-signature -v \
  "$OUT_DIR/$STAGE_NAME.dmg" || die "spctl 评估未通过，产物不可发布"

echo "==> 生成校验和"
(
  cd "$OUT_DIR"
  shasum -a 256 "$STAGE_NAME.tar.gz" "$STAGE_NAME.dmg" > SHA256SUMS-macos.txt
)

echo
echo "完成:"
ls -lh "$OUT_DIR/$STAGE_NAME.tar.gz" "$OUT_DIR/$STAGE_NAME.dmg" "$OUT_DIR/SHA256SUMS-macos.txt"
