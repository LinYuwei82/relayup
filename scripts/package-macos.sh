#!/usr/bin/env bash
# macOS 打包：Release 构建 → Developer ID 逐二进制签名 → tar.gz + dmg
# → notarytool 公证 → stapler 装订 → SHA256。
#
# 公证凭据只从 Keychain profile 读取，不写入仓库、脚本或日志。
# 默认 profile 为 notary-shared（可用 RELAYUP_NOTARY_PROFILE 覆盖）；
# 首次配置：
#   xcrun notarytool store-credentials notary-shared \
#     --apple-id <AppleID> --team-id <TEAMID> --password <App 专用密码>
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/package-macos.sh [选项]

选项:
  --unsigned         跳过签名与公证（仅本地自测；产物不可直接分发）
  --no-build         复用已有 build-release，不重新构建
  --output DIR       产物目录（默认 dist）
  --profile NAME     notarytool Keychain profile（默认 $RELAYUP_NOTARY_PROFILE 或 notary-shared）
  --identity NAME    codesign 标识（默认自动选择 Developer ID Application）
  --keep-stage       保留临时打包目录，便于排查
  -h, --help         显示帮助

产物:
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

while [ $# -gt 0 ]; do
  case "$1" in
    --unsigned) UNSIGNED=1 ;;
    --no-build) NO_BUILD=1 ;;
    --output) OUTPUT="${2:?--output 缺少参数}"; shift ;;
    --profile) PROFILE="${2:?--profile 缺少参数}"; shift ;;
    --identity) IDENTITY="${2:?--identity 缺少参数}"; shift ;;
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

VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
[ -n "$VERSION" ] || die "无法从 Cargo.toml 读取版本"
ARCH="$(uname -m)"
STAGE_NAME="relayup-${VERSION}-macos-${ARCH}"
case "$OUTPUT" in
  /*) OUT_DIR="$OUTPUT" ;;
  *) OUT_DIR="$ROOT/$OUTPUT" ;;
esac

BINARIES=(relayup_app relayup_boot relayup_demo relayup_sign relayup_delta relayup_integration relayup_helper)

echo "==> relayup ${VERSION} / macOS ${ARCH}"

if [ "$UNSIGNED" = 0 ]; then
  command -v codesign >/dev/null || die "缺少 codesign"
  command -v xcrun >/dev/null || die "缺少 xcrun"
  command -v hdiutil >/dev/null || die "缺少 hdiutil"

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
  echo "    警告: --unsigned，跳过签名与公证，产物不可直接分发"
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
cp README.md LICENSE THIRD_PARTY_NOTICES.md "$STAGE/"
for bin in "${BINARIES[@]}"; do
  cp "build-release/$bin" "$STAGE/"
done
cp assets/installer/* "$STAGE/installer-ui/"
cp platform/macos/com.relayup.helper.plist.in \
   platform/macos/install-helper.sh platform/macos/uninstall-helper.sh "$STAGE/macos/"

COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
cat > "$STAGE/SOURCE.txt" <<EOF
relayup $VERSION
Commit: $COMMIT
License: AGPL-3.0-only
Complete corresponding source: relayup-${VERSION}-source.tar.gz
The source archive is published with this release and records the same commit.
EOF

if [ "$UNSIGNED" = 0 ]; then
  echo "==> 签名二进制"
  for bin in "${BINARIES[@]}"; do
    codesign --force --options runtime --timestamp --sign "$IDENTITY" "$STAGE/$bin"
    codesign --verify --strict --verbose=2 "$STAGE/$bin"
  done
fi

echo "==> 生成 tar.gz 与 dmg"
tar -C "$WORK" -czf "$OUT_DIR/$STAGE_NAME.tar.gz" "$STAGE_NAME"
hdiutil create -volname "relayup $VERSION" -srcfolder "$STAGE" \
  -ov -format UDZO "$OUT_DIR/$STAGE_NAME.dmg" >/dev/null

if [ "$UNSIGNED" = 0 ]; then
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

  echo "==> 装订并校验"
  xcrun stapler staple "$OUT_DIR/$STAGE_NAME.dmg"
  xcrun stapler validate "$OUT_DIR/$STAGE_NAME.dmg"
  if spctl --assess --type open --context context:primary-signature -v \
      "$OUT_DIR/$STAGE_NAME.dmg" >/dev/null 2>&1; then
    echo "    spctl: 通过"
  else
    echo "    警告: spctl 评估未通过，请人工复核" >&2
  fi
fi

echo "==> 生成校验和"
(
  cd "$OUT_DIR"
  shasum -a 256 "$STAGE_NAME.tar.gz" "$STAGE_NAME.dmg" > SHA256SUMS-macos.txt
)

echo
echo "完成:"
ls -lh "$OUT_DIR/$STAGE_NAME.tar.gz" "$OUT_DIR/$STAGE_NAME.dmg" "$OUT_DIR/SHA256SUMS-macos.txt"
