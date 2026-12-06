#!/usr/bin/env bash
# 在 Debian/Linux 构建机上执行；由 scripts/release-local.sh 调用。
# 约定：在解包后的仓库根运行，产物写入 <out>/。
set -euo pipefail

VERSION=""
COMMIT="unknown"
OUT="out"
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?--version 缺少参数}"; shift ;;
    --commit) COMMIT="${2:?--commit 缺少参数}"; shift ;;
    --out) OUT="${2:?--out 缺少参数}"; shift ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$VERSION" ] || { echo "必须提供 --version" >&2; exit 2; }

cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release --parallel "$(nproc)"
ctest --test-dir build-release --output-on-failure

ARCH="$(uname -m)"
NAME="relayup-${VERSION}-linux-${ARCH}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$NAME"
mkdir -p "$STAGE/installer-ui" "$STAGE/linux" "$OUT"

cp README.md README.zh-CN.md LICENSE THIRD_PARTY_NOTICES.md "$STAGE/"
for bin in relayup_app relayup_boot relayup_demo relayup_sign relayup_delta relayup_integration relayup_helper; do
  cp "build-release/$bin" "$STAGE/"
done
cp assets/installer/* "$STAGE/installer-ui/"
cp platform/linux/install-helper.sh platform/linux/uninstall-helper.sh \
   platform/linux/relayup-helper.service "$STAGE/linux/"

cat > "$STAGE/SOURCE.txt" <<EOF
relayup $VERSION
Commit: $COMMIT
License: MIT
Complete corresponding source: relayup-${VERSION}-source.tar.gz
The source archive is published with this release and records the same commit.
EOF

tar -C "$WORK" -czf "$OUT/$NAME.tar.gz" "$NAME"
(
  cd "$OUT"
  sha256sum "$NAME.tar.gz" > SHA256SUMS-linux.txt
)

echo "linux artifacts: $OUT/$NAME.tar.gz"
