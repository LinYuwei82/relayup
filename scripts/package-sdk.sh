#!/usr/bin/env bash
# 生成 SDK 包：include/ + 静态库 + relayup_app/relayup_helper + CMake package
# + VENDORED.json + 授权文件。SDK 以 ffi.h 的 C ABI 为主要接入面。
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/package-sdk.sh [选项]

选项:
  --build-dir DIR   已有构建目录（默认 build-release）
  --output DIR      产物目录（默认 dist）
  --version NAME    产物文件名版本（默认 v<CMake project VERSION>）
  --platform NAME   平台名（默认按 uname 推断：macos/linux）
  --arch NAME       架构名（默认 uname -m）
  --commit SHA      写入 SOURCE.txt 的源码提交（默认取 git HEAD）
  --no-build        复用已有构建，不重新编译
  --keep-stage      保留临时暂存目录
  -h, --help        显示帮助

产物:
  <output>/relayup-<版本>-sdk-<platform>-<arch>.tar.gz
EOF
}

BUILD_DIR="build-release"
OUTPUT="dist"
VERSION_ARG=""
PLATFORM=""
ARCH=""
NO_BUILD=0
KEEP_STAGE=0
COMMIT_ARG="${RELAYUP_BUILD_COMMIT:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --build-dir) BUILD_DIR="${2:?--build-dir 缺少参数}"; shift ;;
    --output) OUTPUT="${2:?--output 缺少参数}"; shift ;;
    --version) VERSION_ARG="${2:?--version 缺少参数}"; shift ;;
    --platform) PLATFORM="${2:?--platform 缺少参数}"; shift ;;
    --arch) ARCH="${2:?--arch 缺少参数}"; shift ;;
    --commit) COMMIT_ARG="${2:?--commit 缺少参数}"; shift ;;
    --no-build) NO_BUILD=1 ;;
    --keep-stage) KEEP_STAGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

# 发布流程会把源码用 git archive 解包到构建机（没有 .git）。此时回退到脚本
# 所在仓库根，并依赖 --commit 记录源码提交，避免打包步骤只能在 git 工作区运行。
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [ -z "$ROOT" ]; then
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi
cd "$ROOT"

VERSION="$(awk '/^project\(relayup([[:space:]]|$)/{f=1} f && /^[[:space:]]*VERSION[[:space:]]/{print $2; exit}' CMakeLists.txt)"
[ -n "$VERSION" ] || { echo "无法从 CMakeLists.txt 读取 project() VERSION" >&2; exit 1; }
RELEASE_VERSION="${VERSION_ARG:-v$VERSION}"
case "$OUTPUT" in
  /*) OUT_DIR="$OUTPUT" ;;
  *) OUT_DIR="$ROOT/$OUTPUT" ;;
esac
if [ -z "$PLATFORM" ]; then
  case "$(uname -s)" in
    Darwin) PLATFORM=macos ;;
    Linux) PLATFORM=linux ;;
    *) echo "无法推断平台，请用 --platform 指定" >&2; exit 2 ;;
  esac
fi
[ -n "$ARCH" ] || ARCH="$(uname -m)"

if [ "$NO_BUILD" = 0 ]; then
  cmake -S . -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
  cmake --build "$BUILD_DIR" --parallel "$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
fi

STAGE_NAME="relayup-${RELEASE_VERSION}-sdk-${PLATFORM}-${ARCH}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/relayup-sdk.XXXXXX")"
cleanup() {
  if [ "$KEEP_STAGE" = 1 ]; then
    echo "临时目录保留: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT
STAGE="$WORK/$STAGE_NAME"
mkdir -p "$STAGE" "$OUT_DIR"

cmake --install "$BUILD_DIR" --prefix "$STAGE" >/dev/null

for required in \
  include/relayup/ffi.h \
  lib/librelayup_core.a \
  bin/relayup_app \
  bin/relayup_helper \
  share/relayup/VENDORED.json \
  share/relayup/LICENSE \
  share/relayup/THIRD_PARTY_NOTICES.md \
  lib/cmake/relayup/relayupConfig.cmake; do
  [ -e "$STAGE/$required" ] || { echo "SDK 缺少 $required" >&2; exit 1; }
done

COMMIT="${COMMIT_ARG:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}"
cat > "$STAGE/SOURCE.txt" <<EOF
relayup $RELEASE_VERSION SDK
Commit: $COMMIT
License: AGPL-3.0-only
Primary C ABI: include/relayup/ffi.h
Complete corresponding source: relayup-${RELEASE_VERSION}-source.tar.gz
The source archive is published in the same release batch as this SDK.
EOF

tar -C "$WORK" -czf "$OUT_DIR/$STAGE_NAME.tar.gz" "$STAGE_NAME"
(
  cd "$OUT_DIR"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$STAGE_NAME.tar.gz" > "SHA256SUMS-sdk-${PLATFORM}.txt"
  else
    sha256sum "$STAGE_NAME.tar.gz" > "SHA256SUMS-sdk-${PLATFORM}.txt"
  fi
)
echo "SDK: $OUT_DIR/$STAGE_NAME.tar.gz"
