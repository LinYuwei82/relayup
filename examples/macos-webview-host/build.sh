#!/usr/bin/env bash
# 构建 macOS WKWebView 宿主样例。
#
# 刻意不碰根 CMakeLists.txt（该文件归其它会话所有）：直接链已构建好的
# relayup_core 静态库，产物落在本目录 bin/ 下。
#
# 前置：仓库已按 CI 同口径配置并构建过核心库
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
#   cmake --build build --target relayup_core relayup_ui relayup_sign relayup_app relayup_boot \
#     --parallel 4
#
# 可选环境变量：
#   RELAYUP_BUILD_DIR  构建目录（默认 <repo>/build）
#   RELAYUP_HOST_WERROR=1  把警告升级成错误（门件用）
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILD_DIR="${RELAYUP_BUILD_DIR:-$ROOT/build}"

CORE="$BUILD_DIR/librelayup_core.a"
UI="$BUILD_DIR/librelayup_ui.a"
ARCHIVE="$BUILD_DIR/third_party/libarchive/libarchive/libarchive.a"
ZLIB="$BUILD_DIR/librelayup_zlib.a"

for artifact in "$CORE" "$UI" "$ARCHIVE" "$ZLIB"; do
  if [ ! -f "$artifact" ]; then
    printf 'build: 缺少依赖产物 %s（先按脚本头部的 CMake 命令构建核心库）\n' "$artifact" >&2
    exit 1
  fi
done

WARN=(-Wall -Wextra)
if [ "${RELAYUP_HOST_WERROR:-0}" = "1" ]; then
  WARN+=(-Werror)
fi

mkdir -p "$HERE/bin"
xcrun clang++ -std=c++23 -g -fobjc-arc "${WARN[@]}" \
  -I"$ROOT/include" \
  -framework WebKit -framework AppKit -framework Foundation \
  -framework CFNetwork -framework Security \
  -o "$HERE/bin/relayup_host_macos" \
  "$HERE/host_main.mm" "$UI" "$CORE" "$ARCHIVE" "$ZLIB"

printf 'build: ok %s\n' "$HERE/bin/relayup_host_macos"
