#!/usr/bin/env bash
# 本地发布编排（唯一发布入口）：
#   预检 → Windows/Linux 远程并行构建 + 本机 macOS 签名公证打包
#   → 回拉产物到 dist/<tag>/ → 三平台 SDK 打包（package-sdk）→ 校验和 → 发行说明
#   → GitHub draft 上传校验后 publish → Gitee 删同名后上传 → 发布后校验
#
# 硬门禁：macOS 必须签名 + 公证 + 装订，复用 scripts/package-macos.sh，无降级路径。
# 凭据只读环境变量：GH_TOKEN、GITEE_TOKEN；SSH 只走密钥（BatchMode，不接受密码）。
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/release-local.sh [选项]

选项:
  --tag vX.Y.Z       要发布的 tag（默认取 CMakeLists project VERSION 加 v 前缀）
  --notes FILE       指定发行说明文件（默认 docs/release-notes/<tag>.md，缺失时由 git log 生成）
  --dist DIR         产物目录（默认 dist/<tag>）
  --dry-run          只打印将执行的远程命令与发布请求，不构建、不写产物、不调用 API
  --build-only       只做预检、三平台构建、SDK 打包、校验和与发行说明，不发布（用于先构建后打 tag）
  --resume           断点续跑：跳过已完成的阶段，按名称覆盖已上传资产
  --skip-build       跳过构建与回拉，直接使用 --dist 中已有产物
  --win-host HOST    Windows 构建机（必填，或设 $RELAYUP_WIN_HOST；地址不写入仓库）
  --linux-host HOST  Debian 构建机（必填，或设 $RELAYUP_LINUX_HOST；地址不写入仓库）

环境变量:
  GH_TOKEN                  GitHub token（发布时必需，仅从环境读取）
  GITEE_TOKEN               Gitee token（发布时必需，仅从环境读取）
  RELAYUP_GH_REPO           默认 LinYuwei82/relayup
  RELAYUP_GITEE_REPO        默认 lin-yuwei168/relayup
  RELAYUP_NOTARY_PROFILE    默认 notary-shared
  RELAYUP_SIGN_IDENTITY     Developer ID Application 标识（默认自动选择）
  RELAYUP_LINUX_ARCH        Linux 产物架构（默认从构建机 uname -m 读取）
  RELAYUP_WIN_HOST / RELAYUP_LINUX_HOST  构建机地址（不写入仓库，只从环境或命令行读取）

前置条件:
  - tag 已在本地创建并指向 HEAD；真实发布要求 tag 与 main 已推送到 origin 与 github
  - macOS 证书与 notarytool profile 可用（scripts/preflight-release.sh 会强制检查）
  - 构建机可用 SSH 密钥免密登录，且已安装 CMake/C++23 工具链（Linux 还需 libcurl 开发包）

退出码: 0 成功；1 失败；2 参数或环境错误。
EOF
}

DRY_RUN=0
RESUME=0
SKIP_BUILD=0
BUILD_ONLY=0
TAG=""
NOTES_SRC=""
DIST_OVERRIDE=""
WIN_HOST="${RELAYUP_WIN_HOST:-}"
LINUX_HOST="${RELAYUP_LINUX_HOST:-}"
# 构建可能持续数分钟：开启 keepalive，避免网络抖动导致远端构建进程被会话中断带走。
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=8)
SCP_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="${2:?--tag 缺少参数}"; shift ;;
    --notes) NOTES_SRC="${2:?--notes 缺少参数}"; shift ;;
    --dist) DIST_OVERRIDE="${2:?--dist 缺少参数}"; shift ;;
    --win-host) WIN_HOST="${2:?--win-host 缺少参数}"; shift ;;
    --linux-host) LINUX_HOST="${2:?--linux-host 缺少参数}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --build-only) BUILD_ONLY=1 ;;
    --resume) RESUME=1 ;;
    --skip-build) SKIP_BUILD=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

# 构建机地址是内网端点带账户名，不进仓：只认环境或命令行，缺就在碰任何远程操作之前退出。
# --skip-build 不需要它们（远程阶段整体跳过），其余路径（含 --dry-run）都要求给全。
if [ "$SKIP_BUILD" != 1 ]; then
  [ -n "$WIN_HOST" ] || {
    echo "错误: 缺少 Windows 构建机；设 RELAYUP_WIN_HOST 或传 --win-host" >&2
    exit 2
  }
  [ -n "$LINUX_HOST" ] || {
    echo "错误: 缺少 Linux 构建机；设 RELAYUP_LINUX_HOST 或传 --linux-host" >&2
    exit 2
  }
fi

die() { echo "错误: $*" >&2; exit 1; }
log() { printf '==> %s\n' "$*"; }

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || die "请在 git 仓库内运行"
cd "$ROOT"
[ "$(uname -s)" = "Darwin" ] || die "本地发布编排必须在 macOS 上运行（签名与公证硬门禁）"

if [ -z "$TAG" ]; then
  VERSION="$(awk '/^project\(relayup([[:space:]]|$)/{f=1} f && /^[[:space:]]*VERSION[[:space:]]/{print $2; exit}' CMakeLists.txt)"
  [ -n "$VERSION" ] || die "无法从 CMakeLists.txt 读取 project() VERSION"
  TAG="v$VERSION"
fi
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "tag 格式无效: $TAG"

DIST="${DIST_OVERRIDE:-$ROOT/dist/$TAG}"
STATE="$DIST/.state"
LOGS="$DIST/logs"
GH_REPO="${RELAYUP_GH_REPO:-LinYuwei82/relayup}"
GITEE_REPO="${RELAYUP_GITEE_REPO:-lin-yuwei168/relayup}"
MAC_ARCH="$(uname -m)"

LINUX_ARCH="${RELAYUP_LINUX_ARCH:-}"
if [ -z "$LINUX_ARCH" ]; then
  if [ "$DRY_RUN" = 1 ]; then
    LINUX_ARCH=x86_64
  elif [ "$SKIP_BUILD" = 1 ]; then
    existing_linux=""
    if [ -d "$DIST" ]; then
      existing_linux="$(find "$DIST" -maxdepth 1 -name "relayup-${TAG}-linux-*.tar.gz" -print -quit)"
    fi
    [ -n "$existing_linux" ] || die "--skip-build 时无法确定 Linux 架构；用 RELAYUP_LINUX_ARCH 指定"
    LINUX_ARCH="$(basename "$existing_linux")"
    LINUX_ARCH="${LINUX_ARCH#relayup-${TAG}-linux-}"
    LINUX_ARCH="${LINUX_ARCH%.tar.gz}"
  else
    LINUX_ARCH="$(ssh "${SSH_OPTS[@]}" "$LINUX_HOST" uname -m)" \
      || die "无法读取 Linux 构建机架构；用 RELAYUP_LINUX_ARCH 指定"
  fi
fi
[ -n "$LINUX_ARCH" ] || die "Linux 架构为空；用 RELAYUP_LINUX_ARCH 指定"

MAC_TAR="relayup-${TAG}-macos-${MAC_ARCH}.tar.gz"
MAC_DMG="relayup-${TAG}-macos-${MAC_ARCH}.dmg"
WIN_ZIP="relayup-${TAG}-windows-x64.zip"
LINUX_TAR="relayup-${TAG}-linux-${LINUX_ARCH}.tar.gz"
SOURCE_TAR="relayup-${TAG}-source.tar.gz"
MAC_SDK="relayup-${TAG}-sdk-macos-${MAC_ARCH}.tar.gz"
LINUX_SDK="relayup-${TAG}-sdk-linux-${LINUX_ARCH}.tar.gz"
WIN_SDK="relayup-${TAG}-sdk-windows-x64.zip"
SDK_SUM_MAC="SHA256SUMS-sdk-macos.txt"
SDK_SUM_LINUX="SHA256SUMS-sdk-linux.txt"
SDK_SUM_WIN="SHA256SUMS-sdk-windows.txt"
ASSETS=("$MAC_TAR" "$MAC_DMG" "$WIN_ZIP" "$LINUX_TAR" "$SOURCE_TAR" \
        "$MAC_SDK" "$LINUX_SDK" "$WIN_SDK" \
        "SHA256SUMS-macos.txt" "SHA256SUMS-windows.txt" "SHA256SUMS-linux.txt" \
        "SHA256SUMS-source.txt" "$SDK_SUM_MAC" "$SDK_SUM_LINUX" "$SDK_SUM_WIN" \
        "SHA256SUMS-all.txt")

REF="$TAG"
if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
  if [ "$DRY_RUN" = 1 ] || [ "$BUILD_ONLY" = 1 ]; then
    echo "警告: 本地没有 tag ${TAG}，本次改用 HEAD" >&2
    REF="HEAD"
  else
    die "本地没有 tag ${TAG}；先创建 annotated tag 并推送"
  fi
fi
COMMIT="$(git rev-list -n1 "$REF")"
SHORT_COMMIT="${COMMIT:0:7}"

log "发布 ${TAG}（commit ${SHORT_COMMIT}）"
log "产物目录 $DIST"
log "Windows: $WIN_HOST   Linux: $LINUX_HOST"

log "预检"
if [ "$DRY_RUN" = 1 ]; then
  scripts/preflight-release.sh --allow-unpushed
else
  scripts/preflight-release.sh
fi

if [ "$DRY_RUN" = 0 ] && [ "$BUILD_ONLY" = 0 ]; then
  : "${GH_TOKEN:?发布需要 GH_TOKEN 环境变量}"
  : "${GITEE_TOKEN:?发布需要 GITEE_TOKEN 环境变量}"
  export GH_TOKEN
fi
if [ "$DRY_RUN" = 0 ]; then
  mkdir -p "$DIST" "$LOGS"
  if [ "$RESUME" = 0 ] && [ -n "$(ls -A "$DIST" 2>/dev/null | grep -v '^\.state$' | grep -v '^logs$' || true)" ]; then
    die "$DIST 已有产物；用 --resume 续跑，或先清理该目录"
  fi
fi

stage_done() { [ -f "$STATE/$1.done" ]; }
mark_done() {
  if [ "$DRY_RUN" = 1 ]; then return 0; fi
  mkdir -p "$STATE"
  date -u +%Y-%m-%dT%H:%M:%SZ > "$STATE/$1.done"
}

need_assets() {
  if [ "$DRY_RUN" = 1 ]; then return 0; fi
  local missing=0 f
  for f in "$@"; do
    [ -f "$DIST/$f" ] || { echo "缺少产物 $DIST/$f" >&2; missing=1; }
  done
  [ "$missing" = 0 ]
}

# 续跑时必须确认已有构建状态对应当前 commit；不一致则丢弃构建与校验和状态。
REBUILD=0
if [ -f "$STATE/build.done" ]; then
  RECORDED_COMMIT="$(cat "$STATE/build.commit" 2>/dev/null || true)"
  if [ "$RECORDED_COMMIT" != "$COMMIT" ]; then
    log "已有构建状态对应 commit ${RECORDED_COMMIT:-<未知>}，与本次 ${SHORT_COMMIT} 不一致；重新构建"
    REBUILD=1
    if [ "$DRY_RUN" = 0 ]; then
      rm -f "$STATE/build.done" "$STATE/checksums.done" "$STATE/source.done" "$STATE/sdk.done" \
        "$DIST/$SOURCE_TAR" "$DIST/SHA256SUMS-source.txt" "$DIST/SHA256SUMS-all.txt" \
        "$DIST/$MAC_SDK" "$DIST/$LINUX_SDK" "$DIST/$WIN_SDK" \
        "$DIST/$SDK_SUM_MAC" "$DIST/$SDK_SUM_LINUX" "$DIST/$SDK_SUM_WIN"
    fi
  fi
fi

record_build_commit() {
  if [ "$DRY_RUN" = 0 ]; then
    printf '%s\n' "$COMMIT" > "$STATE/build.commit"
  fi
}

# ---------- 源码包与远程源码分发 ----------
stage_source() {
  if [ "$REBUILD" = 0 ] && stage_done source && [ -f "$DIST/$SOURCE_TAR" ] && [ -f "$DIST/SHA256SUMS-source.txt" ]; then
    log "源码包已存在，跳过"
    return
  fi
  log "生成源码包 $SOURCE_TAR"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] git archive --format=tar.gz --prefix=relayup-${TAG}/ -o $DIST/$SOURCE_TAR $REF"
    mark_done source
    return
  fi
  git archive --format=tar.gz --prefix="relayup-${TAG}/" -o "$DIST/$SOURCE_TAR" "$REF"
  (cd "$DIST" && shasum -a 256 "$SOURCE_TAR" > SHA256SUMS-source.txt)
  mark_done source
}

prepare_remotes() {
  local src_tar src_zip src_sha src_count
  src_tar="$(mktemp "${TMPDIR:-/tmp}/relayup-src.XXXXXX")"
  src_zip="${src_tar}.zip"
  src_count="$(git ls-tree -r --name-only "$REF" | wc -l | tr -d ' ')"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] git archive $REF -> $src_tar / $src_zip（$src_count 个文件）"
    echo "[dry-run] scp $src_zip + scripts/remote/extract-source.ps1 $WIN_HOST:D:/build/"
    echo "[dry-run] ssh $WIN_HOST powershell -File extract-source.ps1（校验 SHA256 与文件数后 Expand-Archive）"
    echo "[dry-run] ssh $LINUX_HOST 清理并流式解包 ~/build/relayup-$TAG，随后校验文件数"
    rm -f "$src_tar" "$src_zip"
    return
  fi
  git archive --format=tar.gz -o "$src_tar" "$REF"
  git archive --format=zip -o "$src_zip" "$REF"
  src_sha="$(shasum -a 256 "$src_zip" | awk '{print $1}')"
  ssh "${SSH_OPTS[@]}" "$WIN_HOST" "if not exist D:\\build mkdir D:\\build"
  scp -q "${SCP_OPTS[@]}" "$src_zip" "$WIN_HOST:D:/build/relayup-$TAG-src.zip"
  scp -q "${SCP_OPTS[@]}" scripts/remote/extract-source.ps1 "$WIN_HOST:D:/build/relayup-extract-source.ps1"
  ssh "${SSH_OPTS[@]}" "$WIN_HOST" \
    "powershell -NoProfile -ExecutionPolicy Bypass -File D:\\build\\relayup-extract-source.ps1 -Archive D:\\build\\relayup-$TAG-src.zip -Destination D:\\build\\relayup-$TAG -ExpectedSha256 $src_sha -ExpectedFiles $src_count"
  ssh "${SSH_OPTS[@]}" "$LINUX_HOST" \
    "rm -rf ~/build/relayup-$TAG && mkdir -p ~/build/relayup-$TAG && tar -xzf - -C ~/build/relayup-$TAG" < "$src_tar"
  ssh "${SSH_OPTS[@]}" "$LINUX_HOST" \
    "test -f ~/build/relayup-$TAG/CMakeLists.txt && [ \"\$(find ~/build/relayup-$TAG -type f | wc -l)\" -eq $src_count ]" \
    || die "Linux 源码解包不完整（文件数与 $src_count 不一致）"
  rm -f "$src_tar" "$src_zip"
}

# ---------- 三平台构建 ----------
stage_build() {
  local mac_ready=0 win_ready=0 linux_ready=0
  if [ "$REBUILD" = 1 ] && [ "$SKIP_BUILD" = 0 ]; then
    mac_ready=0; win_ready=0; linux_ready=0
  else
    if [ -f "$DIST/$MAC_TAR" ] && [ -f "$DIST/$MAC_DMG" ] && [ -f "$DIST/SHA256SUMS-macos.txt" ]; then mac_ready=1; fi
    if [ -f "$DIST/$WIN_ZIP" ] && [ -f "$DIST/SHA256SUMS-windows.txt" ]; then win_ready=1; fi
    if [ -f "$DIST/$LINUX_TAR" ] && [ -f "$DIST/SHA256SUMS-linux.txt" ]; then linux_ready=1; fi
  fi

  if [ "$REBUILD" = 0 ] && stage_done build && [ "$mac_ready" = 1 ] && [ "$win_ready" = 1 ] && [ "$linux_ready" = 1 ]; then
    log "三平台产物已存在，跳过构建"
    return
  fi
  if [ "$SKIP_BUILD" = 1 ]; then
    if [ "$DRY_RUN" = 1 ]; then mark_done build; return; fi
    [ "$mac_ready" = 1 ] && [ "$win_ready" = 1 ] && [ "$linux_ready" = 1 ] \
      || die "--skip-build 但产物不完整"
    mark_done build
    record_build_commit
    return
  fi

  if [ "$win_ready" = 0 ] || [ "$linux_ready" = 0 ] || [ "$DRY_RUN" = 1 ]; then
    prepare_remotes
  fi

  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] ssh $WIN_HOST: powershell -File scripts\\remote\\build-windows.ps1 -Version $TAG -Commit $COMMIT"
    echo "[dry-run] ssh $LINUX_HOST: bash scripts/remote/build-linux.sh --version $TAG --commit $COMMIT"
    echo "[dry-run] scripts/package-macos.sh --output $DIST   # 签名+公证硬门禁"
    echo "[dry-run] 回拉 out/* 到 $DIST"
    mark_done build
    return
  fi

  log "并行构建：Windows / Linux / macOS（macOS 含签名与公证）"
  local win_pid="" linux_pid="" mac_pid=""
  local win_rc=0 linux_rc=0 mac_rc=0

  if [ "$win_ready" = 0 ]; then
    ssh "${SSH_OPTS[@]}" "$WIN_HOST" \
      "cd /d D:\\build\\relayup-$TAG && powershell -NoProfile -ExecutionPolicy Bypass -File scripts\\remote\\build-windows.ps1 -Version $TAG -Commit $COMMIT -Out D:/build/relayup-$TAG/out" \
      >"$LOGS/windows.log" 2>&1 &
    win_pid=$!
  else
    log "Windows 产物已存在，跳过"
  fi

  if [ "$linux_ready" = 0 ]; then
    ssh "${SSH_OPTS[@]}" "$LINUX_HOST" \
      "cd ~/build/relayup-$TAG && bash scripts/remote/build-linux.sh --version $TAG --commit $COMMIT --out ~/build/relayup-$TAG/out" \
      >"$LOGS/linux.log" 2>&1 &
    linux_pid=$!
  else
    log "Linux 产物已存在，跳过"
  fi

  if [ "$mac_ready" = 0 ]; then
    scripts/package-macos.sh --version "$TAG" --output "$DIST" >"$LOGS/macos.log" 2>&1 &
    mac_pid=$!
  else
    log "macOS 产物已存在，跳过"
  fi

  if [ -n "$win_pid" ] && ! wait "$win_pid"; then win_rc=$?; fi
  if [ -n "$linux_pid" ] && ! wait "$linux_pid"; then linux_rc=$?; fi
  if [ -n "$mac_pid" ] && ! wait "$mac_pid"; then mac_rc=$?; fi

  if [ "$win_rc" != 0 ] || [ "$linux_rc" != 0 ] || [ "$mac_rc" != 0 ]; then
    echo "--- windows.log ---" >&2; tail -30 "$LOGS/windows.log" >&2 || true
    echo "--- linux.log ---" >&2; tail -30 "$LOGS/linux.log" >&2 || true
    echo "--- macos.log ---" >&2; tail -30 "$LOGS/macos.log" >&2 || true
    die "构建失败（windows=$win_rc linux=$linux_rc macos=${mac_rc}）"
  fi

  if [ "$win_ready" = 0 ] || [ "$linux_ready" = 0 ]; then
    log "回拉远程产物"
  fi
  if [ "$win_ready" = 0 ]; then
    ssh "${SSH_OPTS[@]}" "$WIN_HOST" \
      "cd /d D:\\build\\relayup-$TAG\\out && tar -cf - ." | tar -xf - -C "$DIST"
  fi
  if [ "$linux_ready" = 0 ]; then
    ssh "${SSH_OPTS[@]}" "$LINUX_HOST" \
      "cd ~/build/relayup-$TAG/out && tar -cf - ." | tar -xf - -C "$DIST"
  fi

  need_assets "$MAC_TAR" "$MAC_DMG" "$WIN_ZIP" "$LINUX_TAR" || die "回拉后产物不完整"
  mark_done build
  record_build_commit
}

# ---------- SDK 打包 ----------
# 三平台 SDK 统一调用 scripts/package-sdk.sh / package-sdk.ps1（与 CI 同一入口），
# 本地发布路径不再遗漏 SDK。macOS 复用 package-macos.sh 的 build-release；
# Linux/Windows 复用在构建机上完成的 build-release，仅执行 install + 归档。
stage_sdk() {
  local mac_ready=0 win_ready=0 linux_ready=0
  if [ "$REBUILD" = 0 ]; then
    if [ -f "$DIST/$MAC_SDK" ] && [ -f "$DIST/$SDK_SUM_MAC" ]; then mac_ready=1; fi
    if [ -f "$DIST/$WIN_SDK" ] && [ -f "$DIST/$SDK_SUM_WIN" ]; then win_ready=1; fi
    if [ -f "$DIST/$LINUX_SDK" ] && [ -f "$DIST/$SDK_SUM_LINUX" ]; then linux_ready=1; fi
  fi

  if [ "$REBUILD" = 0 ] && stage_done sdk && [ "$mac_ready" = 1 ] && [ "$win_ready" = 1 ] && [ "$linux_ready" = 1 ]; then
    log "三平台 SDK 已存在，跳过"
    return
  fi
  if [ "$SKIP_BUILD" = 1 ]; then
    if [ "$DRY_RUN" = 1 ]; then mark_done sdk; return; fi
    [ "$mac_ready" = 1 ] && [ "$win_ready" = 1 ] && [ "$linux_ready" = 1 ] \
      || die "--skip-build 但 SDK 产物不完整"
    mark_done sdk
    return
  fi

  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] scripts/package-sdk.sh --no-build --build-dir build-release --output $DIST --version $TAG --platform macos --arch $MAC_ARCH --commit $COMMIT"
    echo "[dry-run] ssh $LINUX_HOST: bash scripts/package-sdk.sh --no-build --build-dir build-release --output out --version $TAG --platform linux --arch $LINUX_ARCH --commit $COMMIT"
    echo "[dry-run] ssh $WIN_HOST: powershell -File scripts\\package-sdk.ps1 -NoBuild -BuildDir build-release -Output out -Version $TAG -Arch x64 -Commit $COMMIT"
    echo "[dry-run] 回拉 SDK 三个包与 SHA256SUMS-sdk-*.txt"
    mark_done sdk
    return
  fi

  log "打包 SDK：macOS（本机）/ Linux / Windows（远程，统一调用 package-sdk）"
  if [ "$mac_ready" = 0 ]; then
    local mac_sdk_args=(--build-dir build-release --output "$DIST" --version "$TAG" \
      --platform macos --arch "$MAC_ARCH" --commit "$COMMIT")
    if [ -d "build-release" ]; then mac_sdk_args=(--no-build "${mac_sdk_args[@]}"); fi
    scripts/package-sdk.sh "${mac_sdk_args[@]}" >"$LOGS/sdk-macos.log" 2>&1 || {
      tail -30 "$LOGS/sdk-macos.log" >&2 || true
      die "macOS SDK 打包失败"
    }
  else
    log "macOS SDK 已存在，跳过"
  fi

  local win_pid="" linux_pid="" win_rc=0 linux_rc=0
  if [ "$win_ready" = 0 ]; then
    ssh "${SSH_OPTS[@]}" "$WIN_HOST" \
      "cd /d D:\\build\\relayup-$TAG && powershell -NoProfile -ExecutionPolicy Bypass -File scripts\\package-sdk.ps1 -NoBuild -BuildDir build-release -Output out -Version $TAG -Arch x64 -Commit $COMMIT" \
      >"$LOGS/sdk-windows.log" 2>&1 &
    win_pid=$!
  else
    log "Windows SDK 已存在，跳过"
  fi
  if [ "$linux_ready" = 0 ]; then
    ssh "${SSH_OPTS[@]}" "$LINUX_HOST" \
      "cd ~/build/relayup-$TAG && bash scripts/package-sdk.sh --no-build --build-dir build-release --output out --version $TAG --platform linux --arch $LINUX_ARCH --commit $COMMIT" \
      >"$LOGS/sdk-linux.log" 2>&1 &
    linux_pid=$!
  else
    log "Linux SDK 已存在，跳过"
  fi
  if [ -n "$win_pid" ] && ! wait "$win_pid"; then win_rc=$?; fi
  if [ -n "$linux_pid" ] && ! wait "$linux_pid"; then linux_rc=$?; fi
  if [ "$win_rc" != 0 ] || [ "$linux_rc" != 0 ]; then
    echo "--- sdk-windows.log ---" >&2; tail -30 "$LOGS/sdk-windows.log" >&2 || true
    echo "--- sdk-linux.log ---" >&2; tail -30 "$LOGS/sdk-linux.log" >&2 || true
    die "SDK 打包失败（windows=$win_rc linux=$linux_rc）"
  fi

  if [ "$win_ready" = 0 ]; then
    scp -q "${SCP_OPTS[@]}" \
      "$WIN_HOST:D:/build/relayup-$TAG/out/$WIN_SDK" \
      "$WIN_HOST:D:/build/relayup-$TAG/out/$SDK_SUM_WIN" "$DIST"
  fi
  if [ "$linux_ready" = 0 ]; then
    scp -q "${SCP_OPTS[@]}" \
      "$LINUX_HOST:build/relayup-$TAG/out/$LINUX_SDK" \
      "$LINUX_HOST:build/relayup-$TAG/out/$SDK_SUM_LINUX" "$DIST"
  fi

  need_assets "$MAC_SDK" "$LINUX_SDK" "$WIN_SDK" \
    "$SDK_SUM_MAC" "$SDK_SUM_LINUX" "$SDK_SUM_WIN" || die "SDK 回拉后产物不完整"
  mark_done sdk
}

stage_checksums() {
  if [ "$REBUILD" = 0 ] && stage_done checksums && [ -f "$DIST/SHA256SUMS-all.txt" ]; then
    log "汇总校验和已存在，跳过"
    return
  fi
  log "生成汇总校验和"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] sha256 $MAC_TAR $MAC_DMG $WIN_ZIP $LINUX_TAR $SOURCE_TAR $MAC_SDK $LINUX_SDK $WIN_SDK > SHA256SUMS-all.txt"
    mark_done checksums
    return
  fi
  (
    cd "$DIST"
    tmp_sum="$(mktemp "${TMPDIR:-/tmp}/relayup-sums.XXXXXX")"
    for sums in SHA256SUMS-macos.txt SHA256SUMS-windows.txt SHA256SUMS-linux.txt SHA256SUMS-source.txt \
                "$SDK_SUM_MAC" "$SDK_SUM_LINUX" "$SDK_SUM_WIN"; do
      tr -d '\r' < "$sums" > "$tmp_sum"
      if ! shasum -a 256 -c "$tmp_sum"; then
        rm -f "$tmp_sum"
        exit 1
      fi
    done
    rm -f "$tmp_sum"
    shasum -a 256 "$MAC_TAR" "$MAC_DMG" "$WIN_ZIP" "$LINUX_TAR" "$SOURCE_TAR" \
      "$MAC_SDK" "$LINUX_SDK" "$WIN_SDK" > SHA256SUMS-all.txt
  ) || die "平台校验和校验失败；产物可能损坏或被替换"
  need_assets "$MAC_TAR" "$MAC_DMG" "$WIN_ZIP" "$LINUX_TAR" "$SOURCE_TAR" \
    "$MAC_SDK" "$LINUX_SDK" "$WIN_SDK" \
    "SHA256SUMS-macos.txt" "SHA256SUMS-windows.txt" "SHA256SUMS-linux.txt" \
    "SHA256SUMS-source.txt" "$SDK_SUM_MAC" "$SDK_SUM_LINUX" "$SDK_SUM_WIN" \
    "SHA256SUMS-all.txt" || die "校验和生成后资产不完整"
  mark_done checksums
}

# ---------- 发行说明 ----------
stage_notes() {
  if stage_done notes && [ -f "$DIST/RELEASE_NOTES.md" ]; then
    log "发行说明已存在，跳过"
    return
  fi
  log "准备发行说明"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] 写入 $DIST/RELEASE_NOTES.md"
    mark_done notes
    return
  fi
  mkdir -p "$DIST"
  if [ -n "$NOTES_SRC" ]; then
    [ -f "$NOTES_SRC" ] || die "指定的发行说明不存在: $NOTES_SRC"
    cp "$NOTES_SRC" "$DIST/RELEASE_NOTES.md"
  elif [ -f "docs/release-notes/$TAG.md" ]; then
    cp "docs/release-notes/$TAG.md" "$DIST/RELEASE_NOTES.md"
  else
    local prev
    prev="$(git describe --tags --abbrev=0 "$REF^" 2>/dev/null || true)"
    {
      echo "# relayup $TAG"
      echo
      echo "$(date +%F)"
      echo
      echo "## 提交"
      if [ -n "$prev" ]; then
        git log --no-merges --pretty='- %s' "$prev..$REF"
      else
        git log -20 --no-merges --pretty='- %s' "$REF"
      fi
    } > "$DIST/RELEASE_NOTES.md"
  fi
  mark_done notes
}

# ---------- GitHub ----------
gh_asset_table() {
  gh release view "$TAG" --repo "$GH_REPO" --json assets \
    --jq '.assets[] | "\(.name)\t\(.size)"'
}

verify_gh_assets() {
  local table
  table="$(gh_asset_table)"
  local f name size actual
  for f in "${ASSETS[@]}"; do
    name="$(basename "$f")"
    [ -f "$DIST/$f" ] || die "本地缺少 $f"
    size="$(stat -f%z "$DIST/$f")"
    actual="$(printf '%s\n' "$table" | awk -F '\t' -v n="$name" '$1 == n { print $2; exit }')"
    [ -n "$actual" ] || die "GitHub 缺少资产 $name"
    [ "$actual" = "$size" ] || die "GitHub 资产 $name 大小不一致（远端 $actual / 本地 ${size}）"
  done
  echo "GitHub 资产校验通过（${#ASSETS[@]} 个）"
}

stage_github() {
  if stage_done github; then
    log "GitHub 已发布，跳过"
    return
  fi
  log "发布 GitHub（draft → 上传校验 → publish）"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] gh release create $TAG --draft --repo $GH_REPO --notes-file $DIST/RELEASE_NOTES.md"
    echo "[dry-run] gh release upload $TAG <${#ASSETS[@]} 个资产> --clobber --repo $GH_REPO"
    echo "[dry-run] 校验资产名称/大小后 gh release edit $TAG --draft=false"
    mark_done github
    return
  fi
  export GH_TOKEN
  local files=()
  local name
  for name in "${ASSETS[@]}"; do files+=("$DIST/$name"); done
  if gh release view "$TAG" --repo "$GH_REPO" >/dev/null 2>&1; then
    gh release upload "$TAG" "${files[@]}" --clobber --repo "$GH_REPO"
  else
    gh release create "$TAG" --draft --title "$TAG" \
      --notes-file "$DIST/RELEASE_NOTES.md" --repo "$GH_REPO"
    gh release upload "$TAG" "${files[@]}" --clobber --repo "$GH_REPO"
  fi
  verify_gh_assets
  gh release edit "$TAG" --draft=false --repo "$GH_REPO"
  mark_done github
}

# ---------- Gitee ----------
gitee_api() { printf 'https://gitee.com/api/v5/repos/%s' "$GITEE_REPO"; }

gitee_find_release_id() {
  local resp
  resp="$(curl -sS --max-time 60 "$(gitee_api)/releases/tags/${TAG}?access_token=${GITEE_TOKEN}" 2>/dev/null || true)"
  printf '%s' "$resp" | python3 -c 'import json,sys
try:
    print(json.loads(sys.stdin.read() or "{}").get("id", ""))
except Exception:
    print("")'
}

gitee_release_id() {
  local api resp rid
  api="$(gitee_api)"
  resp="$(curl -sS --max-time 60 -X POST "$api/releases" \
    --data-urlencode "access_token=${GITEE_TOKEN}" \
    --data-urlencode "tag_name=${TAG}" \
    --data-urlencode "name=${TAG}" \
    --data-urlencode "target_commitish=${COMMIT}" \
    --data-urlencode "prerelease=false" \
    --data-urlencode "body@${DIST}/RELEASE_NOTES.md" 2>/dev/null || true)"
  rid="$(printf '%s' "$resp" | python3 -c 'import json,sys
try:
    print(json.loads(sys.stdin.read() or "{}").get("id", ""))
except Exception:
    print("")')"
  if [ -z "$rid" ]; then
    resp="$(curl -sS --max-time 60 "$api/releases/tags/${TAG}?access_token=${GITEE_TOKEN}" 2>/dev/null || true)"
    rid="$(printf '%s' "$resp" | python3 -c 'import json,sys
try:
    print(json.loads(sys.stdin.read() or "{}").get("id", ""))
except Exception:
    print("")')"
  fi
  [ -n "$rid" ] || return 1
  printf '%s' "$rid"
}

upload_gitee_asset() {
  local rid="$1" file="$2" name code resp
  name="$(basename "$file")"
  resp="$(mktemp "${TMPDIR:-/tmp}/gitee-upload.XXXXXX")"
  # 上传是 POST，非幂等：不自动重试，失败后由 --resume 先删除同名附件再重传。
  if ! code="$(curl -sS --max-time 600 -o "$resp" -w '%{http_code}' -X POST \
      "$(gitee_api)/releases/${rid}/attach_files" \
      -F "access_token=${GITEE_TOKEN}" -F "file=@${file}")"; then
    echo "Gitee 上传 ${name} 请求失败" >&2
    cat "$resp" >&2 || true
    rm -f "$resp"
    return 1
  fi
  if [ "$code" != "201" ]; then
    echo "Gitee 上传 ${name} 失败 HTTP ${code}；--resume 会先删除同名附件再重传" >&2
    cat "$resp" >&2 || true
    rm -f "$resp"
    return 1
  fi
  rm -f "$resp"
  return 0
}

verify_gitee_assets() {
  local api listing name size actual rid
  api="$(gitee_api)"
  rid="$(gitee_find_release_id)"
  [ -n "$rid" ] || die "无法查询 Gitee 发行版 $TAG"
  listing="$(curl -sS --max-time 60 "$api/releases/${rid}/attach_files?access_token=${GITEE_TOKEN}&per_page=100")"
  for name in "${ASSETS[@]}"; do
    size="$(stat -f%z "$DIST/$name")"
    actual="$(printf '%s\n' "$listing" | python3 -c '
import json, sys
name = sys.argv[1]
try:
    assets = json.loads(sys.stdin.read() or "[]")
except Exception:
    assets = []
for a in assets:
    if a.get("name") == name:
        print(a.get("size", ""))
        break
' "$name")"
    [ -n "$actual" ] || die "Gitee 缺少资产 $name"
    if [ -n "$actual" ] && [ "$actual" != "$size" ]; then
      die "Gitee 资产 $name 大小不一致（远端 $actual / 本地 ${size}）"
    fi
  done
  echo "Gitee 资产校验通过（${#ASSETS[@]} 个）"
}

stage_gitee() {
  if stage_done gitee; then
    log "Gitee 已发布，跳过"
    return
  fi
  log "发布 Gitee（删除同名附件 → 上传 → 校验 HTTP 201）"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] POST $(gitee_api)/releases（tag=${TAG}，body 取自 RELEASE_NOTES.md）"
    echo "[dry-run] 逐个删除同名附件后上传 ${#ASSETS[@]} 个文件，期望 HTTP 201"
    echo "[dry-run] 校验远端附件名称/大小"
    mark_done gitee
    return
  fi

  local rid api listing ids name id del_code
  rid="$(gitee_release_id)" || die "无法创建或获取 Gitee 发行版 $TAG"
  log "Gitee release id=${rid}"
  api="$(gitee_api)"

  listing="$(curl -sS --max-time 60 "$api/releases/${rid}/attach_files?access_token=${GITEE_TOKEN}&per_page=100")"
  ids="$(mktemp "${TMPDIR:-/tmp}/gitee-assets.XXXXXX")"
  printf '%s\n' "$listing" | python3 -c '
import json, sys
try:
    assets = json.loads(sys.stdin.read() or "[]")
except Exception:
    assets = []
for a in assets:
    print("%s\t%s" % (a.get("id", ""), a.get("name", "")))
' > "$ids"

  for name in "${ASSETS[@]}"; do
    while IFS=$'\t' read -r id aname; do
      [ -n "$id" ] || continue
      if [ "$aname" = "$name" ]; then
        del_code="$(curl -sS --max-time 60 -o /dev/null -w '%{http_code}' -X DELETE \
          "$api/releases/${rid}/attach_files/${id}?access_token=${GITEE_TOKEN}")" \
          || die "Gitee 删除附件 $name 请求失败"
        case "$del_code" in
          200|204|404) ;;
          *) die "Gitee 删除附件 $name 失败 HTTP $del_code" ;;
        esac
      fi
    done < "$ids"
    upload_gitee_asset "$rid" "$DIST/$name" || die "Gitee 上传失败: $name"
  done
  rm -f "$ids"
  verify_gitee_assets
  stage_notes
  mark_done gitee
}

# ---------- 发布后校验 ----------
download_verify() {
  local tmpd
  tmpd="$(mktemp -d "${TMPDIR:-/tmp}/relayup-verify.XXXXXX")"
  mkdir -p "$tmpd/gh"
  log "下载并比对 GitHub / Gitee 资产（${tmpd}）"
  local name local_sum sum url attempt rid
  rid="$(gitee_find_release_id)"
  [ -n "$rid" ] || die "无法查询 Gitee 发行版 $TAG"
  for name in "${ASSETS[@]}"; do
    local_sum="$(shasum -a 256 "$DIST/$name" | awk '{print $1}')"
    gh release download "$TAG" --repo "$GH_REPO" --pattern "$name" --dir "$tmpd/gh" --clobber
    sum="$(shasum -a 256 "$tmpd/gh/$name" | awk '{print $1}')"
    [ "$sum" = "$local_sum" ] || die "GitHub 资产 $name 校验失败"
    url="$(curl -sS --max-time 60 "$(gitee_api)/releases/${rid}/attach_files?access_token=${GITEE_TOKEN}&per_page=100" \
      | python3 -c '
import json, sys
name = sys.argv[1]
assets = json.loads(sys.stdin.read() or "[]")
for a in assets:
    if a.get("name") == name:
        print(a.get("browser_download_url", ""))
        break
' "$name")"
    if [ -z "$url" ]; then
      url="https://gitee.com/${GITEE_REPO}/releases/download/${TAG}/${name}"
    fi
    for attempt in 1 2 3; do
      if curl -sSL --max-time 600 -o "$tmpd/gitee-$name" "$url"; then break; fi
      if [ "$attempt" = 3 ]; then die "下载 Gitee 资产失败: $name"; fi
      sleep $((attempt * 10))
    done
    sum="$(shasum -a 256 "$tmpd/gitee-$name" | awk '{print $1}')"
    [ "$sum" = "$local_sum" ] || die "Gitee 资产 $name 校验失败"
  done
  rm -rf "$tmpd"
}

stage_verify() {
  if stage_done verify; then
    log "发布后校验已通过，跳过"
    return
  fi
  log "发布后校验"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] 从 GitHub 与 Gitee 下载 ${#ASSETS[@]} 个资产并与本地 SHA256 比对"
    mark_done verify
    return
  fi
  download_verify
  mark_done verify
}

stage_source
stage_build
stage_sdk
stage_checksums
stage_notes

if [ "$BUILD_ONLY" = 1 ]; then
  log "构建完成（--build-only），未打 tag、未发布"
  ls -lh "$DIST" | sed -n '1,20p'
  exit 0
fi

stage_github
stage_gitee
stage_verify

log "完成：$TAG"
if [ "$DRY_RUN" = 1 ]; then
  echo "dry-run 通过：以上命令未执行，未创建 tag、未推送、未发布。"
else
  echo "GitHub: https://github.com/$GH_REPO/releases/tag/$TAG"
  echo "Gitee:  https://gitee.com/$GITEE_REPO/releases/tag/$TAG"
fi
