#!/usr/bin/env bash
# 发布前预检：版本号一致性、tag 状态、双远端（origin=Gitee / github=GitHub）同步状态。
# 只读检查，不创建 tag、不推送、不发布。
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/preflight-release.sh [选项]

选项:
  --allow-dirty     允许已跟踪文件存在未提交改动（默认失败）
  --allow-unpushed  允许本地 HEAD 领先远端 main（默认失败）
  --offline         仅跳过远端 main/tag 查询；签名与公证凭据仍强制校验
  --require-notes   要求 docs/release-notes/v<版本>.md 必须存在（默认仅警告）

检查项:
  1. 工作区是否干净、当前分支是否 main
  2. Cargo.toml 版本格式、Cargo.lock 版本是否一致
  3. README / docs / ci.yml 中的版本引用是否已同步
  4. 发行说明 docs/release-notes/v<版本>.md 是否存在
  5. tag v<版本> 是否已存在，以及是否指向 HEAD
  6. origin（Gitee）与 github（GitHub）的 main、tag 是否与本地一致
  7. 必须在本机完成签名与公证校验：Developer ID 证书、notarytool profile、
     codesign/hdiutil/stapler/spctl 任一缺失即失败，没有降级路径

退出码: 0 通过；1 存在失败项；2 参数或环境错误。
EOF
}

ALLOW_DIRTY=0
ALLOW_UNPUSHED=0
OFFLINE=0
REQUIRE_NOTES=0
for arg in "$@"; do
  case "$arg" in
    --allow-dirty) ALLOW_DIRTY=1 ;;
    --allow-unpushed) ALLOW_UNPUSHED=1 ;;
    --offline) OFFLINE=1 ;;
    --require-notes) REQUIRE_NOTES=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "请在 git 仓库内运行" >&2
  exit 2
}
cd "$ROOT"

FAILURES=0
WARNINGS=0
ok()    { printf '  [ok]   %s\n' "$*"; }
warn()  { printf '  [warn] %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
fail()  { printf '  [fail] %s\n' "$*"; FAILURES=$((FAILURES + 1)); }
section() { printf '\n== %s ==\n' "$*"; }

HEAD_SHA="$(git rev-parse HEAD)"

section "工作区"
if git diff --quiet && git diff --cached --quiet; then
  ok "已跟踪文件无未提交改动"
else
  if [ "$ALLOW_DIRTY" = 1 ]; then
    warn "已跟踪文件有未提交改动（--allow-dirty）"
  else
    fail "已跟踪文件有未提交改动；提交或 stash 后重试，或加 --allow-dirty"
  fi
fi
untracked="$(git ls-files --others --exclude-standard | head -5)"
if [ -n "$untracked" ]; then
  warn "存在未跟踪文件（不影响发布，但请确认不会被误打包）: $(printf '%s ' $untracked)"
fi

BRANCH="$(git symbolic-ref --short HEAD 2>/dev/null || echo "(detached)")"
if [ "$BRANCH" = "main" ]; then
  ok "当前分支 main"
else
  warn "当前分支为 ${BRANCH}，发布应基于 main"
fi

section "版本号"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
if [ -z "$VERSION" ]; then
  fail "无法从 Cargo.toml 读取 version"
  VERSION=""
else
  if [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    ok "Cargo.toml 版本 $VERSION"
  else
    fail "Cargo.toml 版本格式无效: $VERSION"
  fi
fi

if [ -n "$VERSION" ]; then
  TAG="v$VERSION"
  LOCK_VERSION="$(awk '/^name = "relayup"$/ { f=1; next } f && /^version = / { print; exit }' Cargo.lock \
    | sed 's/^version = "\(.*\)"$/\1/')"
  if [ "$LOCK_VERSION" = "$VERSION" ]; then
    ok "Cargo.lock 版本 $LOCK_VERSION"
  else
    fail "Cargo.lock 中 relayup 版本为 ${LOCK_VERSION:-<空>}，与 Cargo.toml 的 $VERSION 不一致"
  fi

  check_version_refs() {
    local file="$1" ctx="$2" label="$3"
    local refs v bad=0
    refs="$(grep -oE "$ctx" "$file" \
      | grep -oE '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?' | sort -u)"
    if [ -z "$refs" ]; then
      fail "$file 未找到${label}（先运行 scripts/bump-version.sh）"
      return
    fi
    for v in $refs; do
      if [ "$v" != "$VERSION" ]; then
        fail "$file 的${label}包含 $v，与 Cargo.toml 的 $VERSION 不一致"
        bad=1
      fi
    done
    if [ "$bad" = 0 ]; then
      ok "$file ${label} = $VERSION"
    fi
  }

  check_version_refs README.md \
    'Rust crate 为 [0-9][0-9A-Za-z.-]*|v[0-9][0-9A-Za-z.-]*|relayup-[0-9][0-9A-Za-z.-]*\.crate|crate [0-9][0-9A-Za-z.-]* 的 MSRV|本次 [0-9][0-9A-Za-z.-]* 采用' \
    '版本声明'
  check_version_refs docs/v2-protocol.md \
    'Rust crate [0-9][0-9A-Za-z.-]*|Rust [0-9][0-9A-Za-z.-]*|crate 版本为 [0-9][0-9A-Za-z.-]*' \
    '版本声明'
  check_version_refs .github/workflows/ci.yml \
    'relayup-[0-9][0-9A-Za-z.-]*' \
    'crate 版本引用'

  CRATE_VERSION="$(grep -oE 'relayup-[0-9]+\.[0-9]+\.[0-9]+\.crate' .github/workflows/ci.yml \
    | head -1 | sed -E 's/^relayup-(.*)\.crate$/\1/')"
  if [ "$CRATE_VERSION" = "$VERSION" ]; then
    ok "ci.yml crate 版本 $CRATE_VERSION"
  else
    fail "ci.yml crate 版本为 ${CRATE_VERSION:-<未找到>}，与 $VERSION 不一致"
  fi

  NOTES="docs/release-notes/${TAG}.md"
  if [ -f "$NOTES" ]; then
    ok "发行说明 $NOTES"
  elif [ "$REQUIRE_NOTES" = 1 ]; then
    fail "缺少发行说明 $NOTES"
  else
    warn "缺少发行说明 ${NOTES}；发布前应补齐（见 docs/release-notes/README.md）"
  fi
fi

section "tag"
if [ -n "$VERSION" ]; then
  if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
    TAG_SHA="$(git rev-list -n1 "$TAG")"
    if [ "$TAG_SHA" = "$HEAD_SHA" ]; then
      ok "tag $TAG 指向 HEAD"
      if [ "$(git cat-file -t "$TAG")" = "tag" ]; then
        ok "tag $TAG 为 annotated"
      else
        warn "tag $TAG 为 lightweight，建议使用 annotated tag"
      fi
    else
      fail "tag $TAG 指向 ${TAG_SHA:0:7}，与 HEAD ${HEAD_SHA:0:7} 不同；该版本可能已发布，请先 bump 版本"
    fi
  else
    ok "tag $TAG 尚未创建（发布时创建 annotated tag）"
  fi
fi

section "远端"
REMOTES=(origin github)
for r in "${REMOTES[@]}"; do
  if ! url="$(git remote get-url "$r" 2>/dev/null)"; then
    fail "缺少远端 $r"
    continue
  fi
  ok "远端 $r = $url"
  case "$r:$url" in
    origin:*gitee*) ;;
    github:*github*) ;;
    *) warn "远端 $r 指向 ${url}，与约定（origin=Gitee, github=GitHub）不符" ;;
  esac

  if [ "$OFFLINE" = 1 ]; then
    warn "已跳过 $r 远端查询（--offline）"
    continue
  fi

  if ! ls_out="$(git ls-remote --heads "$r" refs/heads/main 2>&1)"; then
    fail "无法读取 $r/main（网络或权限问题）；可加 --offline 跳过"
    continue
  fi
  REMOTE_MAIN="$(printf '%s\n' "$ls_out" | awk '{print $1}' | head -1)"
  if [ -z "$REMOTE_MAIN" ]; then
    fail "$r 上没有 main 分支"
  elif [ "$REMOTE_MAIN" = "$HEAD_SHA" ]; then
    ok "$r/main = HEAD"
  elif [ "$ALLOW_UNPUSHED" = 1 ]; then
    warn "$r/main = ${REMOTE_MAIN:0:7}，本地 HEAD = ${HEAD_SHA:0:7}（--allow-unpushed）"
  else
    fail "$r/main = ${REMOTE_MAIN:0:7} ≠ 本地 HEAD = ${HEAD_SHA:0:7}；先推送，或加 --allow-unpushed"
  fi

  if [ -n "$VERSION" ] && git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
    if ! tag_out="$(git ls-remote --tags "$r" "refs/tags/$TAG" "refs/tags/$TAG^{}" 2>&1)"; then
      fail "无法读取 $r 上的 tag $TAG"
      continue
    fi
    REMOTE_TAG_SHA="$(printf '%s\n' "$tag_out" | awk '/\^\{\}$/ { print $1; exit }')"
    if [ -z "$REMOTE_TAG_SHA" ]; then
      REMOTE_TAG_SHA="$(printf '%s\n' "$tag_out" | awk -v ref="refs/tags/$TAG" '$2 == ref { print $1; exit }')"
    fi
    if [ -z "$REMOTE_TAG_SHA" ]; then
      if [ "$ALLOW_UNPUSHED" = 1 ]; then
        warn "$r 上尚无 tag ${TAG}（--allow-unpushed）"
      else
        fail "$r 上尚无 tag ${TAG}；先推送 tag"
      fi
    elif [ "$REMOTE_TAG_SHA" = "$HEAD_SHA" ]; then
      ok "$r tag $TAG = HEAD"
    else
      fail "$r tag $TAG 指向 ${REMOTE_TAG_SHA:0:7}，与 HEAD ${HEAD_SHA:0:7} 不同"
    fi
  fi
done

section "签名与公证"
if [ "$(uname -s)" != "Darwin" ]; then
  fail "发布必须在 macOS 编排机上执行（需要 codesign/notarytool/stapler/spctl）；当前系统为 $(uname -s)"
else
  SIGN_TOOLS_OK=1
  for c in codesign xcrun hdiutil security; do
    if command -v "$c" >/dev/null 2>&1; then
      ok "工具 $c"
    else
      fail "缺少工具 $c"
      SIGN_TOOLS_OK=0
    fi
  done
  if xcrun --find stapler >/dev/null 2>&1; then
    ok "工具 xcrun stapler"
  else
    fail "缺少工具 xcrun stapler"
    SIGN_TOOLS_OK=0
  fi
  if command -v spctl >/dev/null 2>&1 || [ -x /usr/sbin/spctl ]; then
    ok "工具 spctl"
  else
    fail "缺少工具 spctl"
    SIGN_TOOLS_OK=0
  fi

  SIGN_IDENTITY="${RELAYUP_SIGN_IDENTITY:-}"
  if [ -z "$SIGN_IDENTITY" ]; then
    SIGN_IDENTITY="$(security find-identity -v -p codesigning 2>/dev/null \
      | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -1)"
  fi
  if [ -n "$SIGN_IDENTITY" ]; then
    if security find-identity -v -p codesigning 2>/dev/null | grep -Fq "$SIGN_IDENTITY"; then
      ok "签名证书 $SIGN_IDENTITY"
    else
      fail "签名证书不可用: $SIGN_IDENTITY"
    fi
  elif [ "$SIGN_TOOLS_OK" = 1 ]; then
    fail "未找到 Developer ID Application 证书；用 security find-identity -v -p codesigning 查看"
  fi

  NOTARY_PROFILE="${RELAYUP_NOTARY_PROFILE:-notary-shared}"
  if xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1; then
    ok "notarytool profile $NOTARY_PROFILE 可用"
  else
    fail "notarytool profile $NOTARY_PROFILE 不可用；配置: xcrun notarytool store-credentials $NOTARY_PROFILE --apple-id <AppleID> --team-id <TEAMID> --password <App专用密码>"
  fi
fi

section "结果"
printf '失败 %d 项，警告 %d 项\n' "$FAILURES" "$WARNINGS"
if [ "$FAILURES" -gt 0 ]; then
  echo "预检未通过，请修复上面的 [fail] 项后重试。"
  exit 1
fi
echo "预检通过。下一步：构建三平台产物并发布。"
