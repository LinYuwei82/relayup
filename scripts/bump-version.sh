#!/usr/bin/env bash
# 版本号 bump：以 Cargo.toml 的 [package] version 为唯一事实源，
# 同步仓库内所有引用该版本号的位置。不创建 tag、不提交、不推送。
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/bump-version.sh <新版本号> [--dry-run]

示例:
  scripts/bump-version.sh 0.2.5
  scripts/bump-version.sh v0.2.5 --dry-run

同步文件:
  Cargo.toml
  Cargo.lock
  README.md
  docs/v2-protocol.md
  .github/workflows/ci.yml

不做: 创建 git tag、提交、推送、生成发行说明。
EOF
}

NEW_VERSION=""
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "未知参数: $arg" >&2; usage >&2; exit 2 ;;
    *)
      if [ -n "$NEW_VERSION" ]; then
        echo "只接受一个版本号，多余参数: $arg" >&2
        exit 2
      fi
      NEW_VERSION="$arg"
      ;;
  esac
done

[ -n "$NEW_VERSION" ] || { usage >&2; exit 2; }

if [ "${NEW_VERSION#v}" != "$NEW_VERSION" ]; then
  NEW_VERSION="${NEW_VERSION#v}"
  echo "提示: 已去掉 tag 前缀 v，使用 $NEW_VERSION" >&2
fi

if ! [[ "$NEW_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "版本号格式无效: ${NEW_VERSION}（应为 X.Y.Z 或 X.Y.Z-预发布）" >&2
  exit 2
fi

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "请在 git 仓库内运行" >&2
  exit 2
}
cd "$ROOT"

CURRENT="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
[ -n "$CURRENT" ] || { echo "无法从 Cargo.toml 读取当前版本" >&2; exit 1; }

if [ "$CURRENT" = "$NEW_VERSION" ]; then
  echo "当前已是 ${CURRENT}，无需修改。"
  exit 0
fi

FILES=(
  Cargo.toml
  Cargo.lock
  README.md
  docs/v2-protocol.md
  .github/workflows/ci.yml
)

# 只替换已知的版本声明位置，避免误改正文中恰好相同的版本字符串。
apply_bump() {
  local kind="$1" file="$2"
  case "$kind" in
    Cargo.toml)
      perl -pi -e "s/^version = \"\Q$CURRENT\E\"\$/version = \"$NEW_VERSION\"/" "$file" ;;
    Cargo.lock)
      perl -0777 -pi -e "s/(\[\[package\]\]\nname = \"relayup\"\nversion = \")\Q$CURRENT\E(\")/\${1}$NEW_VERSION\${2}/" "$file" ;;
    README.md)
      perl -pi -e "s/v\Q$CURRENT\E/v$NEW_VERSION/g;
        s/(Rust crate 为 )\Q$CURRENT\E/\${1}$NEW_VERSION/g;
        s/(crate )\Q$CURRENT\E( 的 MSRV)/\${1}$NEW_VERSION\${2}/g;
        s/(relayup-)\Q$CURRENT\E(\.crate)/\${1}$NEW_VERSION\${2}/g;
        s/(本次 )\Q$CURRENT\E( 采用)/\${1}$NEW_VERSION\${2}/g" "$file" ;;
    docs/v2-protocol.md)
      perl -pi -e "s/(Rust crate )\Q$CURRENT\E/\${1}$NEW_VERSION/g;
        s/(Rust )\Q$CURRENT\E/\${1}$NEW_VERSION/g;
        s/(crate 版本为 )\Q$CURRENT\E/\${1}$NEW_VERSION/g" "$file" ;;
    .github/workflows/ci.yml)
      perl -pi -e "s/(relayup-)\Q$CURRENT\E/\${1}$NEW_VERSION/g" "$file" ;;
    *)
      echo "未知文件类型: $kind" >&2
      return 1 ;;
  esac
}

missing=()
for f in "${FILES[@]}"; do
  if [ ! -f "$f" ]; then
    missing+=("${f}（文件不存在）")
    continue
  fi
  tmp="$(mktemp)"
  cp "$f" "$tmp"
  apply_bump "$f" "$tmp"
  if cmp -s "$f" "$tmp"; then
    missing+=("$f")
  fi
  rm -f "$tmp"
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "以下文件没有可替换的版本声明（当前版本 $CURRENT），可能结构已变化，请先人工确认：" >&2
  printf '  - %s\n' "${missing[@]}" >&2
  exit 1
fi

if [ "$DRY_RUN" = 1 ]; then
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' EXIT
  echo "版本 $CURRENT -> ${NEW_VERSION}（dry-run，不写文件）"
  for f in "${FILES[@]}"; do
    cp "$f" "$tmp"
    apply_bump "$f" "$tmp"
    if ! cmp -s "$f" "$tmp"; then
      echo
      echo "--- $f"
      diff -u "$f" "$tmp" || true
    fi
  done
  exit 0
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "警告: 工作区已有未提交改动，提交前请确认 diff 只包含版本号变更。" >&2
fi

for f in "${FILES[@]}"; do
  apply_bump "$f" "$f"
done

echo "已更新版本号: $CURRENT -> $NEW_VERSION"
printf '  %s\n' "${FILES[@]}"
echo
echo "下一步:"
echo "  1. 新建发行说明 docs/release-notes/v$NEW_VERSION.md（模板见同目录 README.md）"
echo "  2. 运行 scripts/preflight-release.sh --allow-dirty 检查一致性"
echo "  3. 提交后创建 annotated tag v$NEW_VERSION 并推送"
echo
git diff --stat -- "${FILES[@]}" || true
