#!/usr/bin/env bash
# 版本号 bump：以 CMakeLists.txt 的 project() VERSION 为唯一事实源，
# 同步仓库内所有引用该版本号的位置。不创建 tag、不提交、不推送。
set -euo pipefail

usage() {
  cat <<'EOF'
用法: scripts/bump-version.sh <新版本号> [--dry-run]

示例:
  scripts/bump-version.sh 0.3.9
  scripts/bump-version.sh v0.3.9 --dry-run

同步文件:
  CMakeLists.txt
  README.md
  README.zh-CN.md
  docs/user-manual/README.md

不同步: docs/v2-protocol.md 的「v2 适用至 0.3.9」是已被取代协议的历史锚，不随 bump 改写；
README 与手册里的历史发布示例（如 v0.3.x / v0.4.0 发布包记录）同理保持原样。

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

CURRENT="$(awk '/^project\(relayup([[:space:]]|$)/{f=1} f && /^[[:space:]]*VERSION[[:space:]]/{print $2; exit}' CMakeLists.txt)"
[ -n "$CURRENT" ] || { echo "无法从 CMakeLists.txt 读取 project() VERSION" >&2; exit 1; }

if [ "$CURRENT" = "$NEW_VERSION" ]; then
  echo "当前已是 ${CURRENT}，无需修改。"
  exit 0
fi

FILES=(
  CMakeLists.txt
  README.md
  README.zh-CN.md
  docs/user-manual/README.md
)

# 只替换已知的版本声明位置，避免误改正文中恰好相同的版本字符串。
apply_bump() {
  local kind="$1" file="$2"
  case "$kind" in
    CMakeLists.txt)
      perl -pi -e "s/^(\s*VERSION\s+)\Q$CURRENT\E(\s*\$)/\${1}$NEW_VERSION\${2}/" "$file" ;;
    README.md|README.zh-CN.md)
      # 只替换版本声明位置；示例命令与历史锚点（如「vX.Y.Z 真实发布」）不随 bump 改写。
      # 中英两份 README 共用同一条锚：声明前缀都是「当前版本 」。
      perl -pi -e "s/(当前版本 )\Q$CURRENT\E/\${1}$NEW_VERSION/g" "$file" ;;
    docs/user-manual/README.md)
      # 只替换版本声明位置。中文前缀按字面量整段匹配（不进字符类，避免多字节被逐字节拆开），
      # 捕获组原样回写，替换值只有版本号数字。
      perl -pi -e "s/(手册验证基线：|验证基线 v)\Q$CURRENT\E/\${1}$NEW_VERSION/g" "$file" ;;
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
