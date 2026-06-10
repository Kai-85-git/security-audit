#!/usr/bin/env bash
# install.sh — security-audit スキルを Claude Code のスキルディレクトリへ配置する。
#
#   bash scripts/install.sh            # プロジェクト（リポジトリの .claude/skills/）へ
#   bash scripts/install.sh --user     # 全プロジェクト共通（~/.claude/skills/）へ
#
# 配置後、対象セッションで /security-audit、または「セキュリティチェックして」等で起動できる。
# 開発用の evals/（脆弱フィクスチャ）は配置物から除外する。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(dirname "$SCRIPT_DIR")"
SKILL_NAME="$(basename "$SKILL_DIR")"
SCOPE="${1:-project}"

case "$SCOPE" in
  --user|user)
    DEST_ROOT="$HOME/.claude/skills" ;;
  --project|project)
    REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
    DEST_ROOT="$REPO_ROOT/.claude/skills" ;;
  *)
    echo "usage: bash scripts/install.sh [--project|--user]" >&2; exit 1 ;;
esac

DEST="$DEST_ROOT/$SKILL_NAME"
mkdir -p "$DEST_ROOT"
rm -rf "$DEST"
mkdir -p "$DEST"

# SKILL.md / scripts / references / integrations をコピー（evals と生成物は除外）
cp "$SKILL_DIR/SKILL.md" "$DEST/"
for sub in scripts references integrations; do
  if [ -d "$SKILL_DIR/$sub" ]; then
    cp -r "$SKILL_DIR/$sub" "$DEST/$sub"
  fi
done
rm -rf "$DEST/scripts/__pycache__"

echo "✅ 配置しました: $DEST"
echo "   /security-audit で起動、または該当する依頼で自動起動します。"
