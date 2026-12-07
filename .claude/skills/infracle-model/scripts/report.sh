#!/usr/bin/env bash
# Write an infracle report for a model: report.md (verdicts, Mermaid diagrams: the architecture
# view, then the placement and network views to check against the model; paths,
# full verify output) and the diagrams as .mmd files.
#
#   report.sh <model.infra or model dir> <out dir> [extra verify flags, e.g. --basis sla]
#
# Exit codes follow `infracle check`: 1 if the model has errors (nothing else is written).
# Set INFRACLE to the binary; the default is target/release/infracle under the repository.
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: $0 <model> <out dir> [verify flags...]" >&2
  exit 64
fi
model=$1
out=$2
shift 2

root=$(cd "$(dirname "$0")/../../../.." && pwd)
bin=${INFRACLE:-$root/target/release/infracle}
if [ ! -x "$bin" ]; then
  echo "infracle not found at $bin; run 'cargo build --release' in $root or set INFRACLE" >&2
  exit 69
fi

mkdir -p "$out"

if ! "$bin" check "$model" > "$out/check.txt" 2>&1; then
  cat "$out/check.txt" >&2
  echo "check failed; fix the model first" >&2
  exit 1
fi

# verify exits 1 on unmet and 2 on not decided; both are results, not failures.
set +e
"$bin" verify "$@" "$model" > "$out/verify.txt" 2>&1
verify_rc=$?
set -e

"$bin" diagram --view architecture "$model" > "$out/architecture.mmd" 2> "$out/diagram.stderr" || true
"$bin" diagram --view placement "$model" > "$out/placement.mmd" 2>> "$out/diagram.stderr" || true
"$bin" diagram --view network "$model" > "$out/network.mmd" 2>> "$out/diagram.stderr" || true
"$bin" paths "$model" > "$out/paths.txt" 2>&1 || true

# A diagram with no node line (only the header, comments and classDef) is empty.
has_nodes() { grep -qE '^\s+[A-Za-z_][A-Za-z0-9_]*(\[|\(|\{)' "$1" 2>/dev/null; }
has_flows() { ! grep -qx 'no flows' "$1"; }

case $verify_rc in
  0) overall="すべて met" ;;
  1) overall="unmet があります" ;;
  2) overall="unmet はなく、not decided があります" ;;
  *) overall="verify が終了コード $verify_rc で終わりました" ;;
esac

{
  echo "# infracle レポート: $(basename "$model")"
  echo
  echo "<!-- summary: replace this comment with the explanation for the reader -->"
  echo
  echo "## 判定"
  echo
  echo "- 全体: $overall (\`infracle verify${*:+ $*}\` の終了コード $verify_rc)"
  echo "- $(head -1 "$out/verify.txt")"
  echo
  echo '```text'
  grep -E '^service |: (met|unmet|not decided|tool bug)' "$out/verify.txt" || echo "(判定なし)"
  echo '```'
  echo
  echo "## 構成図"
  echo
  echo "左から右へ、リクエストの通り道の順です。赤い塗りと \`SPOF\` は、1 つでサービスを止めるものです。橙の破線と \`SPOF of X\` は、接続 X だけを止めるものです。ほかの経路がサービスを支えています。点線は複製 (\`replica\`)、バックアップ (\`backup\`)、soft の依存 (\`soft\`) です。"
  echo
  echo '```mermaid'
  cat "$out/architecture.mmd"
  echo '```'
  echo
  echo "## 構成図 (配置、確かめ用)"
  echo
  echo "宣言をそのまま描いた図です。ロールと、数値のないネットワークも描きます。単一障害点は赤い太線です。"
  echo
  echo '```mermaid'
  cat "$out/placement.mmd"
  echo '```'
  if has_nodes "$out/network.mmd"; then
    echo
    echo "## 構成図 (ネットワーク、確かめ用)"
    echo
    echo '```mermaid'
    cat "$out/network.mmd"
    echo '```'
  fi
  if has_flows "$out/paths.txt"; then
    echo
    echo "## 接続の経路"
    echo
    echo '```text'
    cat "$out/paths.txt"
    echo '```'
  fi
  echo
  echo "## verify の全出力"
  echo
  echo "<details><summary>開く</summary>"
  echo
  echo '```text'
  cat "$out/verify.txt"
  echo '```'
  echo
  echo "</details>"
} > "$out/report.md"

has_nodes "$out/network.mmd" || rm -f "$out/network.mmd"
[ -s "$out/diagram.stderr" ] || rm -f "$out/diagram.stderr"

echo "$out/report.md"
