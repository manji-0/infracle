#!/bin/sh
# P47 check of core.infra: the verdicts of the binary (or, with --oracle, of the P47 oracle's loader)
# against the `// expect:` line. Today's binary rejects the file.
# usage: run_core.sh [--oracle] [path/to/infracle]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ORACLE=0
if [ "${1:-}" = --oracle ]; then ORACLE=1; shift; fi
B=${1:-$HERE/../../../target/release/infracle}
mkdir -p "$HERE/out"
head -1 "$HERE/core.infra" | sed 's#^// expect: ##' | tr ';' '\n' | sed -E 's/^ //; s/ (met|unmet)$/: \1/' > "$HERE/out/core.want"
if [ $ORACLE = 1 ]; then
  python3 "$HERE/load.py" "$HERE/core.infra" | grep '^cannot(' > "$HERE/out/core.got"
else
  "$B" verify "$HERE/core.infra" 2>&1 | grep -E '^cannot\(|error' > "$HERE/out/core.got"
fi
if diff -u "$HERE/out/core.want" "$HERE/out/core.got"; then echo "core.infra: as expected"; else echo "core.infra: differs"; exit 1; fi
