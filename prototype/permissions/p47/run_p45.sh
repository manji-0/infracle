#!/bin/sh
# P47 check of the P45 patterns (docs/grant-scope.md, Pinned outputs): import both IAM states with the
# binary under test, run the P45 probes, and diff the `holds:` lines and verdicts against
# expected/{aws,gcp}.expected, the answers under P47's recommended Decisions.
#
# usage: run_p45.sh [--selfcheck] [path/to/infracle]
#
# --selfcheck does not run the binary's solver: it takes today's import, drops its permission sets,
# appends expected/*.p47.infra and the probes, and computes the answers with the P47 oracle's loader
# (load.py), so it checks the hand-derived expected files against the oracle.
set -u
SELF=0
if [ "${1:-}" = --selfcheck ]; then SELF=1; shift; fi
HERE=$(cd "$(dirname "$0")" && pwd)
B=${1:-$HERE/../../../target/release/infracle}
P45=$HERE/../../terraform/patterns/p45-checks
OUT=$HERE/out
mkdir -p "$OUT"
status=0
for m in aws gcp; do
  "$B" import terraform "$P45/../$m-iam-escalation/state.json" > "$OUT/$m.generated.infra" || exit 1
  if [ $SELF = 1 ]; then
    { grep -v ': PermissionSet = ' "$OUT/$m.generated.infra"; cat "$HERE/expected/$m.p47.infra"; sed 1d "$P45/$m.probe.infra"; } > "$OUT/$m.selfcheck.infra"
    python3 "$HERE/load.py" "$OUT/$m.selfcheck.infra" > "$OUT/$m.out"
  else
    { echo "extends \"./$m.generated.infra\""; sed 1d "$P45/$m.probe.infra"; } > "$OUT/$m.probe.infra"
    {
      echo "## holds"
      "$B" compromise "$OUT/$m.probe.infra" 2>&1 | awk '/^permission set /{n=$3} /^  holds: /{sub(/^  holds: /,""); print n " holds: " $0}' | sort
      echo "## verdicts"
      "$B" verify "$OUT/$m.probe.infra" 2>&1 | grep -E '^cannot\(|error'
    } > "$OUT/$m.out"
  fi
  echo "=== $m"
  if diff -u "$HERE/expected/$m.expected" "$OUT/$m.out"; then echo "same as expected/$m.expected"; else status=1; fi
done
exit $status
