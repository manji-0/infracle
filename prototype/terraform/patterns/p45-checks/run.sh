#!/bin/sh
# P45 checks (docs/iam-import.md): import both IAM states with the binary under test, compare the
# permission sets it writes with *.expected.infra, then print what each stolen credential holds and
# the `cannot` verdicts of the probes, and diff all of it against *.expected.
#
# usage: run.sh [--selfcheck] [path/to/infracle]
#
# --selfcheck does not test the import. It appends *.expected.infra to today's import output and
# runs the probes on that, so it checks the hand-derived holds and verdicts of *.expected against
# the P44 solver, with the expected sets standing in for the import.
set -u
SELF=0
if [ "${1:-}" = --selfcheck ]; then SELF=1; shift; fi
B=${1:-../../../../target/release/infracle}
cd "$(dirname "$0")"
status=0
for m in aws gcp; do
  $B import terraform ../$m-iam-escalation/state.json > $m.generated.infra || exit 1
  probe=$m.probe.infra
  if [ $SELF = 1 ]; then
    probe=$m.selfcheck.infra
    # The import's own permission sets, documents and accounts give way to the expected ones.
    grep -Ev ': (PermissionSet|Policy|Account) = ' $m.generated.infra > $m.selfbase.infra
    { echo "extends \"./$m.selfbase.infra\""; grep -v '^//' $m.expected.infra; sed 1d $m.probe.infra; } > $probe
  fi
  {
    echo "## sets"
    if [ $SELF = 1 ]; then
      echo "ok: the permission sets and runsAs equal $m.expected.infra"
    else
      python3 -I compare.py $m.expected.infra $m.generated.infra
    fi
    echo "## holds"
    $B compromise $probe 2>&1 | awk '/^permission set /{n=$3} /^  holds: /{sub(/^  holds: /,""); print n " holds: " $0}' | sort
    echo "## verdicts"
    $B verify $probe 2>&1 | grep -E '^cannot\(|^error|Unknown|unknown'
  } > $m.out
  echo "=== $m"
  if diff -u $m.expected $m.out; then echo "same as $m.expected"; else status=1; fi
done
exit $status
