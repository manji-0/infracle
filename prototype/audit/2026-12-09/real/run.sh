#!/bin/sh
# usage: run.sh [name ...]  -- runs check + verify on each model, writes out/<name>.txt, prints verdict lines
D=/private/tmp/claude-501/s/197959600708/scratchpad/audit/real
B=/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle
mkdir -p $D/out
[ $# -eq 0 ] && set -- $(cd $D && ls *.infra | sed 's/\.infra$//')
for n in "$@"; do
  f=$D/$n.infra; o=$D/out/$n.txt
  { echo "## check"; $B check $f 2>&1; echo "exit $?"; echo "## verify"; $B verify $f 2>&1; echo "exit $?"; } > $o
  echo "=== $n"; awk '/warning|error|^service|avail. with|fully up|downtime|outages:|survives|tolerates|meetsR|property|not decided|^exit|cut sets|^    \{[A-Za-z0-9_]*(, [A-Za-z0-9_]*)?\}$/' $o
done
