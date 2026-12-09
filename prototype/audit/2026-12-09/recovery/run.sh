#!/bin/sh
# usage: run.sh name...   -> runs check+verify, saves name.out, prints verdict lines
D=/private/tmp/claude-501/s/197959600708/scratchpad/audit/recovery
for n in "$@"; do
  { echo "\$ infracle check $n.infra"; $D/../infracle check $D/$n.infra 2>&1; echo "\$ infracle verify $n.infra"; $D/../infracle verify $D/$n.infra 2>&1; echo "exit=$?"; } > $D/$n.out
  echo "== $n"; /usr/bin/grep -E "^(meets|survives|tolerates|property|error|warning|  -->|exit)|Missing|Unused|Vacuous|Invalid|not decided" $D/$n.out | /usr/bin/grep -v "asserted at"
done
