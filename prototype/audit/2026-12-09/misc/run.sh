#!/bin/bash
# usage: run.sh <name> <cmd...>   reads model body from stdin into <name>.infra, runs infracle <cmd> <name>.infra
I=/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle
N=$1; shift; cat > $N.infra
echo "--- $N: $*"
out=$(perl -e "alarm 20; exec @ARGV" $I "$@" $N.infra 2>&1); rc=$?
echo "$out" | grep -v '^bounds:' | head -${LINES_MAX:-10}
echo "exit=$rc"
