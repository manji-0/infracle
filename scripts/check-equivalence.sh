#!/bin/sh
# Regenerates the outputs of `check`, `avail`, `cuts`, `impact` and `verify` on every sample
# and compares them with a baseline made by an older binary. The baseline directory holds
# `<sample path with / as _>.<cmd>.<basis>.out` and `.code` files. Locations `path:L:C` are
# normalised to `path:L:C`, because a grammar change moves them. Run from the repository
# root after `cargo build --release`.
#
# usage: scripts/check-equivalence.sh BASELINE_DIR
set -eu
base=$1
bin=target/release/infracle
out=$(mktemp -d)
norm() { sed -E 's/([A-Za-z0-9_.-]+\.infra):[0-9]+:[0-9]+/\1:L:C/g' "$1"; }
fail=0
n=0
for f in $(find samples -name '*.infra' | sort); do
  # The files of a model directory (it has a file named MODEL) are one model, and have no
  # baseline as single files.
  [ -e "$(dirname "$f")/MODEL" ] && continue
  key=$(echo "$f" | tr / _)
  for cmd in check avail cuts impact verify; do
    for basis in estimate sla; do
      [ "$cmd" = check ] && [ "$basis" = sla ] && continue
      if [ "$cmd" = check ]; then args="check"; else args="$cmd --basis $basis"; fi
      name=$key.$cmd.$basis
      set +e
      $bin $args "$f" > "$out/$name.out" 2>&1
      echo $? > "$out/$name.code"
      set -e
      n=$((n + 1))
      if ! cmp -s "$out/$name.code" "$base/$name.code"; then echo "CODE DIFF $name"; fail=1; fi
      norm "$out/$name.out" > "$out/$name.n"
      norm "$base/$name.out" > "$out/$name.b"
      if ! cmp -s "$out/$name.n" "$out/$name.b"; then echo "OUT DIFF $name"; diff "$out/$name.b" "$out/$name.n" | head -10; fail=1; fi
    done
  done
done
echo "compared $n runs, $([ $fail = 0 ] && echo identical || echo DIFFERENT)"
exit $fail
