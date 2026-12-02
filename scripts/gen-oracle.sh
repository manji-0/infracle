#!/bin/sh
# Regenerates the numeric oracle from the throwaway Python evaluator. The CLI tests compare
# `infracle verify` against these files line for line, so a drift between the two shows up
# as a test failure. Run from the repository root.
set -eu
out=crates/infracle-cli/tests/oracle
for f in samples/checkout/checkout samples/checkout/checkout-fixed samples/shared-zone/shared-zone; do
  for basis in estimate sla; do
    # shared-zone has no sla figures, so the prototype stops early where infracle prints a
    # not-decided section; tests/controls.rs covers that case.
    [ "$f" = samples/shared-zone/shared-zone ] && [ "$basis" = sla ] && continue
    name=$(basename "$f").$basis
    python3 -I prototype/infracle_proto.py "$f.infra" --basis "$basis" \
      | grep -v -e '^bounds:' -e 'naive edge product' > "$out/$name.txt"
  done
done
