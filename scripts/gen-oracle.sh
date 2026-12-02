#!/bin/sh
# Regenerates the numeric oracle from the throwaway Python evaluator. The CLI tests compare
# `infracle verify` against these files line for line, so a drift between the two shows up
# as a test failure. Run from the repository root.
set -eu
out=crates/infracle-cli/tests/oracle
# The .sla.txt files stay the prototype's own output. The prototype lacks the VacuousUnderSla
# rule, so crates/infracle-cli/tests/oracle.rs rewrites the lines where infracle differs.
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

# The temporal oracle: the prototype explorer's verdict, state count and shortest trace for
# every sample it can parse, at the default failure budget and at 2. A property with its own
# `.faults(n)` keeps it. `-B` keeps the prototype from rewriting its tracked bytecode.
# samples/failover/failover-always.infra uses `always`, which the prototype lacks.
tout=crates/infracle-cli/tests/oracle/temporal
mkdir -p "$tout"
for f in failover failover-fenced failover-partition failover-partition-unfenced \
         failover-checkout failover-checkout-fixed; do
  for n in 1 2; do
    python3 -I -B prototype/temporal_proto.py "samples/failover/$f.infra" --faults "$n" \
      | sed -E \
        -e 's/^property ([A-Za-z0-9_]+) .* states=([0-9]+): met$/\1 met states=\2/' \
        -e 's/^property ([A-Za-z0-9_]+) .* states=([0-9]+): unmet  trace (.*)$/\1 unmet states=\2 steps=\3/' \
        -e 's/^property ([A-Za-z0-9_]+) .* states=([0-9]+): unmet  prefix (.*) then stop, down=.*$/\1 unmet states=\2 steps=\3 end=here/' \
        -e 's/^property ([A-Za-z0-9_]+) .* states=([0-9]+): unmet  prefix (.*) then path to a fair end, down=.*$/\1 unmet states=\2 steps=\3 end=later/' \
        -e 's/steps=\(initial\)/steps=/' \
      > "$tout/$f.faults$n.txt"
  done
done
