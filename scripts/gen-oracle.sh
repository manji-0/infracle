#!/bin/sh
# Regenerates the numeric oracle from the throwaway Python evaluator. The CLI tests compare
# `infracle verify` against these files line for line, so a drift between the two shows up
# as a test failure. Run from the repository root.
set -eu
out=crates/infracle-cli/tests/oracle
# The outage lines (docs/outage.md) come from the prototype's enumeration of state transitions;
# checkout-outage is the sample whose events all carry rates.
# The .sla.txt files stay the prototype's own output. The prototype lacks the VacuousUnderSla
# rule, so crates/infracle-cli/tests/oracle.rs rewrites the lines where infracle differs.
for f in samples/checkout/checkout samples/checkout/checkout-fixed samples/checkout/checkout-outage samples/shared-zone/shared-zone \
         samples/degraded/degraded; do
  for basis in estimate sla; do
    # shared-zone has no sla figures, so the prototype stops early where infracle prints a
    # not-decided section; tests/controls.rs covers that case.
    [ "$f" = samples/shared-zone/shared-zone ] && [ "$basis" = sla ] && continue
    # checkout-outage differs from checkout-fixed only by rates, and checkout-fixed covers sla.
    [ "$f" = samples/checkout/checkout-outage ] && [ "$basis" = sla ] && continue
    # degraded's roles are folded by their sla under --basis sla, which infracle reports with a
    # DegradedBelowUnderSla warning and not-decided verdicts the prototype does not print;
    # tests/degraded.rs covers that case.
    [ "$f" = samples/degraded/degraded ] && [ "$basis" = sla ] && continue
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

# The recovery-time oracle (docs/rto.md): the prototype's time-stepped simulation, checked
# against its closed form on every one- and two-event failure set and every scenario, then
# T_bound and T_free for each service after each scenario and the verdict of each
# `meets_rto`. It does not read --basis, so one file serves both. No pipe, so a crash of the
# prototype stops the script instead of writing a short file.
rout=crates/infracle-cli/tests/oracle/rto
mkdir -p "$rout"
for f in checkout checkout-fixed; do
  python3 -I -B prototype/rto_proto.py "samples/checkout/$f.infra" > "$rout/$f.txt"
done
# checkout-restore destroys data, so its recovery waits for a restore from a backup.
python3 -I -B prototype/rto_proto.py samples/rpo/checkout-restore.infra > "$rout/checkout-restore.txt"
# The corruption samples (docs/corruption.md): the usable backups come from the prototype's
# enumeration of corruption times against backup times, not from the closed form.
for f in checkout-corruption checkout-corruption-pitr checkout-corruption-async \
         checkout-corruption-edge checkout-corruption-short checkout-corruption-below-interval; do
  python3 -I -B prototype/rto_proto.py "samples/rpo/$f.infra" > "$rout/$f.txt"
done

# The network oracle (docs/network.md): the prototype's flows, each with its availability as a
# percentage and an exact rational (from enumerating every state of the 13 basic events and,
# separately, simulating the forwarding), its paths and its minimal cut sets, for the two
# models of samples/network/. The prototype also lists the flows that have no path.
python3 -I -B prototype/network_proto.py > "$out/network.txt"

# The Terraform import oracle (docs/terraform.md): the prototype's declarations, notes and
# not-modeled list for the state of prototype/terraform/. It writes root types and keeps the
# address in the label, so crates/infracle-cli/tests/terraform.rs reads both outputs as the set
# of declarations they share before comparing them with `infracle import terraform`.
# tf_import.py imports hybrid.py from its own directory, which isolated mode (-I) does not
# put on the path, so these run with -B only.
mkdir -p "$out/terraform"
python3 -B prototype/terraform/tf_import.py prototype/terraform/shop.tfstate.json \
  > "$out/terraform/shop.tf_import.txt"
python3 -B prototype/terraform/tf_import.py prototype/terraform/hybrid.tfstate.json \
  > "$out/terraform/hybrid.tf_import.txt"
# The Google Cloud prototype (T3) imports nothing of its own directory. It writes the preset
# types, but no `scope` (docs/terraform.md has it), which the comparison leaves out.
python3 -I -B prototype/terraform/gcp_import.py prototype/terraform/gshop.tfstate.json \
  > "$out/terraform/gshop.gcp_import.txt"
# The S2b prototype (docs/compromise.md, S2b) adds the firewalls, guardedBy, forwardsTo and their
# notes to the output of a generator: for gshop, to the T3 prototype's; for edge, to the expected
# output of the Cloudflare design (prototype/terraform/edge.expected.infra), which `import` wrote
# before S2b.
python3 -I -B prototype/terraform/gfw_import.py prototype/terraform/gshop.tfstate.json \
  "$out/terraform/gshop.gcp_import.txt" > "$out/terraform/gshop.gfw_import.txt"
python3 -I -B prototype/terraform/gfw_import.py prototype/terraform/edge.tfstate.json \
  prototype/terraform/edge.expected.infra > "$out/terraform/edge.gfw_import.txt"
# The S2c prototype (docs/compromise.md, S2c) adds the zones' forwardsTo, the rules that allow
# Cloudflare's ranges and their notes, here to the S2b prototype's output for edge.
python3 -I -B prototype/terraform/cf_import.py prototype/terraform/edge.tfstate.json \
  "$out/terraform/edge.gfw_import.txt" > "$out/terraform/edge.cf_import.txt"
# The P21 prototype (docs/terraform.md, 入口と転送先) adds the entry of each load balancer and its
# dependency on what it forwards to, here to the S2b prototype's output for gshop and the S2c
# prototype's for edge.
python3 -I -B prototype/terraform/entry_import.py "$out/terraform/gshop.gfw_import.txt" \
  > "$out/terraform/gshop.entry_import.txt"
python3 -I -B prototype/terraform/entry_import.py "$out/terraform/edge.cf_import.txt" \
  > "$out/terraform/edge.entry_import.txt"

# The compromise oracle (docs/compromise.md): the minimal compromise sets of the shop sample and
# of its variants (the four of S2a's keepsSource among them), then of the prototype's own office model, each found by enumerating the
# subsets and, separately, the simple paths of the attacker's positions.
python3 -I -B prototype/compromise_proto.py > "$out/compromise.txt"
python3 -I -B prototype/compromise_proto.py office > "$out/compromise-office.txt"
