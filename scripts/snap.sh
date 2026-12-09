#!/bin/sh
# Writes every CLI output this repository pins, one file per run plus its exit code, to OUT_DIR.
# A refactor is behavior-preserving when two snapshots compare equal with `cmp` file by file.
#
# usage: scripts/snap.sh OUT_DIR   (from the repository root, after `cargo build --release`)
set -u
out=$1
mkdir -p "$out"
bin=target/release/infracle

run() { # run NAME ARGS...: the output to NAME.out, the exit code to NAME.code
  name=$1; shift
  "$bin" "$@" > "$out/$name.out" 2>&1
  echo $? > "$out/$name.code"
}

# A directory with a MODEL file is one model; any other .infra file is a model of its own.
targets=$( (find samples -name '*.infra' | while read -r f; do
              [ -e "$(dirname "$f")/MODEL" ] || echo "$f"
            done
            find samples -name MODEL -exec dirname {} \;) | sort -u)

for f in $targets; do
  key=$(echo "$f" | tr / _)
  run "$key.check" check "$f"
  run "$key.paths" paths "$f"
  run "$key.compromise" compromise "$f"
  for cmd in avail cuts impact verify; do
    for basis in estimate sla; do
      run "$key.$cmd.$basis" "$cmd" --basis "$basis" "$f"
    done
  done
  for view in placement network; do
    run "$key.diagram.$view" diagram --view "$view" "$f"
  done
done

run presets presets

for st in prototype/terraform/*.tfstate.json; do
  run "import.$(basename "$st" .tfstate.json)" import terraform "$st"
done

run drift.shop drift samples/terraform prototype/terraform/shop.tfstate.json
run drift.hybrid drift samples/terraform-hybrid prototype/terraform/hybrid.tfstate.json
run drift.gcp drift samples/terraform-gcp prototype/terraform/gshop.tfstate.json
run drift.edge drift samples/terraform-edge prototype/terraform/edge.tfstate.json
run drift.secure drift samples/terraform-secure prototype/terraform/secure.tfstate.json
run drift.gsecure drift samples/terraform-gcp-secure prototype/terraform/gsecure.tfstate.json
run drift.cfsecure drift samples/terraform-cloudflare-secure prototype/terraform/cfsecure.tfstate.json
run drift.qsecure drift samples/terraform-queue-secure prototype/terraform/qsecure.tfstate.json
run drift.pgsecure drift samples/terraform-pubsub-secure prototype/terraform/pgsecure.tfstate.json

# The managed data stores (docs/terraform.md, T5), on the states of two pattern experiments.
for p in aws-ecs-aurora-redis gcp-cloudrun-sql; do
  run "import.pattern.$p" import terraform "prototype/terraform/patterns/$p/state.json"
done
run drift.aurora-redis drift samples/terraform-aurora-redis/intent.infra prototype/terraform/patterns/aws-ecs-aurora-redis/state.json
run drift.memorystore drift samples/terraform-memorystore/intent.infra prototype/terraform/patterns/gcp-cloudrun-sql/state.json

ls "$out" | wc -l
