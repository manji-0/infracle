#!/bin/sh
# Reruns every command of the migration baseline on the current binary against the migrated
# samples, and compares standard output plus exit code with the baseline made by the binary
# before the notation changed (docs/ts-syntax.md, stage 1). The baseline directory holds
# `<sample path with / as _>.<cmd>[.<basis>].out` and `.code` files: `check` once per sample,
# `avail`, `cuts`, `impact` and `verify` under `--basis estimate` and `--basis sla`, and the
# `presets.<module>` listings. Run from the repository root after `cargo build --release`.
#
# The new output is compared as it is, except that locations `path:L:C` are replaced by
# `path:L:C`, because the notation moved every line and column. The baseline is first rewritten
# into the new spelling by the table below, and nothing else, so a difference that survives the
# table is a change of behaviour. The table is the whole list of what may differ:
#
#   1. checks:      meets_rto, meets_rpo, single_active   ->  meetsRto, meetsRpo, singleActive
#   2. fields:      max_repair, backup_interval, max_restore, max_lag, max_outages,
#                   max_detection, backs_up, as_of          ->  the camelCase name
#   3. levels:      .over(zone)                            ->  .over("zone")
#   4. `presets` (syntax quoted as a listing): the listing line of an interface reads
#                   `extends Component` for `of component`, `type = "vm"` for `type vm`,
#                   `sla = 99.5` for `sla 99.5`, `source = "..."`, `asOf = "..."`.
#   5. stage 2 (docs/presets.md#constraints-in-presets): the new listing's constraints are
#                   undone before comparing: `type: "vm"` reads `type = "vm"`, and `in: Zone`,
#                   `in: Region` and `mode: "failover"` are dropped.
#
# usage: scripts/check-ts-equivalence.sh BASELINE_DIR
set -eu
base=$1
bin=target/release/infracle
out=$(mktemp -d)

# L:C of a location is not compared.
locations() { sed -E 's/([A-Za-z0-9_.-]+\.infra):[0-9]+:[0-9]+/\1:L:C/g'; }

# The spelling table (rules 1 to 3), applied to the baseline only.
spelling() {
  perl -pe '
    s/\bmeets_rto\b/meetsRto/g;
    s/\bmeets_rpo\b/meetsRpo/g;
    s/\bsingle_active\b/singleActive/g;
    s/\bmax_repair\b/maxRepair/g;
    s/\bbackup_interval\b/backupInterval/g;
    s/\bmax_restore\b/maxRestore/g;
    s/\bmax_lag\b/maxLag/g;
    s/\bmax_outages\b/maxOutages/g;
    s/\bmax_detection\b/maxDetection/g;
    s/\bbacks_up\b/backsUp/g;
    s/\bas_of\b/asOf/g;
    s/\.over\(([A-Za-z_][A-Za-z0-9_]*)\)/.over("$1")/g;
  '
}

# Rule 4: a profile line of the old listing as the interface line of the new one. `of`, then
# the label, then `name value` clauses, with `source` and `asOf` last.
listing() {
  sed -E \
    -e 's/^([^ ]+)  of component  /\1  extends Component  /' \
    -e 's/^([^ ]+)  of role  /\1  extends Role  /' \
    -e 's/^([^ ]+)  of domain  /\1  extends Domain  /' \
    -e 's/  type ([A-Za-z0-9_]+)/  type = "\1"/' \
    -e 's/  sla ([0-9.]+)/  sla = \1/' \
    -e 's/  source "/  source = "/' \
    -e 's/  asOf "/  asOf = "/'
}

fail=0
n=0
compare() { # name
  name=$1
  if ! cmp -s "$out/$name.code" "$base/$name.code"; then echo "CODE DIFF $name"; fail=1; fi
  locations < "$out/$name.out" > "$out/$name.new"
  case $name in
    presets.*) locations < "$base/$name.out" | spelling | listing > "$out/$name.old" ;;
    *) locations < "$base/$name.out" | spelling > "$out/$name.old" ;;
  esac
  if ! cmp -s "$out/$name.new" "$out/$name.old"; then
    echo "OUT DIFF $name"
    diff "$out/$name.old" "$out/$name.new" | head -10
    fail=1
  fi
  n=$((n + 1))
}

for f in $(find samples -name '*.infra' | sort); do
  # The files of a model directory (it has a file named MODEL) are one model, and have no
  # baseline as single files.
  [ -e "$(dirname "$f")/MODEL" ] && continue
  key=$(echo "$f" | tr / _)
  for cmd in check avail cuts impact verify; do
    for basis in estimate sla; do
      [ "$cmd" = check ] && [ "$basis" = sla ] && continue
      if [ "$cmd" = check ]; then args="check"; name=$key.$cmd; else args="$cmd --basis $basis"; name=$key.$cmd.$basis; fi
      set +e
      $bin $args "$f" > "$out/$name.out" 2>&1
      echo $? > "$out/$name.code"
      set -e
      compare "$name"
    done
  done
done
for module in aws gcp; do
  name=presets.$module
  set +e
  $bin presets $module > "$out/$name.raw" 2>&1
  echo $? > "$out/$name.code"
  sed -E -e 's/  type: "/  type = "/' -e 's/  in: (Zone|Region)//' -e 's/  mode: "failover"//' \
    "$out/$name.raw" > "$out/$name.out"
  set -e
  compare "$name"
done
echo "compared $n runs, $([ $fail = 0 ] && echo identical || echo DIFFERENT)"
exit $fail
