#!/bin/sh
# P49: build an instrumented binary (docs/sat-performance.md, Measurements and Checks).
#
#   instrument.sh [PATCH...]            the memo's prototypes: the crates of 95a23c2 (git archive),
#                                       instrument.patch, then each PATCH (host.patch, variants.patch)
#   instrument.sh --current [PATCH...]  the crates as they are now, then each PATCH (perturb.patch,
#                                       for perturb.py on the implementation)
#
# The copy goes to prototype/permissions/perf/out/<name>/ (inst, or the patches' names joined by +,
# with current- in front for --current); crates/ is not touched. Prints the binary's path.
#
# instrument.patch adds, behind environment variables, without changing any output of 95a23c2:
#   INFRACLE_PERF=1  one line per subject on stderr: goals asked, rounds built, the round bound,
#                    variables, clauses, gates, solves, satisfiable solves, encode / rest / solve ms
#   INFRACLE_PERF=2  also, on a separate formula per block subject: the first round equal to the next
#                    as a function (one SAT check per round), and the solves a block needs when a
#                    goal true in an earlier model is not asked again (with a check that the answers
#                    agree)
#   INFRACLE_PERTURB=<seed>  batsat with random polarity, initial activity and 5% random decisions:
#                    the same formula and queries, another model (perturb.py)
# perturb.patch adds INFRACLE_PERTURB alone to the current crates.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CURRENT=0
if [ "${1:-}" = --current ]; then CURRENT=1; shift; fi
NAME=inst
if [ $# -gt 0 ]; then
  NAME=$(for p in "$@"; do basename "$p" .patch; done | paste -sd+ -)
fi
if [ $CURRENT = 1 ]; then NAME=current-$NAME; fi
DST=$HERE/out/$NAME
mkdir -p "$DST"
rm -rf "$DST/crates" "$DST/presets"
if [ $CURRENT = 1 ]; then
  cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$DST/"
  cp -R "$ROOT/crates" "$DST/crates"
  cp -R "$ROOT/presets" "$DST/presets"
else
  (cd "$ROOT" && git archive 95a23c2 Cargo.toml Cargo.lock crates presets) | (cd "$DST" && tar -xf -)
  (cd "$DST" && patch -s -p1 < "$HERE/instrument.patch")
fi
for p in "$@"; do
  p=$(cd "$(dirname "$p")" && pwd)/$(basename "$p")
  (cd "$DST" && patch -s -p1 < "$p")
done
cargo build --release --quiet --manifest-path "$DST/Cargo.toml" >&2
echo "$DST/target/release/infracle"
