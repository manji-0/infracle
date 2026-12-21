#!/bin/sh
# P49: build the instrumented binary (docs/sat-performance.md, Measurements).
#
# Copies the workspace into prototype/permissions/perf/out/inst/, applies instrument.patch and then
# every patch given (into out/<names>/ instead, e.g. out/host+variants/) and builds it there; crates/ is not
# touched. Prints the binary's path.
#
# The patch adds, behind environment variables, without changing any output:
#   INFRACLE_PERF=1  one line per subject on stderr: goals asked, rounds built, the round bound,
#                    variables, clauses, gates, solves, satisfiable solves, encode / rest / solve ms
#   INFRACLE_PERF=2  also, on a separate formula per block subject: the first round equal to the next
#                    as a function (one SAT check per round), and the solves a block needs when a
#                    goal true in an earlier model is not asked again (with a check that the answers
#                    agree)
#   INFRACLE_PERTURB=<seed>  batsat with random polarity, initial activity and 5% random decisions:
#                    the same formula and queries, another model (perturb.py)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
DST=$HERE/out/inst
# with patches, out/<their names joined by +>, e.g. out/host+variants
if [ $# -gt 0 ]; then
  NAME=$(for p in "$@"; do basename "$p" .patch; done | paste -sd+ -)
  DST=$HERE/out/$NAME
fi
mkdir -p "$DST"
rm -rf "$DST/crates"
cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$DST/"
cp -R "$ROOT/crates" "$DST/crates"
rm -rf "$DST/presets"
cp -R "$ROOT/presets" "$DST/presets"
(cd "$DST" && patch -s -p1 < "$HERE/instrument.patch")
for p in "$@"; do
  p=$(cd "$(dirname "$p")" && pwd)/$(basename "$p")
  (cd "$DST" && patch -s -p1 < "$p")
done
cargo build --release --quiet --manifest-path "$DST/Cargo.toml" >&2
echo "$DST/target/release/infracle"
