# P49: the cost of the permission checks on a SAT solver

<!-- derived-from ../../../docs/sat-performance.md#checks -->

Measurements and checks of [sat-performance.md](../../../docs/sat-performance.md). Nothing here changes `crates/`: the instrumented and prototype binaries are built from a copy under `out/` (untracked). Run every command from the repository root. `R` is the reference binary, built from `95a23c2` (`cargo build --release`, then copied to `out/infracle-95a23c2`).

| File | What it does | Run |
|---|---|---|
| `gen.py` | A model of `N` sets in one of four shapes (`chain`, `sparse`, `dense`, `guarded`), N components, five `cannot` checks | `python3 prototype/permissions/perf/gen.py N SHAPE [SEED]` |
| `bench.py` | Times `verify` and `compromise`, serially, warm-up then repeats, median, min, max and spread; checks that every repeat prints the same bytes and the blocks and `cannot` lines asked for; reads the work done (goals, solves, rounds, variables, clauses, time in encoding and in the solver) from the instrumented binary. Shapes: gen.py's four and the audit's `chain` and `sparse` (`audit-*`, from `../audit/perf/gen.py`, verbatim) | `python3 prototype/permissions/perf/bench.py R --inst I --real --out out/bench.tsv` |
| `instrument.sh`, `instrument.patch` | Builds `I`, the instrumented binary: `INFRACLE_PERF=1` prints one line per subject, `=2` adds the semantic fixpoint and the solves a block needs when models are reused, `INFRACLE_PERTURB=<seed>` randomizes batsat's heuristics. The output is byte-identical to `R` without `INFRACLE_PERTURB` | `sh prototype/permissions/perf/instrument.sh` |
| `variants.patch` | On top of `instrument.patch`: the options of the memo as switches (`INFRACLE_P49_BLOCKS=semfix`, `reuse`, `semfix,reuse`, `shared`; `INFRACLE_P49_CHECKS=semfix`), for measuring them and for the equivalence check | `sh prototype/permissions/perf/instrument.sh prototype/permissions/perf/variants.patch` after it |
| `corpus.py` | The models of the baseline: tracked models (a `MODEL` directory or an `.infra` file) and the models the P47, P53 and P48 check scripts compose (`composed`), with permission output; the P47 oracle's models for seeds 4242, 7 and 99 (1,000 in P44 syntax and 1,000 in the new syntax each); gen.py's shapes at 10, 25 and 50 sets, seeds 1 and 2 | used by the scripts below |
| `baseline.py`, `baseline.tsv` | Records, per model and command (`compromise`, `verify`, `compromise --smt2`), the hashes of stdout and stderr and the exit code under `R`; `check` runs another binary and lists every row that differs | `python3 prototype/permissions/perf/baseline.py check B prototype/permissions/perf/baseline.tsv [--smt2] [--reference R]` |
| `perturb.py` | Classifies what changes when batsat finds another model: verdicts and set blocks (must be 0), a step's ` from N` only, or the steps | `python3 prototype/permissions/perf/perturb.py R I 1 2 3` |
| `lsp_probe.py` | Runs `infracle.verify` in the language server on a file and prints its counts beside the `cannot` lines of `infracle verify` | `python3 prototype/permissions/perf/lsp_probe.py R FILE...` |
| `targets.py` | The perf targets of the memo as a check: runs `bench.py`'s models and fails on a median over its budget | `python3 prototype/permissions/perf/targets.py B` |

Before `baseline.py` or `perturb.py`, run the check scripts that compose the `composed` models, with `R`: `sh prototype/permissions/p47/run_p45.sh R`, `python3 prototype/permissions/p47/checks.py R`, `python3 prototype/permissions/guardrails/checks.py R`, `python3 prototype/permissions/templates/checks.py R`.
