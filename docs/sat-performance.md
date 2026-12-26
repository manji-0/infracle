# The permission checks on a SAT solver: where the time goes (P49)

<!-- constrained-by ./audit-permissions-2026-12.md#decisions-taken-2026-12-20 -->
<!-- constrained-by ./grant-scope.md#fixpoint-and-encoding -->
<!-- constrained-by ./permissions.md#implemented -->

Status: **implemented (2026-12-22, branch `p49-impl`); the user took every recommended Decision (2026-12-22).** P51 made the same formulas cheaper to build (2026-12-24, [Implemented (P51)](#implemented-p51)) and the user took [Decision 8](#decision-8-the-formula-of-a-check-whose-rounds-do-not-end) (b) the same day. Each Decision below records the option taken; [Implemented](#implemented) says what was built and checked. The measurements, the prototypes and the checks are in [`prototype/permissions/perf/`](../prototype/permissions/perf/README.md).

## Overview

The audit measured `compromise` at 1.5 s for a chain of 50 sets and over 60 s for 200, and named the cause "one formula per set and `n + 3|C|` queries of it" ([audit](./audit-permissions-2026-12.md#performance)). The user decided that the checks stay on a SAT solver: the speed-up keeps the solver and does not replace it with a fixpoint ([Decisions taken](./audit-permissions-2026-12.md#decisions-taken-2026-12-20), row "P49 performance").

This memo re-measures on today's code (`95a23c2`: P47's revoke layers and scopes, P53's guardrails and `managedFrom`, P48's created sets) and finds:

- **The solver is rarely the cost.** In every shape but one, 75 to 100% of the time is spent building the formula, not solving it. Without a condition that reaches a held set, every subject's formula folds to constants and the solver is never asked anything hard.
- **The rounds run to their bound** whenever a condition reaches a held set. The unrolling stops at "the first round equal to the one before", and *equal* there means the same literals. A round that depends on a free position variable builds new gates every time, so it never compares equal, and the formula grows to `n + n·(A+1) + L` rounds, while the closure is reached in a tenth of them.
- **Host work repeats itself.** Each round re-asks the formula for every escalation of every held set. Most of those calls find gates that exist already, so they add nothing, but they are `subjects × rounds × n²` hash lookups: `n⁴` for `compromise`, `n³` for `verify`.
- **The query count is the smaller term.** Every query that reaches the solver is satisfiable: a goal that cannot be reached folds to the constant false and is answered without a solve. Only the `dense` shape, where every goal depends on a position, spends most of its time solving.
- **What may change the bytes.** Verdicts and set blocks are answers of the formula: under a solver with randomized heuristics none of them changes on any of 6,292 models. A chain is read from *one model* of the formula, and 11% of the oracle's models print another chain under the same randomization (see [What must stay identical](#what-must-stay-identical)). So any change to a `cannot` formula, its variable numbering or the queries asked before it may change a chain while every answer stays right.
- **The language server does not run the permission checks.** `infracle.verify` returns no `cannot` verdict, which breaks [lsp.md](./lsp.md#how-to-check-stage-3)'s rule that its verdicts are the CLI's.

The recommendation keeps every byte of every output but the `--smt2` files: the `cannot` formulas keep today's clause stream exactly, with only the host's repeated work removed; the set blocks, whose bytes are answers only, get rounds stopped by a SAT check and goals read from models; the language server runs the checks under its deadline.

## Measurements

<!-- derived-from ../prototype/permissions/perf/README.md -->

**Method.** `bench.py` on an Apple M5 Max (18 cores, 128 GB), release build of `95a23c2`, one process at a time. Each row is one untimed warm-up and then five timed runs (three over 5 s, one over 60 s), reported as the median and the spread `(max − min) / median`. Every timed run printed the same bytes, with one set block per set for `compromise` and one line per `cannot`. Child CPU time equals wall time within 2% on every row over 50 ms, so each run is bound by one core. The spread is at most 8% on every row over 50 ms, and at most 17% below it, where process start-up dominates. The machine was shared: its load average was about 3.6 of 18 cores. A row over 300 s was stopped and is shown as `>300`; larger sizes of that shape and command were skipped (`—`).

The shapes (`gen.py`, with N components, five `cannot` checks): `audit-chain` and `audit-sparse` are the audit's generator, verbatim. `chain` is a chain of assumes. `sparse` is an imported account: named reads and writes, a fifth of them with a network condition, a third of the sets assuming one other. `dense` gives each set three to five trusts and holds patterns and a few grants. `guarded` has four accounts, a `Policy` per ten sets, a `Guardrail` per twenty, `revoke`, an `anyone` set and created sets. The largest tracked real states have 10 to 23 sets ([Checks](#checks)).

`compromise`, median seconds:

| Shape | 10 | 25 | 50 | 100 | 200 | 400 |
|---|---|---|---|---|---|---|
| audit-chain | 0.006 | 0.075 | 0.93 | 14.9 | >300 | — |
| audit-sparse | 0.027 | 0.60 | 8.5 | 75.8 | >300 | — |
| chain | 0.007 | 0.091 | 1.10 | 16.3 | >300 | — |
| sparse | 0.003 | 0.047 | 0.039 | 0.51 | 6.5 | 105 |
| dense | 0.007 | 0.064 | 0.38 | 9.9 | 245 | >300 |
| guarded | 0.043 | 0.59 | 0.059 | 9.4 | 3.0 | 5.3 |

`verify`, median seconds:

| Shape | 10 | 25 | 50 | 100 | 200 | 400 |
|---|---|---|---|---|---|---|
| audit-chain | 0.003 | 0.010 | 0.055 | 0.45 | 5.1 | 56.2 |
| audit-sparse | 0.006 | 0.028 | 0.004 | 0.006 | 0.008 | 0.015 |
| chain | 0.005 | 0.028 | 0.21 | 1.78 | 20.3 | 237 |
| sparse | 0.003 | 0.004 | 0.006 | 0.005 | 0.023 | 0.020 |
| dense | 0.004 | 0.010 | 0.029 | 0.11 | 0.48 | 2.25 |
| guarded | 0.018 | 0.081 | 0.007 | 0.83 | 0.011 | 0.022 |

The real states take 6 to 11 ms for either command, most of it process start-up: `samples/terraform-pubsub-secure` (13 sets) 10 ms, `prototype/permissions/p47/core.infra` (17 sets, 20 checks) 11 ms, the composed `p47/out/aws.probe.infra` 7 ms. The audit's figures are reproduced: `audit-chain` at 100 takes 14.9 s (the audit 27.1 s on another machine), `audit-sparse` at 50 takes 8.5 s (8.6 s in the coordinator's re-check). The full table, with the work counts below, is `prototype/permissions/perf/bench-95a23c2.tsv`.

`verify` does not follow the size: it asks five checks, and the time of each is the time of its subject's formula. A subject that reaches little is cheap at any size. Where a subject reaches a long chain (`audit-chain`, `chain`) `verify` grows as `n³`.

## Where the time goes

The instrumented binary (`instrument.patch`) prints, per subject, the goals asked, the solves, the rounds built and their bound, the variables and clauses, and the time spent building and solving. The output is byte-identical to the reference.

| Row | Time | Building | Solving | Solves / goals | Rounds built, largest / bound |
|---|---|---|---|---|---|
| audit-chain 100 `compromise` | 14.9 s | 98% | 0% | 10,200 / 40,000 | 100 / 300 |
| chain 400 `verify` | 237 s | 99% | 0% | 3 / 5 | 400 / 1,200 |
| audit-sparse 50 `compromise` | 8.5 s | 75% | 23% | 3,630 / 10,000 | 150 / 150 |
| audit-sparse 100 `compromise` | 75.8 s | 80% | 19% | 7,662 / 40,000 | 300 / 300 |
| sparse 400 `compromise` | 105 s | 99% | 0% | 9,118 / 640,000 | 1,200 / 1,200 |
| guarded 100 `compromise` | 9.4 s | ~100% | 1% | 1,698 / 40,000 | 715 / 715 |
| dense 200 `compromise` | 245 s | 30% | 67% | 158,600 / 160,000 | 600 / 600 |

Three things make up the time.

1. **Host work per round.** Each round asks, for every target and every held set, the escalation between them, and then the grants and revokes. In a model without conditions every answer folds to a constant, so no variable is made and the solver does nothing (`audit-chain` 100 has 101 variables over all 100 subjects). The time is then `rounds × n²` lookups per subject: `n³` per `cannot`, `n⁴` for the set blocks. A profile of `audit-chain` 100 puts it in hashing the per-round cache keys, allocating the list of compute each set runs on, and `gate`'s lookups. Almost every call finds a gate that exists already: it adds nothing to the formula.
2. **Rounds run to the bound.** The unrolling stops at "the first round equal to the one before" ([grant-scope.md](./grant-scope.md#fixpoint-and-encoding)), and the test compares literals. Once a held set depends on a position variable, its row is a new gate in every round, and every set it reaches follows, so the test never succeeds and the formula is built to `n + n·(A+1) + L` rounds (300 for 100 sets and no account, 715 for `guarded` at 100 with four accounts). The closure is reached much earlier: on `audit-sparse` 50, a SAT check per round ("can any bit still turn on?") finds the fixpoint after 593 rounds in total over the 50 subjects, against 5,893 built.
3. **Solves.** A goal the attacker cannot reach is the constant false and needs no solve, so every solve is satisfiable, and each answers one goal. In `dense`, where every goal depends on a position, 158,600 solves take two thirds of 245 s. In the other shapes solving is 0 to 23%. The same solves answer most goals for free: on `audit-sparse` 50, reading each solve's model for every other goal of the block and asking the rest together needs 779 solves instead of 3,630, with the same answers.

The audit's cause, "one formula per set and `n + 3|C|` queries", is the third and smallest of these. The first two account for 75 to 100% of the time in every shape but `dense`.

## What must stay identical

<!-- constrained-by ./permissions.md#output -->

The outputs fall in two kinds.

- **Answers of the formula:** each `cannot` verdict, each set block's `holds:`, `read:`, `write:` and `delete:` lines, and the exit code. Any SAT-sound encoding gives the same answers.
- **Values of one model:** the chain of an unmet `cannot`. [permissions.md](./permissions.md#implemented) says it is "one the solver found", picked by a rule from the model the solver returned. Where several positions or several routes work, the model decides which one the chain names.

`perturb.py` measures how much depends on the model. It reruns every baseline model with batsat's heuristics randomized (random polarity, random initial activity, 5% random decisions; the same formula and the same queries), with three seeds:

| Models | Answers changed | Chains changed: ` from N` only | Chains changed: steps |
|---|---|---|---|
| 31 tracked, 237 composed (real states and probes) | 0 | 1 (composed) | 0 |
| 6,000 oracle (seeds 4242, 7, 99) | 0 | 297 to 314 per seed | 379 to 400 per seed |
| 24 generated | 0 | 4 | 2 to 3 |

About 700 models (11%) print another chain under each randomization. An example: `Reader writes DbB from Vpc` becomes `Reader writes DbB from elsewhere`. In others the steps change, as in `AppDeploy reads FnA from Office` becoming `Ci grants AcctOrg from Office` followed by `Ci reads FnA`. Both chains are true.

So: the set blocks may move to any SAT-sound encoding with their bytes unchanged. A `cannot` keeps its bytes for certain only if its formula, its variable numbering and the queries asked of it stay the same, clause for clause. Stopping a `cannot`'s rounds early is SAT-sound, and it changes the chains of 309 of the 6,292 baseline models (one composed real state among them).

The `--smt2` files write the formula and every query. They change with any change to the formula, even one that keeps every other byte.

## Options

Every option keeps batsat and decides every answer by SAT. Each was built as a switch in `variants.patch` or `host.patch` (on a copy of the crate under `prototype/permissions/perf/out/`) and run through the baseline and the benchmark.

**(H) Host work removed, the same formula.** `host.patch`: a request's `perm` is reused while its inputs are the same literals; a term of a round whose set is held, granted and lifted by the same literals as in the round before is the term of that round; a disjunction of the same literals is the gate it was. Each skipped call would only have found gates that exist, so the variables, the clauses, their order, the queries and the SMT-LIB text are unchanged. The compute each set runs on is listed once, and maps that are only looked up use FxHash. **Baseline: 0 of 18,876 rows differ, `--smt2` included.**

**(F) Rounds stopped by a SAT check.** After each round, one solve asks whether any bit of the new round can be on where the old one is off, for some choice of the positions. When it cannot, every later round equals this one (each round is a function of the one before), so the unrolling stops. This is the rule [grant-scope.md](./grant-scope.md#fixpoint-and-encoding) states ("stops at the first round equal to the one before"), with *equal* read as equal functions, not equal literals.

**(R) Goals read from models.** A block asks the disjunction of its open goals. Every goal true in the model is reachable. The rest are asked again together, and an unsatisfiable disjunction settles all of them at once. The number of solves is at most the number of reachable goals plus one, and in practice a few per block.

**(S) One formula per model, the start as assumptions.** `h[0][s]` is a fresh input per set (the constant true for an `anyone` set). A block is asked under the assumptions "start `s`, no other start". The rounds are built once for all subjects and stopped by (F) over every choice of start; goals are read by (R). The P44 memo's "incremental solving" becomes incremental across subjects.

**Activation literals for `cannot`.** (S) extends to checks: a component subject is its `runsAs` as assumptions, and `.from(N)` assumes the position literals outside `N` false. It changes chains (above).

**Query reduction by implication.** If a set `t` is in `holds` of `s`, every block line of `t` is within that of `s` (the closure is monotone and idempotent). With (R), a block needs a few solves, so this would save little, and it adds a proof obligation of its own. Not pursued.

**Symmetry (twin classes, as P38).** Sets alike but for their names could share one block, read through a renaming. No real state measured has such twins, and (R) and (S) already make a block cheap. Left out of P49.

**Another SAT solver.** CaDiCaL and Kissat (both MIT) have Rust bindings that build C or C++ sources with the `cc` crate, so a clean build needs a C/C++ compiler, which P44 Decision 1 kept out. `varisat` (MIT/Apache-2.0) and `splr` (MPL-2.0) are pure Rust. Solving is at most 23% of the time in every shape but `dense`, and after (R) in no shape the main cost. A new solver also returns other models, so it changes 11% of the oracle's chains unless chains are defined without the model ([Decision 1](#decision-1-what-a-chain-may-depend-on)). These are read from the crates' licenses as published; the bindings were not built here.

Measured on the prototypes, median seconds (`compromise` uses (H) for its `cannot` lines in every column):

| Shape, sets | Today | (H) | (H) + (F) + (R), per subject | (H) + (S) |
|---|---|---|---|---|
| audit-chain 100 | 14.9 | 0.99 | 0.95 | 0.95 |
| audit-chain 200 | >300 | 10.6 | 9.9 | 10.5 |
| audit-chain 400 | — | 118 | 111 | >120 |
| audit-sparse 100 | 75.8 | 32.8 | 1.30 | 2.84 |
| audit-sparse 200 | >300 | >120 | 16.8 | 33.0 |
| chain 200 | >300 | 12.4 | 11.1 | 12.1 |
| chain 400 | — | >120 | 115 | 115 |
| sparse 400 | 105 | 7.8 | 1.88 | 34.6 |
| dense 100 | 9.9 | 9.2 | 1.69 | 0.49 |
| dense 200 | 245 | >120 | 24.2 | 5.2 |
| dense 400 | >300 | — | >120 | 49.7 |
| guarded 100 | 9.4 | 1.26 | 0.35 | 0.68 |
| guarded 400 | 5.3 | 4.07 | 3.90 | 53.5 |

`verify` with (H): `audit-chain` 400 from 56.2 s to 0.60 s, `chain` 400 from 237 s to 2.6 s, `dense` 400 from 2.25 s to 1.50 s, `guarded` 100 from 0.83 s to 0.21 s. The real states stay at 6 to 12 ms under every option.

The prototype columns were timed with a cap of 120 s and, for the last two, while the (H) sweep ran on another core: their spread is up to 47% (`audit-sparse` 100 with (S)) and 63% (`dense` 200 with (F)+(R)), against at most 8% for the reference. They rank the options; they are not the figures of the implementation.

What the table shows:

- (H) alone removes the `n³` host work of a `cannot` (`verify` 20 to 90 times faster on chains) and most of it for the blocks, with every byte unchanged.
- (F) and (R) remove the rounds past the closure and the solve per goal: 25 to 60 times faster than (H) on the conditional shapes (`audit-sparse`, `sparse`, `guarded`).
- (S) wins only on `dense`, where every subject reaches most sets and the rounds of one subject are the rounds of all. Elsewhere one formula holds the deepest subject's rounds and every set's inputs for all subjects, and it loses up to 14 times against (F)+(R) (`guarded` 400).
- Neither breaks the `n⁴` of the chains: 50 subjects that each reach a chain of `n` sets still build `n` rounds each. A chain of 400 sets takes about 110 s for `compromise` under every option.

Equivalence: (H) 0 of 18,876 rows differ (`compromise`, `verify` and `--smt2`). (H) with (F)+(R) on the blocks, and (H) with (S) on the blocks: 0 of 12,584 rows differ (`compromise` and `verify`; these switches are off with `--smt2`). (F) on the `cannot` formulas: 618 of 12,584 rows differ, 309 models, every one a chain.

## The language server

`infracle.verify` in the language server calls `render::verdicts`, which reads `slo`, outage objectives, checks, properties and `resistsCompromise`, and no `cannot`. `lsp_probe.py` on `samples/permissions/escalation.infra`, `samples/permissions/guardrails.infra` and `prototype/permissions/audit/core/c1.infra` gets `{ "met": 0, "unmet": 0, "notDecided": 0 }`, where `infracle verify` prints 4, 6 and 8 `cannot` verdicts. Stage 3 of the language server predates P44, and [lsp.md](./lsp.md#how-to-check-stage-3) requires its verdicts to equal the CLI's. `permissions::analyse` takes no `Stop`. batsat can be stopped: its `Callbacks::stop` is polled during a solve, and a stopped solve answers "unknown".

## Decisions

Each Decision gives its options, what each costs, and a recommendation. Every recommendation follows the user's rule: the option that is semantically right and faithful to what is printed today, never the one that is quick. Decisions 1, 4, 5 and 6 touch earlier decisions, and each says which.

### Decision 1: what a chain may depend on

<!-- constrained-by ./permissions.md#implemented -->

This touches P44's rule "the chain is one the solver found" ([permissions.md, Implemented](./permissions.md#implemented)) and P49's own requirement that every output stay byte-identical.

| Option | Effect | Cost |
|---|---|---|
| **(a) Each `cannot` keeps today's formula clause for clause; only (H) applies to it** | Every chain stays byte-identical, by construction and by the baseline. `verify` on `chain` 400 goes from 237 s to 2.6 s, `audit-chain` 400 from 56 s to 0.60 s | The chain stays tied to batsat 0.6 with its default options: a solver upgrade or a change of the `cannot` encoding moves 11% of the oracle's chains |
| (b) A chain defined without the model: after the verdict, fix the model by a rule (the earliest round, then the positions in declaration order, each fixed by assumptions) | Chains no longer depend on the solver, so checks may use (F) and (S) too, and the solver may change | Changes the chains of about 700 of the 6,292 baseline models once, and needs a rule and an oracle for it. The P49 requirement does not allow it |

**Recommended and taken (2026-12-22): (a).** It is what P49 asks: every printed byte stays. The chain is valid either way, so (b) is not more correct; it is a different output, and it belongs in a stage that wants it (for example one that changes the solver).

### Decision 2: the encoding of the set blocks

| Option | Effect | Cost |
|---|---|---|
| (a) Per subject, with (H) only | Byte-identical, `--smt2` too. `audit-sparse` 100 takes 32.8 s, `dense` 200 over 120 s | Leaves the rounds at their bound and one solve per goal |
| **(b) Per subject, with (H), (F) and (R)** | `audit-sparse` 100 in 1.3 s, `sparse` 400 in 1.9 s, `guarded` 400 in 3.9 s, `dense` 200 in 24 s | A SAT check per round, a few solves per block |
| (c) One formula per model, with (H), (F), (R) and the start as assumptions (S) | `dense` 200 in 5.2 s and 400 in 50 s; `sparse` 400 in 35 s and `guarded` 400 in 54 s | The `--smt2` files change (Decision 4); one formula holds every subject, so its rounds are the deepest subject's |

**Recommended and taken (2026-12-22): (b).** Every option gives the same blocks on all 6,292 baseline models: the set blocks print answers, not a model, so the encoding is free. (b) is fastest or within 2 times of the fastest on five of the six shapes, and it keeps one formula per subject, the unit `--smt2` writes and P44 Decision 3 describes. This touches the user's example in the P49 row ("one formula per model and assumptions"): measured, (c) is the better choice only for `dense`, and up to 14 times slower elsewhere. If the user prefers (c) for its shape, the `dense` rows are its case.

Under (b) and (c) alike, `--smt2` gains the fixpoint queries and the disjunctions of (R) (Decision 4).

### Decision 3: when the rounds stop

<!-- constrained-by ./grant-scope.md#fixpoint-and-encoding -->

This refines [grant-scope.md, Fixpoint and encoding](./grant-scope.md#fixpoint-and-encoding) and P44 Decision 3 ("unroll `K` rounds in one formula"), without changing either.

| Option | Effect | Cost |
|---|---|---|
| **(a) The set blocks stop at the first round equal to the one before as a function, checked by one SAT solve per round; a `cannot` keeps the literal test (Decision 1)** | The blocks' formulas end at the closure (593 rounds for `audit-sparse` 50 instead of 5,893) | One solve per round of a block |
| (b) The literal test everywhere | Nothing changes | The blocks keep 3n to 7n rounds whenever a condition is reached |

**Recommended and taken (2026-12-22): (a).** The bound `K` and its argument stay as they are; the SAT check only finds where the rounds stop changing, which the literal test misses.

### Decision 4: what `--smt2` writes

This changes P44's file layout (`<Set>.smt2` per set block, [permissions.md, Implemented](./permissions.md#implemented)).

| Option | Effect | Cost |
|---|---|---|
| **(a) The formula the CLI solves: under Decision 2 (b), `<Set>.smt2` as today with the fixpoint queries and the disjunctions of (R); under (c), one `blocks.smt2` with `check-sat-assuming`; `cannot-<i>.smt2` unchanged (Decision 1)** | The files remain what z3 can check against the CLI's answers, which is their purpose | The file layout changes; the z3 cross-check of P44 is redone on the new files |
| (b) Keep today's files: with `--smt2`, the blocks are built the old way | Files byte-identical | The files no longer describe the formula the CLI took its answers from, and the slow path stays for `--smt2` |

**Recommended and taken (2026-12-22): (a).** A file that describes a formula the CLI did not solve checks nothing.

### Decision 5: the SAT solver

This keeps P44 Decision 1 ([permissions.md](./permissions.md#decision-1-the-solver-and-how-it-is-linked)).

| Option | Effect | Cost |
|---|---|---|
| **(a) batsat 0.6, pinned, default options** | Chains unchanged (Decision 1 (a)) | none |
| (b) CaDiCaL or Kissat through `cc`-built bindings | Faster on hard instances; here solving is not the main cost after (R) | A C/C++ compiler for every build, other models, so 11% of the oracle's chains change |
| (c) Another pure-Rust solver (`varisat`, `splr`) | No build change | Other models, chains change; `splr` is MPL-2.0 |

**Recommended and taken (2026-12-22): (a).** Under Decision 1 (a) the chains depend on batsat's exact behaviour, and the measurements give no reason to pay for a change.

### Decision 6: the language server runs the `cannot` checks

This changes the language server's verdicts ([lsp.md, Stage 3](./lsp.md#stage-3-analysis-results)), which today leave out every `cannot`.

| Option | Effect | Cost |
|---|---|---|
| **(a) `infracle.verify` runs every `cannot` and places each verdict on its check, with the CLI's line. `Stop` is checked before each check, before each round and, through batsat's `stop` callback, during each solve; a stopped check is `not decided` (`Stopped`)** | The server's verdicts equal the CLI's again, as lsp.md requires. A check that finishes gives the CLI's bytes; one that does not says so | Adds diagnostics where none were; the deadline must reach into the solver |
| (b) Leave the server as it is | No change | The server shows a model with only `cannot` checks as having no verdict at all |

**Recommended and taken (2026-12-22): (a).**

### Decision 7: the targets

**Recommended and taken (2026-12-22): the budgets of [Targets](#targets), checked by `targets.py`, as the acceptance of P49's implementation.** They are set from the prototypes, at about twice their medians, on the shapes and sizes where today's code fails worst.

### Decision 8: the formula of a check whose rounds do not end

<!-- constrained-by #decision-1-what-a-chain-may-depend-on -->
<!-- constrained-by #decision-3-when-the-rounds-stop -->
<!-- derived-from #implemented-p51 -->

**Taken (2026-12-24): (b).** This touches Decisions 1 (a), 3 (a) and 4 (a). It was found by P51's `deploy` rows ([compute-roles.md, Decision 9](./compute-roles.md#decision-9-cost)).

A `cannot` keeps the literal test, so its rounds run to the bound `K` once a set held under a condition has two ways in ([the cause](#the-cause)). For most models that is cheap since P51: 1,200 rounds of `sparse` 400 with `deploy` are 196,178 clauses. For `guarded` 400 with `deploy` it is not. There 398 of 400 sets are held under a condition, each round adds about 31,000 clauses, and 2,860 rounds are **88,284,518 clauses** for one check. Two of its five checks are of this kind. Writing them takes minutes and 5 GB, and the solve takes 0.8 s. No way of building that formula meets 0.1 s, or 8 s.

The rounds stop changing as functions at round 8.

| Option | Models whose output changes, of 6,295 | `guarded` 400 `deploy`, `verify` / `compromise` | Cost |
|---|---|---|---|
| (a) As today: every check is unrolled to the literal fixpoint or `K` | none | over 10 s / over 32 s (228 s of CPU for `verify`) | Both budgets are missed. In the language server the first such check uses up the deadline, so the checks after it are `not decided` too |
| **(b) A check whose rounds up to `K` would add more than 1,000,000 clauses, as many each as the last one did, ends at the first round equal to the one before as a function. A second solver is asked for that, so the check's own solver sees one query, as today** | **none**, `--smt2` files included | 0.09 to 0.15 s / 0.8 s | A second rule for when rounds stop, with a number in it. A model over the limit may print another chain than the full formula would, equally true. Its `cannot-<i>.smt2` is the shorter formula, which is the one that was solved |
| (c) Every check ends there | 191 print another chain (86 of them other steps), no verdict changes; the `--smt2` files of 1,131 models change | as (b) | Changes chains that users may have pinned |
| (d) The verdict from the short formula, the chain from the full one | none | missed: both checks are unmet, so both need the chain | Two formulas per check |
| (e) A chain defined without the model (Decision 1 (b)) | not measured; Decision 1 estimates about 700 | not measured | A stage of its own, with a rule and an oracle |

- **(b) is sound for the verdict.** Each round is a function of the one before, so once two are equal as functions all later ones are. A goal asked at that round is the goal at `K`. This is Decision 3's argument, for the checks.
- **(b) changes no model that exists.** The largest formula of a check in the baseline has 13,080 clauses, and the limit is on a projection from the model, not on time, so the output does not depend on the machine. A limit of 100,000 also changes none.
- **On `guarded` 400 `deploy` itself (b) prints the bytes of the full formula**: `verify` of `54c2920` ended after 46 minutes and 6 GB, and an earlier build of the implementation after 298 s, with the same output. That is one model, and no proof for others.
- **`verify` is met narrowly:** 0.087 s at a load average of 14, 0.15 s at 24 to 34. It was not measured on an idle machine.
- **Not certain:** that a chain never changes above the limit. In 191 of the 6,295 models of option (c) it does.

**Recommended and taken (2026-12-24): (b).** It is the only option measured that reaches the budgets and keeps every byte of every model we have. **Strongest argument against:** Decision 1 (a) says a check keeps its formula clause for clause, and (b) gives that up for models of a size nobody has shown us. The limit is a number to defend.

**Implemented** (`MOST_CLAUSES`, `Build::turns_a_bit_on_beside`, `Formula::some_turns_on`). The second solver holds the clauses of the check under its own variables and obeys the same deadline. The `cannot-<i>.smt2` of a check that ends this way says so in a comment. With the limit at 0, where every check ends at its first equal round, the oracles of P47 and P50 (`--p50d`) agree with every verdict of 358 random models. `guarded` 400 `deploy` at a load near 42: `compromise` 0.74 s and `verify` 0.13 s of user CPU, so `verify` is over its 0.1 s on a machine that busy.

## Targets

Budgets for one core of the measuring machine (`targets.py`; `--scale` for another machine), about twice the prototype's median under the recommended options:

| Shape, sets | Command | Today | Prototype | Budget |
|---|---|---|---|---|
| audit-chain 100 | `compromise` | 14.9 s | 0.95 s | 2 s |
| audit-chain 200 | `compromise` | >300 s | 9.9 s | 20 s |
| audit-chain 400 | `verify` | 56.2 s | 0.60 s | 2 s |
| chain 400 | `verify` | 237 s | 2.6 s | 6 s |
| audit-sparse 100 | `compromise` | 75.8 s | 1.3 s | 3 s |
| audit-sparse 200 | `compromise` | >300 s | 16.8 s | 35 s |
| sparse 400 | `compromise` | 105 s | 1.9 s | 4 s |
| dense 100 | `compromise` | 9.9 s | 1.7 s | 4 s |
| dense 200 | `compromise` | 245 s | 24 s | 50 s |
| guarded 400 | `compromise` | 5.3 s | 3.9 s | 8 s |
| guarded 400 | `verify` | 0.022 s | 0.021 s | 0.1 s |
| real states (largest four) | both | ≤ 11 ms | ≤ 12 ms | 50 ms |

Since P51 the same budgets hold for each of these models with one compute per four sets, as `idle` (nobody writes it) and `deploy` (two sets write all of it). `written` and `shared` are timed without a budget. The rows and their figures are in [Implemented (P51)](#implemented-p51).

Not targeted, because no option measured meets a useful budget: `compromise` on chains of 400 sets (about 110 s under every option) and `dense` at 400 (50 s under (S), over 120 s under (F)+(R)). Both come from building one formula per subject over a long chain, and are left open ([Left out](#left-out)).

**Update (P52a, 2026-12-26).** The removal of host work in P51 also took the chains out of this list: `compromise` on `chain` 400 takes 1.3 s on the reference binary of P52a, and `dense` 400 takes 4.3 s. `audit-sparse` 400 still takes over a minute. The checks with a pattern as their subject have rows of their own (`targets.py --only each`, [permission-questions.md](./permission-questions.md#cost-of-the-pattern-checks)).

## Checks

<!-- derived-from #what-must-stay-identical -->

In [`prototype/permissions/perf/`](../prototype/permissions/perf/README.md), all written before any change to `crates/`:

- **`baseline.tsv`:** the hashes of stdout and stderr and the exit code of `compromise`, `verify` and `compromise --smt2` under the binary of `95a23c2`, for 6,292 models: 31 tracked models with permission output (every `MODEL` directory and every other tracked `.infra` file whose `compromise` prints a set block or a `cannot`), 237 models the P47, P53 and P48 check scripts compose from tracked states and probes, the P47 oracle's 2,000 models for each of seeds 4242, 7 and 99, and 24 generated ones (18,876 rows). The implementation must give 0 differing rows for `compromise` and `verify`, and for `--smt2` on every model whose files Decision 4 does not change (the `cannot-<i>.smt2` files). `baseline.py check B baseline.tsv --smt2 --reference R` prints any difference beside the reference.
- **The prototypes against it:** the reference binary 0 rows; (H) 0 rows with `--smt2`; (H)+(F)+(R) and (H)+(S) on the blocks 0 rows; (F) on the checks 618 rows (the reason for Decision 1).
- **`perturb.py`:** what depends on the model, as tabled above. Under the implementation, it must still find 0 changed answers.
- **`targets.py`:** the budgets of [Targets](#targets); it exits 1 on any median over budget.
- **`lsp_probe.py`:** under Decision 6 (a), the server's counts must equal the CLI's `cannot` verdicts on the three files above, and a deadline of 0.1 s on `chain` 400 must answer with `notDecided` checks.
- **The oracles:** P47's `oracle.py` `diffs 0` at seeds 4242 and 7, `checks.py`, `run_p45.sh`, `run_core.sh`, and P53's and P48's `checks.py`, unchanged.
- **z3:** under Decision 4 (a), z3 gives the CLI's answer to every query of the new `blocks.smt2` files of the samples and of 200 oracle models.

## Left out

- `compromise` on long chains (about 110 s at 400 sets under every option) and `dense` at 400: the remaining `n⁴` is one formula per subject times `n` rounds. Sharing rounds between subjects whose closures nest (a set held by `s` brings its own closure) is the next SAT-side step; it needs a proof that the blocks stay the same, and is not designed here.
- Chains defined without the model (Decision 1 (b)), activation literals for `cannot`, and another solver: a later stage, together, if wanted.
- Symmetry between sets alike but for their names.
- The 128 GB machine is not representative; `targets.py --scale` scales the budgets by a reference row.
- The perturbation table's 24 generated models are from the first version of `gen.py`; the tracked, composed and oracle rows are from the final corpus.

## Implemented

<!-- derived-from #decisions -->
<!-- derived-from #checks -->

Built on branch `p49-impl` from `d46d0d0`, every Decision as taken. The code is `crates/infracle-core/src/permissions/` and the language server's `verify.rs`.

- **(H), every subject (Decision 1).** A request's `perm` is reused while the literals it reads are the same; a term of a set held, granted and lifted by the same literals as in the round before is that round's term; a disjunction of the same literals is the gate it was; the compute each set runs on is listed once; the maps only looked up hash with FxHash. With (H) alone, `baseline.py --smt2` gives 0 of 18,876 rows differing.
- **A `cannot`** keeps the literal fixpoint test (`Fixpoint::Literal`): its formula, variable numbering, query and chain are those of `95a23c2`.
- **A set block** (`Fixpoint::Function`, Decisions 2 (b) and 3 (a)) stops its rounds at the literal test or, after it, at the first round where one solve finds that no bit can turn on for any choice of the positions; a constant question is answered without a solve. Its goals are answered together (R): the disjunction of the open goals is asked, every goal true in the model is reachable, and the rest are asked again until a disjunction is unsatisfiable. The bound `K` is unchanged.
- **`--smt2` (Decision 4 (a)).** Under Decision 2 (b) the files stay one per subject: `<Set>.smt2` holds the formula, the round queries (`round k+1 turns on a bit round k has off`), the disjunctions (`some of N open goals`), and then, after a comment line, one query per goal in the block's order with the answer the block prints. Those per-goal queries are not solved one by one by the CLI: each answer is read from the model of a disjunction above or settled by the unsatisfiable one, and is written as a query so that z3 checks every printed answer on its own (a disjunction alone would not show which goals its model makes true). The Checks bullet's `blocks.smt2` is the file of option (c), not taken; the files checked are the `<Set>.smt2` files. `cannot-<i>.smt2` is unchanged.
- **The solver (Decision 5 (a)).** `batsat = "=0.6.0"`, default options. A solve is three-valued: an interrupted one is `Stopped`, never "unsat".
- **The language server (Decision 6 (a)).** `permissions::analyse` takes a `Stop`, checked before each block and each check and before each round; batsat's `stop` callback reads it on the first poll and every 64th (a poll comes before each decision) and keeps answering "stop" once it has, since batsat polls again after a search gives up. `Stop::never` installs no callback. `render::verdicts` asks for the `cannot` checks after the compromise checks; a check that finishes shows the CLI's line and chain on its statement, a stopped one `not decided (Stopped: ...)`. A stopped set block prints `permission set S "label": not decided (Stopped: ...)`, which the CLI, passing no stop, never prints.
- **No switch of the prototypes is in `crates/`.** `instrument.sh` now builds `instrument.patch`, `host.patch` and `variants.patch` on the crates of `95a23c2` (`git archive`), where they still apply, and `--current` builds `perturb.patch` (`INFRACLE_PERTURB` alone) on the implementation. `smt2_check.py` compares the `--smt2` files file by file and runs z3 on them.

Checked, on the release binary of the implementation (`R` the binary of `95a23c2`):

- **`baseline.py check B baseline.tsv --smt2 --reference R`**, after the composing scripts with `R`: of 18,876 rows, 0 of the 12,584 `compromise` and `verify` rows differ. All 6,292 `--smt2` rows differ, since every model has a set; `smt2_check.py files R B` classifies each of the 6,292 models as "only set files differ": stdout, stderr and the exit code of `compromise --smt2` are the reference's, the file names are the same, and every `cannot-<i>.smt2` is byte-identical.
- **z3 5.5.0** (`smt2_check.py z3`) gives the CLI's answer to every query of the two samples (19 files, 9 of them set files, 208 queries) and of 200 oracle models of seed 4242 (1,311 files, 815 set files, 16,520 queries).
- **`perturb.py R I 1 2 3`**, `I` built with `--current perturb.patch`: 0 changed answers; 705, 705 and 702 models print another chain (` from N` or steps), as under the reference.
- **`targets.py B`**, three full serial runs; the machine was never idle (other sessions were building), so each run carries its load. The third, at the lowest load (3.95 at its start, 3.37 at its end, on 18 cores), met every budget (failures 0); medians of three timed runs after a warm-up, spread in brackets: `audit-chain` 100 0.97 s (1%), 200 10.3 s (3%); `audit-chain` 400 `verify` 0.56 s (1%); `chain` 400 `verify` 2.37 s (1%); `audit-sparse` 100 1.31 s (4%), 200 17.2 s (1%); `sparse` 400 1.96 s (3%); `dense` 100 1.70 s (0%), 200 17.0 s (5%); `guarded` 400 3.89 s (1%), `verify` 0.021 s (2%); the four real states 5 to 11 ms. The second run (load 12.0 to 8.7) also met every budget, with spreads up to 40% (`dense` 100 2.24 s) and 26% (`sparse` 400 2.75 s). The first, while another session's `rustc` held 14 cores (load 9.5 at its start, 23 at its end), failed one row: `guarded` 400 `compromise` 8.30 s (spread 35%) against 8 s; rerun alone with seven timed runs that row took 4.14 s (spread 4%).
- **`lsp_probe.py`**: the server's counts equal the CLI's `cannot` verdicts on `escalation.infra` (2 met, 2 unmet), `guardrails.infra` (4, 2) and `c1.infra` (5, 3). `chain` 400 with a 0.1 s deadline answers in 0.110 s with 5 `notDecided`; with the default deadline, 2 met and 3 unmet in 2.75 s, as the CLI.
- **Unchanged oracles:** P47 `oracle.py` `diffs 0` on (A) and (B) at seeds 4242 and 7; `checks.py` 32 flips, 31 controls, 7 agreements, failures 0; `run_p45.sh` same as both expected files; `run_core.sh` as expected; P53 `checks.py` 19 flips, 22 controls, 1 drift, failures 0; P48 `checks.py` 16 flips, 7 controls, failures 0, and `--selfcheck` 0 failures on both binaries.
- **Tests** written first: the language server's sample comparison counts `cannot` lines; the three files above place each verdict with the CLI's line and chain; a 0.1 s deadline on a chain of 400 sets (fails at 4.95 s without the check before each round); a raised `Stop` leaves every check and block not decided; a pigeonhole solve stops at its deadline; the `--smt2` layout of a set file, a block whose rounds a solve stops, and the same `compromise` output with and without `--smt2`. `cargo test`: 1,399 passed.

Left open: as [Left out](#left-out); `instrument.patch`'s `INFRACLE_PERF` counters are not rebased onto the implementation (no check needs them).

## Implemented (P51)

<!-- derived-from #decision-1-what-a-chain-may-depend-on -->
<!-- derived-from ./compute-roles.md#decision-9-cost -->

The speed that [compute-roles.md, Decision 9](./compute-roles.md#decision-9-cost) asks for before P51b. Every formula is the one of `54c2920`, clause for clause, and so is every `--smt2` file. Two of the 22 new rows still missed their budget by that alone; [Decision 8](#decision-8-the-formula-of-a-check-whose-rounds-do-not-end) is for them. The figures below are those before it.

### The cause

Counts are from an instrumented copy of `54c2920`. They do not depend on the load of the machine, which was high.

**The solver is not the cost.** The set blocks are not either: the 400 blocks of `sparse` with `deploy` take 3.7 s together. One `cannot` runs into the cap.

| Check | Rounds, of the bound | Clauses | Conflicts | Building | Solving |
|---|---|---|---|---|---|
| `sparse` 400 `deploy`, `cannot-1` (met) | 1,200 of 1,200 | 196,178 | 0 | 92.9 s | none |
| `sparse` 400 `deploy`, `cannot-3` (unmet) | 1,200 of 1,200 | 196,295 | 0 | 73.0 s | 2.6 ms |
| `guarded` 400 `pass` edges, `cannot-1` | 2,860 of 2,860 | 11,511 | 0 | 2.0 s | none |
| `guarded` 400 `deploy`, `cannot-1` | 2,860 of 2,860 | 88,284,518 | 0 | 970 s | 0.8 s |

1. **The rounds of a check run to the bound when a set held under a condition has two ways in.** The bit of round `k + 1` is `or(h, X, Y)`, with `h` the bit of round `k`. With one way in, `or(X, X)` is `X` and the bit stops changing. With two that are different literals, `h` is the gate `or(X, Y)`, and `or(h, X, Y)` is a new gate in every round, although it is the same function. The literal test then never succeeds. P49 saw the effect; this is what triggers it.
2. **That explains the jump between 10 and 20 compute.** It lies between 10 and 11. The eleventh compute runs as `S0042`. That set writes `C0211`, which runs as `S0211`, and `S0211` leads to `S0256`. `S0256` was reached through `S0131` alone, under a condition. Now it has two ways in, and their literals differ. Its bit and those of the three sets behind it get a new literal each round, and `cannot-1` goes from 7 rounds and 97 clauses to 2,860 rounds and 28,662.
3. **Each round asked every held set for everything.** One literal that changes made the round ask `n` sets for `4n` requests and more, each with a copy of the request and a lookup by hash. `sparse` 400 `deploy` spent 77 ms a round to add 43 gates. So a check with a few thousand clauses took minutes.
4. **`write` with `runsAs` is slower than `pass` in `guarded` because it reaches more sets**, 398 against 40. Four guardrails have a ceiling, whose `pass("*")` covers the sets of their account only, so 65 of the 101 `pass` edges are closed. The compute of `perf.py` has no account, and the ceiling's `write("*")` covers it. Without the ceilings the `pass` edges reach 398 sets too. The cost of the two was not compared on equal reach. Among the sets behind the compute one may `grant` an account. That gives it `any("*")` there, and with it nearly every set of the model. That is where 31,000 clauses a round come from.
5. **`audit-sparse` 100** was on the border because its 100 blocks have 478,598 clauses and 27,459 conflicts, and host work was four fifths of the time.

### The fix

- **What the documents say is read once per model** (`permissions/table.rs`). A request that no condition covers, on a component without a policy of its own, has no variable in it. It is given by three things: whether a document allows it, the scopes whose grant covers it, and the layers that block it. Few combinations occur, so a set has a few different *plain* requests for its thousands of targets, and all subjects share the table. Each plain request is built once per round.
- **A round asks only what can have changed** (`Build::enter`, `Build::refresh`). A set is asked again when a grant or a revoke that one of its requests reads is another literal. A set that is only held by another literal keeps what it may do, and gets the gate of the two.
- **Only the bits that can be on are visited.** For each plain request the first bit it decides is asked, and the others only if it gives something.
- **Gates of two inputs** are looked up without a list, and the test for `x` beside `not x` is a binary search.
- **The earliest round of a chain's step** is found by bisection, since every bit that is on stays on.

**Why the formula is the same.** Gates are shared, so to ask again with the same literals finds the gate that exists and adds nothing. Everything skipped is such a call, or one whose result is false and whose gates were made by the first request of its kind. The layers of a request are asked even when nothing allows it, because today's formula has those gates. The order is that of the bits, and for each bit that of the sets, so every new gate gets the number it had.

### Results

Seconds of user CPU, the least of one to three runs, `54c2920` and the implementation in turn. The load average was 20 to 30 on 18 cores, so the old figures are up to twice those of [Targets](#targets).

| Model, sets, command | Budget | P49's row, before | now | `idle`, before | now | `deploy`, before | now |
|---|---|---|---|---|---|---|---|
| `audit-chain` 100 `compromise` | 2.0 | 1.95 | 0.04 | 2.17 | 0.04 | 2.35 | 0.04 |
| `audit-chain` 200 `compromise` | 20.0 | 20.15 | 0.29 | 21.31 | 0.31 | 22.54 | 0.26 |
| `audit-chain` 400 `verify` | 2.0 | 0.98 | 0.02 | 1.05 | 0.03 | 0.43 | 0.01 |
| `chain` 400 `verify` | 6.0 | 4.07 | 0.05 | 4.39 | 0.06 | 2.30 | 0.02 |
| `audit-sparse` 100 `compromise` | 3.0 | 3.14 | 0.69 | 3.18 | 0.67 | 6.09 | 1.05 |
| `audit-sparse` 200 `compromise` | 35.0 | 48.06 | 6.78 | 51.80 | 6.60 | 66.66 | 8.76 |
| `sparse` 400 `compromise` | 4.0 | 3.85 | 0.31 | 4.24 | 0.38 | over 60 | 0.57 |
| `dense` 100 `compromise` | 4.0 | 4.22 | 0.16 | 4.33 | 0.16 | 4.70 | 0.18 |
| `dense` 200 `compromise` | 50.0 | 34.63 | 1.02 | 37.49 | 1.16 | 39.43 | 1.24 |
| `guarded` 400 `compromise` | 8.0 | 6.70 | 0.33 | 7.58 | 0.40 | over 60 | **over 32** |
| `guarded` 400 `verify` | 0.1 | 0.03 | 0.01 | 0.03 | 0.01 | over 60 | **over 10** |

- **`targets.py`** (wall time, median of three, load near 20): 31 of 33 rows and the four real states are within budget. The two that fail are `guarded` 400 with `deploy`, which the table gives as the tool's caps. The old evaluator was stopped at 60 s of wall time on the three rows without a figure.
- **No row is slower.** The real states take 3 to 14 ms of CPU, against 5 to 14 ms.
- **Without a budget:** `written` and `shared` take 0.02 to 2.2 s on every row but `audit-sparse` 100 `compromise`, which is over 12 s. There the solver is the cost: 225,419 conflicts. It took 9.4 s of CPU against 20.6 s for the reference in alternating runs.
- **Models with data stores** ([data-policies.md, Decision 14](./data-policies.md#decision-14-cost)): every row and column of its `perf.py` is within the P49 budget. In alternating runs each takes about a quarter of the CPU time of `54c2920` or less, but `guarded` 400 `verify`, which takes 0.01 to 0.02 s against 0.03 to 0.04.

### Checks

- **`baseline.py`** against a manifest recorded with the binary of `54c2920`: 18,885 rows, 0 differ, `--smt2` included. The tracked `baseline.tsv` is that of `95a23c2` and stays as it is.
- **`deployers.py R B`** draws random models with a few sets that write much compute, with denies, guardrails, accounts, `admits`, `unlocks`, `encryptedWith`, `shareable`, `anyone` and created sets. It compares stdout, stderr, the exit code and every `--smt2` file. Seeds 4242, 7 and 99, 300 models each, 21,231 files: 0 differ.
- **`mutants.py R`** plants 14 mistakes in the code that skips work, one at a time, and runs `deployers.py`: all 14 are seen.
- **A unit test** compares each plain request of a mixed model with the statements read one by one.
- **The larger shapes:** `verify` of `sparse` 400 `deploy` prints the bytes the reference prints after 166 s, and its `compromise --smt2` writes the same 405 files. `verify` of `guarded` 400 `deploy` prints the bytes the reference prints after 46 minutes.
- **The oracles** of P47 and of P50 (`--p50b`, `--p50c`, `--p50d`), 500 models at seeds 4242 and 99: no difference.
- **The deadline test of `lsp_verify.rs` uses a chain of 1,500 sets, before 400.** On 400 sets the first check now takes a debug build 0.15 to 0.2 s, too near the deadline of 0.1 s. On 1,500 it takes about 2.5 s.
- **The language server:** `guarded` 400 `deploy` with a deadline of 0.1 s answers in 0.115 s, every check `not decided`.

### Tried and dropped

- **To list per set the two requests that decide each escalation**, so that a visit reads two literals. No gain in alternating runs.
- **Lists of the sets to ask per bit, kept sorted.** Sorting them was a tenth of the time; rows of bits replaced them.
- **The fixpoint test in the check's own solver.** Its extra variables and solves change the model, and so the chain, even where the rounds end late enough. This is why Decision 8 asks a second solver.
- **To end the formula one, two or four rounds after the function fixpoint**, in the hope that the solver then finds the model it finds today. Cut at the fixpoint 215 of the 6,295 models print another chain, one round later 191, two rounds 180, four rounds 164.
- **Considered, not built: to prove that a shorter formula gives the same model.** By its source, in a run without conflicts batsat sets each undecided variable to false from the last to the first, so its model is the least one in that order, and the shorter formula has the same. 961 of the 5,863 unmet checks of the baseline have conflicts, and nothing cheap shows beforehand that a check has none.
