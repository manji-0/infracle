# Lean 4 proofs of infracle's structure function and degraded levels

<!-- derived-from ../../docs/design.md#core-semantics-basic-events-and-the-structure-function -->
<!-- derived-from ../../docs/roadmap.md#p2-proofs-in-lean-4 -->

This directory is a Lean 4 project. It defines the structure function from the [design](../../docs/design.md#core-semantics-basic-events-and-the-structure-function) and the three-valued degraded level (`down < degraded < up`), and proves the five properties of [roadmap P2](../../docs/roadmap.md#p2-proofs-in-lean-4). The goal is to show the semantics are safe before P4 implements degradation in Rust.

Five things are proven:

1. The structure function is monotone in the failure set.
2. The three-valued level is monotone in the failure set.
3. Level `degraded` or above is equivalent to the structure function being true on hard dependencies only.
4. Level `up` is equivalent to the structure function being true when soft dependencies count as hard and each role must also have its capacity spare.
5. Properties 2 to 4 still hold after adding capacity degradation (`needs k`, `degraded_below m`).

The lemmas that the minimal cut set enumeration by increasing size relies on are also proven. The set of failure sets that stop a service is upward closed.

[Roadmap F2](../../docs/roadmap.md#f2-proofs-of-the-minimal-set-enumeration-and-of-closure-monotonicity) added three more:

6. The procedure that enumerates minimal sets (`minimal_sets`) returns exactly the minimal sets of size at most k. A `met` of `resistsCompromise` follows correctly from this result. Cut sets and `tolerates` use BDD extraction since P13, and its correctness is property 9.
7. The compromise closure is monotone in the set of components that may be taken over.
8. Narrowing the candidates to "the components that appear in the closure when everything may be taken over" loses no minimal set and does not change the verdict.

[Roadmap P13](../../docs/roadmap.md#p13-extract-minimal-cut-sets-from-the-bdd), stage L2, added one more:

9. The recursion that extracts minimal sets from a decision tree (a BDD without sharing), `minsol`, returns exactly the minimal sets of size at most k. It gives the same sets as the procedure in 6. It does not need the stopping function to be monotone.

Mathlib is not used. Everything is written with the Lean 4 standard library only.

## Build and checks

The Lean toolchain is pinned by [`lean-toolchain`](./lean-toolchain) (`leanprover/lean4:v4.36.0`).

```text
cd proofs/lean
lake build                          # build the theorems, examples, and axiom checks together
lake env lean CheckAxioms.lean      # print #print axioms for each main theorem
lake exe level-oracle < cases.json  # evaluate circuit levels with the Lean definitions (see "Cross-checking with Rust" below)
```

`lake build` builds `Infracle` (definitions, theorems, examples), `CheckAxioms`, and `level-oracle`. If any of them fails, the exit code is not 0.

[`CheckAxioms.lean`](./CheckAxioms.lean) calls `#check_axioms` for each main theorem. This command fails the build if a theorem depends on anything outside Lean's three standard axioms (`propext`, `Classical.choice`, `Quot.sound`). It then runs `#print axioms`. The output is recorded in [`axioms.txt`](./axioms.txt). The main theorems use only `propext` and `Quot.sound`, and not `Classical.choice`.

`proofs/lean` contains no proof-skipping statement and no `axiom` declaration.

## Layout

| File | Content |
|---|---|
| [`Infracle/Level.lean`](./Infracle/Level.lean) | The three-valued level, its order, meet, and the soft lowering |
| [`Infracle/Circuit.lean`](./Infracle/Circuit.lean) | Gates and circuits, circuit evaluation, induction that preserves a relation between evaluations |
| [`Infracle/Structure.lean`](./Infracle/Structure.lean) | The two-valued structure function, property 1, the upward-closure lemma |
| [`Infracle/Degraded.lean`](./Infracle/Degraded.lean) | Level evaluation, properties 2 to 5 |
| [`Infracle/Examples.lean`](./Infracle/Examples.lean) | Examples that check verdicts on small circuits with `decide` |
| [`Infracle/Minimal.lean`](./Infracle/Minimal.lean) | The minimal set enumeration procedure and property 6 |
| [`Infracle/CutTree.lean`](./Infracle/CutTree.lean) | The recursion that extracts minimal sets from a decision tree, and property 9 |
| [`Infracle/Reach.lean`](./Infracle/Reach.lean) | Vertex-restricted reachability, the compromise closure, properties 7 and 8 |
| [`CheckAxioms.lean`](./CheckAxioms.lean) | Axiom check of the main theorems |
| [`LevelOracle.lean`](./LevelOracle.lean) | The executable `level-oracle`. It applies `Circuit.level` and `Circuit.sf` to a JSON circuit |
| [`scripts/gen-level-oracle`](./scripts/gen-level-oracle) | Generates random circuits and writes them with the answers of `level-oracle` to `oracle/level.json` |
| [`oracle/level.json`](./oracle/level.json) | The circuits and Lean answers that the Rust tests read |

## Cross-checking with Rust

<!-- constrained-by ../../docs/degraded.md#how-agreement-is-checked -->

`level-oracle` runs the Lean definitions themselves. It calls `Circuit.level` and `Circuit.sf Mode.core` and keeps no copy of the definitions. It reads a JSON array from standard input. Each element is one case with `gates` (the circuit, in order from the front) and `failed` (an array of names of failed basic events). Other fields are ignored.

```text
{"gates": [{"kind": "event", "event": "a"},
           {"kind": "and", "deps": [{"target": 0, "soft": false}]},
           {"kind": "atLeast", "k": 1, "spare": 0, "members": [0]},
           {"kind": "failover", "k": 1, "spare": 1, "members": [0, 1], "primary": 0}],
 "failed": ["a"]}
```

The output is an array in the same order as the input. Each element is `{"levels": ["down" | "degraded" | "up", ...], "sf_core": [bool, ...]}`, with one value per gate. `sf_core` is `Circuit.sf Mode.core`. The Rust `Mode::Full` is compared with the level being `up`: Lean's `Mode.full` reads a failover role as `atLeast` and is not it (audit H1).

Gate `j` may refer only to gates before `j`. A reference to a later gate, to itself, or to a negative or non-integer value is not silently fixed. The program writes the reason to standard error and exits with code 1.

`scripts/gen-level-oracle` makes 300 cases with a fixed random seed (5 to 20 gates each). It passes them through `level-oracle` and writes the inputs and answers to [`oracle/level.json`](./oracle/level.json). The script fails unless each of these appears in at least 20 cases: `atLeast` and `failover` with `spare > 0`, soft edges, and root levels `up`, `degraded`, and `down`; and a failover gate held `degraded` by its primary in at least 5. The H1 circuit is added by hand with four failure sets, and a failover gate's primary is a gate with a soft edge when one is among its members. `--check` verifies that the committed file is up to date.

```text
LAKE=/path/to/lake python3 -I proofs/lean/scripts/gen-level-oracle
```

The shape of `oracle/level.json` is `{"schema": "infracle-level-oracle/2", "seed": integer, "cases": [case...]}`. A case is the input fields above plus the two output arrays. The root is the last gate.

## Definitions

### Basic events and failure sets

The type `E` of basic events is arbitrary. A failure set is a predicate `F : E → Bool`, and `F e = true` means event `e` failed. Finiteness is not assumed.

`FailSubset F G` is `F ⊆ G`. It says every event failed in `F` is also failed in `G`, as a pointwise implication (`∀ e, F e = true → G e = true`).

### Gates and circuits

A circuit is a directed acyclic graph of the same shape as the design's `Circuit`.

- `Dep n` is an edge of an `and` gate. It has a target `target : Fin n` and a flag `soft : Bool`. `soft = true` corresponds to `requires <Role> soft`.
- `Gate E n` is one gate placed after `n` gates.
  - `event e` says basic event `e` has not failed.
  - `and deps` says all dependencies in `deps` are up. A soft edge causes only degradation.
  - `atLeast k spare members` is a role with `needs k` and `degraded_below m`, where `m = k + spare`. The role does its job if at least `k` of `members` are up, and is not degraded if at least `m` are up.
  - `failover k spare members primary` corresponds to Rust `Gate::Failover`. Like `atLeast`, it has `needs k` and `degraded_below m` (`m = k + spare`). Its structure function and counting level equal those of `atLeast k spare members` (`Gate.failover_static`). Its level is the counting level lowered from `up` to `degraded` when the member `primary` indexes is `degraded`: a primary that is up serves, and one that serves degraded is not lifted by an idle standby (audit H1). A role with `spare = 1` that lost its standby is `degraded` (`Examples.lean`).
- `Circuit E n` is a circuit of `n` gates, built from `empty` by adding one gate at a time with `push`.

The gate added as number `n` can refer only to the `n` gates before it (`Fin n`). So a cycle cannot be written. Several parents can refer to one gate, so counting a shared dependency twice cannot happen.

`Circuit.eval` evaluates gates in order from the front. It takes the gate reading `step` as an argument. The structure function and the level are the results of passing different `step`s to the same `eval`.

`Circuit.All P c` means every gate of circuit `c` satisfies property `P`. `Gate.NoSpare` means the gate has no capacity spare (`spare = 0` for `atLeast` and `failover`). `Circuit.NoSpare c` means every gate of `c` is `Gate.NoSpare`, that is, the circuit does not use `degraded_below`.

`atLeast` holds `spare` as the difference from `k` so that `k ≤ m` is guaranteed by the type. A circuit with `m < k` cannot be written. The DSL's `degraded_below m` corresponds to `spare = m - k`.

### Correspondence between design nodes and gates

The [per-node up conditions](../../docs/design.md#core-semantics-basic-events-and-the-structure-function) of the design can be expressed with these gates. This correspondence is prose, not a Lean theorem.

| Node | Gate |
|---|---|
| `domain` | an `and` that joins its own `event` gate and the gate of the parent domain with hard edges |
| `component` | an `and` that joins its own `event`, the domain it is placed in with `in`, and the targets of hard `requires`. `requires <Role> soft` becomes an edge with `soft = true` |
| `role` | an `atLeast needs spare` whose `members` are the components named in the `fulfils` clause, and an `and` over the `requires` targets. A role with `replicas: R` ([replicas.md](../../docs/replicas.md)) is an `atLeast (u - (R - needs)) spare` over units (an `and` of the members in each domain of the `spreadOver` level, or the members themselves), with no new gate |
| `service` | an `and` over the `requires` targets |

The only word that an item of `fulfils` can carry is `primary`. There is no soft. So the `soft` flag is set only on `and` edges.

### Structure function

`Mode` decides how the structure function reads the two optional parts.

| `Mode` | Soft edges | Required count of `atLeast k spare` | Meaning |
|---|---|---|---|
| `Mode.core` | ignored | `k` | the service performs its core function |
| `Mode.softHard` | treated as hard | `k` | "nothing is missing" for a circuit that does not use the capacity spare |
| `Mode.full` | treated as hard | `k + spare` | nothing is missing |

`Circuit.sf md F c i` returns whether gate `i` is up under failure set `F`. `event` is true when `F e = false`. `and` is true when all edges it reads are up. `atLeast` is true when at least the required count of members are up. `Mode.core` and `Mode.softHard` correspond to `up(n, failed, with_soft=False)` and `with_soft=True` of the prototype.

`Circuit.Stops md c i F` says failure set `F` stops gate `i`, that is, `Circuit.sf md F c i = false`. The set of all stopping failure sets is the object of the minimal cut set search.

### Levels

`Level` has three values, `down < degraded < up`. `Level.min` returns the lower one, and `Level.inf` is the meet of a list (`up` if empty). `Level.softened` is the level that a soft edge passes. It turns `down` into `degraded` and leaves `degraded` and `up` as they are.

`Circuit.level F c i` evaluates a gate as follows:

- `event e` is `down` if `e` has failed and `up` otherwise.
- `and deps` is the meet of the edge levels. A hard edge passes the target's level unchanged. A soft edge passes the `softened` level.
- `atLeast k spare members` is `up` if at least `k + spare` members are `up`. Otherwise it is `degraded` if at least `k` members are `degraded` or above. Otherwise it is `down`.
- `failover k spare members primary` is the same (`Gate.levelCount`), except that it is `degraded` instead of `up` when its primary is `degraded` (`Gate.masked`). This is the only place the level reads which member serves, and the only one that is not monotone: with the primary `down` too, the count decides and can be `up` again (`Circuit.level_not_mono`).

**Meaning of `degraded`.** The service performs its core function, but something is missing. Formally, the `Mode.core` structure function is true and the level is not `up`; on a circuit without failover roles, the `Mode.full` structure function is false (`level_eq_ite`). What is missing is one of these:

- A soft dependency is not up. When the soft target is `degraded`, the dependant is also `degraded`, because the target is not fully up.
- In some role, the up members meet `needs` but do not reach `m` of `degraded_below m`. A member that became `degraded` by losing a soft dependency is not counted as an `up` member, so `m` is not reached.

- The primary of a failover role serves `degraded`, whatever its standbys are.

If a hard dependency or `needs` is not met, the level is `down`. A missing soft dependency does not make it `down`.

An `atLeast k` with `spare = 0` has the level of the member that is k-th best (`atLeast_levelCount_ge_iff`).

## Theorems

Names are written without the `Infracle.` prefix.

| Property | Lean name | Statement |
|---|---|---|
| 1 | `Circuit.sf_mono` | If `F ⊆ G` and the gate is up under `G`, it is up under `F`. Holds for every `Mode` |
| corollary of 1 | `Circuit.stops_upward_closed` | The set of failure sets that stop a gate is upward closed. A superset of a stopping set also stops |
| 2 | `Circuit.level_mono` | On a circuit with no failover role (`NoFailover`): if `F ⊆ G`, the level under `G` is at most the level under `F` |
| 2, for `down` | `Circuit.degraded_le_level_mono` | If `F ⊆ G` and the level under `G` is `degraded` or above, so is the level under `F`. Holds with failover roles |
| not 2 | `Circuit.level_not_mono` | The H1 circuit (`maskExample`): one more failure raises a failover role from `degraded` to `up` |
| 3 | `Circuit.degraded_le_level_iff` | Level `degraded` or above is equivalent to the `Mode.core` structure function being true. Holds with failover roles |
| 4 (corrected) | `Circuit.level_eq_up_iff` | On a circuit with no failover role: level `up` is equivalent to the `Mode.full` structure function being true |
| half of 4 | `Circuit.level_eq_up_sf_full` | Level `up` implies the `Mode.full` structure function. Holds with failover roles |
| 4 (original form) | `Circuit.level_eq_up_iff_softHard` | For a circuit with no capacity spare (`NoSpare`) and no failover role, level `up` is equivalent to the `Mode.softHard` structure function being true |
| 5 | 2 to 4 above | Hold unchanged for circuits where `atLeast` has `spare`. A circuit with `spare = 0` returns to the original form by `sf_full_eq_sf_softHard` |
| counting level | `Circuit.levelCount_mono`, `Circuit.levelCount_eq_up_iff`, `Circuit.levelCount_eq_ite`, `Circuit.degraded_le_levelCount_iff`, `Circuit.levelCount_eq_up_iff_softHard` | Properties 2 to 4 for the counting level, which reads a failover role as `atLeast`, with failover roles. `Circuit.level_eq_levelCount` says the level is the counting level on a circuit with no failover role |

Property 4 is corrected when capacity degradation is added:

- The original statement is "level `up` is equivalent to the structure function being true when soft is treated as hard". A gate with capacity spare needs `k + spare` members for `up`, not `k`, so this form does not hold.
- The corrected statement is "level `up` is equivalent to the structure function being true when soft is treated as hard and the required count of every `atLeast k spare` gate is raised from `k` to `k + spare`". This is `level_eq_up_iff`, the `Mode.full` structure function.
- For a circuit with no spare (`spare = 0`), the required count does not change and the original statement returns. This is `level_eq_up_iff_softHard`.

Until audit H1 no claim was weakened. H1 weakened properties 2 and 4 to circuits without failover roles: a failover role's level reads its primary, and Rust's `Mode::Full` is `level = up`, which `Mode.full` (counting) no longer is with failover roles. The counting level keeps the old theorems in general.

Property 5 is not a separate theorem, because capacity degradation was built into the gates from the start as one model. The theorems of properties 2 to 4 already include capacity degradation.

There are also supporting theorems.

| Lean name | Statement |
|---|---|
| `Circuit.level_eq_ite` | On a circuit with no failover role, the level is `up` if `Mode.full` is true, otherwise `degraded` if `Mode.core` is true, otherwise `down` |
| `Circuit.sf_full_le_sf_core` | If `Mode.full` is true, `Mode.core` is also true |
| `Circuit.sf_full_eq_sf_softHard` | For a circuit with no capacity spare, the `Mode.full` and `Mode.softHard` structure functions are equal |
| `Gate.atLeast_levelCount_ge_iff` | The level of an `atLeast k` with `spare = 0` is at least `ℓ` if and only if at least `k` members have level at least `ℓ` (when `ℓ` is not `down`) |
| `Gate.failover_static` | The structure function (in every `Mode`) and the counting level of `failover k spare members primary` equal those of `atLeast k spare members`. Property 1 holds unchanged for circuits that contain `failover` |
| `Circuit.eval_rel` | If two evaluations preserve a relation gate by gate, they preserve it for the whole circuit. Properties 1, 3, and 4 use this induction once and need only per-gate lemmas |

Property 2 is derived from properties 1, 3, and 4, because the level is decided by two facts, "is it `degraded` or above" and "is it `up`". The first is monotone in the failure set always; the second only without failover roles.

### Use in minimal cut set enumeration

Before P13, minimal cut sets were found by brute force in increasing size (`minimal_sets`). Now they are extracted from the BDD ([extraction from a decision tree](#extraction-from-a-decision-tree)). The correctness of extraction does not rely on monotonicity. What relies on `stops_upward_closed` is that the extracted family represents all stopping sets (`CutTree.pred_iff_covered`). A set that stops a gate stays stopping when it grows from size `n` to `n + 1`.

This lemma says only upward closure. That brute force returns exactly the minimal sets is proven in [minimal set enumeration](#minimal-set-enumeration), and that extraction returns the same sets is proven in [extraction from a decision tree](#extraction-from-a-decision-tree).

## Minimal set enumeration

<!-- constrained-by ../../docs/roadmap.md#f2-proofs-of-the-minimal-set-enumeration-and-of-closure-monotonicity -->

[`Infracle/Minimal.lean`](./Infracle/Minimal.lean) defines `Minimal.minimalSets n k pred`, a procedure of the same shape as Rust `minimal_sets(n, k, pred)` ([`minimal.rs`](../../crates/infracle-core/src/minimal.rs)), and proves it correct.

### Representation

- An **index set** is an increasing list of natural numbers below `n`. It has the same shape as the `&[usize]` that Rust passes to `pred`. The proofs treat it as a sublist of `List.range n` (`S <+ List.range n`). A subset is also a sublist (`T <+ S`). `sublist_range_iff` shows the two readings are the same.
- **`combos n size`** lists the combinations of size `size` in lexicographic order. The recursion puts the combinations that take the first element before those that do not. `mem_combos` shows it lists exactly the index sets of size `size`. The order is fixed by a `decide` example (`combos 4 2`).
- The **procedure** `minimalSets` goes over the combinations of each size from `0` to `min k n`. It skips a combination that contains a found set, and adds one that satisfies `pred`. The containment test `covered` is the same as in Rust: it checks whether each element of a found set is `contains`ed in the combination.
- **Minimal** (`IsMinimal n pred S`) means `S` is an index set, `pred S` is true, and the only sublist of `S` that satisfies `pred` is `S` itself.

### Theorems

| Lean name | Statement |
|---|---|
| `Minimal.mem_minimalSets` | `S ∈ minimalSets n k pred ↔ IsMinimal n pred S ∧ S.length ≤ k`. No assumption on `pred` |
| `Minimal.covered_minimalSets` | Every index set of size at most k that satisfies `pred` contains some result as a sublist |
| `Minimal.exists_small_iff` | For `m ≤ k`, the result has a set of size at most `m` if and only if some index set of size at most `m` satisfies `pred`. This is the basis of the `tolerates` and `resistsCompromise` verdicts |
| `Minimal.pred_iff_covered` | If `pred` is upward closed (`UpClosed`), `pred` is true on an index set of size at most k if and only if it contains some result |
| `Minimal.minimalSets_eq_nil_iff` | The result is `[[]]` if and only if `pred []` is true |
| `Minimal.mem_combos` | `combos n size` lists exactly the index sets of size `size` |
| `Minimal.sublist_range_iff` | Being a sublist of `List.range n` is equivalent to being an increasing list below `n` |

`mem_minimalSets` and `exists_small_iff` do not assume that `pred` is upward closed. If minimal is defined as "no proper subset satisfies `pred`", the procedure returns exactly the minimal sets even without upward closure. Upward closure is needed only to say that the result represents `pred` itself (`pred_iff_covered`).

The proof relies on an invariant `Inv` that holds after size `s` is processed. Every found set is minimal and smaller than `s`, and every index set smaller than `s` that satisfies `pred` contains some found set. There is no need to show separately that minimal sets exist.

### Bridge to Rust

The shapes are the same. Rust `minimal_sets` and Lean `minimalSets` correspond line by line in the range of sizes, the order of combinations, the `covered` test, and the condition for adding. Only the way combinations are built differs. Rust advances an index array to the next combination, and Lean builds a list by recursion. Both are in lexicographic order, which the `combos 4 2` example and the Rust tests check.

There is also a comparison. A test in `minimal.rs` compares the Rust result with a brute-force specification. The specification is "the sets of size at most k that satisfy `pred` and have no proper subset satisfying `pred`, ordered by size and lexicographic order", the same definition as `IsMinimal`. Besides random upward-closed predicates, it compares random arbitrary predicates, because the theorem does not assume upward closure. `k` ranges beyond `n`.

## Extraction from a decision tree

<!-- constrained-by ../../docs/roadmap.md#p13-extract-minimal-cut-sets-from-the-bdd -->
<!-- derived-from #minimal-set-enumeration -->

[`Infracle/CutTree.lean`](./Infracle/CutTree.lean) defines, on decision trees, the recursion that extracts minimal sets from a BDD (Rauzy's minimal solutions recursion). It proves that the answer is exactly the specification of [minimal set enumeration](#minimal-set-enumeration).

### Representation

- A **decision tree** `Tree` is a leaf (`leaf true` or `leaf false`) or a node `node e lo hi`. A node tests event `e`. It goes to `lo` if `e` is up and to `hi` if `e` has failed. It is a BDD with no node sharing.
- `Tree.eval t F` is the value under failure assignment `F`. `Tree.pred t S` is the value when the events of `S` are failed. It has the same shape as the predicate passed to `minimalSets`.
- **Read once** (`Tree.Ordered`) means no path tests the same event twice. The order of testing may differ by path. `Tree.Bounded n t` means every tested event has an index below `n`.
- The **recursion** `minsol t k` is as follows.
  - Leaf `true` gives `[[]]`, and leaf `false` gives `[]`.
  - A node with bound `0` gives `[[]]` if the tree is true with nothing failed, and `[]` otherwise.
  - A node `node e lo hi` with bound `k + 1` takes the answer of `lo`, `A = minsol lo (k + 1)`. It continues with the sets of the answer of `hi`, `minsol hi k`, that contain no set of `A`, with `e` added. Containment is tested with the same `covered` as in F2. `e` is inserted at its position in the increasing list (`ins`).

### Theorems

| Lean name | Statement |
|---|---|
| `CutTree.mem_minsol` | For a read-once tree whose events are below `n`, `S ∈ minsol t k ↔ IsMinimal n t.pred S ∧ S.length ≤ k`. No assumption on the tree's function |
| `CutTree.mem_minsol_iff_mem_minimalSets` | For the same trees, `S ∈ minsol t k ↔ S ∈ minimalSets n k t.pred`. The recursion and the F2 procedure return the same sets |
| `CutTree.mem_minsol_iff_of_represents` | If the tree agrees with `pred` on index sets, `S ∈ minsol t k ↔ S ∈ minimalSets n k pred` |
| `CutTree.exists_small_iff` | For `m ≤ k`, the answer has a set of size at most `m` if and only if some index set of size at most `m` makes the tree true. This is the basis of the `tolerates` verdict |
| `CutTree.pred_iff_covered` | If the tree is monotone (`Tree.Monotone`), the tree is true on an index set of size at most k if and only if it contains some answer |
| `CutTree.covered_minsol_iff` | If the tree is monotone, for an index set `s` of size at most k, `covered (minsol t k) s` is equivalent to `t.pred s` |
| `CutTree.Tree.monotone_lo` | In a monotone tree's node `node e lo hi`, if `lo` does not test `e`, `lo` is also monotone |

The agreement is as sets. Order and absence of duplicates are not proven. Rust sorts the result again after extraction.

### Monotonicity and read once

The plan for stage L2 assumed monotonicity, but `mem_minsol` does not use it. A proper subset of an answer that contains `e` is removed by the minimality of `hi` if it contains `e`, and by the `covered` test if it does not. The sets of `hi` have size at most `k`, so the minimal sets of `lo` that stop their subsets are in `A`.

Monotonicity is needed in two places:

- For the answer to represent the function itself (`pred_iff_covered`). This is the same as `Minimal.pred_iff_covered` of F2. The answer of the tree "true if event 0 is up" is `[[]]`, but the tree with 0 failed is false (a `decide` example in `CutTree.lean`).
- If the `covered` test is replaced by the evaluation "`lo` is false on `s`". With monotonicity the two agree. `Tree.monotone_lo` makes `lo` monotone, and `covered_minsol_iff` is applied to `lo`. Without monotonicity they disagree. For `node 0 (x1 ∧ ¬x2) (x1 ∧ x2)`, deciding by evaluation puts the non-minimal `{0, 1, 2}` into the answer.

Read once is required. For the always-false tree `node 0 false (node 0 true false)`, which tests event 0 twice on one path, the recursion returns `[[0]]` (a `decide` example).

### Bridge to Rust

These are outside the proofs and are checked on the Rust side:

- Node sharing, and memoization by (node, remaining size). The answer of a shared node should equal the answer of the same subtree in the unshared decision tree, but this is not proven.
- That the Rust BDD represents the circuit's stopping function (`Circuit.Stops`). This corresponds to the assumption of `mem_minsol_iff_of_represents`.
- The mapping between BDD variables and event indices.

## Compromise closure

<!-- constrained-by ../../docs/compromise.md#computation -->

[`Infracle/Reach.lean`](./Infracle/Reach.lean) proves monotonicity of vertex-restricted reachability and of the compromise closure (`closure` in [compromise.rs](../../crates/infracle-core/src/compromise.rs)).

### Position-restricted reachability

A finite graph is represented by a successor function `succ : V → List V` and a list `univ` of vertices that contains all successors. `Graph.Reach succ ok s v` means one can get from `s` to `v` entering only vertices that pass `ok`. The start is reached regardless of `ok`. Rust `closure` also does not restrict the start `Origin`.

`Graph.closure succ ok univ s` computes the same set as a fixed point. It starts from `{s}` and repeats `univ.length` times: add the vertices that pass `ok` and have a predecessor in the set. The result is a membership function `V → Bool`. If a round has not reached the fixed point, at least one vertex of `univ` is added, so the fixed point is reached within `univ.length` rounds (`closure_fixed`).

### Scaffold game

`Game P C` is a search over positions `P` and components `C`.

- `moves p` gives the positions reachable from `p` in one step. It does not take the set of components that may be taken over as an argument. Paths, firewalls, and relays (`keepsSource`, `passthrough`) are all inside `moves` and are not defined concretely. The S3 channel does not yet exist in the Rust of this commit. In the [channel rules](../../docs/compromise.md#channel-rules), who can send and who receives are decided by position alone and do not read the set of components that may be taken over, so channel moves also go into `moves`.
- `owned p = some c` means `p` is `Position::Owned(c)`.
- `enter allowed q` says whether one may enter `q`. If `owned q = some c`, it is `allowed c`, otherwise true. This is the same restriction as Rust `closure`.
- `reach allowed o` is `Graph.closure moves (enter allowed) univ o`. `breaks hit allowed o` says some reached position `hit`s the target. `hit` also does not take `allowed` as an argument, as in Rust `hits`.

Only `enter` reads `allowed`. `moves` and `hit` do not. This shape is itself the assumption of monotonicity.

### Theorems

| Lean name | Statement |
|---|---|
| `Graph.Reach.mono` | If `ok ≤ ok'`, a vertex reachable with `ok` is also reachable with `ok'` |
| `Graph.closure_iff` | If the start and all successors are in `univ`, membership in `closure` is equivalent to `Reach` |
| `Graph.closure_mono` | If `ok ≤ ok'`, `closure` is also monotone. No assumption on the graph |
| `Game.reach_iff` | The compromise closure is equivalent to `Reach` restricted by `enter allowed` |
| `Game.reach_mono` | Allowing more components does not shrink the reachable positions |
| `Game.breaks_mono` | Allowing more components does not stop reaching the target |
| `Game.breaks_restrict` | If `A ⊆ U` and `K` contains all components that appear as `Owned` in the closure of `U`, then if the target is reached with `A`, it is also reached with `A ∩ K`. In Rust, `U` is all components that can be taken over, and `K` is the candidates. A set that uses components outside the candidates also reaches when restricted to the candidates, so the verdict (`exists_small_iff`) is correct on the candidates alone |
| `Game.minimal_owned_in_closure_all` | Every component of a minimal compromise set (`MinimalBreak`) appears as `Owned` somewhere in the closure with everything allowed |
| `Game.breaksIdx_upClosed` | For a candidate list `cand`, the predicate on an index set `S`, "if the components of `S` may be taken over, the target is reached", is upward closed |

The proof of `minimal_owned_in_closure_all` is as follows. Suppose a component `c` of a minimal set `A` does not appear as `Owned` anywhere in the closure with everything allowed. By monotonicity, the positions reachable with `A` are also reachable with everything allowed. So no path taken with `A` enters `Owned(c)`. Removing `c` from `A` reaches the same positions along the same paths and reaches the target. This contradicts the minimality of `A`.

`breaksIdx_upClosed` shows that the predicate `compromise.rs` passes to `minimal_sets` is upward closed. So `Minimal.pred_iff_covered` applies as it is.

### Bridge to Rust

`closure` in `compromise.rs` is a depth-first search that collects positions in `seen`. Lean `closure` computes the same set as a fixed point. That the two return the same set is an argument in prose. Both return the set of `Reach`, and the Lean side is proven by `closure_iff`. Callers use only the set (whether the target is reached, and which `Owned` components become candidates).

## Example

[`Infracle/Examples.lean`](./Infracle/Examples.lean) builds a circuit with 5 basic events and 18 gates and checks service levels with `decide +kernel`. The purpose is to catch errors that the theorems miss (comparisons in the wrong direction, thresholds off by one). It checks:

- With nothing failed, the level is `up`.
- If one of two VMs fails, the level is `up`. If both fail, it is `down`.
- If only the soft cache fails, the level is `degraded`. This is the same as `survives(Checkout, LoseCache)` in the prototype. If the cache and both VMs fail, it is `down`: a soft gap does not hide a hard gap.
- If two VMs are placed in the same zone, a zone failure stops both and the level is `down`. With a third VM not placed in the zone, it is `up`.
- A role with `degraded_below 2` is `degraded` when one VM is missing.
- A failover role with `degraded_below 2` (`failover 1 1`) is `degraded` when the standby is lost and `down` when both are lost. It also checks that level and structure function equal those of an `atLeast 1 1` with the same members, for every failure set.
- A member that lost a soft dependency counts toward `needs` but not as an `up` member.

It was checked that writing a wrong expected value fails the build.

## What the proofs do not cover

- **That the Rust implementation matches these Lean definitions.** The proofs hold for the circuits and evaluation defined here. That `Circuit` in `infracle-core` has the same meaning is checked by the P4 tests that use the answers of `level-oracle` ([cross-checking with Rust](#cross-checking-with-rust)).
- **The translation from model to circuit.** Name resolution, the `--basis sla` collapse, and the reading of `Failover` gates are not defined. The node-to-gate table above is prose.
- **The temporal reading of the `Failover` gate.** The static reading is defined as the `failover` gate, and `Gate.failover_static` proves its count reading equals `atLeast k spare`. The part where the temporal check reads `Failover` as state (switchover, fencing) is not covered.
- **Probability and BDDs.** The availability computation and the correctness of the BDD conversion are not covered. Only the monotonicity of the structure function is shown.
- **Whether the meaning of `degraded` fits the design.** What is proven is that the level definition is consistent with the two structure functions. Whether choices such as "when a soft target is `degraded`, the dependant is also `degraded`" and "`up` needs `m` members" are right in operation is outside this proof.
- **Circuits where `needs` exceeds the member count.** `atLeast 3 0 [a, b]` is always `down`, and the theorems hold for this circuit too. Static checks such as `RoleUnderfilled` are Rust's job. Likewise, a role whose `m` exceeds the member count cannot be `up`.
- **Evaluation speed.** `Circuit.eval` re-evaluates a shared gate at every reference. It is a definition for proofs, not an evaluator. The evaluator is in Rust. This is why examples are checked with `decide +kernel`.
- **The content of one compromise step.** The source carried by paths, firewalls, and relays is inside `Game.moves` and is not defined. That `moves` and `hits` do not read the set of components that may be taken over is a fact checked by reading Rust, not a theorem. Channels do not yet exist in Rust. They were judged to go into `moves` from the rules of the document.
- **Set size.** `breaks_restrict` says `A ∩ K ⊆ A`, but sets of components are represented as `C → Bool`, so size is not counted. "A subset is not larger" is an argument in prose.
- **That depth-first search and the fixed point return the same set.** An argument in prose. See [compromise closure](#compromise-closure).
- **The mapping between indices and components.** Rust sorts the candidate components by name, maps index sets to component sets, and sorts the results again by name. This sorting is not defined. `breaksIdx_upClosed` shows only that the predicate on index sets is upward closed.
- **The cut set predicate.** Since P13, `cut_sets` in `analysis.rs` extracts from the BDD. That the BDD represents the circuit's stopping function, the mapping between BDD variables and events, and the sorting of candidates by name are not defined. On the Rust side, `false_sets_are_the_minimal_sets_of_the_circuit` in `bdd.rs` checks against circuit evaluation.
- **BDD sharing and memoization.** `minsol` is a recursion on decision trees without sharing. Node sharing, memoization by (node, remaining size), and that the Rust BDD represents the circuit's stopping function are outside the proofs, as listed in "Bridge to Rust" of [extraction from a decision tree](#extraction-from-a-decision-tree).
- **The basis of trust.** The Lean kernel and the standard axioms `propext` and `Quot.sound`.

## RTO monotonicity and verdict correctness (F4)

<!-- derived-from ../../docs/formal.md#rto -->
<!-- derived-from ../../docs/rto.md#computing-the-recovery-time -->
<!-- derived-from ../../docs/rto.md#verdict -->
<!-- derived-from ../../docs/roadmap.md#f4-proofs-of-rto-monotonicity-and-of-verdict-correctness -->

[`Infracle/Recovery.lean`](./Infracle/Recovery.lean) is a definition that mirrors, row by row, the recovery time `T` computed by `Solver::solve` in `crates/infracle-core/src/recovery.rs`. It does not mirror the row for a dependency with a grace, `soft(X, g)` (P24, [delayed.md](../../docs/delayed.md)). It mirrors the P32 rules (audit D1 to D3): a restore onto a member starts once both the member and the backup are up, and a failover role promotes only the members that hold the data. It depends on no other file. Names are written without the `Infracle.Recovery.` prefix.

### Definitions and Rust correspondence

| Lean | Rust (`recovery.rs`) | Content |
|---|---|---|
| `Time` (`fin t`, `never`) | `Time` (`At`, `Never`) | Time. `never` is the largest |
| `maxList` | `largest` (149) | Maximum. 0 if empty |
| `minList` | `best` in `flow` (317) and `restoration` (280) | Minimum. `never` if empty |
| `kth k` | the sort and `nth(needs - 1)` of `Node::Role` (217) in `solve` | The k-th smallest value. `never` if there are fewer than k |
| `Gate.domain` | `Node::Domain` (196) | The maximum of its own repair and the parent |
| `Gate.component` | `Node::Component` (224) | The maximum of `base` (itself, the domain it is placed in, the hard `requires`) and, for each role it belongs to that lost data, the restore onto it (`onto`) |
| `onto`, `Opts` | `restore_onto` (315), `backups_up` | The minimum over usable backups `b` of `max(base, T(b)) + restore(b)`: the restore starts once both the member and `b` are up. `never` if there is none |
| `Gate.role` and `Pick.kOfN` | `Node::Role` (217) | The maximum of the k-th member and the hard `requires` |
| `Gate.role` and `Pick.failover` | `failover`, `can_serve` | The maximum of `min(T(primary), min(T(standby) + switchover))` and the hard `requires`. Only members that hold the data are listed: the primary is `none` when it came back empty while a standby kept its copy (D2), and there is no standby with `replication: "none"` while the primary kept its copy (D1). The scenario fixes the list, so it is structure, not an input |
| `Gate.service` | `Node::Service` (239) | The maximum of the hard `requires` |
| `Gate.network` | `Node::Network` (243) | The maximum of itself (if it has an event), the domain, and `partOf` |
| `Gate.link` | `Node::Link` (256) | The maximum of itself and the domain |
| `Gate.flow` | `flow` (317) | The minimum over paths of the maximum per path |
| `Gate.zero` | `Node::Scenario`, `Node::Firewall` | 0 |
| `Pick.kOfN` over the members that kept their data, or `Gate.component` with the role in `lost` | `Node::Role` for `mode: "consensus"`, `loss::majority_lost` | A consensus role (docs/consensus.md) needs no new gate. While a majority kept its data, the role is the k-th over those members; otherwise each member waits for the restore onto it. The scenario fixes which case applies. `Example.consensus` checks both |
| `Model.restoration` | `backups_up` | Each usable backup with the time it is up and its restore time. None if the role is under computation (`active`), so the restore is `never` |
| `Model.solve`, `Model.time` | `Solver::solve` (188) | A recursion with the set `A` of roles under computation and the remaining number of steps (fuel) |
| `Model.judge` | `judge` (503) | met if `T_bound ≤ obj`, unmet if `T_free > obj`, waiting otherwise |

The structure without restoration is acyclic, and `Net` orders nodes topologically. This is the same shape as `Infracle/Circuit.lean`. Only restoration goes back against the topological order (because a backup can `requires` a role). So `Model.solve` takes the restore options of roles (each usable backup's up time and restore time) as an environment `Fin k → Opts` from outside, and builds that environment recursively with one less fuel and with that role added to `A`.

### Theorems

| Lean name | Statement |
|---|---|
| `Model.time_mono` | If repair and restoration inputs are made later pointwise, the `T` of no node becomes earlier |
| `Model.solve_mono` | The same holds for any fuel and any set `A` of roles under computation. It includes the cut "a restoration that waits for itself is `never`" |
| `Net.eval_mono` | Monotonicity on the structure, with the restoration times fixed |
| `Model.solve_fuel` | With fuel at least the number of roles not under computation, the amount of fuel does not change the result |
| `Model.time_eq_solve` | `time` equals `solve` with any fuel at least the number of roles |
| `Model.sandwich` | For any input `x` that the specification allows, `T(free) ≤ T(x) ≤ T(bound)` |
| `Model.judge_met_sound` | If met, `T ≤ obj` for every input at most the `bound` input |
| `Model.judge_unmet_sound` | If unmet, `T > obj` for every input at least the `free` input |
| `Model.judge_waiting_undecided` | If waiting, some inputs the specification allows meet the objective and some do not |
| `Model.late_mono` | Enlarging the set made `never` makes `T` later. The `late` that the event selection of `RepairUnbounded` in `judge` (`PIVOT_LIMIT`, 450) reads is monotone |
| `kth_le_fin_iff` | `kth k l ≤ t` is equivalent to at least k values of `l` being at most `t` |
| `Net.time_le_iff_up` | For a model without failover and without restores (`Gate.Plain`), `T(i) ≤ t` is equivalent to the structure function being true at time `t`, where event `e` is up from its repair time. A restore onto a member starts when the member is up (P32, audit D3), so it is not a condition at one time `t`, like a switchover |

Monotonicity is not troubled by the cut "a restoration that waits for itself is `never`", because whether to cut is decided by the set `A` of roles under computation alone and does not depend on time. `solve_mono` is shown by induction on fuel with `A` fixed.

`Spec` expresses, per input, the ones with a bound (`some v`: `maxRepair` of a failed event, 0 for an event that has not failed, `maxRestore` of a backup) and the ones without (`none`). `Spec.Admits x` means a bounded input equals `v` and an unbounded input is arbitrary. It covers both the case where `judge` uses the same value for the repair and restoration of one backup and the case where it uses different values.

The structure function `Net.up` of `Net.time_le_iff_up` is a definition inside this Lean file. It is not `Circuit.sf` of `Infracle/Structure.lean` itself. Each row can be read as a `Mode.core` gate (an `and` of inputs, an `atLeast k` for a k-of-n role, and for a flow an `or` of per-path `and`s). This reading is prose, not a theorem.

As an example, `decide +kernel` checks a handwritten model in which a backup `requires` its own role (handwritten model 0 of the pre-work check): the cut returns `never`, and restoration comes from the other backup. It was checked that changing the expected value fails the build.

### Why times can be natural numbers

Rust times are rational numbers at least 0. The numbers that appear in one model and one input (repair times, restoration times, `switchover`, the objective) are finitely many, so multiplying by a common multiple `D` of their denominators makes all of them natural numbers. The map `x ↦ D·x` keeps order and sum, and maps `Never` to `Never`. `T` is made only of maximum, minimum, k-th value, and sum, so it commutes with this map. So a claim about two input pairs (monotonicity, sandwich, verdict) that has a counterexample in rationals also has one in natural numbers.

### Where Rust and the definitions are not proven to match

- **Memos and the cut.** Rust keeps results in `memo` and `restored`, but does not keep results that relied on the cut (those where `cuts` grew). The Lean definition has no memo. The reason both return the same value is this argument (not a proof). A kept result never hit a role under computation. The restoration of every role that computation passed through is kept in `restored`, so it is never under computation again. So in any later context that reads the kept result, the set under computation does not meet the roles that computation passed through, and Lean `solve` returns the same value.
- **Outputs other than time.** `Cause` and the depth of the path decide only which of the candidates at the same time to choose, and do not change time. Lean defines only time. `Solver::path` is not covered.
- **Static inputs.** The `estimate`-basis structure, the choice of hard dependencies, the roles that lost data (`lost`), and the usable backups (`loss::usable_backups`) are treated as inputs decided by the model builder. Their computation is not proven.
- **Definition of k-th.** Lean `kth` is "the maximum over k-element subsequences of the minimum". This equals sorting and taking the k-th, but the equivalence is not proven (it is checked by `kth_le_fin_iff` and examples). A role with `needs` of 0 is 0 in Lean and an overflow of `needs - 1` in Rust. Whether the checks let such a role through is not checked.
- **Premise of unmet.** Unmet is a claim for the case where bounded events return at exactly `maxRepair` (`judge_unmet_sound` speaks of inputs at least the `free` input). Met also covers the case where bounded events return earlier than `maxRepair`.
- **Enumeration of `RepairUnbounded` events.** `late_mono` shows only that `late` is monotone. That the enumeration picks up everything, that it names all of them when `PIVOT_LIMIT` is exceeded, and the mean time with `mttr` are not covered.
- **Link to the structure function with failover or restores.** `Net.time_le_iff_up` covers only models without failover and without restores. A standby is counted at time `t - switchover`, and a restore onto a member starts when the member is up, so neither is a structure function at a single time.

### Standing Rust tests

`recovery_is_monotone_and_judge_is_sound` in `crates/infracle-core/src/recovery/monotone.rs` is the test that made the pre-work check permanent. On three handwritten models and 150 random models, it checks:

- Making one repair or restoration input later (a larger value, a slightly larger value, `Never`) never makes the service's time earlier. The repair inputs include domains, components, networks with an event, and links.
- `free ≤ T ≤ bound` holds for random values of the unbounded inputs. The time of met equals `bound`, and the time of unmet equals `free`. If met, every value is at most the objective, and if unmet, every value exceeds the objective.
- `T(A) ≤ T(A')` for the sets made never with `A ⊆ A'`.

The generator added networks, links, and flows that the pre-work check did not try (a subnet with `partOf`, a network with `estimate` and `maxRepair`, and a flow with 1 to 3 paths that a service, role, or component `requires`). It checks that the main counts (models where a flow reaches a service, cases where the cut happened, roles that lost data, and the numbers of met, unmet, and waiting) are non-zero, so that the test fails if the generator misses cases.
