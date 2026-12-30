# Semantics of infracle's main features

<!-- derived-from ./roadmap.md#fd-a-document-of-the-semantics-of-the-key-features -->
<!-- constrained-by ../proofs/lean/README.md -->

This document defines, with formulas, what each infracle command and assertion verdict means on the model. Each feature has four items:

- **Definition.** The meaning as a formula on the model.
- **Procedure and the properties it relies on.** The steps the implementation computes, and the properties that make those steps correct.
- **Implementation.** `file:line` and function name. Line numbers are from `fcfc5a3`. Refactors (F1, F3, F5) move lines, so search by function name.
- **Checks and what is unproven.** Independent checks (comparison with the prototype, property tests, Lean theorems) and what is still unproven.

"Proven" means a theorem in `proofs/lean` exists. Random-model tests are "checked". A test shows only that no counterexample was found. It is not a proof. Paths are relative to `crates/infracle-core/src/` unless stated otherwise.

## Notation

<!-- derived-from ./design.md#core-semantics-basic-events-and-the-structure-function -->

- `E` is the finite set of basic events. Each domain, component, network (one with its own figure), and link is one basic event. With `--basis sla`, a role that has `sla` is also a basic event.
- `F ⊆ E` is a failure set. The events in `F` fail. The others are up.
- `up(n, F)` is true when node `n` is up under failure set `F`. This is the structure function.
- `p_e` is the probability that event `e` is up. Events are independent.
- Time is a rational number of hours. `Never` is larger than every time.
- Symbols not listed here are defined per section. The notation follows the design document, so one letter can mean different things in different sections. For example, `F` is the failure budget in the temporal-properties section and the structural outage frequency in the outage-frequency section.

## Structure function

<!-- derived-from ./design.md#core-semantics-basic-events-and-the-structure-function -->
<!-- derived-from ./design.md#sla-slo-and-estimates -->
<!-- derived-from ../proofs/lean/README.md#structure-function -->

**Definition.** The model becomes a directed acyclic graph of gates (`Circuit`) whose leaves are basic events. `up(n, F)` is defined by gate evaluation. There are four gate kinds.

| Gate | True when |
|---|---|
| `Event(e)` | `e ∉ F` |
| `And(gs)` | all of `gs` are true. True if `gs` is empty |
| `AtLeast { k, of }` | at least `k` of `of` are true |
| `Failover { role, k, members, primary }` | in the static reading, at least `k` of `members` are true (same as `AtLeast { k, of: members }`) |

Each node becomes a gate:

- A domain is an `And` of its own `Event` and its `in` parent domain.
- A component is an `And` of its own `Event`, its `in` domain, and its `requires` targets.
- A role is an `And` of two parts: an `AtLeast { k: needs }` or `Failover` over its members, and its `requires` targets. A role with `mode: "failover"` becomes `Failover`, except with `replication: "none"`: only the primary holds the data, so the role's gate is the primary's own gate, and under `Basis::Sla` only the primary's unit counts (P32, audit D1). A role with `replicas: R` becomes an `AtLeast { k: u - (R - needs) }` of units. A unit is either the `And` of the members in one domain of the `spreadOver` level, or a member itself. `u` is the number of units ([replicas.md](./replicas.md#up-condition)). There is no new gate.
- A service is an `And` of its `requires` targets.
- Networks, links, and flows (`Flow`) are in [network paths and reachability](#network-paths-and-reachability).

One circuit is built per basis. The reading is chosen at evaluation time by `Mode` (Lean `Mode.core` and `Mode.full`). A model with a `mode: "shards"` role also has one circuit per class of users, with each shards role replaced by the member that holds the class; in the circuit of the model a shards role needs every member, which is what the worst user sees ([shares.md](./shares.md#reading-a-user-is-a-draw)). The Lean model reads one circuit: the classes and their mean are not in Lean. A member of a shards role may be a role; in the circuit of the model it is a hard `requires` of the shards role, and in one class's circuit the chosen member stands in for the role, with `quorum: "majority"` a k-of-n gate over the members ([cluster-mode.md](./cluster-mode.md)). Neither is in Lean either.

- An `And` edge records whether it is soft. A dependency with a grace, `soft(X, g)`, becomes two edges: a soft edge to `X` and a hard edge to `X@g`. `X@g` is a copy of `X` in which the gate of every event with `maxRepair` at most `g` is replaced by an empty `And`, which is always up. Graces inside it are read as `max(t, g)` ([delayed.md](./delayed.md#up-condition)). There is no new gate. `AtLeast` and `Failover` carry a spare count `spare`. `spare` is `m - needs` from the role's `degradedBelow: m`, or 0 without that field. If edges to the same target are both hard and soft, they merge into one hard edge.
- `Mode::Core` ignores soft edges and requires `k` members from `AtLeast`. `Mode::Full` reads soft edges as hard and requires `k + spare` members.
- With `Basis::Sla`, components, roles, networks, and links that have `sla` collapse. A component keeps only its own `Event` and `requires`, and drops its placement domains. A role becomes an `And` of its own `Event` and an `AtLeast { k, spare: 0 }` whose units are the `And` of the units' members' `requires` targets, in place of its members. For a role that switches that is a `Failover { untimed: true }` over the units, so that a primary whose requires are degraded keeps the role from `Full` (audit H1); `untimed` counts no switchover, as the contract covers it. The `AtLeast` is left out when no member requires anything. Its own `requires` targets stay.
- Gates of the same shape merge into one. A shared dependency points to one gate, so it is not counted twice.

In `Mode::Core` the static reading of `Failover` is the same as `AtLeast { k: needs, spare }`. A failover role has `needs` 1 (`FailoverNeedsOne`); a role with `switchover` and no `mode` also builds a `Failover` gate, with any `needs` ([transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role)). The gate holds k itself (`Failover { k, .. }`) and the indexes of its serving members (`serving`: the primary, the members marked `primary`, or every member). In `Mode::Full` it also needs each serving member fully up or stopped: `count ∧ ∧_m (Full(m) ∨ ¬Core(m))`, because a serving member that is up serves, and one that serves degraded keeps the role degraded however many idle spares are up (audit H1, [degraded.md](./degraded.md#additions-to-the-language)). `RoleOverride`, the temporal check, and the switchover computation read `role` and `serving` too; the temporal check reads failover roles only. The Lean model has one serving member. `untimed` marks a gate with no switchover to count and no `RoleOverride`: the copy read through a grace past the switchover, and the units of a role under contract. In Lean the count reading is `Gate.levelCount` (`Gate.failover_static`), and `Gate.level` lowers it by the primary. Only the temporal check replaces this reading with state ([temporal properties](#temporal-properties)).

**Procedure and the properties it relies on.** `Circuit::eval` evaluates gates recursively with memoization per mode, in the reading given by `Mode`. In `Mode::Core` every gate is monotone in its inputs, so the structure function is monotone in `F`. If `F ⊆ G` and `up(n, G)`, then `up(n, F)`. Monotonicity is a premise for cut sets, `tolerates`, the RTO sandwich, and non-negative importance, all of which read `Mode::Core`. `Mode::Full` is monotone on circuits without failover roles; with them, a primary that stops brings a role whose primary served degraded back to full (the negation in the `Failover` reading). Only `fully up`, `.fullyUp()`, and the `degraded` column of the blast radius read `Mode::Full`, and none of them needs monotonicity (see [cut sets](#cut-sets-and-tolerates)).

**Implementation.**

- Gate type: `circuit.rs:83` `Gate`
- Evaluation: `circuit.rs:190` `Circuit::eval`, `circuit.rs:202` `eval_in`. The static reading of `Failover` is inside `circuit.rs:202` `eval_in`, which uses the gate's `k`
- Construction: `circuit.rs:534` `Builder::at`. Soft edges and graces: `circuit.rs:470` `deps`. Collapsing: `circuit.rs:369` `covered_by_contract` and `circuit.rs:530` `collapsed`
- BDD conversion: `bdd.rs:198` `Bdd::from_gate`. `Failover` is built inside `bdd.rs:217` `build` as "`k` or more", like `AtLeast`, and in `Mode::Full` with its primary's condition through `Bdd::not`

**Checks and what is unproven.**

- Proven: Lean `Circuit.sf_mono` (the structure function is monotone) and `Circuit.stops_upward_closed` (the set of stopping sets is upward closed). Both are theorems about the Lean `Circuit` and its `Circuit.sf`, which reads `Failover` as `atLeast` in every mode (`Gate.failover_static`). For `Mode.core` that is the Rust reading. For `Mode.full` it is not: the Rust `Mode::Full` is `level = up`, which Lean's `Mode.full` equals only without failover roles (`Circuit.level_eq_up_iff`).
- Not proven: that the Rust `Circuit` and the Lean `Circuit` have the same meaning. The gate correspondence is only prose in the [README](../proofs/lean/README.md#correspondence-between-design-nodes-and-gates). Since F3, `Failover` carries k, so Rust and Lean gates line up one to one.
- Not defined or proven: the translation from model to circuit (name resolution, the `--basis sla` collapse).
- BDD and circuit agree: `analysis.rs:1360` `the_bdd_agrees_with_the_circuit_on_every_failure_set` checks every failure set of one sample (`checkout-fixed.infra`), on both bases. No other model is checked.

## Availability and SLO verdict

<!-- derived-from ./design.md#avail-expected-availability-and-slo-verdict -->
<!-- derived-from ./outage.md#probability-basis -->

**Definition.** The availability of service `S` is:

```text
A(S) = Σ_{F ⊆ E} [up(S, F)] × Π_{e ∈ F} (1 - p_e) × Π_{e ∉ F} p_e
```

`p_e` depends on the basis.

- `--basis estimate`: `estimate`. If absent, `mtbf / (mtbf + mttr)`. If neither exists, it is undecided.
- `--basis sla`: `sla`. If absent, it is undecided.

If any event in the service's support (the basic events its circuit depends on) is undecided, availability is `not decided` (`NoFigure`). It is not treated as 1.0. The `full` row is the same formula on the `SoftAsHard` circuit. It is the probability of not being degraded.

The failover term `U_sw` is this sum:

```text
U_sw(S)   = Σ_{r ∈ R(S)} f_r(S) × switchover_r  (+ b_r(S) × failback_r with failback)
f_r(S)    = Σ_{e ∈ D(r)} w_e × Pr_F[ up(P_r, F) ∧ ¬up(P_r, F ∪ {e}) ∧ up(S, F ∪ {e}) ∧ ¬up_r↓(S, F ∪ {e}) ]
w_e       = p_e / mtbf_e
```

- `R(S)` is the set of roles of the `Failover` gates that the hard circuit of `S` passes through. A role without `switchover` is not counted.
- `P_r` is the primary of role `r`, the members that serve; with several, `up(P_r, F) ∧ ¬up(P_r, F ∪ {e})` reads as some member of `P_r` up in `F` and down in `F ∪ {e}` ([transitions.md](./transitions.md#avail)). A role whose members marked `primary` number `needs`, fewer than its members (a failover role, or E2), and that has no `failback` stays on whoever took over ([failback.md](./failback.md)): there `f_r(S) = Σ_T π_T f_r^T(S)` over the sets `T` of `needs` members, with `f_r^T` the formula with `T` as `P_r` and `π` the long-run share of time on each set of the chain of moves. Event `e` moves the role off `T` at `m_T(e) = w_e × Pr_F[ ∀ i ∈ T. up(i, F) ∧ ∃ i ∈ T. ¬up(i, F ∪ {e}) ∧ ∃ j ∉ T. up(j, F ∪ {e}) ]`. With `e` alone down, the members of `T` it stops (all of `T` if none) give up their slots and the members outside `T` that are up take as many as they can, every choice with equal chance; a slot no one takes stays with a member that held it, every choice with equal chance. With `needs: 1` that is a move to each member other than `i` that is up with `e` alone down, with equal chance. Past 256 sets `U_sw` is not decided (`ServingSetsPastCap`). Every move counts, whether it costs a switchover or not: a zone outage that also stops `S` still leaves the role on the member that took over. After a stop of every member the one that served last serves again. A chain that can end in several closed classes weighs each by the chance of reaching it from the declared primary. With `failback`, `P_r` is the declared set, and `b_r(S) = Σ_e w_e × Pr_F[ ∀ i ∈ P_r. up(i, F) ∧ ∃ i ∈ P_r. ¬up(i, F ∪ {e}) ∧ ∃ j ∉ P_r. up(j, F ∪ {e}) ∧ up(S, F) ∧ ¬up_r↓(S, F) ]` over the events whose spares up when they fail alone take every slot they stop (with `needs: 1`, that leave another member up): each move off the declared set is followed by one failback of `failback_r`, however many primaries the event stopped, which costs when the primary comes back to a service that is up and that the role's switch stops. `up_r↓(S, F)` is `S` with every timed `Failover` gate of `r` down, as during its switchover: a switchover costs only when that stops `S`, and nothing when another branch carries `S` meanwhile (audit P1). The copy of a role read through a grace at least as long as `switchover` is untimed, so a dependent that waits out that grace rides the switchover out; through a shorter grace the copy is timed and down too ([delayed.md](./delayed.md)). `Pr_F` is the probability over failure sets `F` of the events other than `e`, where each event is up with probability `p`.
- `f_r(S)` is the switchover frequency. Treat each event as a two-state chain that moves from up to failed at rate `1 / mtbf` and from failed to up at rate `1 / mttr`. `f_r(S)` is the frequency of transitions in which one event's failure moves the primary from up to stopped while `S` stays up once the standby serves and stops while the role switches. `w_e` is the probability that `e` is up times its failure rate. It is the frequency at which `e` breaks.
- `D(r)` is the set of events in the primary's support for which some `F` satisfies the condition in the probability. It includes events that stop the primary alone with `{e}`, and events that stop it only together with other failures.
- If an event in `D(r)` has no `mtbf`, the term is `not decided` (`FailoverRateMissing`). Partial sums are not used.
- If `R(S)` is non-empty and the support of `S` has an event with undecided `p`, the term is `not decided` (`NoFigure`), as for availability.
- `p` is the value from the same basis as availability. With `--basis estimate`, an event that has `estimate` has `w_e = estimate / mtbf`. An event without `estimate` has `w_e = 1 / (mtbf + mttr)`, the same `w_e` as in [outage frequency](#outage-frequency).

The SLO verdict compares the unavailability `U = (1 - A(S)) + U_sw(S)` with `1 - slo` in rational numbers.

| Condition | Verdict |
|---|---|
| `A` or `U_sw` is `not decided` | `not decided` |
| `U ≤ 1 - slo` | met |
| otherwise | unmet (`ExceedsBudget`) |

**Procedure and the properties it relies on.** The hard circuit becomes a BDD. At each BDD node, compute `p × P(hi) + (1 - p) × P(lo)` in rational numbers. The result equals `A(S)` when both of these hold:

- The BDD represents the same function as the circuit.
- The basic events are independent.

Independence is a model assumption. Making each fault domain a basic event brings the assumption closer to reality.

When `p = q` (`q_e = mtbf_e / (mtbf_e + mttr_e)`), the frequency `f_r(S)` equals the transition frequency of the chain above under the same assumption. The stationary distribution of the chain is the product of per-event `q`, so the frequency of the transition in which `e` breaks from state `x` is `P(x) × (1 / mtbf_e)`. Summing over the state of `e` puts the probability `q_e` that `e` is up into `w_e`. For an event with `estimate`, the up probability is replaced by `estimate`. The BDD computes it as follows:

- Build the service and the primary in one BDD. Build the function with `e` fixed using `Bdd::restrict`. The service with the role switching is a third function in the same BDD, built with the role's timed gates read as false (`Bdd::from_gate_without`).
- The probability is `Pr[P_r(e up) ∧ S(e failed)] - Pr[P_r(e failed) ∧ S(e failed)]`. The structure function is monotone, so `P_r(e failed)` implies `P_r(e up)`. The difference is the probability that `e` alone stops the primary while `S` stays up.
- If the two functions are the same BDD, the event is not in `D(r)`. BDDs are reduced, so the same function is the same node.

`U_sw` is a first-order approximation: the number of switchovers times `switchover`. It ignores failures that occur during a switchover and overlaps between switchovers. Overlapping switchovers are each counted whole, so when switchovers are long and frequent `(1 - A) + U_sw` can pass 1; the unavailability is then capped at 1, `avail. with switchover` reads 0%, and the line says the term passed 100% (audit P2). Until P34 it read below 0. If one transition stops the primaries of two roles, it counts twice. The service stays up during a switchover transition, so these do not overlap with the outages counted by `1 - A(S)`.

**Implementation.**

- Probability: `analysis.rs:560` `p_up`, `analysis.rs:586` `exact`, `bdd.rs:449` `Bdd::probability`
- Failover term: `analysis.rs:608` `failover_term`, `analysis.rs:644` `failover_rows`, `bdd.rs:154` `restrict`
- Verdict: `analysis.rs:724` `avail` (the comparison is inside it)

**Checks and what is unproven.**

- Availability values: `prototype/infracle_proto.py` computes them independently by enumerating all states, and `crates/infracle-cli/tests/oracle.rs` compares them with the output of `verify`. The target is the samples.
- Not proven: the BDD construction and the probability computation. The BDD-circuit agreement is checked on one sample only ([structure function](#structure-function)).
- Switchover frequency: `the_outage_frequencies_are_the_transition_frequencies_on_random_models` in `crates/infracle-core/tests/outage.rs` checks, on 300 random models, that it equals the enumerated transition count as rational numbers. Its models have no `estimate`, so it covers `p = q` only. For models with `estimate`, `avail_weighs_switchovers_with_the_basis_and_outages_with_the_rates` in the same file checks on one model that the `avail` term uses `estimate` and that outage frequency does not.
- `prototype/outage_proto.py` checks that the closed formula equals the transition count on 300 random models. It also compares with a simulation that advances the chain in time. The simulation is an independent check that does not assume the product-form stationary distribution.
- Not checked: how accurate `U_sw` is as a first-order approximation (whether ignoring failures during a switchover is acceptable). [`prototype/failback/ctmc.py`](../prototype/failback/ctmc.py) compares the switchover count of a role of two to five members needing one to four, some in a zone that can also stop the service, with the exact Markov chain, with and without `failback`.

## Cut sets and tolerates

<!-- derived-from ./design.md#cuts-minimal-cut-sets -->
<!-- derived-from ./design.md#survives-and-tolerates -->
<!-- derived-from ../proofs/lean/README.md#use-in-minimal-cut-set-enumeration -->

**Definition.** Let `C` be the set of candidate events. For `cuts`, `C` is the support of the service. For `tolerates(S, n).over("L")`, `C` is only the domains in the support whose `level` is `L`. The predicate is `stops(X) = ¬up(S, X)`, evaluated on the hard circuit (`Mode::Core`). Only `tolerates(S, n).fullyUp()` uses the predicate `stops_full(X) = ¬up_full(S, X)` on the `Mode::Full` circuit. `Mode::Full` reads soft edges and requires `k + spare` members from `degradedBelow` roles. The candidates `C` are the support of that circuit.

- A minimal cut set is an `X ⊆ C` that satisfies `stops(X)` where no proper subset satisfies `stops`.
- `cuts` lists the minimal cut sets of size at most `--max-cut` (default 3), by size, then by name within a size.
- `tolerates(S, n)` is met when no minimal cut set of size at most `n` exists. The unmet counterexample is the first minimal cut set in the same order as `cuts` (smallest size, first by name).
- `tolerates(S, n).fullyUp()` is met when no minimal cut set of size at most `n` satisfies `stops_full`. The counterexample is chosen the same way. `stops_full(X)` holds exactly when the `survives` level with `X` failed is not `up` (a `Failover` reads its primary in `Mode::Full`, `degraded.md`). `stops_full` is not monotone when a failover role is reached: with the primary's soft dependency down the role is not `up`, and with the primary down too it is. A met `tolerates(S, n).fullyUp()` still means "the service stays `up` when `n` or fewer fail, the rest up": a failing set of size at most `n` contains a minimal one, no larger.

If some `X` with `|X| ≤ n` satisfies `stops(X)`, a subset of it is a minimal cut set of size at most `n`. So a met `tolerates` means "the service does not stop when you fail any `n` or fewer from `C`".

**Procedure and the properties it relies on.** No combinations are tried. The procedure walks the BDD of the service's structure function from the root and extracts the minimal cut sets. A BDD variable is true when its event is up. Let `e` be the event of node `v`, `hi` the branch where `e` is up, and `lo` the branch where it fails. The family `M(v, b)` of minimal cut sets of size at most `b` is defined by this recursion:

- `M(false, b) = {∅}` and `M(true, b) = {}`. If `stops(∅)` is true, only the empty set is returned.
- If `e` is not in the candidates `C` or `b = 0`, then `M(v, b) = M(hi, b)`. An event outside the candidates stays up.
- Otherwise, `M(v, b) = M(hi, b) ∪ { {e} ∪ X : X ∈ M(lo, b - 1), and no set in M(hi, b) is contained in X }`.

A cut set without `e` depends only on the `hi` branch. A cut set with `e` is a cut set of the `lo` branch plus `e`. A proper subset of `{e} ∪ X` that omits `e` is a subset of `X`. So if no set of the `hi` family is contained in `X`, then `{e} ∪ X` is minimal. The size bound `b` drops by 1 each time the recursion goes down `lo`, so no family has a set above the bound. Families are memoized per (node, remaining size). After extraction, each set is sorted by name, and the families by size, then name. This order is the same as that of the earlier combination enumeration (`minimal_sets`).

- Each step of the recursion checks whether a set of the `hi` family is contained in `X` against the family itself, not by evaluating the `hi` branch. So extraction returns exactly the minimal sets without needing monotonicity: a minimal set with `e` is `e` plus a minimal set of the `lo` branch, and a false subset without `e` holds a minimal one of the `hi` family. `bdd.rs` tests this against every set of random circuits whose `Mode::Full` is not monotone. Monotonicity (`stops_upward_closed`, `lo ⇒ hi` at every node, true in `Mode::Core`) is needed to read the result as a complete description of how the service stops.
- With monotonicity, the set of all stopping failure sets equals the set of all supersets of the minimal cut sets. In this sense the `cuts` list is a complete description of how the service stops.
- The cost depends on the number of BDD nodes and the family sizes, not on the number of ways to choose `k` from `|C|`. To test whether a set in the family is contained in `X`, the procedure looks up subsets of `X` by hash when the number of subsets of `X` is at most the family size, and otherwise scans the family. There is no cap on family size. If the BDD exceeds the node cap, the verdict is `not decided` (`BddCapExceeded`).

**Implementation.**

- Extraction: `bdd.rs:300` `minimal_false_sets`. The recursion is `bdd.rs:389` `false_sets`. The containment test is `bdd.rs:525` `has_subset_in`
- Mapping to name order and sorting: `analysis.rs:920` `cut_sets`
- `cuts`: `analysis.rs:971` `Analysis::cuts`
- `tolerates`: inside `analysis.rs:1153` `assertion` (the `Assertion::Tolerates` arm). Candidate narrowing is also inside `analysis.rs:1153` `assertion`
- `tolerates` with `.fullyUp()`: the same arm passes `Mode::Full` to `cut_sets`. The level being `up` is the `Mode::Full` structure function (checked against `Circuit::level` on every gate and failure set of random circuits), so no separate procedure is needed
- The minimal sets for compromise resistance still use the combination enumeration `minimal.rs:10` `minimal_sets`. It assumes upward closure, so the cut set tests compare against every set instead.

**Checks and what is unproven.**

- Proven: `Circuit.stops_upward_closed`.
- Proven: `Minimal.mem_minimalSets`. The Lean procedure of the same shape as `minimal_sets` returns exactly the minimal sets of size at most `k`. It does not assume `stops` is monotone. `Minimal.exists_small_iff` says that no set of size at most `n` in the result is equivalent to no set of size at most `n` satisfying `stops`. This is the basis of a met `tolerates`. `Minimal.pred_iff_covered` shows that if `stops` is upward closed, the result represents all stopping sets ([Lean README](../proofs/lean/README.md#minimal-set-enumeration)). Cut sets now come from the BDD, so these theorems are about the reference `minimal_sets`.
- Proven: `CutTree.mem_minsol`. The recursion `minsol` that extracts from a decision tree (a BDD without sharing) returns exactly the minimal sets of size at most `k`, for trees that never test the same event twice on any path. The specification is `Minimal.IsMinimal`, and it gives the same sets as `minimal_sets` (`CutTree.mem_minsol_iff_mem_minimalSets`). It does not assume `stops` is monotone. `CutTree.exists_small_iff` moves the basis of a met `tolerates` to the recursion's answer. For monotone trees, `CutTree.pred_iff_covered` does the same for how to read the result. Not proven: node sharing, memoization by (node, remaining size), that the BDD represents `stops`, and the mapping between variables and events ([Lean README](../proofs/lean/README.md#extraction-from-a-decision-tree)).
- Comparison with Rust: `false_sets_are_the_minimal_sets_of_the_circuit` in `bdd.rs` compares the extraction result with the `minimal_sets` result on every gate of 400 random circuits (failover, `spare`, soft edges). It covers both readings, random candidates and their order, and `k` from 0 to the number of events plus 2. The predicate of `minimal_sets` is `Circuit::eval`, not the BDD. Removing the containment test makes this test fail.
- Monotonicity bridge: `every_node_of_a_random_circuit_is_monotone` in `bdd.rs` (every gate of random circuits, both readings) and `every_bdd_node_of_every_sample_is_monotone` in `analysis.rs` (services and flows of every sample, `Core` and `Full`, both bases) check `lo ∧ hi = lo` on every node reachable from the root. This is the bridge between the Rust BDD and Lean `stops_upward_closed`.
- Diff against the pre-change binary: `scripts/sweep-cutsets.py` compares the output and exit code of `cuts --max-cut 1` to `5` and `verify`, on both bases, over random models and all samples. The random models include `degradedBelow`, soft dependencies, contracts, and `.over(...)` and `.fullyUp()` in `tolerates`. Not proven: the correspondence between the name order of candidates and the event numbers.
- Comparison with the temporal check: on models where every failover role can promote any running member, `recovery_without_repair_is_tolerance_on_random_models` in `crates/infracle-core/tests/cross_check.rs` checks on 400 random models that `recovers(S).over("L").faults(n)` and `tolerates(S, n).over("L")` give the same verdict.
- The `.fullyUp()` verdict is compared row by row with a separate implementation in `prototype/infracle_proto.py` (brute-force minimal cut sets in the `with_soft` reading, which is `Mode::Full`) on `samples/degraded/degraded.infra` (`crates/infracle-cli/tests/oracle.rs`). The prototype does not use `--basis sla` for the comparison.
- With `--basis sla`, if the injected event is collapsed into a contract, the verdict is `not decided` (`VacuousUnderSla`), inside `analysis.rs:1153` `assertion`.

## Degraded levels

<!-- derived-from ./degraded.md#how-degraded-is-reported-now -->
<!-- derived-from ../proofs/lean/README.md#levels -->

**Definition.** The level of `survives(S, Sc)` is decided in one evaluation that carries a three-valued level per gate (Lean `Circuit.level`). `F` is the set of events the scenario stops: `fails` and all members of the roles it `corrupts`.

- An event is `down` if it is in `F`, otherwise `up`.
- `And` is the minimum of its edge levels. A soft edge raises `down` to `degraded` before passing it on, so a soft dependency lowers its dependant only to `degraded`.
- `AtLeast k spare` is `up` if at least `k + spare` members are `up`, `degraded` if at least `k` members are `degraded` or better, and `down` otherwise. `Failover` is read the same way.

The level relates to the two readings of the structure function as follows:

| Level | Structure function |
|---|---|
| `down` | `up(S, F)` is false under `Mode::Core` |
| `degraded` | true under `Mode::Core`, false under `Mode::Full` |
| `up` | true under `Mode::Full` |

`survives` is unmet (`ScenarioDown`) only at `down`. `degraded` is met. A `survives` with `.fullyUp()` is unmet unless the level is `up`, and the counterexample for `degraded` is `NotFullyUp`. With `--basis sla`, if the circuit that the check reads in `Mode::Full` has a role that `sla` collapsed and whose `degradedBelow` exceeds `needs`, the verdict is `not decided` (`DegradedBelowUnderSla`), because a collapsed event has no room to lose members. For a `.fullyUp()` check, `VacuousUnderSla` appears first if the injected event is collapsed.

**Procedure and the properties it relies on.** One evaluation of `Circuit::level`. It takes no `RoleOverride`. The type guarantees that the temporal explorer never reads levels. The table above is the Lean theorem `Circuit.degraded_le_level_iff` (`level >= degraded` and the `Mode.core` structure function), and, for `up`, the Rust `Mode::Full`, which reads a failover role's primary. Without failover roles it is the Lean `Mode.full` (`Circuit.level_eq_up_iff`); with them `level = up` implies Lean's `Mode.full` (`Circuit.level_eq_up_sf_full`). They hold for both `spare` equal to 0 and positive.

**Implementation.**

- Level: `analysis.rs:991` `level_failing`. Per-gate evaluation: `circuit.rs:249` `Circuit::level`
- `survives`: inside `analysis.rs:1153` `assertion` (the `Assertion::Survives` arm). The events a scenario stops: `loss.rs:185` `stopped_events`

**Checks and what is unproven.**

- Proven (for the Lean definitions): `Circuit.degraded_le_level_iff` and `Circuit.degraded_le_level_mono` in general; `Circuit.level_mono`, `Circuit.level_eq_up_iff`, `Circuit.level_eq_up_iff_softHard`, and `Circuit.level_eq_ite` on circuits without failover roles; `Circuit.level_not_mono`, the H1 circuit whose level rises on one more failure. The count reading keeps every theorem in general (`Circuit.levelCount_*`).
- Not proven: that Rust `Circuit::level` and Lean `Circuit.level` agree, for the same reason the gate correspondence above is prose. Each gate is mapped with the same formula and compared with the answers of the Lean evaluator. `proofs/lean/oracle/level.json` holds the answers that the Lean executable `level-oracle` computed with `Circuit.level` and `Circuit.sf Mode.core` on 300 random circuits with a fixed seed and the H1 circuit. The test in `circuit/level_oracle.rs` turns each circuit into a Rust `Circuit` with the test-only `Circuit::from_gates` and compares `Circuit::level` and `eval(Mode::Core)` with the Lean answers, and `eval(Mode::Full)` with the level being `up`, on every gate. It also checks that there are at least 20 cases each of `atLeast` and `failover` with positive `spare`, soft edges, and root levels `up`, `degraded`, and `down`, and at least 5 failover gates held `degraded` by their primary, so an empty or stale file does not pass. A rewrite that ignores `spare` was confirmed to fail this test.
- Mirror of the theorems: tests in `circuit.rs` check, on every gate and failure set of 400 random circuits (soft edges, `AtLeast` with `spare` 0 and positive, `Failover`), the equivalence of `level >= degraded` with the `Mode::Core` structure function and of `level == up` with the `Mode::Full` structure function, that adding failures never raises the level from `down`, nor at all below no `Failover`, and that some failures do raise it above one.
- Capacity degradation (P4, `degradedBelow`) is implemented. A role's `degradedBelow: m` becomes `spare = m - needs` on `AtLeast` and `Failover` when the circuit is built (`Builder::up` in `circuit.rs`). Without the field, `spare = 0`. `m < needs` is `DegradedBelowUnderNeeds`. `m` above the member count is `DegradedBelowUnreachable`. A role that `sla` collapsed under `--basis sla` is `DegradedBelowUnderSla`. A failover role with `spare = 1` that lost its standby is `degraded`, checked by `samples/degraded/degraded.infra` and `crates/infracle-cli/tests/degraded.rs`.

## Blast radius and importance

<!-- derived-from ./metrics.md#p7-blast-radius-and-importance -->

**Definition.**

- Birnbaum importance is `I(e) = A(S | p_e = 1) - A(S | p_e = 0)`, computed on the hard circuit.
- Gain is `A(S | p_e = 1) - A(S)`, which equals `I(e) × (1 - p_e)`.
- `switchover share` is the row of event `e` in the sum for `U_sw`.
- Blast radius gives, for each basic event `e`, the level of each service when only `{e}` fails. It is the same as evaluating `survives` on a one-event scenario. The rows cover all domains, components, links, and networks with a figure. With `--basis sla`, roles that have `sla` are added.

**Procedure and the properties it relies on.** On the same BDD, compute twice, replacing only the probability of `e` with 1 and with 0. `A = A(e failed) + p_e × I(e)` holds exactly in rational numbers, by the shape of the BDD computation. The structure function is monotone, so `I(e) ≥ 0`.

**Implementation.**

- Importance: `analysis.rs:1000` `importance`
- Blast radius: `analysis.rs:1126` `blast_radius`. Row scope: `analysis.rs:1100` `failure_events`

**Checks and what is unproven.**

- `analysis.rs:1447` `importance_obeys_the_birnbaum_identity_for_every_event_of_every_sample` checks the identity for every event of every sample. `analysis.rs:1522` `the_switchover_shares_add_up_to_the_failover_term` checks that the row sum equals `U_sw`.
- Importance is compared with the enumeration in `prototype/infracle_proto.py`, and blast radius with brute-force `survives` (`crates/infracle-cli/tests/impact.rs`).
- There is no proof.

## Outage frequency

<!-- derived-from ./outage.md#computation -->
<!-- derived-from ./metrics.md#points-interpreted-in-p8 -->

**Definition.** The probability for this check is `q_e = mtbf_e / (mtbf_e + mttr_e)` on every basis. `estimate` is not used. Let `A_q` be the availability computed with `q`, and `I_q(e)` the Birnbaum importance computed with `q`.

| Quantity | Formula |
|---|---|
| Structural outage frequency (per hour) | `F = Σ_e I_q(e) × w_e`, `w_e = 1 / (mtbf_e + mttr_e)` |
| Outage frequency from switchover | `F_sw = Σ_r f_r(S)`, computed with `p = q` |
| Unavailability from switchover | `U_sw^q = Σ_r f_r(S) × switchover_r`, computed with `p = q` |
| Outages per year | `(F + F_sw) × 8760` |
| Mean outage duration | `((1 - A_q) + U_sw^q) / (F + F_sw)` |

`f_r(S)` is the switchover frequency from [availability and SLO verdict](#availability-and-slo-verdict). `w_e = q_e × (1 / mtbf_e)`, because an event can break only while it is up. The two terms count non-overlapping transitions of the same chain. `F` counts transitions in which `S` goes from up to stopped. `F_sw` counts transitions in which the primary stops while `S` stays up. Both are transitions caused by one event's failure, so their sum is the total frequency of outages and switchovers.

`U_sw^q` equals `U_sw` in `avail` when no event has `estimate`. When an event has `estimate`, it differs, just as `A_q` differs from `A` in `avail`. The `maxOutages` verdict is met when the yearly count is `≤ maxOutages`. It is `not decided` (`RateMissing`) if an event in the support lacks `mtbf` or `mttr`, and `not decided` (`NoRatesUnderSla`) with `--basis sla`.

**Procedure and the properties it relies on.** Evaluate the BDD twice per event to get `I_q(e)`, multiply by `w_e`, and sum. `F` equals the frequency of transitions, over all states, in which the service is up and the break of `e` stops it. This holds when events are independent and the structure function is monotone. Under the same conditions, `F_sw` equals the frequency of transitions in which the service is up and the break of `e` stops the primary but not the service. The availability section gives the procedure. Only `U_sw^q` is a first-order approximation in the length of the switchover.

**Implementation.** `analysis.rs:849` `outage_figures`, `analysis.rs:897` `outages`. The probability is `analysis.rs:838` `p_rate`. The switchover term calls `failover_rows` with `p_rate`.

**Checks and what is unproven.**

- `the_outage_frequencies_are_the_transition_frequencies_on_random_models` in `crates/infracle-core/tests/outage.rs` checks on 300 random models that `F`, `F_sw`, and `U_sw^q` equal the brute-force transition frequencies as rational numbers.
- Two tests in the same file pin the first example in [discrepancies](#discrepancies) (21.90 per year) and an example where a pair of failures stops the primary (44.54 per year, 1.00 per year before FO).
- Mean outage duration is defined as "unavailability divided by frequency", so the product of frequency and mean equaling unavailability follows from the definition. It is not an independent check.

## Temporal properties

<!-- derived-from ./temporal.md#transition-system -->
<!-- derived-from ./temporal.md#search -->

**Definition.** For each property, build a transition system `M = (states, initial state, moves)`.

- A state holds the failed events `down`, the number of failures used `used`, the active member per failover role, `serving` or `switching`, and `believes`. Events include a partition event `Isolate:m` for each member of a failover role.
- Moves are `Fail(e)`, `Repair(e)`, `Detect(r)`, `Resume(r)`, `Promote(r, m)`, and `StepDown(r, m)`. `Fail` is enabled only when `used < F`, where `F` is `.faults(n)` or `--faults` (default 1). Only `Fail` and `Repair` are not weakly fair moves.
- Up-ness is evaluated on the `HardOnly` circuit of the `estimate` basis. Only the `Failover` gate is read from state. It is true when the role is `serving` and its active member is up.

The verdicts are as follows. `Reach(M)` is the set of states reachable from the initial state.

| Form | Meaning of met |
|---|---|
| `singleActive(R)` | in every `s ∈ Reach(M)`, at most one `believes` member is up |
| `always(expr)` | `expr` is true in every `s ∈ Reach(M)` |
| `recovers(N)` | `□(¬up(N) → ◇up(N))` in every weakly fair behavior. That is, `down(N) ⇝ up(N)` |

`Repair` is not weakly fair, so `recovers` asks "does it come back without waiting for repair".

**Procedure and the properties it relies on.** Build the reachability graph breadth first from the initial state. Moves that return to the same state are dropped as stuttering.

- Safety looks for a state that breaks the condition. The counterexample is the shortest path found by following BFS parents.
- Liveness looks for a fair terminal in the subgraph `N` of states where the goal is false. A fair terminal is either a state where no weakly fair move is enabled, or a strongly connected component in which every weakly fair move enabled inside the component either occurs on an edge inside the component or is disabled somewhere in the component. If a state in `N` can reach a fair terminal, that is a counterexample.
- Exploration stops when a new state would exceed `--state-cap` (default 1,000,000) by one. A graph that ends at exactly the cap is complete and can give met. In a truncated graph, only states whose moves were all recorded count as terminals and components. If a counterexample exists, the verdict is unmet, otherwise `not decided`. A truncated graph never gives met.
- A counterexample is checked by replaying its moves before output. If it does not check, it is reported as a tool bug, not as a verdict.

The correctness of this procedure relies on the standard decision procedure for weakly fair leads-to on finite transition systems.

**Implementation.**

- Exploration: `temporal/machine.rs:66` `explore`. Stutter removal: `temporal/machine.rs:37` `steps`
- Verdicts: `temporal/mod.rs:100` `Temporal::verify`, `temporal/mod.rs:130` `safety`, `temporal/mod.rs:159` `liveness`
- Fair terminals: `temporal/live.rs:41` `find_lasso`
- Transition system: `temporal/system.rs:365` `moves`. Fairness: `temporal/system.rs:217` `is_fair`. Role up-ness: `temporal/system.rs:295` `role_up`

**Checks and what is unproven.**

- `crates/infracle-cli/tests/oracle.rs` compares the six models in `samples/failover/`, at failure budgets 1 and 2, with `prototype/temporal_proto.py` on verdict, state count, and shortest path.
- On 400 random models, `recovers` and `tolerates` give the same verdict ([cut sets and tolerates](#cut-sets-and-tolerates)).
- The reachability graphs of real models have no cycles. The procedure for fair components runs only in tests on synthetic systems.
- The correctness of the liveness verdict is not proven.

## RTO

<!-- derived-from ./rto.md#computing-the-recovery-time -->
<!-- derived-from ./rto.md#verdict -->

**Definition.** The scenario's events all fail at time 0, and event `b` comes back at time `ρ(b)`. An event that does not fail has `ρ(b) = 0`. The return time `T` of each node is defined by the table below. The structure uses the `estimate` basis and ignores soft dependencies.

| Node | `T` |
|---|---|
| Domain | `max(ρ(self), T(parent))` |
| Component | `max(ρ(self), T(in domain), T(hard requires), R(role that lost data))`. A `replicas` role that lost data through `destroys` is not a role that lost data here (a corrupted one is) |
| Role (k-of-n) | `max(k-th smallest member T, T(hard requires))`. `Never` if there are fewer than k members. A `replicas` role lists units (the maximum `T` of the unit's members) in place of members, with k equal to the circuit's `u - (R - needs)` |
| Role (failover) | `max(min(T(primary), min_{standby}(T(standby) + switchover)), T(hard requires))` |
| Service | `max(T(hard requires))`. 0 if there are no dependencies |
| Network, link | the maximum of self (if any), the `in` domain, and the `partOf` parent |
| Flow | per path, the maximum over elements; across paths, the minimum |

A dependency with a grace, `soft(X, g)`, enters the hard requires as `T(X)` if `T(X) > g`, otherwise 0 ([delayed.md](./delayed.md#checks)). This mapping is monotone in `T(X)`, so the argument of `Model.time_mono` is unchanged. However, `Recovery.lean` does not mirror this row. A node with a dependency with a grace may be running at time 0 and stop after the grace, so `T` is the time after the last stop, not the first time it is back up.

`R(r)` is the restoration time of role `r`. It counts only when `r` has `replication` and every member that holds data is lost, or `r` is corrupted.

```text
R(r) = min_{B ∈ usable(r)} (T(B) + maxRestore(B))
```

It is `Never` if there is no usable backup. It is also `Never` when the restoration waits for itself (the computation returns to the same `R(r)`).

Since P32 the restore onto a component starts once the component is up as well: its row is `min_{B}(max(base, T(B)) + maxRestore(B))` over the usable backups, `base` being the maximum of the other inputs (audit D3). `Recovery.lean` still models the restore as starting at `T(B)`, so it no longer mirrors this row. The new row is built from max, sum and min, which are monotone, so `time_mono` holds by the same argument, and `recovery/monotone.rs` checks it on random models; the Lean model has not been updated.

The verdict sandwiches inputs without a bound (a failure event without `maxRepair`, and a usable backup without `maxRestore`) between two settings.

- `T_bound`: the `T` of the service with all unbounded inputs set to `Never`.
- `T_free`: the `T` of the service with all unbounded inputs set to 0.

| Condition | Verdict |
|---|---|
| `T_bound ≤ rto` | met |
| `T_free > rto` | unmet (`RecoversLate`) |
| otherwise | `not decided` (`RepairUnbounded`) |

A bounded event returns at exactly `maxRepair` in both evaluations. Met guarantees "the service is back by the objective, even if bounded events return earlier and unbounded inputs take any value". Unmet means "if bounded events take their full bound, the objective is exceeded even with all unbounded inputs at 0", so the objective cannot be guaranteed. It does not mean "always exceeded", because bounded events that return earlier may still meet it.

**Procedure and the properties it relies on.** `Solver::solve` evaluates the table recursively with a memo per node. A result that relied on cutting a restoration that waits for itself is not kept in the memo. The verdict is correct when `T` is monotone in every `ρ(b)` and `maxRestore(B)`. If it is monotone, `T_free ≤ T ≤ T_bound` for every value of the unbounded inputs. Each row of the table is made only of `max`, `min`, the k-th value, and adding a constant, so it is monotone. That cutting a restoration that waits for itself ("`Never`") does not break monotonicity is not obvious.

For the events named by `RepairUnbounded`: with 12 or fewer unbounded inputs, try every split of the other inputs into returning and not returning, and name the events whose verdict changes on that event alone. With 13 or more, name all of them.

**Implementation.**

- Table: `recovery.rs:213` `Solver::solve`. Failover: `recovery.rs:449` `failover`. Restoration: `recovery.rs:335` `restore_onto` over `recovery.rs:374` `backups_up`. Flow: `recovery.rs:404` `flow`
- Verdict: `recovery.rs:653` `judge` (the sandwich is inside `recovery.rs:653` `judge`). The cap is `recovery.rs:600` `PIVOT_LIMIT`
- Explanation path: `recovery.rs:500` `Solver::path`

**Checks and what is unproven.**

- `recovery_times_match_a_time_stepped_simulation_on_random_models` in `crates/infracle-core/tests/cross_check.rs` compares `T_bound` and `T_free` on 300 random models with a simulation that advances time and evaluates state directly. `prototype/rto_proto.py` makes the same comparison on the samples (`crates/infracle-cli/tests/oracle.rs`).
- Proven ([Lean README](../proofs/lean/README.md), `Infracle/Recovery.lean`): time evaluation that mirrors the `solve` table is monotone in all repair and restoration inputs (`Model.time_mono`), including the cut that makes a self-waiting restoration `Never` (`Model.solve_mono`; whether to cut depends only on the set of roles under evaluation, not on time). The three verdicts of `judge` are correct (`Model.sandwich`, `judge_met_sound`, `judge_unmet_sound`, `judge_waiting_undecided`). The monotonicity that the choice of `RepairUnbounded` events relies on (`Model.late_mono`). In the part without failover and restores, `T(i) ≤ t` is equivalent to "`i` is up using only events repaired by time `t`" (`Net.time_le_iff_up`). The Lean definition mirrors the P32 rules: the restore onto a member starts once the member is up (D3), and a failover role promotes only members that hold the data (D1, D2); `Example` in `Recovery.lean` checks each on a small model.
- Lean times are natural numbers and `Never`. The inputs of one model are finitely many rational numbers, so multiplying by a common denominator keeps order and addition, and commutes with every row of the table (`max`, `min`, k-th, addition).
- Not proven: that the Rust memos (`memo`, `restored`) return the same value as the Lean definition without memos (argued in prose). The computation of `lost` and usable backups (given as inputs in Lean). That picking the k-th by sorting equals Lean `kth`. `Cause` and the explanation path. The link between roles with failover and the structure function.
- Comparison: the test `recovery_is_monotone_and_judge_is_sound` in `recovery.rs` checks, on three handwritten models and 150 random models (with networks, subnets, links, and flows), that raising one input at a time never lowers `T`, the sandwich and the verdict, and monotonicity in the set that is made `Never`.
- The bug where the explanation path did not terminate was fixed in FB.

## RPO

<!-- derived-from ./rpo.md#computing-the-loss -->
<!-- derived-from ./rpo.md#verdict -->

**Definition.** The loss of a service is the maximum loss among the roles with `replication` that the service reaches through hard dependencies. The traversal follows the service's `requires`, the role's `requires`, and the `requires` of the role's members. The loss of role `r` is decided by the first matching row of the table below. A corrupted role is decided by the rules in [corruption and retention](#corruption-and-retention) before this table.

| Row | Condition | Loss |
|---|---|---|
| `PrimaryUp` | the primary is not stopped at time 0 | 0 |
| `Promote` | a member other than the primary holds data that is not lost | 0 if `sync`, `maxLag` if `async`, not known if `async` without `maxLag` |
| `WaitForPrimary` | the primary's data is not lost | 0 |
| `Restore` | a backup that is not lost exists | the smallest `backupInterval` among them |
| `Lost` | otherwise | unbounded |

- The members that hold data are only the primary with `replication: "none"`, and all members otherwise.
- A role with `replicas` and a `mode: "consensus"` role are decided before this table: a ring by the units that lost data ([replicas.md](./replicas.md#data-loss)), a consensus role by whether a majority of its members kept theirs (`loss.rs` `majority_lost`, [consensus.md](./consensus.md)). `meetsRto` reads the same test for which roles wait for a restore.
- "Stopped" means the primary's `T` is not 0 in the RTO table with the `fails` events set to `Never`.
- Lost data is the data of the components that `destroys` names, and of the components placed in the named domains by following `in`.

The loss of the service is the maximum over the roles whose loss is known. The first matching row decides.

| Condition | Verdict |
|---|---|
| loss `> rpo` | unmet (`DataLost`) |
| a role's row is `Promote` to an `async` standby with no `maxLag` | `not decided` (`MaxLagMissing`) |
| no role with `replication` is reachable | `not decided` (`NoDataRole`) |
| otherwise | met |

**Procedure and the properties it relies on.** One table lookup. Loss is decided only by declared bounds. The two `not decided` reasons are a missing bound and a missing data role. An unknown loss is at least 0, so it cannot turn an unmet into a met, and unmet is decided first.

Loss is not monotone in `destroys`. In an `async` role, losing the standby's data removes the promotion and the role waits for the primary's repair, so the loss drops. Checked with this model (`infracle verify` at `fcfc5a3`):

```text
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 1m, replication: "async", maxLag: 5m }
const LoseP: Scenario = { label: "a", fails: [P] }
const LosePAndS: Scenario = { label: "b", fails: [P], destroys: [S] }
```

```text
meetsRpo(Svc, LoseP): unmet  (loss 5m: Db fails over to S, replication async, maxLag 5m; objective 60s)
meetsRpo(Svc, LosePAndS): met  (loss 0s: Db waits for the repair of its only copy; objective 60s)
```

This behavior follows the table in [rpo.md](./rpo.md#computing-the-loss). It is not a bug. The service stays down longer but loses no writes. So "met stays met when you add `destroys`" is not a valid reading.

**Implementation.**

- Table: `loss.rs:246` `role_rule`. Loss: `loss.rs:318` `Rule::loss`
- Service loss: `loss.rs:354` `service_loss`. Traversal: `loss.rs:114` `reachable_roles`
- Lost data: `loss.rs:98` `destroyed_components`. Members that hold data: `loss.rs:147` `data_members`
- Verdict: inside `analysis.rs:1153` `assertion` (the `Assertion::MeetsRpo` arm)

**Checks and what is unproven.**

- `destroying_more_never_lowers_the_loss_unless_a_standby_is_not_promoted` in `crates/infracle-core/tests/rpo.rs` checks on 300 random models that loss never drops except in the case above. `a_sync_role_never_loses_more_than_the_same_role_with_any_lag` checks that sync never loses more than async.
- `samples/rpo/` and `crates/infracle-cli/tests/rpo.rs` reproduce the six rows in [rpo.md](./rpo.md#values-for-checking-against-the-example).
- There is no proof. A proof of monotonicity is not planned because monotonicity does not hold.

## Corruption and retention

<!-- derived-from ./corruption.md#usable-backups -->
<!-- derived-from ./corruption.md#computing-the-loss -->

**Definition.** Time 0 is when the corruption is noticed. Let `d` be the `maxDetection` of the scenario that corrupts role `r`. A backup `B` of `r` is usable when both hold:

1. The data of `B` is not lost by the `destroys` of the same scenario.
2. `retention(B) ≥ backupInterval(B) + d`.

The loss of a corrupted role is the smallest `backupInterval(B) + d` among usable backups. It is unbounded if none is usable. Standby and replication modes are not counted. In RTO, all members of a corrupted role wait for `R(r)`. In `survives`, all members of a corrupted role stop at time 0.

**Procedure and the properties it relies on.** Condition 2 relies on this argument. If corruption happens at time `c`, the age of the latest backup before `c` is at most `backupInterval + d` at time `c + d`. If retention is at least that, the backup still exists. Loss and RTO use the same function to decide the usable backups.

**Implementation.**

- Usable backups: `loss.rs:201` `usable_backups`. Loss choice: `loss.rs:226` `newest_backup`
- Loss: inside `loss.rs:246` `role_rule` (at its start)
- RTO: inside `recovery.rs:177` `new` (`lost` of `Solver::new`) and `recovery.rs:374` `backups_up`

**Checks and what is unproven.**

- `crates/infracle-core/tests/corruption.rs` checks on random models that longer retention does not raise loss or delay recovery, that longer `maxDetection` does not lower loss, and that the loss and recovery of a corrupted role do not depend on `replication`.
- `prototype/rto_proto.py` finds the usable backups by enumerating corruption times and backup times, and compares with the Rust values.
- There is no proof.

## Network paths and reachability

<!-- derived-from ./network.md#how-routes-are-chosen -->
<!-- derived-from ./network.md#when-a-path-is-up -->

**Definition.** The route choice `choose(at, dest)` from network `at` to destination `dest` is longest match.

- If `at = dest`, it has arrived (`Deliver`).
- The candidates are the local route of the deepest common ancestor `P` shared by `at` and `dest`, and the entries of `routes` of `at` whose key is `dest` or an ancestor of `dest`. The depth of `default` is 0.
- Among the candidates, pick the one whose key is deepest in the `partOf` tree. With no candidate, the destination is unreachable.

The paths of a flow `from → to` are all the simple paths that follow `choose` from the source network and never pass through the same network twice. A component hop goes to every `attaches` except the network it came from. A link hop goes to the opposite end.

The gate of a flow has this form:

```text
up(flow, F) = ∨_{path π} ∧_{x ∈ elements(π)} up(x, F)
```

`elements(π)` are the networks the path passes through, the ancestor `P` of the local route, and the components and links of the hops. The endpoint components themselves are not included: a dependency on the flow comes with one on each of its ends ([What requires a flow](./network.md#what-requires-a-flow)), as further entries of `requires`, so no gate is new. The gate of a network is an `And` of its own event (if any), its `in` domain, and its `partOf` parent. The gate of a link is an `And` of its own event and its `in` domain.

**Procedure and the properties it relies on.** The path search runs once at the end of name resolution, and the paths are stored in the model. The circuit, RTO, and `paths` read only those paths.

- Before the search, compute backward which networks can reach the destination in the `choose` graph, and do not enter networks that cannot (`aim`).
- If paths exceed 1024 or the search exceeds `2^20` steps, the error is `PathLimit`. If there are no paths, the error is `Unreachable`.
- Paths are joined by OR, so a zone or link shared by paths is counted once as one event. The availability of a flow is computed exactly with the BDD.

**Implementation.**

- Route choice: `network.rs:55` `choose`. Hop targets: `network.rs:86` `next_networks`
- Path search: `network.rs:130` `find_paths`, `network.rs:187` `Walker::aim`, `network.rs:259` `Walker::walk`
- Limits and diagnostics: `network.rs:318` `finish`. Limits: `network.rs:13` `PATH_LIMIT` and `network.rs:18` `WALK_LIMIT`
- Gates: inside `circuit.rs:534` `at` (network), inside `circuit.rs:534` `at` (link), inside `circuit.rs:534` `at` (flow)
- Function that computes reachability only: `network.rs:157` `reaching` (used by compromise resistance)

**Checks and what is unproven.**

- `crates/infracle-cli/tests/network.rs` checks the table values in [network.md](./network.md#values-for-checking-against-the-example) and agreement with the prototype (`the_one_location_model_matches_the_prototype`, `the_two_location_model_matches_the_prototype`).
- Not proven: that the search returns all simple paths. There is no comparison with random models.

## Minimal sets for compromise resistance

<!-- derived-from ./compromise.md#connection-conditions -->
<!-- derived-from ./compromise.md#computation -->
<!-- derived-from ./compromise.md#points-interpreted-in-s2a -->

**Definition.** Failures are not considered. All elements are up. The attacker's position has four kinds.

| Position | Originator | Components it can try to connect to |
|---|---|---|
| `Origin(n)` | the origin network `n` | all components |
| `Owned(c)` | the taken-over component `c` | all components |
| `Relay(c, K)` | the relay `c`. `K` is the set of sources it brought | the members of the roles in `c`'s `forwardsTo` |
| `Channel(c)` | (S3) can put messages into channel `c` | makes no connection. Delivers to the members in `c`'s `deliversTo` |

From position `p`, a connection to component `x` is possible when both hold:

- Path: from some network of the originator, some `attaches` of `x` is reached by the path rules.
- Firewall: `x` has no `guardedBy`, or one of them admits the originator. If the relay is `passthrough`, the relay itself is not seen as a source. From any position, a firewall that admits any member of `K` lets the connection through.

From a component `x` that was connected to, the attacker can advance to the next positions:

- If `x` is a relay, advance to `Relay(x, K')`. If `x` is `keepsSource` or `passthrough`, `K' = K ∪ {originator}`, otherwise `K' = ∅`.
- If `x` can be taken over, advance to `Owned(x)`.

A channel (S3, a component with `deliversTo`) is entered by permission, not by connection. Paths and firewalls are not read.

- Positions that can send: if `sendersAll: true`, or neither `senders` nor `sendersAll` is written (`UnrestrictedChannel`), all `Origin(n)` and `Owned(x)`. If `senders` is written, the `Owned(x)` where `x` is named in `senders` or is a member of a role in `senders`. `Relay(c, K)` and `Owned(c)` also send to each channel in a role of `c`'s `forwardsTo` (P54a). `Channel` does not send. The implementation is `compromise.rs:418` `may_send`.
- From `Channel(c)`, for each member `m` of the roles in `c`'s `deliversTo`, advance to `Channel(m)` if `m` is a channel, to `Relay(m, K)` if it is a relay (`K` is a source that the model does not name when `m` is `keepsSource` or `passthrough`, else empty), and to `Owned(m)` if it can be taken over. For any other `m`, the message only arrives. If `c` can be taken over itself, advance to `Owned(c)` as well.
- From `Relay(c, K)` and `Owned(c)`, each imported function or service `m` in a role of `c`'s `forwardsTo` is arrived at in the same way, and `hit` holds for it (P54a).
- The target is reached if some position can connect to the target (to any member, for a role), or a `Channel(c)` exists and the target is `c` itself or a destination `c` delivers to.

Let `A` be the set of components that may be taken over. `closure(A)` is the set of all positions reachable from `Origin(origin)`, advancing to `Owned(c)` only when `c ∈ A`. `hit(A)` means that some position in `closure(A)` can connect to the target (to any member, for a role). A minimal compromise set is an `A` that satisfies `hit(A)` where no proper subset does.

The verdict of `resistsCompromise(T, n)` is:

| Condition | Verdict |
|---|---|
| the target (all members, for a role) has no `attaches` and none is a channel | `not decided` (`the target attaches to no network`) |
| the origin reaches no component by path (firewalls are not looked at) and the origin can send to no channel, or the model has an imported function or unread senders | `not decided` (`the origin reaches no component`) |
| no set of size at most `n`, but there is one when all that the model leaves open is open ([callers.md](./callers.md#implemented-p54a)) | `not decided`, with the names |
| no minimal compromise set of size at most `n` | met |
| otherwise | unmet |

The size limit examined is `max(--max-set, n)`. The default of `--max-set` is 3. The limit is at least `n`, so met means "no connection to the target is possible after taking over any `n` or fewer components".

**Procedure and the properties it relies on.**

1. For the origin and for each `Owned(c)` in `closure(all that can be taken over)`, compute what is reached from it alone with `A = ∅`: whether it hits, and the set `near` of the `c'` whose `Owned(c')` is one step away. The next positions do not read `A`, so `closure(A)` is the union of these over the origin and each `c ∈ A` that is entered.
2. Narrow the candidates to those from which some chain of `near` leads to a hit, and sort them by name.
3. For sizes from 0 up to the limit, try combinations of candidates in order. Skip combinations that contain a set already found. For each combination, follow `near` within it and check whether one that is entered hits.

The procedure relies on two properties.

- Monotonicity of the closure: if `A ⊆ B` then `closure(A) ⊆ closure(B)`. This holds by the shape of the code, because the computation of the next positions does not read `A`, and `A` only decides whether to advance to `Owned`. `hit` is also monotone.
- Narrowing loses no sets: suppose a minimal compromise set `A` contains a `c` that does not appear in `closure(all that can be taken over)`. By monotonicity, `closure(A) ⊆ closure(all)`, so `Owned(c)` does not appear in `closure(A)`. Removing `c` does not change the closure, so `A` is not minimal. The same holds for a `c` from which no chain leads to a hit: a hit in `closure(A)` is on a chain without `c`.

That the enumeration returns exactly the minimal sets follows the same argument as [cut sets and tolerates](#cut-sets-and-tolerates).

**Implementation.**

- Verdict: `compromise.rs:127` `Attack::report`. The limit is inside `compromise.rs:127` `report`, and so is the met condition
- Enumeration: `compromise.rs:460` `minimal_sets` (candidate narrowing) calls `minimal.rs:10` `minimal_sets`
- Closure: `compromise.rs:521` `closure`, `compromise.rs:576` `moves`, `compromise.rs:624` `hits`
- Connection: `compromise.rs:661` `can_connect`, `compromise.rs:651` `own` (`passthrough`), `compromise.rs:697` `admits`

**Checks and what is unproven.**

- `crates/infracle-cli/tests/compromise.rs` compares the verdicts and sets of samples and variants with the answers of two methods in `prototype/compromise_proto.py` (set enumeration, and simple paths in the position graph).
- Proven ([Lean README](../proofs/lean/README.md#compromise-closure)): the position closure is monotone in the components that may be taken over (`Game.reach_mono`, `Game.breaks_mono`). The components of a minimal compromise set appear in the closure with everything allowed (`Game.minimal_owned_in_closure_all`). Even with narrowed candidates, every reaching set contains a reaching set inside the candidates (`Game.breaks_restrict`). The predicate passed to `minimal_sets` is upward closed (`Game.breaksIdx_upClosed`). The enumeration is correct by the same theorems as [cut sets and tolerates](#cut-sets-and-tolerates).
- The Lean `Game` abstracts the computation of the next positions as an argument, and reads `allowed` only when entering `Owned`. That Rust `compromise.rs:521` `closure` has this shape was checked by reading the code (not a proof). The contents of paths, firewalls, relays, and channels (S3) are inside this abstraction.
- Comparison: a test in `compromise.rs` checks closure monotonicity on every pair of allowed sets, on models with channels. A one-time check before planning found no counterexample on 1,200 random models.

## Drift check (drift)

<!-- derived-from ./cli-reference.md#drift -->

`infracle drift` outputs no verdict. It compares a declaration with `terraform` entries to the resources in the state, and outputs `DriftMissing`, `DriftMismatch`, `DriftKind`, and `DriftUnmodeled` per entry. It does not read numbers. The meaning is "the relations the declaration writes (`in`, `partOf`, `attaches`, `between`, the routes the state shows, and the firewalls and forwarding targets if `resistsCompromise` is present) match the declaration built from the state". The implementation is `terraform/drift.rs:1163` `drift`. The checks are CLI tests (four that start with `terraform`, such as `crates/infracle-cli/tests/terraform.rs`). There is no proof.

## Discrepancies

<!-- derived-from #outage-frequency -->
<!-- derived-from #rto -->

These are discrepancies found while writing this document, by comparing the implementation with the design documents. The document was not adjusted to the implementation.

1. **The two terms of outage frequency used different definitions of frequency (fixed in FO).** FO redefined switchover as the transition frequency of the chain ([availability and SLO verdict](#availability-and-slo-verdict)). The example model below now gives 21.90 per year. What follows is the record from before the fix. [outage.md](./outage.md#outages-from-structure) uses `w_e = 1 / (mtbf + mttr)` for the structural term, because "an event can break only while it is up, so it is not `1 / mtbf`". The switchover term `F_sw` used `1 / mtbf` (`rate` at line 446 and line 632 of analysis.rs at `fcfc5a3`). This follows what [metrics.md](./metrics.md#points-interpreted-in-p8) said at the time, so it was not a mismatch between implementation and document but a mismatch inside the definitions. Checked with this model (`infracle avail` at `fcfc5a3`). The primary `P` and the standby `S` both have `mtbf: 100h, mttr: 100h`.
   - The output is `switchover 87.60/y`. `P` can break only once per 200 hours, so the upper bound is 43.8 per year.
   - The frequency of the transition "`P` breaks while `S` is up" is `q_P × q_S / mtbf_P = 0.25 / 100`, which is 21.9 per year.
   - A transition where `P` breaks while `S` is failed is also counted in the structural term, so it is counted twice.
   - This example reports too many outages, so the `maxOutages` verdict errs on the strict side. However, `F_sw` counts only events that stop the primary alone. It does not count switchovers where a set of events stops the primary. So it is neither an upper nor a lower bound. The same holds for `U_sw` (SLO verdict), which uses the same `1 / mtbf`.
   - With the FO prototype (`prototype/outage_proto.py`), a model that reports too few was built. The primary depends on a 1-of-2 role. Before FO it gave 1.00 per year, the transition frequency is 44.54 per year, and the simulation gives 44.70 per year.
2. **There was a model where `meetsRto` returned no answer (fixed in FB).** The explanation path is now followed in the same context as `solve`. What follows is the record from before the fix. On the model in the [roadmap](./roadmap.md#check-of-the-premise), `infracle verify` in the debug build at `fcfc5a3` did not finish in 5 seconds. What did not terminate was not the computation of `T` but the explanation path in `Solver::path`.
3. **(Resolved in P32) `survives` and `meetsRto` disagreed when `destroys` hit a primary with `replication: "none"`.** `survives` did not stop the standby, but `meetsRto` made the standby wait for restoration too. Since audit D1 such a role is its primary in every check. See [metrics.md](./metrics.md#points-interpreted-in-p11).
4. **`meetsRpo` and `meetsRto` can choose different backups (known).** Loss chooses the backup with the smallest `backupInterval`, and recovery chooses the one that restores fastest. Both cannot always be met at once. See [corruption.md](./corruption.md#computing-the-recovery-time).
5. **(Resolved in F2) Saying that the cut set enumeration relies on upward closure is too strong.** F2 proved that the enumeration returns exactly the minimal sets without monotonicity, and the README was corrected. The original finding: the [Lean README](../proofs/lean/README.md#use-in-minimal-cut-set-enumeration) said the enumeration relies on `stops_upward_closed`. In an enumeration by size, skipping combinations that contain a found set returns exactly the minimal sets without monotonicity. Monotonicity is needed for the other reading, that the list of minimal cut sets represents all stopping sets ([cut sets and tolerates](#cut-sets-and-tolerates)).
