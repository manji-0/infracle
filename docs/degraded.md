# Degraded implementation design

<!-- constrained-by ../proofs/lean/README.md#levels -->
<!-- constrained-by ./roadmap.md#common-shape -->

This document sets the degraded semantics that roadmap P4 adds to Rust. The semantics are exactly what the [Lean 4 proofs](../proofs/lean/README.md) define. The Rust side adds no new meaning. If one is needed, fix the Lean definitions and theorems first.

## How degraded is reported now

`survives` evaluates `Circuit::level` once and reports `up`, `degraded`, or `down`. The old two evaluations, one on a hard-only circuit and one that treated soft as hard, are gone. The Lean theorem `level_eq_ite` showed that, for a model with no capacity margin, the two evaluations agree with the level. With a margin, two evaluations cannot decide `up`, because `up` needs every role to be running up to its margin (Lean's `level_eq_up_iff`).

The capacity margin comes from the role clause `degradedBelow`. The `AtLeast` and `Failover` gates of a role carry `spare = degradedBelow - needs`. Without the clause, `spare = 0`. The level has three definitions.

- `down`: the `Mode::Core` structure function is false.
- `degraded`: true in `Mode::Core` and false in `Mode::Full`.
- `up`: the `Mode::Full` structure function is true.

`fully up` in `avail` is the availability of the `Mode::Full` circuit. It also counts the probability that a role with `degradedBelow` loses its margin, so it is lower than `availability (exact)`. `samples/degraded/degraded.infra` has a role that bundles two app VMs in two zones with `needs: 1, degradedBelow: 2`, and a failover role with `degradedBelow: 2`. In the scenario that stops one zone (`LoseAz2`), `survives` returns `met  [degraded]`. In a scenario where that zone stays alive (the app tier under `LoseStandby`), it returns `met  [up]`.

## Additions to the language

<!-- constrained-by #how-degraded-is-reported-now -->

The role gets the clause `degradedBelow: m`. If fewer than `m` members are running, the role is `degraded` even if it satisfies `needs`.

```text
const AppTier: Role = { label: "注文 API", needs: 1, degradedBelow: 2 }
```

- `m` must be at least `needs`. A violation is the `DegradedBelowUnderNeeds` error. Lean guarantees this condition in the type by writing `m = k + spare`.
- A role whose `m` exceeds its member count never becomes `up`. This is the `DegradedBelowUnreachable` warning.
- Without the clause, `m = needs`, and there is no capacity degradation.

A `mode: "failover"` role can have the same clause. In the static checks, a failover role with `needs: k` is read as `atLeast k (m - k)`. `Gate::Failover` carries `k` and `spare`, and the circuit builder sets `spare = m - k`. A failover role with `degradedBelow: 2` becomes `degraded` when it loses its standby. The loss of redundancy shows in the output before the service stops.

**The primary that serves.** A failover role is not a pool: its primary serves while it is up, and the standbys idle. So a primary that serves degraded (a soft dependency down, or a role below it short of its margin) leaves the role `degraded`, however many standbys are up. Counting members alone would read it `up`, because the idle standby is (audit H1, `prototype/audit/2026-12-09/avail/p/mask.infra`). The level of a failover gate is its count level, lowered from `up` to `degraded` when its primary is `degraded`. A primary that is `down` serves nothing; a standby takes over, and the count decides. Two assumptions go with it:

- A primary that is up serves. Nothing remembers that a standby took over earlier and kept serving after the primary came back (failback, audit H2, P35).
- When the primary is down, the role is `up` once `k + spare` members are up, so some standby is: the best standby is promoted. With two or more standbys, one degraded and one up, this is optimistic.

This makes the level not monotone: with the primary's soft dependency down the role is `degraded`, and with the primary down too a healthy standby takes over and it is `up`. Lean proves `down` monotone in general and the whole level monotone on circuits without failover roles (`Circuit.degraded_le_level_mono`, `Circuit.level_mono`), and `Circuit.level_not_mono` is the counterexample.

## Rust changes

<!-- constrained-by #additions-to-the-language -->

- There is one circuit per basis. As in Lean's `Circuit`, an `And` edge records whether it is soft, and `AtLeast` and `Failover` carry `spare`. The old pair of a "hard-only circuit" and a "circuit that treats soft as hard", and `SoftMode`, were removed in stage A.
- The reading is chosen at evaluation time. The structure function and the BDD take Lean's `Mode` (`Core`, `Full`) as an argument. `Core` does not read soft edges and asks `AtLeast` for `k` members. `Full` also reads soft edges and asks for `k + spare` members. `Mode.softHard` is not needed in Rust.
- Cut sets, `absorbed`, `vacuous`, and BDD variables look only at events reachable in `Mode::Core`. Counting events reachable only through soft edges would change the `bounds:` line and the `not decided` boundary. `degradedBelow` does not move this reading. The exception is a `.fullyUp()` check: its cut sets, `absorbed`, `vacuous`, and BDD variables are read in `Mode::Full`. `cut_sets` takes the mode as an argument. `cuts`, `flowCuts`, and `tolerates` without `.fullyUp()` pass `Mode::Core`.
- `Circuit::level(root, down)` maps Lean's `Circuit.level` with the same formula for each gate. It does not accept a `RoleOverride`. This keeps the temporal explorer from reading levels, and the type enforces it.
- `survives` prints `level` directly. `fully up` in `avail` is the probability of the `Mode::Full` circuit, which is the probability that the level is `up`. In `Mode::Full` a failover gate also needs its primary fully up or stopped: `count ∧ (primary in Full ∨ ¬ primary in Core)`. So `Mode::Full` reads a gate in `Mode::Core` too, and the BDD has a negation. Lean's `Mode.full` keeps the count reading, and equals `level = up` on circuits without failover roles (`level_eq_up_iff`); with them, `level = up` implies it (`level_eq_up_sf_full`).
- The SLO verdict still uses the `Mode::Core` reading. Degraded means the service is running, so it does not count as an SLO outage.
- Under `--basis sla`, a role with `sla` folds into one event, so it cannot read `degradedBelow`. The output does not silently say `up`. It emits the warning `DegradedBelowUnderSla`. It is a warning because it is the same kind as `UnusedBackupClause`: it reports a clause no check reads. `UnusedBackupClause` does not depend on the basis, so `check` emits it. This warning does depend on the basis, so, as with `PerfectSla`, the commands that read levels (`avail`, `impact`, and `verify`) emit it under `--basis sla`. It is not emitted if the service's circuit does not read the folded role. It is also not emitted for a role whose `degradedBelow` equals `needs`, because it has no margin to lose.

**Verdicts do not change.** `degraded` is met for `survives`. For checks without `.fullyUp()`, writing `degradedBelow` does not swap any met and unmet. Three things change: the level printed by `survives`, the `fully up` probability in `avail`, and the `degraded` column of the `impact` blast radius table. The blast radius table uses the same verdict as `survives` with a single event failed, so a row for an event that removes the margin shows that service as `degraded`. To stop on the loss of redundancy with a verdict, add `.fullyUp()` from the next section.

The temporal explorer (P3) does not read levels, because combining the failover state transitions with levels would need the `Failover` state added to the Lean definitions.

## Assertions that require `up`

<!-- constrained-by #rust-changes -->

`degradedBelow` alone does not change verdicts. To make a check stop on the loss of redundancy, the chain method `.fullyUp()` is added to `survives` and `tolerates`. The name matches the `fully up` row of `avail`.

```text
survives(Api, LoseAz2).fullyUp()
tolerates(Api, 1).fullyUp()
tolerates(Api, 1).over("zone").fullyUp()
```

- `survives(S, Sc).fullyUp()` is met if the level of `S` under the scenario is `up`, and unmet if it is `degraded` or `down`. The printed level is the same as for `survives` without `.fullyUp()`.
- `tolerates(S, n).fullyUp()` is met if the level of `S` is `up` under any failure of `n` or fewer events. The level being `up` is the `Mode::Full` structure function being true. So it counts the minimal cut sets of size `n` or less of the circuit read in `Mode::Full`. When unmet, it prints those cut sets in the same form as `tolerates` without `.fullyUp()`. With a failover role `Mode::Full` is not monotone, and the count still decides: a cut set is a set of failed events, with every other event up, that makes the function false, and none of whose proper subsets does. Any failing set holds such a minimal one, no larger, so `n` failures can make the level other than `up` exactly when a minimal cut set has at most `n` events. A superset of a cut set may be `up` again (the primary that also stops), so a cut set is not a set to avoid at any size, only the smallest way to lose `up`. `Bdd::minimal_false_sets` needs no monotonicity, and its test compares it with every set of random circuits.
- `Mode::Full` also reads soft edges. A service is `degraded` when a soft dependency stops, so the `.fullyUp()` verdict also counts soft-dependency failures. So `.fullyUp()` requires both that redundancy remains and that every soft dependency works. For example, in `samples/checkout/checkout-fixed.infra` the session cache is a soft dependency and exists only in Az1. Even when the app tier keeps its redundancy, the results are:

  ```text
  survives(Checkout, LoseCache): met  [degraded]
  survives(Checkout, LoseCache).fullyUp(): unmet  [degraded]
  tolerates(Checkout, 1).fullyUp(): unmet  counterexample {Az1}
  ```

  There is no form that looks at redundancy alone. The printed level and the `.fullyUp()` verdict share one definition (the level is `up`). If only the meaning of `.fullyUp()` changed to redundancy, the output would point in opposite directions: the display says `[degraded]` while the verdict is met.
- It can be combined with `.over("level")`, in either order. Writing it twice is `InvalidClause`. Attaching it to other checks is `UnknownMethod`, as with the existing chain methods.
- Under `--basis sla`, if the `Mode::Full` reading passes through a role that is folded into `sla` and so cannot read `degradedBelow`, the verdict is `not decided` (`DegradedBelowUnderSla`). Silently answering `up` would miss failures that remove the margin. The existing `VacuousUnderSla` rule for events folded into `sla` applies unchanged to the `Mode::Full` reading.

## How agreement is checked

<!-- constrained-by #rust-changes -->

That the Rust implementation agrees with the Lean definitions lies outside the Lean proofs. Two checks cover it.

1. **Comparison with Lean's evaluator.** `proofs/lean` has an executable `level-oracle`. It takes a circuit and a failure set as JSON, and prints the `Circuit.level` of each gate and the `Circuit.sf` for `Mode.core` and `Mode.full`. The script `proofs/lean/scripts/gen-level-oracle` makes 300 small circuits with seeded randomness, adds this executable's answers, and writes them to `proofs/lean/oracle/level.json`. The test in `crates/infracle-core/src/circuit/level_oracle.rs` reads this file. It turns each case into a Rust `Circuit` with the test-only `Circuit::from_gates`, and compares `Circuit::level` and `eval(Mode::Core)` with Lean's `Circuit.level` and `Mode.core`, and `eval(Mode::Full)` with the level being `up`, at every gate. So that an empty or stale file fails, it also checks that there are at least 20 each of `atLeast` and `failover` with positive `spare`, soft edges, and root levels of `up`, `degraded`, and `down`, and at least 5 failover gates held `degraded` by their primary; the H1 circuit is among the cases by hand. The format is in the [Lean README](../proofs/lean/README.md#cross-checking-with-rust). Lean's `Circuit.eval` re-evaluates shared gates, so circuits are limited to 20 gates.
2. **Copying the theorems.** Tests in `circuit.rs` check, on random circuits, that `level >= degraded` is equivalent to the `Mode::Core` structure function, and that `level == up` is equivalent to the `Mode::Full` one. They also check that adding one failure never raises the level from `down`, and never raises it at all below no failover gate, and that the H1 circuit does rise.

Check 1 confirms that the definitions agree. Check 2 confirms that Rust's two evaluation paths (structure function with BDD, and level) are consistent. If either fails, fix Rust. Change the Lean definitions only when you decide to change the semantics itself.

## Implementation status

P4 and `.fullyUp()` are implemented. The operator's policy is "implement as needed". `degradedBelow` is needed when you want to detect a state of lost redundancy separately from an outage. In the checkout sample, a full outage of 1a makes `survives` return `degraded`, but that comes from the soft-dependency cache. The app tier dropping to one member does not show in the output unless `degradedBelow` is written. A role with `degradedBelow` shows, in the `survives` level, that a full zone outage took its redundancy.

Existing samples do not write `degradedBelow`, so their output does not change by one byte. The new sample is `samples/degraded/degraded.infra`, added in stage C.

`.fullyUp()` was added in stage D. It is a chain method of `survives` and `tolerates`, and `tolerates` counts the minimal cut sets of the `Mode::Full` circuit. A check with `.fullyUp()` that reads a folded `degradedBelow` under `--basis sla` is `not decided` (`DegradedBelowUnderSla`). `.fullyUp()` checks were added to `degraded.infra`, and also implemented independently in the prototype `prototype/infracle_proto.py`. The comparison file `crates/infracle-cli/tests/oracle/degraded.estimate.txt` checks them. The behavior tests are in `crates/infracle-cli/tests/fully_up.rs`. In a model that never becomes `up` even when nothing fails, the empty cut set is the counterexample of `tolerates(S, 0).fullyUp()`. The design text did not decide this case, so it follows the existing definition, in which `minimal_sets` searches from size 0. Without `.fullyUp()`, the empty cut set does not occur.
