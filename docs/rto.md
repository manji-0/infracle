# RTO check (P9)

<!-- derived-from ./metrics.md#p9-rto -->
<!-- constrained-by ./design.md#core-semantics-basic-events-and-the-structure-function -->

This document sets the check that computes the time until a service recovers from a given failure and compares it with a target RTO.

## Question

The check answers "when `LoseAz1` happens, does `Checkout` recover within 15 minutes?" There are two ways to recover.

- By failover. The time is set by the switchover time.
- By repair. The time is set by the repair time.

Either way, a met verdict comes only from times declared as upper bounds, so the verdict can be read as a guarantee.

## Additions to the language

### Renaming: the role's `rto` becomes `switchover`

In the industry, RTO is a target placed on a service. The `rto` that a role has today is an input: the time a switchover takes. To keep input and target from sharing a name, the role clause is renamed `switchover`. The reason is the same as for splitting `sla` (input) from `slo` (target).

- `switchover` is the upper bound on the time from detecting the primary's stop to the standby accepting writes.
- The failover term of `avail` also reads `switchover`. It uses the bound as the length of one outage, so availability comes out low. The error is on the safe side.
- The diagnostic `RtoMissing` becomes `SwitchoverMissing`.
- There is no migration period that keeps the old name. The language is not public yet, so samples, tests, and documents are fixed together.

### New clauses

| Clause | Applies to | Value | Meaning |
|---|---|---|---|
| `rto` | `Service` | duration | The recovery time target |
| `maxRepair` | `Domain`, `Component` | duration | Upper bound on the time from failure until it is up again |
| `maxRestore` | `Component` | duration | Upper bound on the time for a component used as a backup to restore a role's data |

`maxRepair` is separate from `mttr`. `mttr` is a mean, used in availability computation. `maxRepair` is an upper bound, used in the RTO verdict. A mean never stands in for an upper bound. Do not write `maxRepair` for an event whose repair time you cannot promise yourself, such as the failure of a cloud zone or a managed service.

Write `maxRestore` on a component that has a `backsUp` clause. It is the upper bound on the time from the backup being up until the data is restored. As with `maxRepair`, write only times you can promise.

### New assertion

```text
const Checkout: Service = { label: "注文確定", slo: 99.9, rto: 15m }
meetsRto(Checkout, LoseAz1)
```

`meetsRto(Service, Scenario)` asserts that the service recovers within `rto` after the scenario's events all fail at time 0. If the service has no `rto`, it is `InvalidClause`.

## Computing the recovery time

<!-- constrained-by ./language-reference.md#up-conditions -->

For each node, the earliest time `T` at which it is up again is found by following dependencies. The `T` of an event that is not failed is 0. The `T` of a failed event is `maxRepair`.

| Node | `T` |
|---|---|
| `Domain` | The maximum of itself and its `in` parents |
| `Component` | The maximum of itself, its `in` domains, and its hard-dependency roles. When itself or a domain failed, also its `start(X)` targets ([transitions.md](./transitions.md#f1-a-dependency-needed-only-to-start)) |
| `Role` (k-of-n) | The maximum of the k-th smallest member `T` and the `T` of the hard-dependency roles. For a `replicas` role, it is the k-th smallest unit `T` ([replicas.md](./replicas.md#up-condition)), where a unit's `T` is the maximum of its members' `T`, and k is the number of units minus `replicas - needs` |
| `Role` (`mode: "failover"`) | The maximum of `min(T(primary), min(T(standby) + switchover))` and the `T` of the hard-dependency roles |
| `Role` with `switchover` and no `mode` | With members marked `primary`, the `needs`-th smallest of `T(p)` for the primaries and `T(s) + switchover` for the spares. With none, for `T_k` the `needs`-th smallest member `T`, the maximum of `T_k` and `min(T(m), T_k + switchover)` over the members `m` down at 0. A takeover also waits for the role's `start(X)` targets. Then the maximum with the `T` of the hard-dependency roles ([transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role)) |
| `Service` | The maximum of the `T` of the hard-dependency roles |

- A standby accepts writes `switchover` after it is itself up.
- With `replication: "none"`, only the primary holds the data, so a standby is not promoted while the primary keeps its copy: the role's `T` is the primary's. Once the primary's copy is lost, every member waits for the restore, and a standby restored first is promoted `switchover` after it. Until P32 a `"none"` standby was promoted, so `meetsRto` switched over while `meetsRpo` waited for the primary's repair (audit D1).
- The recovery time is the `T` of the service. Soft dependencies do not count. A service running degraded counts as recovered. A dependency with a grace, `soft(X, g)`, counts `T(X)` only when `T(X) > g` ([delayed.md](./delayed.md#checks)).
- The structure is read on the `estimate` basis, as in the property checks. It does not depend on `--basis`.

### Recovery after data is lost

<!-- constrained-by ./rpo.md#stopping-versus-losing -->

When `destroys` loses data, repair alone does not bring the role back, because the repaired member has no data. For a role with `replication`, decide in the order below. The members of role `R` that hold data are the same as in [rpo.md](./rpo.md#computing-the-loss): with `replication: "none"`, only the primary; otherwise, all members.

| Condition | Member `T` |
|---|---|
| Some data-holding member was not lost | As in the table above, but a failover role promotes only a member that was not lost. A lost member comes back empty and serves nothing, so the role waits for a member that kept the data, as `meetsRpo` does |
| Every data-holding member was lost | The restore onto the member: the earliest over the backups `B` of `max(T, T(B)) + maxRestore(B)`, where `T` is the member's time in the table above |

- If some member keeps its data, the service need not stop. It can promote that member or wait for its repair. A lost member is rebuilt from a member that kept the data, which must then be up and could serve itself, so rebuilding never brings the role back sooner and is not counted. Until P32 the lost member counted as serving from its repair (audit D2), so the recovery time and the loss came from two different timelines.
- A `mode: "consensus"` role counts as having lost its data once fewer than `needs`, a majority, of its members kept theirs; until then a member back empty does not vote ([consensus.md](./consensus.md#data-loss-and-recovery)).
- A `replicas` role (ring) does not wait for a restore even after losing data. A member's `T` is as in the table above, because flushed data is read from the backup location and the ring runs without the writes it lost ([replicas.md](./replicas.md#data-loss)). A corrupted ring waits, like any other role.
- The restore onto a member can start only once both the member and `B` are up, so it starts at `max(T, T(B))` and ends `maxRestore(B)` later. The earliest backup wins. Until P32 the member's `T` was the larger of its repair and `T(B) + maxRestore(B)`, as if the restore ran while the member was being repaired (audit D3). Restoring onto a new instance instead does not wait for the repair, but then the new instance's provisioning is part of `maxRestore`, and the repair does not bound it either way.
- With no backup that was not lost, the restore time is never (`never`).
- A backup without `maxRestore` makes its restore an event without a bound. In the [verdict](#verdict) below, it counts like an event without `maxRepair`: `T_bound` treats it as never recovering, and `T_free` treats it as time 0.
- If a dependency makes `B` wait for the restore of `R` (for example, `B` hard-depends on `R`), the restore waits for itself. This case is treated as never (`never`).
- The chain in the output follows the restore in the same way. From `B` onward, it uses the `T` that treats the members waiting on the restore of `R` as never recovering. So the same role can appear twice in a chain. For example, a member `M` of `R` is also a member of another role `Q`, and `B` hard-depends on `Q`. The chain is then `Q -> M -> B -> Q`. The second `Q` is the `Q` that does not count `M`, which is waiting for the restore.
- If several candidates recover at the same time, the one with the shorter chain is chosen, and on a tie the one written first. The rule is the same for members of a k-of-n role, node inputs, and failover standbys. In the example above, if another member of `Q` recovers at the same time as `M`, the chain ends at `Q -> (that member)`.
- A component that is a member of several roles that lost data uses the largest of their restore times.
- A role that the scenario `corrupts` is treated like a role whose data-holding members were all lost. The backups used are limited to those usable under the rule in [corruption.md](./corruption.md#usable-backups).

### Monotonicity in time

The formula assumes that once a node is up again, it does not stop again. Repaired events only accumulate and switchovers are never undone, so this should hold. The Lean proofs do not cover `Failover`, so it was checked with a brute-force prototype.

`prototype/rto_proto.py` compares the formula above with a simulation that advances time one second at a time and evaluates the state directly at each time. In the simulation, a failover role is up when "the primary is up at time `t`, or a standby was up at time `t - switchover`". The comparison covered every single and pair of failures of all events in the samples, and each scenario.

| Model | Pairs compared | Result |
|---|---|---|
| `samples/checkout/checkout-fixed.infra` (with `mttr` filled in for all events) | 93 | all match, all monotone |
| `samples/checkout/checkout.infra` (same) | 80 | all match, all monotone |

A dependency with a grace, `soft(X, g)` ([delayed.md](./delayed.md)), is an exception to this assumption. The dependent runs degraded at time 0, stops if `X` is down for longer than `g`, and comes back when `X` is back. `T` is the time after the last time it is down. The simulation in `cross_check.rs` evaluates at every time where the state can change and every time between them, and compares the end of the last down interval with `T`.

The recovery time of `LoseAz1` was 60 seconds in checkout-fixed (Database switchover) and 4 hours in checkout (waiting for the Az1 repair).

This table comes from the first prototype, which used `mttr` as the repair time. The prototype after implementation uses `maxRepair` as the repair time and compares both `T_bound` and `T_free` with the simulation. The results are in [Implementation results](#implementation-results).

## Verdict

Even with events that have no bound, a verdict is sometimes possible. The recovery time is monotone in repair time, so two values are computed.

- `T_bound`: the recovery time when events without `maxRepair` are treated as never recovering
- `T_free`: the recovery time when events without `maxRepair` are treated as recovering at time 0

| Condition | Verdict |
|---|---|
| `T_bound <= rto` | met. It recovers without waiting for the repair of unbounded events |
| `T_free > rto` | unmet. If bounded events take their full bound, the target is missed even when unbounded events are fixed at once. This means the target cannot be guaranteed. If bounded events are fixed sooner, it might still be met |
| otherwise | `not decided`. The reason is `RepairUnbounded`, which names the events to wait for |

A backup without `maxRestore` enters the same table as an unbounded event. `RepairUnbounded` lists the backup's component name together with the failed events, all in name order. If the failed event and the backup are the same component, it counts as one event, and both repair and restore are taken as unbounded.

A failover role without `switchover` is already a `SwitchoverMissing` error, so it does not occur here.

When recovery is by restore, the output is `by restore of <role> from <backup>`. When the restore waited for the member's own repair, it is `by repair of <member>, then restore of <role> from <backup>`. When the member waited for something it depends on, the path goes on from the member, marked `(restore of <role> from <backup>, <time>)`, to what it waited for. A member that waited for its backup to come up is marked the same way.

```text
meetsRto(Checkout, LoseDbs): met  (recovers at 15m by repair of Db1, then restore of Database from Snap via Database; objective 15m)
meetsRto(Checkout, LoseDbs): not decided (RepairUnbounded: Snap)
```

The output takes this form.

```text
meetsRto(Checkout, LoseAz1): met  (recovers at 60s by switchover of Database; objective 15m)
meetsRto(Checkout, LoseNat): not decided (RepairUnbounded: NatA; mean recovery 30m from mttr)
```

- For met and unmet, one line shows the chain of nodes that set the recovery time.
- For `not decided`, the mean recovery time computed from `mttr` is attached as a reference. It is not used in the verdict. If there is no `mttr`, it is not attached.

## Checking

- The brute force in `prototype/rto_proto.py` is used to check the Rust implementation. It compares on both the samples and random models.
- Before and after the renaming, the numbers of `avail`, `cuts`, and `verify` on the samples are checked to be unchanged.
- Each of the three verdict cases (met, unmet, `not decided`) is shown by at least one sample.
- The restore rule is checked by the simulations in `prototype/rto_proto.py` and `crates/infracle-core/tests/cross_check.rs`, each using separately written formulas. The simulation treats a member as up at time `t` when "a backup that was not lost was up at `t - maxRestore`". Random models include roles with replication, backups, and lost data. `samples/rpo/checkout-restore.infra` shows the met case, the unmet case, and the case with members that keep data.

## Implementation results

<!-- derived-from #checking -->

The renaming did not change numbers, verdicts, state counts, or counterexamples. The comparison files for `avail` and `verify`, regenerated with `scripts/gen-oracle.sh`, are the same as before the change once the three heading names (`switchover term`, `avail. with switchover`, `switchover share`) are put back.

The prototype `prototype/rto_proto.py` does not advance time one second at a time. It visits only the times at which the state can change (`maxRepair` and any sum of switchovers). It does not call the closed form, so the simulation stays independent.

| Model | Pairs compared | Result |
|---|---|---|
| `samples/checkout/checkout.infra` | 81 | all match, all monotone |
| `samples/checkout/checkout-fixed.infra` | 93 | all match, all monotone |

The pairs are single and double failures and each scenario, and both `T_bound` and `T_free` are counted. The Rust implementation is compared on the same values in `crates/infracle-cli/tests/oracle.rs`, and on random models in `crates/infracle-core/tests/cross_check.rs`.

The output example in this document differs from the implementation in one point.

- The `recovers at 60s` in the output example is `recovers within 60s` in the implementation. In `LoseAz1` of checkout-fixed, `Az1` has no `maxRepair`, so the 60 seconds of `T_bound` is the worst-side value. The exact time drops to 0 seconds if `Az1` recovers at once. The output writes `recovers at` only when events without `maxRepair` do not affect the result.
