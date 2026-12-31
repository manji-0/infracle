# Dependencies that take effect after a delay

<!-- derived-from ../prototype/distributed/README.md -->
<!-- constrained-by ./degraded.md#additions-to-the-language -->
<!-- constrained-by ./rto.md#computing-the-recovery-time -->

This document defines how to write a dependency where the dependant keeps running for a while after the dependency stops, and stops only if the dependency stays down for a set time. The Cortex compactor (queries fail once the bucket index is older than 1h) and flushing to object storage (writes are accepted until the disk fills) have this shape.

## The problem

In the Loki and Cortex experiments ([prototype/distributed/README.md](../prototype/distributed/README.md)), both ways of writing this dependency gave off verdicts.

- With `soft(Compaction)`, Query stays `degraded` however long the compactor is down, and the verdict is `met`. This is optimistic for outages over 1h.
- With hard, even a 5-minute reschedule counts as a Query outage. Cortex's expected downtime rose from 46.2 minutes to 51.2 minutes, and zone a, where the compactor sits, became a cut set. This is pessimistic.

## Language additions

`soft(...)` in `requires` takes a grace as a second argument.

```text
const QuerierA0: Pod = { label: "querier-a-0", in: ZoneA, fulfils: [Queriers],
  requires: [IngQuorum, BlocksStore, soft(Compaction, 1h)] }
const Compactor: Pod = { label: "compactor", scope: "global", maxRepair: 10m,
  fulfils: [Compaction] }
```

`soft(X, g)` means "if `X` stops, the subject is degraded; if it stays down longer than `g`, the subject stops". During the grace it is the same as `soft(X)`. After the grace it is the same as a hard dependency. The grace is counted from time 0, when the failure happens ([Up condition](#up-condition)).

- `g` is a duration greater than 0. 0 or a non-duration value is `InvalidClause`.
- It can be written on both roles and flows (`Flow`), the same as `soft(X)`.
- The length of an outage is decided by each event's `maxRepair`. This is the only dependency that reads `maxRepair` for anything other than `meetsRto`.

## Up condition

<!-- constrained-by #language-additions -->

All events are assumed to break at time 0 and return at their `maxRepair` time. An event without `maxRepair` never returns.

Let the node `X@g` at time `g` be the structure function of `X` where events with `maxRepair` at most `g` are treated as up. If `X@g` is false, `X` is still down at time `g`. If `X` was down from time 0, it has been down longer than `g`.

`soft(X, g)` becomes two edges in the circuit.

- A soft edge to `X`. If `X` stops, the subject is `degraded`.
- A hard edge to `X@g`. If `X@g` stops, the subject is `down`.

Dependencies inside `X@g` inherit the time. If `X@g` has `soft(Y, h)`, its hard edge goes to `Y@max(g, h)`. Hard and soft dependencies go to `Y@g`.

There is no new gate. `X@g` is a copy of `X` with short events replaced by constant up. So every check that reads the circuit reads these two edges as they are.

## Checks

| Check | How it reads |
|---|---|
| `survives` | Decided by the circuit's `level`. If only `X` is down, `degraded`. If `X@g` is also down, `down` |
| `.fullyUp()`, probability of `up` | A soft edge is read as hard, so if `X` is down, it is not `up` |
| `tolerates`, `cuts` | Read only hard edges. An event with `maxRepair` at most the grace does not enter a cut set through this edge |
| `avail`, `impact`, outage frequency | Exact availability and frequency from the same circuit |
| `meetsRto` | Into the subject's `T`, put `T(X)` if `T(X) > g`, otherwise 0. Decided separately for `T_bound` and `T_free` |
| `meetsRpo` | Counted the same as a hard dependency, because after the grace the dependency's data is also the service's data |
| Temporal checks | Read only hard edges. Repair takes no time, so short events have no effect through this edge |
| `--basis sla` | Events of roles folded by `sla` have no `maxRepair`, so they count as an outage longer than the grace |
| Diagram | A dotted line, the same as soft, with the grace written as `soft 60m`. Durations are written as in other output, so 1h appears as `60m` |

### Approximations

`avail` and `cuts` answer with a structure function that has no time. So there are the following deviations.

- **Overlap of failures within the grace (optimistic).** When `X` needs both A and B, if B breaks just before A is repaired, `X` is down longer than the grace even though each returns within the grace. This is a term in the probability of two failures overlapping, so it is treated as a first-order approximation, like the failover term.
  - **Size.** With `n` parts in series in `X`, each failing every `M` hours and repaired in exactly `r = g`, the worst case, what is left out is about `n(n-1)(r/M)²/2` of the time: half the square of the summed unavailability. A simulation of the overlapping outages ([`overlap.py`](../prototype/delayed/overlap.py)) gives the same (5 parts, `M` 720h, `r` 1h: 10.1 minutes a year by the formula, 10.1 simulated; 10 parts: 46 and 46). With `r` at most `g/2`, two failures cannot outlast the grace, and little is left: 0.2 minutes a year for 20 parts, `r` 30m, `g` 1h.
  - **When it matters.** Five or more parts in series that fail often, a repair close to the grace, and an `slo` of 99.99 or more: 5 parts take a fifth of that budget, 10 parts most of it. Give the dependency a smaller grace, or a `maxRepair` above the grace to the parts, to be on the safe side. Of the 47 graces of the 26 tracked models that `avail` reads (2026-12-31), two failures can outlast 4: one in a random model, and `Workers` in three variants of one model, where two redundant machines must be down at once, 0.25 minutes a year in all.
- **Nested grace (pessimistic).** If `X` itself has `soft(Y, h)`, `X` stops from time `h`. The grace is counted from time 0, so `soft(X, g)` stops the subject if `X` is down at time `max(g, h)`. It stops it even if `X` was down for `g` or less. `meetsRto`, `survives` and `avail` read it the same way, so they do not disagree.
- **Whole long failure (pessimistic).** An event whose `maxRepair` exceeds the grace, or has none, counts the entire outage. In reality only the part after the grace is the subject's outage. Each outage is overcounted by up to `g`.
  - **Why it stays.** The text gives the mean of an outage (`mttr`), and at most its longest (`maxRepair`). From a mean alone nothing can be taken off: if a few outages are very long and the others short, the grace saves almost nothing, and a shorter figure could give a wrong `met`. With a longest repair `M` above the grace, the part after the grace is at most `(M - g) / M` of the time that the event is down, whatever the outages in between look like. No larger reduction is safe.
  - **Size.** Measured on the tracked models on 2026-12-31. With every outage past a grace taken out, the most that any reduction could do, the availability of 20 services rises and 3 verdicts go from `unmet` to `met`. By the safe reduction none does: of 41 graces outside the random models, 5 have an event with a `maxRepair` above the grace. An identity provider with `M` 3h and `g` 1h would take 20 minutes a year off a service that is `met` already; DNS with `M` 4h and `g` 1m takes 15 seconds off one that is `unmet` by 0.7 minutes a month.
  - **When a verdict seems too strict.** Write a `maxRepair` of at most the grace on the parts whose outages are sure to end within it: those outages no longer reach the subject. For a part that nobody can promise this of, such as a third party or a region, the strict verdict is the right one.

For a failover role inside `X@g`, if `switchover` is at most `g`, the switchover outage does not reach this edge, so the role is read by member count alone. If `switchover` exceeds `g`, every switchover outage counts (the failover term). `maxRestore` is compared with the grace only by `meetsRto`. `survives` and `tolerates` still read a failover role by member count and do not read restore time.

## Remaining limits

- The placement of a rescheduled pod ("any live zone") cannot be written. If the compactor is placed in zone a, zones have no `maxRepair`, so losing zone a counts as a compactor outage longer than 1h. In the experiment, I avoided this by making the compactor `scope: "global"`.
- The length of an outage is one value per event, and cannot be written per scenario. To ask about a short outage of a managed service, make a variant (`extends`) that overrides `maxRepair`.
