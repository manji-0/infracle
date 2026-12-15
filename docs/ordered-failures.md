# Failures at different times in one scenario (P36, F3)

<!-- derived-from ./audit-2026-12.md#e-and-f-concepts-the-language-lacks-p33 -->
<!-- constrained-by ./transitions.md#f2-and-f3-proposed-to-move-out-of-p33 -->
<!-- constrained-by ./rpo.md#computing-the-loss -->
<!-- constrained-by ./rto.md -->

Status: implemented in P36. The user took every recommended Decision. Two points changed in the implementation; [Implemented](#implemented) lists them.

## The problem

Every event of a scenario happens at time 0. A failure that is only bad after another one cannot be written. The audit's case is [`recovery/c1s.infra`](../prototype/audit/2026-12-09/recovery/c1s.infra): a `sync` failover pair where the standby `Db2` stops first and the primary's disk is lost later.

```text
meetsRpo(Svc, Both): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
```

Loss 0 is right when both happen at once. It is wrong when the standby stopped earlier, if the primary went on taking writes the standby never saw. Whether it did is the first question, and the answer depends on the database.

## What a sync role does without its standby

| System | While the synchronous standby is down | Source |
|---|---|---|
| PostgreSQL, `synchronous_standby_names` | commits wait: "Such transaction commits may never be completed if any one of the synchronous standbys should crash." | [warm-standby](https://www.postgresql.org/docs/current/warm-standby.html#SYNCHRONOUS-REPLICATION) |
| MySQL semisynchronous | after a timeout, "the source reverts to asynchronous replication", and back once a replica catches up | [replication-semisync](https://dev.mysql.com/doc/refman/8.0/en/replication-semisync.html) |
| Amazon RDS Multi-AZ (instance and cluster) | not stated | [MultiAZSingleStandby](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html), [multi-az-db-clusters-concepts](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/multi-az-db-clusters-concepts.html) |
| Cloud SQL HA (regional disk) | not read: the session cannot fetch docs.cloud.google.com | |

Both behaviors exist, so the model has to say which one it has.

**Decision 1: a field, and its default.** Recommended:

```ts
const Database: Role = { ..., mode: "failover", replication: "sync", withoutStandby: "async" }
```

- `withoutStandby: "async"` (the default): the primary keeps taking writes while no standby is up, and a standby that comes back catches up. A standby that was down when the primary is lost misses the writes since it stopped.
- `withoutStandby: "block"`: writes wait while no standby is up. The role is down then: it needs its primary and one standby up, `needs + 1` members, also after a takeover until a second member is back. No write is lost, and the availability is lower.
- Only on a `replication: "sync"` failover role (`InvalidClause` elsewhere).

The default is the reading that never hides a loss, and it changes no existing figure: with every event at time 0, a standby has missed nothing (below). The other option, `block` by default, would make every `sync` failover role down whenever its standby is down. 20 models have such a role, so their availability and `survives` verdicts would move.

## Language: when an event happens

**Decision 2: the form.** Recommended: a wrapper on a scenario's list entries, the same form as `soft(X, 1h)` and `start(X)`.

```ts
const Both: Scenario = { label: "standby stops, primary disk lost 4 minutes later",
  fails: [Db2], destroys: [after(Db1, 4m)] }
```

- `after(X, d)` in `fails` or `destroys`: the event happens `d` after the scenario starts. A bare name is `after(X, 0s)`. An event happens once: naming it at two times, as in `fails: [X], destroys: [after(X, 4m)]`, is `InvalidClause` (write it in `destroys` alone). `corrupts` takes no `after` in P36.
- The other options considered:
  - **Staged scenarios** (`steps: [{ fails: [Db2] }, { after: 4m, destroys: [Db1] }]`): the same information in a new nested form that no other field uses.
  - **No new syntax**, reading a standby that stops in the scenario as stale by up to its `maxRepair`: this guesses an order the scenario never states, and it would move every existing `meetsRpo` that stops a standby.

## Readings

Each event is down from its time `t_e` until `t_e` plus its repair (the same repair as today: `maxRepair`, or never back without it).

| Check | Reads the times | How |
|---|---|---|
| `meetsRpo` | yes | row 2 of [the loss table](./rpo.md#computing-the-loss) gains a stale window, below |
| `meetsRto` | yes | each member and repair counts from its own event's time; the verdict reads the longest outage the scenario causes, from the event time it began at to the moment the service is back, against the objective |
| `survives` | no | reads every event down at once, the state once all have happened. Unchanged |
| `avail`, `cuts`, `tolerates` | no | they read no scenario |
| rings (`replicas`) and `mode: "consensus"` | no | a member that stopped earlier is read as at time 0; a scenario with `after` on such a role gives the warning `OrderNotRead` |

**The stale window (row 2, `withoutStandby: "async"`).** The primary's data is lost at `t_p`. A standby that stopped at `t_s < t_p` and is still down at `t_p` (its bound `t_s + maxRepair` is past `t_p`, or it has no `maxRepair`) missed the writes from `t_s` to `t_p`. Promoting it loses `t_p - t_s`. If it is back by `t_p`, it caught up, and the loss is 0. An `async` standby adds its `maxLag` to that. A role can promote the standby with the smallest loss. The catch-up after a standby returns is read as instant, which can hide a loss. `rpo.md` will say so.

**The figures for `c1s.infra`** (standby `Db2`, `maxRepair: 5m`; `switchover: 60s`; objective `rpo: 5m`, `rto: 15m`):

| Scenario | `async` (recommended) | `block` |
|---|---|---|
| `fails: [Db2], destroys: [Db1]` (today) | loss 0, recovers 6m: unchanged | loss 0, down from 0, recovers 6m (`Db2` promoted at 6m, `Db1` back empty at 5m to be its standby) |
| `destroys: [after(Db1, 4m)]` | loss 4m (`Db2` may still be down at 4m): met; down from 4m to 6m | loss 0; down from 0 (writes wait) to 9m: `Db2` serves from 6m, and its writes wait for `Db1`, back at 9m |
| `destroys: [after(Db1, 10m)]` | loss 0 (`Db2` back by 5m and caught up); down from 10m to 11m | loss 0; down from 0 to 5m, and from 10m to 15m (`Db2` serves from 11m and waits for `Db1`) |
| `Db2` without `maxRepair`, `after(Db1, 10m)` | loss 10m: unmet; `meetsRto` not decided (`Db2` never bounded) | loss 0; `meetsRto` not decided: writes wait with no bound |

The `block` column of the design said the promoted standby serves alone (6m, 6m, and 10m to 11m). That contradicts its own rule, that the role needs a second member up. PostgreSQL commits wait for the synchronous standbys, and Patroni's `synchronous_mode_strict` keeps "blocking all client write requests until at least one synchronous replica comes up" ([Patroni replication modes](https://patroni.readthedocs.io/en/latest/replication_modes.html)). Neither page says what a promoted standby does with no other member up; the table reads the same rule after a takeover, which is an inference from those pages, not a documented behavior.

## Moved here from P35

- Failback of a k-of-n role with spares ([failback.md](./failback.md), Decision 2). **Decision 3.** Recommended: leave it out of P36 again. Which spares serve after several takeovers is a walk over subsets, and no model or audit case needs it yet.

## Existing models

No model writes `after(...)` or `withoutStandby` (checked over the 1,047 `.infra` files). Under the recommended default, a scenario without `after` reads exactly as today, because every stale window is empty. The all-model comparison must show zero differences.

## Implemented

- `withoutStandby: "block"` makes the role need `needs + 1` members, in every reading. `meetsRto` reads it as the takeover as before, and then the time a second member is up; a member back empty counts, catching up at once.
- `meetsRto` runs the recovery once per event time `τ`, with the events up to `τ`, each back at its own time plus its repair. A spare takes over once the primary has stopped, and a grace `soft(X, g)` runs from when `X` stopped. Between two event times nothing stops, so the service is down from `τ` until that run's recovery, or until the next event time, where an outage under way goes on. The longest outage decides; of equal ones the first is reported, as `down from 4m, recovers at 6m`. The primary is read as serving at each event time: a takeover earlier in the scenario is not carried to a later event. With every event at 0 there is one run, the one of before.
- The loss: the primary stops at the first time some event down then stops it; each standby not destroyed has been stopped for some time then (0 when up), and the role promotes the one stopped for the least. With every event at 0 both are 0.
- `after` in `corrupts` is left out: the time a corruption is noticed would have to move with it.

[`prototype/ordered/oracle.py`](../prototype/ordered/oracle.py) generates failover pairs in one zone or two, `sync` or `async`, unwritten, `async` or `block`, with events at random times, with and without `maxRepair`, and a destroyed primary. It compares `infracle verify`'s loss and longest outage with its own time line: 400 of 400 agree. Each of these mutations fails it: the window read from the latest break instead of the stop, a standby that came back read as still stale, `block` read as `async` in `meetsRto`, and a takeover read as starting at 0.

## Acceptance

- The four `c1s.infra` rows above, for both values of `withoutStandby`.
- The prototype loss table (`recovery.rs`'s brute force) extended with event times, cross-checked on random scenarios that stop a standby and a primary at random times, with and without `maxRepair`, including a standby and a primary in one zone (both down together, the case a first check would skip).
- Mutations: the window read from the standby's repair instead of its stop; a standby that came back read as still stale; `block` read as `async` in `meetsRto`.
