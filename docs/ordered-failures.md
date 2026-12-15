# Failures at different times in one scenario (P36, F3)

<!-- derived-from ./audit-2026-12.md#e-and-f-concepts-the-language-lacks-p33 -->
<!-- constrained-by ./transitions.md#f2-and-f3-proposed-to-move-out-of-p33 -->
<!-- constrained-by ./rpo.md#computing-the-loss -->

Status: design. Nothing is implemented. The **Decisions** below wait for the user.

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
- `withoutStandby: "block"`: writes wait while no standby is up. The role is down then: it needs its primary and one standby up. No write is lost, and the availability is lower.
- Only on a `replication: "sync"` failover role (`InvalidClause` elsewhere).

The default is the reading that never hides a loss, and it changes no existing figure: with every event at time 0, a standby has missed nothing (below). The other option, `block` by default, would make every `sync` failover role down whenever its standby is down. 20 models have such a role, so their availability and `survives` verdicts would move.

## Language: when an event happens

**Decision 2: the form.** Recommended: a wrapper on a scenario's list entries, the same form as `soft(X, 1h)` and `start(X)`.

```ts
const Both: Scenario = { label: "standby stops, primary disk lost 4 minutes later",
  fails: [Db2], destroys: [after(Db1, 4m)] }
```

- `after(X, d)` in `fails`, `destroys` or `corrupts`: the event happens `d` after the scenario starts. A bare name is `after(X, 0s)`.
- The other options considered:
  - **Staged scenarios** (`steps: [{ fails: [Db2] }, { after: 4m, destroys: [Db1] }]`): the same information in a new nested form that no other field uses.
  - **No new syntax**, reading a standby that stops in the scenario as stale by up to its `maxRepair`: this guesses an order the scenario never states, and it would move every existing `meetsRpo` that stops a standby.

## Readings

Each event is down from its time `t_e` until `t_e` plus its repair (the same repair as today: `maxRepair`, or never back without it).

| Check | Reads the times | How |
|---|---|---|
| `meetsRpo` | yes | row 2 of [the loss table](./rpo.md#computing-the-loss) gains a stale window, below |
| `meetsRto` | yes | each member and repair counts from its own event's time; the verdict reads every outage the scenario causes, each from the moment the service stops to the moment it is back, against the objective |
| `survives` | no | reads every event down at once, the state once all have happened. Unchanged |
| `avail`, `cuts`, `tolerates` | no | they read no scenario |
| rings (`replicas`) and `mode: "consensus"` | no | a member that stopped earlier is read as at time 0; a scenario with `after` on such a role gives the warning `OrderNotRead` |

**The stale window (row 2, `withoutStandby: "async"`).** The primary's data is lost at `t_p`. A standby that stopped at `t_s < t_p` and is still down at `t_p` (its bound `t_s + maxRepair` is past `t_p`, or it has no `maxRepair`) missed the writes from `t_s` to `t_p`. Promoting it loses `t_p - t_s`. If it is back by `t_p`, it caught up, and the loss is 0. An `async` standby adds its `maxLag` to that. A role can promote the standby with the smallest loss. The catch-up after a standby returns is read as instant, which can hide a loss. `rpo.md` will say so.

**The figures for `c1s.infra`** (standby `Db2`, `maxRepair: 5m`; `switchover: 60s`; objective `rpo: 5m`, `rto: 15m`):

| Scenario | `async` (recommended) | `block` |
|---|---|---|
| `fails: [Db2], destroys: [Db1]` (today) | loss 0, recovers 6m: unchanged | loss 0, down from 0, recovers 6m |
| `destroys: [after(Db1, 4m)]` | loss 4m (`Db2` may still be down at 4m): met; down from 4m to 6m | loss 0; down from 0 (writes wait) to 6m |
| `destroys: [after(Db1, 10m)]` | loss 0 (`Db2` back by 5m and caught up); down from 10m to 11m | loss 0; down from 0 to 5m, and from 10m to 11m |
| `Db2` without `maxRepair`, `after(Db1, 10m)` | loss 10m: unmet; `meetsRto` not decided (`Db2` never bounded) | loss 0; `meetsRto` not decided: writes wait with no bound |

## Moved here from P35

- Failback of a k-of-n role with spares ([failback.md](./failback.md), Decision 2). **Decision 3.** Recommended: leave it out of P36 again. Which spares serve after several takeovers is a walk over subsets, and no model or audit case needs it yet.

## Existing models

No model writes `after(...)` or `withoutStandby` (checked over the 1,047 `.infra` files). Under the recommended default, a scenario without `after` reads exactly as today, because every stale window is empty. The all-model comparison must show zero differences.

## Acceptance

- The four `c1s.infra` rows above, for both values of `withoutStandby`.
- The prototype loss table (`recovery.rs`'s brute force) extended with event times, cross-checked on random scenarios that stop a standby and a primary at random times, with and without `maxRepair`, including a standby and a primary in one zone (both down together, the case a first check would skip).
- Mutations: the window read from the standby's repair instead of its stop; a standby that came back read as still stale; `block` read as `async` in `meetsRto`.
