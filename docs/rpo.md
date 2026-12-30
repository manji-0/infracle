# RPO check (P10)

<!-- derived-from ./metrics.md#p10-rpo -->
<!-- constrained-by ./rto.md#additions-to-the-language -->

This document defines a check that computes how much data, measured in time, a given failure loses, and compares it with the target RPO.

## The question

It answers: "When `LoseTokyo` happens, does `Checkout` lose five minutes of data or less?" Two things decide the answer:

- Which replica becomes the next write target.
- How far that replica lagged behind the write target that was lost.

## Stopping versus losing

Until now, failures in the model only stop things. When a zone failure is repaired, the zone's disks come back too. Losing data needs an event that destroys the storage itself.

- A scenario's `fails: [X]` still means `X` stops. The data survives.
- The new field `destroys: [X]` means `X` stops and the data placed on `X` is lost. It includes `fails: [X]`.
- If `X` is a domain, the data of every component placed in that domain (following `in`) is lost.

## Language additions

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| field `replication` | `Role` | `"sync"`, `"async"`, `"none"` | The role holds data. How members replicate to each other |
| field `maxLag` | `Role` | duration | Upper bound on the lag of `async` replication |
| field `backupInterval` | `Component` | duration | Upper bound on the interval between backups |
| field `backsUp` | `Component` | list of roles | The component stores backups of the roles |
| field `destroys` | `Scenario` | list of domains or components | The scenario loses data |
| field `rpo` | `Service` | duration | Data loss target |
| assertion `meetsRpo(Service, Scenario)` | | | Loss in the scenario is within `rpo` |

- `replication` is allowed only on a role with `mode: "failover"`, a role with one member, or a `replicas` role. A one-member role allows only `none`. A `replicas` role allows only `sync`. Loss for a ring that writes by quorum is in [replicas.md](./replicas.md#data-loss). A k-of-n role without `replicas` cannot have it, because the number of replicas that hold the data is unknown.
- `replication: "async"` without `maxLag` is valid. The lag has no declared bound, so a failover to such a standby loses an unknown amount (row 2 of [computing the loss](#computing-the-loss)), and the verdict that depends on it is `not decided` ([Verdict](#verdict)). Until P28 this was the error `MaxLagMissing`. It became valid so that `import terraform` can declare an asynchronous data store without inventing a lag ([terraform.md](./terraform.md#t5-managed-data-stores)).
- `maxLag` on a role whose `replication` is not `async` is the warning `UnusedMaxLag`. This includes roles with no `replication`. Nothing reads it, and the warning says so. It is not an error so that an `intent.infra` that bounds the lag of a generated store still resolves after the state loses the store's replicas ([T5](./terraform.md#t5-managed-data-stores)). Until P28 it was `InvalidClause`.
- A `backsUp` role without `replication` is the error `InvalidClause`. The message is `` `backsUp` needs role `R` to have a `replication` field ``. The argument type is correct, so it is not `WrongKind`. It uses `InvalidClause`, the same as `meetsRpo` on a service without `rpo`, because both mean "a field is missing".
- A `backsUp` component without `backupInterval` is the error `BackupIntervalMissing`.
- A `meetsRpo` service without `rpo` is `InvalidClause`.

```text
const Database: Role = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s,
  replication: "sync" }
const Snap: S3Standard = { label: "スナップショット (S3)", backupInterval: 24h, in: Tokyo, backsUp: Database }

const LoseTokyo: Scenario = { label: "東京リージョンの喪失", destroys: [Tokyo] }

const Checkout: Service = { label: "注文確定", slo: 99.9, rto: 15m, rpo: 5m }
meetsRpo(Checkout, LoseTokyo)
```

## Computing the loss

<!-- constrained-by #stopping-versus-losing -->

A service's loss is the maximum loss over the roles that have `replication` and that the service reaches through hard dependencies. Roles reached only through soft dependencies do not count. Data in a role that can run degraded is outside the service's promise.

The loss of role `R` is decided in the order below, assuming the scenario's events happen at time 0. If the scenario `corrupts` `R`, decide it first with the rules in [corruption.md](./corruption.md#computing-the-loss), before this table.

| Condition | Loss |
|---|---|
| The primary has not stopped | 0 |
| The primary stopped. A standby has not lost its data | 0 for `sync`, `maxLag` for `async`, not known for `async` without `maxLag` |
| The primary stopped. The primary is the only member whose data remains | 0 (wait for the primary's repair) |
| All members lost their data. A `backsUp` component has not lost its data | The smallest `backupInterval` among them |
| All members and the backups lost their data | Unbounded |

- When the primary stops, automatic failover is assumed to happen. The primary may return before `switchover`, but that case is not counted, so the loss comes out high. The error is on the safe side.
- In row 2, a standby counts even if it stopped at time 0, as long as its data remains. It can be promoted after repair.
- With `after` in the scenario, row 2 reads the times: the primary stops at the first time some event down then stops it, and a standby still stopped then missed the writes since it stopped. Promoting it loses that time, plus `maxLag` when `async`; the role promotes the standby that missed the least. A standby back by then caught up at once, which can hide a loss. With `withoutStandby: "block"` writes waited and nothing is missed ([ordered-failures.md](./ordered-failures.md)).
- A `none` role has no standby. If the members' data is lost, it relies on backups.
- A backup with `flushes: true` holds data that no member has any more. Destroying it is a second loss of the role, beside the row above: the smallest `backupInterval` among the backups left, unbounded when none is. The larger of the two counts ([replicas.md](./replicas.md#data-loss)).
- A ring (`replicas`) follows [replicas.md](./replicas.md#data-loss), and a `mode: "consensus"` role [consensus.md](./consensus.md#data-loss-and-recovery): it loses data once fewer than a majority of its members kept theirs.
- The loss is decided only by the declared bounds (`maxLag`, `backupInterval`). A role that holds data gives a loss unless row 2 promotes a standby of an `async` role with no `maxLag`. Only that row reads `maxLag`, so the same role gives a loss in every scenario that reaches another row.
- The time to restore from a backup is recovery time, not loss. `meetsRto` in [rto.md](./rto.md#recovery-after-data-is-lost) reads it as `maxRestore`.
- For an `async` role, losing the standby lowers the loss to 0. There is no promotion target, and the primary waits for repair (row 3). No write is lost, and the downtime gets longer. For `sync` and `none`, adding destroyed events never lowers the loss.

## Verdict

| Condition | Verdict |
|---|---|
| The loss of a role whose loss is known exceeds `rpo`, or is unbounded | unmet |
| A role fails over to an `async` standby with no `maxLag` | `not decided`. The reason is `MaxLagMissing`, with each such role and its standby |
| The service reaches no role with `replication` through hard dependencies | `not decided`. The reason is `NoDataRole` |
| Loss is at most `rpo` | met |

The first matching row decides. An unknown loss is 0 or more, so a known loss over `rpo` is unmet whatever it adds. A `not decided` line shows no loss.

With no data-holding role, no data was checked. A met with loss 0 would make something unchecked look checked, so it is not reported. The same applies when a role with `replication` is reached only through `soft` dependencies, because it is outside the service's promise.

The output shows, on one line, the role that decided the loss and the reason.

```text
meetsRpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
meetsRpo(Checkout, LoseTokyo): unmet  (loss unbounded: Database lost Db1, Db2 and its backups Snap)
meetsRpo(Shop, Zone1): not decided (MaxLagMissing: Db fails over to Db2, replication async with no maxLag)
```

## Values for checking against the example

I computed the expected values by hand for the model above (checkout-fixed plus `Snap`). The implementation turns this table into a matching test.

| Scenario | State of `Database` | Loss | `rpo: 5m` |
|---|---|---|---|
| `fails: [Az1]` | Primary stopped, `Db2` remains, `sync` | 0 | met |
| Same, with `replication: "async", maxLag: 5s` | Same | 5 seconds | met |
| `destroys: [Db1]` | Primary lost, `Db2` remains | 0 | met |
| `destroys: [Az1, Az2]` | Both members lost, `Snap` (Tokyo) remains | 24 hours | unmet |
| `destroys: [Tokyo]` | Both members and `Snap` lost | Unbounded | unmet |
| Same, with `Snap` placed in an Osaka domain | Both members lost, `Snap` remains | 24 hours | unmet |

The implementation reproduced the six rows of this table with the three samples in `samples/rpo/`, and they matched the hand-computed values. Results are recorded in [metrics.md](./metrics.md#p10-rpo).

## Out of scope

- **Durability probability.** The yearly probability of data loss needs the probability of `destroys`. How to bring in vendor durability figures (such as S3's 99.999999999%) is considered together with P8.
- **k-of-n replication.** A k-of-n role without `replicas` cannot hold data. Write a store that writes by quorum with `replicas` ([replicas.md](./replicas.md#data-loss)).
- **Logical corruption.** A wrong delete or a bad write propagates to replicas as is. It is handled with `corrupts` and `retention`. The design is in [corruption.md](./corruption.md).
