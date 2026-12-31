# Replica rings

<!-- derived-from ../prototype/distributed/README.md -->
<!-- constrained-by ./degraded.md#additions-to-the-language -->
<!-- constrained-by ./formal.md -->

This document defines how to write a role that keeps data in R replicas and can read and write when Q of them are reachable (rings such as the Loki and Cortex ingesters, store-gateways, and Cassandra), and what it means.

## The problem

In the Loki and Cortex experiments ([prototype/distributed/README.md](../prototype/distributed/README.md)), writing a replica ring the plain way gave a verdict stronger than reality.

```text
// 6 ingesters, replication factor 3, zone-aware, write quorum 2
const Ring: Role = { label: "ingesters", needs: 2 }
```

`needs: 2` means "2 of the 6 machines". In reality, a stream keeps one replica on one machine in each of three zones, and a write succeeds if 2 of them accept it. If you lose two machines in different zones, streams with replicas on both of them cannot be written. The plain form reports `met` for this, with no warning.

To get it right, I needed three stages: a role per zone, a logical component for the zone's replica, and a role that bundles them. The components do not exist, and they clutter cut sets and diagrams.

## Language additions

These fields are added to a role. `acks` and `interchangeable` came with P55.

| Field | Value | Meaning |
|---|---|---|
| `replicas` | integer R, at least 1 | Replicate each piece of data (stream, series, block) to R members |
| `spreadOver` | name of a domain level (`"zone"`) | Place the R replicas in different domains of this level (zone-aware replication) |
| `acks` | integer W, from 1 to `needs`. The default is `needs` | A write is acknowledged once W replicas have it. Only [data loss](#data-loss) reads it |
| `interchangeable` | `true` | On a role without `replicas` and `mode`: any `needs` of the members will do. It changes no verdict and settles the warning `QuorumUnstated` |

In a role with `replicas`, `needs` and `degradedBelow` count replicas among the R replicas of one piece of data, not members.

```text
const Ring: Role = { label: "ingester ring", replicas: 3, needs: 2, spreadOver: "zone" }
const Gateways: Role = { label: "store-gateway ring", replicas: 3, needs: 1, spreadOver: "zone" }
```

- `needs: Q` means that every piece of data must have Q replicas running.
- `degradedBelow: D` means the role is `degraded` unless every piece of data has D replicas running. D is at least Q and at most R.
- With `acks`, `needs` is the larger of what a read and a write need. Cassandra with write `ONE` and read `QUORUM` over 3 replicas is `replicas: 3, needs: 2, acks: 1`. An `acks` above `needs` is an error: the role would be up while it refuses writes.

**A plain role that may be a ring gets a warning.** `needs: 2` over 6 members is right for workers, and stronger than reality for a store. The text does not say which it is, so the verdict stays and `check` warns `QuorumUnstated` when `needs` is at least 2 and the role serves without two or more of its members (`members - needs >= 2`). A ring stands the loss of any `R - Q` members, however many it has: of one, for 3 replicas and quorum 2. So `needs: 4` over 6 members, or `needs: 3` over 5, is too strong for it as well. Write `replicas`, or `interchangeable: true`, or `mode: "consensus"` where the members vote and a majority decides. Four of six servers in three zones is an ordinary group of workers and gets the warning too: one `interchangeable: true` settles it. Before P60 the warning asked only up to half of the members. A role with `switchover` gets no warning, since moving load between members says that they are workers. `import terraform` writes `interchangeable: true` for a Cloudflare pool, and for the regions behind a Google Cloud load balancer, where the warning would ask.

## Up condition

<!-- constrained-by #language-additions -->

Assume there is a lot of data, and every combination of members holds replicas of some piece of data. For a ring with little data, or one where you can choose placement, this assumption weakens the verdict (it is pessimistic).

The unit that the role counts is defined as follows.

- With `spreadOver`, a unit is the members grouped by domain at that level. A unit is up when all its members are up. If one machine in a zone stops, some data with a replica in that zone is missing.
- Without `spreadOver`, each member is one unit.

With `u` units, the role is up when at most `R - Q` units are down. If `R - Q + 1` units are down, data with replicas on all of them has fewer than Q replicas. In the circuit, the role is `AtLeast { k: u - (R - Q), spare: D - Q }` over the units. A unit is an `And` of members, or the member itself. No new gate is needed, and the Lean theorems ([formal.md](./formal.md)) still hold.

A role without `replicas` has one member per unit and `k = needs`. This is the same as before.

The recovery time (`meetsRto`) is counted over the same units. A unit returns when its slowest member returns, and the role returns at the time of the k-th unit to return. With `replication` and a `destroys`, a unit with a member that lost its disk returns empty. While at least k units kept their data, only those count: a write acknowledged on an empty unit and a stopped one is only on the stopped one, and `meetsRpo` counts it as kept. With fewer, waiting for them alone could never end, so every unit counts again, as before P32: an empty unit rejoins the quorum. The ring has then lost writes when at least `acks` units lost data ([Data loss](#data-loss)); with fewer, as in `replicas: 3, needs: 3` with one unit lost, `meetsRpo` counts no loss and `meetsRto` still reads the empty unit as serving, which is optimistic. Until P32 an empty unit always counted, so `meetsRto` read the ring as up before some writes were back (audit D5).

## Checks

| Form | Diagnostic |
|---|---|
| `needs` exceeds `replicas` | `RoleUnderfilled` |
| The number of units is less than `replicas` | `RoleUnderfilled` |
| `degradedBelow` exceeds `replicas` | `DegradedBelowUnreachable` |
| Member placement does not give a single domain at the `spreadOver` level (`scope: "global"`, placement in different zones) | `SpreadUnplaced` |
| No domain at the `spreadOver` level exists in the model (a typo in the level name). One per role, not per member | `SpreadUnplaced` |
| `spreadOver` or `acks` without `replicas` | `InvalidClause` |
| `acks` without `replication`, or above `needs` | `InvalidClause` |
| `interchangeable` with `replicas` or `mode` | `InvalidClause` |
| No `replicas`, `mode`, `switchover` or `interchangeable`, and `needs` is at least 2 and at most the number of members less 2 | `QuorumUnstated` (warning) |
| A `backsUp` component of a role with `replicas` has no `flushes` | `FlushUnstated` (warning) |
| `mode: "failover"` with `replicas` | `InvalidClause` |
| `replicas` with a `replication` other than `"sync"` | `InvalidClause` |

## Data loss

<!-- constrained-by #up-condition -->
<!-- constrained-by ./rpo.md#computing-the-loss -->

A ring with `replication: "sync"` holds data. It means: "a write that was acknowledged is in at least `acks` replicas", which is `needs` when it is not written. A Loki or Cortex write succeeds when Q of the R replicas accept it, so an acknowledged write may be in only Q replicas. This is a weaker promise than `sync` on a failover role (in all standbys). `async` and `none` cannot be written.

```text
const Ring: Role = { label: "ingester ring", replicas: 3, needs: 2, spreadOver: "zone", replication: "sync" }
const Bucket: S3Standard = { label: "chunks", in: Tokyo, backupInterval: 2h, backsUp: Ring, flushes: true }
```

When a scenario's `destroys` makes any member of a unit lose data, that unit counts as having lost data. Assume there is a lot of data, and for every set of units there is an acknowledged write whose replicas are exactly there (the same assumption as in [Up condition](#up-condition)).

| Condition | Loss |
|---|---|
| Fewer than `acks` units lost data | 0. Every write keeps a replica |
| At least `acks` units lost data. A `backsUp` component has not lost its data | The smallest `backupInterval` among them |
| At least `acks` units lost data. There is no backup | Unbounded |

- Write `backsUp` for a mechanism that moves data out of the ring, such as Loki's flush to S3 (chunk flush, `max_chunk_age`). `backupInterval` is the upper bound on the age of data not yet flushed. Add `flushes: true` ([Losing the backup](#data-loss)).
- Corruption (`corrupts`) follows the rules in [corruption.md](./corruption.md#computing-the-loss), as for other roles.

**Recovery time.** A ring that lost data does not wait for restore from backup. Flushed data is read from the backup location, and the ring runs without the lost writes once its members return. `meetsRto` counts only member repair. A corrupted ring stops and waits for restore, as other roles do.

**Losing the backup.** `backsUp` is written for two things that lose differently, so the component says which with `flushes`.

| `flushes` | What the component is | Loss when its data is destroyed |
|---|---|---|
| `true` | The data moves there and leaves the ring, as in a flush of Loki or Cortex | Unbounded: what had moved is on no member |
| `false` | A copy, such as a snapshot of etcd or Cassandra | None: the ring still has the data |
| not written | On a ring, the warning `FlushUnstated`. On another role, a copy | As `false` |

- Another backup does not bound this loss. A snapshot has what the ring held when it was taken, not what had moved before. A second flush target may have another part of the data. A bucket that is itself replicated has no form: destroying one of the two copies reads as unbounded, which is pessimistic.
- It applies to a role without `replicas` too.
- Stopping the backup (`fails`) loses nothing.
- Every service that needs the ring loses, the one that writes to it included: it acknowledged the writes. In `samples/replicas/ring-rpo.infra` both `Ingest` and `History` lose without bound with the bucket.
- `flushes` is of the component. One that takes the flush of one role and snapshots of another needs two components.

**What was checked.** I reproduced the expectations from the Loki and Cortex experiments with `prototype/distributed/*/probe-rpo-replicas.infra`. The 8 rows of the data-loss table in `expected.md` (4 for Loki, 4 for Cortex) are: losing one zone gives 0, losing two zones gives the flush interval, losing the region gives unbounded, and a stop that leaves the disks gives 0. For Loki I tried two more cases. Losing the disks of two machines in different zones gives the flush interval, an expectation derived from a quote in `expected.md` ("you cannot lose two machines"). Two machines in the same zone give 0, an expectation I added after the check. `samples/replicas/ring-rpo.infra` fixes the verdicts. `crates/infracle-core/tests/rpo.rs` compares the loss of random rings, with `acks` and without, with the value from enumerating every combination of replica placement and acknowledgment. It also draws `flushes` for each backup and follows a write to where it may have moved.

## Remaining limits

- The plain `needs: 2` form still gives a strong verdict, with the warning `QuorumUnstated` since P55. A `needs` of all members but one gets none, and is too strong for a ring that needs every replica (`replicas: 3, needs: 3`).
- A ring serves again without the writes it lost. A store that commits on a majority and cannot serve once a majority's disks are gone (etcd, ZooKeeper) is `mode: "consensus"` ([consensus.md](./consensus.md)), not a ring.
- A backup of a ring without `flushes` still gives the strong verdict, a loss of 0 when it is lost, with the warning `FlushUnstated`.
- When a write is acknowledged by fewer replicas than `needs` (Cassandra with write `ONE` and read `QUORUM`) and `acks` is not written, the loss comes out smaller than reality. Nothing in the text shows it, so there is no warning. The reason of `meetsRpo` prints how many copies it counts (`a write is on 2`).
