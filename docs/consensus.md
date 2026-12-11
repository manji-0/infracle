# Consensus stores

<!-- constrained-by ./rto.md#recovery-after-data-is-lost -->
<!-- constrained-by ./rpo.md#computing-the-loss -->

A consensus store (etcd, ZooKeeper, a Raft group) keeps its data on its members and commits a write once a majority has it. It loses its data differently from a ring with `replicas`, which serves again without the writes it lost ([replicas.md](./replicas.md#data-loss)). Once a majority of a consensus store's disks are gone, the members that are left cannot elect a leader, and the way back is a restore from a snapshot. Before P32 a store written as a ring recovered from that loss by repair alone (audit D4).

## Language

A role with `mode: "consensus"` is such a store.

```text
const Etcd: Role = { label: "etcd", mode: "consensus", needs: 2, replication: "sync" }
const Snap: Component = { label: "snapshots", type: "s3", backupInterval: 1h, maxRestore: 2h, backsUp: Etcd }
```

- `needs` is the majority of the members, `members / 2 + 1` rounded down. Any other value is `InvalidClause`: with a larger `needs` the role would call for a restore while a real quorum still held its data.
- `replication` must be `"sync"`, since a committed write is on a majority. `replicas` cannot be written: the role counts its members.
- The up condition is unchanged: the role is up while `needs` of its members are up.

## Data loss and recovery

A member whose data a scenario `destroys` comes back empty. The role's members that kept their data decide the rest.

| Members that kept their data | Loss (`meetsRpo`) | Recovery (`meetsRto`) |
|---|---|---|
| At least `needs` | 0. Every committed write is on one of them | The `needs`-th of those members. A member back empty does not vote: it rejoins as a new member |
| Fewer than `needs` | The smallest `backupInterval` among the backups that were not lost, unbounded without one | Every member is restored from one backup, each once both it and the backup are up ([rto.md](./rto.md#recovery-after-data-is-lost)). The role is back at the `needs`-th of them |

Both checks read one test, `loss::majority_lost`, so the loss and the recovery time describe the same timeline. A corrupted consensus role follows [corruption.md](./corruption.md), like any role: every member waits for a usable backup.

## Evidence

From the etcd v3.5 disaster recovery guide (<https://etcd.io/docs/v3.5/op-guide/recovery/>), checked on 2026-12-11:

- "Once quorum is lost, the cluster cannot reach consensus and therefore cannot continue accepting updates."
- "all members should restore using the same snapshot". The example restores each of the three members from `snapshot.db`, and then "the restored etcd cluster should be available and serving the keyspace from the snapshot".
- A restored member "loses its former identity".
- `--force-new-cluster` can restart a survivor "while keeping existing application data", but "this is strongly discouraged because it will panic if other members from previous cluster are still alive".

## Limits

- Restarting from a surviving member with `--force-new-cluster` is not modelled. With no backup and one surviving member, the loss is unbounded and the role never comes back, though the store could restart from that member. This errs on the strict side.
- The time a member back empty takes to catch up is not counted, as for other roles ([metrics.md](./metrics.md)).
- `survives`, `tolerates`, cut sets and availability read the role as k-of-n over its members, as before: they do not read `destroys`.
