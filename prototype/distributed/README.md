# Distributed observability experiments (Loki, Cortex)

<!-- derived-from ./loki-aws/findings.md -->
<!-- derived-from ./cortex-gcp/findings.md -->

These experiments model setups with a cache tier and a distributed storage tier in infracle. They check how far the verdicts and diagrams can be trusted. infracle was not fixed during the experiments. They ran on the P21 (5d97e21) binary on 2026-12-08.

| Setup | Directory | Platform |
|---|---|---|
| Grafana Loki 3.x (microservices, TSDB, S3) | [loki-aws](./loki-aws/) | EKS, ap-northeast-1, 3 zones |
| Cortex 1.x (block storage, GCS) | [cortex-gcp](./cortex-gcp/) | GKE, asia-northeast1, 3 zones |

For both, I wrote the expectations (`expected.md`) with quotes from the official docs before running any check. I then compared the hand-written model (`intent.infra`) with `probe-*.infra` files written in other ways. The Terraform generator does not map EKS, GKE, S3, GCS, or memcached, so it generates only the network and load balancers. I wrote the pods by hand.

## Conventions

- If some streams or series cannot be written (or read), the service counts as down.
- A pod is a `Component` placed in a zone. A zone-aware StatefulSet gets one per zone.
- Write, read, and alerting are separate services.

## Cross-cutting results

Both setups showed the same gaps in the same shape. Gaps that give a stronger verdict than reality come first.

| Gap | Direction of the verdict | Loki | Cortex |
|---|---|---|---|
| **A replication ring (replication factor 3, quorum 2, zone-aware) written naively as one role gives `met` after losing two nodes in different zones.** No warning appears. Writing it correctly takes one role per zone plus logical components that stand for the zone replicas | optimistic | 1 | O1 (same for store-gateway) |
| **RPO for data before flush cannot be written.** `replication` cannot go on a k-of-n role ([rpo.md](../../docs/rpo.md)). The workaround gives `met (loss 0s)` when a pod disk is lost (`destroys` does not reach the logical components), or is pessimistic instead | optimistic / pessimistic | 2 | O2 |
| **A dependency that takes effect after a delay cannot be written.** Examples: the compactor, and writes when object storage is down. With `soft`, the service stays `degraded` forever. With hard, a restart of a few minutes counts as an outage | optimistic / pessimistic | 3 | O3 |
| **The architecture view is unreadable.** It expands a role into lines between its members, giving 120 lines (Loki) and 226 lines (Cortex). `needs` (M of N) is not drawn. Logical components are drawn outside the region | diagram | 5 | O4 |
| One proxy that routes by path (the nginx gateway) makes `requires` a single sequence, so the verdict turns pessimistic or the diagram breaks | pessimistic | 4 | none |
| The placement of a rescheduled pod ("any live zone") cannot be written | pessimistic | none | 7c |
| One base cannot mix a vendor SLA with an estimate | not decided | 5c | none |

What came out right:

- Verdicts for losing one zone, a region, or two zones. Degraded states written with `soft` and `degradedBelow` for caches. The Consul quorum (2 of 3).
- Object storage appears as a single point of failure in both the cut sets and the diagram.
- The P21 entry role was generated for the Cortex GCP load balancer, and services could depend on it.

## Fixed

- **Replication ring (P22, [replicas.md](../../docs/replicas.md)):** the role fields `replicas` and `spreadOver` now express "replication factor 3, quorum 2, zone-aware" in one role. `loki-aws/probe-ring-replicas.infra` and `cortex-gcp/probe-ring-replicas.infra` rewrite the hand-written 3-stage form (`intent.infra`). Apart from the rows where logical components appear, verdicts, cut sets, and availability match `intent.infra`. The comparison method is at the top of [same_ring.py](./same_ring.py). For Cortex, also exclude one warning line about the now-unused `ZoneShard`. The naive `needs: 2` form still gives a strong verdict without a warning.

- **Data loss before flush (P23, [data loss in replicas.md](../../docs/replicas.md#data-loss)):** a `replicas` role can now take `replication: "sync"`. The losses in `loki-aws/probe-rpo-replicas.infra` (6 cases) and `cortex-gcp/probe-rpo-replicas.infra` (4 cases) match the 8 rows of the data-loss table in `expected.md`. The 2 cases added for Loki also match expectations: losing the disks of 2 nodes in different zones gives the flush interval (2h), and 2 nodes in the same zone give 0.

- **Delayed dependency (P24, [delayed.md](../../docs/delayed.md)):** `requires` can now take `soft(X, 1h)`. When `X` goes down, the service is degraded. When it stays down longer than 1h, counted from `maxRepair`, the service goes down. `cortex-gcp/probe-delay*.infra` reproduced D1 to D9 in `expected.md`, and `loki-aws/probe-delay*.infra` reproduced L1 to L4. The compactor (`maxRepair: 10m`) only degrades Query. It is not in the cut set, and the expected downtime of Query is 46.2 minutes, the same as with `soft`. The grace on GCS and S3, which have no `maxRepair`, gives the same verdict and availability as hard. To ask about a short outage, use the variants that override `maxRepair` (`probe-delay-gcs30m.infra`, `probe-delay-s3-30m.infra`). I placed the compactor with `scope: "global"`. Placed in a zone, a zone loss counts as a long outage (the gap in row 7c). In Cortex, `survives(Alerting, S5LoseGcsBlocks)` changed from `met [up]` in the intent to `unmet [down]`. The grace on the ingester pod stops the read side that the ruler uses, not just writes. This has the same shape as the gap where one component has only one `requires` sequence (Loki gap 4).

- **Architecture view (P25, [diagram.md](../../docs/diagram.md#questions)):** each view now answers one question. The architecture view folds a role that is not a failover into one node labeled `2 of 3 replicas, one per zone` and does not draw the members. Lines drop from 120 to 28 for Loki (from 147 to 25 for `probe-ring-replicas.infra`) and from 226 to 42 for Cortex (from 265 to 26 for the same file). Zone boxes that held only members are not drawn. The placement view draws no dependency lines or role nodes. It writes `fulfils IngQuorum` in the component box and stacks each zone's contents in groups of 6. Cortex placement-view lines dropped from 146 to 0 (not counting the undrawn lines used for stacking). In the 3-stage form of `intent.infra`, the logical components (such as `IngZoneA`) are placed nowhere, so the node that folds them, `IngQuorum`, is still drawn outside the region. Written with `replicas`, there are no logical components. I did not fix the `Ingest --> Prometheus` line or the layout that puts zone b in the middle.

## Verified

I reproduced the main findings in the main session.

- `loki-aws/probe-ring-flat.infra`: `survives(Ingest, LoseIngA1C1): met [up]`
- `loki-aws/probe-rpo-pairs.infra`: `meetsRpo(Ingest, DestroyPvA1C1): met (loss 0s ...)`
- `cortex-gcp/probe-flat-ring.infra`: `survives(Ingest, S2LoseIngA0B0): met [degraded]`, `survives(Query, S9LoseSgOnePerZone): met [degraded]`
- `cortex-gcp/probe-rpo-failover.infra`: `meetsRpo(Ingest, DestroyZoneAB): met (loss 0s ...)`

The runtime blocked both workers from writing `findings.md`, so the main session copied the reported full text.
