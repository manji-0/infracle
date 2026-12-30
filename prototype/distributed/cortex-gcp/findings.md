# Cortex on GKE: findings

<!-- derived-from ./expected.md -->

Model: `intent.infra`, which extends `generated.infra`. Probes: `probe-*.infra`. Outputs: `out/`. Expectations and doc quotes: `expected.md`. Binary: `target/debug/infracle`, not rebuilt. mockstate.py was used unchanged; `out/mockstate.err` says "115 made-up computed values set to null".

(Written by the main session from the experiment agent's report: the agent could not write this file.)

## Summary

With one invented component per zone for each ring, infracle gets every steady-state scenario verdict right. The natural flat model is optimistic.

Three things cannot be written:
- data held by a quorum ring (RPO);
- a dependency that hurts only after a delay (the compactor, GCS for ingest);
- N-of-M groups in the diagram. The diagram has 56 component nodes and 226 edges and cannot be read.

The figures are assumptions, not from the docs: pods mtbf 720h and mttr 5m, zones 8760h and 2h, the region 87600h and 6h, and estimates of GCS 99.9, LB 99.99 and NAT 99.99. Query's `slo 99.9%: unmet (expected downtime 46.2 min, budget 43.2 min)` rests on the GCS estimate of 99.9.

## Expectation by expectation

| # | Expectation | What infracle produced (`out/verify.txt` unless noted) | Verdict |
|---|---|---|---|
| 1 | Lose zone a: all three services met, degraded | `survives(Ingest, S1LoseZoneA): met [degraded]`; the same for Query and Alerting | ok |
| 2 | Lose ing-a-0 and ing-b-0: all three down | `survives(Ingest\|Query\|Alerting, S2LoseIngA0B0): unmet [down]` | ok, but only with the invented per-zone parts. probe-flat-ring gives `met [degraded]`. **Modelling cost**; the flat model is optimistic (O1) |
| 3 | Lose ing-a-0 and ing-a-1: all met, degraded | `survives(*, S3LoseIngA0A1): met [degraded]` | ok |
| 4 | Lose all memcached: Ingest up, Query degraded, Alerting up | `met [up]` / `met [degraded]` / `met [up]`. `survives(Query, S4LoseMemcached).fullyUp(): unmet [degraded]` | ok. `soft` matches "Caching is optional". The failure mode itself is an assumption |
| 4b | No cache is hard-required | Blast radius: every `Mc*` row reads `down -; degraded Query` | ok |
| 5 | Lose GCS blocks: Query down | `survives(Query, S5LoseGcsBlocks): unmet [down]` | ok |
| 5a | Lose GCS blocks: Ingest met at t=0, down after the ingester disks fill (assumption, hours) | `survives(Ingest, S5LoseGcsBlocks): met [up]` | ok at t=0. The later failure cannot be written: **gap: language** (O3). Written soft (probe-gcs-ingest-soft), it reads `met [degraded]` for any duration |
| 5b | Lose GCS blocks: Alerting met | `survives(Alerting, S5LoseGcsBlocks): met [up]` | ok. Rests on the assumption that rules look back less than `query_store_after` (12h) |
| 5c | GCS is a SPOF of Query, and is drawn | Cut set `{GcsBlocks}`. Diagram: `class RouterNatNat,ForwardingRuleRemoteWrite,GcsBlocks spof`, a red SPOF box inside the red region | ok |
| 6 | Lose Consul: all three down after 1m | `survives(*, S6LoseConsul): unmet [down]`; cut sets `{ConsulA, ConsulB}` and so on | ok in the steady state. The 1m delay cannot be written but does not matter at this scale |
| 7 | Lose the compactor: Query met for under 1h, then down | intent (soft): `survives(Query, S7LoseCompactor): met [degraded]`. probe-compactor-hard: `unmet [down]` | **gap: language** (O3) |
| 7a | Lose the compactor: Ingest met | `survives(Ingest, S7LoseCompactor): met [up]` | ok |
| 7b | Lose the compactor: Alerting met | `survives(Alerting, S7LoseCompactor): met [up]` | ok. Rests on the same assumption about rule look-back (< 12h) |
| 7c | The compactor in zone a is rescheduled when the zone is lost | probe-compactor-hard: `survives(Query, S1LoseZoneA): unmet [down]` and `tolerates(Query, 1).over("zone"): unmet counterexample {ZoneA}`. Left unplaced (`scope: "global"`, probe-compactor-hard-unplaced): `met` | **Modelling cost**: a rescheduled pod has to be left unplaced. There is no way to say "in any live zone" |
| 8 | Lose the region: all down | `unmet [down]` for all three; `tolerates(*, 1): unmet counterexample {AsiaNortheast1}` | ok |
| 9 | Lose one store-gateway per zone: Query down | `survives(Query, S9LoseSgOnePerZone): unmet [down]` | ok with the per-zone parts. The flat role (`needs: 1` over 6) gives `met [degraded]`. **Modelling cost**; the flat model is optimistic |
| 10 | Lose sg-a-0 and sg-b-0: Query degraded | `met [degraded]` | ok |
| 11 | Lose 2 alertmanagers: Alerting down | `survives(Alerting, S11LoseTwoAm): unmet [down]` | ok. The expectation rests on a design proposal, not a behaviour doc |
| 12 | Lose both rulers: Alerting down | `unmet [down]` | ok |
| 13 | Lose the LB: Ingest down, Query up | `unmet [down]` for Ingest; `met [up]` for Query | ok |
| 13b | The P21 entry role appears, and Ingest requires it | Generated: `requires: [RegionBackendServiceDistributor], fulfils: [ForwardingRuleRemoteWriteEntry]`. Ingest: `requires: [RemoteWriteIn, ForwardingRuleRemoteWriteEntry]`. Cut set `{ForwardingRuleRemoteWrite}` | ok |
| 14 | Lose 1 querier and 1 frontend: Query degraded | `met [degraded]` | ok |
| 15 | `tolerates(S, 1).over("zone")` met; `tolerates(S, 2).over("zone")` unmet | met for all three; unmet for all three with `counterexample {ZoneA, ZoneB}` | ok |
| 16 | RPO: no loss when parts only fail; no loss when 1 zone is destroyed | probe-rpo-failover: `meetsRpo(Ingest, FailIngA0B0): met (loss 0s …)` and `DestroyZoneA: met (loss 0s …)` | ok, but only through an invented failover role (O2) |
| 17 | RPO: destroying 2 zones may lose samples acknowledged by only 2 replicas. **Derived** from the quorum quote, not quoted directly | `meetsRpo(Ingest, DestroyZoneAB): met (loss 0s: IngData fails over to IngDataC, replication sync; objective 0s)` | **gap: language**, optimistic if the derivation holds |
| 18 | RPO: destroying the 3 disks that hold one series' replicas loses its unflushed data (up to about 2.5h). Quoted case: "time series may be potentially lost if the failures affect all the ingesters holding the replicas" | `meetsRpo(Ingest, DestroyIngA0B0C0): met (loss 0s: IngData fails over to IngDataB, replication sync; objective 0s)` | **gap: language**, optimistic (O2) |
| 19 | RPO on the model as a user writes it | probe-rpo-intent: `meetsRpo(Ingest, DestroyZoneAB): not decided (NoDataRole)`. This is safe. probe-rpo-quorum: `error[InvalidClause]: role IngQuorum: replication applies to a role with mode failover or a single member` | **gap: language**. Documented: rpo.md says k-of-n replication is not in v1 |
| 19b | RPO with the other legal shape: one single-member role per ingester, `replication: "none"`, GCS as backup | probe-rpo-single: `meetsRpo(Ingest, DestroyIngA0): unmet (loss 150m: DataA0 restores from BlocksAsBackup …)`. Availability also breaks: `survives(Ingest, S1LoseZoneA): unmet [down]` | Pessimistic: the real loss is 0, because the replicas are elsewhere |
| 20 | RPO: destroying the region gives unbounded loss | `meetsRpo(Ingest, DestroyRegion): unmet (loss unbounded …)` | ok |
| 21 | Alerting needs Cloud NAT to reach PagerDuty | `{RouterNatNat}` is a cut set of Alerting; path `SubnetworkNodes -> RouterNatNat -> Internet` | ok. Since P55 `{PagerDuty}` is one too, and as it has no figure the SLO of Alerting is `not decided` ([what requires a flow](../../../docs/network.md#what-requires-a-flow)); `out/` is from before |
| 22 | Import maps the LB, NAT and subnets | generated.infra has the forwarding rule, the backend-service role, NAT and two subnets | ok |
| 23 | Import: a backend service fed by zonal NEGs | The role has no member. `// note: … networkEndpointGroups/cortex-distributor is not an instance group in the state`; the NEGs appear as `// not modeled` | **gap: import**, same family as the known empty MIG/EKS role. Pods given `fulfils` by hand work, and `check` is ok |
| 24 | Import: zones | None generated, because no zonal resource is in the state. Written by hand | **gap: import**, a consequence of the known GKE gap |
| 25 | Import: GKE cluster, node pool, buckets | `// not modeled:` lines | Known (patterns/README.md §2); not re-reported |
| 26 | `drift` catches a hand-tagged bucket that was removed from the state | `error[DriftMissing]: GcsBlocks writes terraform google_storage_bucket.blocks, which the state does not have` | ok. Tagging works around the known gap where an unmapped dependency is invisible to `drift` |
| 27 | Notes name the project of the config | The notes say `projects/patterns-synthetic/…`; the config says `cortex-synthetic` | **Mock artifact**: mockstate.py:31 has `PROJECT = "patterns-synthetic"` |
| 28 | The diagram shows the ring and the quorum | No role and no `needs` is drawn. `IngZoneA` … `SgZoneC` are drawn outside the region (`out/architecture-crop-shards.png`) | **gap: diagram** (O4) |
| 29 | The architecture diagram is readable | 56 component nodes, 3 services, 226 edges. The flat probe has 265 edges, so the fan-out causes the clutter, not the invented parts. Zone b sits in the middle, not left to right | **gap: diagram** |
| 30 | Outage counts are decided | `outages: not decided (RateMissing: ForwardingRuleRemoteWrite, IngZoneA, IngZoneB, IngZoneC)` | **Modelling cost**: the invented parts need `mtbf`/`mttr` as well. Setting `mtbf: 1000000h, mttr: 0s` clears them. Tested in the scratchpad only; no probe file |

## Most important gaps (optimistic first)

### O1. The natural ring model is optimistic for reads and writes, with no warning

A user writes one role over the pods. Losing one pod in each of two zones reads `met`. In reality, the series on those two pods lose quorum (Q2, Z2). For store-gateways, losing one pod per zone reads `met`, but the blocks held by those three pods cannot be read (S1).

No doc describes the per-zone shape that gets this right. design.md:203 lists quorum roles as not yet covered. The invented parts also leak into the outputs: cut set `{IngZoneA, IngZoneB}`, importance line `IngZoneA I(e) 0.09182%`, blast radius `IngZoneA: down -; degraded Alerting, Ingest, Query`, and outage counts.

Reproduction:
```
const IngQuorum: Role = { label: "ingesters", needs: 2 }   // 6 pods fulfil it, 2 per zone
const Ingest: Service = { label: "ingest", requires: [IngQuorum] }
const S2: Scenario = { label: "a-0 and b-0", fails: [IngA0, IngB0] }
survives(Ingest, S2)
```
Output: `survives(Ingest, S2LoseIngA0B0): met [degraded]` (probe-flat-ring). Should be down. The same file gives `survives(Query, S9LoseSgOnePerZone): met [degraded]`, which should also be down.

### O2. RPO of a quorum ring: both legal shapes are wrong, in opposite directions

`replication` is refused on the k-of-n ring (`InvalidClause`). The model as written gives `not decided (NoDataRole)`, which is safe. Each workaround is wrong:

- **Failover over per-zone logical replicas (optimistic):** `destroys` on the pods does not reach the logical replica through `requires`, so no loss is ever reported.
- **One single-member role per ingester with GCS as backup (pessimistic):** destroying one disk reports `loss 150m`, but the real loss is 0. It also turns every pod into a SPOF of Ingest.

Reproduction of the optimistic case:
```
const IngData: Role = { label: "samples", needs: 1, mode: "failover", switchover: 0s, replication: "sync" }
const IngDataA: Component = { label: "zone a", type: "logical", estimate: 100, in: ZoneA,
  fulfils: [primary(IngData)], requires: [IngSetA] }   // B and C alike
const D: Scenario = { label: "one PD per zone", destroys: [IngA0, IngB0, IngC0] }
meetsRpo(Ingest, D)
```
Output: `meetsRpo(Ingest, DestroyIngA0B0C0): met (loss 0s: IngData fails over to IngDataB, replication sync; objective 0s)`. In reality, series whose three replicas sit on a-0, b-0 and c-0 lose their unflushed head, up to about 2h of block range plus upload time (W1, W3, P1).

So `rpo` and `meetsRpo` cannot express "losing replicas within the flush window loses data".

### O3. A dependency that hurts only after a delay cannot be written (compactor, GCS for ingest)

The compactor keeps the bucket index fresh. Queries fail once the index is older than 1h (C3, C4). Both ways of writing this are wrong:

- **Soft (intent.infra):** `survives(Query, S7LoseCompactor): met [degraded]` for any outage length. Optimistic once the compactor is down for more than 1h. The singleton is also not a SPOF in the diagram.
- **Hard:** every 5-minute reschedule counts as Query downtime. probe-compactor-hard-unplaced isolates this: `expected downtime 51.2 min` against `46.2 min` for soft. Pessimistic, because a 5-minute compactor outage costs no query. Query's SLO is already unmet at 46.2, so the compactor does not flip that verdict. Pinned in zone a (probe-compactor-hard), the zone also becomes a false cut set: 61.0 min, and `tolerates(Query, 1).over("zone")` is unmet.

GCS on the ingest path has the same shape: written soft, it reads degraded forever. In reality ingest goes down once the ingester disks fill (assumption: hours). Consul has the same shape with a 1m delay, which does no harm.

### O4. Diagram: N-of-M and quorum are not drawn, and invented parts look external

- Roles are not drawn. "2 of 3 Consul", "2 of 3 zones of ingesters", "1 of 3 zones of store-gateways" and "quorum 2 of 3 alertmanagers" appear only as fans of plain edges.
- The per-zone logical parts (`scope: "global"`) are drawn outside the region, at the far right, as if they were external services (`out/architecture-crop-shards.png`).
- Every pod draws an edge to every member of every role it requires: 226 edges for 56 parts. `out/architecture.png` cannot be read, and neither can the 3920 px render `out/architecture-large.png`. `out/placement.png` is worse.
- Minor: the diagram draws `Ingest --> Prometheus`, an edge from the service to the external sender.
- **What is drawn right:** `GcsBlocks`, `ForwardingRuleRemoteWrite` and `RouterNatNat` are red SPOF boxes inside the red region. This answers probe 5: object storage is a SPOF, and it is drawn. The network view (`out/network.png`) is clean.

### Other probes

- **Caches (probe 1):** `soft(...)` plus `degradedBelow` matches the documented "optional" status, and `.fullyUp()` flags the loss. Nothing is hard-required. No gap.
- **KV store (probe 3):** Consul as a 2-of-3 role is right in the steady state. Losing it takes all three services down. This matches U1 + U2, which is an inference from two quotes, not a direct quote.
- **Singletons (probe 4):** see O3 and row 7c.
- **Known, not re-reported:** GKE cluster and node pools, GCS buckets and Memorystore are not generated (patterns/README.md §2). NEG-backed backend services are a new case of the "empty role" family.

## Design choices and doc results

- **One compactor:** it is stateless, and a rescheduled pod is back well within the 1h `max_stale_period`.
- **Memcached as pods:** the Cortex docs ask for a StatefulSet and a headless service, "not behind any kind of load balancer". Pods also put the cache shards in zones.
- **A second GCS bucket for rules and alertmanager configs:** the docs say a separate bucket "should be created".
- **Bucket index:** enabled by default (config reference, `default = true`). The querier page's heading "Bucket index disabled (default)" is stale.
- **Assumptions:** no Cortex doc states what a memcached outage does, so "slower, not down" is an assumption. Alertmanager quorum comes from the accepted design proposal.
- **Delays and derivations:** Consul loss is inferred from two quotes: UNHEALTHY means a failed KV heartbeat, and ingesters are skipped after the 1m `heartbeat_timeout`. Compactor loss fails queries after `max_stale_period` (1h), which is quoted.
