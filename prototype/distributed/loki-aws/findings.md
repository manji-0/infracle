# Loki 3.x on EKS: findings

<!-- derived-from ./expected.md -->

Model: `intent.infra` (extends `generated.infra`). Probes: `probe-*.infra`. Outputs: `out/`. Binary: `target/debug/infracle` at 5d97e21. Expectations and doc quotes: `expected.md`. "assumption" marks claims with no Loki doc text.

(Written by the main session from the experiment agent's report: the agent could not write this file.)

## Verdicts against expectations

| # | Expectation | What infracle produced | Verdict |
|---|---|---|---|
| 1 | Lose zone 1a: all survive, degraded | `survives(Ingest, LoseZoneA): met [degraded]`, same for Query and Rules | ok. Ingest `degraded` comes from `degradedBelow: 3` I put on the ring role |
| 2 | Lose 2 ingesters in different zones: all down (read side: assumption) | `survives(Ingest, LoseIngA1C1): unmet [down]`, Query and Rules `unmet [down]` | ok with per-zone roles + logical replicas: modeling cost. Flat role `needs: 2`: `met [up]` (probe-ring-flat), optimistic |
| 3 | Lose 2 ingesters in the same zone: expected `up` | `met [degraded]` for all three | ok. `degraded` is from the `degradedBelow: 3` I added; without it, `up` |
| 4 | Lose all memcached: Ingest up, Query/Rules degraded (assumption: not documented) | `Ingest: met [up]`, `Query: met [degraded]`, `Rules: met [degraded]`; `survives(Query, LoseMemcached).fullyUp(): unmet [degraded]` | ok |
| 4b | Index cache unused with TSDB: no effect | blast radius `McIndexC: down -; degraded -` | ok; no warning that role `IndexCache` is required by nothing |
| 5 | Lose S3: Ingest up for a short outage (assumption), Query/Rules down | `Ingest: met [up]`, `Query: unmet [down]`, `Rules: unmet [down]` | ok for the instant; Ingest `up` has no time limit: gap: language |
| 5b | S3 is a single point of failure for Query and Rules, and is drawn | cut set `{Bucket}` for Query, Rules, Housekeeping; red `SPOF` inside the region box | ok |
| 5c | S3 as a regional service with an SLA | `S3Standard` preset carries `sla = 99.9`, but `verify --basis sla` is `not decided` for every service (pods, zones, ALB have no `sla`). I had to restate S3 as `estimate: 99.99` on the estimate basis | modeling cost: one basis can't mix a vendor SLA with estimates |
| 6 | Lose the KV store: n/a with memberlist; Consul lost = all down (assumption) | main model: nothing to fail. probe-consul (3 pods, needs 2): `LoseKv` unmet for Ingest, Query, Rules. probe-memberlist: only by making ring members fulfil a `Gossip` role | ok; memberlist has no part of its own (that is correct) |
| 7 | Lose the compactor: request services up; effects later | `Ingest/Query/Rules: met [up]`, `survives(Housekeeping, LoseCompactor): unmet [down]` | ok only via an invented 4th service. As `soft` (probe-compactor-soft): `survives(Query, LoseCompactor): met [degraded]` at once. gap: language (no time) |
| 8 | Lose the region: all down | `survives(Ingest, LoseRegion): unmet [down]`; `{ApNortheast1}` in every cut list | ok |
| 9 | Lose both index gateways: Query, Rules down (assumption) | `unmet [down]` both | ok |
| 10 | Lose Alertmanager: Rules down | final model `unmet [down]`. Flow-only first version: `met [up]` + `warning[VacuousScenario]` | ok after the warning (known flow-endpoint family) |
| 11 | Lose zones 1a+1c: all down | `survives(Ingest, LoseZonesAC): unmet [down]` | ok |
| 12 | Lose one ruler: Rules up | `met [up]` | ok |
| 13 | Lose both schedulers: Query down, Rules up | `Query: unmet [down]`, `Rules: met [up]` | ok |
| 14 | Lose all distributors: Ingest down, Query up | `Ingest: unmet [down]`, `Query: met [up]` | ok with services requiring their hops directly (no invented parts). Gateway chain (probe-gateway-requires): `survives(Query, LoseDistributors): unmet [down]`, pessimistic. Label: gap: diagram + modeling cost; a per-route form was not tried |
| 15 | `tolerates(_, 1).over("zone")` met for all | met for Ingest, Query, Rules | ok |
| 16 | Any 2 ingester pods can break Ingest | `tolerates(Ingest, 2): unmet counterexample {ApNortheast1}` | gap: language (minor): `.over` takes only domain levels, so I can't count pods alone. The cut list does show `{IngA1, IngC1}` |
| 17 | RPO `0s`: destroy 1 zone = 0; destroy 2 zones = up to the flush window (`max_chunk_age` 2h, assumption on the bound); region = unbounded | `replication` on the ring: `error[InvalidClause]: role `Ring`: `replication` applies to a role with mode failover or a single member`. One failover role over 3 replicas, sync: `DestroyAC: met (loss 0s ...)`. Async `maxLag: 2h`: `DestroyA: unmet (loss 2h)`, `DestroyCD: met (loss 0s: Unflushed keeps its primary)`. Pairwise failover roles + S3 `backsUp` (probe-rpo-pairs): `DestroyA: met (loss 0s)`, `DestroyAC: unmet (loss 2h: PairAC restores from Bucket ...)`, `DestroyCD: unmet (loss 2h)`, `DestroyRegion: unmet (loss unbounded)`, but `DestroyPvA1C1: met (loss 0s)` | modeling cost (3 pair roles; S3 standing in as the flush "backup"); residual optimistic for pod-level PV loss |
| 18 | Availability with figures (illustrative) | Ingest 99.96794 %, Query 99.95734 %, Rules 99.86759 % (SLO 99.9 unmet: 57.2 min vs 43.2 min, driven by external Alertmanager 99.9) | ok |
| 19 | Import: network, ALB, entry role | `LbGateway` with `requires: [LbTargetGroupGateway]` and `LbGatewayEntry` generated; EKS, node groups, S3 `// not modeled`; `drift`: ok | ok; S3/EKS not generated is the known gap (patterns/README.md section 2) |
| 20 | Diagrams | architecture: 120 edges, unreadable; placement: unreadable (known); network: readable, correct | gap: diagram |

## Most important gaps

Optimistic verdicts first.

### 1. The natural ring model is optimistic and nothing warns

```text
const Ring: Role = { label: "ingesters", needs: 2 }   // 6 pods, 2 per zone, each fulfils: [Ring]
```

probe-ring-flat.infra: `survives(Ingest, LoseIngA1C1): met [up]` (Query and Rules also `met [up]`). Expected down. The Loki docs say "If less than two writes succeed, the distributor returns an error", and with zone awareness "an incoming log line will be replicated to one ingester in each zone", so streams on both ingesters lose quorum. `needs: 5` (probe-ring-needs5.infra) is pessimistic: `survives(Ingest, LoseZoneA): unmet [down]`, while the docs say "lose an entire zone at once without impacting writes". Only the per-zone form (intent.infra) is right. It costs 3 per-zone roles, 3 invented `logical` components and 1 more role. Missing: a role for "replication factor R over zones, quorum Q".

### 2. Quorum data loss: expressible only with invented roles; pod-level PV loss stays optimistic

`replication` is refused on a k-of-n role (by design, docs/rpo.md: k-of-n replication (quorum writes) is not in v1). The first workaround, one failover role over the 3 replicas, is wrong both ways (probe-rpo-failover, probe-rpo-async). This form works (probe-rpo-pairs.infra): one sync failover role per zone pair, each required hard, with the replicas placed `in` their zones and S3 `backsUp` the pairs with `backupInterval: 2h`. Requiring all 3 pairs hard is the same condition as the ring.

Destroying the PVs of two pods in different zones still reads `met`:

```text
const DestroyPvA1C1: Scenario = { label: "destroy PVs of a-0 and c-0", destroys: [IngA1, IngC1] }
meetsRpo(Ingest, DestroyPvA1C1)   // -> met (loss 0s: PairAC fails over to ReplicaC, replication sync)
```

Expected unmet ("we can tolerate the loss of one ingester but not two, as this would result in data loss"). `destroys` of a pod does not reach the logical replica that requires it.

### 3. Time-delayed effects have no form (optimistic for long outages)

- **S3 down while ingesters buffer:** `survives(Ingest, LoseS3): met [up]` holds for any length of outage. That Ingest survives a short outage is itself an assumption.
- **The compactor:** retention stops and index files pile up. Making it `soft` (probe-compactor-soft) gives `survives(Query, LoseCompactor): met [degraded]` at once, which is also wrong. The docs say "If the Compactor falls behind ... it runs the corresponding operation as soon as possible" and "If the Compactor restarts, it continues from where it left off".
- **The workaround used:** a separate `Housekeeping` service. It makes zone 1a a red `SPOF` box, because that zone holds the singleton.

### 4. A shared proxy cannot route per path (pessimistic, or the diagram breaks)

nginx sends push to distributors and queries to the query-frontend, but a component has one `requires` list.

- **Chain form** (probe-gateway-requires: gateway `requires: [Distributors, Frontend]`): `survives(Query, LoseDistributors): unmet [down]`, which is wrong. It also makes Ingest depend on the query path.
- **Direct form** (intent.infra): the verdicts are right, but the diagram draws the gateway pods as dead ends behind the ALB, with the services jumping straight to distributors and query-frontends.
- **Per-route logical components:** not tried.

### 5. Diagrams

- **Too many edges.** Roles fold into member-to-member edges: 120 edges in total (out/architecture.mmd), and the PNG is unreadable. About 60 of them are the querier and scheduler fan-out: 6 queriers × (3 replicas + 2 index gateways + 3 chunk caches), plus 2 schedulers × 6 queriers. Drawing a role as one node, or one edge per role, would fix it.
- **Invented parts look like real ones.** `ReplicaA/C/D` (`scope: "global"`) sit outside the region box, and every distributor, querier and ruler draws 3 edges to them. Placed `in` their zones (probe-rpo-failover), they sit in the zone boxes but still don't show the quorum.
- **`needs` is not drawn.** Nothing tells the 2-of-3 ring apart from the stateless roles that need any 1.
- **The zone 1a mark is misleading.** The comment line says `ApNortheast1a (Housekeeping)`, but the box shows only `SPOF`, so it reads as "zone 1a is a Loki SPOF".
- **The other two views.** The network view is readable and correct (ruler → NAT → IGW → Alertmanager). The placement view is too wide to read (known).

### 6. Smaller points

- **A flow's endpoint is not part of the flow (known family).** Rules requiring only flows to Alertmanager gives `survives(Rules, LoseAlertmanager): met [up]`, with `warning[VacuousScenario]`. The endpoint is also silently left out of the numbers: Rules `basic events` has no Alertmanager, there is no `{Alertmanager}` cut set, and availability is 99.96756 % instead of 99.86759 % (out/probe-alertmanager-flow-only.verify.txt). Fixed by adding a role `AlertDelivery`. Since P55 [what requires a flow requires its end](../../../docs/network.md#what-requires-a-flow), so the first version is `unmet [down]` too. `out/` keeps what the tool said at the time.
- **The invented replicas clutter the cut sets.** 21 of the 58 Ingest cut sets contain `ReplicaX`, and they also appear in `basic events` and the blast radius. They can't fail on their own (`estimate: 100`), so these sets only repeat sets like `{IngA1, IngC1}`.
- **A role that nothing requires gets no warning.** `IndexCache` has members but nothing depends on it, and `check` says `ok`.
- **The cache behavior is an assumption.** The Loki docs don't say what a memcached outage does. `soft` plus `degradedBelow: <member count>` expresses "slower, never fails".
- **The Loki docs disagree with themselves.** When an ingester crashes, the 3.7 docs say unflushed data "will be lost" in one place and "could be lost" in another. `main` says it "is recovered by replaying the WAL". The model counts `fails` as no loss (the WAL survives) and only `destroys` as loss.
