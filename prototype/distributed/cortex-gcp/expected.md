# Cortex 1.x (blocks storage) on GKE, asia-northeast1: expected behaviour

Written before any infracle run. Every behaviour claim quotes the Cortex docs
(cortexmetrics.io/docs, same text as `docs/` in github.com/cortexproject/cortex, master,
fetched 2026-12-08). A claim without a quote is labelled **assumption**.

## Conventions

- **Partial failure counts as down.** If some series cannot be written (or read), that
  service is down for that scenario.
- Pods are `Component` (`type: "container"`) in their zone. Zone-aware stateful sets run one
  StatefulSet per zone. Stateless deployments are N-of-M roles over pods spread over zones.
- Levels: `up` (nothing lost), `degraded` (works, redundancy or a soft dependency lost),
  `down`.

## Pinned design

| Part | Count and placement | Settings |
|---|---|---|
| GCP regional external Application LB (forwarding rule, region backend service with zonal NEGs) | 1, regional | forwards remote-write to distributors |
| distributor | 3 pods, one per zone | stateless |
| ingester | 6 pods, 2 per zone, one StatefulSet per zone, one PD each | `replication_factor: 3`, `-distributor.zone-awareness-enabled=true`, `shard_by_all_labels: false` (default), `extend_writes: true` (default) |
| query-frontend | 2 pods (zones a, b) | results cache in memcached |
| querier | 6 pods, 2 per zone | `query_store_after: 12h`, `query_ingesters_within: 12h5m` |
| store-gateway | 6 pods, 2 per zone, one StatefulSet per zone | `sharding_enabled`, `sharding-ring.replication-factor: 3`, zone-aware |
| compactor | **1 pod** (zone a) | `sharding_enabled: false` (default) |
| ruler | 2 pods (zones a, b) | sharded via the ruler ring; evaluates in-process (default) |
| alertmanager | 3 pods, one per zone | `sharding_enabled: true`, `replication_factor: 3` (default), zone-aware |
| memcached | 4 clusters (index, chunks, metadata, results) × 3 pods, one per zone | **as pods** (StatefulSet + headless service) |
| Consul (ring KV) | 3 pods, one per zone | raft, quorum 2 |
| GCS bucket `cortex-blocks` | regional, asia-northeast1 | blocks storage |
| GCS bucket `cortex-rules` | regional, asia-northeast1 | ruler rules and alertmanager configs. **Extends the pinned design**: the docs say to use a separate bucket (quote R2 below) |

**Why one compactor.** The compactor is stateless (C1) and needed only to keep the bucket
index fresh within `max_stale_period` (1h by default, C4). A rescheduled pod is back in
minutes, well within 1h. Sharding over 2 would only help if a compactor stayed down longer
than 1h. One compactor also tests probe (4): a singleton whose loss hurts only after a delay.

**Why memcached as pods, not Memorystore.** The docs ask for a StatefulSet and a headless
service, with servers "not behind any kind of load balancer" (K3). Pods also sit in zones, so a
zone loss removes one shard of each cache, which is what we want to probe. Memorystore would
not be generated either (known gap, patterns/README.md §2).

**Bucket index.** It is enabled by default: `[enabled: <boolean> | default = true]` under
`-blocks-storage.bucket-store.bucket-index.enabled` (config-file-reference). The querier page's
heading "Bucket index disabled (default)" is stale; the config reference wins.

## Paths

- **Ingest (remote write):** Prometheus (Internet) → LB forwarding rule → backend service →
  distributor (1 of 3) → ingesters: write quorum 2 of the 3 replicas, one replica per zone.
  Distributors read the ingester ring from Consul.
- **Query (PromQL over recent and old data):** client → query-frontend (1 of 2; results
  cache, soft) → querier (1 of 6) → (a) all ingesters for the last 12h5m (read quorum,
  zone-aware), (b) store-gateways for data older than 12h (1 live replica per block, any
  zone) → GCS `cortex-blocks` (index, chunks, metadata caches, soft). Rings in Consul.
  Bucket index kept fresh by the compactor (time-delayed dependency).
- **Alerting:** ruler (1 of 2; rules from `cortex-rules`) evaluates in-process against
  ingesters (and store-gateways for rules older than 12h) → alertmanager (sharded RF3) →
  receiver (PagerDuty, Internet) through Cloud NAT. Rings in Consul.
- The client side of Query (Grafana) is out of scope: no LB is pinned for it.

## N-of-M and quorum

| Group | Rule | Source |
|---|---|---|
| ingesters (write) | each series goes to 3 ingesters, one per zone; write succeeds with 2 acks | Q1, Q2, Z1 |
| ingesters (read) | reads survive while at most `floor(3/2) = 1` zone has failing instances | Z2 |
| ⇒ ingesters | up iff at least 2 zones have **both** ingesters healthy (partial = down) | derived |
| store-gateways | a block needs **one** live replica; the querier retries others | S1, S2 |
| ⇒ store-gateways | up iff at least 1 zone has both store-gateways healthy (partial = down) | derived |
| alertmanager | RF 3 over 3 pods; writes of alerts go to a quorum (proposal) | A1, A3 (proposal) |
| Consul | 3 servers, quorum 2, tolerates 1 | K1 |
| distributor, querier, query-frontend, ruler | stateless or semi-stateful, 1 of N serves | Q3, R1 |

## Single points of failure (expected)

- **Region** asia-northeast1 (everything is in it).
- **LB forwarding rule** for Ingest (one regional managed LB; it has an SLA, it is not
  redundant inside our design).
- **GCS `cortex-blocks`** for Query (old data). Not for Ingest at t=0 (P1).
- **Compactor** for Query, but only after `max_stale_period` (1h). Not a SPOF at t=0.
- Consul as a group is not a SPOF (2 of 3), but losing the Consul quorum takes every service
  down after the 1m heartbeat timeout.

## Expected verdicts

Columns: Ingest | Query | Alerting. Where a time delay matters, both the value at t=0 and after
the delay are given; the verdict to compare with infracle is the **steady state** (after).

| # | Scenario | Ingest | Query | Alerting | Quotes |
|---|---|---|---|---|---|
| 1 | lose zone a (`fails`) | degraded (met) | degraded (met) | degraded (met) | Z2, Q2, S1, K1. Compactor (zone a) is rescheduled to b/c within minutes < 1h (C1, C4; reschedule time is an **assumption**) |
| 2 | lose ing-a-0 and ing-b-0 (different zones) | **down** | **down** | **down** | Q1/Q2: series on both lose quorum. Z2: 2 zones failing > floor(3/2). Ruler reads ingesters (RQ1) |
| 3 | lose ing-a-0 and ing-a-1 (same zone) | degraded (met) | degraded (met) | degraded (met) | Z1, Z2: only one zone failing |
| 4 | lose all memcached (12 pods) | up (met) | degraded (met) | up/degraded (met) | K2 "Caching is optional". Outage = slower + more GCS calls is an **assumption** (no doc states the failure mode) |
| 5 | lose GCS `cortex-blocks` (regional service) | met at t=0 (uploads retried, P1); down after ingester disk fills (**assumption**, hours) | **down** (old data unreadable; S3 chunks fetched from storage) | met (**assumption**: rules < 12h hit only ingesters, Q5) | P1, Q5, S3 |
| 6 | lose Consul (3 pods) | met for < 1m, then **down** | **down** after 1m | **down** after 1m | U1, U2 (inferred from two quotes) |
| 7 | lose the compactor | met | met for < 1h, then **down** | met for rules < 12h (**assumption**), down for rules reading the store | C2, C3, C4 |
| 8 | lose the region | **down** | **down** | **down** | everything is in it |
| 9 | lose sg-a-0, sg-b-0, sg-c-0 (one per zone) | up | **down** (some blocks have no live replica) | met (rules < 12h) | S1, S2 |
| 10 | lose sg-a-0 and sg-b-0 | up | degraded (met) | met | S1, S2 |
| 11 | lose 2 alertmanagers | up | up | **down** (proposal: quorum write) — **labelled proposal** | A3 |
| 12 | lose both rulers | up | up | **down** ("gaps") | R1 |
| 13 | lose the LB forwarding rule | **down** | up | up | design |
| 14 | lose 1 querier pod / 1 frontend pod | up | degraded (met) | up | Q3 |

`tolerates(S, 1).over("zone")`: met for all three services. `tolerates(S, 2).over("zone")`:
unmet for all three.

## Data loss (RPO) expectations

Ingest `rpo: 0s` (an acknowledged sample must not be lost).

| Scenario | Expected loss | Why |
|---|---|---|
| `fails` any ingesters or zones | 0 | WAL on PD survives; replay on restart (W1, W2) |
| `destroys` zone a (PDs lost) | 0 | every acknowledged sample has ≥ 2 replicas, one per zone; at most one zone lost |
| `destroys` zones a and b | **samples acknowledged by only 2 replicas may be lost**, up to the unflushed window (≈ 2h block range + upload time; production tips assume up to 30 min) | Q2 guarantees only 2 copies ("at least one half plus one"); W3 (2h blocks). The doc sentence on "all the ingesters holding the replicas" (W1) does not state this case directly; this row is derived from the quorum quote |
| `destroys` region (incl. GCS) | unbounded | blocks and heads both gone |

## Quotes

URLs: architecture <https://cortexmetrics.io/docs/architecture/>; zone-aware
<https://cortexmetrics.io/docs/guides/zone-aware-replication/>; store-gateway
<https://cortexmetrics.io/docs/blocks-storage/store-gateway/>; querier
<https://cortexmetrics.io/docs/blocks-storage/querier/>; compactor
<https://cortexmetrics.io/docs/blocks-storage/compactor/>; bucket index
<https://cortexmetrics.io/docs/blocks-storage/bucket-index/>; blocks storage
<https://cortexmetrics.io/docs/blocks-storage/>; production tips
<https://cortexmetrics.io/docs/blocks-storage/production-tips/>; config reference
<https://cortexmetrics.io/docs/configuration/configuration-file/>; alertmanager proposal
<https://cortexmetrics.io/docs/proposals/scalable-alertmanager/>; ruler via frontend
<https://cortexmetrics.io/docs/guides/rule-evalutions-via-query-frontend/>; Consul
<https://developer.hashicorp.com/consul/docs/architecture/consensus>.

- **Q1** (architecture): "Each incoming series is hashed in the distributor and then pushed to the ingester owning the token's range for the series hash number plus N-1 subsequent ingesters in the ring, where N is the replication factor."
- **Q2** (architecture): "the distributor will wait for a positive response of at least one half plus one of the ingesters to send the sample to before successfully responding to the Prometheus write request."
- **Q3** (architecture): "Queriers are **stateless** and can be scaled up and down as needed." / "you can set up a stateless load balancer in front of it" (distributors).
- **Q4** (querier): "If the query time range covers a period within `-limits.query-ingesters-within` duration, the querier also sends the request to all ingesters, in order to fetch samples that have not been uploaded to the long-term storage yet."
- **Q5** (config reference, `query_store_after`): "Minimum age of data before querying the long-term storage. Queries for data younger than this will only query ingesters."
- **Z1** (zone-aware): "When zone-aware replication is **enabled**, replicas for the given data are guaranteed to span across different availability zones. This requires the Cortex cluster to run at least in a number of zones equal to the configured replication factor."
- **Z2** (zone-aware): "Reads from a zone-aware replication enabled Cortex Cluster can withstand zone failures as long as there are no more than `floor(replication factor / 2)` zones with failing instances."
- **Z3** (zone-aware): "In the event of a large outage impacting ingesters in more than 1 zone, when `-distributor.shard-by-all-labels=true`, all queries will fail, while when disabled, some queries may still succeed if the ingesters holding the required metric are not impacted by the outage." (partial = down, so "some queries succeed" is down.)
- **S1** (store-gateway): "If a querier tries to query a block which has not been loaded by a store-gateway, the querier will either retry on a different store-gateway (if blocks replication is enabled) or fail the query." / "The blocks replication is used to protect from query failures caused by some blocks not loaded by any store-gateway instance at a given time like, for example, in the event of a store-gateway failure".
- **S2** (store-gateway): "When zone-aware replication is enabled and the blocks replication factor is > 1, each block is guaranteed to be replicated across store-gateway instances running in different availability zones."
- **S3** (store-gateway, chunks cache): "Store-gateway can also use a cache for storing chunks fetched from the storage."
- **S4** (querier): "if the consistency check fails after all retries, the query execution fails as well (correctness is always guaranteed)."
- **K2** (store-gateway and querier, Caching): "Caching is optional, but **highly recommended** in a production environment." Production tips: "The store-gateway heavily relies on caching both to speed up the queries and to reduce the number of API calls to the storage bucket." **No doc states what an unreachable memcached does.** "Slower, not down" is an assumption.
- **K3** (store-gateway): "you should make sure memcached servers are **not** behind any kind of load balancer" … "Deploy your Memcached cluster using a StatefulSet".
- **K4** (architecture, results cache): "The query frontend supports caching query results and reuses them on subsequent queries." (Its outage failure mode is also an assumption.)
- **W1** (architecture): "If an ingester process crashes or exits abruptly, all the in-memory series that have not yet been flushed to the long-term storage will be lost." … "in the event of multiple ingester failures, time series may be potentially lost if the failures affect all the ingesters holding the replicas of a specific time series."
- **W2** (architecture): "The write-ahead log (WAL) is used to write to a persistent disk all incoming series samples until they're flushed to the long-term storage. In the event of an ingester failure, a subsequent process restart will replay the WAL and recover the in-memory series samples."
- **W3** (blocks storage): "The in-memory samples are periodically flushed to disk - and the WAL truncated - when a new TSDB block is created, which by default occurs every 2 hours. Each newly created block is then uploaded to the long-term storage".
- **P1** (production tips): ingesters keep blocks on disk "to allow time to recover if something goes wrong uploading to the long-term store"; "An ingester takes up to 30 minutes to upload a block to the storage" (an example assumption in that doc).
- **U1** (architecture, ring states): "**`UNHEALTHY`** The ingester has failed to heartbeat to the ring's KV Store. While in this state, distributors skip the ingester while building the replication set for incoming series and the ingester does not receive write or read requests."
- **U2** (config reference): "The heartbeat timeout after which ingesters are skipped for reads/writes. 0 = never (timeout disabled)." `[heartbeat_timeout: <duration> | default = 1m]`. **Inference** from U1 + U2: with Consul down, no heartbeat lands, so after 1m every ingester is skipped. The docs do not state the Consul-outage case directly.
- **K1** (Consul): table row "| 3 | 2 | 1 |" (servers, quorum size, fault tolerance); "If a quorum of nodes is unavailable, the Consul cluster becomes _unavailable_ because no new logs can be committed."
- **C1** (compactor): "The compactor is stateless."
- **C2** (blocks storage): "It also keeps the bucket index updated and, for this reason, it's a required component."
- **C3** (bucket index): "at query time the querier and ruler check how old a bucket index is (based on its `updated_at`) and fail a query if its age is older than `-blocks-storage.bucket-store.bucket-index.max-stale-period`."
- **C4** (config reference): "The maximum allowed age of a bucket index (last updated) before queries start failing because the bucket index is too old." `[max_stale_period: <duration> | default = 1h]`; `cleanup_interval` default 15m.
- **R1** (architecture): "Ruler is **semi-stateful** and can be scaled horizontally." … "However, there would be gaps in the series generated by the recording rules."
- **R2** (blocks storage): "a separate bucket should be created to store alertmanager configurations and rules: using the same bucket between ruler/alertmanager and blocks will cause issue with the compactor."
- **RQ1** (ruler via frontend): "By default, the Ruler queries both Ingesters and Store Gateway depending on the Rule time range for evaluating rules".
- **A1** (config reference): "The replication factor to use when sharding the alertmanager." `[replication_factor: <int> | default = 3]`; "True to enable zone-awareness and replicate alerts across different availability zones."
- **A2** (architecture): "The Alertmanager persists information about silences and active alerts to its disk. If all of the alertmanager nodes failed simultaneously there would be a loss of data."
- **A3** (proposal, Status: Accepted, not a behaviour doc): "The AM distributor uses the ring to write alerts to a quorum of AM managers" and the requirement "A single Cortex Alertmanager replica crashing or exiting abruptly should not cause externally-visible downtime or failure to deliver notifications."

## Delayed dependency expectations (P24)

Written before infracle could express a delay. The probe `probe-delay.infra` writes the queriers'
compactor dependency as soft for 1h (C3, C4: `max_stale_period` 1h) and the ingesters' GCS
dependency as soft for 4h (**assumption**: disks hold about 4h of blocks before ingest stops).
The compactor is unplaced (`scope: "global"`), because a rescheduled pod can land in any live
zone (row 7c), and has `maxRepair: 10m` (**assumption**: a rescheduled pod is back within 10m;
mttr stays 5m). GCS has no `maxRepair`: the operator cannot bound a managed service's repair.

| # | Check | Expected | Why |
|---|---|---|---|
| D1 | `survives(Query, S7LoseCompactor)` | met [degraded] | the pod is back within 10m, before the 1h index age limit |
| D2 | the same, compactor without `maxRepair` (`probe-delay-norepair.infra`) | unmet [down] | an outage of unknown length counts as one that outlasts 1h |
| D3 | `survives(Ingest, S5LoseGcsBlocks)` | unmet [down] | row 5 steady state: down once the disks fill; GCS has no repair bound |
| D4 | the same, GCS with `maxRepair: 30m` (`probe-delay-gcs30m.infra`) | met [degraded] | row 5 at t=0: uploads retried, disks absorb 30m |
| D5 | `survives(Query, S1LoseZoneA)` | met [degraded] | row 1 |
| D6 | `tolerates(Query, 1).over("zone")` | met | the compactor no longer sits in a zone, and its own failure is short |
| D7 | `cuts(Query)` | the compactor is not a cut set of size 1 | its outages end before the 1h limit |
| D8 | expected downtime of Query | 46.2 min, the value with the compactor soft | no compactor outage reaches Query through the 1h edge; the region already stops Query |
| D9 | expected downtime of Ingest | the same as with GCS a hard dependency of the ingesters | GCS outages have no bound, so each counts whole (an upper bound: up to 4h of each counts too much) |
