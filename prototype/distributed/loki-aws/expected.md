# Loki 3.x microservices on EKS: expected behaviour

Written before any infracle run. Every behaviour claim has a quote from the Loki docs, or the
label **assumption**. Quotes come from the Loki 3.7 docs (the version grafana.com serves as
`latest` on 2026-12-08). I read the doc sources of branch `release-3.7.x` at
`https://raw.githubusercontent.com/grafana/loki/release-3.7.x/docs/sources/<page>.md`. The
published URL of each page is given as `[C]`, `[Z]` and so on below.

| Key | Published page |
|---|---|
| C | https://grafana.com/docs/loki/latest/get-started/components/ |
| Z | https://grafana.com/docs/loki/latest/operations/zone-ingesters/ |
| W | https://grafana.com/docs/loki/latest/operations/storage/wal/ |
| H | https://grafana.com/docs/loki/latest/get-started/hash-rings/ |
| K | https://grafana.com/docs/loki/latest/operations/caching/ |
| R | https://grafana.com/docs/loki/latest/operations/storage/retention/ |
| A | https://grafana.com/docs/loki/latest/alert/ |
| RR | https://grafana.com/docs/loki/latest/operations/recording-rules/ |
| CFG | https://grafana.com/docs/loki/latest/configure/ |

Note: the `main` branch of the docs has already rewritten two of these passages (the ingester
crash and the querier split). Where they differ, I quote 3.7 and mention `main`.

## Conventions

- **Partial failure counts as down.** If some streams cannot be written, Ingest is down. If some
  queries fail (any stream, any time range), Query is down. If some rule groups cannot be
  evaluated or their alerts cannot be sent, Rules is down.
- A pod is a `Component` (`type: "container"`) in its zone. Nodes are not modelled.
- Figures are illustrative (pods 99.9, zones 99.95, region 99.99, S3 SLA 99.9).

## Components and placement

Region ap-northeast-1, zones 1a, 1c, 1d.

| Component | Count | Placement | Kind |
|---|---|---|---|
| ALB (internet-facing, IP targets) | 1 | region | load balancer |
| nginx gateway | 2 | 1a, 1c | Deployment |
| distributor | 3 | 1a, 1c, 1d | Deployment |
| ingester | 6 | 2 per zone, one StatefulSet per zone (`ingester-zone-a/c/d`) | StatefulSet |
| query-frontend | 2 | 1a, 1c | Deployment |
| query-scheduler | 2 | 1c, 1d | Deployment |
| querier | 6 | 2 per zone | Deployment |
| index-gateway (ring mode) | 2 | 1a, 1d | StatefulSet |
| compactor | 1 | 1a | StatefulSet (singleton) |
| ruler | 2 | 1c, 1d | StatefulSet |
| memcached chunks cache | 3 | 1 per zone | StatefulSet |
| memcached results cache | 2 | 1a, 1c | StatefulSet |
| memcached index cache | 2 | 1c, 1d | StatefulSet |
| S3 bucket (chunks, TSDB index, rule files) | 1 | region | managed |
| Alertmanager | 1 | outside (external) | external |
| ring KV store | none | memberlist gossip inside every ring member | embedded |

**Memcached as pods, not ElastiCache.** Reasons: (1) the cache pods then sit in the same failure
domains as the components that use them, in one model; (2) the importer does not generate
ElastiCache anyway (known gap, patterns/README.md section 2), so either choice is hand-written;
(3) the Loki Helm chart runs the chunks and results caches as memcached StatefulSets
(**assumption**: from memory of the chart, not fetched).

**Index cache.** It is pinned in the design, but Loki does not use it with TSDB: "Index caching
is not required for the TSDB index format." [K]; "Since moving to the TSDB indexes the attached
disks/persistent volumes are utilized as cache and in-memory index lookup cache is obsolete." [K].
So losing it has **no effect**. A model that makes it `soft` would show a false `degraded`.

## Paths

- **Write (Ingest):** client → ALB → gateway → distributor → 3 ingesters (one per zone) →
  later flush to S3. Not on the synchronous path: S3 (flush is asynchronous; **assumption**:
  the docs do not say what a push does while S3 is down), compactor, caches.
- **Read (Query):** client → ALB → gateway → query-frontend → query-scheduler → querier →
  (ingesters for recent data) + (index-gateway → TSDB index in S3; chunks from S3 via chunks
  cache). Results cache at the query-frontend.
- **Rules:** ruler → (ingesters + index-gateway + S3, as its own querier) → Alertmanager.

The gateway routes push to distributors and queries to the query-frontend. Query must not
depend on distributors; Ingest must not depend on the query-frontend.

## Quorum and N-of-M

- **Write quorum:** "This will generate an error if less than a _quorum_ of writes succeeds. A
  quorum is defined as `floor( replication_factor / 2 ) + 1`. With a `replication_factor` of
  `3`, we require that two writes succeed. If less than two writes succeed, the distributor
  returns an error and the write operation will be retried." [C]
- **Zone-aware placement:** "With zone awareness enabled, an incoming log line will be
  replicated to one ingester in each zone. [...] you can now roll out or lose an entire zone at
  once without impacting writes." [Z]
- **Two ingesters down, no zones:** "two or more ingesters restarting can result in data loss
  and also impacts the system's ability to ingest logs because of an unhealthy ring status." [Z]
- **Consequence (derived):** a stream lives on one ingester per zone. If ingesters in two
  different zones are down, every stream that hashes onto both has only 1 of 3 replicas: no
  quorum, writes for those streams fail. With 2 ingesters per zone that is about 1/4 of streams
  (**assumption** on the fraction; token placement decides). Partial = down, so Ingest is down.
  Two ingesters in the same zone leave every stream 2 of 3: Ingest is up.
- **Read quorum:** "Loki uses Dynamo-style quorum consistency on reads and writes." [C]. The docs
  do not say what a querier does when ingesters are down. **Assumption** (from the dskit ring,
  not from the Loki docs): a read of the ingesters tolerates unhealthy ingesters in one zone, not
  in two. So the read behaves like the write: 2 of 3 zones must be whole.
- **Stateless roles:** distributors, gateway, query-frontend, query-scheduler, queriers,
  index-gateways: any one up is enough (needs 1). Capacity is out of scope.
- **Ruler:** "When running multiple rulers, they use a consistent hash ring to distribute rule
  groups amongst available ruler instances." [C]; "Unlike ingesters, Rulers do not hand over
  responsibility: all rules are re-sharded randomly every time a Ruler is added to or removed
  from the ring." [A]. So one ruler is enough once the ring drops the dead one (needs 1).
- **Index gateway:** "The queriers query the index gateway for chunk references for a given
  query so they know which chunks to fetch and query." [C]; "In `ring` mode, index gateways use
  a consistent hash ring to distribute and shard the indexes per tenant amongst available
  instances." [C]. **Assumption:** with both index gateways down, queries fail (the queriers are
  configured to use them; there is no doc line on the fallback). Rulers use them too: "The index
  gateway ring is used to determine which gateway is responsible for which tenant's indexes when
  queried by rulers or queriers." [H]
- **Query-frontend and query-scheduler:** "The query frontend is an **optional service**" [C],
  but in this deployment clients send queries to it (through the gateway), and queriers "pull
  subqueries from the query frontend or query scheduler (in "microservice" mode)" [C]. So both
  are on the Query path (needs 1 each).

## What queriers read where

- 3.7: "It fetches log data from both the ingesters and from long-term storage. Queriers query
  all ingesters for in-memory data before falling back to running the same query against the
  backend store." [C]
- Config: "Maximum lookback beyond which queries are not sent to ingester. 0 means all queries
  are sent to ingester." `query_ingesters_within`, default `3h`. [CFG]
- Config: `query_ingester_only`: "When true, queriers only query the ingesters, and not stored
  data. This is useful when the object store is unavailable." (default false) [CFG]
- `main` (not yet released) says: "the portion of the range inside that window is queried from
  the ingesters' in-memory data, and the rest is queried concurrently from the backend store."
- **Consequence:** a query over the last 3 h reads ingesters and the store; a query older than
  3 h reads only the store (through index-gateway and chunks cache). With the default
  `query_ingester_only: false`, S3 down fails queries of every age (**assumption** for the
  recent ones; the 3.7 text says the same query also runs against the store). The ruler "acts
  as its own `querier`" [RR], so the same holds for Rules.

## Caches

- Results cache: "The results cache stores results so that Loki can reuse them on subsequent
  queries" and "The results cache is consulted by query-frontends." [K]
- Chunks cache: "is consulted by queriers each time a set of `chunkRef`s are calculated to serve
  the query" [K].
- **What an outage does: not documented.** The docs say what happens when no backend is
  configured ("Loki automatically enables the embedded cache for it" [K]), not when a configured
  memcached is down. The memcached client has `timeout` (default 100ms) and a circuit breaker
  ("Trip circuit-breaker after this number of consecutive dial failures" [CFG]). **Assumption:**
  a cache outage turns every lookup into a miss; queries go to S3, get slower, and put more load
  on S3; no request fails. So caches are `soft`: Query and Rules are `degraded`, Ingest is `up`.

## WAL, flush and data loss

- "If an ingester process crashes or exits abruptly, all the data that has not yet been flushed
  could be lost. Loki is usually configured with a Write Ahead Log which can be _replayed_ on
  restart as well as with a `replication_factor` (usually 3) of each log to mitigate this
  risk." [C] (The same 3.7 page also says "will be lost" in another section; `main` now says it
  "is recovered by replaying the WAL on restart, as long as the local disk isn't corrupted".)
- "The WAL [...] stores it on the local file system in order to guarantee persistence of
  acknowledged data in the event of a process crash. Upon restart, Loki will "replay" all of the
  data in the log before registering itself as ready" [W]
- "The complementary nature of the replication factor and WAL ensures data isn't lost unless
  there are significant failures in both mechanisms (that is, multiple ingesters die and
  lose/corrupt their disks)." [C]
- "If a write is acknowledged by 2 out of 3 ingesters, we can tolerate the loss of one ingester
  but not two, as this would result in data loss." [C]
- Flush window: `max_chunk_age` default `2h` ("The maximum duration of a timeseries chunk in
  memory" [CFG]). **Assumption:** unflushed data is at most about 2 h old plus flush delay.
- **Consequence:** `fails` (pods or zones stop, disks kept): no data loss after WAL replay.
  `destroys` of two zones' ingester volumes within the flush window: up to ~2 h of the streams
  whose acknowledging replicas were both there are lost. One zone destroyed: no loss (the other
  two replicas hold it). Expected `meetsRpo` with `rpo: 0s`: one zone destroyed met; two zones
  destroyed unmet; region destroyed unmet (S3 too).

## Ring KV store (memberlist)

- "Use the `memberlist` key-value store type unless there is a compelling reason to use a
  different key-value store type. `memberlist` uses a gossip protocol to propagate information
  to all the nodes to guarantee the eventual consistency of the key-value store contents." [H]
- "A hash ring, maintained by peer-to-peer communication using the Memberlist protocol, or
  stored in a Key-Value store such as Consul is used to achieve consistent hashing" [C]
- Ring members: "distributors, ingesters, query schedulers, compactors, rulers"; optional:
  "index gateway" [H].
- Heartbeat: `heartbeat_timeout` default `1m` ("The heartbeat timeout after which compactors are
  considered unhealthy within the ring" [CFG], the same field exists for each ring).
- **Consequence:** with memberlist there is no KV component to lose. The KV store is a copy in
  every member; it fails only with the members. "Lose the KV store" has no scenario in the main
  model. What a loss of gossip does is not documented (**assumption**: each process keeps its
  last ring view; after `heartbeat_timeout` peers look unhealthy and quorum fails). With Consul
  instead (probe), Consul is a single point of failure for every ring user (**assumption**:
  ring clients cannot read the ring without the KV store; the docs do not say).

## Compactor

- "The Compactor is responsible for compaction of index files and applying log retention." [R]
- "Run the Compactor as a singleton (a single instance)." [R]; "the compactor service is usually
  run as a single instance." [C]
- "compact the multiple index files produced by the ingesters and shipped to object storage into
  single index files per day and tenant. This makes index lookups more efficient." [C]
- "If the Compactor falls behind on either schedule, it runs the corresponding operation as soon
  as possible. [...] If the Compactor restarts, it continues from where it left off." [R]
- **Consequence:** not on any request path. Losing it does not stop Ingest, Query or Rules.
  Effects are delayed: retention and deletes stop, index files are not merged so lookups get
  slower over hours (**assumption** on "slower": the docs only say compaction makes lookups more
  efficient). Expected: all three services up right after the loss; a model can at most show
  Query `degraded`.

## Object storage (S3, regional)

- "Loki stores all data in a single object storage backend" (architecture page, 3.7).
- One bucket, regional, S3 Standard SLA 99.9. It is a single point of failure for Query and
  Rules (all queries also read the store, above). For Ingest it is not, on the time scale of a
  short outage (**assumption**: ingesters keep chunks in memory and WAL and retry flushes; no doc
  line found).

## Scenarios and expected verdicts

`up` = met and fully up; `degraded` = met, redundancy or a soft dependency lost; `down` = unmet.

| # | Scenario | Ingest | Query | Rules | Source |
|---|---|---|---|---|---|
| 1 | Lose zone 1a | degraded (up if caches not soft) | degraded | degraded | [Z] "lose an entire zone at once without impacting writes"; reads: assumption (1 zone tolerated) |
| 2 | Lose ing-a-1 and ing-c-1 (different zones) | down | down | down | [C] quorum 2 of 3; [Z] one replica per zone; partial = down. Reads: assumption |
| 3 | Lose ing-a-1 and ing-a-2 (same zone) | up | up | up | [Z] "lose an entire zone at once" |
| 4 | Lose all memcached (chunks, results, index) | up | degraded | degraded | assumption (not documented); index cache: [K] not used with TSDB |
| 5 | Lose S3 (regional) | up (short outage) | down | down | [C] queriers also query the store; ingest side: assumption |
| 6 | Lose the ring KV store | n/a with memberlist | n/a | n/a | [H] gossip, no separate store. Consul probe: all down (assumption) |
| 7 | Lose the compactor | up | up (later slower) | up | [R] singleton, catches up; not on request path |
| 8 | Lose the region | down | down | down | everything is in it |
| 9 | Lose both index gateways | up | down | down | [C] queriers get chunk refs from index gateway; down = assumption |
| 10 | Lose Alertmanager (external) | up | up | down | Rules includes delivery of alerts (convention) |
| 11 | Lose zones 1a and 1c | down | down | down | quorum needs 2 zones |
| 12 | Lose one ruler | up | up | up (degraded) | [A] re-sharded on removal |
| 13 | Lose both query-schedulers | up | down | up | [C] queriers pull from frontend or scheduler; rulers do not use them [RR] |
| 14 | Lose all 3 distributors | down | up | up | distributor is the only push entry |

Data loss (`rpo: 0s` on Ingest):

| Scenario | Expected loss | Source |
|---|---|---|
| `fails` zones 1a and 1c (disks kept) | 0 after WAL replay | [W], [C] |
| `destroys` ingesters of zone 1a | 0 (two replicas left) | [C] "tolerate the loss of one ingester" |
| `destroys` ingesters of zones 1a and 1c | up to the flush window (~2 h) | [C] "but not two, as this would result in data loss"; window: `max_chunk_age` (assumption on the bound) |
| `destroys` region | unbounded (S3 too) | |

## Single points of failure

- For every service: the region; the ALB (Ingest, Query); the external Alertmanager (Rules);
  S3 (Query, Rules).
- Not single points: any one zone, any one pod, the compactor, any cache pod.
- `tolerates(_, 1).over("zone")`: met for all three services.
- `tolerates(Ingest, 2)` over pods: unmet (two ingesters in different zones).

## Delayed dependency expectations (P24)

Written before infracle could express a delay. The probe `probe-delay.infra` makes the
ingesters depend on the object store as soft for 2h (**assumption**: ingesters hold unflushed
chunks in memory and the WAL for about 2h, `max_chunk_age`, before pushes fail). The bucket has
no `maxRepair` (a managed service). The compactor stays off the request paths (section
Compactor): it is not a delayed dependency of any service.

| # | Check | Expected | Why |
|---|---|---|---|
| L1 | `survives(Ingest, LoseS3)` | unmet [down] | an S3 outage of unknown length outlasts 2h |
| L2 | the same, bucket with `maxRepair: 30m` (`probe-delay-s3-30m.infra`) | met [degraded] | row 5: up for a short outage, degraded while flushes fail |
| L3 | `survives(Ingest, LoseZoneA)` | met [degraded] | unchanged from row 1 |
| L4 | `survives(Ingest, LoseCompactor)`, `survives(Query, LoseCompactor)` | met [up] | row 7 |
