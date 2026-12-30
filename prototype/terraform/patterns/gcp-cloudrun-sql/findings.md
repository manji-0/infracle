# Findings: gcp-cloudrun-sql

> **Regenerated 2026-12-20.** `generated.infra` is now the import after P21, P28 and P45: the
> forwarding rule is the one member of `GlobalForwardingRuleApiEntry`, Memorystore is
> `RedisInstanceCache` with its primary and replica, and Cloud Run `runsAs` the service account
> `api`. The intent uses field overrides for what the import still cannot see (the NEG
> membership, the egress subnet, the 1s lag bound) instead of hand-written copies. The verdicts
> are unchanged; `drift` keeps the two `DriftMismatch` errors on Cloud Run's `attaches` and the
> backend's zones. The rest of this file records the import as it was when the pattern was first
> tried, so finding 1 (Memorystore) and the hand-added `requires` are closed.
>
> **Regenerated 2026-12-30 (P54d).** The import reads the serverless NEG: Cloud Run `fulfils`
> `BackendServiceApi` by itself, so the generated model alone passes `check` and `drift` no longer
> reports the backend. The override of the intent that says the same is left.

Files: `main.tf`, `expected.md`, `state.json`, `generated.infra`, `intent.infra`. Outputs are in
`out/`. `baseline/check.txt` is `check` on the generated model alone. `probe-generated-cloudrun/`
uses the generated Cloud Run declaration as it is.

Mock: mockstate.py ran unchanged. Every attribute the importer reads is written in the config
(`availability_type`, `ipv4_enabled`, `location_preference`, `load_balancing_scheme`, `location`,
`ingress`), or a provider default covers it (`delete_default_routes_on_create` is null, and the
importer reads null as false). No mock artifact affects this pattern.

| Expectation (expected.md) | What infracle produced | Verdict |
|---|---|---|
| The global LB is global and attached to the Internet | `GlobalForwardingRuleApi: CloudLoadBalancing = { scope: "global", attaches: [Internet], forwardsTo: [BackendServiceApi] }` | ok |
| Backend service `api` has one backend, the serverless NEG that points at Cloud Run | `BackendServiceApi: Role = { needs: 1 }` with no member. Note: `backend projects/.../networkEndpointGroups/api-neg is not an instance group in the state`. `// not modeled: google_compute_region_network_endpoint_group.api`. `baseline/check.txt`: `error[RoleUnderfilled]` and `warning[OrphanComponent]: component CloudRunV2ServiceApi fulfils no role` | out of scope. terraform.md, T3 で写さないもの: 「ネットワークエンドポイントグループ (NEG) のバックエンド、ターゲットプール。バックエンドのメンバーを決められないので、`// note:` に残します。」 For a serverless NEG the state does name the member: the NEG's `cloud_run` is `[{service: "api", tag: null, url_mask: null}]`, and `"api"` is the Cloud Run service's `name` (read from state.json). |
| The NEG is not a failure point of its own | No declaration for it (listed under not modeled) | ok |
| Cloud Run `api` is regional in asia-northeast1 | `CloudRunV2ServiceApi: CloudRun = { in: AsiaNortheast1 }`. The `CloudRun` preset requires `in: Region`, so zone loss does not stop it | ok |
| Cloud Run attaches to subnet `run-egress` (Direct VPC egress, ALL_TRAFFIC) | No `attaches`. A flow from the generated Cloud Run fails `check`: `error[NotAttached]: component CloudRunV2ServiceApi is on no network` (`probe-generated-cloudrun/check.txt`) | out of scope. compromise.md (S3c): 「`vpc_access` と `direct_vpc_network_interface` は外向きの通信のためなので、`attaches` に書きません。」 The availability model therefore has no egress path either. The user must override Cloud Run with `attaches: [SubnetworkRun]`. |
| Cloud NAT serves `run-egress` | `SubnetworkRun ... routes: { default: RouterNatNat }` | ok |
| Cloud SQL: primary in 1-a, standby in 1-c, sync, about 60 s, private IP only | `SqlDatabaseInstanceMain: CloudSqlEnterpriseHa`. Primary `in: AsiaNortheast1A`, standby `in: AsiaNortheast1C`, `attaches: [NetworkApp]` | ok. The zones come from `location_preference`, which main.tf writes. Without `secondary_zone` the standby gets no `in` (T3) |
| Memorystore STANDARD_HA: primary 1-a, replica 1-c, automatic failover | Only `// not modeled: google_redis_instance.cache (google_redis_instance)`. The `gcp` preset has `MemorystoreRedisStandard`, but the importer does not use it | out of scope. The T3 table has no row for it, and 「対応表にない管理対象のリソースは… `// not modeled:`」 (T1). This is the only sign that a data store is missing from every availability verdict. The intent writes the pair by hand. |
| Losing zone a: SQL and Redis fail over and the service survives | `survives(Api, LoseZoneA): met  [up]`, `tolerates(Api, 1).over("zone"): met` (with the hand-written parts) | ok |
| SPOF: region asia-northeast1 | Cut `{AsiaNortheast1}`. Architecture view: the region box is red with `SPOF` | ok |
| SPOF: the global LB | Cut `{GlobalForwardingRuleApi}` | ok |
| SPOF: Cloud NAT for egress | ToPartner cuts `{AsiaNortheast1}`, `{RouterNatNat}`. `survives(ToPartner, LoseNat): unmet` | ok (with the hand-written `attaches`) |
| SPOF: the Cloud Run service itself | Cut `{CloudRunV2ServiceApi}` | ok |
| Path 1: Internet → LB → NEG → Cloud Run | `UserIn  Internet`. LB → Cloud Run is only the hand-added `requires` | out of scope. The NEG is not modeled, as above. |
| Paths 2 and 3: Cloud Run → SQL and Cloud Run → Redis through the VPC | `ToSql  SubnetworkRun -> local(NetworkApp) -> NetworkApp`, and the same for ToRedis | ok (with the hand-written `attaches`) |
| Path 4: Cloud Run → subnet → NAT → Internet | `ToPartner  SubnetworkRun -> RouterNatNat -> Internet` | ok (with the hand-written `attaches`) |
| Losing asia-northeast1: the service is down | `survives(Api, LoseRegion): unmet  [down]` | ok |
| Architecture view: Internet → LB → Cloud Run in the region box → SQL and Redis with replicas; Cloud Run → NAT → Internet; the region stands out | Matches (`out/architecture.png`). `Api --> GlobalForwardingRuleApi --> CloudRunV2ServiceApi --> SqlDatabaseInstanceMainPrimary`, `-.->|replica|` to the standby, `CloudRunV2ServiceApi --> RouterNatNat --> PartnerApi`. The region box, LB, Cloud Run and NAT are red | ok |
| Network view | The LB is drawn inside `Internet` with no edge to Cloud Run. Cloud Run sits in `SubnetworkRun` only because of the override | ok for a serverless backend: a request does reach Cloud Run through Google's front end, not through the VPC |

## Most important gaps

1. **Memorystore Redis disappears from the model.** The only trace is one `// not modeled:` line. A
   service that needs the cache gets no Redis term in its availability or cut sets. With a ZONAL
   (BASIC tier) instance, that hides a single point of failure.
   Reproduction: `resource "google_redis_instance" "cache" { tier = "STANDARD_HA" ... }` gives only
   `// not modeled: google_redis_instance.cache (google_redis_instance)`.
2. **A serverless NEG backend gives an empty role, and Cloud Run is orphaned.** `check` fails with
   `RoleUnderfilled` and warns `OrphanComponent`, so a user notices. To fix it the user must override
   Cloud Run. The state does link the NEG to the service by name (NEG `cloud_run[0].service = "api"`).
   Reproduction: `google_compute_backend_service.backend.group = google_compute_region_network_endpoint_group.api.id`
   (a SERVERLESS NEG) gives `BackendServiceApi: Role = { needs: 1 }` with no member.
3. **Direct VPC egress is not read, so Cloud Run has no network.** A flow from it fails `check` with
   `NotAttached` until the user adds `attaches`. That fails loudly, so it does not mislead. It is
   still friction for the common pattern "Cloud Run → NAT → partner API".
   Reproduction: `probe-generated-cloudrun/intent.infra` gives
   `error[NotAttached]: component CloudRunV2ServiceApi is on no network`.
4. **The LB does not depend on its backend.** This is the same documented rule as in
   gcp-global-lb-2region. Without the hand-added `requires: [BackendServiceApi]`, a service built on
   the LB does not see Cloud Run, SQL or Redis. `probe-lb-no-requires/verify.txt`: Api's only cut is
   `{GlobalForwardingRuleApi}` and `survives(Api, LoseRegion): met  [up]`. The only hint is
   `warning[VacuousScenario]: scenario LoseZoneA fails nothing any service depends on`.
