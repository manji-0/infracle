# Experiments on representative configurations

<!-- derived-from ../../../docs/terraform-flow.md -->

I wrote 12 representative infrastructure configurations in Terraform. For each one, this records whether `infracle import terraform` maps it to the model correctly and whether `infracle diagram` draws it correctly. Each directory contains:

| File | Contents |
|---|---|
| `main.tf` | The configuration |
| `expected.md` | The designer's expectation, written before seeing the output |
| `state.json` | The state, made with the tool below |
| `generated.infra` | The generated model |
| `intent.infra` | The rest, written by hand |
| `findings.md` | Expectation compared with the actual result |
| Diagrams (`.mmd` and `.png`) | The 3 views |

## How the state is made

[mockstate.py](./mockstate.py) writes a state in the shape of `terraform show -json` without a cloud account. It runs the configuration through `apply` with a mock provider from `terraform test`, so reference values resolve in the same flow as a real `apply`.

I compared its output with hand-made fixtures for `shop.tf` and `gshop.tf`. The only differences were attributes the API fills with defaults and listener targets the hand-made fixture forgot to fill.

The experiments found these limits of the tool. All come from the mock, not from infracle.

- It does not handle provider aliases (`alias`). `aws-static-site` and `aws-multiregion-dr` used `mockstate_alias.py`, a copy that handles aliases.
- Made-up booleans and numbers remain. The Cloudflare load balancer got `enabled = false` and a weight of 0.
- The `json` of `data "aws_iam_policy_document"` is not valid JSON.
- `aws_iam_role.id` is not the role's name. `aws_lambda_event_source_mapping.function_arn` is null. `aws-serverless/fixstate.py` fills them in.
- Values the API decides at run time must be written in the configuration. These are the EC2 and RDS zones, the network of a GCP instance, and the public IP of Cloud SQL.
- The handshake with the provider sometimes fails when runs are parallel. Running again succeeds.

## Configurations and results

| Configuration | Generated result | Key point |
|---|---|---|
| `aws-3tier-asg` | The network is exact | The ASG is not mapped, and `check` fails with `RoleUnderfilled`. The ALB is not required |
| `aws-single-nat` | Exact | From the generated paths, it correctly found that the app in zone 1c depends on the NAT in 1a |
| `aws-ecs-aurora-redis` | Only the network and the ALB | ECS, Aurora, and ElastiCache are not mapped. Deleting the Aurora reader leaves `drift` at `ok`. Aurora and ElastiCache are mapped since P28 |
| `aws-serverless` | Lambda, SQS, and SNS are exact | API Gateway and DynamoDB are not mapped (DynamoDB is since P50, API Gateway since P54c, and the invented URI here is a trace). No view draws the message flow |
| `aws-function-calls` | One function for each way to call one (P54b) | Made for `import terraform`, with no `expected.md`. The model and its verdicts are in `samples/terraform-function-calls` |
| `aws-api-gateway` | One function for each way to call one through Amazon API Gateway (P54c) | Made for `import terraform`, with no `expected.md`. The model and its verdicts are in `samples/terraform-api-gateway` |
| `aws-static-site` | Nothing is mapped | CloudFront, S3, and Route 53 are all `// not modeled` |
| `aws-multiregion-dr` | Both regions are exact | The cross-region replica becomes a standalone DB with no link to its source |
| `aws-tgw-hub-spoke` | Placement is exact | Transit Gateway routes are not mapped, and every flow is `Unreachable`. Fixing it by hand loses the zone distinction |
| `aws-eks` | Exact down to the child modules | The EKS cluster and node groups are not mapped |
| `aws-single-az` | Fully exact | The only differences are in the diagrams |
| `gcp-global-lb-2region` | Exact | The MIG role is empty. The load balancer does not depend on the backend |
| `gcp-cloudrun-sql` | Cloud Run and Cloud SQL are exact | Memorystore is not mapped. It is since P28. The serverless endpoint group is read since P54d, so the generated model alone passes `check` |
| `gcp-run-calls` | One Cloud Run service or function for each way to call one (P54d) | Made for `import terraform`, with no `expected.md`. The model and its verdicts are in `samples/terraform-run-calls` |
| `cloudflare-front-aws` | Resolves origins across modules | The root-domain CNAME becomes an invented external origin |

## Gaps found

Ordered by how badly they mislead a user.

### 1. Optimistic verdicts (stronger than reality)

A check that is not satisfied reads as `met` and the user does not notice. This is the most serious kind.

| Gap | Configuration | Reproduction |
|---|---|---|
| **Fixed in P21.** The load balancer does not depend on its target role. Without a hand-written `requires`, the entry stays up after losing the backend. The generator now writes `requires` and an entry role `<name>Entry` ([entry and target in terraform.md](../../../docs/terraform.md#entry-and-forwarding-targets)). The `generated.infra` and `intent.infra` of each configuration in this table stay as they were before the fix | `gcp-global-lb-2region`, `gcp-cloudrun-sql`, `cloudflare-front-aws`, all ALBs and NLBs | `gcp-global-lb-2region/probe-lb-no-requires/`: `survives(Shop, LoseTokyo): met`. With `requires` it is `unmet` |
| Transit Gateway is one part with no zone distinction, so a path that should stay in its zone goes through the NAT of another zone | `aws-tgw-hub-spoke` | `probe-affinity.infra`: `survives(App1AOut, LoseNatA): met`. `probe-per-zone-tgw.infra`, split by zone, gives `unmet`. The AWS behavior is read from documentation, not measured |
| A Cloudflare root-domain CNAME that points at the load balancer of its own zone creates an invented external origin | `cloudflare-front-aws` | The root domain stays up even after losing both AWS regions |
| A dependency on an unmapped resource silently disappears from the verdict. `drift` does not notice either. **Fixed in P28 for Aurora, ElastiCache and Memorystore:** each is a role named from its resource, so an `intent.infra` that requires it gives `unmet` when the state loses a replica, and `drift` reports the change ([T5 in terraform.md](../../../docs/terraform.md#t5-managed-data-stores)). The other unmapped resources still have this gap. The `generated.infra` and `intent.infra` of each configuration stay as they were before the fix | `aws-ecs-aurora-redis`, `gcp-cloudrun-sql`, and others | Removing the Aurora reader from the state leaves `drift` at `ok` with exit code 0. Since P28 it gives `DriftMissing` on the reader and `DriftKind` on the cluster, and `survives(Orders, LoseA)` is `unmet` (`crates/infracle-cli/tests/terraform_datastores.rs`) |
| A cross-region asynchronous replica cannot be written apart from a synchronous failover. Putting both in one role makes the data loss 0 seconds | `aws-multiregion-dr` | `meetsRpo(Order, DestroyTokyo): met (loss 0s ... replication sync)` |

### 2. Unmapped resources

The docs say these are not mapped, and a `// not modeled` line shows it. Many have a matching preset that is not used.

| Resource | Preset |
|---|---|
| Aurora | `AuroraMultiAz`. **Mapped in P28** |
| ElastiCache | `ElastiCacheMultiAz`. **Mapped in P28** (cluster mode disabled) |
| ECS | `EcsTask`, `EcsMultiAz` |
| DynamoDB | `DynamoDb` |
| CloudFront | `CloudFront` |
| Route 53 | `Route53HostedZone` |
| S3 | `S3Standard` |
| Memorystore | `MemorystoreRedisStandardHa`. **Mapped in P28** |
| EKS, API Gateway | `EksControlPlane`, `ApiGateway` (both exist in `aws`; the experiment said none) |

An ASG, MIG, ECS, EKS node group, or serverless NEG becomes a role with no members. (Since P54d a serverless NEG of a service of the state has one.) A model that is only generated fails `check` with `RoleUnderfilled`, and no diagram can be drawn. [terraform.md](../../../docs/terraform.md#mapping-table-t1-aws) calls this diagnostic `EmptyRole`. The name does not match the actual one.

### 3. What the language cannot write

- **A flow to a failover role:** `to` in a `Flow` cannot name a role (`WrongKind`). Pointing at the primary makes the primary's zone a false single point of failure.
- **Egress from the running instance:** "go out from whichever instance is running now" can be written only as an `override` that adds `requires` to the role's members. That `requires` applies to every service that uses the same role.
- **Nested roles:** Roles cannot nest, so a synchronous failover inside a zone and an asynchronous cross-region promotion cannot be written as one.

### 4. Diagrams

- **A flow no service requires:** It is drawn as something to protect, so the zone or region turns red with `SPOF`. It looks like a single point of failure even though the check that the service survives losing the zone is `met`. It happened in 5 configurations. It follows the rule in [diagram.md](../../../docs/diagram.md#architecture-view) but misleads.
- **Frames with no content:** They are drawn as labels with no lines and overlap neighboring parts. The IGW looked as if it were in zone 1c, and the bucket as if it were in zone 1a.
- **Line reduction:** Transitive reduction removes a dependency that reaches its target through the line of another flow. The line from app 1a to the DB primary disappeared.
- **Message flow:** No view draws `senders` and `deliversTo` of queues and topics.
- **Direction and names:** The Cloudflare zone is drawn downstream of the origins. A DNS failover gets the label `replica`.
- **Placement view:** It is too wide and the text is unreadable.

### 5. Documentation

- The `EmptyRole` and `RoleUnderfilled` mismatch (above).
- The example in [terraform-flow.md](../../../docs/terraform-flow.md#layout) has no `import` line. `import` must come before `extends`, and the reverse order is a syntax error.
- With even one static Transit Gateway route, the per-subnet note the docs promise does not appear.
- S2b does not fill in the instance template's network from the subnetwork. The T3 docs say it does.

## What mapped correctly

- **Network:** VPC, subnets, route tables, per-zone NAT and single-NAT setups, IGW.
- **Databases and security:** RDS Multi-AZ, security groups. Since P28 also Aurora, ElastiCache and Memorystore.
- **Terraform style:** Child modules, two regions using provider aliases.
- **Cloudflare:** Origin resolution across modules.
- **GCP:** Cloud SQL HA, Cloud Run.
- **Serverless:** Lambda, SQS, and the senders and receivers of SNS.
- **Single-zone configurations:** All mapped exactly.
