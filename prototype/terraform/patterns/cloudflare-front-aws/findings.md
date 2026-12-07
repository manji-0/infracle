# Findings: cloudflare-front-aws

Files: `main.tf` (root), `modules/web/main.tf` (the per-region stack, used twice), `expected.md`,
`state.json`, `generated.infra`, `intent.infra`. Outputs are in `out/`.
`out/verify-v1-no-igw-dependency.txt` and `out/check-with-egress-flow.txt` come from earlier drafts
of the intent. `probe-generated-only/` puts services on the generated roles with no override.
`probe-no-standalone-flows/` is the intent without the two stand-alone ALB → EC2 flows.

Mock: mockstate.py ran unchanged, but these changes to the `.tf` were needed:
- The mock made up `false` for `cloudflare_load_balancer.enabled`, for the pool's `enabled`, and for
  the origin's `enabled`, and `0` for the origin's `weight`. mockstate nulls only made-up 8-character
  strings, so booleans and numbers pass through. The first import said
  `// note: cloudflare_load_balancer.www: the load balancer is disabled, so it sends to no origin; no role`.
  I wrote the provider defaults (`enabled = true`, `weight = 1`) in main.tf. This is a mock artifact
  and a mockstate limitation that other Cloudflare patterns will hit.
- `availability_zone` is written on `aws_instance`, as the brief says.
- `region` is written on every AWS resource (AWS provider 6 sets it per resource). mockstate fills
  in `region = ap-northeast-1` only when the config does not write it. The ARNs it makes always say
  ap-northeast-1, also for the Osaka resources. The importer reads only `region`, so this has no
  effect.
- `cloudflare_zone.plan.legacy_id` is null under the mock, so the zone is a plain `Component`
  (`note: ... no plan.legacy_id`). A free-plan zone gives the same result in a real apply.

| Expectation (expected.md) | What infracle produced | Verdict |
|---|---|---|
| The Cloudflare zone is global and proxies www, admin and apex | `CfZoneShop: Component = { type: "cdn", scope: "global", attaches: [Internet], forwardsTo: [CfLoadBalancerWww, CfDnsRecordAdmin, CfDnsRecordApex], fulfils: [CfZoneShopEdge] }` | ok |
| LB www: pools tokyo then osaka, failover, both monitored, min 1 → 1 of the 2 ALBs | `CfLoadBalancerWww: Role = { needs: 1, requires: [CfZoneShopEdge] }`. `TokyoLbThis ... fulfils: [CfLoadBalancerWww, CfDnsRecordAdmin]`, `OsakaLbThis ... fulfils: [CfLoadBalancerWww]`. Each origin was resolved by the ALB's `dns_name` across the module boundary | ok |
| Each ALB is in its own region, on the public subnets of both AZs | `TokyoLbThis ... in: ApNortheast1, attaches: [TokyoSubnetPublicA, TokyoSubnetPublicC]`, `OsakaLbThis ... in: ApNortheast3, attaches: [OsakaSubnetPublicB, OsakaSubnetPublicA]` | ok |
| EC2 targets: Tokyo 1a/1c, Osaka 3a/3b, private subnets, target group 1 of 2 | `TokyoInstanceAppA ... in: ApNortheast1a, attaches: [TokyoSubnetPrivateA], fulfils: [TokyoLbTargetGroupApp]` (and the same for the others). `TokyoLbTargetGroupApp: Role = { needs: 1 }` | ok |
| A VPC and an IGW per region, in the right region (the module is used twice) | `OsakaVpcThis: Vpc = { in: ApNortheast3 }`, `OsakaInternetGatewayThis ... in: ApNortheast3`. Names carry the module (`Osaka…`, `Tokyo…`) | ok |
| www survives losing a whole AWS region | `survives(Www, LoseTokyo): met`, `survives(Www, LoseOsaka): met`, `tolerates(Www, 1).over("region"): met` | ok |
| Inside a region: the ALB spans 2 AZs, and the targets are 1 of 2 | Only with the hand-written `requires: [TokyoLbTargetGroupApp, ...]` on the ALB. With the generated ALB (`probe-generated-only/`) neither EC2 instance appears in Www's or Admin's cut sets, and a scenario that kills both Tokyo targets gives `warning[VacuousScenario]` and `survives(Admin, KillTokyoTargets): met` | out of scope. cloudflare.md C2: 「ロールのメンバーはオリジンの宣言だけです。…背後への依存は、T1 と同じく利用者が書き足します。」 |
| admin is Tokyo only and does not survive losing ap-northeast-1 | `survives(Admin, LoseTokyo): unmet  [down]`. Cuts `{ApNortheast1}`, `{TokyoLbThis}`, `{CfZoneShop}` | ok |
| The origin's reachability from the Internet (IGW) counts | Generated: no. In `out/verify-v1-no-igw-dependency.txt` the blast radius says `TokyoInternetGatewayThis: down -`. Only after the hand-added `requires: [CfToTokyoAlb]` (Internet → ALB flow) does it say `down Admin` | out of scope (the C2 quote above). The Cloudflare → origin hop over the Internet is not in the model unless the user writes it. |
| apex `shop.example` CNAME → `www.shop.example` behaves like www | `CfDnsRecordApex: Role` whose only member is `CfOriginWwwShopExample: Component = { type: "origin", scope: "external", address: "www.shop.example" }`. Note: `origin www.shop.example is no resource of the state`. Apex cuts are `{CfOriginWwwShopExample}` and `{CfZoneShop}`, with no ALB and no region. `survives(Apex, LoseTokyo): met` | gap: import. The importer follows the letter of C2 (オリジンの解決: the table lists only `aws_lb`, `aws_instance`, `aws_eip` and GCP attributes, and 「一致がなければ、アドレスごとに 1 つの外部のコンポーネントを作り、`// note:` に残します。」). But the note is wrong about this state. `www.shop.example` is the `name` of `cloudflare_load_balancer.www`, in the same state and the same zone. The importer invents an external origin that is independent of AWS. My guess in expected.md predicted this. If C2's rule counts as the intended scope, reclassify this row as `out of scope`. It still misleads. |
| SPOF: the zone for every hostname | Cut `{CfZoneShop}` for Www, Admin, Apex | ok |
| SPOF for admin: the Tokyo ALB and ap-northeast-1 | `{TokyoLbThis}`, `{ApNortheast1}` | ok |
| For www, nothing but the zone | Size-1 cuts of Www: only `{CfZoneShop}` | ok |
| Request path: user → Cloudflare → ALB → EC2 | `CfToTokyoAlb  Internet -> TokyoInternetGatewayThis -> TokyoVpcThis -> local(TokyoVpcThis) -> TokyoSubnetPublicA`. ALB → EC2: `TokyoSubnetPublicA -> local(TokyoVpcThis) -> TokyoSubnetPrivateA` | ok (hand-written flows) |
| No egress: EC2 → Internet is unreachable | `error[Unreachable]: flow TokyoAppEgress has no path: routing runs out at TokyoSubnetPrivateA on the way to Internet` (`out/check-with-egress-flow.txt`). Notes: `no route table association; the VPC main route table is not in the state` | ok |
| Losing ap-northeast-1a: www and admin up | `survives(Www, LoseAz1a): met`, `survives(Admin, LoseAz1a): met` | ok |
| Losing ap-northeast-3: www and admin up | `survives(Www, LoseOsaka): met`. Admin has no Osaka event in its cuts | ok |
| Architecture view: Internet → Cloudflare zone → ALBs → EC2s | The zone is drawn last, at the far right, and the edges point from the origins to it: `OsakaLbThis --> CfZoneShop`, `TokyoLbThis --> CfZoneShop`, `CfOriginWwwShopExample --> CfZoneShop`. The services point straight at the ALBs (`Www --> OsakaLbThis`) | gap: diagram. The model is right (the LB role `requires` the edge role). The picture puts the edge downstream of the origins, which is the reverse of the request path diagram.md promises (「左から右へ、リクエストの通り道の順」) |
| Architecture view: the zone is the strong SPOF; the Tokyo ALB and region are SPOFs of admin only | The zone, TokyoLbThis and the Tokyo region are red (correct). The Osaka region box and the 3a and 1a zone boxes are also red `SPOF`. Without the two stand-alone flows (`probe-no-standalone-flows/architecture.mmd`) only `ApNortheast1` stays red, and ApNortheast3 moves to `required flows only` | gap: diagram. The same cause as in gcp-global-lb-2region: a flow that no service requires makes every event on its path a strong SPOF |
| Architecture view: readable flow ALB ↔ IGW | `TokyoLbThis --> TokyoInternetGatewayThis` and `TokyoInternetGatewayThis --> TokyoLbThis` draw a 2-cycle. One edge comes from the ALB's `requires` on the flow Internet → ALB, and the other from that flow's path ending at the ALB | gap: diagram. A flow whose end point is the component that requires it is drawn as a loop. A user writes this shape to say "my origin must be reachable" |
| Placement view: two region boxes with two zones each; Cloudflare outside | Correct content (`out/placement.png`), but very wide and unreadable at `-s 2` | ok (readability is poor) |
| Network view: two VPCs; ALB on both public subnets; Internet → IGW → public subnets | Correct edges. The public subnets hold nothing (the ALB is drawn in the VPC), so they render as empty, flat subgraphs, and their labels overlap the ALB box and the edges (`out/network.png`) | gap: diagram (layout only). The model is right |

## Most important gaps

1. **The apex CNAME to the zone's own LB hostname becomes an invented external origin.** The model
   says `shop.example` survives losing ap-northeast-1 and ap-northeast-3 together, and depends only on
   a made-up `CfOriginWwwShopExample`. Reproduction:
   `resource "cloudflare_dns_record" "apex" { name = "shop.example", type = "CNAME", content = "www.shop.example", proxied = true }`
   next to `cloudflare_load_balancer.www` (`name = "www.shop.example"`) gives
   `CfOriginWwwShopExample: Component = { type: "origin", scope: "external", ... address: "www.shop.example" }`,
   with Apex cuts `{CfOriginWwwShopExample}` and `{CfZoneShop}`.
2. **The Cloudflare roles stop at the ALB, so EC2 and IGW failures are invisible.** This is documented.
   In `probe-generated-only/`, killing both Tokyo targets or the Tokyo IGW gives
   `survives(Admin, ...): met`. infracle does warn `VacuousScenario`, which is the only hint. A
   user must override every ALB to add `requires` on its target group and on an Internet → ALB flow.
3. **The architecture view draws Cloudflare downstream of the origins.** The arrows go
   `TokyoLbThis --> CfZoneShop`, so the edge sits at the far right, after the regions. Reproduction:
   any generated `cloudflare_load_balancer` and a service that `requires` it (`out/architecture.mmd`).
4. **Stand-alone flows turn redundant regions and zones into red SPOFs** (as in gcp-global-lb-2region).
   Reproduction: `out/architecture.mmd` against `probe-no-standalone-flows/architecture.mmd`.
5. **Mock: made-up `false` and `0` pass through mockstate.** A Cloudflare LB comes out disabled
   (`no role`) unless `enabled`, `weight` and the pool's `enabled` are written. This is not an
   infracle gap.
