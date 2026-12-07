# Findings: gcp-global-lb-2region

Files: `main.tf`, `expected.md`, `state.json`, `generated.infra`, `intent.infra`. Outputs are in
`out/` (check, verify, paths, cuts, and three `.mmd` and `.png` diagrams). `baseline/check.txt` is
`check` on the generated model with no hand-written part. Each `probe-*/` directory holds a small
variant of the intent that isolates one finding.

Mock: mockstate.py ran unchanged. The only made-up value the importer reads is each MIG's
`instance_group` (`5qarkvv5`, `d1eli976`). A real apply gives a URL. The backend's `group` holds the
same string, so the importer still matched the MIG. Values written in the `.tf` for the mock:
- `ipv4_enabled = false` and `location_preference { zone, secondary_zone }` on Cloud SQL. The member
  zones come from `location_preference`. terraform.md T3 says that without it the members get no
  `in` and a `// note:`. Many real configs leave out `secondary_zone`, so this `ok` depends on the
  config.
- `network` in the instance template's `network_interface`. A real apply derives it from the
  subnetwork. Without it the S2b note on the firewall was missing (see the firewall row).
  `baseline/generated-before-template-network.infra` is the output from before this line was added.

| Expectation (expected.md) | What infracle produced | Verdict |
|---|---|---|
| The global LB is global and attached to the Internet | `GlobalForwardingRuleWeb: CloudLoadBalancing = { scope: "global", attaches: [Internet], forwardsTo: [BackendServiceWeb] }` | ok |
| Backend service `web` is a role: 1 of the VMs of both MIGs | `BackendServiceWeb: Role = { needs: 1 }` with no member. Note: `the instances of google_compute_region_instance_group_manager.web["tokyo"] are not in the state; the role has no member` (and the same for osaka). `baseline/check.txt`: `error[RoleUnderfilled]` | out of scope. terraform.md, T3 で写さないもの: 「マネージドインスタンスグループのインスタンス。state にないので、ロールのメンバーは空です。`check` は `RoleUnderfilled` のエラーで気づかせます。」 |
| MIG web-tokyo: 2 VMs over asia-northeast1-a and -b | Nothing. The zones in `distribution_policy_zones` are not read. | out of scope (same quote). The VMs are hand-written in intent.infra. |
| MIG web-osaka: 2 VMs over asia-northeast2-a and -b | `AsiaNortheast2: Region` only. No asia-northeast2 zone is declared, because zones come only from instances and Cloud SQL. | out of scope (same quote). The user must also declare `AsiaNortheast2A` and `AsiaNortheast2B`. |
| VPC `shop` is global | `NetworkShop: VpcNetwork` with no `in` | ok |
| One subnet per region | `SubnetworkWebTokyo` `in: AsiaNortheast1`; `SubnetworkWebOsaka` `in: AsiaNortheast2`; both `partOf: NetworkShop` | ok |
| One Cloud NAT per region, serving only that region's subnet | `SubnetworkWebOsaka ... routes: { default: RouterNatNatOsaka }`, `SubnetworkWebTokyo ... routes: { default: RouterNatNatTokyo }` | ok |
| Cloud SQL: primary in 1-a, standby in 1-b, sync, about 60 s, private IP only | `SqlDatabaseInstanceOrders: CloudSqlEnterpriseHa = { needs: 1, switchover: 60s, replication: "sync" }`. Primary `in: AsiaNortheast1A`, standby `in: AsiaNortheast1B`, both `attaches: [NetworkShop]` with no `Internet` | ok |
| The web tier is 1 of 4 VMs over 4 zones in 2 regions | Holds only after the VMs are hand-written. `tolerates(Shop, 1).over("zone"): met` | ok (with the hand-written VMs) |
| Cloud SQL fails over between 1-a and 1-b only | Cut sets of Shop include `{AsiaNortheast1A, AsiaNortheast1B}` and `{SqlDatabaseInstanceOrdersPrimary, SqlDatabaseInstanceOrdersStandby}` | ok |
| Each region's NAT serves only its own VMs | `survives(PayOsakaA, LoseNatOsaka): unmet`, `survives(PayTokyoA, LoseNatOsaka): met` | ok |
| SPOF: the global LB | Shop cut `{GlobalForwardingRuleWeb}`. Architecture view: red, `SPOF` | ok |
| SPOF: asia-northeast1 for anything that needs the database | With the hand-written `requires: [BackendServiceWeb]` on the LB: cut `{AsiaNortheast1}` and `survives(Shop, LoseTokyo): unmet`. With the generated LB (`probe-lb-no-requires/`): Shop's only cut is `{GlobalForwardingRuleWeb}` and `survives(Shop, LoseTokyo): met` | out of scope, but it misleads. terraform.md: 「T1 と同じく、ロードバランサーはバックエンドのロールを `requires` しません。」 The LB has `forwardsTo` (used by compromise checks), but availability does not read it. |
| The VPC is not a failure point on its own | `NetworkShop` has no figure and appears in no cut set | ok |
| Path 1: Internet → LB → a VM in either region | `paths`: `UserIn  Internet`. There is no network path from the LB to the VMs, because the LB `attaches` only `Internet` | out of scope. terraform.md: 「インスタンステンプレートからサブネットは分かりますが、ロードバランサーの `attaches` には使いません。」 The LB-to-VM dependency is carried by the hand-written `requires`. |
| Path 2: VM → Cloud SQL, and Osaka crosses regions inside the VPC | `DbOsakaA  SubnetworkWebOsaka -> local(NetworkShop) -> NetworkShop`, cut `{AsiaNortheast2}` | ok |
| Path 3: VM → external API through its own region's NAT | `PayOsakaA  SubnetworkWebOsaka -> RouterNatNatOsaka -> Internet` | ok |
| Losing asia-northeast1-a: web stays up and SQL fails over | `survives(Shop, LoseZone1A): met  [up]` | ok |
| Losing asia-northeast1: the service is down | `survives(Shop, LoseTokyo): unmet  [down]`. This holds only with the LB override (see the SPOF row above) | ok (with the override) |
| Losing asia-northeast2: everything survives | `survives(Shop, LoseOsaka): met  [up]` | ok |
| Osaka egress fails when nat-osaka or asia-northeast2 fails | PayOsakaA cuts `{AsiaNortheast2}`, `{RouterNatNatOsaka}` | ok |
| Architecture view: LB outside the region boxes, LB → VMs → SQL primary, SQL replica edge | Matches (`out/architecture.png`). `GlobalForwardingRuleWeb --> WebOsakaA`, ..., `WebOsakaA --> SqlDatabaseInstanceOrdersPrimary`, `SqlDatabaseInstanceOrdersPrimary -.->|replica| ...Standby`. The LB→VM edges come from the hand-added `requires`. | ok |
| Architecture view: the region boxes mark SPOFs only for what they stop | The asia-northeast2 box is red with `SPOF`, but Shop survives losing it. The cause is the stand-alone flow PayOsakaA: diagram.md makes an event that stops a flow no service requires a strong SPOF. With the Pay flows removed (`probe-no-standalone-flows/architecture.mmd`), AsiaNortheast2 moves to `single points of failure of required flows only` and the box is not red | gap: diagram. The diagram follows the spec, but a reader of the picture concludes that Osaka is a SPOF of the shop |
| Placement view: two region boxes with zones, a NAT per region, SQL members in 1-a and 1-b | Matches (`out/placement.png`). The image is very wide and the text is small at `-s 2` | ok (readability is poor) |
| Network view: a VPC with two subnets and the NAT as each subnet's default route | Matches (`out/network.png`) | ok |
| Network view: the LB attached to the Internet and to both subnets | The LB is drawn inside `Internet` with no edge to either subnet | out of scope (the MIG `attaches` quote above) |
| (extra) Firewall for health checks | `FirewallAllowLb: Firewall = { allows: [GlobalForwardingRuleWeb] }`. The Google LB and health-check ranges are read as the LB | ok |
| (extra) The firewall applies to the MIG's template (tag `web`) | With `network` written in the template: `// note: google_compute_firewall.allow_lb: it applies to the instances of google_compute_region_instance_template.web["tokyo"], which are not in the state` (and the same for osaka), as compromise.md S2b promises (「テンプレートに当たる規則…`// note:` を残します」). With `network` left to the mock (null), the note was missing | mock artifact. One side finding from reading `gcp_security.rs` (`Machine::of` reads only `nic.network`): S2b does not fall back to the subnetwork's network. terraform.md T3 says that fallback exists (「ネットワークインターフェースに `network` がなければ、サブネットの `network` を使います」). This matters only for a state without `network`, which a real apply does not produce |

## Most important gaps

1. **The service survives losing the database's region, unless the user adds the LB's dependency.**
   The generated LB does not `requires` its backend service. A user who writes
   `Shop: Service = { requires: [UserIn, Frontend] }` on the LB gets a cut set of `{GlobalForwardingRuleWeb}`
   only, and `survives(Shop, LoseTokyo): met`. In fact every request needs Cloud SQL in Tokyo.
   Reproduction: `probe-lb-no-requires/intent.infra` (the main intent without
   `requires: [BackendServiceWeb]` on the LB override) gives
   `survives(Shop, LoseTokyo): met  [up]`. The behavior is documented (terraform.md T3). The only
   hint is `warning[VacuousScenario]: scenario LoseZone1A fails nothing any service depends on`
   (`probe-lb-no-requires/check.txt`). That warning appears only because this scenario fails a zone
   nothing else uses; `LoseTokyo` gets no warning.
2. **MIG backends give an empty role, and the Osaka zones are missing.** This is documented, and
   `check` fails with `RoleUnderfilled`, so a user cannot miss it. The user must still write every VM
   and every zone of the second region by hand. With a MIG, the state's `distribution_policy_zones`
   names the zones.
   Reproduction: `google_compute_region_instance_group_manager` behind `google_compute_backend_service`
   gives `BackendServiceWeb: Role = { needs: 1 }` and `error[RoleUnderfilled]`.
3. **A stand-alone flow paints a redundant region as a SPOF in the architecture view.** One flow that
   no service requires (`PayOsakaA`) makes `AsiaNortheast2` a strong SPOF (red box) although Shop
   survives losing it. Reproduction: compare `out/architecture.mmd` (`style AsiaNortheast2 stroke:#d1242f`)
   with `probe-no-standalone-flows/architecture.mmd` (no style line; AsiaNortheast2 is listed under
   `required flows only`).
