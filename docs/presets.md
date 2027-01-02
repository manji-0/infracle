# Types and built-in presets

<!-- constrained-by ./design.md#sla-slo-and-estimates -->
<!-- constrained-by ./language-reference.md#how-up-probability-is-decided -->

This document defines types: a named bundle of node values that many nodes can reference. It also sets the policy for shipping the values of typical AWS and GCP services as presets.

## Purpose

Components of the same kind of service share the same contract values. Today each component copies `sla: 99.95` by hand, so updates get missed. The source of a value is not kept in the model either.

- Write a value definition once as an `interface`. A declaration references it with the type annotation `: X`.
- Values the vendor publishes ship as `interface`s in the built-in modules `aws`, `gcp` and `cloudflare`. A model references them with `import { RdsMultiAz } from "aws"`.
- An `interface` can carry a source (`source`) and a check date (`asOf`). Both are required for built-in `interface`s.

## Language additions

### `interface`

```text
interface SmallVm extends Component {
  label = "社内標準の VM"
  type = "vm"
  sla = 99.5
  mtbf = 720h
  mttr = 45m
  source = "社内運用記録 2026 上期"
  asOf = "2026-07-01"
}
```

- The form is TypeScript's `interface X extends Y { ... }`. The full rules are in [language-reference.md](./language-reference.md#interface).
- `extends` is required. Its value is a built-in type (`Domain`, `Component`, `Role`, and so on) or another `interface`. The root type reached through `extends` decides which kind of node a declaration can be.
- The fields allowed are those of the root type, plus `source` and `asOf`. A field the root type lacks is `UnknownClause`.
- `name = value` is a default that a declaration can override. `name: constraint` is a constraint. Built-in presets carry the 4 kinds of constraint in [the next section](#constraints-in-presets).
- `source` is a string. `asOf` is a date string such as `"2026-12-03"`. Neither is checked.
- An `interface` is not a node. It is not a basic event and does not appear in structure functions or in checks such as `OrphanComponent`.
- The Id of an `interface` lives in the same namespace as other declarations.

### Type annotation

```text
import { RdsSingleAz, RdsMultiAz } from "aws"

const Db1: RdsSingleAz = { label: "RDS (1a)", mtbf: 2000h, mttr: 1h }
const Database: RdsMultiAz = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s }
```

- A type annotation is a required part of `const`. The value is the Id of an `interface` in the same model, or the name of an imported type.
- A declaration's fields are the type's defaults overlaid with the declaration's own fields. Where both set a field, the declaration wins.
- The root kind of the type decides which fields are allowed. Writing `in` on a declaration typed with a `Role` type is `UnknownClause`. A missing name is `UnknownReference`. So is the name of a type that was not imported.
- Errors such as an inherited value that does not fit the type are reported at the type annotation.
- An `interface` has one parent only. A cycle is `ExtendsCycle`.

### `import` and built-in modules

- `import { A, B } from "<module>"` brings types of a built-in module in by name. The built-in modules are `aws`, `gcp` and `cloudflare` (`cloudflare` was added in [cloudflare.md](./cloudflare.md#c1-built-in-module-cloudflare)). Any other name is `UnknownModule`.
- Built-in modules live in `presets/<module>.infra` and are embedded in the binary. The path in diagnostics is `<builtin>/<module>.infra`.
- A built-in module can contain only `module` and `export interface`. Its names are reachable only through `import`. Names not imported do not enter the model's namespace.
- A model without `import` does not read any built-in module. An imported name that collides with another declaration or type is `NameOverlap`.
- [import.md](./import.md) describes how a model imports files the user wrote (added in P12). A file with `export interface` is a library, read with `import { A } from "./lib/x.infra"`. An `interface` without `export` can still be referenced without `import` if it sits in one file of a model loaded as a directory (such as `types.infra`).

## Values in presets

<!-- constrained-by ./design.md#sla-slo-and-estimates -->

A preset holds the values the vendor commits to in its SLA document, a `type`, and constraints that express the shape of the configuration the SLA covers.

| Field | In a preset? | Reason |
|---|---|---|
| `sla` | Yes | The SLA document states it as a monthly availability |
| `type` | Yes, as a constraint | A kind name that no calculation reads. It stops a declaration from writing a different kind by mistake |
| `source`, `asOf` | Always | The source and check date, so the preset can follow revisions |
| `estimate`, `mtbf`, `mttr` | No | Vendors do not publish them. Guessing would mix unfounded numbers into verdicts |
| `switchover`, `needs` | No | Set by the configuration, not by the contract. A "typical" failover time is not a guarantee either |
| Constraints on `in`, `mode`, `partOf` | Yes | The shape of the configuration the SLA covers. They are kept as constraints that stop misuse, not as values (next section) |
| `slaAcross` | Yes, on role presets whose page states a placement | The condition under which a role's `sla` holds ([Conditions of a role SLA](#conditions-of-a-role-sla)) |
| A type without `sla` | Only `Network`, and parts that stop a real placement mistake | [Network types without an SLA](#network-types-without-an-sla) |

### Constraints in presets

<!-- constrained-by ./ts-syntax.md#interface -->

A preset carries the shape of the configuration its SLA promises as constraints. A declaration that departs from this shape is an error before any calculation.

A placement or parent constraint (`in:`, `partOf:`) also requires the field. A declaration of `Ec2Instance` with no `in`, or with `scope: "global"` in place of `in`, is `ConstraintViolation`. Before P29 (A5) the constraint stopped a wrong place but not a missing one, so a zone outage passed such a component by.

| Constraint | Presets | Mistake it stops |
|---|---|---|
| `type: "..."` | All component and link presets. `Network` has no `type` | Mixing up kinds, such as writing `type: "rdbms"` on `Ec2Instance` |
| `in: Zone` | Components that run in one zone: `Ec2Instance`, `ElbSingleAz`, `RdsSingleAz`, `AuroraSingleAz`, `ElastiCacheSingleAz`, `S3ExpressOneZone`, `S3OneZoneIa`, `EcsTask`, `GceInstance`, `GceMemoryOptimizedInstance`, `GcsRapidZonal`, `GkeZonalControlPlane`, `MemorystoreClusterSingleZone`. Network: aws `Subnet` | Placing a zone-level component in a region and missing the zone outage |
| `in: Region` | Components that are regional: `DynamoDb`, `ElastiCacheServerless`, `S3Standard`, `S3StandardIa`, `Lambda`, `ApiGateway`, `Sqs`, `Sns`, `EksControlPlane`, `EksProvisionedControlPlane`, `SpannerRegional`, `GcsStandardRegional`, `GcsColdRegional`, `CloudRun`, `CloudRunGpuZonalRedundancy`, `CloudFunctions`, `FirestoreRegional`, `CloudNat`. Network: aws `Vpc`, `InternetGateway`, `TransitGateway`, `TransitGatewayMultiAz`, `TransitGatewayNetwork`, `TransitGatewayMultiAzNetwork`, `SiteToSiteVpn`; gcp `Subnetwork`, `HaVpn`, `ClassicVpn` | Placing a regional component in a zone and wrongly judging that one zone outage stops it |
| `mode: "failover"` | Roles with one write target that switch to a standby: `RdsMultiAz`, `AuroraMultiAz`, `CloudSqlEnterpriseHa`, `MemorystoreRedisStandardHa`, `AlloyDbHa` | Calculating a failover configuration as redundancy where everyone runs at once. A declaration that omits `mode` gets `"failover"` |
| `partOf: <type>` | aws `Subnet` (`Vpc`), gcp `Subnetwork` (`VpcNetwork`) | Giving a subnet a parent of another kind of network. A `Network` meant as a VPC is stopped by the name difference |

These presets carry no placement constraint.

- Global components (`Route53HostedZone`, `CloudDns`, `CloudFront`, `CloudLoadBalancing`, `CloudLoadBalancingStandardTier`, `PubSub`) and multi-region components (`GcsStandardMultiRegion`, `GcsColdMultiRegion`). Neither zone nor region applies.
- Components whose placement depends on the configuration (`CloudRunGpu`, `MemorystoreRedisStandard`). The first is a GPU service without zonal redundancy and the second is an instance with a replica in another zone, so neither can be decided as zonal or regional. `MemorystoreRedisStandardHa` is the same SLA row as a failover role whose members are the primary and the replica. `import terraform` declares a Standard Tier instance with it ([terraform.md](./terraform.md#t5-managed-data-stores)). `MemorystoreRedisStandard` stays for a model that writes the instance as one component.
- The placement of `DirectConnect`. A dedicated connection sits in a Direct Connect location, and the model declares locations as its own domains.
- gcp `VpcNetwork`. It is global, but a constraint cannot require that a field is absent, so `in` cannot be forbidden. It has a type only, and serves as the target of `Subnetwork`'s `partOf`.
- The placement of `NatGateway`. The SLA text says only "each NAT Gateway", which need not mean one zone.
- The `mode` of `CloudSqlEnterprisePlusHa`. The SLA also covers read pools, which do not fail over.
- The `mode` of `ElastiCacheMultiAz` and `MemorystoreClusterMultiZone`. They include cluster configurations with a primary per shard, so there is not always one write target.
- "Has no `mode`" for multi-zone roles (such as `Ec2MultiAz`). A constraint can only say "the value equals this". It cannot require that a field is absent.

The basis of each constraint (a word of the SLA text, or the product's definition) is in [SOURCES.md](../presets/SOURCES.md#4-constraints). When these constraints were added, no sample violated them.

### Conditions of a role SLA

<!-- derived-from ./audit-2026-12.md -->

A multi-zone SLA holds for a configuration, not for a type name. The EC2 page promises 99.99 "with all running instances deployed concurrently across two or more AZs", and counts the region as unavailable only "when all of your running instances ... concurrently have no external connectivity". So the contract says nothing about a role whose members sit in one zone, or about a role that needs three of its three members.

A role preset states the condition with `slaAcross = "zone"`. Under `--basis sla` the role folds into its contract only when:

- the role has members, and the model does not put them all in one domain of that level. A member in no domain of the level does not count against it: a generated Multi-AZ standby whose zone the state omits is placed by the vendor (`check` warns `UnplacedComponent` for it), and
- the role needs one member (with `replicas`, one unit). The pages count downtime only when all members, or the endpoint, fail. ElastiCache Multi-AZ and Memorystore Cluster count it per shard, when the shard's primary fails; that is the endpoint of a one-shard role too.
- A member written in two zones stops with either of them, so it does not span them: one domain then still holds every member.

Otherwise `check` warns `SlaConditionUnmet` and the members count with their own figures. One `Ec2Instance` in one zone under `Ec2MultiAz` reads 99.5 (the instance SLA), and three instances that are all needed read 98.507 (99.5 cubed), where both read 99.99 before P30. A warning, not an error, because the model is still a valid description, and a generated model whose cluster shrank to one node must keep resolving ([terraform.md](./terraform.md#t5-managed-data-stores)). Under `--basis estimate` nothing changes.

| `slaAcross = "zone"` | Basis |
|---|---|
| `Ec2MultiAz`, `EcsMultiAz`, `GceMultiZone`, `GceMultiZoneStandardTier`, `GkeAutopilotPodsMultiZone` | All instances (tasks, pods) across two or more zones; down when all of them are |
| `AuroraMultiAz`, `ElastiCacheMultiAz`, `ElastiCacheCrossAz`, `MemorystoreMemcached` | Nodes in two or more zones |
| `AlloyDbHa`, `AlloyDbReadPool` | A primary with its standby in another zone, or a read pool of two nodes or more. The page calls both "Multi-zone Instance" |
| `RdsMultiAz`, `CloudSqlEnterpriseHa`, `CloudSqlEnterprisePlusHa` | The Multi-AZ option or HA: a standby in another zone. Cloud SQL excludes "single-zone Instances" |
| `MemorystoreClusterMultiZone` | The product name ("Multi-Zone"); the page does not define it |

The quotes are in [SOURCES.md](../presets/SOURCES.md#4-constraints). These role presets carry no condition:

- `ElbMultiAz` and `GkeRegionalControlPlane`. The zones belong to one resource the model writes as one regional member (a load balancer enabled in two AZs, a control plane replicated by Google), not to members the model holds. Choosing the type states the condition, as for `TransitGatewayMultiAz`.
- `MemorystoreRedisStandardHa`, `GkeAutopilotControlPlane`, `DynamoDbGlobalTables`, `SpannerDualRegion`, `SpannerMultiRegion`, `FirestoreMultiRegion`. The page names a product configuration and no placement of members.

Limit: the condition does not check the level above. A multi-region preset whose members sit in two zones of one region would pass, so no region preset carries one.

### How values are checked

- Values are not written from memory. Fetch each service's SLA page. Write its URL in `source` and the fetch date in `asOf`.
- A service whose value could not be confirmed on the page does not become a preset. The exception is a network type for which the page confirms that no SLA is published and whose constraint stops a real mistake. It is included without `sla` ([Network types without an SLA](#network-types-without-an-sla)).
- A service whose SLA varies by configuration or tier gets a separate `interface` per configuration. Examples: storage class, edition, single zone versus multiple zones.

### Unit of application and `extends`

The unit whose uptime the SLA promises decides the `extends` target.

- An SLA for one resource (a single instance, a single-AZ database) is `extends Component`.
- An SLA for a whole configuration across zones (a Multi-AZ database, a group of instances in multiple zones) is `extends Role`. It corresponds to the `sla` of the role that represents the configuration. The label states the configuration.
- No SLA is published for zones or regions, so there is no built-in `interface` with `extends Domain`.
- An SLA for one connection, gateway or dedicated connection between two networks is `extends Link`. Use it only where the page measures one resource. An SLA for a combination of VPN tunnels or dedicated connections (a redundant configuration) cannot sit on a `Link` ([SLAs for redundant configurations](#slas-for-redundant-configurations)).
- An SLA for one gateway between two networks (such as a Transit Gateway) is `extends Component`, because only components and links can be hops of a route table.

If a multi-zone SLA is put on a `Component`, then under `--basis sla` that component absorbs the zone failure and the zone's verdict becomes `VacuousUnderSla`. With `extends Role`, the type is a `Role`, so writing the `Component` fields `in` or `fulfils` is `UnknownClause` at once. That stops the mix-up.

### Behavior under the default basis

Built-in `interface`s have no `estimate` and no `mtbf`. A component with only the type's defaults has no probability under the default `--basis estimate`. Availability and SLO verdicts whose support includes that component are `not decided`. `sla` is not used in place of an estimate. This is the same policy as not filling in missing numbers ([language-reference.md](./language-reference.md#how-up-probability-is-decided)).

To calculate with estimates, add `estimate`, or `mtbf` and `mttr`, to the declaration.

```text
const Db1: RdsSingleAz = { label: "RDS (1a)", mtbf: 2000h, mttr: 1h }
```

Under `--basis sla`, the type's defaults alone are enough.

### Results on the samples

`samples/presets/checkout-aws.infra` is `samples/checkout/checkout-fixed.infra` with its contract values replaced by `aws` presets. The estimate values stay as they were, written in the declarations.

| Basis | Availability | SLO 99.9% | `survives(Checkout, LoseAz1)` | `tolerates(Checkout, 1).over("zone")` |
|---|---|---|---|---|
| `estimate` | 99.93809% | met | met | met |
| `sla` | 99.88644% | unmet | not decided (`VacuousUnderSla`) | not decided (`VacuousUnderSla`) |

The `estimate` values equal those of the original model. If the `estimate` of the NAT gateways is removed, availability and the SLO become `not decided (no figure for NatA, NatB)`.

`samples/network/shop-network-aws.infra` is `samples/network/shop-network-split.infra` rewritten with `aws` network types. The VPC is named `ShopVpc` because `Vpc` is a type name.

| Basis | Difference |
|---|---|
| `estimate` | The output of `check`, `avail`, `cuts`, `impact` and `paths` is byte-identical once `ShopVpc` is read as `Vpc` (`check` and `paths` take no `--basis`). `verify` differs only in source line numbers. The verdicts stay `slo Shop met; survives(Shop, LoseAz1) met; survives(LedgerA, LoseTY2) met; survives(LedgerA, LoseDx) unmet; tolerates(LedgerA, 1) unmet; tolerates(UserIn, 1) unmet`. |
| `sla` | `Dx1` and `Dx2` get a figure of 95.00000% and `NatA` and `NatB` get 99.9%, so they leave the "no figure" list. The `sla` of `Dx1` and `Dx2` absorbs the sites `TY2` and `OS1`, so the minimal cut sets `{Dx1, OS1}`, `{Dx2, TY2}` and `{OS1, TY2}` disappear. `survives(LedgerA, LoseTY2)` changes from met, and `tolerates(LedgerA, 1)` from unmet, to `not decided (VacuousUnderSla)`. The untyped version has no figure on the leased lines and does not absorb the sites. `survives(Shop, LoseAz1)` also changes from met to `not decided (VacuousUnderSla: Az1 absorbed by NatA)`. The cause is the stage-2 figure (99.9) of `aws.NatGateway`, which absorbs the zone it sits in. It is not an effect of these types. Three verdicts change. |

In both samples, the availability of a flow through a subnet stays `not decided` under `--basis sla`. A subnet has no `sla`, and the zone it sits in has no figure.

## Network presets

<!-- constrained-by ./network.md#stages -->

Stage N2 added network types to `aws` and `gcp` ([network.md](./network.md#stages)). The values were fetched on 2026-12-04. `scripts/check-network-preset-sources.py` checks that the quotes match what the preset files state.

| Type | Root | Value | Constraints |
|---|---|---|---|
| aws `Vpc` | `Network` | none | `in: Region` |
| aws `Subnet` | `Network` | none | `in: Zone`, `partOf: Vpc` |
| aws `InternetGateway` | `Component` | none | `type: "igw"`, `in: Region` |
| aws `TransitGateway` | `Component` | 99.9 | `type: "tgw"`, `in: Region` |
| aws `TransitGatewayMultiAz` | `Component` | 99.99 | `type: "tgw"`, `in: Region` |
| aws `TransitGatewayNetwork` | `Network` | 99.9 | `in: Region` |
| aws `TransitGatewayMultiAzNetwork` | `Network` | 99.99 | `in: Region` |
| aws `SiteToSiteVpn` | `Link` | 99.95 | `type: "vpn"`, `in: Region` |
| aws `DirectConnect` | `Link` | 95.0 | `type: "directconnect"` |
| gcp `VpcNetwork` | `Network` | none | none |
| gcp `Subnetwork` | `Network` | none | `in: Region`, `partOf: VpcNetwork` |
| gcp `HaVpn` | `Link` | 99.99 | `type: "vpn"`, `in: Region` |
| gcp `ClassicVpn` | `Link` | 99.9 | `type: "vpn"`, `in: Region` |

gcp `CloudNat` has existed since stage 2. The basis (quotes and URLs), what was left out, and the judgments are in sections 1, 2, 3 and 4 of [SOURCES.md](../presets/SOURCES.md).

### Network types without an SLA

Neither AWS nor Google publishes an SLA for a VPC, subnet, internet gateway or VPC network. (The AWS VPC SLA page covers only the NAT gateway.) Even so, `aws.Vpc`, `aws.Subnet`, `gcp.VpcNetwork` and `gcp.Subnetwork` are included, for two reasons.

- A `Network` with no number is not a basic event ([network.md](./network.md#additions-to-the-language)). Only the type's name and constraints remain, and no value is filled in. So this does not break the policy above that guessing mixes unfounded numbers into verdicts.
- The placement constraints stop real mistakes. An AWS subnet lives in one zone and a GCP subnet in one region. If an AWS subnet were placed in a region, a subnet outage would not be a zone outage, and the zone failure would be missed. If a GCP subnet were placed in a zone, one zone's failure would stop a subnet that instances in other zones can use. The parent of a subnet is limited to a VPC by type name.

This revises the earlier policy of "no SLA, no preset" for `Network`. `aws.InternetGateway` is a `Component`. It is included without a value for the same reason (a VPC component, located in a region), but a `Component` without a number is `not decided`. Verdicts are decided only when its declaration adds `estimate`, or `mtbf` and `mttr`.

A `Network` without a number also stops together with its domain under `--basis sla`. A zone or region cannot carry an `sla`, so the availability of a flow through a subnet is `not decided (no figure for Az1, ...)` under `--basis sla`. The same holds without types ([samples/network/shop-network-aws.infra](../samples/network/shop-network-aws.infra)).

### SLAs for redundant configurations

The following SLAs are promises about a whole configuration in which the customer places several links or tunnels, not about one resource. The language has no place to write an SLA over a set of links (a `Flow` has no `sla`, and the members of a role are components). No mechanism is built, and these are not types.

- Direct Connect Multi-Site Redundant (99.99) and Multi-Site Non-Redundant (99.9). They are the availability of a set of connections (a Deployment) across two or more locations. The conditions include a support contract and a configuration review.
- Cloud Interconnect production-level (99.99) and non-critical (99.9). One Dedicated Interconnect connection, or several in one edge availability domain, has "No SLA".
- "HA VPN used only over Cloud Interconnect for non-critical applications" (99.9). The value is decided by the configuration of the underlying Interconnect.

`aws.DirectConnect` carries only the row where the page measures one resource (Single Connection SLA, 95.0). `gcp.HaVpn` carries the 99.99 for one HA VPN gateway (with tunnels on both interfaces), which is what the page measures. Placing two tunnels as separate `Link`s at 99.99 each would double count. One gateway is one `HaVpn`.

### Open decisions

- **A language change to write an SLA over a set of links.** For example, a type that bundles `Link`s (putting links in a `Role`, writing `sla` on a `Flow`, or adding a new `Deployment`). Until it is decided, a redundant configuration's value is either written in the model or left out. Writing Direct Connect as two `DirectConnect`s (95.0 each, sharing no other event) gives 99.75% under `--basis sla`. That is a different number from the vendor's promise of 99.9 or 99.99, and it does not check that the configuration's conditions hold.
- **An `import` alias (decided in T3).** `aws.Subnet` and `gcp.Subnet` had the same name, so a model could not import both. No alias syntax is added. `gcp.Subnet` is renamed to `gcp.Subnetwork`. A test checks that type names do not overlap between built-in modules ([terraform.md](./terraform.md#type-name-clash)).
- **How to place Transit Gateway Multi-AZ.** The 99.99 depends on the customer's configuration: attachments in two or more AZs. ELB Multi-AZ turned this condition into a role. A Transit Gateway is measured as one resource, and a role cannot be a hop. So it is a `Component`. Choosing the type's name states that the condition holds.
- **Transit Gateway attachments.** [network.md](./network.md#additions-to-the-language) describes the Transit Gateway route table as a `Network` and attachments as `Link`s. Written that way, every attachment without a number gives `not decided`. So the preset makes the gateway one component and attaches VPCs with `attaches`. A model can still write attachments as `Link`s.
- **The mapping stage from Terraform.** The mapping of `google_compute_ha_vpn_gateway` and `google_compute_vpn_tunnel` onto one `HaVpn`, and of `aws_dx_connection` and a LAG onto one `DirectConnect`, is for that stage to decide.
- **HA VPN for non-critical use.** `HaVpn` is the production row. For a non-critical 99.9 configuration, write `sla: 99.9` in the declaration.

## Bundled presets

There are 36 in `aws`, 38 in `gcp` and 3 in `cloudflare`. All values except the `aws` and `gcp` network types were checked on 2026-12-03 against text fetched from each vendor's SLA page. The network types and the `cloudflare` types were checked on 2026-12-04. The `cloudflare` types are defined in [cloudflare.md](./cloudflare.md#c1-built-in-module-cloudflare). `infracle presets` lists them. The quote and URL for each value, and the services left out with reasons, are in [presets/SOURCES.md](../presets/SOURCES.md).

- Where the contract requires a placement across zones or regions, the preset is `extends Role`. Examples: EC2 per region, ELB, RDS, Aurora, ElastiCache Multi-AZ, Compute Engine multi-zone, Cloud SQL HA, DynamoDB global tables, Spanner and Firestore multi-region.
- Managed services measured per region or per project with no zone condition are `extends Component`. Examples: DynamoDB, S3, Lambda, Cloud Run, Pub/Sub, Cloud Storage, Cloud NAT. If you place these in a zone domain with `in`, they absorb that zone under `--basis sla`. Place them in a region domain.
- Some AWS pages show the commitment only in a credit table. The X in the first "Less than X%" row was read as the committed value.
- The GCP tables are the "Cloud Regions (excluding Stockholm)" values. Stockholm and GovCloud values are not included.
- Route 53 and Cloud DNS have `sla = 100`, and so do Cloudflare's `BusinessProxy` and `EnterpriseProxy`. Under `--basis sla` they are events that never fail. So `avail`, `impact` and `verify` warn `PerfectSla` under `--basis sla` for each such event the checked item depends on ([cloudflare.md](./cloudflare.md#warning-for-a-100-sla)).
- Only the network types (section above) have `extends Link` and `extends Network`.
- Left out: configurations excluded from the SLA (Cloud SQL single zone, shared core), configurations with no value on the page (Memorystore Basic Tier), and old-generation or unrepresentative ones (ElastiCache previous-generation Multi-AZ, Pub/Sub Lite, and so on).

## CLI

`infracle presets [<module>]` lists the built-in `interface`s. Without a module it lists all of them. Each line has `<module>.<name>`, the `extends` target, the label, the defaults as `name = value`, `source` and `asOf`.

## Verification

- Expansion equivalence: a model that uses type annotations and a model that writes the same values directly give the same output for `check`, `avail`, `cuts` and `verify` under both bases.
- The output of existing samples and of the files for checking does not change by a single byte.
- For each network type, a correct placement, parent and `type` gives 0 diagnostics, and a single mistake gives exactly 1 (`crates/infracle-cli/tests/network_presets.rs`). Each type's value becomes the availability of a flow under `--basis sla`.
- Every built-in module loads without diagnostics. Every built-in `interface` has `source` and `asOf`, and `asOf` parses as a date.
- Example errors: an undefined type, an unimported type name, an unknown module, an `import` of a name the module lacks, an overlapping name, a field the type lacks, and a type error in an inherited value. Each gives one diagnostic.
