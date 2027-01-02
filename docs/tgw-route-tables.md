# Transit Gateway route tables in the Terraform import (P41)

<!-- derived-from ./forwarding.md#n4-a-route-table-chosen-by-the-attachment -->
<!-- constrained-by ./terraform.md#t2-hybrid-connections-and-vpc-to-vpc -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->

Status: implemented (2026-12-17). The user took every recommended Decision. What the implementation changed is in [Implemented](#implemented).

## The problem

The import models a Transit Gateway only when its default route table is proven to connect every attachment to every other ([terraform.md](./terraform.md#route-rules), the three conditions). One `aws_ec2_transit_gateway_route` anywhere in the state breaks condition 3, and then no subnet route names the gateway. In [`aws-tgw-hub-spoke`](../prototype/terraform/patterns/aws-tgw-hub-spoke/findings.md) one static route `0.0.0.0/0 → egress attachment` on the default table is enough to make every spoke flow `Unreachable` (E11, E12). Centralized egress and inspection VPCs, the two documented reasons to touch TGW routes, cannot be imported at all.

Three more defects sit in the same code:

- `custom` is computed over the whole state, so one TGW's route resource blocks every other TGW.
- A blocked TGW leaves one note on itself and none per subnet, against what [terraform.md](./terraform.md#route-rules) promises (findings gap 2).
- The gateway is one component that `attaches` every attachment subnet. A packet that reaches it may leave through any of them, so a path leaves its zone (findings gap 1, an optimistic verdict: `probe-affinity.infra` gives `survives(App1AOut, LoseNatA): met`, the per-zone probe `unmet`).

## What AWS documents

From [tgw-route-tables](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-route-tables.html) and [how-transit-gateways-work](https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html), read 2026-12-17:

| Rule | Quote |
|---|---|
| One table per attachment | "An attachment can be associated with a single route table." |
| Propagation to several | "An attachment can propagate its routes to one or more route tables." |
| What a VPC propagates | "For a VPC attachment, the CIDR blocks of the VPC are propagated to the transit gateway route table." |
| Static beats propagated | "When a static route and a propagated route have the same destination, the static route has the higher priority" |
| Longest prefix | the evaluation starts with "The most specific route for the destination address." |
| Blackhole | "a blackhole route ... drops traffic that matches the route." |
| Source zone | "only resources that reside in Availability Zones where there is a transit gateway attachment can reach the transit gateway." |
| Zone affinity | with appliance mode off the gateway keeps traffic "in the originating Availability Zone"; "If traffic is sourced from an Availability Zone that the destination attachment is not present in, AWS Transit Gateway will internally route that traffic to a random Availability Zone where the attachment is present." |

The rule that an arriving packet is looked up in the table its attachment is associated with is still **inferred**, as in [N4](./forwarding.md#n4-a-route-table-chosen-by-the-attachment). The first-hop subnet inside the destination VPC is the attachment's subnet in that zone, whose own route table then applies: that is how the egress VPC sends spoke traffic to its NAT gateways.

## Measured: the N4 form as written today

The N4 example (TGW `Network` with `sla: 99.99`, two tables, three attachment `Link`s with no numbers) gives the path that was designed, `SpokeA -> AttA -> RtSpokes -> AttI -> InspVpc -> Fw -> InspOut -> AttI -> RtInsp -> AttB -> SpokeB`, but `avail --basis sla` is `not decided (no figure for AttA, AttB, AttI)`. AWS publishes no figure for an attachment: the SLA page measures the gateway, and its Multi-AZ "Unavailable" counts failed attempts *through* attachments ([SOURCES.md](../presets/SOURCES.md)). So written as links, every imported TGW with its own tables has no figure. This is the reason the import writes a component today ([presets.md](./presets.md)).

An empty route (`SpokeA: []`, for a blackhole) is `InvalidClause: a route needs at least one hop`.

## Design

### Shape

When a TGW's tables are not the plain default table, the import writes the N4 form:

```ts
const Ec2TransitGatewayHub: TransitGatewayMultiAzNetwork = { in: ApNortheast1 }
const TgwRtDefaultA: Network = { partOf: Ec2TransitGatewayHub, routes: { default: AttEgressA, VpcSpokeApp1: AttSpokeApp1A, VpcSpokeApp2: AttSpokeApp2A } }
const AttSpokeApp1A: Link = { type: "attachment", partOf: Ec2TransitGatewayHub, between: [VpcSpokeApp1, Ec2TransitGatewayHub], entersAt: [TgwRtDefaultA, SubnetSpokeApp1A] }
const AttEgressA: Link = { type: "attachment", partOf: Ec2TransitGatewayHub, between: [VpcEgress, Ec2TransitGatewayHub], entersAt: [TgwRtDefaultA, SubnetEgressTgwA] }
const SubnetSpokeApp1A: Subnet = { ..., routes: { default: AttSpokeApp1A } }
```

(`A` is zone 1a; the 1c copies are the same with `C`. Labels and `terraform:` fields are left out.)

1. **The gateway is a `Network`** with the figure of today's preset, through two new presets `TransitGatewayNetwork` (99.9) and `TransitGatewayMultiAzNetwork` (99.99) that cite the same SLA rows. The Multi-AZ rule is today's: every VPC attachment has subnets in two or more zones.
2. **Each route table is a `Network` `partOf` the gateway**, with no numbers. A network is up only when its parents are, so the gateway's figure covers every table.
3. **Each attachment is a `Link` with no event of its own.** New: a `Link` with `partOf: N` and no numbers fails exactly when `N` fails. It is not a basic event. `N` must be one of its ends (`InvalidClause` otherwise). The figures then equal today's component form: the gateway is one event either way.
4. **`entersAt` takes a list.** Each entry is `partOf` exactly one end (`InvalidClause` otherwise). A packet crossing toward an end lands in the entries under that end; several entries are alternatives, as several hops are. The entry under the VPC end is the attachment's subnet, so the subnet's route table applies next (the egress VPC's NAT route).
5. **Zone affinity by copies.** Every table and every attachment is written once per zone the attachment has a subnet in. The copy for zone `z` lands in the attachment's subnet in `z` and in the table copy for `z`; a table copy for `z` names the destination attachment's copy for `z`, or all its copies when it has no subnet in `z` (AWS's "random Availability Zone": any one of them, read as alternatives). A subnet routes to its own VPC's attachment copy for its zone, and no route is written from a zone with no attachment subnet (today's source-zone rule). The copies add declarations, not events.

6. **`drop` as a route value.** `routes: { VpcSpokeApp2: drop }`: a packet for that destination is dropped and falls to no broader key. It is a route with no path, so a flow whose every path ends there is `Unreachable`. `drop` is a reserved word (a declaration named `drop` is `InvalidClause`, as `default` is for networks), cannot be mixed with hops in one route, and `[]` stays an error. Hand-written models can use it too, for a subnet route to a blackhole.

The plain default-table case (today's three conditions) keeps the component output byte for byte.

### Names

A copy for a zone appends the zone's last letter, upper case, to the name the declaration would get: `Ec2TransitGatewayVpcAttachmentSpokeApp1A` for `aws_ec2_transit_gateway_vpc_attachment.spoke["app1"]` in `ap-northeast-1a`, `Ec2TransitGatewayRouteTableSpokesA` for a table resource. The default route table has no resource and is `<gateway>DefaultTable<zone>`, as `Ec2TransitGatewayHubDefaultTableA`. A clash gets a number, as other generated names do. An attachment read with no affinity (appliance mode) has no suffix.

### Which routes a table gets

For each table, its entries are the static routes whose `transit_gateway_route_table_id` names it, and the CIDR blocks of the VPCs whose attachments propagate to it (`aws_ec2_transit_gateway_route_table_propagation`, or the default-table flags). A static route beats a propagated one of the same CIDR.

Keys are networks, so a table is read per destination network. For each network the import can name as a key (the attached VPCs and their subnets, and the CIDR networks of VPN gateways in the state), the longest-prefix entry decides its hop:

- `0.0.0.0/0` becomes `default`.
- An entry whose CIDR equals a network's `cidr_block` becomes that key. An entry wider than a network (`10.0.0.0/8` over spoke VPCs) becomes a key for each network it is the longest prefix for. This replaces "exact CIDR or note" for TGW routes.
- A blackhole entry becomes `drop` for each network it is the longest prefix for (item 6).
- **Soundness:** if a network's longest-prefix entry cannot be written (an attachment the import does not model, such as a VPN or peering attachment, or an entry that covers only part of the network), the network gets `drop` and a `// note:` (since P75 `uncertain(...)`, by which an attacker may go on and no flow does: [terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). Leaving it out would let a broader key (an ancestor's, or `default`) send the packet where AWS does not; `drop` errs on the pessimistic side.

The subnet side uses the same longest-prefix reading for routes whose target is a TGW: `0.0.0.0/0 → tgw` becomes `default: <attachment copy>`.

### Notes

- A blocked TGW (an attachment with no association, a table the import cannot read) leaves a note on itself **and one per subnet route that names it**.
- Each TGW is decided on its own route resources.

### Drift

Table networks and attachment links are generated declarations. `drift` compares a table's `routes` and `partOf`, and an attachment's `between`, `partOf` and `entersAt`, by the declaration's `terraform:` address. `DriftKind` covers the gateway switching between the component and the network form, and between the Multi-AZ and the single presets.

## Decisions

The user took the recommended option of each (2026-12-17).

**Decision 1: when the network form is written.** Recommended: only for a TGW whose state has a route, table, association or propagation resource of its own, or whose default-table flags are not all on; today's component form otherwise, byte for byte. The other option is the network form always: one form to read, but every existing TGW output changes shape and an `intent.infra` that names the component as a hop breaks.

**Decision 2: an attachment with no event.** Recommended: `partOf: <gateway>` on a `Link` (item 3), named after the existing `partOf` of networks. Other options: `type: "attachment"` alone carries the meaning (an implicit rule tied to a type string), or attachments stay ordinary links and imported TGWs with tables are `not decided`, as peerings are.

**Decision 3: zone affinity.** Recommended: copies per zone (item 5). It closes the optimistic verdict of findings gap 1 at the cost of more declarations (hub-spoke: 2 table copies and 6 attachment copies). The other option is one table and one attachment each, landing in all attachment subnets, with a `// note:` on the gateway that the path may leave its zone.

**Decision 4: scope.** Recommended: VPC attachments only. VPN and Direct Connect attachments on a TGW (findings E9, E13), peering attachments, and Connect attachments stay in notes; the soundness rule keeps their routes from being shadowed by a broader key. Appliance mode (`appliance_mode_support = "enable"`, where AWS pins a flow to one zone for its life) reads as no affinity: those attachments get one copy that lands in all their subnets.

**Decision 5: blackhole routes.** Raised while writing the checks: the common isolation table (`10.0.0.0/8` blackhole next to `0.0.0.0/0 → egress`) cannot be written, and dropping `default` with it loses the egress. Recommended and taken: the route value `drop` (item 6). The other options were reading `[]` as a blackhole (indistinguishable from a forgotten hop) or leaving such tables to notes.

## Checks

Written before the implementation, independent of it:

- **Hub-spoke:** the generated model's `paths` for E11–E13 follow the AWS rules above by hand; its minimal cut sets and the verdicts E14–E18 match `intent-user-fix.infra`, except `survives(App1AOut, LoseNatA)`, which must be `unmet` as in `probe-per-zone-tgw.infra`.
- **Inspection:** a new pattern `aws-tgw-inspection` (two tables, spokes associated with one that sends `0.0.0.0/0` to the inspection attachment, the inspection attachment associated with one that holds the spokes' propagated CIDRs), its state made with `mockstate.py`. The expected path is the N4 path above, per zone.
- **Soundness:** a blackhole of one spoke's CIDR next to `0.0.0.0/0` must leave that spoke unreachable, never reached through `default`.
- The expected `paths`, cut sets and verdicts are in [`prototype/terraform/patterns/p41-checks/`](../prototype/terraform/patterns/p41-checks/run.sh) (`*.expected`, run with `run.sh`). On today's binary every flow there is `Unreachable`.
- **Unchanged:** every existing state imports byte for byte, `samples/terraform-hybrid` included; `import --check` on the new outputs is clean.

## Implemented

<!-- derived-from #design -->

The language, the import and `drift` follow the design above. `p41-checks/run.sh` prints exactly what `hub-spoke.expected` and `isolated.expected` state. `crates/infracle-cli/tests/terraform_tgw_checks.rs` holds the two files and the blackhole to that in every run of the tests. Every other model gives the same `check`, `verify`, `avail` and `paths` as before, and every other state imports byte for byte. `import --check` and `drift` on the two new outputs are clean. Where the design left a point open, or the implementation reads it differently, it is listed here.

- **Labels.** A zone copy's `label` is `<address> (<zone>)`. The default table's is `<gateway address> default route table (<zone>)`. An attachment in appliance mode keeps its address as its label. `drift` pairs copies by label.
- **`terraform` addresses.** Every zone copy writes its resource's address. The default table writes the gateway's. The resolver accepts one address on several declarations only when each is `partOf` a network that a `Link` is also `partOf` (a gateway in the network form), or `partOf` the first declaration of the address (the default table under its gateway). Two subnets with one address are still `InvalidClause`.
- **No `in` on copies.** Table copies and attachment links write no `in`. A table is up when its gateway is, and the gateway carries the region.
- **Blocked gateways.** Besides an attachment with no association or with two, a gateway is blocked when an association, route or propagation names a table not in the state, when an attachment's VPC is not in the state, or when none of its subnets is. A blocked gateway keeps the component form with no route for a flow, a note on it and one per subnet route.
- **A table no attachment is associated with** is not written, with a note: no packet is looked up in it.
- **Unwritable entries.** An entry the import cannot write that is the longest prefix of no network a key can name gets only its note. Two routes of one prefix to different attachments, after a static route has beaten a propagated one, are unwritable too.
- **Subnet side.** A subnet route to the gateway is written for each VPC or subnet of another attachment whose longest prefix in the subnet's table it is, and `default` for `0.0.0.0/0`. A key is left out when the VPC above it, or `default`, already goes to the gateway. A more specific subnet route that sends part of such a network elsewhere does not turn the key into `drop`: the other route keeps its own note. Since P79 it does where that route goes to a peering or a NAT gateway that does not lead there ([terraform.md](./terraform.md#peerings-and-nat-gateways-by-longest-prefix)).
- **Presets.** `TransitGatewayNetwork` and `TransitGatewayMultiAzNetwork` take Japanese labels, as every other preset does. `asOf` is the date the SLA rows were read, 2026-12-04, and `scripts/check-network-preset-sources.py` checks both.
- **`drop` as a name.** A declaration named `drop` is `InvalidClause`, except a `Property`: properties are not built as nodes, and a property is never a route target.
- **A missing zone copy.** A model that writes one copy of an address and leaves out another gets `DriftUnmodeled` for the missing copy, named by its label: the address alone would count as written.
- **Appliance mode and the source zone.** An attachment in appliance mode is still reached only from the zones it has a subnet in, as the source-zone rule says.
- **`drift` bounds.** The bounds line now lists `entersAt` among the compared fields.
- **`tests/terraform.rs`.** Three tests pinned the old output of a gateway whose default table was not proven. They now check the new readings on purpose: a gateway whose attachment does not propagate, or that has a route table of its own, is written as networks; one whose attachment has no association is blocked, with a note per subnet route.
- **Left open.** The inspection pattern of [Checks](#checks) (`aws-tgw-inspection`) was not written: its expectations were to be written before the implementation and independent of it. The language test of the N4 example with `partOf` attachments covers its path and figure.
