# aws-tgw-hub-spoke: findings

Headline: placement imports correctly (VPCs, subnets, NATs, IGW, TGW as `TransitGatewayMultiAz` with all 6 attachment subnets), but no TGW route is imported, so every spoke flow is `Unreachable` and check, verify and all three diagrams exit 1. After a hand repair, the single-component TGW loses AZ affinity and gives an optimistic verdict.

| # | Expectation | infracle | Verdict |
|---|---|---|---|
| E1 | region, zones 1a/1c | `ApNortheast1a: Zone = { in: ApNortheast1 }` | ok |
| E2 | spoke VPCs and subnets | VpcSpokeApp1/2, SubnetSpokeApp1A..2C, correct zone and partOf, no `routes` | ok (placement) |
| E3 | egress VPC | public subnets `default: InternetGatewayEgress`, TGW subnets `default: NatGatewayEgressA/C` | ok |
| E4 | 4 instances | `InstanceAppApp1A: Ec2Instance = { in: ApNortheast1a, attaches: [SubnetSpokeApp1A] }` etc. | ok |
| E5 | TGW, regional, multi-AZ | `Ec2TransitGatewayHub: TransitGatewayMultiAz = { in: ApNortheast1 }` | ok |
| E6 | attachments folded into the TGW | `attaches: [` 6 subnets `]` | ok |
| E7 | NAT per AZ | `NatGatewayEgressA = { in: ApNortheast1a, attaches: [SubnetEgressPublicA] }` | ok |
| E8 | IGW | `attaches: [VpcEgress, Internet]` | ok |
| E9 | VPN on the TGW | note `ends on a Transit Gateway, not on a VPC; not modeled yet` | out of scope (terraform.md, "What is not modeled"); expressible by hand |
| E10 | customer gateway | note `no VPN connection ends on a VPC through it` | out of scope |
| E11 | spoke -> TGW -> NAT -> IGW | spokes have no routes; `error[Unreachable]: flow App1AOut ... routing runs out at SubnetSpokeApp1A` | out of scope by the letter (terraform.md, "Route rules", condition 3); the missing per-subnet notes are gap: import |
| E12 | east-west between spokes | Unreachable | out of scope |
| E13 | spoke -> on-premises | Unreachable | out of scope |
| E14 | no inbound path to a spoke | Internet.routes names only the egress public subnets | ok |
| E15 | AZ affinity on egress | single TGW: `survives(App1AOut, LoseNatA): met`; per-zone TGW probe: `unmet` | gap: import (TGW shape) |
| E16 | egress SPOFs: region, TGW, IGW | {ApNortheast1} {Ec2TransitGatewayHub} {InternetGatewayEgress} | ok after hand repair |
| E17 | on-prem SPOFs: TGW, VPN | {Ec2TransitGatewayHub} {VpnOnprem} | ok after hand repair |
| E18 | losing 1a keeps the 1c side | `survives(Platform, LoseAz1a)` met | ok after hand repair |
| E19 | placement | correct, a very wide single row | gap: diagram (readability) |
| E20 | network view | attach lines reach all 6 subnets; empty egress-TGW subnet subgraphs float as labels | gap: diagram (empty subgraphs) |
| E21 | architecture view | TGW, IGW, VPN SPOF correctly; NAT -> TGW back edges, missing NAT C -> IGW; zones marked strong SPOF while zone tolerance is met | gap: diagram |

Ranked gaps:
1. TGW AZ affinity is lost (optimistic verdict). Repro: intent-user-fix.infra, then `infracle verify probe-affinity.infra`: `survives(App1AOut, LoseNatA): met`; probe-per-zone-tgw.infra gives `unmet`. The AWS behavior (appliance mode off keeps traffic in the source AZ) is from the AWS docs, not measured.
2. Central egress (`0.0.0.0/0 -> tgw`) is not imported, and one `aws_ec2_transit_gateway_route` drops every TGW route with one note on the TGW and none per subnet (terraform.md:403 promises per-subnet notes). control-no-tgw-routes/ shows the per-subnet notes without that resource.
3. Architecture view: TGW paths bounce through all attached subnets (32 paths per flow); transitive reduction then drops NAT C -> IGW.
4. Empty subgraphs render as borderless labels.
