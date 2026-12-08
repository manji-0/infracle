# aws-single-nat: findings

Headline: the best result of the three. The cross-zone egress dependency comes straight from the generated routes. Zone 1a and the NAT are correctly the SPOFs.

| # | expectation | produced | verdict |
|---|---|---|---|
| E1-E3 | region, zones, VPC, subnets, IGW | as aws-3tier-asg | ok |
| E4 | one NAT in public a, zone 1a | `NatGatewayNat: NatGateway = { in: ApNortheast1a, attaches: [SubnetPublicA] }` | ok |
| E5 | both private subnets -> that NAT | `SubnetPrivateA/C ... routes: { default: NatGatewayNat }` | ok |
| E6 | ALB | as aws-3tier-asg; off the availability path without a hand-written role | ok (placement) |
| E7 | 2 EC2 in the target group | `InstanceAppA: Ec2Instance = { in: ApNortheast1a, attaches: [SubnetPrivateA], guardedBy: [SecurityGroupApp], fulfils: [LbTargetGroupApp] }` | ok (zone written for the mock) |
| E8-E11 | RDS, app 1 of 2, DB failover, no egress redundancy | PayA and PayC both cut by `{NatGatewayNat}` | ok |
| E12 | NAT is a SPOF | Checkout cut `{NatGatewayNat}`, red `SPOF` | ok |
| E13 | zone 1a is a SPOF for app 1c's egress | PayC cuts `{ApNortheast1a}`; `survives(PayC, LoseA): unmet`; paths `SubnetPrivateC -> NatGatewayNat -> SubnetPublicA -> ...` | ok |
| E14 | inbound has no zone SPOF | intent-inbound.infra: `survives(Browse, LoseA): met` | ok |
| E15-E16 | inbound path; egress crosses zones | LbApp -> both instances; InstanceAppC -> NatGatewayNat drawn into the 1a box | ok (after the hand-written Ingress role) |
| E17 | lose 1a: checkout down | `survives(Checkout, LoseA): unmet`. It needed an `override` of both EC2 declarations to add `requires: [PayX]`: a Flow cannot be `fulfils`, and the requirement on the instance leaks into every service using the target group | ok, with language friction |
| E18 | lose 1c: survives | met | ok |
| E19 | network view | both private subnets point at the one NAT; the empty SubnetPublicC renders as a label on the VPC border | ok (minor layout defect) |
| E20 | NAT and 1a SPOF, inbound clean | red NAT inside the red 1a box | ok |

Gaps: no direct way to say "egress from whichever instance is serving" (gap: language); the ALB is off the availability path.
