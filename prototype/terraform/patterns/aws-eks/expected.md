# aws-eks: what an architect expects

Written before looking at any infracle output.

## Components and placement

| # | Component | Where | Notes |
|---|---|---|---|
| E1 | Region ap-northeast-1, zones 1a, 1c, 1d | region / zone | |
| E2 | VPC `shop` (10.20.0.0/16), built in the child module `module.network` | region | the module must not lose or rename anything that matters |
| E3 | Public subnet and private subnet in each of the 3 zones | zone | |
| E4 | Internet gateway | region | |
| E5 | NAT gateway per zone, in that zone's public subnet; each private subnet routes 0.0.0.0/0 to its own zone's NAT | zone | |
| E6 | EKS control plane `shop` | region (AWS runs it across 3 AZs; managed, 99.95% SLA) | attached to the 3 private subnets |
| E7 | Managed node group `system` (3..6 nodes) across the 3 private subnets | the 3 zones | an Auto Scaling group; survives one zone |
| E8 | Managed node group `app` (3..12 nodes) across the 3 private subnets | the 3 zones | same |
| E9 | Internet-facing NLB in the 3 public subnets, cross-zone on | region (one node per zone) | |
| E10 | NLB target group (IP targets = pods) | role, N-of-M over the app nodes | the controller registers the pods, not Terraform |

## Request paths

- E11 User → NLB → target group → pods on the `app` node group (in the private subnets of all 3 zones).
- E12 Node / pod → internet (image pulls, external APIs): private subnet → NAT of the same zone → IGW → internet.
- E13 Nodes → EKS API endpoint (control plane): within the VPC.

## Redundancy and single points of failure

- E14 Losing one zone: the NLB keeps serving from the other 2 zones; each node group keeps nodes in 2 zones; the control plane survives; egress from surviving zones uses their own NATs. The service survives.
- E15 Losing one NAT: only egress from that zone fails; nodes in other zones keep egress. Not a service SPOF.
- E16 Single points of failure: region, IGW (regional managed), the internet, the NLB as one logical regional thing, the EKS control plane as one managed thing.

## Diagram expectations

- E17 Placement view: 3 zones, each with a public and a private subnet, a NAT and a share of each node group; control plane and NLB in the region.
- E18 Network view: VPC with 6 subnets; IGW; NATs attached to public subnets; NLB attached to public subnets; node groups attached to private subnets.
- E19 Architecture view: user → NLB → app node group (3 zones) → NAT (per zone) → IGW → internet; NLB marked as a regional SPOF; NATs marked only as per-zone-flow SPOFs; no zone marked as a SPOF.
