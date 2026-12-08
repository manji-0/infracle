# aws-tgw-hub-spoke: what an architect expects

Written before looking at any infracle output.

## Components and placement

| # | Component | Where | Notes |
|---|---|---|---|
| E1 | Region ap-northeast-1, zones 1a and 1c | region / zone | |
| E2 | Spoke VPCs `app1` (10.1.0.0/16), `app2` (10.2.0.0/16) | region | private subnets only, one per AZ |
| E3 | Egress VPC (10.0.0.0/16) | region | public subnets 1a/1c, TGW-attachment subnets 1a/1c |
| E4 | Four app instances, one per spoke per AZ | zone of their subnet | |
| E5 | Transit Gateway `hub` | region, multi-AZ | every VPC attachment has subnets in 1a and 1c, so it is zone-redundant (99.99% SLA type) |
| E6 | Three VPC attachments (app1, app2, egress) | folded into the TGW | each spans 1a and 1c |
| E7 | NAT gateway per AZ in the egress VPC's public subnets | zone | |
| E8 | Internet gateway on the egress VPC | region | |
| E9 | Site-to-site VPN `onprem` to the customer gateway, terminating on the TGW | region | one connection (two tunnels inside AWS's single resource) |
| E10 | Customer gateway / on-premises network 192.168.0.0/16 | outside AWS | |

## Request paths

- E11 Spoke app → internet: spoke subnet → (0.0.0.0/0) TGW → egress TGW-attachment subnet of the same AZ → NAT of that AZ → egress public subnet → IGW → internet. Return: egress public subnet → (10.x/16) TGW → spoke.
- E12 Spoke app1 → spoke app2 (east-west): spoke subnet → TGW → other spoke subnet (default route table propagation lets the spokes reach each other).
- E13 Spoke app → on-premises 192.168.0.0/16: spoke subnet → TGW → VPN attachment → customer gateway → on-premises network.
- E14 No inbound path from the internet to a spoke (no IGW in a spoke, no public subnet there).

## Redundancy and single points of failure

- E15 Internet egress from a given spoke AZ: the TGW is AZ-redundant. It delivers into the egress attachment subnet of the same AZ (appliance mode off), so the egress path of a 1a source uses NAT 1a. Losing NAT 1a breaks egress of 1a sources only (AZ affinity), not of the whole service.
- E16 Single points of failure for egress: region, the TGW (a managed regional service, one logical thing), the IGW, the internet.
- E17 Single points of failure for on-premises: the TGW, the single VPN connection, the customer gateway (one device).
- E18 Losing zone 1a: the app instances in 1c keep internet egress (via NAT 1c), east-west to the other spoke in 1c, and on-premises access (the VPN is regional). An app in 1a is lost with its zone.

## Diagram expectations

- E19 Placement view: zones 1a and 1c each contain two spoke subnets, the egress subnets, the NAT and the app instances; the TGW, the IGW and the VPN sit in the region; on-premises is outside.
- E20 Network view: the three VPCs as boxes, the TGW connecting all three, the VPN between the TGW and on-premises.
- E21 Architecture view: request path app → TGW → NAT → IGW → internet, and app → TGW → VPN → on-premises; the TGW, the IGW and the VPN marked as SPOFs; the NATs marked only as SPOFs of their AZ's flow.
