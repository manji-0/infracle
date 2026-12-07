# Expected model: gcp-global-lb-2region

Written before running infracle.

## Components and placement

| Component | Where | Notes |
|---|---|---|
| Global forwarding rule + HTTPS proxy + URL map | global (no region, no zone) | one logical LB; Google runs it on its edge. Attached to the Internet. |
| Backend service `web` | global role | members are the VMs of both MIGs; needs 1 of them |
| MIG `web-tokyo` | asia-northeast1, VMs spread over zones a and b (2 VMs) | instances are not in the state |
| MIG `web-osaka` | asia-northeast2, VMs over zones a and b (2 VMs) | instances are not in the state |
| VPC `shop` | global | |
| Subnet `web-tokyo`, `web-osaka` | one per region | |
| Cloud NAT `nat-tokyo`, `nat-osaka` | one per region, serves all subnets of its region | |
| Cloud SQL `orders` | primary asia-northeast1-a, standby asia-northeast1-b, synchronous, about 60 s failover | private IP only, no public IP |

## Redundancy

- The web tier is 1 of 4 VMs over 4 zones in 2 regions. The global LB sends traffic to any healthy region.
- Cloud SQL fails over between zones a and b of asia-northeast1 only.
- Each region's NAT serves only that region's VMs.

## Single points of failure

- Global LB (one forwarding rule; Google's SLA covers it, but in a model it is one component).
- Cloud SQL as a whole lives in asia-northeast1. Loss of asia-northeast1 (the region) stops every
  request path that needs the database, even though the Osaka web VMs are still up.
- The VPC network is global and is shared, but it has no figure; it is not a failure point on its own.

## Request paths

1. User (Internet) -> global forwarding rule -> backend service -> a VM in Tokyo or Osaka.
2. VM (either region) -> Cloud SQL private IP (via the VPC; Osaka crosses regions inside the VPC).
3. VM -> external API over the Internet through its own region's Cloud NAT.

## Egress

- Tokyo VMs egress via nat-tokyo; Osaka VMs egress via nat-osaka. Neither falls back to the other.

## What should survive

- Loss of one zone (asia-northeast1-a): web stays up (3 VMs left); Cloud SQL fails over to b; the
  service survives.
- Loss of asia-northeast1 (region): web serving via Osaka survives, but anything that needs the
  database is down. A service "user -> web -> database" does not survive.
- Loss of asia-northeast2: everything survives on Tokyo.
- Egress from an Osaka VM does not survive loss of nat-osaka or of asia-northeast2.

## What a faithful diagram should show

- Architecture view: Internet/user -> LB (global, outside any region box) -> web VMs in two region
  boxes -> Cloud SQL primary in Tokyo zone a, standby in zone b. LB should not be a SPOF of a region.
  Cloud SQL / region asia-northeast1 should stand out as the SPOF of the DB-dependent service.
- Placement view: two region boxes with zones; NAT per region; SQL members in zones a and b.
- Network view: VPC with two subnets; NAT as each subnet's default route; LB attached to Internet
  and to both subnets.
