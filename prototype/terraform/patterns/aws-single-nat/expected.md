# aws-single-nat: what an architect expects

Written before any infracle output was seen. Same app as aws-3tier-asg, cost-cut.

## Components and placement

- E1. Region ap-northeast-1, zones 1a and 1c.
- E2. One VPC; a public and a private subnet per zone.
- E3. One regional IGW, attached to the VPC and the internet.
- E4. Exactly one NAT gateway, in public subnet a, so in zone 1a.
- E5. Both private subnets (1a and 1c) route 0.0.0.0/0 to that one NAT. They share one route table.
- E6. Regional ALB in both public subnets, forwarding to one target group.
- E7. Two EC2 instances, one per private subnet (1a, 1c), both registered in the target group.
- E8. RDS PostgreSQL Multi-AZ: primary 1a, standby 1c, each on its zone's private subnet.

## Redundancy

- E9. App tier: needs 1 of 2 instances.
- E10. Database: failover, 1 of 2.
- E11. Egress: no redundancy. One NAT in 1a.

## Single points of failure

- E12. NAT gateway a is a single point for all egress, from both zones.
- E13. Zone 1a is a single point for egress from the app in 1c: losing 1a takes NAT a with it, so the surviving app in 1c loses its outbound path. The architect wants to see this cross-zone dependency.
- E14. For the inbound request path (user -> ALB -> app -> DB) there is no zone-level SPOF.

## Request paths

- E15. Inbound: internet -> IGW -> ALB -> instance (either zone) -> DB primary.
- E16. Egress from app 1c: private subnet c -> NAT (in 1a, public subnet a) -> IGW -> internet. The path crosses zones.

## Zone loss

- E17. Lose 1a: inbound checkout survives (app c, DB fails over to c). Egress from app c is lost. A service that needs the payment API is down.
- E18. Lose 1c: everything survives (the NAT is in 1a).

## Diagram

- E19. Network view: both private subnets with a default route to the same NAT in public subnet a. The cross-zone route should be visible.
- E20. Architecture/placement view: NAT a marked as SPOF; zone 1a marked as SPOF for the egress-dependent service; no SPOF marked for the inbound path.
