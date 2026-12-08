# aws-3tier-asg: what an architect expects

Written before any infracle output was seen.

## Components and placement

- E1. Region ap-northeast-1 with zones 1a and 1c.
- E2. One VPC in the region. A public and a private subnet in each zone.
- E3. One internet gateway: regional, attached to the VPC and the internet.
- E4. One NAT gateway per zone, each in its zone's public subnet.
- E5. Each private subnet's default route goes to its own zone's NAT. Public subnets route to the IGW.
- E6. The ALB is regional and sits in both public subnets.
- E7. The app tier is an Auto Scaling group across both private subnets (min 2, desired 2). It is the ALB target group's membership. Instances are not in the state, but the ASG is. The model should show an app tier with members (or a stand-in) in 1a and 1c, needing at least 1.
- E8. The RDS PostgreSQL instance is Multi-AZ: primary in 1a, standby in 1c, synchronous, automatic failover. Each member attaches to its own zone's private subnet.
- E9. Security groups: ALB open to 0.0.0.0/0 on 443; app only from the ALB SG; DB only from the app SG.

## Redundancy

- E10. App tier: N-of-M, needs 1 of 2 zones.
- E11. Database: failover, 1 of 2.
- E12. NAT: one per zone, not shared. Egress from app in 1a depends on NAT a only.

## Single points of failure

- E13. The region, the IGW (regional and AWS-managed, but a single resource), the ALB (regional) and the VPC are single resources. An architect treats them as managed and regional, not as zonal SPOFs. No zone-level SPOF should exist.

## Request paths

- E14. User (internet) -> IGW -> ALB (public subnets) -> app (private subnets) -> RDS primary.
- E15. App egress to an external API: private subnet -> NAT (same zone) -> public subnet -> IGW -> internet.

## Zone loss

- E16. Losing 1a: the ALB keeps serving from 1c, the ASG keeps an instance in 1c, RDS fails over to 1c, and egress from 1c uses NAT c. The service survives.
- E17. Losing 1c: symmetric, survives.

## Diagram

- E18. Placement view: zones 1a and 1c each hold their subnets, NAT, app member and DB member. ALB, IGW and VPC sit at region level. Roles for app and DB show "1 of 2".
- E19. Network view: VPC containing four subnets; ALB spanning the public ones; NAT in each public subnet; private -> NAT routes; IGW to internet.
- E20. Architecture view: left to right, user -> ALB -> app -> DB, with no SPOF marked inside a zone.
