# aws-single-az: what an architect expects

Written before looking at any infracle output.

## Components and placement

| # | Component | Where | Notes |
|---|---|---|---|
| E1 | Region ap-northeast-1, zone 1a (and 1c, only as a subnet-group subnet) | region / zone | |
| E2 | VPC `main` | region | |
| E3 | Public subnet 1a, private subnet 1a | zone 1a | |
| E4 | Private subnet 1c that exists only because RDS demands a 2-AZ subnet group; nothing runs in it | zone 1c | must not make the DB look 2-AZ |
| E5 | Internet gateway | region | |
| E6 | Web server EC2 (with EIP) in the public subnet | zone 1a | |
| E7 | Bastion EC2 with a public IP in the public subnet | zone 1a | |
| E8 | RDS PostgreSQL, single-AZ, in 1a | zone 1a | no standby |
| E9 | Security groups: web (80/443 from anywhere, 22 from bastion), bastion (22 from the office 198.51.100.0/24), db (5432 from web and bastion) | | |

## Request paths

- E10 User (internet) → IGW → public subnet → web server.
- E11 Web → RDS: public subnet 1a → private subnet 1a (VPC local).
- E12 Admin (office) → internet → IGW → bastion; bastion → web (ssh), bastion → db.
- E13 No path from the internet to the database (no public route into the private subnet, and the SG admits only web and bastion).

## Redundancy and single points of failure

- E14 Everything is a single point: the web server, the database, zone 1a, the IGW, the region, the internet.
- E15 Losing zone 1a takes the service down (both user → web and web → db fail).
- E16 Losing zone 1c changes nothing (the spare subnet carries nothing).
- E17 The bastion is not on the user request path: losing it does not stop the service.

## Diagram expectations

- E18 Placement view: zone 1a holds both subnets, the web server, the bastion and the DB; zone 1c holds only the spare subnet.
- E19 Network view: one VPC, a public subnet with an IGW route, private subnets without an internet route.
- E20 Architecture view: internet → IGW → web → DB in a straight line, all marked SPOF, zone 1a marked SPOF; the bastion shown off the request path.
