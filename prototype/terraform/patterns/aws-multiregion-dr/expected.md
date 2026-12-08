# aws-multiregion-dr: what an architect expects

Written before any infracle output was read.

## System

A web application in two regions. The primary is ap-northeast-1 (Tokyo). The standby is
ap-northeast-3 (Osaka). A module `site` builds each region: a VPC with public and private
subnets in 2 AZs, an internet gateway, one NAT gateway per AZ, an internet-facing ALB, and 2 EC2
instances (one per AZ) in a target group. Route 53 holds `app.example.jp` as a failover record
pair: PRIMARY points at the Tokyo ALB, SECONDARY at the Osaka ALB. Each record has a health
check on its ALB. RDS PostgreSQL runs in Tokyo, Multi-AZ. A cross-region read replica runs in
Osaka (asynchronous replication). The app in Osaka reads the replica. Writes need a manual
promotion of the replica. Provider aliases are `aws.primary` and `aws.standby`.

## Components and where they sit

| # | Component | Placement |
|---|---|---|
| E1 | 2 regions | ap-northeast-1 with zones 1a and 1c; ap-northeast-3 with zones 3a and 3b |
| E2 | VPC, 4 subnets, IGW, 2 NAT per region | Each in its own region. Subnets and NATs in their zones. |
| E3 | ALB per region | Region-level (spans its 2 public subnets). |
| E4 | 2 EC2 instances per region | One per zone, private subnets, in the region's target group. |
| E5 | RDS primary (Multi-AZ) | Tokyo. Primary in 1a, standby in 1c. Synchronous within the region. |
| E6 | RDS cross-region read replica | Osaka, one zone (3a). Asynchronous from the Tokyo primary. |
| E7 | Route 53 failover records and 2 health checks | Global. |

## Redundancy

- E8: Within each region, the target group is 1-of-2 instances across 2 zones.
- E9: RDS in Tokyo is a failover pair (Multi-AZ), 1 of 2, synchronous, automatic.
- E10: Across regions, the entry is a DNS failover. Route 53 sends traffic to Osaka when the
  Tokyo health check fails. This is automatic for reads of the DNS name, after the TTL and
  health-check delay.
- E11: The database across regions is NOT automatic. The replica is asynchronous (RPO > 0) and
  read-only. Promotion is a manual step. After a Tokyo region loss, writes stay down until an
  operator promotes the replica (RTO = the operator's time).
- E12: Each region's egress is per zone (one NAT per AZ). Losing one zone does not stop
  egress from the other zone.

## Single points of failure

- E13: Route 53 (global) is a single point of failure for the entry.
- E14: For writes, the Tokyo region is a single point of failure until promotion.
- E15: The Osaka replica is a single instance in one zone. It is a single point of failure for
  the Osaka side's database (this matters only after Tokyo is lost).
- E16: Each ALB is region-level. Losing one region's ALB fails over by DNS.

## Request paths

- E17: user (internet) → Route 53 → Tokyo ALB → Tokyo instance → RDS primary (Tokyo).
- E18: After DNS failover: user → Route 53 → Osaka ALB → Osaka instance → Osaka replica
  (read-only until promoted).
- E19: Replication: RDS primary (Tokyo) → replica (Osaka), asynchronous.

## Egress

- E20: Instances in private subnets go out through the NAT of their own zone, then the IGW.

## Loss of one zone

- E21: Losing ap-northeast-1a: Tokyo keeps serving (instance in 1c, RDS fails over to 1c).
  The service survives.

## Loss of a region

- E22: Losing ap-northeast-1: reads survive after the DNS failover to Osaka. Writes do not
  survive until manual promotion. An architect would mark "survives region loss" as
  conditional: only with failover, and with data loss bounded by the replication lag.
- E23: Losing ap-northeast-3: nothing changes for users (Osaka is standby).
