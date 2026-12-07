# Expected model: gcp-cloudrun-sql

Written before running infracle.

## Components and placement

| Component | Where | Notes |
|---|---|---|
| Global forwarding rule + HTTPS proxy + URL map | global | external, attached to the Internet |
| Backend service `api` | global | its one backend is the serverless NEG |
| Serverless NEG `api-neg` | asia-northeast1 | points at the Cloud Run service; not a failure point of its own |
| Cloud Run service `api` | asia-northeast1 (regional; Google spreads instances over zones) | min 2 instances; ingress only from the internal LB path |
| VPC `app`, subnet `run-egress` | VPC global; subnet in asia-northeast1 | Cloud Run attaches to the subnet (Direct VPC egress, ALL_TRAFFIC) |
| Cloud NAT `nat` | asia-northeast1, serves `run-egress` | the only way out to the Internet for Cloud Run |
| Cloud SQL `main` | primary asia-northeast1-a, standby asia-northeast1-c, sync, ~60 s failover | private IP only |
| Memorystore `cache` STANDARD_HA | primary asia-northeast1-a, replica asia-northeast1-c, automatic failover | private (PSA) |

## Redundancy

- Cloud Run is regional: zone loss does not stop it; region loss does.
- Cloud SQL: failover between zones a and c.
- Redis: failover between zones a and c (Standard tier replication is asynchronous).
- The LB is global.

## Single points of failure

- Region asia-northeast1: everything (Cloud Run, SQL, Redis, NAT) is in one region.
- Global LB (single component).
- Cloud NAT for Cloud Run's Internet egress (regional, single).
- Cloud Run service itself (one regional service).

## Request paths

1. User (Internet) -> global LB -> backend service -> NEG -> Cloud Run `api`.
2. Cloud Run -> Cloud SQL (private IP through the VPC subnet).
3. Cloud Run -> Redis (private IP through the VPC subnet).
4. Cloud Run -> external API on the Internet via subnet `run-egress` -> Cloud NAT -> Internet.

## What should survive

- Loss of asia-northeast1-a: Cloud Run up; SQL fails over to c; Redis fails over to c; service up.
- Loss of asia-northeast1: service down (single-region design).

## What a faithful diagram should show

- Architecture: Internet -> LB (global) -> Cloud Run (in the region box) -> SQL primary (zone a)
  with replica (zone c), Redis primary (zone a) with replica (zone c); Cloud Run -> NAT -> Internet.
- The region should stand out as the single point of failure.
