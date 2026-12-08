# aws-ecs-aurora-redis: what an architect expects

Written before any infracle output was seen.

## Components and placement

- E1. Region ap-northeast-1, zones 1a and 1c.
- E2. One VPC; a public and a private subnet per zone.
- E3. One regional IGW; one NAT gateway per zone in its public subnet; each private subnet routes to its own zone's NAT.
- E4. Regional internet-facing ALB in both public subnets; one IP target group.
- E5. ECS Fargate service, desired 2, awsvpc, spread over both private subnets, registered in the target group. Tasks are not in the state, but the service and its subnets are. The model should show an app tier with a member (or stand-in) per zone, needing 1.
- E6. Aurora PostgreSQL cluster: writer instance in 1a, reader in 1c. Aurora fails over by promoting the reader. Storage is regional (spans 3 AZs). The model should show a failover role, 1 of 2, primary in 1a.
- E7. ElastiCache Redis replication group: 2 nodes (primary + replica) in 1a and 1c, automatic failover on, Multi-AZ. The model should show a failover role, 1 of 2.
- E8. Security groups: ALB open to the world; tasks only from the ALB; DB and cache only from tasks.

## Redundancy

- E9. App: 1 of 2 (per zone).
- E10. Aurora: failover, 1 of 2 (writer/reader). Replication is synchronous at the storage layer (RPO ~0).
- E11. Redis: failover, 1 of 2. Replication is asynchronous.
- E12. NAT: one per zone.

## Single points of failure

- E13. No zone-level SPOF. Region, VPC, IGW and ALB are regional managed resources.

## Request paths

- E14. User -> IGW -> ALB -> Fargate task -> Aurora writer, and -> Redis primary.
- E15. Task egress (for example pulling images from ECR or calling an external API) goes via the same-zone NAT.

## Zone loss

- E16. Lose 1a: the ALB serves from 1c; the task runs in 1c; Aurora promotes the reader in 1c; Redis promotes the replica in 1c; egress goes via NAT c. Survives.
- E17. Lose 1c: survives without failover.

## Diagram

- E18. Placement view: each zone holds a task, an Aurora instance, a Redis node and a NAT. Three roles (app 1 of 2, Aurora failover 1 of 2, Redis failover 1 of 2).
- E19. Network view: tasks, Aurora and Redis nodes in the private subnets.
- E20. Architecture view: user -> ALB -> app -> (Aurora, Redis), no zone SPOF.
