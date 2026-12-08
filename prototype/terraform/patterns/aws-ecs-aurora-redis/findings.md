# aws-ecs-aurora-redis: findings

Headline: the import keeps only the network and the ALB. ECS, Aurora and ElastiCache are `// not modeled`. `drift` says `ok` even after the Aurora reader is deleted from the state.

| # | expectation | produced | verdict |
|---|---|---|---|
| E1-E3 | network, NAT per zone | as aws-3tier-asg | ok |
| E4 | ALB, IP target group | `LbApp ... forwardsTo: [LbTargetGroupApp]`; 0 members, `RoleUnderfilled`; the bare import cannot be drawn | see E5 |
| E5 | ECS Fargate, 1 per zone | `// not modeled: aws_ecs_service.app`, `aws_ecs_cluster.main`, `aws_ecs_task_definition.app`; `network_configuration.subnets` and `load_balancer.target_group_arn` unused | out of scope; presets `EcsTask`, `EcsMultiAz` exist but the import does not use them |
| E6 | Aurora writer 1a, reader 1c, failover | `// not modeled: aws_rds_cluster.main`, `aws_rds_cluster_instance.main[...]` | out of scope; preset `AuroraMultiAz` exists |
| E7 | Redis 2 nodes, automatic failover | `// not modeled: aws_elasticache_replication_group.main`; hand-written `ElastiCacheMultiAz` needs `mode: "failover"` and `maxLag` | out of scope |
| E8 | security groups | Task, Db, Cache firewalls generated (Db and Cache allow Task); Db and Cache guard nothing, no warning | ok / orphaned |
| E9-E12 | redundancy | with hand-written members: cuts `{TaskA,TaskC}`, `{Reader,Writer}`, `{CacheA,CacheC}`, `{NatA,NatC}` | ok |
| E13 | no zone SPOF | size-1 cuts `{ApNortheast1} {Ecr} {InternetGatewayIgw} {LbApp}` | ok |
| E14-E17 | paths, zone loss | `survives(Orders, LoseA/LoseC): met`; `tolerates(Orders,1).over("zone"): met` | ok |
| drift | model tracks the state | `drift` ok; deleting `aws_rds_cluster_instance.main["reader"]` from the state still gives ok, exit 0; `terraform: "aws_rds_cluster.main"` on a hand-written role is accepted silently | gap: import (drift is blind off the mapping table) |
| E18-E20 | diagrams | Orders -> LbApp -> tasks, -> writer and cache primary, replica edges, NATs orange | ok |

Gaps ranked:
1. The data and app tiers are absent from the import, and `drift` stays green when they change.
2. ECS, Aurora and ElastiCache presets exist, but the import never uses them.
3. ALB and app -> DB problems as in aws-3tier-asg.
4. `import` must come before `extends` (`error[Syntax]`). The example in terraform-flow.md does not show an `import` line.

Numbers assumed: `switchover: 30s` (Aurora), `switchover: 60s` and `maxLag: 1s` (Redis).
