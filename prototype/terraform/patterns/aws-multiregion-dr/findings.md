# aws-multiregion-dr: findings

Headline: both regions map correctly through a module and provider aliases. The cross-region read replica becomes a standalone `RdsSingleAz` with no link to its source and no note. The language cannot state "in-region sync failover plus cross-region async manual promotion".

| # | Expectation | What infracle produced | Verdict |
|---|---|---|---|
| E1-E2 | 2 regions, 2 AZs each, VPC, NAT per zone, IGW | `OsakaNatGatewayThisB ... in: ApNortheast3b` etc. | ok |
| E3 | ALB | `TokyoLbThis ... forwardsTo: [TokyoLbTargetGroupApp]` | ok |
| E4/E8 | 2 instances per region, 1 of 2 | target group roles with members | ok |
| E5/E9 | RDS Multi-AZ in Tokyo, sync | `RdsMultiAz { switchover: 120s, replication: "sync" }` | ok |
| E6/E19 | async cross-region replica | `DbInstanceReplica: RdsSingleAz = { in: ApNortheast3a }`, no link, no note | gap: import |
| E7 | Route 53 failover records, health checks | `// not modeled:` | out of scope |
| E10 | DNS failover between regions | hand-written `Web: Role { mode: "failover", switchover: 150s }`; `survives(Browse, LoseTokyo): met` | ok (by hand) |
| E11/E22 | writes need manual promotion; replica async | roles cannot nest. A flat 3-member failover role gives `meetsRpo(Order, DestroyTokyo): met (loss 0s ... replication sync)`, `meetsRto ... met (2m)`: wrong. The `backsUp` workaround gives loss 5m, RTO not decided | gap: language |
| E12/E20 | per-zone egress | `survives(PayTokyoC, LoseAz1a): met` | ok |
| E13-E15 | Route 53, Tokyo, Osaka replica SPOFs | as expected | ok |
| E17/E18 | request paths | `TokyoInstanceAppA --> DbInstancePrimaryPrimary` is missing: the reduction runs through the drawn entry and egress flow lines | gap: diagram |
| E16/E23 | Osaka is standby | `survives(..., LoseOsaka): met`, but Osaka and both Tokyo zones are marked strong SPOF because of unrequired flows | gap: diagram (documented rule) |
| E10 drawing | DNS failover of two ALBs | `TokyoLbThis -.->|replica| OsakaLbThis`; the real DB replica has no line | gap: diagram |
| RPO reason | | `meetsRpo(Order, LoseTokyo)` names a standby that is down in that scenario | minor |

Mock notes: `mockstate_alias.py` (provider aliases); `availability_zone` written for the instances, the primary and the replica.
