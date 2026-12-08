# aws-3tier-asg: findings

Headline: the network import is faithful. The ASG is not modeled, so the target group has no members and the bare import fails `check` (`RoleUnderfilled`). The ALB never fails unless an ingress role is hand-written. An app -> DB flow cannot follow failover.

| # | expectation | produced | verdict |
|---|---|---|---|
| E1-E5 | region and 2 zones, VPC, 4 subnets, IGW, NAT per zone, routes | `SubnetPrivateA ... routes: { default: NatGatewayNatA }`; paths PayA `SubnetPrivateA -> NatGatewayNatA -> SubnetPublicA -> InternetGatewayIgw -> Internet` | ok |
| E6 | regional ALB in both public subnets | `LbApp ... in: ApNortheast1, attaches: [SubnetPublicA, SubnetPublicC], forwardsTo: [LbTargetGroupApp]` | ok (placement) |
| E7 | ASG, 1 of 2 | `// not modeled: aws_autoscaling_group.app`; `LbTargetGroupApp` has 0 members, so `error[RoleUnderfilled]`; `diagram generated.infra` exits 1 | out of scope (terraform.md:109 names `EmptyRole`; the actual diagnostic is the error `RoleUnderfilled`). `vpc_zone_identifier`, `min_size`, `target_group_arns` are in the state and unused |
| E8 | RDS Multi-AZ, primary 1a, standby 1c, sync | `RdsMultiAz {switchover: 120s, replication: "sync"}`, primary 1a, standby 1c | ok |
| E9 | security groups | Alb `allowsAll`, App allows Alb, Db allows App; LB and DB members `guardedBy` them | ok |
| E10-E12 | app 1 of 2, DB failover 1 of 2, NAT per zone | cuts `{AppA, AppC}`, `{DbPrimary, DbStandby}`, `{NatA, NatC}` | ok (members hand-written) |
| E13 | no zone SPOF | size-1 cuts `{ApNortheast1} {InternetGatewayIgw} {LbApp} {PayGw}` | ok |
| E14 | request path user -> ALB -> app -> DB | no availability edge for the ALB. Naive intent: `LbApp: down -; degraded -`; naive-architecture.png draws IGW -> LbApp as a dead end. After `override LbApp fulfils [Ingress: ElbMultiAz requires LbTargetGroupApp]` the cut `{LbApp}` appears | gap: import |
| E15-E17 | egress via same-zone NAT; zone loss | `survives(Checkout, LoseA/LoseC): met`; `tolerates(Checkout,1).over("zone"): met` | ok |
| E16b | app -> DB survives failover | `Flow to: DbInstanceMain` is `error[WrongKind] ... is a role`; pointed at the primary (intent-dbflow.infra): `survives(Checkout, LoseA): unmet`, counterexample `{ApNortheast1a}` | gap: language (false zone SPOF) |
| E18-E19 | placement and network views | present; route edges start beside the app boxes and read as app -> NAT | ok (minor) |
| E20 | architecture view | final: Checkout -> LbApp -> apps, NATs orange. Naive: both zones and both NATs red `SPOF`, because standalone flows count as protected targets, while the header says `required flows only: none` | ok; gap: diagram (naive) |

Most important gaps:
1. The ALB can never fail unless an ingress role is hand-written.
2. An app -> DB flow cannot target the failover role. Naming the primary makes zone 1a a false SPOF.
3. ASG membership is lost and the bare import fails `check`. The doc names the wrong diagnostic.
4. Standalone per-zone flows mark every zone red `SPOF` in the architecture view.

Mock notes: the launch template is referenced by `name` (with `id` the mock fails: "must begin with 'lt-'"). The RDS primary zone is written in the .tf. A real apply rejects it with `multi_az = true`.
