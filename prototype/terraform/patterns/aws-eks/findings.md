# aws-eks: findings

> **Regenerated 2026-12-20.** `generated.infra` is now the import after P21 and P45: the NLB is the
> one member of its entry role `LbIngressEntry`, and the two IAM roles are permission sets. The
> intent no longer overrides the NLB; it requires `LbIngressEntry` and changes only the label. The
> verdicts below are unchanged, and `drift` of the intent is ok. The tables record the import as
> it was when this pattern was first tried.

Headline: the child module imports cleanly (name prefixes, 3-AZ subnets, NAT-per-AZ routes). `aws_eks_cluster` and both `aws_eks_node_group` are only `// not modeled`. The bare import fails `check` (`RoleUnderfilled` on the NLB target group), so no diagram draws.

| # | Expectation | infracle | Verdict |
|---|---|---|---|
| E1 | region, zones 1a/1c/1d | 3 Zone declarations | ok |
| E2 | VPC in child module | `NetworkVpcThis ... terraform: "module.network.aws_vpc.this"` | ok |
| E3 | public and private subnet per zone | NetworkSubnetPublic/PrivateA/C/D | ok |
| E4 | IGW | NetworkInternetGatewayThis | ok |
| E5 | NAT and routes per zone | `NetworkSubnetPrivateA routes: { default: NetworkNatGatewayThisA }` etc. | ok |
| E6 | EKS control plane | `// not modeled: aws_eks_cluster.this` | gap: import |
| E7 | system node group | `// not modeled: aws_eks_node_group.this["system"]` | gap: import |
| E8 | app node group | `// not modeled: aws_eks_node_group.this["app"]` | gap: import |
| E9 | NLB across 3 public subnets | `LbIngress: Component = { type: "lb", in: ApNortheast1, attaches: [3 public], forwardsTo: [LbTargetGroupIngress], keepsSource: true }` | ok; keepsSource is a mock artifact (`preserve_client_ip` null) |
| E10 | target group | `Role needs 1`, no members, `error[RoleUnderfilled]` | gap: import; terraform.md:109 says EmptyRole |
| E11-E12 | user -> NLB -> pods; egress per zone | paths via IGW; `PrivateA -> NatA -> PublicA -> IGW -> Internet` | ok (hand members) |
| E14-E15 | zone loss and NAT loss survive | met; NATs weak "SPOF of EgressA" | ok |
| E16 | SPOFs | {ApNortheast1} {LbIngress} {NetworkInternetGatewayThis} | ok |
| E17 | placement | correct, wide | gap: diagram (readability) |
| E18 | network | NATs red because of per-flow cuts | documented behavior that misleads |
| E19 | architecture | NLB SPOF, NATs weak, no zone SPOF | ok |

Mock notes: under a mock, `aws_iam_policy_document.json` is a made-up non-JSON string. It was replaced by `jsonencode(...)`.
