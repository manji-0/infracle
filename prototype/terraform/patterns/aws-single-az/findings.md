# aws-single-az: findings

Headline: the model is fully correct (SPOFs region, 1a, web, DB, IGW; lose 1a down, lose 1c fine, bastion off the path, internet -> DB unreachable). The only gap is the diagrams: empty subgraphs render as borderless labels that collide with neighbors.

| # | Expectation | infracle | Verdict |
|---|---|---|---|
| E1-E3 | region, 1a, 1c, VPC, subnets in 1a | yes; public `default: InternetGatewayMain` | ok |
| E4 | spare 1c subnet must not make the DB 2-AZ | `DbInstanceMain: RdsSingleAz = { in: ApNortheast1a, attaches: [SubnetPrivate] }` | ok |
| E5-E8 | IGW, web, bastion, single-AZ RDS | yes; EIP not modeled by design | ok |
| E9 | security groups | `SecurityGroupWeb allowsAll`, `SecurityGroupBastion allows: [External198_51_100_0_24]`, `SecurityGroupDb allows: [Bastion, Web]` | ok; an Unguarded warning on the generated external is noise |
| E10-E12 | user -> web, web -> DB, admin path | paths as expected | ok |
| E13 | internet cannot reach the DB | Unreachable; resistsCompromise(Db,0) met, (Db,1) unmet via {InstanceWeb} | ok |
| E14 | everything is a SPOF | {Region} {1a} {DB} {Web} {IGW} | ok |
| E15-E17 | lose 1a down; lose 1c fine; bastion off path | unmet; met (VacuousScenario); met | ok |
| E18 | placement | correct | ok |
| E19 | network | SubnetPublic appears nested in the empty SubnetPrivateSpare subgraph | gap: diagram |
| E20 | architecture | IGW appears under the empty ApNortheast1c label | gap: diagram |
