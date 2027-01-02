# Generating from Terraform and checking drift

<!-- constrained-by ./network.md#how-routes-are-chosen -->
<!-- constrained-by ./language-reference.md#types-and-declarations -->

This document defines the command that generates an infracle model from a Terraform state, and the command that checks the model against the state for drift.

## Questions

- Can the placement, network, paths, and redundancy of a real deployment become a model without copying them by hand?
- Does a hand-written model still match the real deployment after the deployment changes?

A correct check gives no assurance if the model it checks differs from the real deployment. Generation cuts the writing effort. The drift check ties the model to the real deployment.

## The input is the state

The input is the JSON that `terraform show -json` prints for the state. Stage 1 does not read the JSON of a `plan`.

In a `plan`, every referenced ID is an "after apply" value. Links can be found only from the `references` of configuration expressions. But the `for_each` index is lost. Here is an example checked on the [prototype configuration](../prototype/terraform/shop.tf).

```hcl
resource "aws_nat_gateway" "nat" {
  for_each  = local.azs
  subnet_id = aws_subnet.public[each.key].id
}
```

The `references` of this expression are `["aws_subnet.public", "each.key"]`. You cannot tell that `nat["a"]` sits in `public["a"]` without evaluating the expression. The guess "join the same indexes" breaks when a `local` lookup table or a module is involved. A placement built on a guess shows zone sharing wrongly, so it is not used.

In a state, every reference holds an ID value. Joining by ID needs no guess. You still write the design-stage model by hand, as before. After you apply, generation and the drift check compare it with the real deployment.

## Commands

| Command | Input | Output |
|---|---|---|
| `infracle import terraform STATE_JSON [-o FILE [--check]]` | The output of `terraform show -json`. `-` reads standard input | The generated `.infra` to standard output or to `FILE`. `--check` only compares with `FILE` |
| `infracle drift MODEL STATE_JSON` | A model file or directory, and the state JSON | Drift diagnostics. Exit code 0 if none, 1 if any |

[terraform-flow.md](./terraform-flow.md) defines the workflow, the layout of the model, and the CI check. In short:

1. Generate with `terraform show -json | infracle import terraform - -o model/generated.infra`.
2. Write the hand-written parts in `model/intent.infra`, which starts with `extends "./generated.infra"`. These are numbers (`mtbf`, `estimate`, and so on), services, flows, scenarios, and checks. To change a generated declaration, use `override` and `delete`. Do not edit `generated.infra`.
3. After every change of the deployment, rewrite `generated.infra` with the command in step 1. Your hand edits stay, because they live in `intent.infra`. `infracle drift model/intent.infra` reports where an `override` in `intent.infra` no longer matches the state.

Before this layout was decided, generation was a one-time skeleton. After that you read the `drift` diagnostics and edited the generated file by hand. Hand edits in a separate file survive regeneration, so the procedure changed ([terraform-flow.md](./terraform-flow.md#the-question)).

## Language additions

| Addition | Types it applies to | Value | Meaning |
|---|---|---|---|
| Field `terraform` | `Network`, `Link`, `Component`, `Role` | String | The address of the Terraform resource this declaration models. Only `drift` reads it |
| Field `marked` (P52b) | `Component`, `PermissionSet`, `Policy`, `Guardrail` | Boolean | What the state does not prove of the declaration's permissions, and whether it is on `Internet`, is marked `.uncertain()` or `uncertain(X)` ([iam-import.md](./iam-import.md#marks-p52b), [P62](#routes-that-the-state-does-not-settle)) |
| String escapes `\"` and `\\` | | | To write the address `aws_subnet.private["a"]` as is |

```ts
const SubnetPrivateA: Network = { label: "private (1a)", in: ApNortheast1a, partOf: VpcShop,
  routes: { default: NatGatewayNatA }, terraform: "aws_subnet.private[\"a\"]" }
```

- Writing the same address in two declarations is the error `InvalidClause`. But when one resource is split over several declarations, such as the members of a Multi-AZ RDS, write the address only on the role.
- A declaration without `terraform` counts as hand-written, and `drift` does not read it.

## Mapping table (T1, AWS)

<!-- constrained-by ./network.md#additions-to-the-language -->

| Terraform resource | Generated declaration | Attributes read |
|---|---|---|
| (the `region` of a resource) | `Region` | `region` |
| (the `availability_zone` of subnets and instances) | `Zone`, with `in` the `Region` | `availability_zone` |
| `aws_vpc` | `Network`, with `in` the region | `region` |
| `aws_subnet` | `Network`, with `in` the zone, `partOf` the VPC ([one that the state only names](#what-a-state-only-names) included), and `routes` the associated route table | `availability_zone`, `vpc_id` |
| `aws_route_table`, `aws_route`, `aws_route_table_association` | Folded into the subnet's `routes` | `route`, `destination_cidr_block`, the ID of each target |
| `aws_internet_gateway` | `Component`, with `in` the region and `attaches` the VPC and `Internet` | `vpc_id` |
| (a subnet that has a path to the internet gateway) | Added to the `routes` of `Internet`, keyed by that subnet | |
| `aws_nat_gateway` | `Component`, with `in` the zone of the subnet it sits in and `attaches` that subnet. Where the state does not hold the subnet, see [What a state only names](#what-a-state-only-names). A default route to a private one (`connectivity_type = "private"`) is a `default` too since P79, with `Internet: drop` where its own subnet sends on to an internet gateway, which drops that traffic ([rules](#peerings-and-nat-gateways-by-longest-prefix)) | `subnet_id`, `connectivity_type` |
| `aws_eip`, `aws_lb_listener` | Creates nothing. A NAT address and a listener do not fail alone. In S2a, the `forward` action of a listener (and of `aws_lb_listener_rule`) becomes the `forwardsTo` of the load balancer ([compromise.md](./compromise.md#generation)) | `default_action`, `action` |
| `aws_instance` | `Component`, with `in` the zone and `attaches` the subnet. `guardedBy` in S2a | `availability_zone`, `subnet_id`, `vpc_security_group_ids` |
| `aws_ecs_service`, `aws_ecs_express_gateway_service`, `aws_ecs_task_definition` that no service names, `aws_autoscaling_group`, `aws_codebuild_project`, `aws_cloudformation_stack`, `aws_glue_job`, `aws_batch_job_definition`, `aws_sfn_state_machine` | Since P51b: a plain `Component` with its `type`, `in` its region, `runsAs` and `account`, and `compromisable: true` for a stack, a job and a workflow. No figure, no network yet, and never a member of a role: a member written by hand for availability stays beside it ([compute-roles.md](./compute-roles.md#implemented-p51b)) | `region`, `arn`; the roles, templates and capacity they name |
| `aws_eks_cluster`, `aws_eks_node_group` | Since P51d: the same, with `type: "kubernetes"` and `compromisable: true` ([compute-roles.md](./compute-roles.md#implemented-p51d)) | `region`, `arn`, `name`, `identity`, `access_config`, `compute_config`; `cluster_name`, `node_role_arn`, `scaling_config`, `resources` |
| `aws_eks_access_entry`, `aws_eks_access_policy_association`, `aws_eks_addon`, `aws_eks_capability`, `aws_eks_fargate_profile`, `aws_eks_identity_provider_config`, `aws_eks_pod_identity_association`; `kubernetes_config_map`, `kubernetes_config_map_v1`, `kubernetes_config_map_v1_data` and `kubernetes_manifest` that are the map `aws-auth` | Since P51d: read into the cluster, and `write` of it on the sets that they let in | `cluster_name`, the roles and principals they name; `data` |
| `aws_launch_template`, `aws_launch_configuration`, `aws_ecs_capacity_provider`, `aws_ecs_task_set` | Since P51b: read into the group or the service that uses it. One that nothing uses is listed as not modeled | |
| `aws_ecr_repository`, `aws_ecrpublic_repository` | Since P51g: a `Component` with `type: "registry"`, `in` its region, `account`, `shareable: true` and no figure. The policies, the replication and the pull-through caches of its registry are read into it and into the `codeFrom` of what runs its images ([compute-roles.md](./compute-roles.md#implemented-p51g)) | `region`, `arn`, `name`, `registry_id`, `image_tag_mutability`, `image_tag_mutability_exclusion_filter`; `repository_name`, `repository_uri` |
| `aws_lb` | `Component`, with `in` the region and `attaches` the subnets. When every subnet is in one zone (a Network Load Balancer may have one), `in` is that zone, with a `// note:`: its node goes down with the zone (audit C5). Whether a zone's node has a target to send to, as an NLB without cross-zone load balancing needs, is not read. `guardedBy`, `forwardsTo`, and `keepsSource` in S2a | `subnets`, `security_groups`, `load_balancer_type` |
| `aws_security_group`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | S2a: `Firewall` and its `allows` or `allowsAll`. If the CIDR of a rule matches nothing, an external source component ([compromise.md](./compromise.md#generation)) | `ingress`, `security_group_id`, `cidr_blocks`, and others |
| `aws_lb_target_group` and `aws_lb_target_group_attachment` | A role (`needs: 1`). The target instances `fulfils` it, except one whose `instance_state` is `stopping`, `stopped`, `shutting-down` or `terminated`: a target group marks a stopped target `unused` and sends it nothing (audit C4). So does a target function, by its ARN with or without an alias, with a `// note:` that the compromise checks read the call of the load balancers of this state alone ([callers.md](./callers.md#decision-2-between-calls-and-connections)) | `target_group_arn`, `target_id` |
| `aws_db_instance` (`multi_az = false`) | `Component`, with `in` the zone and `attaches` the subnet of that zone. `guardedBy` in S2a | `availability_zone`, `db_subnet_group_name`, `vpc_security_group_ids` |
| `aws_db_instance` (`multi_az = true`) | A failover role and two members, primary and standby. In S2a, `guardedBy` on the members | Same |
| `aws_db_subnet_group` | Folded into the `attaches` of the RDS | `subnet_ids` |

The generator uses the built-in types of the `aws` module from [N2](./network.md#stages) when one exists.

| Terraform resource | Type written |
|---|---|
| `aws_vpc` | `Vpc` |
| `aws_subnet` | `Subnet` |
| `aws_internet_gateway` | `InternetGateway` |
| `aws_nat_gateway` | `NatGateway` |
| `aws_instance` | `Ec2Instance` |
| `aws_db_instance` (`multi_az` true) | `RdsMultiAz` (the members are `Component` with `type: "rdbms"`) |
| `aws_db_instance` (`multi_az` false or unset) | `RdsSingleAz` |
| `aws_lb` | `Component` with `type: "lb"`. `ElbSingleAz` is a type placed in one zone, and a load balancer sits in a region, so it is not used |
| `aws_lb_target_group` | `Role` (`needs: 1`). `ElbMultiAz` is the role of the whole load balancer, separate from the target group |
| `aws_security_group` | `Firewall` (S2a) |
| `aws_lambda_function_url` | `Component` with `type: "url"`, a channel (P54b) |
| `aws_apigatewayv2_api`, `aws_api_gateway_rest_api`, with their routes, integrations and authorizers | Up to three `Component`s with `type: "api"`, channels (P54c, [callers.md](./callers.md#implemented-p54c)) |
| `aws_apigatewayv2_vpc_link` | `Component` with `type: "vpc-link"`, a relay (P54c) |
| Region, zone, `Internet` | `Region`, `Zone`, `Network` |

A built-in type supplies `type` and `mode`, so the generated declaration does not write them. Only declarations that use a type are listed in the leading `import { ... } from "aws"`.

### Decisions

- **Route keys:** Stage 1 models only routes with destination `0.0.0.0/0` (key `default`) whose target is an internet gateway or a NAT gateway. Other routes are not modeled and are left in a `// note:`. T2 decides the mapping between other destination CIDRs and networks, together with hybrid connections. The local route inside a VPC is expressed by `partOf`.
- **Subnets with no association:** The main route table of a VPC is not in the state unless Terraform manages it. Such a subnet gets a [default route that is only assumed](#routes-that-the-state-does-not-settle) since P68, and a `// note:` records it. What is in it is [read as on the Internet too](#routes-that-the-state-does-not-settle).
- **Standby zone:** The state has no zone for the standby of a Multi-AZ RDS. Its subnet group is the group of the `db_subnet_group_name` in the instance's `region`: a group's name is unique only in its region (audit C7). The same holds for the subnet groups of Aurora and ElastiCache. If the subnet group has two zones, the zone that is not the primary's is the standby zone. If it has three or more, the standby is `in: oneOf(...)` of the zones that are not the primary's, since P78. If a subnet of the group, or the group, is in another state, it is `in: oneOf(<region>)`, and the role is `apart: "zone"`. It `attaches` the subnets of the group in these zones as `uncertain(...)`: an attacker there gets to it, and a flow to it is `NotAttached`. The loss of any one zone leaves the database up. Whether the loss of two stops it may depend on where the standby is, and is then `not decided` ([A part whose zone the state does not hold](#a-part-whose-zone-the-state-does-not-hold)). An `override` may write its zone ([A zone that the state does not hold](#a-zone-that-the-state-does-not-hold)).
- **`attaches` of RDS members:** Only the subnet in the member's own zone, or `uncertain(...)` subnets where that zone is not known. If a member attached to both subnets, the flow to the standby would stay inside the source subnet, and a failure of zone 1c would become invisible. This mistake occurred in the prototype, so it became a rule.
- **Target group:** The set of instances a load balancer spreads over becomes a role. Instances that Auto Scaling creates are not in the state, so the group's members are empty. The `RoleUnderfilled` diagnostic points this out.
- **`Internet`:** If an internet gateway exists, the generator makes one network `Internet`. It writes no numbers. A network without numbers counts as not failing by itself ([network.md](./network.md#additions-to-the-language)). To count the availability of the internet, add an `estimate`.
- **No invented numbers:** `mtbf`, `mttr`, `estimate`, and `sla` are not generated. `sla` comes from the type when you use a built-in type.
- **Names:** Built from the address. `aws_subnet.private["a"]` becomes `SubnetPrivateA`. The module names and their keys go first. On a clash, a number is appended. `-o` keeps the names of the file it writes over.
- **Resources not modeled:** Managed resources that are not in the mapping table are listed at the end as `// not modeled: <address> (<type>)`. Data sources are not listed.

## Drift check

For each declaration that has `terraform`, `drift` compares the model's values with the values the generation rules would build from the state. It compares only the fields the generation rules produce.

| Diagnostic | Severity | Condition |
|---|---|---|
| `DriftMissing` | error | The resource at the `terraform` address is not in the state |
| `DriftMismatch` | error | A compared field has a different value. The message gives the field, the model value, and the state value |
| `DriftKind` | error | The declaration's type does not match the type built from the resource. For example, an RDS without Multi-AZ is written as an `RdsMultiAz` role |
| `DriftUnmodeled` | warning | A resource in the mapping table is in the state, but no declaration's `terraform` names it |

- References compare by address, not by name. `attaches: [SubnetPrivateA]` is replaced by the `terraform` address of `SubnetPrivateA` before the comparison. Renaming a declaration causes no drift.
- The compared fields are `in`, `partOf`, `attaches`, `routes`, the set of zones of a role's members, the union of their `attaches`, and the type (whether it is Multi-AZ). The members' `attaches` were added after the T3 merge. Before that, `drift` reported no drift even if you swapped the RDS subnet group for a public subnet or removed the Cloud SQL private connection. The primary and the standby carry no `terraform`, so there was no declaration to compare.
- `routes` compares only the modeled routes (key `default` and its destination). Keys you added by hand (such as `OnPrem`) are not compared.
- Fields you added by hand (numbers, `requires`, hand-written roles with `fulfils`, and so on) are not compared.
- Like `check`, `drift` loads the whole model. If the model has an error, it prints that first and stops.
- A permission set's `allow`, `deny` and `trusts`, and a component's `runsAs`, `shareable`, `admits`, `encryptedWith`, `unlocks` and `account` (the last for one with a policy of its own), are compared only when the model has a `cannot`, a `can`, or a `resistsCompromise` with `.withPermissions()` ([P45](#permission-sets-p45)). Of the compute of [compute-roles.md](./compute-roles.md#proved-and-assumed), a set, a sender, a network or a guard that the state does not prove may be left out of the model.
- The marks of these fields are compared too (P52b). An `override` may settle what the state does not prove: leave it out, or write it without its mark. How a file without marks is read is in [iam-import.md](./iam-import.md#drift-of-the-marks).

## Values checked by example

<!-- constrained-by #mapping-table-t1-aws -->

The [prototype](../prototype/terraform/tf_import.py) generates from the state of [shop.tf](../prototype/terraform/shop.tf). The state was built without an AWS account. It is the real output of `terraform plan -refresh=false`, with IDs and references filled in by [make_state.py](../prototype/terraform/make_state.py).

When hand-written flows were added to the generated model, `check` passed with no errors or warnings. `paths` gives the following.

```text
UserIn  利用者 → ALB
  Internet -> InternetGatewayIgw -> VpcShop -> local(VpcShop) -> SubnetPublicA
  Internet -> InternetGatewayIgw -> VpcShop -> local(VpcShop) -> SubnetPublicC
PayA  app (1a) → 決済
  SubnetPrivateA -> NatGatewayNatA -> SubnetPublicA -> InternetGatewayIgw -> Internet
ToDbA  app (1a) → DB standby
  SubnetPrivateA -> local(VpcShop) -> SubnetPrivateC
```

- The minimal cut sets of `PayA` are {ApNortheast1}, {ApNortheast1a}, {InternetGatewayIgw}, and {NatGatewayNatA}. This has the same shape as `PayA` in the hand-written `shop-network.infra`.
- The flow from the internet to `InstanceAppA` is `Unreachable`. The only keys in the route table of `Internet` are public subnets that have a path to the internet gateway.
- T1 generation did not model the route `192.168.0.0/16` to the VPN gateway. It stayed in a `// note:`, and `aws_vpn_connection`, `aws_vpn_gateway`, `aws_customer_gateway`, and `aws_dx_connection` were listed under `// not modeled:`. T2 models them ([Effect on T1](#effect-on-t1)). The `paths` above do not change, because no flow through the VPN was added.

The implementation has a test that reproduces this generated output (the set of declarations and the notes) and the `paths` output. For `drift`, it rewrites the state as follows and checks that each rewrite gives exactly one diagnostic.

| State rewrite | Diagnostic |
|---|---|
| Delete `aws_nat_gateway.nat["a"]` | `DriftMissing` |
| Change the target of `aws_route.private_default["a"]` to `nat["c"]` | `DriftMismatch` (`routes`) |
| Move the subnet of `aws_instance.app["a"]` to `private["c"]` and its zone to 1c | `DriftMismatch` (`in` and `attaches`) |
| Set `multi_az` of `aws_db_instance.orders` to `false` | `DriftKind` |
| Add one `aws_instance` | `DriftUnmodeled` |

Changing an instance's subnet and zone makes two fields differ. The diagnostic is merged per declaration and lists the differing fields.

## Interpretations in T1

<!-- constrained-by #mapping-table-t1-aws -->
<!-- constrained-by #drift-check -->

This document left some points open, or the prototype differed on them. The T1 implementation reads them as below. Where in doubt, it takes the conservative reading.

**Input**

- The output of `terraform show -json` is read as a JSON object with `format_version`. If `planned_values` or `resource_changes` is present, it counts as a `plan` JSON. The reader prints the reason and exits with code 1. If `values` is absent, the state has no resources.
- Only managed resources (`mode` is `managed`) are read. `child_modules` are read recursively. `index` accepts a string or an integer.
- Only strings, booleans, lists of them, and nested blocks are read. Numeric and `null` attributes are read as absent. No attribute that is modeled is numeric.
- `region` is read only from the `region` attribute of the resource, and is not filled in from an ARN or the like. A resource that lacks an attribute the rules need, such as `region` or `availability_zone`, is an error that names the address and the attribute (exit code 1, empty standard output). The state of a provider without `region` gives this error.

**Language**

- The only string escapes are `\"` and `\\`. Other backslashes stay literal characters, as before. This keeps the meaning of existing strings.
- The second declaration with the same address gets `InvalidClause`, and that declaration is treated as having no `terraform`. The diagnostic position is the second value.

**Generation**

- The "`Network`" and "`Component`" of the mapping table are written with the built-in types in the table above. `label` is the address as is (escaped). To use a human-readable name, write it with an `override` in `intent.infra` ([terraform-flow.md](./terraform-flow.md#layout)). `drift` does not read `label`.
- `RdsMultiAz` gets `switchover: 120s` and `replication: "sync"`, which the type needs for checks. These values are not in the state. They match the 60 to 120 seconds AWS documents for failover, and synchronous replication (the quote and URL are in [SOURCES.md](../presets/SOURCES.md#5-failover-times)). 120 seconds is a typical value, not an upper bound. `meetsRto` reads it as an upper bound, so generation adds a `// note:` that asks you to replace it with a trusted upper bound. It is separate from `mtbf`, `mttr`, `estimate`, and `sla`, which the "no invented numbers" rule covers, and `drift` does not read it.
- The standby zone of a Multi-AZ RDS is known only when the state holds the whole subnet group and exactly one of its zones is not the primary's. Otherwise the standby is `in: oneOf(...)` of the other zones, or of the region, and a `// note:` remains. A member's name is the role's name plus `Primary` or `Standby`.
- Routes are read from both the `route` blocks of a route table and the `aws_route` of separate resources. The target is read from `gateway_id`, `nat_gateway_id`, `transit_gateway_id`, `vpc_peering_connection_id`, and `network_interface_id`, and only internet gateways and NAT gateways are modeled. Other targets stay in a `// note:` as "not modeled yet". Routes whose destination is not `0.0.0.0/0` (including the IPv6 `::/0`) and a second `0.0.0.0/0` also stay in a `// note:`.
- If the route table is not in the state, it stays in a `// note:` (an `aws_route` resource for it is still read). If a route's target is not in the state, it stays in a `// note:` and the route is not modeled. A missing referent in the state is not an error.
- `aws_eip`, `aws_lb_listener`, and the folded types (route table, route, association, target group attachment, subnet group) are not listed under `// not modeled:`, because the mapping table says "creates nothing" or "folded". `// not modeled:` lists only resources whose type is not in the mapping table, in state order.
- The declaration order is region, zone, `Internet`, then the types of the mapping table in this order: VPC, subnet, internet gateway, NAT gateway, target group, instance, load balancer, database. Within one type, state order applies.
- A name is built from the module names with their keys, the type (without `aws_`), the resource name, and the index, in that order: `module.app["b"].aws_instance.web` is `AppBInstanceWeb`. Words split at non-alphanumeric characters are joined in camel case. Built-in type names and preset names count as taken, and a clash gets a number (from 2). A name that cannot start an identifier gets a leading `_`. Non-alphanumeric characters (such as Japanese) drop out as separators. If no word is left, the part is left out of the name. Written with `-o` over a file it wrote before, a declaration keeps the name that file gives its label, and no new declaration takes a name of that file ([terraform-flow.md](./terraform-flow.md#what-happens-on-regeneration)).

**Drift check**

- Zones and regions have no address, so they match by label. A `Zone` whose `label` equals the AWS zone name (`ap-northeast-1a`) is that zone. The generated file writes it so. A hand-written zone with a changed `label` appears as a drift of `in`. `in` compares only region and zone declarations. Declarations of other levels, such as racks, count as hand-written and are not read. Where the state does not hold the zone, a model may write it: [A zone that the state does not hold](#a-zone-that-the-state-does-not-hold).
- The compared values are sets. The order and duplicates of `attaches` and `in` are not drift.
- A reference to a declaration with no address (`Internet`, a hand-written network, and so on) is not compared, because it cannot be replaced by an address. On the state side too, a reference to a resource whose type is in the mapping table but that no declaration's `terraform` names is not compared. `DriftUnmodeled` reports that resource once, so the check does not stack drift on the referring side (that NAT gateway or load balancer).
- When the model refers to an address that is not in the state, the check does not compare that reference. The `DriftMissing` of that declaration reports the missing resource once, so the check does not stack drift on the referring side. This is why the rewrite that deletes `nat["a"]` in the example gives one diagnostic.
- The "type" of `DriftKind` is the kind of thing the declaration models (network, link, component, role), not the type name. The one exception is the T2 Transit Gateway, where the check also looks at whether it extends `TransitGatewayMultiAz` ([Interpretations in T2](#interpretations-in-t2)). Rewriting `Ec2Instance` as `Component`, or using another type that extends it, is not drift. A declaration with `DriftKind` has its fields left uncompared.
- The zones of a role's members are compared only for roles whose members the state holds (a Multi-AZ RDS). Only members of the model without `terraform` are counted. A member with `terraform` (an instance of a target group) is compared in its own declaration.
- A component's `fulfils` is compared for the roles whose members are the resources that name them, such as target groups: the model's roles that write `terraform` against the state's (audit C2). A hand-written role is the model's own. The members of a Cloudflare role and of a backend service are compared on the role, and a database's members are its parts, so a resource the model adds to one is not compared.
- The `requires` the generator writes on a load balancer (its targets, P21) is compared as a bound: every role with `terraform` the model's `requires` names must be one the state's load balancer forwards to. A narrower `requires`, which the note of a load balancer with several targets proposes, is no difference. An `override` that pins a target the listener no longer forwards to is a `DriftMismatch` at the override.
- `DriftUnmodeled` covers only resources of types that create a declaration. Folded types and types that create nothing (`aws_route_table`, `aws_eip`, and so on) are expected to have no declaration in the model. These resources have no place in the model, so the diagnostic position is the state file.
- The exit code is 1 even if the only diagnostics are `DriftUnmodeled` warnings. It reads "1 if there is any drift" and does not depend on whether the diagnostic is a warning. Warnings of `check` do not count toward the exit code.
- The output of `drift` is the `bounds:` line, the diagnostics of `check`, and the drift diagnostics, in this order. With no drift, it ends with a blank line and `ok`.

**Samples and tests**

- [samples/terraform](../samples/terraform/) is one model made of two files, a generated file (`generated.infra`) and a hand-written file (`intent.infra`). Reading them one file at a time, `intent.infra` fails with an undeclared reference. When a directory holds a file named `MODEL`, the CLI and the sample-scanning test read its `.infra` files together as one model.
- The comparison with the prototype output uses the set of declarations without type names, `label`, and `terraform`. The prototype writes root types, uses the address as `label`, and does not write `terraform`. The compared parts are the kind, `type`, `in`, `partOf`, `attaches`, `routes`, `fulfils`, `needs`, `switchover`, `replication`, and the `// note:` and `// not modeled:` lines.

## T2 hybrid connections and VPC-to-VPC

<!-- constrained-by #mapping-table-t1-aws -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->

T2 adds VPN, Direct Connect, VPC peering, and Transit Gateway to what generation covers. The criterion is the same as in T1: **write only the links and path hops that a state ID can prove.** What cannot be proven stays out and goes into a `// note:`.

Listing a link as a path hop because it "can probably be used" would claim redundancy that does not exist, and the link would vanish from the minimal cut sets. This is the same kind of mistake as having `switchover: 120s` of RDS read as an upper bound, so it is avoided.

### Mapping table

| Terraform resource | Generated declaration | Attributes read |
|---|---|---|
| `aws_vpn_gateway` (VPN gateway) | `Network`, standing for "the far side of the gateway". `in` is not written. One per group of gateways that share a customer gateway ([Link far end](#link-far-end)) | `vpc_id`, or `aws_vpn_gateway_attachment` |
| `aws_customer_gateway` | `Network`, `partOf` the far-side network | `customer_gateway_id` of the VPN connection |
| `aws_vpn_connection` (with `vpn_gateway_id`) | `SiteToSiteVpn`, `in` the region, `between` the VPC and the customer gateway | `vpn_gateway_id`, `customer_gateway_id`, `static_routes_only`, `routes` |
| `aws_vpn_connection_route` | Folded into the static routes of the connection | `destination_cidr_block` |
| `aws_dx_connection` | `DirectConnect`, `in` the location's domain, `between` the VPC and the far-side network | `location`, `connection_id` of the VIF |
| `aws_dx_private_virtual_interface`, `aws_dx_gateway`, `aws_dx_gateway_association` | Folded into the chain from the dedicated line to the VPN gateway | `connection_id`, `vpn_gateway_id`, `dx_gateway_id`, `associated_gateway_id` |
| (the `location` of a dedicated line) | `Domain`, with `label` the location name | `location` |
| (the destination CIDR of a route to a VPN gateway) | `Network`, `partOf` the far-side network, with `cidr` that CIDR | `destination_cidr_block` |
| `aws_vpc_peering_connection` | `Link`, `type: "peering"`, `in` the requester's region, `between` the two VPCs | `vpc_id`, `peer_vpc_id` |
| (a peer VPC not in the state) | `Network`, with `label` the ID of the peer VPC | `peer_vpc_id` |
| `aws_vpc_peering_connection_accepter` | Creates nothing. The peering declaration covers it | |
| `aws_ec2_transit_gateway` (component form) | `TransitGatewayMultiAz` or `TransitGateway`, `in` the region, `attaches` the subnets of the attachments | `default_route_table_association`, `default_route_table_propagation` |
| `aws_ec2_transit_gateway_vpc_attachment` (component form) | Folded into the `attaches` of the Transit Gateway | `subnet_ids`, `vpc_id`, and the two attributes for the default route table |
| `aws_ec2_transit_gateway` (network form) | `TransitGatewayMultiAzNetwork` or `TransitGatewayNetwork`, `in` the region ([Transit Gateway route tables](#transit-gateway-route-tables-p41)) | `default_route_table_association`, `default_route_table_propagation`, `association_default_route_table_id`, `propagation_default_route_table_id` |
| (the default route table, network form) | One `Network` per zone, `partOf` the gateway, named `<gateway>DefaultTable<zone>`, with the gateway's address | the attributes above |
| `aws_ec2_transit_gateway_route_table` (network form) | One `Network` per zone, `partOf` the gateway, with `routes` | `transit_gateway_id` |
| `aws_ec2_transit_gateway_vpc_attachment` (network form) | One `Link` per zone: `type: "attachment"`, `partOf` the gateway, `between: [Vpc, Gateway]`, `entersAt: [table copy, subnet in that zone]`. One `Link` with no zone in appliance mode | `subnet_ids`, `vpc_id`, `appliance_mode_support`, the two default-table flags |
| `aws_ec2_transit_gateway_route`, `aws_ec2_transit_gateway_route_table_association`, `aws_ec2_transit_gateway_route_table_propagation` | Folded into the tables' `routes` and the attachments' `entersAt` | `destination_cidr_block`, `blackhole`, `transit_gateway_attachment_id`, `transit_gateway_route_table_id` |
| `aws_vpn_gateway_route_propagation`, `propagating_vgws` of a route table | Folded into the subnet's `routes` ([below](#routes-that-a-vpn-gateway-propagates)) | `route_table_id`, `vpn_gateway_id` |

### Language additions

| Addition | Types it applies to | Value | Meaning |
|---|---|---|---|
| Field `cidr` | `Network` | String | The destination CIDR this network stands for. Only `drift` reads it. It matches a destination network that has no address against the state, as a route key |

The T1 method of matching zones by `label` is not used for CIDRs. Users will want to rewrite the `label` of a CIDR network to something like "office LAN".

### Link far end

The far end of a VPN is the customer gateway's network. The destination CIDR network and the customer gateway network both have the far-side network as `partOf`. After the VPN reaches the far end, a local route through the common ancestor (the far-side network) reaches the destination.

**There is one far-side network per group of VPN gateways that share a customer gateway.** It is common to have one VPN gateway per VPC, all connected to the same customer gateway. A customer gateway is one device, so whatever sits behind it is on the far side of every gateway that uses it. A state ID can prove this. A group is a connected component, with gateways as vertices and shared customer gateways as edges. The group's network is written with the name and address of the gateway that comes first in the state. The other gateways get no declaration and stay in a `// note:`. A gateway that shares no customer gateway is a separate group. It may be the same site, but the state cannot show that, so it is written as a separate far side.

```text
SubnetAppA -> VpnConnectionTokyo -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16
```

- **The same customer gateway is the same far end.** The state can prove only this much. Two connections through different customer gateways are not assumed to reach the same site.
- **Customer gateways get no numbers.** It is an on-premises router, and the user knows the numbers. If you add `mtbf` and the like, it becomes a basic event and appears in the cut sets as a shared failure point of two VPNs that reach the same customer gateway (checked in the prototype as `{CustomerGatewayTokyo, VpnConnectionOsaka}`).
- **Far-side networks get no numbers either.** The network is not the VPN gateway itself but the whole on-premises network behind the gateway. The AWS VPN SLA measures a connection that includes the VPN gateway, so a failure of the VPN gateway itself is counted inside the link's numbers. The model does not express that a VPN and a dedicated line that use the same gateway share its failure.
- **The far end of a dedicated line is the VPN gateway's network itself.** The router behind a dedicated line is not in the state. The `in` of a dedicated line is the location's domain, so two lines at the same location share `{DxLocationEqTY2}` (same as [{TY2} in N1](./network.md#values-for-checking-against-the-example)).

### Route rules

Routes whose target is a VPN gateway, a peering, or a Transit Gateway become keys and hops by these rules.

**Destination network (key)**

The key is chosen only from the networks on the side the target can deliver to. A VPC that is unrelated is not a key, even if its CIDR matches.

| Target | Key |
|---|---|
| VPN gateway | The destination CIDR network. One is made per pair of far-side network and CIDR. The name has the form `Cidr192_168_0_0_16`, and a clash gets a number (from 2). It is made even for a route with no provable hop, so the user can add a BGP link to that key. Since P80 a route is a key for each destination behind the gateway that it is the longest prefix for ([below](#static-routes-of-a-vpn)) |
| Peering (peer VPC is in the state) | The peer VPC, or each subnet of it, that the route is the longest prefix for in the subnet's table ([below](#peerings-and-nat-gateways-by-longest-prefix)). A route for a part of a subnet stays in a `// note:` and is not modeled. Until P79 the destination had to equal one `cidr_block` exactly |
| Peering (peer VPC is not in the state) | The network of the peer VPC. Peering delivers only inside the peer VPC, so any destination is in the peer VPC |
| NAT gateway, for another destination than `0.0.0.0/0` | Each network that the route is the longest prefix for and that the NAT gateway leads to ([below](#peerings-and-nat-gateways-by-longest-prefix)) |
| Transit Gateway (component form) | Each VPC or subnet of another attachment that the route is the longest prefix for in the subnet's table. `0.0.0.0/0` is no `default`, because the default route table sends to the attached VPCs alone; a `// note:` says so. Until P75 the destination had to equal one `cidr_block` exactly |
| Transit Gateway (network form) | `default` for `0.0.0.0/0`, and each VPC or subnet of another attachment that the route is the longest prefix for in the subnet's table ([Transit Gateway route tables](#transit-gateway-route-tables-p41)) |

**When the same key appears twice:** If a peering whose peer VPC is not in the state has two destinations, both become the key of the peer VPC. If the hops are the same, they merge into one. If the hops differ, the generator cannot decide which is right, so it models neither and leaves a `// note:`.

**Hops**

| Target | Hop | Proof |
|---|---|---|
| VPN gateway | All VPN connections with a static route that has every address of the destination ([below](#static-routes-of-a-vpn)) | `routes` |
| VPN gateway (not settled by static routes) | If the gateway's connections are one BGP connection only, that one | No other exit exists. Advertising is an assumption, so a `// note:` says so |
| Peering | That peering | ID |
| Transit Gateway (component form) | The Transit Gateway, only when all the conditions below hold | Default route table |
| Transit Gateway (network form) | The subnet's VPC's attachment copy for the subnet's zone | Association |

- **A BGP connection is not written as a path hop** (except the single-connection case above), because the state does not say which destinations it advertises. The link declaration is still written, so the user can add it to a route table. A `// note:` prompts for this.
- **Propagated routes** of static connections are read since P81, and those of BGP are `uncertain(...)` ([below](#routes-that-a-vpn-gateway-propagates)).
- **Transit Gateway conditions:** (1) The default association and propagation of the Transit Gateway are `enable`. (2) Every attachment of the gateway has association and propagation to the default route table set to `true`. A missing value counts as unproven. (3) The state has no route table, route, association, or propagation resource of this gateway. Then the default route table makes all attachments reach each other, and the gateway is one component (the component form). Each gateway is decided on its own resources. If any condition fails, the gateway is written in the network form ([Transit Gateway route tables](#transit-gateway-route-tables-p41)).
- **Source zone of a Transit Gateway:** If no subnet of an attachment in the same VPC is in the subnet's zone, the Transit Gateway is unreachable from that subnet. The route is not modeled and a `// note:` remains.

### Peerings and NAT gateways by longest prefix

<!-- constrained-by ./forwarding.md#n7-a-peering-does-not-forward -->

Since P79 the whole table of a subnet decides where a packet for each network goes, as [AWS routes by the most specific match](https://docs.aws.amazon.com/vpc/latest/userguide/route-tables-priority.html). The networks are each other VPC of the state and its subnets, and what the tables of the subnet's own VPC name behind a VPN gateway or in a peer VPC outside the state. The code is `crates/infracle-core/src/terraform/prefixes.rs`.

- **A peering** takes what is for the peer, however wide the route is: `10.0.0.0/8`, or `0.0.0.0/0`, gives `VpcB: Peering` and no `default`, because [a peering hands nothing on](./forwarding.md#n7-a-peering-does-not-forward). Before, such a route was not written, and an attacker did not get there: a false `met`.
- **A NAT gateway**, private or public, [sends on through a Transit Gateway or a virtual private gateway](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html), and [through a peering](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-basics.html). It does so by the table of its own subnet. A route to it is a key for each network that this table leads to. Where the state does not hold that table and no broader route is there, the key is written all the same, since the packets go to the NAT gateway for certain; what they do after it is not seen.
- **A private NAT gateway before an internet gateway:** `routes: { default: NatP, Internet: drop }`. The internet gateway drops what comes from it, and `default` is still the way to what else its subnet leads to. In a model written by hand the `drop` has to be written too: the language does not know that a NAT gateway is private.
- **A longer prefix that the state shows to lead nowhere** is `drop` where a broader route of the table would get there, such as `10.3.0.0/16` to a peering with another VPC beside `10.0.0.0/8` to a Transit Gateway. Before, the packet was read as going by the broader route, and a flow had a way that it does not have. A `// note:` names both.
- **A longer prefix of which the state does not show whether it leads there** is the broader route's hop as `uncertain(...)`: an attacker may get there, and no flow does. An `override` settles it. So it is for a NAT gateway, a peering or a network interface that the state does not hold, for a NAT gateway whose own table it does not hold, for a Transit Gateway on which neither a route nor an attachment shows the VPC, and for a VPN gateway, behind which another VPC may have a way of its own. A `drop` there would close the way for the attacker too, a false `met`.
- **A subnet on the Internet** has two addresses, and a key is for both. No `drop` is written for it where the sender may get to the Internet, so the way to its private address may be too wide.

Three things are read as likely and not as documented: that AWS takes a route to a peering wider than the peer and delivers what is for the peer, that a NAT gateway sends on by the table of its own subnet (the [example of overlapping networks](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-scenarios.html) shows it), and that one NAT gateway may send to another. Each was chosen so that an attacker gets further. A flow may get a way too many if one of them is wrong.

**`drift`:** a file from before P79 is drift where its table has such a route: import it again. `Internet` is compared where the state has the `drop`, and where the model has one that the state no longer calls for; another entry for it is the user's own. On a subnet whose default route the state does not show, an `override` may now name a private NAT gateway of the VPC as the hop, with `Internet: drop` or without it. It was refused as a hop that the route cannot have.

Not seen, each of which may be a false `met`:

- A route to a peering or a NAT gateway that the state does not hold, where no broader route leads there.
- What a NAT gateway does whose subnet, or whose table, the state does not hold.
- A subnet whose own table the state does not show may send to a private NAT gateway, as to a peering or a Transit Gateway. Its [`uncertain(...)` hops](#routes-that-the-state-does-not-settle) are the public NAT gateways and the internet gateway alone.

A peering whose `accept_status` is not `active` is read as active: the state of the requester keeps `pending-acceptance` after the other account has accepted. AWS [drops that traffic](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-routing.html) until then.

**Measured** with `prototype/forwarding/prefixes.py`, which walks each packet by its address and shares no code with the import. On 1,500 random networks of three VPCs with peerings, NAT gateways, a Transit Gateway and a VPN (137,169 pairs of a subnet and a target):

| | Before P79 | Now |
|---|---|---|
| False `met` about an attacker, to a VPC | 8,987 | 0 |
| The same, to on-premises | 181 | 159, all of a VPN route that [P80](#static-routes-of-a-vpn) has mended since |
| A flow with a way that it does not have | 307 | 11, all to a subnet on the Internet |

With one resource missing from the state, on 600 networks each (about 54,000 pairs; the truth is the whole state):

| Missing | False `met` before | Now | False ways of a flow, before and now |
|---|---|---|---|
| The table of a subnet, or its association | 4,144 | 837 | 99, 2 |
| A NAT gateway | 3,843 | 458 | 112, 2 |
| The subnet of a NAT gateway | 3,019 | 401 | 86, 2 |
| A VPC | 3,709 | 1,421 | 406, 368 |
| A peering | 4,255 | 2,481 | 106, 2 |
| An attachment of the Transit Gateway | 4,059 | 320 | 55, 0 |

No pair on these networks, nor on 900 others of each kind, goes from a right `unmet` to a false `met`. With a VPC missing, 24 flows get a false way that they did not have: a route to a peering with a VPC outside the state is read as leading to all of it, as before, and a NAT gateway now leads to that route.

The random networks have no security group, so the source address that a NAT gateway shows is not measured here. The import of the 36 tracked states is the same as before, to the character.

### Static routes of a VPN

<!-- constrained-by #route-rules -->

A VPN gateway hands on [only what a static route or BGP tells it](https://docs.aws.amazon.com/vpn/latest/s2svpn/vpn-route-priority.html): "Only IP prefixes that are known to the virtual private gateway, whether through BGP advertisements or a static route entry, can receive traffic from your VPC." Until P80 a connection carried a destination only where a static route was the very same CIDR, so a table with `192.168.1.0/24` and a VPN with `192.168.0.0/16` gave a false `met` about an attacker and no way for a flow.

- **The hops** are all connections with a static route that has every address of the destination. The same page says "Longest prefix match applies, if all endpoints are healthy. The health of a tunnel endpoint takes precedence over other routing attributes." So a connection with `192.168.0.0/16` stands in for one with `192.168.1.0/24` whose tunnels are down, and the two are redundant for the `/24`. That it does so between two static routes is read from that sentence; no page gives the example. The user decided for this reading on 2027-01-02.
- **A destination wider than each static route,** such as `0.0.0.0/0` or `192.0.0.0/8`: each static route that is a part of it is a network of its own, with a key. The rest has no hop, and a `// note:` names what is carried.
- **A route is a key for each destination** that it is the longest prefix for, among those that the tables of any subnet name behind the same [far side](#link-far-end) and those of the line above. So a subnet with `192.168.0.0/16` gets to the `192.168.1.0/24` that only another subnet's table names. A NAT gateway leads to them too.
- **BGP** is as before: the gateway's only connection is assumed to carry the route, and beside others it is `uncertain(...)`, unless a static route carries the destination. Then it may be added by hand.
- **`drift`:** a file from before P80 is drift where its table has such a route: import it again.

Not seen, each of which may be a false `met`: a VPN connection that the state does not hold, and a connection on a Transit Gateway.

**Measured** with `prototype/forwarding/prefixes.py` on 1,500 random networks with up to three connections, where BGP may not carry it: false `met` verdicts about an attacker to on-premises go from 287 to 0, and the destinations with other hops than the connections that carry them from 349 to 0. On 600 networks each with one resource missing (the seven kinds of [P79](#peerings-and-nat-gateways-by-longest-prefix), a VPN connection or a customer gateway), no pair that the import had before goes from a right `unmet` to a false `met`. Those to on-premises that are left, before and now: 91 and 7 without the table of a subnet, 104 and 6 without a NAT gateway, 79 and 2 without its subnet, 76 and 20 without a VPN connection, 40 and 16 without a customer gateway, and none without a VPC, a peering or an attachment. The checker takes the standing in of a shorter static route for granted, so it does not test that reading. The import of the 36 tracked states is the same, to the character.

### Routes that a VPN gateway propagates

<!-- constrained-by #static-routes-of-a-vpn -->

A route table may take the routes of a VPN gateway by itself (`propagating_vgws`, or `aws_vpn_gateway_route_propagation`). The `route` attribute of the state leaves them out. Until P81 the import wrote a `// note:` alone, and an attacker on such a subnet did not get to on-premises: a false `met`.

- **Static routes** of the gateway's connections are in the state, and [AWS propagates them](https://docs.aws.amazon.com/vpn/latest/s2svpn/SetUpVPNConnections.html). Each is read as a route of the table, by longest prefix with the others. [A route of the table with the same destination comes first](https://docs.aws.amazon.com/vpc/latest/userguide/route-tables-priority.html), and [the local route comes before all](https://docs.aws.amazon.com/vpn/latest/s2svpn/vpn-route-priority.html), "even if the propagated routes are more specific".
- **BGP and dedicated lines:** which destinations they bring is not in the state. The whole [far side](#link-far-end) is a key with each such connection as `uncertain(...)`, as in `VpnGatewayVgw: uncertain(VpnConnectionBackup)`: an attacker may get to any destination behind it, and no flow does. The `// note:` stays. To settle it, write the key of a destination by hand, as before, or `routes` without the mark.
- **Behind a NAT gateway** whose own subnet takes routes by BGP, the destination of a route to that NAT gateway gets a network of its own (`Cidr192_168_0_0_16: NatGatewayN`), as BGP may bring it or a part of it, also beside a default route. An attacker may get there, and no flow does.
- **`drift`:** a file from before P81 is drift where a static route is propagated, or where a key for a destination by a NAT gateway is new: import it again. One without the `uncertain(...)` is not.
- **A broader route that gets there for sure**, such as a default route to a NAT gateway whose subnet has a route to the VPN gateway, gets a key for the destination (`Cidr192_168_1_0_24: NatGatewayN`), so that the `uncertain(...)` does not hide it: the packets get there by either.
- **A gateway attached to another VPC** propagates nothing, as the API refuses it.

The key for the whole far side is too wide where the table sends a destination behind it elsewhere, and no other key says so: an attacker is still read as getting there. A static route `0.0.0.0/0` that is propagated is a destination behind the gateway, and not a way to the Internet through on-premises, which may be a false `met`. A connection that AWS reports as down propagates nothing, and is read as if it did.

**Measured** with `prototype/forwarding/prefixes.py` on 1,500 random networks where half of the subnets beside a VPN gateway take its routes: false `met` verdicts about an attacker to on-premises go from 412 to 0, and the destinations with other hops than the connections that carry them from 434 to 0. On 1,000 more, where BGP brings routes that the state does not show, they go from 311 to 0. On 400 networks each with one of the nine kinds of resource missing, and on 200 each where BGP brings such routes too, no pair that the import had right becomes a false `met`, a flow without a way, or a way that is not there. Two pairs become too wide, both without the table of a subnet. Of the 36 tracked states one changes: `hybrid.tfstate.json` gets the key for its BGP connection and its dedicated line.

### Transit Gateway route tables (P41)

<!-- constrained-by ./tgw-route-tables.md#design -->

A gateway that fails a condition above is written as networks: the gateway a `Network`, each route table a `Network` `partOf` it per zone, each VPC attachment a `Link` `partOf` it per zone. The design and its reasons are in [tgw-route-tables.md](./tgw-route-tables.md#design).

- **Association and propagation** come from the association and propagation resources, and from the default-table flags (gateway `enable` and attachment `true`).
- **A table's entries** are its static routes and the VPC CIDRs of the attachments that propagate to it. For each network a key can name (the attached VPCs and their subnets, and the destination CIDR networks of VPN gateways), the longest prefix decides. A static route beats a propagated one of the same CIDR. `0.0.0.0/0` becomes `default`. A blackhole becomes `drop`.
- **An entry the import cannot write** (an attachment it does not model, such as a VPN, Direct Connect, peering or Connect attachment; two routes of one prefix to different attachments; a route that covers only part of a network) gives the network the hop `uncertain(Unread<gateway>)`, with a `// note:`: no flow goes by it, and an attacker may ([P75](#routes-that-the-state-does-not-settle)). Leaving it out would let a broader key send the packet where AWS does not. Until P75 it was `drop`, which said that an attacker does not get there either.
- **A key is left out** when its decision equals the one it would inherit: its parent network's, or `default`'s.
- **Zones:** a table is copied for each zone of the attachments associated with it. Its copy for zone z names the destination attachment's copy for z, or all its copies when that attachment has no subnet in z. An attachment copy for z lands in its table's copy for z and in its subnet in z.
- **Appliance mode** (`appliance_mode_support = "enable"`): the attachment is one `Link` with no suffix that lands in every copy of its table and in all its subnets. A subnet in a zone with no attachment subnet still gets no route to it.
- **Subnet routes to the gateway** use the same longest-prefix reading over the subnet's IPv4 routes, its VPC's local route included. The hop is the subnet's VPC's attachment copy for the subnet's zone. A subnet in a zone with no attachment subnet gets no route, and a `// note:`.
- **Names:** a zone copy appends the zone's last letter in upper case, as `Ec2TransitGatewayRouteTableSpokesA`. The default route table is `<gateway>DefaultTable<zone>`. Each copy writes the resource's address as `terraform` (the gateway's, for the default table) and its own `label`, `<address> (<zone>)`.
- **Blocked:** an attachment with no association or with two, an association, route or propagation that names a table not in the state, an attachment whose VPC is not in the state or that has no subnet in the state. Then the gateway keeps the component form, no flow goes by it, and a `// note:` on the gateway and one per subnet route say why.
- **A table no attachment is associated with** is not written: no packet is looked up in it. A `// note:` says so.
- **Not modeled:** VPN, Direct Connect, peering and Connect attachments of a gateway, which stay in notes as before, and IPv6 or prefix-list routes of a table.

### Choosing the type

- **Transit Gateway:** `TransitGatewayMultiAz` (SLA 99.99%) if every VPC attachment has subnets in two or more zones. Otherwise `TransitGateway` (99.9%). In the network form, `TransitGatewayMultiAzNetwork` and `TransitGatewayNetwork` by the same rule.
- **Peering:** There is no built-in type, so it is `Link` with `type: "peering"`. AWS publishes no SLA for peering. A `Link` is a basic event whether or not it has numbers. So a flow through a peering is `not decided` on both bases until the user writes an `estimate` or the like. This is intended, so that no unfounded number is invented.
- **SLA of redundant setups:** No syntax is added for the SLA (99.9% or 99.99%) of a setup that uses two or more Direct Connect lines. Generation writes one `DirectConnect` per line (the single-line SLA of 95%), and the cut sets and the exact calculation derive the redundancy from the structure. Applying a contractual number to the whole setup would hide the shared failure of two lines at the same location.

### What is not modeled

These create no declaration and stay in a `// note:`. `DriftUnmodeled` of `drift` does not cover them either.

- A VPN connection that ends at a Transit Gateway (`transit_gateway_id`), and a transit VIF. The near end of the link would not be a network.
- A dedicated line whose VIF does not reach a VPN gateway. A dedicated line whose VIF reaches two or more gateways.
- A VPN connection of a VPN gateway that is not attached to a VPC.
- A VPN gateway with no connection.
- The second and later VPN gateways of a group that shares a customer gateway. The group's far-side network stands for them.

### Drift check in T2

This adds the following to the T1 rules.

| Declaration | Compared fields |
|---|---|
| Far-side network | Only whether it exists. It is matched by the address of the group's first gateway |
| Customer gateway network | `partOf` |
| Destination CIDR network | The pair `cidr` and `partOf`, matched against the destination of a state route. `cidr` alone does not decide it when the same CIDR is on two far sides |
| VPN, dedicated line, and peering links | `in`, `between` |
| Transit Gateway (component form) | `in`, `attaches`, and whether the type extends `TransitGatewayMultiAz` |
| Transit Gateway (network form) | `in`, and whether the type extends `TransitGatewayMultiAzNetwork`. A gateway written in the other form is `DriftKind` (a network against a component) |
| Transit Gateway route table copy | `partOf`, `routes` (a `drop` entry is compared as such) |
| Transit Gateway attachment copy | `partOf`, `between`, `entersAt` |

- **Route keys compared:** Both the keys in the state and the keys in the model. A key matches by address, or by the pair `cidr` and `partOf`. A key whose provable hops dropped to 0 is also compared. A key only the model has is compared as a key with 0 state hops. This way a route that vanished from the state is not reported as no drift.
  - A hop with no address (a hand-written link, for example) is not among the compared values. So a key with only hand-written hops, such as `OnPrem: [Dx1, Dx2]`, is still not drift, as before.
  - **Propagation exception:** When a route table receives propagation from a VPN gateway, adding that gateway's connections to a destination key on the far side of the gateway is not drift. The destinations of propagated routes are not in the state, so the user writes them by hand. Adding other links is drift.
- **Route hops:** The model must contain every hop the generation rules prove. The model may add BGP connections and dedicated lines of the same VPN gateway, because the generated note prompts for them. Adding any other link is `DriftMismatch`.
- **Location domain:** Matched by `label`, like zones.
- **A reference to a network with no address** (a peer VPC not in the state) is not compared, as in T1.
- **Zone copies** share their resource's address. A copy is compared with the state's copy of the same `label`, else with one of the same kind it does not differ from, else with the first of the same kind. A reference to a copy is compared by its address, so `entersAt` and `routes` name the table or attachment, not the zone. A copy the model leaves out, while it writes another copy of the address, is `DriftUnmodeled`, named by its label.
- `DriftUnmodeled` covers only resources for which generation creates a declaration. The resources listed under "What is not modeled" are excluded.

### T2 example

<!-- constrained-by #route-rules -->

[hybrid.tf](../prototype/terraform/hybrid.tf) has this setup.

- A VPN gateway `vgw` with two static-route VPNs (Tokyo, Osaka), one BGP VPN, and one dedicated line.
- A second VPC and a VPN gateway `vgw2`. Its VPN connects to the same customer gateway as Tokyo.
- Two peerings. One has a peer VPC in the state (`data`), and one does not (`partner`, two destinations). A route `10.1.5.0/24` points at only part of the `data` VPC.
- One Transit Gateway. [make_hybrid_state.py](../prototype/terraform/make_hybrid_state.py) built the state, filling in references from the `references` of the expressions in a real `plan`. I added endpoints and flows by hand to the generation of the [prototype](../prototype/terraform/hybrid.py). `check` passed with no errors, and `paths` and `cuts` give the following.

```text
ToLedger  app → 台帳                     {ApNortheast1} {ApNortheast1a} {VpnConnectionOsaka, VpnConnectionTokyo}
  SubnetAppA -> VpnConnectionOsaka -> CustomerGatewayOsaka -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16
  SubnetAppA -> VpnConnectionTokyo -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16
ToBranch  app → 支店 (172.16.0.0/12)     {ApNortheast1} {ApNortheast1a} {VpnConnectionOsaka}
ToData    app → data (ピアリング)        {ApNortheast1} {ApNortheast1a} {VpcPeeringConnectionData}
  SubnetAppA -> VpcPeeringConnectionData -> VpcData -> local(VpcData) -> SubnetData
ToShared  app → shared (Transit Gateway) {ApNortheast1} {ApNortheast1a} {Ec2TransitGatewayHub}
  SubnetAppA -> Ec2TransitGatewayHub -> SubnetShared
  SubnetAppA -> Ec2TransitGatewayHub -> SubnetAppC -> Ec2TransitGatewayHub -> SubnetShared
```

- Only the Osaka connection holds `172.16.0.0/12` in its static routes, so `ToBranch` has one hop, and it is a cut set by itself. The BGP `backup` and the dedicated line `ty2` are the hop of no route. Only their link declarations and a `// note:` appear.
- The second path of `ToShared` passes through the Transit Gateway again. A component may repeat within a path. This path contains all the events of the first path, so it changes neither the availability nor the cut sets.
- The Transit Gateway type is `TransitGateway`, because the attachment of the shared VPC is in one zone only.
- `vgw2` shares Tokyo's customer gateway with `vgw`, so it gets no declaration, and the far side is `VpnGatewayVgw`. The flow from the second VPC is `SubnetApp2 -> VpnConnectionApp2 -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16`. The destination is the same `Cidr192_168_0_0_16` as the flow from `app`.
- Both destinations of `partner` have the hop `VpcPeeringConnectionPartner`, so they merge into the one key `PeerVpcVpc0partner`. `10.1.5.0/24` is not modeled and stays in a `// note:`.
- I checked the negative side of the Transit Gateway by rewriting the state. Setting the attachment's propagation to `false`, deleting the association attribute, or adding a Transit Gateway route table resource each removes every route that has the Transit Gateway as a hop, and one `// note:` appears. Since P41, setting the propagation to `false` or adding a route table resource writes the gateway in the network form instead ([Transit Gateway route tables](#transit-gateway-route-tables-p41)). Deleting the association attribute leaves the attachment with no association, so the gateway is blocked: no route names it, and a `// note:` on the gateway and one per subnet route appear.
- [samples/terraform-hybrid](../samples/terraform-hybrid/) also has `ToPartner` to the partner, `SharedToApp` from `shared` to `app`, `DataToApp` from `data` to `app`, and `App2ToLedger` from `app2` of the second VPC to the ledger.
- The `// note:` lines list the VPN `tgw` that ends at a Transit Gateway, the dedicated line `os1` with no VIF, the BGP `backup` and `ty2`, and the route table of `app["c"]`, which receives propagation from the VPN gateway.

The implementation has a test that reproduces this generated output, `paths`, and `cuts`. For `drift`, it rewrites the hybrid state as follows and checks that exactly these diagnostics appear.

| State rewrite | Diagnostic |
|---|---|
| Delete `172.16.0.0/12` from the static routes of `aws_vpn_connection.osaka` | One `DriftMismatch` (`routes`) each on `SubnetAppA` and `SubnetAppC`. A connection that carries `Cidr172_16_0_0_12` can no longer be proven, and the `VpnConnectionOsaka` that remains in the model is a static-route connection, so it is not a hop that may be added either |
| Set the `location` of `aws_dx_connection.ty2` to `EqOS1` | One `DriftMismatch` (`in`) |
| Remove `app["c"]` from `subnet_ids` of `aws_ec2_transit_gateway_vpc_attachment.app` | Two `DriftMismatch`: the `attaches` of the Transit Gateway, and the `routes` of `SubnetAppC` (zone 1c has no attachment, so `VpcShared` is unreachable) |
| Delete `aws_vpn_connection.backup` | One `DriftMissing` |

Adding `VpnConnectionBackup` to `Cidr192_168_0_0_16` of the route of `app["a"]` in the model is not drift. Adding `VpcPeeringConnectionData` is `DriftMismatch`.

### Effect on T1

- The generated output for the state of [shop.tf](../prototype/terraform/shop.tf) changes. The VPN gateway has only one BGP connection, so the `192.168.0.0/16` route is modeled with `VpnConnectionOnprem` as the hop. The VPN gateway, the customer gateway, the destination CIDR network, and the VPN link are added. The dedicated line `ty2` with no VIF moves to a `// note:`. `samples/terraform` and the test that pins the generated output are updated on purpose.
- Running `drift` on a model written from T1 output makes the VPN resources `DriftUnmodeled` and gives exit code 1. Regenerate, or add declarations.
- The output of every other model does not change by one byte.

### Interpretations in T2

<!-- constrained-by #t2-hybrid-connections-and-vpc-to-vpc -->
<!-- constrained-by #interpretations-in-t1 -->

This document left some points open, or the prototype differed on them. The T2 implementation reads them as below. Where in doubt, it takes the reading with fewer provable hops. The T1 interpretations stay as they are unless written here. The four rewrites in the "Drift check in T2" table above, and two hand-added examples, were run in the implementation, and the number of diagnostics matched what is written.

**Generation input**

- Static routes are read only from the `routes` attribute of the VPN connection. A connection whose `static_routes_only` is not true, or that lacks the attribute, is treated as BGP. `aws_vpn_connection_route` is folded as the table says, but it is not read, because one that is not in the connection's `routes` proves nothing. If you remove a route from the connection's `routes`, the connection can no longer be proven to carry that destination.
- The VPC a VPN gateway is attached to is decided by the union of `vpc_id` and the `vpc_id` of `aws_vpn_gateway_attachment`. It counts as attached only when there is exactly one, and the state has that `aws_vpc`. Two or more, or a VPC not in the state, count as not attached.
- A VPN gateway not attached to a VPC stays in a `// note:`, not under `// not modeled:`, because its type is in the table. The note for its VPN connections is as the table says.
- A VPN connection whose customer gateway is not in the state has no known far end, so it is not modeled and a `// note:` remains. A customer gateway that is the far end of no VPN connection also creates no declaration and stays in a `// note:` (the prototype lists it under `// not modeled:`).
- The rule "the gateway's connections are one BGP connection only" counts only BGP VPN connections. A gateway with only one dedicated line gets no hop. The prototype counts a dedicated line as BGP too, but this document writes "BGP connection" and "dedicated line" as different things. The "only one" count is the number of connections of the gateway, VPN and dedicated line together.
- A route to a gateway that is not attached to the subnet's VPC is not modeled and stays in a `// note:`.
- A route whose destination is not an IPv4 CIDR (IPv6, prefix list) is not modeled and stays in a `// note:`, whether the target is a gateway, a peering, or a Transit Gateway.
- A peering is modeled only when the requester is an `aws_vpc` in the state and `peer_vpc_id` is set. A peer that is not in the state, or an ID that is not a VPC, is written as "a peer VPC not in the state".
- Direct Connect counts only the VPN gateways its VIF reaches that are attached to a VPC.
- If an attachment of a Transit Gateway has no `vpc_id`, or its subnet is not in the state, that subnet does not enter `attaches`. The type is decided only from the zones of the subnets in the state.

**Generation output**

- For routes, the key is decided first, then the hops are proven. A route whose key is decided but whose hops cannot be proven at all (an unprovable Transit Gateway, a zone with no attachment, a destination not in the static routes) is kept as an entry with no hops. It is not written to the file, and `drift` compares it.
- The `// note:` for an unprovable Transit Gateway and for a zone with no attachment is per subnet. The `// note:` of the Transit Gateway itself is one.
- The order of `// note:` lines is the same as the prototype: connections, dedicated lines, gateways, BGP, peerings, Transit Gateways, then per subnet. Two `// note:` lines that contain names get the names after all declarations are written.
- The declaration order is region, zone, location, `Internet`, then the types of the mapping table in this order: VPC, subnet, VPN gateway (far-side network and destination CIDR), customer gateway, internet gateway, NAT gateway, VPN connection, dedicated line, peering (peer VPC first), Transit Gateway, target group, instance, load balancer, database. Within one type, state order applies. This differs from the prototype's order, so the comparison with the prototype uses declaration names.
- A destination CIDR network has the CIDR as `label` and has `partOf` and `cidr`. It does not write `terraform`.

**Drift check**

- The hop rule: the model has every proven hop, and the model's other hops are only ones generation allows to be added. Allowed additions are the BGP connections and dedicated lines of the same VPN gateway. The key `default` has nothing allowed to add, as in T1.
- The route keys compared are the state's keys, `default`, and the model's keys. At first the implementation did not compare keys only the model had, and said no drift even when routes to a VPN gateway, a peering, or a Transit Gateway were deleted from the state. I found this in a check after the merge and fixed it, and added tests that delete three kinds of routes, and a test for the propagation exception.
- A destination network declaration without `terraform` is not compared by itself, because it has no address. It joins a state destination only when `cidr` and `partOf` match as a route key.
- The `in` of Direct Connect is compared by the label of the location `Domain` (a domain without `level`). The `in` of other kinds of declaration is still only region and zone.
- A drift in whether a Transit Gateway extends `TransitGatewayMultiAz` is `DriftKind`. The table did not decide the diagnostic. The kind (component) is right but the choice of type differs, so I used `DriftKind`. The model holds the names of the types a declaration's type extends, so another type that extends `TransitGatewayMultiAz` counts as the same.
- `DriftUnmodeled` covers only resources for which generation created a declaration. In T1 this was the same as "resources of types that create a declaration". In T2, some resources of the same type create no declaration (a VPN that ends at a Transit Gateway, a dedicated line with no VIF, the second and later VPN gateways), so it is decided by the generated declaration, not by type.
- When a resource that the model names in `terraform` is no longer made into a declaration by the state (for example a VPN gateway that stops being the representative of a far-side network), no diagnostic is given. This is the same reading as for a resource whose type is not in the mapping table in T1.
- The message for a route drift lists `key: hops` for each key. With no hops it is `none`. The key of a destination CIDR is written `CIDR behind address`.

**Samples and tests**

- [samples/terraform-hybrid](../samples/terraform-hybrid/) is one model made of the generated file and an `intent.infra` that holds endpoints, flows, scenarios, and checks. The endpoints for the office, the branch, and the partner are external components with `scope: "external"`, and have no zone. The three endpoints inside the VPC sit in the zones of the subnets. No `UnplacedComponent` warning appears.
- The `paths` output lists the longer paths of each flow first, so some orders differ from the path order in the "T2 example" (`ToShared`). The test sorts the paths before comparing. The table in the "T2 example" has a flow that lists no paths (`ToBranch`), so the paths of that flow are not compared.
- The comparison with the prototype output uses the same fields as T1, plus `between`, and without `cidr`. The `// note:` lines are the same as the prototype, order included. `scripts/gen-oracle.sh` runs without `-I`, because `tf_import.py` reads `hybrid.py` from the same directory.

## T3 GCP

<!-- constrained-by #mapping-table-t1-aws -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->

T3 adds Google Cloud resources (`google_*`) to what generation covers. The scope is the same as T1: networks, subnets, NAT, instances, load balancers, and databases. The criterion is also the same as T1 and T2: **write only what a state ID can prove.**

GCP networking differs from AWS in three ways. Most T3 rules come from these differences.

- **A VPC network is global.** It is placed in no region or zone. A subnet is placed in a region, not in a zone.
- **Routes belong to the VPC network.** There is no route table per subnet. GCP creates the default route to the internet automatically, so it does not appear in the state as a resource. There is no internet gateway resource either.
- **The exit to the outside is decided per instance.** An instance with an external IP (`access_config`) exits directly. An instance without one goes through the Cloud NAT that serves its subnet.

### T3 mapping table

| Terraform resource | Generated declaration | Attributes read |
|---|---|---|
| (the `region` of a resource) | `Region` | `region` |
| (the zone of instances and Cloud SQL) | `Zone`, with `in` the region, which is the zone name minus its trailing `-<letter>` | `zone`, `location_preference` |
| `google_compute_network` | `VpcNetwork`. `in` is not written | `delete_default_routes_on_create` |
| `google_compute_subnetwork` | `Subnetwork`, with `in` the region, `partOf` the network ([one that the state only names](#what-a-state-only-names) included), and `routes` per [T3 route rules](#t3-route-rules) | `region`, `network` |
| `google_compute_network_peering` | `Link`, `type: "peering"`, `between` the two networks, and `routes` of their subnetworks ([below](#peerings-of-google-cloud)). One link for the resources of both networks | `network`, `peer_network`, `state`, the two flags on public IP subnet routes |
| `google_compute_network_peering_routes_config` | Its flags replace those of the peering | `network`, `peering`, the same flags |
| `google_compute_route` | Folded into the subnet's `routes` | `network`, `dest_range`, `priority`, `tags`, `next_hop_gateway` |
| `google_compute_router_nat` | `CloudNat`, with `in` the router's region and `attaches` the router's network and `Internet`. A Private NAT (`type = "PRIVATE"`) does not attach `Internet` and serves no subnet's `default`, with a `// note:` | `router`, `region`, `type`, `source_subnetwork_ip_ranges_to_nat`, `subnetwork` |
| `google_compute_router` | Folded into the NAT | `network`, `region` |
| `google_compute_instance` | `GceInstance` or `GceMemoryOptimizedInstance`, with `in` the zone, `attaches` the subnet of the network interface (and `Internet` if there is an external IP), and `fulfils` the backend service. `guardedBy` in S2b ([compromise.md](./compromise.md#s2b-generation)) | `zone`, `machine_type`, `network_interface`, `tags`, `service_account` |
| `google_compute_backend_service`, `google_compute_region_backend_service` | A role (`needs: 1`). The instances of an unmanaged instance group `fulfils` it, except one whose `current_status` (else `desired_status`) is `STOPPING`, `TERMINATED`, `SUSPENDING` or `SUSPENDED`, and those of a backend with `capacity_scaler` 0, which "means the group is completely drained" (audit C4). The provider says `capacity_scaler` cannot be set on a region backend service with the scheme `INTERNAL`, its default, and its state may hold 0 for a field never set, so there it is not read. Every other scheme reads it, which errs toward draining  | `backend[].group` |
| `google_compute_instance_group` | Folded into the members of the backend service | `instances` |
| `google_compute_global_network_endpoint_group`, `google_compute_region_network_endpoint_group` of the kind `INTERNET_FQDN_PORT` or `INTERNET_IP_PORT`, behind a backend service | `Component`, `type: "origin"`, `scope: "external"`, `attaches` `Internet`, and `fulfils` the backend service ([What a state only names](#what-a-state-only-names)) | `network_endpoint_type`; `fqdn` and `ip_address` of its endpoints |
| `google_compute_backend_bucket` | A role (`needs: 1`) that its bucket fulfils ([What a state only names](#what-a-state-only-names)) | `bucket_name` |
| `google_compute_instance_group_manager`, `google_compute_region_instance_group_manager` | Since P51c: a plain `Component` with `type: "vm"`, `in` its region, `runsAs` and `account`. No figure, no network yet, and never a member of a role: the instances are not in the state, so the members of the role of a backend service stay empty, with a `// note:` ([compute-roles.md](./compute-roles.md#implemented-p51c)) | `instance_group`, `version`, `region`, `zone` |
| `google_cloud_run_v2_job`, `google_composer_environment` | Since P51c: the same, with `type` `"container"`, and `"workflow"` with `compromisable: true` | `location`, `region`; the account they name |
| `google_container_cluster`, `google_container_node_pool` | Since P51d: the same, with `type: "kubernetes"` and `compromisable: true`. An inline node pool is read into its cluster ([compute-roles.md](./compute-roles.md#implemented-p51d)) | `location`, `node_pool`, `node_config`, `cluster_autoscaling`, `enable_autopilot`, `workload_identity_config`; `cluster` |
| `google_artifact_registry_repository` with the format `DOCKER`, or one that the state does not give | Since P51g: the same as a repository of ECR, `in` its location. One of another format is not modeled | `location`, `project`, `repository_id`, `format`, `mode`, `docker_config`, `remote_repository_config`, `virtual_repository_config` |
| `google_compute_global_forwarding_rule` | `CloudLoadBalancing`, `scope: "global"`, with `attaches` per the rule below. `forwardsTo` in S2b | `load_balancing_scheme`, `target` |
| `google_compute_forwarding_rule` | `CloudLoadBalancing` or `CloudLoadBalancingStandardTier`, with `in` the region and `attaches` per the rule below. In S2b, `forwardsTo`, and also `passthrough: true` for one that has a `backend_service` (pass-through) | `load_balancing_scheme`, `network_tier`, `subnetwork`, `target`, `backend_service`, `network`, `region` |
| `google_compute_target_http_proxy`, `google_compute_target_https_proxy` and the regional equivalents, `google_compute_url_map`, `google_compute_region_url_map` | Folded into the chain from the forwarding rule to the backend service. The S2b `forwardsTo` also reads `path_matcher[].route_rules[].service` | `url_map`, `default_service`, `path_matcher` |
| `google_compute_firewall` | S2b: an enabled ingress allow rule becomes a `Firewall` and its `allows` or `allowsAll`. Deny and disabled rules go to a `// note:`, and egress rules create nothing ([compromise.md](./compromise.md#s2b-generation)) | `network`, `direction`, `disabled`, `allow`, `deny`, `source_ranges`, `source_tags`, `source_service_accounts`, `target_tags`, `target_service_accounts` |
| `google_sql_database_instance` (availability `REGIONAL`) | A failover role and two members, primary and standby | `effective_availability_type`, `edition`, `location_preference`, `ip_configuration` of `settings[0]` |
| `google_sql_database_instance` (availability `ZONAL`) | `Component`, `type: "rdbms"`, `in` the zone | Same |
| `google_compute_instance_template`, `google_compute_region_instance_template` | Since P51c: read into the group that uses it. One that no group uses creates nothing and is listed as not modeled, with a note that names its service account. In S2b, a rule that matches the tags and service account of a template stays in a `// note:` | `tags`, `service_account` |
| `google_service_networking_connection` | Creates nothing. Does not decide any link of instances or roles | |
| `google_compute_health_check`, `google_compute_region_health_check`, `google_compute_global_address`, `google_compute_address` | Creates nothing. Does not fail alone | |

**`attaches` of a load balancer:** An external forwarding rule (`load_balancing_scheme` is `EXTERNAL` or `EXTERNAL_MANAGED`) attaches to `Internet`. An internal forwarding rule attaches to its own `subnetwork`. Both also attach to the subnets of the instances of the backend service behind them. The backend service behind is found from `backend_service`, or from the proxy in `target` through the URL map's `default_service`, `path_matcher[].default_service`, and `path_rule[].service`. As in T1, the load balancer does not `requires` the backend role.

**`attaches` of Cloud SQL:** It attaches to the network in `private_network`. If `ipv4_enabled` is true, it also attaches to `Internet`. The private connection is really a peering with the service producer's VPC, but the state does not hold that VPC, so Cloud SQL attaches directly to the user's network. The members sit in zones, so the member's `in` expresses a zone failure.

**HA members of Cloud SQL:** `location_preference` names a `zone` and a `secondary_zone`, and a failover swaps the two, which no attribute of the current provider (7.x) shows. So each member is `in: oneOf(...)` of both, since P78, or of the region if a value is missing. The role is `apart: "zone"`, and a `// note:` says so. The same holds for a Memorystore primary or replica with no `location_id` or `alternative_location_id`, and for an instance that is not `REGIONAL`, which had no `in` at all before P76, so that not even the loss of its region reached it. The role gets `switchover: 60s` and `replication: "sync"`. Both rest on Google's documentation ([High availability](https://docs.cloud.google.com/sql/docs/postgres/high-availability)).

- Replication: "Through synchronous replication to each zone's persistent disk, all writes made to the primary instance are replicated to disks in both zones before a transaction is reported as committed."
- Failover: "When a failover occurs, you can expect the instance to be unavailable for about sixty seconds. This duration might differ based on your Cloud SQL environment." This is a guide, not an upper bound. As with `120s` for RDS, a `// note:` asks you to replace it.

### T3 type choice

| Condition | Type written |
|---|---|
| `machine_type` starts with `m1-`, `m2-`, `m3-`, `m4-`, or `x4-` (memory-optimized machine families) | `GceMemoryOptimizedInstance` |
| Any other instance | `GceInstance` |
| Global forwarding rule | `CloudLoadBalancing` (a global forwarding rule is Premium Tier only) |
| Regional forwarding rule with `network_tier` `STANDARD` | `CloudLoadBalancingStandardTier` |
| Any other regional forwarding rule | `CloudLoadBalancing` |
| Cloud SQL HA with `edition` `ENTERPRISE_PLUS` | `CloudSqlEnterprisePlusHa`. The type does not decide `mode`, so `mode: "failover"` is written |
| Any other Cloud SQL HA | `CloudSqlEnterpriseHa` |
| Cloud SQL `ZONAL` | `Component`. The Cloud SQL SLA excludes single-zone instances, so there is no type ([SOURCES.md](../presets/SOURCES.md)) |
| Backend service | `Role` (`needs: 1`). `GceMultiZone` is an SLA claim and does not check the configuration's conditions, so it is not used. Same as the T1 target group |
| `google_compute_firewall` (enabled ingress allow) | `Firewall` (S2b). An instance that no rule matches gets the network's implicit-deny `Firewall` (no `terraform`) |

Availability is read from `effective_availability_type`, or from `availability_type` if that is absent. The former is the actual value that the API returns.

### Type name clash

The built-in types `aws.Subnet` and `gcp.Subnet` had the same name, so one model could not `import` both ([presets.md](./presets.md)). T3 renames `gcp.Subnet` to **`gcp.Subnetwork`**. This matches the GCP API and the Terraform resource name (`google_compute_subnetwork`).

- **No two built-in modules share a type name.** A test checks this. If you add a new type that clashes, the test fails.
- **No `import` alias is added.** Because names do not clash, a file generated from a state that holds both AWS and GCP can sit in the same directory as a hand-written AWS model.
- The generated file writes one `import` line per module used, with `aws` first.

### T3 route rules

<!-- constrained-by ./network.md#how-routes-are-chosen -->

**Default route to the internet.** For each VPC network, the generator collects the candidate `0.0.0.0/0` routes that have no tags.

- **System default route:** If `delete_default_routes_on_create` is false, GCP creates a route (priority 1000) to the default internet gateway when it creates the network. It is not in the state, but this attribute is the evidence.
- **`google_compute_route`:** A route of that network whose `dest_range` is `0.0.0.0/0` and whose `tags` are empty.

The network counts as "having a default route to the internet" only when every candidate with the lowest priority value goes to the default internet gateway (`next_hop_gateway` ends with `default-internet-gateway`). If another next hop (an instance, an internal LB, an IP, a VPN tunnel) is mixed in, the network counts as having no default route, and a `// note:` remains. T3 does not model those next hops, so it does not claim the internet is reachable.

**`routes` of a subnet.** If the network has a default route to the internet and a Cloud NAT other than a Private NAT serves the subnet, `default` names that NAT. Otherwise `routes` is not written. The subnets a Cloud NAT serves are decided as follows.

- Subnets of the same region and the same network as the NAT's router.
- If `source_subnetwork_ip_ranges_to_nat` is `ALL_SUBNETWORKS_ALL_IP_RANGES` or `ALL_SUBNETWORKS_ALL_PRIMARY_IP_RANGES`, all of those subnets.
- If it is `LIST_OF_SUBNETWORKS`, the subnets listed in `subnetwork[]` whose `source_ip_ranges_to_nat` contains `ALL_IP_RANGES` or `PRIMARY_IP_RANGE`. If only secondary ranges are listed, a `// note:` remains.

If a NAT serves a subnet but the network has no default route to the internet, a `// note:` remains.

**Instances with an external IP.** `Internet` is added to the instance's `attaches`. The instance's outbound traffic does not go through the NAT. The subnet's `routes` serve the instances without an external IP, and an instance with an external IP exits to `Internet` directly from its own `attaches`. If the interface's network has no default route to the internet, the instance does not attach to `Internet` and a `// note:` remains.

Even when a subnet mixes instances with and without an external IP, this form tells them apart. The direct path and the NAT path are not made an OR in the subnet's route. An OR would take the NAT out of the single points of failure for an instance that can use only the NAT.

The path from an instance with an external IP to `Internet` is `Internet` alone, and the minimal cut set is empty. A region or zone failure is expressed by the instance's own `in`, not by the flow, because a flow does not include its endpoints ([network.md](./network.md#when-a-path-is-up)). A service that `requires` the instance counts both.

**`routes` of `Internet`.** Not written. GCP has no table of routes from the internet into subnets. Only things attached to `Internet` (instances with an external IP, external load balancers, Cloud SQL with a public IP) are reachable from the internet.

**Routes not modeled.** Routes whose destination is not `0.0.0.0/0`, and routes with tags, stay in a `// note:`. A tagged route applies only to instances that have the tag, so it cannot be written as a subnet route.

### Peerings of Google Cloud

<!-- constrained-by ./forwarding.md#n7-a-peering-does-not-forward -->

Until P82 the import did not read `google_compute_network_peering`, so an attacker in one network did not get to the other: a false `met`. The rules are those of [VPC Network Peering](https://docs.cloud.google.com/vpc/docs/vpc-peering).

- **Which networks a subnetwork gets to:** each subnetwork of the peer is a key of its `routes`, as in `SubnetworkB1: NetworkPeeringAb`. Subnet routes "are always exchanged", and [no static or dynamic route takes precedence over them](https://docs.cloud.google.com/vpc/docs/routes), so nothing is compared by prefix as it is for AWS.
- **No further:** a peering "does not provide transitive routing". A Cloud SQL instance with a private address is on the `VpcNetwork` itself in the model, behind a peering of its own, so it gets no key, and a subnetwork of the peer does not get to it.
- **Both networks have to set it up.** With a resource for each in the state the way is sure, whatever their `state` says: the first one made keeps `INACTIVE` until the next refresh. With one resource alone it is sure where its `state` is `ACTIVE`. Otherwise the routes are `uncertain(...)` with a `// note:`: an attacker goes by them, and no flow does.
- **A subnetwork with a range that is not a private one** ("privately used public IPv4 addresses") is exchanged where the peer exports it, which is the default, and the network imports it, which is not. It is `uncertain(...)` where the state lacks the resource that says so.
- **A peer that the state only names** is one network, `OutsideNetworkDefault`. A network is matched with its project, since each project may have a `default`; one written without its project is `uncertain(...)`.
- **What is in no subnetwork of the state** is on the network itself: a connector with a range of its own, or machines whose subnetwork the state does not give. Only where there is such a thing, the network has the same `routes`, and is a key of its peers', each as `uncertain(...)`. A Cloud SQL instance of that network is then read as reached by an attacker of the peer, which is too wide. A subnetwork that is not exchanged gets `drop` beside such a key.
- **Firewall rules** are not exchanged. A source range may be that of the peer, and a source tag or a service account is one of the network of the rule alone.
- **`drift`:** a file from before P82 is drift where a network is peered: import it again.

Not seen, each of which may be a false `met`: custom routes that the two networks exchange, such as those to what is behind a VPN of the peer (a `// note:` stays), Network Connectivity Center, policy-based routes, IPv6, secondary ranges, and, where the state holds the network of the peer, subnetworks of it that the state does not hold.

**Measured** with `prototype/forwarding/gcp_peering.py`, which shares no code with the import: on 300 random states of four networks, false `met` verdicts about an attacker go from 2,695 to 0, and no flow gets a way that it does not have. The flows between subnetworks are all right (1,814 had no way). The 881 flows of a connector, or to machines of which the state gives no subnetwork, still have none. Too wide are 2,421 pairs of networks that one side alone has set up, and 567 that concern a database or machines on the network itself. On 200 states each with a network, a subnetwork, a peering or a connector missing, no flow is false, and since P83 no verdict is a false `met` (it took away 121 false `met` verdicts about machines in a network that the state does not hold, which were there before P82 too). The import of the 36 tracked states, none with a peering, is the same.

### Resolving references

The GCP provider writes references to the state in three forms.

| Form | Example | Attributes where it appears |
|---|---|---|
| Full URL | `https://www.googleapis.com/compute/v1/projects/P/global/networks/shop` | `network` of a subnet, the subnet of an instance, `instances` of an instance group, `group` of a backend |
| Relative ID | `projects/P/global/networks/shop` | `private_network` of Cloud SQL |
| Name only | `nat-router` | `router` of a NAT |

- URLs compare by what remains after removing `https://www.googleapis.com/compute/<version>/`. A resource can be looked up by its `id` and by its `self_link` with the same prefix removed. A full URL and a relative ID point at the same resource.
- The `router` of a NAT is a name only, so it is looked up as `projects/<project>/regions/<region>/routers/<router>`, using the NAT's `project` and `region`.
- A reference that cannot be resolved is not dropped silently. A `// note:` remains. If it were dropped silently, `drift` would say there is no drift.

The test state ([make_gcp_state.py](../prototype/terraform/make_gcp_state.py)) uses all three forms, because the provider documentation and schema do not fix the form per attribute.

### Routes that the state does not settle

<!-- constrained-by ./compromise.md#approach -->
<!-- constrained-by ./compute-roles.md#how-an-unknown-network-is-read -->

**Problem (P62, 2026-12-31):** where the route table or the internet gateway of a subnet is in another state, an `aws_instance`, and one behind a load balancer that faces the Internet, were read as reached by nobody. `resistsCompromise` said `met`. The parts of [compute-roles.md](./compute-roles.md) in the same subnet were read as reached.

**Rule:** a subnet may be public where

- the state does not hold it, or holds no `aws_route_table_association` for it, so that it has the main route table of its VPC, which is not read, or
- the state does not hold its route table, and shows no route to `0.0.0.0/0` of it, or
- its route to `0.0.0.0/0` goes to a `gateway_id` that the state does not hold, but for a virtual private gateway (`vgw-`) and `local`, or gives no target, or
- that route goes to the endpoint of a firewall whose own subnet leads to an internet gateway, or is not known to lead elsewhere (P75).

A part in such a subnet has [`uncertain(Internet)`](./network.md#attachments-that-may-be-missing) in its `attaches`, with a `// note:` that names the subnet. An attacker is read as there, and a flow is not: what stops an attacker and what serves a user both have to be shown.

| Part | Where |
|---|---|
| `aws_instance` | Always. As for a [task of ECS](./compute-roles.md#how-an-unknown-network-is-read), the absence of a public address narrows nothing, because an Elastic IP may be added elsewhere |
| `aws_lb` | Unless `internal` is true |
| `aws_db_instance`, `aws_rds_cluster_instance` | Where `publicly_accessible` is true. Without it, a database has no public address. A subnet group that the state does not hold counts as such a subnet |
| The parts of [compute-roles.md](./compute-roles.md) | Always, as before. Since P62 also where the gateway alone is missing |

`drift` takes an `override` of `attaches` at its word, with `Internet` or without it. A declaration that nobody overrides has to say what the import would write, so a database that becomes public, or stops being so, is drift. So is a generated file from before the mark: import it again.

**A load balancer whose subnets the state does not hold** (P63), or does not give, may be on each network of its VPC that the state holds: the VPC and each subnet, all `uncertain(...)`, beside the subnets that are known. An attacker who gets to it goes on from there to what is behind it. Before, `resistsCompromise` of a machine behind it said `met`. A flow uses the known subnets alone, as before. The VPC is the `vpc_id` of the load balancer, or that of a subnet or a security group that it names. Without one, it may be any in the account and the Region. An `aws_instance` whose `subnet_id` the state does not hold is read alike since P64, by the VPC of its security groups. Before, an attacker who took it over did not go on into the VPC. So is an `aws_db_instance` or an instance of Aurora with `publicly_accessible`, where the state holds no subnet of its zone, since P66: an attacker in the VPC did not get to it. A database without a public address, and a cache, have no `attaches` there, and a check of one is `not decided`. An `override` of `attaches` settles it, and a mark that the state has come to settle is drift. A file generated before P63, P64 or P66 lacks these networks and is no drift, because an assumed network may be left out: import it again.

**The way out of such a subnet** (P68) is written too: `routes: { default: [uncertain(NatGatewayN), uncertain(InternetGatewayG)] }`. Before, an attacker who starts on the subnet or on its VPC, as in `.from(SubnetP)`, did not get out, and nobody was seen to arrive at a firewall that admits a NAT gateway alone. Both gave a false `met`.

- **The hops** are each NAT gateway of the VPC but the private ones and those in the subnet itself, and the internet gateway of the VPC. A NAT gateway whose VPC the state does not show counts where it is in the Region. Where the route names an internet gateway that the state does not hold, it is that one alone.
- **An internet gateway that the state does not hold** is declared as `OutsideGateway<id of the VPC>`, once for each VPC, on the VPC and on `Internet`. A VPC has one at most. It may have none, which is why the hop has the mark.
- **A NAT gateway that the state only names** as the target of the default route is declared as `OutsideNat<id>`, on the VPC and on `uncertain(Internet)`. The route is there for certain, so the hop has no mark. A part in such a subnet has no public address.
- **`drift`** lets an `override` write any of these hops, with the mark or without it, or none. A hop that is none of them is drift, and so is a mark on a route that the state has come to show. A file generated before P68 has no such route and is no drift: import it again.
- **A Transit Gateway, a network interface or a VPN gateway** as the target of the default route (P73) is declared as `OutsideTransitGateway<id>`, `OutsideNetworkInterface<id>` or `OutsideVpnGateway<id>`, on the VPC and on `uncertain(Internet)`. The hop is `uncertain(...)`: the route is there, but nobody knows what the target sends on. Before, an attacker on the subnet did not get out, a false `met`. A Transit Gateway is on each other VPC of the state too that has a route to it or an attachment to it, since a route to one can only be made in a VPC that is attached, so an attacker goes on from one VPC to the next. Its own route tables may forbid that. To settle it, write the `routes` of the subnet and the `attaches` of the target in an `override`; for a flow, also its `in`. The route without the mark alone says that a Transit Gateway sends on to each VPC that it is on, so a flow between two of them goes through. The interface of an `aws_instance` that the state holds, such as a NAT instance, is not tied to the instance: it is declared as one that the state does not hold. A part in such a subnet is read as having no public address.
- **A route for another destination** than `0.0.0.0/0`, such as `10.0.0.0/8`, to a Transit Gateway that the state does not hold (P74) has a key for each VPC of the state on that gateway, or subnet of it, that the route is the longest prefix for. The hop has the mark as above: `routes: { VpcB: uncertain(OutsideTransitGateway7) }`. Before, an attacker did not get there, a false `met`. A key that a broader one of the same gateway says already is left out. Where the state only names the VPC, its subnets that the state holds are the keys. Such a key is more exact than one for the whole VPC, so a flow over a peering to that VPC is `Unreachable` for a subnet that a longer prefix sends to the gateway, as its packets go there.
- **The other targets** of a default route are read the same way since P75: the endpoint of a firewall (`vpc_endpoint_id`), a core network, a carrier gateway, a local gateway and the network of an Oracle database, as `OutsideEndpoint<id>` and so on. A core network is on each VPC with a route or an attachment to it, as a Transit Gateway is, and a route to it for other addresses has keys too.
- **A target that the state holds** closes the way only where the state shows that it does (P75). Before, a target that came into the state turned the verdict back into a false `met`. Where it is not shown, it is declared as `Unread<name>`, with the same networks and the same mark as one outside. It keeps its id as the label, so a file from before the state held it is no drift. Not shown are:
  - a network interface, a VPN gateway and an endpoint, always,
  - a Transit Gateway whose attachment to the VPC the state does not hold, or whose tables cannot be read,
  - in a table of a Transit Gateway, a route to an attachment that the import does not model, such as a VPN, or one for a part of a network. That was `drop`,
  - a VPC that sends to a Transit Gateway, and whose attachment the state does not hold: each table may lead there, unless a route of it comes before what that attachment propagates,
  - a destination behind a VPN gateway that only BGP or dedicated lines may carry: `uncertain(...)` of each of them.
- **A part with a public address behind a firewall endpoint** is read as on the Internet, `uncertain(Internet)`, where the subnet of the endpoint leads to an internet gateway or the state does not show where it leads (P75). AWS puts the firewall [between the gateway and the machines](https://docs.aws.amazon.com/network-firewall/latest/developerguide/arch-single-zone-igw.html), and what it lets through is not read. Behind a NAT gateway the part stays private. The subnet is that of the `aws_vpc_endpoint`, or in `firewall_status` of the `aws_networkfirewall_firewall`. A [carrier gateway](https://docs.aws.amazon.com/vpc/latest/userguide/Carrier_Gateway.html) lets nobody in from the Internet in general, so it gives no such mark.
- **Not seen,** each of which may be a false `met`:
  - A route for another destination to a network interface, an endpoint or a gateway other than a Transit Gateway or a core network: nothing shows which VPC is behind it.
  - A route for a part of a subnet, for a secondary CIDR of a VPC, for a prefix list, for an IPv6 destination, or for public addresses.
  - A VPC that is attached to the Transit Gateway where neither a route nor an attachment in the state shows it.
  - A route of a Transit Gateway that is in another state than its table. No attribute of the table or of the gateway lists the routes, so the state does not show that one is missing. The tables are taken as the state shows them, because otherwise no two VPCs would be read as apart.
  - What a peering or a NAT gateway takes [where the state lacks a part of it](#peerings-and-nat-gateways-by-longest-prefix).
  - A part with a public address behind a network interface that inspects what comes in from the Internet.

**Measured** (P68) on 300 random states that lack up to two resources of the network: among those with such a subnet, false `met` verdicts about an attacker go from 461 to 46, and no verdict turns to `met`. Those that are left are the same before and after: a single `aws_route` is missing from a table that is there, the subnet itself is missing, or the whole state is read too wide. An `unmet` that is too wide goes from 41 to 143 on all 300, because each gateway counts as a way.

**Measured** (P73) on 300 random states of two spokes and an egress VPC around a Transit Gateway, whose own resources are cut out, but for some attachments: false `met` verdicts about an attacker go from 1,728 to 857 of 4,800, and no verdict turns to `met`. Of those left, 838 start on a subnet whose only route to the gateway is for another destination, and 19 lead to a VPC whose attachment the state does not show. No flow has a way that it does not have in the whole state. An `unmet` that is too wide goes from 0 to 307, because the tables of the gateway are not known. With the Transit Gateway cut out of `aws-tgw-isolated-egress` and `aws-tgw-hub-spoke` in `prototype/terraform/patterns`, each subnet of a spoke is as in the whole state or worse, and those of the egress VPC, whose route is for the addresses of the spokes, stay a false `met`. With P74 none is left there, and on the random states the 857 go to 65, all of which lead to a VPC whose attachment the state does not show; an `unmet` that is too wide goes from 307 to 348.

**Measured** (P75) on 300 random states of three VPCs around a Transit Gateway, each with parts of the gateway in another state, 2,700 verdicts for each kind of cut. The truth is the whole state.

| In another state | False `met` before | Now | Too wide `unmet`, before and now |
|---|---|---|---|
| The gateway and all about it | 187 | 187 | 236, 236 |
| All but the gateway itself | 1,452 | 187 | 0, 236 |
| One attachment | 1,052 | 66 | 0, 121 |
| The tables, or the associations | 1,057 | 0 | 0, 205 |
| The routes and the propagations | 1,409 | 953 | 0, 0 |
| Nothing | 138 | 0 | 0, 0 |

With nothing cut, the truth is another one, since the reading of the component form changed: the same gateway with one explicit table that every attachment is in and propagates to, as the import read it before P75. On 96 such states all 1,440 verdicts and flows agree. Before, 640 did not.

The 187 and the 66 lead to a VPC that nothing in the state shows on the gateway, and the 953 are the limit above. With the routes of the gateway shown, no verdict that is `unmet` without the gateway turns to `met` with a part of it. No flow has a way that it does not have in the whole state.

On 300 more random states, a subnet sends everything to the endpoint of a firewall, a network interface or a VPN gateway, all in the state, in another, or with the routes of the subnet behind it in another. Of the verdicts on what the attacker may do, none is a false `met` now; with all in the state, 236 were. A subnet is read as having a way out where the firewall, the instance or the far side in truth has none, which a state does not show. A part behind an endpoint is read as on the Internet without reason only where the endpoint or its routes are in another state.

**Measured** before the mark, on the 36 states of the repository: the import of 3 configurations changes, and one verdict, of an `aws_instance` without a route table and without a security group in the state. No verdict of a hand-written intent changes. `net.py` plants the truth: on 6,000 random states the old import gives a false `met` that no note covers in 83 (seed 7), and the new one in none of 18,000 (seeds 7, 11 and 12). `net.py` cuts no single `aws_route`; see the limits.

The mark changes no verdict about an attacker. On 1,050 random states, each cut from one that shows everything, a flow of a machine, a load balancer or a public database is never judged better than in the whole state. A flow of an ECS service was so where its subnet is missing, until P65.

**Limits:**

- **An `unmet` may be too wide.** A machine in a private subnet whose route table is elsewhere is read as on the Internet. Write its `attaches` in an `override`.
- **A flow may be `Unreachable` though the way is there,** because its routes are in another state. Write `attaches: [..., Internet]` in an `override`, or the `routes` of the subnet. Before P62 a flow of an ECS service went over the assumed `Internet`, and did not stop with the gateway.
- **"In one of these" is written as "may not be in this one".** A part whose subnet the state does not hold is in one of the subnets of its VPC, and each has the mark: those of a load balancer since P63, of an `aws_instance` since P64, and of the [compute that runs as a role](./compute-roles.md#how-an-unknown-network-is-read) since P65. So a flow that would work from each of them is `Unreachable` or `NotAttached` too, until an `override` writes the real subnets.
- **Two parts in one subnet that the state does not hold are not read as beside each other** where the state does not hold their VPC either. An attacker on one of them who goes on to the other by private addresses is not seen.
- **A route table in the state is taken to show every route.** Its `route` is an attribute that the provider computes, so a refresh should put the routes of `aws_route` there, also those of another state. This was read from the schema of the provider, and not tried. Until then a route to the gateway is not seen, and the part is read as private.
- **The main route table is not read,** also where Terraform manages it (`aws_default_route_table`, `aws_main_route_table_association`).
- An `intent.infra` that declares `Internet` itself fails with `DuplicateDeclaration` once the generated file declares it. Remove the line.

### What T3 does not model

Resources not in the mapping table are listed under `// not modeled:`, as in T1. These are deferred past T3.

- **HA VPN, Classic VPN, Cloud Interconnect, VPC network peering, BGP of Cloud Router.** This is the GCP version of T2, and it becomes a separate stage (T3b). The built-in types `HaVpn` and `ClassicVpn` exist.
- **Read replicas (Cloud SQL with `master_instance_name`).** A `// note:` remains.
- **Backends of network endpoint groups (NEG), target pools.** The backend members cannot be decided, so a `// note:` remains. A group that sends to the Internet is read since P61 ([What a state only names](#what-a-state-only-names)). Since P54d a serverless group of a Cloud Run service or a function of the state is read: the service fulfils the backend service ([callers.md](./callers.md#load-balancers-in-front-of-a-service)).
- **Instances of managed instance groups.** They are not in the state, so the role's members are empty. `check` raises the `RoleUnderfilled` error. This is the same reading as Auto Scaling in T1. The subnet is known from the instance template, but it is not used for the `attaches` of a load balancer, because a template does not show that an instance exists.
- **Firewall rules.** They were out of scope in T3. The compromise-resistance stage S2b models them as `Firewall` and `guardedBy` ([compromise.md](./compromise.md#s2b-generation-from-gcp)). Firewall policies, target pools, and TCP and SSL proxy resources stay under `// not modeled:`.

### What a state only names

<!-- constrained-by #t3-mapping-table -->
<!-- constrained-by #entry-and-forwarding-targets -->

**Problem (P61, 2026-12-31):** a public configuration, imported as it was, did not pass `check`. Its subnetworks are in a network that a data source finds, and one backend service sends to a site on the Internet. Its load balancer also serves files from a bucket, and no scenario that lost the bucket reached the site.

**Rule:**

- **The network of a subnet.** The types `aws.Subnet` and `gcp.Subnetwork` ask for a `partOf`. Where the state does not hold the network, or holds it only as a data source, the import declares `OutsideVpc<id>` or `OutsideNetwork<name>` by the id that the subnet gives, once for all its subnets, with no `terraform`. The peer of a peering is the same declaration. The `// note:` that the network is not in the state stays. Nothing else is read as being there: no route, no firewall, and no implied deny, because the rules of that network are in another state. For the same reason the attributes of the data source are not read. `drift` compares no `partOf` of such a subnet, so it does not see one that moves to another such network.
- **A public address in such a network.** Whether the routes of the network carry the Internet is in another state, and [what is unknown is read as reachable](./compromise.md#approach). So an instance of Compute Engine with an external IP, also one whose subnetwork the state does not hold, has `uncertain(Internet)` in its `attaches`, with a `// note:`. On AWS the [routes of the subnet](#routes-that-the-state-does-not-settle) decide, whether the state holds the VPC or not. The firewall rules and the security groups are read as elsewhere. An internet gateway of the state attaches to such a VPC, so its public subnets are reached as those of any VPC.
- **The network of a machine on Google Cloud (P83).** An instance, a managed group, the nodes of GKE or Composer, or a connector may name a subnetwork that the state does not hold. The network that it names is then its `attaches`: the one of the state, with each subnetwork of it as `uncertain(...)`, or `OutsideNetwork<name>`, declared as above. So it gets to what else the state has there, and that gets to it; the rules of a network outside the state are unknown, and [read as letting everybody in](./compromise.md#approach). Such a declaration has the `routes` of its [peerings](#peerings-of-google-cloud), and is an `uncertain(...)` key of its peers', because the range of the machine is unknown. Where the state does not give the network either, it may be in each one of its project: `uncertain(...)` on each subnetwork there. Until P83 an instance was on the Internet or nowhere, and the others on no network where the state did not hold theirs, each a false `met`.
- **A store or a load balancer on Google Cloud (P84).** A Cloud SQL or a Memorystore instance `attaches` to the network that it names, `OutsideNetwork<name>` where the state does not hold it. It is behind a peering of its own, so no other peering gets to it: a key for that network in its peers' `routes` is `uncertain(...)`, and so are its own routes, which an attacker uses and no flow does. An internal forwarding rule whose subnetwork the state does not hold is placed as a machine is, except one of Cloud Service Mesh (`INTERNAL_SELF_MANAGED`), which is no address. A load balancer is also on the networks of the instances that it sends to, whether the state holds their subnetworks or not. Until P84 a check of such a store or an internal balancer was `not decided` or a false `met`, a flow there had no path, and `resistsCompromise` of an instance behind an external balancer said `met` wrongly.
- **The subnet of a NAT gateway (P67).** Routes go through the gateway, so it has to be on some network for certain, and `check` failed with `NotAttached`. The import declares `OutsideSubnet<id>` by the `subnet_id`, once for all the gateways in it, and the gateway `attaches` to it. Its zone is not known, so its `in` is the region, with a `// note:`, and no zone loss reaches it. A public one also has `uncertain(Internet)`: an attacker behind it goes on to the Internet, and a flow is `Unreachable` until an `override` of `attaches` writes `Internet` without the mark (and `in` its zone, see the limits). A gateway for the whole VPC (`availability_mode = "regional"`) has no subnet and is on its `vpc_id`, read alike.
- **An address on the Internet behind a backend service.** The endpoint group is one component outside the state, as an [origin of Cloudflare](./cloudflare.md#c2-generation-from-terraform) is, with the `address` of its one endpoint. A group of several endpoints is one component too, with a `// note:`. That errs toward no redundancy. A group of another kind, as `PRIVATE_SERVICE_CONNECT`, stays a `// note:`, and `check` says `RoleUnderfilled`.
- **A backend bucket.** The load balancer `requires` its role as it does a backend service. It is not in `forwardsTo`: whoever gets to the load balancer reads objects, and does not connect to the bucket. A backend bucket whose bucket is not in the state is listed as not modeled, with a `// note:`.

**Limits:**

- **What else is in such a network is not seen,** nor how it gets in: a machine without a public address there is reached only from what the state holds, and a peering or a VPN of the other state is a way in that no check sees.
- **The way out of a machine with a public address is not taken to work,** since P62: the network may have no default route. Write `attaches` with `Internet` in an `override` where it has one.
- **A NAT gateway is not lost with a zone where the state does not hold its subnet.** An `override` that writes only its `attaches` makes a flow over it work, and `survives` of the loss of its zone is then a false `met`. Write its `in` too, which `drift` takes ([A zone that the state does not hold](#a-zone-that-the-state-does-not-hold)).
- **A NAT gateway with neither a `subnet_id` nor a `vpc_id`** is on no network, and a route through it is `NotAttached`. An applied gateway has one of them.
- **A copy that Cloud CDN keeps is not counted.** A site that serves most files from the cache is judged as if it read the bucket each time.
- **The permission checks do not see the way through the load balancer.** Whoever reaches it reads what the backend bucket serves, also where IAM gives them nothing on the bucket. The import says so in a `// note:`.

### A part whose zone the state does not hold

<!-- constrained-by #t5-managed-data-stores -->

<!-- constrained-by ./unknown-placement.md#the-language -->

**Problem:** until P76 (2027-01-01) a part of Cloud SQL, ElastiCache or Memorystore whose zone the state does not name was `in` the region, so no zone loss stopped it, and `survives` of its zone was a false `met`. P71, P72 and P76 put it in every zone that it may be in, which made a false `unmet` of the loss of each zone that it is not in, and a false `met` of the loss of two where no zone was known.

**Rule (P78, 2027-01-02):** such a part is written `in: oneOf(...)`, and a check that depends on where it is is `not decided` ([unknown-placement.md](./unknown-placement.md)).

| What the state holds | The `in` of the part |
|---|---|
| Every subnet of its group, each with its zone (RDS, ElastiCache) | `oneOf` the zones of the group |
| Not all of them, or no subnet group (Cloud SQL, Memorystore) | `oneOf(<region>)`: any zone there, also one that the model does not declare |
| The zones of all nodes of a cache without automatic failover, and not which is the primary | `oneOf` the zones of the nodes |
| Both zones of a Cloud SQL `REGIONAL`, and not which has the primary | `oneOf` the two, for each part |

Where the vendor does not put all the parts in one zone, the role has `apart: "zone"`: the standby of RDS, Cloud SQL `REGIONAL`, Memorystore `STANDARD_HA`, and ElastiCache, or a shard of it, with `multi_az_enabled`. It is left out where the zones that the state names already show it. If one part alone has no zone, and the others are all in one, that zone is left out of its `oneOf`. Where this leaves one zone, the part is `in` it.

That the parts are apart is documented. Cloud SQL: [the zones must be different](https://docs.cloud.google.com/sql/docs/mysql/configure-ha). Memorystore: the alternative zone is one [in addition to](https://docs.cloud.google.com/memorystore/docs/redis/reference/rest/v1/projects.locations.instances) the first. ElastiCache: "[Multi-AZ requires at least one replica in a different Availability Zone from the primary](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/AutoFailover.html)", in every shard, and without it "replicas are not guaranteed to be in different Availability Zones". AWS documents no error for a call that breaks this, so the reading rests on that sentence.

A cache node and a standby of RDS `attaches` the subnets of the group in the zones it may be in, as `uncertain(...)`: an attacker there gets to it, and a flow to it is `NotAttached`. An `override` of the `in`, and of the `attaches` of such a part, settles it ([A zone that the state does not hold](#a-zone-that-the-state-does-not-hold)).

**Limits:**

- **With `oneOf(<region>)` no objective on a figure is decided:** the part may be in a zone that the model does not declare, which has no figure (`ZoneNotDeclared`). `avail` shows the range over the zones that the model declares, and exits with 2. An `override` with `in: oneOf(ZoneA, ZoneB, ZoneC)` of the zones of the region settles that, and `drift` takes it.
- **The figures of a service on many such parts are `not decided`** (`TooManyPlacements`). That is a sharded cache of 5 shards with a replica each in a group of three zones, or of 4 where only the region is known. The checks on failures are decided one store at a time, and are not limited by this: 30 shards took 0.2 s.
- **Of a Cloud SQL instance with one zone named, one of the two parts is there,** and the model cannot say it. The loss of two other zones is `not decided`, where it is survived. `drift` knows it: an `override` that puts neither part there is `DriftMismatch`.

**Measured** with [`prototype/placement/imported.py`](../prototype/placement/imported.py) on random stores of eight kinds, in one to three zones, against the placement that each was made from. Each is asked about the loss of each zone and of each pair, and every objective is shorter than the failover. Half of the Cloud SQL and ElastiCache stores have failed over since.

| Zones in the state | Stores | `survives` false | `meetsRto` false | `meetsRpo` false |
|---|---|---|---|---|
| Each with a chance of 35% | 2,500 | 0 | 116 of 15,000 | 116 |
| 70% | 1,200 | 0 | 115 of 7,200 | 115 |
| All | 1,200 | 0 | 161 of 7,200 | 161 |

Each false verdict that is left is of an ElastiCache group whose primary has moved ([The primary after a failover](#the-primary-after-a-failover)). On the same stores `drift` finds nothing in the file as it is written, and of 20,640 placements written by hand it refuses those, and only those, that the state does not allow. A file generated before P78 is `DriftMismatch` where a part has a `oneOf` now, and has to be imported again. That goes for every Cloud SQL `REGIONAL`.

### The primary after a failover

<!-- constrained-by #t5-managed-data-stores -->

`meetsRto`, `meetsRpo` and the time of a `switchover` in the figures ask whether the loss takes the primary. A failover moves it, so a primary read from what was asked for at the creation is a false `met` for the zone it has moved to. What the import reads (P77, 2027-01-02):

| Store | The primary | After a failover |
|---|---|---|
| Aurora | The instance with `writer: true` | Right once the state is refreshed |
| `aws_db_instance`, Multi-AZ | `availability_zone` | The same: [RDS updates it](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.Failover.html) some minutes after the failover |
| `google_redis_instance`, `STANDARD_HA` | In `current_location_id`, else in `location_id`. The replica is in the other of `location_id` and `alternative_location_id` | The same. Google changes [neither of those two](https://docs.cloud.google.com/memorystore/docs/redis/manual-failover-overview), and until P77 they were all that was read |
| `google_sql_database_instance`, `REGIONAL` | In either of the two zones of `location_preference`, since P78 | Right: each check that depends on which is `not decided`. The instance [serves from its secondary zone](https://docs.cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances) until a failback, and the provider has no attribute for it. A `// note:` says so |
| ElastiCache | The first node | Not seen: the API does not say it reliably ([T5](#t5-managed-data-stores)) |

Whoever knows where the primary of Cloud SQL is writes `in` of both parts in an `override`, which `drift` takes:

```
override SqlDatabaseInstanceOrdersPrimary { in: AsiaNortheast1B }
override SqlDatabaseInstanceOrdersStandby { in: AsiaNortheast1A }
```

**Limits:**

- **`drift` does not compare which member is the primary.** It compares the zones of the members as a set, so a file from before a failover stands, and its `meetsRto` and `meetsRpo` are those of the old primary until it is imported again.
- **With read replicas** the primary of a Memorystore instance may be in a third zone. The replica of the model is then the one in `location_id`. The others are left out, so the loss of its zone and that of the primary together is a false `unmet`.

**Measured** on 400 random Memorystore instances, half of them after a failover, each of their two zones in the state with a chance of 35%. For the loss of one zone that the state names, `meetsRto` was a false `met` 100 times and `meetsRpo` 100 times, and neither is now. On 300 random Cloud SQL instances, all after a failover, `meetsRto` of the loss of one zone was a false `met` 145 times until P78, and never is now.

### A zone that the state does not hold

<!-- constrained-by #drift-check -->

**Problem (P69, 2026-12-31):** the import wrote the region as the `in` of a part whose zone the state does not hold, so no zone loss reached it. Writing the zone in an `override` is what makes `survives` see that loss, and `drift` reported it as `DriftMismatch`. The more correct model failed the check.

**Rule:** `drift` reads the state as if it held the zone that the model writes, when that zone agrees with everything the state says of it. The parts are:

| Part | When the state does not hold its zone |
|---|---|
| `aws_nat_gateway` | Its `subnet_id` is in another state |
| The standby of a Multi-AZ `aws_db_instance` | Its subnet group spans three zones or more, or not all of its subnets are in the state |
| The nodes of `aws_elasticache_replication_group`, in shards or not | Neither `node_group_configuration` nor `preferred_cache_cluster_azs` names one for each node, as in a state of a provider before 6.20.0. Without automatic failover, its nodes are in several zones |
| `google_sql_database_instance`, its primary and its standby, or the instance itself without a standby | `location_preference` names none. With a standby always: it does not say which part is where |
| The primary and the replica of `google_redis_instance` | `location_id` or `alternative_location_id` is not there |

A zone agrees when all of these hold:

- It is the only `in` of the part, or a zone in its `oneOf`, of which all agree. It is `in` the region of the state, when the state names one, and its `label` begins with the name of that region, as the names of zones do. A zone with a `label` of its own would be a second zone, which the loss of the real one does not reach.
- The subnet group has a subnet there, when the state holds every subnet of the group.
- An `override` writes it. An import before P78 wrote zones that it did not know, so a zone in a generated file settles nothing.
- It is not the zone of the primary, for a standby of `aws_db_instance` and for the replica of `google_redis_instance`. The two parts of a `google_sql_database_instance` are not in one zone, and one of them is in the zone that `location_preference` names, where it names one. Nor is it the zone of the other nodes, since P76, for the one node without a zone of a cache, or of a shard, with `multi_az_enabled`. Google puts the two in [different zones](https://docs.cloud.google.com/sql/docs/mysql/configure-ha), as AWS does.

The nodes of a cache without automatic failover are in the zones that the state names, when it names one for each: the zone is one of these. The part is then on the subnets of the group in that zone, so its `attaches` has to name them: `override OrdersStandby { in: ApNortheast1c, attaches: [SubnetC] }`, or `attaches: []` where the state holds no subnet of that zone. The members of a role are compared without regard to which is which, as before, and so are the shards of a cache. Leaving what the import wrote is no drift.

**Limits:**

- **Nothing checks that the zone is the real one.** The state does not say it.
- **A role with one more member, written by hand, is compared as before:** the zones of the state's own members are not taken there.
- **A part that is regional is not one of these.** A NAT gateway for the whole VPC, a load balancer and a VPC in a zone are `DriftMismatch`. So is a load balancer whose subnets are in another state, though a Network Load Balancer may have one zone.

### Drift check in T3

It compares the same fields as T1: `in`, `partOf`, `attaches`, `routes`, the set of zones of a role's members, and the type.

- **A drift in type choice is `DriftKind`.** The treatment of the Multi-AZ Transit Gateway in T2 extends to three pairs: instances (`GceInstance`, `GceMemoryOptimizedInstance`), load balancers (`CloudLoadBalancing`, `CloudLoadBalancingStandardTier`), and Cloud SQL HA (`CloudSqlEnterpriseHa`, `CloudSqlEnterprisePlusHa`). A declaration is right if its type extends the type the state selects and does not extend the other type of the pair.
- **`scope`, `switchover`, `replication`, and `mode` are not compared.** `scope` is decided by the type and the kind of forwarding rule, and the other three are values the user may rewrite.
- Rewrite the state of the [prototype](../prototype/terraform/gcp_import.py) as follows and check the diagnostics.

| State rewrite | Diagnostic |
|---|---|
| Delete `google_compute_instance.bastion` | One `DriftMissing` |
| Set the `machine_type` of `google_compute_instance.app["a"]` to `m3-ultramem-32` | One `DriftKind` |
| Set the `edition` of `google_sql_database_instance.orders` to `ENTERPRISE_PLUS` | One `DriftKind` |
| Set the availability of `google_sql_database_instance.orders` to `ZONAL` | One `DriftKind` |
| Set the `network_tier` of `google_compute_forwarding_rule.batch` to `STANDARD` | One `DriftKind` |
| Set the NAT's `source_subnetwork_ip_ranges_to_nat` to `ALL_SUBNETWORKS_ALL_IP_RANGES` | One `DriftMismatch` (`routes` of `SubnetworkWeb`) |
| Set the network's `delete_default_routes_on_create` to true | Two `DriftMismatch` (`routes` of `SubnetworkApp`, `attaches` of `InstanceBastion`) |
| Add an untagged `0.0.0.0/0` route (next hop an IP, priority 500) | The same two as above |
| Empty the `instances` of `google_compute_instance_group.app["b"]` | One `DriftMismatch` (zones of the members of `BackendServiceApp`) |
| Add one `google_compute_instance` | One `DriftUnmodeled` |

### T3 example

The [prototype](../prototype/terraform/gcp_import.py) generates from the state of [gshop.tf](../prototype/terraform/gshop.tf). As in T1, the state was built without a GCP project. It is the real output of `terraform plan -refresh=false` (provider 7.x, dummy access token), with IDs and references filled in by [make_gcp_state.py](../prototype/terraform/make_gcp_state.py).

I added hand-written flows and one member of a managed group to the generated model. `check` passed with no errors. The `paths` and minimal cut sets are as follows.

| Flow | Path | Minimal cut sets |
|---|---|---|
| app (a、外部 IP なし) → 決済 | `SubnetworkApp -> RouterNatNat -> Internet` | {AsiaNortheast1}, {RouterNatNat} |
| bastion (外部 IP あり) → 決済 | `Internet` | none |
| 利用者 → グローバル LB | `Internet` | none |
| グローバル LB → app (a) | `SubnetworkApp` | {AsiaNortheast1} |
| app (a) → DB スタンバイ | `SubnetworkApp -> local(NetworkShop) -> NetworkShop` | {AsiaNortheast1} |
| app (a) → 公開 IP の Cloud SQL | `SubnetworkApp -> RouterNatNat -> Internet` | {AsiaNortheast1}, {RouterNatNat} |
| app (a) → 内部 LB | `SubnetworkApp` | {AsiaNortheast1} |

- The app without an external IP has the Cloud NAT as a single point of failure. The bastion does not go through the NAT.
- The route with tag `proxy` stays in a `// note:` and appears in no path.
- The role `RegionBackendServiceBatch` of the managed group gives a `RoleUnderfilled` error until you add members by hand.

### Effect on the base

Some places in the T1 and T2 generation and `drift` assumed AWS only. T3 widens them as follows. The generated output and the `drift` output for an AWS state do not change by one byte.

- **A built-in type has its own module.** The `import` lines are one per module.
- **The region of a zone.** On AWS it comes from the resource's `region`. On GCP it comes from the zone name.
- **Declarations without `in`.** A VPC network and a global load balancer write no `in`. `drift` compares the absence of `in` as a value too.
- **Resolving references.** Lookup uses `id`, and also `self_link` with the prefix removed. AWS IDs do not start with `https://`, so their lookup does not change.
- **Type groups.** The Multi-AZ pair that `DriftKind` reads widens to groups of two or more types.

### Interpretations in T3

<!-- constrained-by #t3-gcp -->
<!-- constrained-by #interpretations-in-t1 -->

This document left some points open, or the prototype differed on them. The T3 implementation reads them as below. Where in doubt, it takes the reading that proves less. The T1 and T2 interpretations stay as they are unless written here. The 10 rewrites in the "Drift check in T3" table were run in the implementation, and the number of diagnostics and the declarations matched what is written. The paths and minimal cut sets in the "T3 example" table also matched in the sample.

**Input**

- Of numeric attributes, only integers are read, because the route `priority` needs them. The T1 rule "numbers are not read" remains only for non-integer numbers and `null`. The AWS rules read no numbers, so the AWS generated output does not change.
- A route without `priority` gets the provider default, 1000. A network without `delete_default_routes_on_create`, or with it false, counts as having the system default route. This is the provider default.
- The default internet gateway is a `next_hop_gateway` that is `default-internet-gateway` itself, or a URL that ends with `/default-internet-gateway`.
- The region of a zone is the name minus the trailing `-` and one lowercase letter. A zone whose name does not end that way has no decidable region. It is an error, like a state with a missing attribute (exit code 1, empty standard output).
- `machine_type` is judged by the last part after `/`. The provider writes a name, but this gives the same type even if a URL is written.
- A forwarding rule without `load_balancing_scheme` gets the provider default, `EXTERNAL`.
- If Cloud SQL has neither `effective_availability_type` nor `availability_type`, it is treated like `ZONAL`, the side that claims no redundancy. `ipv4_enabled` attaches to `Internet` only when true.
- If a network interface has no `network`, the subnet's `network` is used.

**Resolving references**

- Both `id` and `self_link` are looked up with the leading `https://www.googleapis.com/compute/<version>/` removed. AWS IDs use the same table, but they have no prefix, so their lookup does not change. If two resources hold the same value, the earlier one in the state wins.
- The `// note:` for an unresolved reference has the same form as AWS (`<resource>: <attribute> <reference> is not in the state`). When it points at a resource of another type, it says `which is not an <type>`, with the allowed types joined by ` or `.
- The prototype silently drops many references that it cannot resolve: the subnet of an instance, `private_network` of Cloud SQL, `subnetwork[]` of a NAT, the service of a URL map, `instances` of an instance group, and others. To match this document, all of them now leave a `// note:`. A route whose network is not in the state also leaves a `// note:` (the prototype does not read it).
- When a reference resolved in one place is looked up again by another rule (for example, looking up the NAT router's network in the subnet rule), the second lookup writes no second `// note:`. Notes with the same cause do not stack.

**Generation output**

- A name is built from the type with `google_compute_` removed, or `google_` if that is absent. `google_compute_router_nat.nat` becomes `RouterNatNat`, and `google_sql_database_instance.orders` becomes `SqlDatabaseInstanceOrders`. This matches the prototype.
- The names of the `gcp` built-in types count as taken only when the state has a `google_` resource. If they always counted, the declaration name of `aws_vpc.network` would change from `VpcNetwork` to `VpcNetwork2`, and the AWS generated output would change.
- The declaration order is the AWS types, then VPC network, subnet, Cloud NAT, backend service (global, then regional), instance, forwarding rule (global, then regional), Cloud SQL. This matches the prototype.
- The order of `// note:` lines also matches the prototype. They follow the order of the rules. Notes about backend service members (a managed group, a backend that is not an instance group, an instance not in the state) come after all other notes. The note for a route whose network is not in the state comes first. For Cloud SQL HA, the note on the `switchover` comes before the one on the zones (the reverse of RDS, and the prototype's order).
- Field order is `label`, `scope`, `attaches`, `terraform` for a global load balancer, and `needs`, `mode`, `switchover`, `replication` for a Cloud SQL HA role.
- `scope: "global"` is written on a global forwarding rule, as this document says. The prototype does not write it. The comparison with the prototype leaves out `scope`, as it does `cidr`.
- A global forwarding rule is `CloudLoadBalancing` whatever its `network_tier`. The prototype makes it `CloudLoadBalancingStandardTier` for `STANDARD`, but I followed this document's type table.
- A Cloud NAT whose router is not in the state still creates a declaration. Its `in` is the NAT's own `region` (the same region used to look up the router), and `attaches` is `Internet` only. It serves no subnet, and a `// note:` gives the reason. The prototype creates no declaration. Without a declaration, `drift` could neither compare that NAT nor report it as `DriftUnmodeled`.
- A NAT whose `source_subnetwork_ip_ranges_to_nat` is none of the three values serves no subnet, and a `// note:` remains.
- A network interface that has no subnet name, an internal forwarding rule without `subnetwork`, a forwarding rule with neither a backend service nor a target, and an external IP whose network is not in the state each leave a `// note:`.
- An empty `attaches` is not written (the prototype writes `attaches: []`).
- If a network has no candidate default route to the internet at all (`delete_default_routes_on_create` is true and there is no route), the network itself gets no `// note:`. This matches the prototype. The notes for the subnets and instances that lose routes give the reason.
- The `// note:` for a managed instance group is written as a note of the backend service that uses it. A managed group that no backend service uses writes nothing, because there is no role without members, so there is nothing to point out.
- A read replica leaves only a `// note:`, creates no declaration, and is not covered by `DriftUnmodeled`. This is the same treatment as "What is not modeled" in T2.

**Drift check**

- **Link to `Internet`:** T1 did not compare `Internet`, on the rule "references to declarations without an address are not compared". But "`attaches` of `InstanceBastion`" in this table does not appear unless `Internet` is compared. So, only for GCP declarations (Cloud NAT, instance, forwarding rule, Cloud SQL), the check compares whether they attach to `Internet`. The model's `Internet` is the network named `Internet` that has no `terraform`. The generated file writes it so. If you rename it, GCP declarations are compared as not attached to `Internet`. AWS declarations are still not compared, but for the compute of [compute-roles.md](./compute-roles.md#proved-and-assumed). The message appends `Internet` at the end of the `attaches` list.
- **Zones of backend service members:** T1 compared only the zones of members with no address (RDS members) and did not compare `fulfils`. The row "empty the `instances` of `instance_group.app["b"]`" would not appear that way. Only for backend services, the check compares the set of zones of members that have `terraform` (instances) with the set of zones of the instances the state's instance groups show. The model side's zones are the `in` of the model's members. Members without `terraform` (those added by hand to a managed group) are not compared, because comparing them would make the sample with hand-added members a drift. Members not in the state, and instances the model does not write, are left out of the comparison, as in T1. The T1 target group is still not compared.
- **Type groups:** Read literally, "a declaration is right if its type extends the type the state selects and does not extend the other type of the group" makes a declaration that extends none of the group (a Transit Gateway written as the root `Component`) a `DriftKind` when the state selects `TransitGateway`. The T2 implementation does not treat this as drift, and T1 says "rewriting `Ec2Instance` as `Component` is not drift". To fit "the AWS `drift` output does not change by one byte", a declaration that extends none of the group counts as right only when the state selects the group's default type (the type chosen when the attributes claim nothing: `TransitGateway`, `GceInstance`, `CloudLoadBalancing`, `CloudSqlEnterpriseHa`). If the state selects a non-default type, it is `DriftKind`.
- The `DriftKind` message looks through the group's types, non-default type first, and names the first type that the declaration extends but the state does not select, or that it does not extend but the state selects. For the T2 Transit Gateway, the message stays the same as before in this order.
- `in` is compared as a set, so adding `in` to a VPC network or a global load balancer, which have none, is a drift of the form `in: model [...], state []`.
- The `bounds:` line is unchanged. The compared fields now include `Internet` and the backend service members, but changing the line would change the AWS `drift` output.
- The "set availability to `ZONAL`" rewrite changes both `effective_availability_type` and `availability_type`, because the former is read first.
- The "untagged `0.0.0.0/0` route (next hop an IP, priority 500)" gives the same diagnostics even if priority were not read, because it ties with the system route (1000). Reading priority is checked another way: adding the same route with priority 1500 is not drift.

**Samples and tests**

- [samples/terraform-gcp](../samples/terraform-gcp/) is one model made of the generated file and `intent.infra`. The payment endpoint is an external component with `scope: "external"`. For the role of the managed group, I wrote by hand a `BatchA` as a member, placed in zone a and attached to the subnet `app`. `check` passes with no errors or warnings.
- The `label` of a flow matches the first column of the "T3 example" table. The test reads the table, looks up each flow by `label`, and compares the paths and minimal cut sets.
- The comparison with the prototype output uses the same fields as T2, without `scope`. The `// note:` lines are the same as the prototype, order included. `scripts/gen-oracle.sh` runs `gcp_import.py` with `-I`, because it reads nothing from the same directory.

## Entry and forwarding targets

<!-- constrained-by ./compromise.md#s2a-generation-from-aws -->
<!-- constrained-by ./compromise.md#s2b-generation-from-gcp -->
<!-- constrained-by ./terraform-flow.md#layout -->

**Problem:** In S2a and S2b, a load balancer holds its forwarding target roles in `forwardsTo`. `forwardsTo` is used only for compromise paths, and the availability calculation does not read it. So a generated load balancer does not stop when all its targets stop. In an experiment with 12 configurations ([patterns/README.md](../prototype/terraform/patterns/README.md)), every configuration that used a load balancer gave a verdict stronger than reality unless `requires` was written by hand. For example, in `gcp-global-lb-2region`, `survives(Shop, LoseTokyo)` is `met` even when the Tokyo region, which holds the database, is lost. The hand-written configurations all fixed it the same way: `override` the load balancer, add the targets to `requires`, add one role for the service to depend on, and write that role in `fulfils`.

**Rule:** Add these two things to the declaration of every load balancer that has `forwardsTo` (`aws_lb`, `google_compute_forwarding_rule`, `google_compute_global_forwarding_rule`, including those inside modules).

| Addition | How it is written |
|---|---|
| Dependency on the targets | In `requires`, write the same roles as `forwardsTo`, in the same order. The field comes after `forwardsTo`, `keepsSource`, and `passthrough`, and before `fulfils` |
| Entry role | On the line right after the declaration: `const <name>Entry: Role = { label: "<address> (entry)", needs: 1 }`. Append this role to the load balancer's `fulfils`. If there is no `fulfils`, write `fulfils: [<name>Entry]` before `terraform`. A name clash gets a trailing number, as with other declarations |

The service depends on the entry role.

```ts
// intent.infra
const Shop: Service = { label: "shop", slo: 99.95, requires: [UserIn, GlobalForwardingRuleWebEntry] }
```

- **Multiple targets:** A load balancer that splits targets by host or path with URL map or listener rules. Which request goes to which target is a matter on the service's side, and the state does not show it. The generator writes all targets in `requires`. The verdict leans to the weaker side and never comes out stronger than reality. It writes a `// note: <address>: ...` for this, after all other `// note:` lines and before `// not modeled:`. To depend on only some of the targets, `override` it in `intent.infra`.
- **Why create an entry role:** A service's `requires` accepts only roles and flows. A load balancer is a component, so a service cannot depend on it directly. Without an entry role, the hand-writing side would have to `override` the load balancer just to depend on it. `override` rewrites the whole declaration, so every regeneration would force you to track changes in the copied values by hand.
- **Why put the dependency on the component:** I also considered putting `requires` on the role (`<name>Entry: Role = { needs: 1, requires: [...] }`). I did not take it. If you `override` the load balancer and put it in a hand-written role such as `fulfils: [primary(Web)]`, that role would no longer depend on the targets (`aws-multiregion-dr` has this shape). On the component, the dependency on the targets follows whichever role the component fulfils.
- **Cloudflare zones:** Not covered. The `forwardsTo` of a zone holds the DNS records and the load balancer roles. Those roles already `requires` the zone's entry role ([cloudflare.md](./cloudflare.md#c2-generation-from-terraform)). AWS and GCP load balancers behind Cloudflare depend on their targets through this rule. The dependency of a Cloudflare role attaches through that component.
- **Relation to `override`:** If you `override` a load balancer, copy the generated `requires` and `fulfils: [<name>Entry]` too. Without them, the entry role has no members, and `check` stops with `RoleUnderfilled`. I chose stopping over a verdict that silently comes out stronger.
- **`drift`:** Unchanged. `requires` and `fulfils` are fields that the [drift check](#drift-check) does not compare. The entry role has no `terraform`, so it is not a declaration to compare.
- **A service that depends only on a flow** (`UserIn: Flow = { from: Internet, to: <load balancer> }`) and not on the entry role gives the same verdict since P55: [what requires a flow](./network.md#what-requires-a-flow) requires its end, here the entry role. Before, the verdict came out stronger than reality.

## T5 managed data stores

<!-- constrained-by #mapping-table-t1-aws -->
<!-- constrained-by #t3-mapping-table -->
<!-- derived-from ../prototype/terraform/patterns/README.md#gaps-found -->

**Problem:** Aurora, ElastiCache and Memorystore are not mapped. A service that needs one of them has nothing in the generated model to stop it, so the verdict comes out stronger than reality, and `drift` cannot see the data store change. In the pattern experiment, removing the Aurora reader from the state left `survives(Orders, LoseA): met` in a model built from the generated file, while the true model gives `unmet`. Setting ElastiCache to one node and Memorystore to `BASIC` did the same. Re-importing changed at most one `// not modeled` line.

**Rule:** every data store becomes one role, named from the cluster, replication group or instance resource and carrying its address, whatever its configuration. Its members are its nodes, placed in their zones. With automatic failover across two or more nodes the role is a failover role, as for Multi-AZ RDS and Cloud SQL HA; otherwise it is a plain role (`needs: 1`) whose one member is the node that takes writes. A service `requires` the role, so a state change that removes a replica or failover changes the verdict, not the names: an `intent.infra` written against one state still resolves against the other. (A service cannot require a component, and RDS single-AZ is a component; T5 does not follow that shape.)

| Terraform resource | Generated role | Members | Attributes read |
|---|---|---|---|
| `aws_rds_cluster`, 2 or more instances in 2 or more zones | `AuroraMultiAz`, `needs: 1`, `replication: "sync"`, `switchover: 60s` | One per `aws_rds_cluster_instance`, `type: "rdbms"` | `cluster_identifier`, `db_subnet_group_name`, `vpc_security_group_ids`, `global_cluster_identifier`, `replication_source_identifier` |
| `aws_rds_cluster`, 2 or more instances in one zone | `Role`, `mode: "failover"`, otherwise the same. The Aurora Multi-AZ SLA does not apply | Same | Same |
| `aws_rds_cluster`, one instance | `Role`, `needs: 1` | The instance, as `AuroraSingleAz` | Same |
| `aws_rds_cluster_instance` | Folded into its cluster's members: `in` its zone, `attaches` the subnet of the cluster's subnet group in that zone, `guardedBy` (S2a) from the cluster's security groups, `terraform` its own address. The primary is the instance with `writer: true`, else the lowest `promotion_tier`, else the first in state order. An instance whose cluster the state does not hold is listed as `// not modeled` with a `// note:` | | `cluster_identifier`, `availability_zone`, `writer`, `promotion_tier` |
| `aws_elasticache_replication_group`, `num_cache_clusters` 2 or more and `automatic_failover_enabled` | `ElastiCacheMultiAz` if `multi_az_enabled`, else `Role`. `mode: "failover"`, `needs: 1`, `replication: "async"`. No `switchover` (below) | One per node, `type: "cache"` | `num_cache_clusters`, `automatic_failover_enabled`, `multi_az_enabled`, `node_group_configuration`, `preferred_cache_cluster_azs`, `subnet_group_name`, `security_group_ids`, `num_node_groups`, `global_replication_group_id` |
| `aws_elasticache_replication_group`, `num_node_groups` 2 or more (cluster mode) | `Role`, `mode: "shards"`, `quorum: "majority"`. Its members are its shards, one role each by `node_group_id`: `mode: "failover"`, `needs: 1`, `replication: "async"` with a replica, else `needs: 1`, `replication: "none"`; `share(<group>, <slots>)` when the slots are uneven. No `switchover` ([cluster-mode.md](./cluster-mode.md)) | One per node of each shard, `type: "cache"`, the primary first | `num_node_groups`, `replicas_per_node_group`, `node_group_configuration` (`node_group_id`, `slots`, `primary_availability_zone`, `replica_availability_zones`, `replica_count`), `parameter_group_name`, `aws_elasticache_parameter_group` (`cluster-require-full-coverage`), `subnet_group_name`, `security_group_ids` |
| `aws_elasticache_replication_group`, one node or no automatic failover | `Role`, `needs: 1` | The primary node, `ElastiCacheSingleAz` with one node, else `Component` `type: "cache"`. Replicas without automatic failover do not take writes and are left in a `// note:` | Same |
| `aws_elasticache_subnet_group` | Folded into the members' `attaches` | | `name`, `subnet_ids` |
| `google_redis_instance`, `tier` `STANDARD_HA` | `MemorystoreRedisStandardHa` (a new `Role` preset, `mode: "failover"`), `needs: 1`, `replication: "async"`, `switchover: 30s` | `Primary` in `current_location_id`, `Replica` in the other of `location_id` and `alternative_location_id` (since P77), `type: "cache"`, `attaches` the `authorized_network` | `tier`, `current_location_id`, `location_id`, `alternative_location_id`, `replica_count`, `authorized_network` |
| `google_redis_instance`, `tier` `BASIC` | `Role`, `needs: 1` | `Primary` in `location_id`, `Component` `type: "cache"` (Basic Tier has no SLA, so no type), `attaches` the `authorized_network` | Same |

- **Names:** an Aurora member is named from its own address. An ElastiCache member is the role's name plus `Node1`, `Node2`, in the order of `node_group_configuration` or of `preferred_cache_cluster_azs`; `Node1` is the primary. A Memorystore member is the role's name plus `Primary` or `Replica`.
- **`terraform`:** the role carries the cluster's, replication group's or instance's address. Aurora members carry their instance's address; ElastiCache and Memorystore members have none, as RDS members have none. `drift` compares the role as it compares RDS: the zones of the members, the union of their `attaches`, and the type, including a typed role against a plain one (`AuroraMultiAz` against `Role`). A removed Aurora instance that a hand-written member names gives `DriftMissing` on that member.
- **Zones:** a zone the state names and the model lacks is created, with `in` its region, as in T1 and T3. The zones of ElastiCache nodes are those of `node_group_configuration`, since P70: the provider reads it back for every group, with shards or not, from 6.20.0. `preferred_cache_cluster_azs` is what the configuration asked for when the group was created, and is not read back, so it counts only for a node that the block leaves out. The provider takes the first node for the primary, because the API does not say reliably which it is. After a promotion it may be another: the `primary(...)` of a failover role may then be out of date. In a group without automatic failover only the primary is a member. Where its nodes are in several zones, the member is `in: oneOf(...)` of them, since P78. A node whose zone the state does not name may be the primary too, and adds the zones that such a node may be in. The member `attaches` the subnets of each zone as `uncertain(...)`: an attacker goes by each subnet, and a flow to the node is `NotAttached`, as no flow counts on a network that is only assumed. A `// note:` says so. Whoever knows the primary writes its zone and its subnet in an `override`, which `drift` takes. In the other groups, a node with no zone in either follows [the rule for a part whose zone the state does not hold](#a-part-whose-zone-the-state-does-not-hold). With `multi_az_enabled` such a group is `apart: "zone"`, so the `slaAcross` condition of `ElastiCacheMultiAz` holds ([presets.md](./presets.md#conditions-of-a-role-sla)). A single node with no zone is a `Component` with `type: "cache"`, not an `ElastiCacheSingleAz`, whose `in` must be a zone: before P31 it was an `ElastiCacheSingleAz` with no `in`, which is `ConstraintViolation` since P29 (A5). An `override` that writes its zone settles it, and `drift` takes it ([A zone that the state does not hold](#a-zone-that-the-state-does-not-hold)).
- **Join keys:** an Aurora instance's `cluster_identifier` is matched against both the cluster's `cluster_identifier` and its `id`. In real states the two are equal. In mocked states only `id` matches. Where both the instance and the cluster carry `region`, it must match too: an identifier is unique only within a region, and the clusters of a global database often share one.
- **`switchover`:** not in the state. As for `RdsMultiAz` ([interpretations in T1](#interpretations-in-t1)), the generator writes the failover time the vendor documents, and a `// note:` asks you to replace it with a trusted upper bound. Aurora: "service is typically restored in less than 60 seconds, and often less than 30 seconds", so `60s`. Memorystore Standard Tier: "unavailable for an average of 30 seconds during automated repairs", so `30s`. Both are typical figures, not bounds. The quotes and URLs are in [SOURCES.md](../presets/SOURCES.md), with the RDS one.
- **ElastiCache writes no `switchover`.** AWS documents only "typically just a few seconds", which is not a figure. The generated role is a failover role without `switchover`, so `check` stops with `SwitchoverMissing` until you write one in `intent.infra` (`override <Name> { switchover: 30s }`); a `// note:` says so. This is the choice of the [entry rule](#entry-and-forwarding-targets): stopping rather than a verdict that is silently stronger, or a number nobody documented.
- **`replication`:** Aurora is `"sync"`: its replicas replicate asynchronously, but they share one cluster volume that AWS replicates synchronously across zones, so a promoted replica loses no acknowledged write. ElastiCache and Memorystore are `"async"` (Memorystore: "acknowledged writes might be lost during a failover").
- **No invented numbers:** `maxLag` is not written. A role with `replication: "async"` and no `maxLag` is valid: `meetsRpo` on a service that needs it is `not decided` (this stage changes `MaxLagMissing` from an error to that verdict; [rpo.md](./rpo.md)).
- **Not covered:** ElastiCache cluster mode with `cluster-require-full-coverage` set to `yes` in a parameter group of the state: every shard is needed, and it stays a `// not modeled` line with the reason ([cluster-mode.md](./cluster-mode.md#language), Decision 3). An Aurora global database or cross-region replica (`global_cluster_identifier`, `replication_source_identifier`) is declared as its regional cluster, with a `// note:` that the cross-region replica is not modeled (that needs a way to write an async replica apart from a sync failover). An ElastiCache replication group in a global datastore (`global_replication_group_id`) is likewise declared as its own region's group, with a `// note:`. Memorystore read replicas beyond the first (`replica_count` above 1) leave a `// note:`, because the state does not give their zones.
- **Declaration order:** after the databases of T1 and T3: Aurora, ElastiCache, Memorystore. Within a type, state order.

### Interpretations in T5

<!-- constrained-by #t5-managed-data-stores -->

The table above left these points open. The implementation reads them as below.

**Generation**

- An Aurora cluster with no instance in the state is a plain role with no member and a `// note:`. `check` then reports `RoleUnderfilled`, as for a target group with no member.
- An Aurora cluster with one instance writes no `switchover`, and `replication: "none"`. The same holds for an ElastiCache group with one node or no automatic failover, and for Memorystore `BASIC`: each plain store role with one member writes `replication: "none"`. `backsUp` and `corrupts` need a `replication` field, so an `intent.infra` that backs up or corrupts the store still resolves after the state loses its replicas; a `maxLag` it wrote becomes the warning `UnusedMaxLag` ([rpo.md](./rpo.md)). Its instance is not `primary(...)`, because the role is not a failover role. A `switchover` or a `primary(...)` that an `intent.infra` writes for it becomes the warning `NotFailover` ([language-reference.md](./language-reference.md#diagnostics)), not an error, for the same reason.
- The primary of an Aurora cluster is the instance with `writer: true`, else the one with the lowest `promotion_tier`. An instance without `promotion_tier` comes after every one with it. Ties go to state order. In the pattern state neither instance is the writer and the reader comes first, so the writer is the primary by its tier 0.
- The `guardedBy` of an Aurora instance is the cluster's `vpc_security_group_ids`; that of an ElastiCache node, the group's `security_group_ids`. They are written on the members. An Aurora instance compares its own. ElastiCache and Memorystore members are compared as a union at the role, as the parts of a Multi-AZ RDS are, so one node that loses its guard while another keeps it, or two nodes that swap zones, is not drift. A role with no member gets no `guardedBy`.
- An ElastiCache replication group without `num_cache_clusters` is an error that names the attribute, as for any attribute a rule cannot do without. A group with `num_node_groups` 2 or more is a shards role of its shards. Without `node_group_configuration` (providers before 6.20.0) the shards are numbered from `0001` with `replicas_per_node_group` replicas each, and [no node has a zone](#a-part-whose-zone-the-state-does-not-hold). A custom parameter group the state does not have is read as leaving `cluster-require-full-coverage` at `no`, with a `// note:`. Slots that differ by more than one between shards weigh each shard by its slots, `fulfils: share(<group>, <slots>)` ([shares.md](./shares.md#unequal-shares-p40)), with a `// note:` that a share of the slots is a share of the requests only when keys and traffic are spread evenly. `drift` compares each shard's share with its slots, within one slot, as `shares` on the group, and the zones of each shard, as `member zones` on the group: one entry per set of zones, with the number of shards that have it (`[ap-northeast-1a, ap-northeast-1c] ×3`). A shard whose nodes come to share a zone, and a shard added or removed, are reported; a replica added in a zone its shard already uses is not.
- An ElastiCache group with replicas and no automatic failover gets a `// note:` with the number of replicas left out.
- The `// note:` of an ElastiCache failover role names the role in the `override` it proposes: `override ElasticacheReplicationGroupMain { switchover: 30s }`. 30 seconds is an example, not a figure the generator stands behind.
- An `async` role (ElastiCache with automatic failover, Memorystore Standard Tier) gets a `// note:` that no `maxLag` is written and that `meetsRpo` is `not decided` where a failover to a replica sets the loss.
- A Memorystore `tier` other than `STANDARD_HA` is read as `BASIC`. `authorized_network` is resolved as a network of the state; one that is not in the state leaves a `// note:` and no `attaches`. With `replica_count` above 1, the `// note:` gives the number of replicas left out.
- The `// note:` of the Memorystore `switchover` says the 30 seconds is an average unavailability, which is what the page states, not a typical failover time.

**Drift check**

- The type of an Aurora cluster, an ElastiCache group and a Memorystore instance is compared as a Cloudflare zone's is ([Interpretations in C2](./cloudflare.md#interpretations-in-c2)): it is chosen between one preset (`AuroraMultiAz`, `ElastiCacheMultiAz`, `MemorystoreRedisStandardHa`) and a root `Role`, the default. A declaration that extends the preset while the state calls for `Role`, or that does not extend it while the state calls for it, is `DriftKind`. Its other fields are then not compared, so a role whose type changed with its members gives the `DriftKind` alone.
- The type of a member is not compared: an Aurora instance written as `Component` where the state calls for `AuroraSingleAz` is not drift, as `Ec2Instance` written as `Component` is not ([Interpretations in T1](#interpretations-in-t1)).
- Aurora members are resources, so the role compares their zones by address, as a backend service does ([T3](#t3-gcp)), and each instance compares its own `in`, `attaches` and `guardedBy`. The union of their `attaches` is not compared at the role: each instance already compares its own. A removed reader gives `DriftMissing` on its declaration and `DriftKind` on the cluster, whose type the state now calls `Role`. A reader moved to the writer's zone gives `DriftKind` on the cluster and `DriftMismatch` on the reader's `in` and `attaches`.
- ElastiCache and Memorystore members have no address. They are compared at the role on their zones and the union of their `attaches`, as the parts of a Multi-AZ RDS are.
- A part is known, as a source a security group allows, by the suffix of its name (`primary`, `standby`, `node2`), as its `label` ends. Before T5 it was known by whether it was the primary, which cannot tell two replicas apart.

**Samples and tests**

- `samples/terraform-aurora-redis/` and `samples/terraform-memorystore/` are generated from the states of the pattern experiments `aws-ecs-aurora-redis` and `gcp-cloudrun-sql`. Their `intent.infra` names only the data store roles, so `crates/infracle-cli/tests/terraform_datastores.rs` checks it against the file each changed state generates: reader removed, instances in one zone, one cache node, automatic failover off, Multi-AZ off, a global cluster, Memorystore `BASIC` and a second replica. Cluster mode (`num_node_groups` 3) has its own hand-written half in the test, since its role takes no `switchover`: each shard's does.
- A generated half of a sample does not check alone, since the ElastiCache role waits for the `switchover` its intent writes. The test walkers of the language server and of the core skip a generated file outside a model directory, as `common::sample_models` already did.
- In `samples/terraform-memorystore/`, `drift` reported the hand-written Cloud Run member of the backend service until P54d, which reads the serverless endpoint group. Now nothing differs.

### AlloyDB

<!-- constrained-by #t5-managed-data-stores -->
<!-- constrained-by #what-a-state-only-names -->
<!-- constrained-by ./unknown-placement.md -->

Until P85 the import listed `google_alloydb_instance` and `google_alloydb_cluster` as not modeled. Each **instance** is now a role of its own, as each has an address of its own: a service that reads from a read pool requires the role of the pool. The cluster gives its instances their network, their region and their key.

| `google_alloydb_instance` | Generated role | Members |
|---|---|---|
| `PRIMARY`, `availability_type` `REGIONAL` | `AlloyDbHa`, `needs: 1`, `switchover: 60s`, `replication: "sync"`, `apart: "zone"` | `Primary` and `Standby` |
| `SECONDARY`, `REGIONAL` | `Role`, `mode: "failover"`, else the same. The SLA names the primary and the read pools | The same |
| `PRIMARY` or `SECONDARY`, any other `availability_type`, or none | `Role`, `needs: 1`, `replication: "none"` | `Primary` |
| `READ_POOL` with 2 nodes or more | `AlloyDbReadPool`, `needs: 1`, `apart: "zone"` | `Node1` and `Node2`, for any number of nodes |
| `READ_POOL` with one node, or without a `node_count` | `Role`, `needs: 1` | `Node1` |

- **One vCPU:** [Google leaves such an instance out of the SLA](https://docs.cloud.google.com/alloydb/docs/reference/operational-guidelines), so its role is a plain `Role`. It is read from `cpu_count`, or from a `machine_type` that ends in `-1`.
- **Zones:** the state has none but `gce_zone`, which is what a basic instance asked for. With a standby it is not read: [the two nodes are in different zones](https://docs.cloud.google.com/alloydb/docs/high-availability) and swap at a failover. Every other node is `in: oneOf(<region>)` ([the rule](#a-part-whose-zone-the-state-does-not-hold)). Whoever knows the zones writes them in an `override`, which `drift` takes.
- **A read pool of more than two nodes** is written as two nodes that are not in one zone. Google says no more of them than that they are in two zones at least, and a part for each would pass the [limit of placements](./unknown-placement.md). A loss of both parts, or of two zones, may then be survived where the model does not say so. A `// note:` gives the number.
- **A read pool is not a standby.** It is in no failover of the primary, and nothing says that it needs the primary: Google writes that read pools "run independently of the primary instance" and stay online during its failover. What they do through a long outage of a basic primary is not documented.
- **No loss at a failover:** the log is written synchronously to the whole region, hence `"sync"`. The 60 seconds are [typical](https://docs.cloud.google.com/alloydb/docs/overview), not a bound, and a `// note:` says so.
- **A stopped instance** (`activation_policy` `NEVER`, or `state` `STOPPED` or `STOPPING`) has parts that do not fulfil it. `check` then says `RoleUnderfilled`, as for a target group without a member.
- **Network:** that of `network_config` of the cluster, or its `network` from before 6.0 of the provider. An instance is behind a peering of its own, as Cloud SQL is, so no other peering gets to it. A network by the number of a project that the state does not hold is `uncertain(...)`.
- **Private Service Connect:** it is in the network of each endpoint that the state shows: a `consumer_network` of `psc_auto_connections`, or a `google_compute_forwarding_rule` whose `target` is the `service_attachment_link`. Such an endpoint is [not reached across a peering](https://docs.cloud.google.com/alloydb/docs/configure-private-service-connect) either.
- **Where the state does not say the network,** as without the cluster or an endpoint, it is `uncertain(...)` in every network of the state, also of another project, since a cluster may be in a Shared VPC. An attacker uses it and no flow does. A `// note:` says so.
- **Public address:** `enable_public_ip` is `Internet` in `attaches`, as for Cloud SQL, whatever `authorized_external_networks` holds.
- **Rights:** the permissions of AlloyDB give `read`, `write` and `delete` of an instance ([the rows](./iam-import.md#the-rows-of-alloydb)). `roles/viewer` and `roles/alloydb.viewer` hold `alloydb.clusters.export`, so whoever has one of them reads the data.
- **Project:** an instance has none but in its names. Where they have the number of a project, the cluster gives the id, or a `google_project`. Where neither does, a grant on a project whose number the state does not give may reach it, and so may one on any folder or organization, and no deny policy surely does. The number is then the `account` of its parts, as for a GKE cluster.
- **Passwords are not read:** neither `initial_user` of the cluster nor the `password` of a `google_alloydb_user`. A secret that holds one is not read as unlocking the instance, so `cannot(App, "read", <a node>)` is a false `met` where `App` reads such a secret. A `// note:` says so where the state has IAM. Cloud SQL does not have this gap. Nobody's rights on a Memorystore instance are read, without a note.
- **Not read either:** its backups, the replication from a primary cluster to a secondary one (a `// note:`), an outbound public address, and that an endpoint without global access serves one region.

**Measured.** [`prototype/placement/imported.py`](../prototype/placement/imported.py) with `alloydb`: on 300 random instances of four kinds, no verdict on the loss of a zone or of two was false, and of 1,206 placements written by hand `drift` refused those, and only those, that the state does not allow. [`prototype/forwarding/gcp_peering.py`](../prototype/forwarding/gcp_peering.py): on 300 random configurations, whole and with a network, a subnetwork, a peering, a connector or a cluster missing, no `met` and no flow was false.

## Permission sets (P45)

<!-- derived-from ./iam-import.md#design -->

`import terraform` writes the IAM of a state as permission sets ([permissions.md](./permissions.md)). The mapping, the action table and every Decision are in [iam-import.md](./iam-import.md). P47 adds `Account` declarations and `account` on sets and components, a `Policy` per document that keeps a deny, created sets, `IdentityAnyone` held by every attacker, folder and organization IAM, and `runsAs` on S3b's and S3c's external components ([grant-scope.md](./grant-scope.md#implemented)). Since 2026-12-21 the `Account` declarations and the components' `account` are written in a state without IAM too, on every component whose own resource gives the account (an AWS `arn` or `owner_id`, a GCP `project` or `self_link`; a part of a database preset by its role's resource), and a name across AWS accounts is written only where the target's resource policy also allows it ([iam-import.md](./iam-import.md#account-scope-2026-12-21)). The list below is P45's.

- An `aws_iam_role`, an `aws_iam_user` and a `google_service_account` become `IamRole<Name>`, `IamUser<Name>` and `ServiceAccount<Name>`, with `terraform`. A role's set is the union of its inline and attached policies (customer policies from the state, AWS managed policies from a table of 14 whole documents) and of the queue and topic policies that name it; `trusts` comes from its trust policy. A user's set adds its groups' policies, and a user has `trusts: []`. A service account's set is the grants that name it.
- A principal outside the state (another account, an OIDC or SAML provider, `"*"` in a trust, a GCP person, group, domain or another project's account, an account with no resource) becomes `Identity<Name>` with its label and `trusts: []`, and no `terraform`. A service account that a grant names (P54d), or that something of the state runs as or may run as (P51c), has no `trusts`.
- `aws_instance` (by its instance profile), `aws_lambda_function`, `google_compute_instance`, `google_cloud_run_v2_service` and `google_cloudfunctions2_function` get `runsAs`, after `fulfils`. Since P51b so do ECS services and task definitions, Auto Scaling groups, CodeBuild projects, CloudFormation stacks, Glue jobs, Batch job definitions and Step Functions machines ([compute-roles.md](./compute-roles.md#implemented-p51b)), since P51c managed instance groups, Cloud Run jobs and Composer environments, and since P51d EKS and GKE clusters with their node groups and node pools ([compute-roles.md](./compute-roles.md#implemented-p51d)). Since P51c, compute of Google Cloud that names no account runs as the Compute Engine default service account, as the provider documents it for each kind ([compute-roles.md](./compute-roles.md#which-account-runs-when-none-is-named)). Since P51e `runsAs` also has a set `<Component>Environment` with `read` of each injected secret, and the logins whose passwords or keys are in plain text in an environment, a command, user data or metadata. The component `unlocks` those logins for whoever may describe it ([compute-roles.md](./compute-roles.md#what-a-component-is-given)). No value is printed.
- The sets are written after every other declaration: roles and users, then service accounts, in state order, then identities in name order. Their notes come after every other note.
- A statement is read against the declarations of the file: an allow writes `d("*")` only when its Resource is `"*"` and its Action covers every row of `d`, and names otherwise; a deny writes names only. `aws:SourceVpc` and `aws:SourceVpce` become `.from(N)` or `.notFrom(N)`; other conditions are notes.
- Since P50 `aws_s3_bucket`, `aws_dynamodb_table`, `aws_secretsmanager_secret`, `aws_kms_key` and `google_storage_bucket` are plain components with `account`, and their policies, public access blocks and lists are folded into the sets and into guardrails ([data-policies.md](./data-policies.md#implemented-p50a-and-p50b)). Since P50c the policy of an `aws_kms_key` and the `aws_kms_grant`s on it become the key's `admits`, and a customer key of a store, a queue, a database or a volume becomes `encryptedWith` ([data-policies.md](./data-policies.md#implemented-p50c)). Since P50d an `aws_secretsmanager_secret` `unlocks` the logins of the databases and the IAM users its versions hold, compared with the state in memory and never printed. The `aws_secretsmanager_secret_version`s (managed or read as data), `aws_secretsmanager_secret_rotation`s, `aws_iam_access_key`s and `aws_iam_user_login_profile`s are folded into it, and the `auth` and targets of an `aws_db_proxy` are read for it ([data-policies.md](./data-policies.md#implemented-p50d)). Since P50e `google_secret_manager_secret`, `google_secret_manager_regional_secret` and `google_kms_crypto_key` are such components too. The versions (managed or read as data), the managed rotations, `google_sql_user`, `google_service_account_key` and `google_storage_hmac_key` are folded into what a secret `unlocks` ([data-policies.md](./data-policies.md#implemented-p50e)).
- Since P51g the compute has `codeFrom`: the buckets and the repositories of images of the state that it takes its code from. What the state only does not rule out is among them, with a `// note:`, and what is outside the state has a note alone ([compute-roles.md](./compute-roles.md#where-the-code-of-a-component-is-named)).
- Since P51g `aws_s3_bucket_replication_configuration` gives a bucket the `codeFrom` of the one that is replicated into it, and `aws_ecr_lifecycle_policy` says whether a push alone replaces an image whose tag is immutable ([compute-roles.md](./compute-roles.md#what-replaces-an-image)).
- Since P51h `aws_datasync_task` with its locations and `google_storage_transfer_job` give a bucket the `codeFrom` of the one that they copy into it, and `aws_s3_bucket_versioning` and `aws_s3_bucket_lifecycle_configuration` say who empties a bucket that holds code, whose name is then free ([compute-roles.md](./compute-roles.md#implemented-p51h)). Of any other bucket the last two change nothing.
- Since P54b who may call an `aws_lambda_function` is a channel: `<Function>Calls`, whose label is `<address> (calls)` and which has no `terraform`, and one for each `aws_lambda_function_url`. They come from the URLs, the permissions, the rights of the state and what names the function ([callers.md](./callers.md#implemented-p54b)). An `aws_lambda_alias` stays `// not modeled:`; what it names is read as the function.
- Groups, policies, memberships and grants are folded into the sets; none is `// not modeled:`.

`drift` compares the sets by `terraform` address, identities by `label`, only for a model with a `cannot`, a `can`, or a `resistsCompromise` with `.withPermissions()`. An IAM role, user or service account in the state that no declaration writes is `DriftUnmodeled` in any model.

## Stages

1. **T1 (implemented):** The mapping table above, `import terraform`, `drift`, the `terraform` field, and string escapes.
2. **T2 hybrid connections and VPC-to-VPC (implemented):** [The section above](#t2-hybrid-connections-and-vpc-to-vpc). VPN gateway, Site-to-Site VPN, Direct Connect, VPC peering, Transit Gateway, the rule that maps a destination CIDR to a network, and the `cidr` field. VPNs and dedicated lines that end at a Transit Gateway, and the Transit Gateway's own route tables, come after T2.
3. **T3 GCP (implemented):** [The section above](#t3-gcp). VPC network, subnet, Cloud NAT, instance, backend service, load balancer, Cloud SQL.
4. **Entry and forwarding targets (P21, implemented):** [The section above](#entry-and-forwarding-targets). `requires` and the entry role for load balancers and forwarding rules. It applies on top of any of T1 to T3.
5. **T3b GCP hybrid connections:** HA VPN, Classic VPN, Cloud Interconnect, VPC network peering, BGP of Cloud Router.
6. **T5 managed data stores (P28, implemented):** [The section above](#t5-managed-data-stores). Aurora, ElastiCache and Memorystore for Redis; ElastiCache cluster mode in P37 ([cluster-mode.md](./cluster-mode.md)).
7. **Permission sets (P45, implemented):** [The section above](#permission-sets-p45). IAM roles, users, groups, service accounts and grants, as `PermissionSet` and `runsAs`.
8. **T4 reading a `plan`:** Also read the pre-apply configuration, but only where references can be fixed without evaluating expressions (references with no index, and indexes that are only `count.index` and `each.key`). References that cannot be fixed are errors.

[cloudflare.md](./cloudflare.md#c2-generation-from-terraform) defines the generation and drift check for Cloudflare resources (`cloudflare_*`) (C2, implemented). The `import` lines of a generated file go in the order `aws`, `gcp`, `cloudflare`.

## Out of scope

- Reading HCL and evaluating expressions. The tool reads the state that Terraform evaluated itself.
- Runtime entities that are not in the state, such as Auto Scaling group instances and ECS tasks.
- Security groups and network ACLs (same as [network.md](./network.md#out-of-scope)).
- A line-by-line merge with hand edits when regenerating. Put hand edits in `intent.infra` and rewrite `generated.infra` whole ([terraform-flow.md](./terraform-flow.md#layout)).
