# Cloudflare

<!-- constrained-by ./presets.md#import-and-built-in-modules -->
<!-- constrained-by ./terraform.md#t3-gcp -->

This document defines how Cloudflare enters an infracle model. It has two stages: the built-in module `cloudflare` and the warning `PerfectSla` (C1), and generation from a Terraform state with a drift check (C2).

## Questions

- What does a Cloudflare layer in front of the origin affect in service availability? If Cloudflare is down, users cannot reach the origin even when it is running. Can this dependency be seen as a single point of failure?
- When a Cloudflare load balancer spreads traffic over several origins, how far does origin redundancy help?
- Under `--basis sla`, is Cloudflare's contractual 100% ever mistaken for really never going down?

## Policy

- **A zone is one component and one role (the edge).** Cloudflare's SLA measures the whole "Service" per plan. The plan of the zone (domain) sets the SLA, so a zone is one component. A role's `requires` can point only at roles and flows. So we create one role that the zone component fulfils, and call it the "edge". Neither the SLA nor the model separates failures of individual edge data centers.
- **A proxied hostname is one role.** A load balancer, and the hostname of a proxied DNS record, is a role whose members are the origins. The role `requires` the edge. If the zone is down, the role is down even when all origins are up.
- **A 100% SLA is read as written, and a warning is issued.** The rule is the same as for Route 53 and Cloud DNS ([presets.md](./presets.md#open-decisions)).

We tried writing the zone as a component directly in `requires`. That gave the error `WrongKind` (it wants "a role or a flow"). With the edge role in between, `check` passes, and the cut sets come out as in [the C2 example](#c2-example).

## C1 Built-in module `cloudflare`

<!-- constrained-by ./presets.md#constraints-in-presets -->

| Type | Root | `sla` | Constraint | Source |
|---|---|---|---|---|
| `BusinessProxy` | `Component` | 100 | `type: "cdn"` | https://www.cloudflare.com/business-sla/ |
| `EnterpriseProxy` | `Component` | 100 | `type: "cdn"` | https://www.cloudflare.com/enterprise_support_sla/ |
| `R2` | `Component` | 99.9 | `type: "object_store"` | https://www.cloudflare.com/r2-service-level-agreement/ |

The types are called proxies, not zones, so they are not confused with the fault domain `Zone`. The `type` of `R2` is `object_store`, the same word as for `aws` and `gcp` object storage.

The quotes are text fetched on 2026-12-04. They are added to [presets/SOURCES.md](../presets/SOURCES.md) in the same format.

- Business: "1.1 100% Uptime. The Service will serve Customer Content 100% of the time without qualification."
- Enterprise: "2.2. 100% Uptime . The Service will serve Customer Content globally 100% of the time."
- R2: "2.1. Cloudflare will provide a Monthly Uptime Percentage of 99.9% for Customer's use of R2 (" Service Level Objective ")." The page says billing procedure and exclusions use the clauses of the Enterprise SLA. The page does not make clear whether the R2 SLA comes only with an Enterprise contract. The label says so.

**No placement constraint.** None of them sits in a region. As with `CloudLoadBalancing`, the types have no `scope`, and a declaration writes `scope: "global"`.

**Not included:** The Free and Pro plans have no SLA page. They get no type, and generation writes a plain `Component`. No separate SLA was found for Load Balancing, Workers or Tunnel. A load balancer counts under the zone's SLA, as part of the zone's service.

**Module order:** The built-in modules are in the order `aws`, `gcp`, `cloudflare`. The `infracle presets` listing and the `import` lines of generated files follow this order. Type names do not overlap among the 3 modules (the T3 test checks this).

### Warning for a 100% SLA

Under `--basis sla`, the warning `PerfectSla` is issued when an event whose availability is calculated has `sla` 100.

| Diagnostic | Severity | Condition |
|---|---|---|
| `PerfectSla` | warning | Under `--basis sla`, an event the checked item depends on has `sla` 100. One per event |

Example message:

```text
warning[PerfectSla]: `CfZoneShop` has sla 100: under --basis sla it never fails, so no availability figure counts its outages; a 100% SLA promises credits, not availability; write `estimate` to count them
```

- It applies to the events that `avail`, `impact` and `verify` read under `--basis sla`. `cuts` reads no numbers, so it does not warn. A zone appears in the cut sets regardless of its number.
- Under `--basis estimate` it is not issued. `estimate` is the user's own estimate, and the user wrote 100 themselves.
- **A dependent event** is an event in the support of the `--basis sla` circuit for the item whose number the command reads. It is reported even when the number is `not decided`, as long as it is in the support.
  - `avail` reads the service availability (the hard circuit), the availability that also counts soft dependencies (`full`), and the availability of flows and links. The support is the union of these 4.
  - `impact` reads its severity table from the service's hard circuit, so only that support counts. The impact-range table has a level per event and reads no numbers. For an event that is only behind a soft dependency, `impact` does not warn and `avail` does.
  - `verify` is the same as `avail`.
  - An event covered by a role or node with a contract (`sla`) is folded away from the `--basis sla` circuit and is not in the support. Its `sla` is not read, so there is no warning. The same holds for an event that belongs to no role.
  - It applies to every basic event with `sla` 100, whether or not its type is built in. A component declared with `sla: 100`, or a role with `sla: 100`, also warns.
- The warning goes in the same order as `check` warnings (errors first, then source order). The exit code does not change.
- It also appears for models that use the existing built-in types `aws.Route53HostedZone` and `gcp.CloudDns` (both 100). A line for this warning is added to the `--basis sla` output of the samples. **No other line changes.** The only output differences C1 allows are this warning line and the 3 lines added to the `infracle presets` listing.

## C2 Generation from Terraform

<!-- constrained-by ./terraform.md#drift-check-in-t2 -->

### C2 mapping table

| Terraform resource | Declaration generated | Attributes read |
|---|---|---|
| `cloudflare_zone` | A component and an edge role (`needs: 1`). The component's type is `BusinessProxy` if the plan is `business`, `EnterpriseProxy` if `enterprise`, otherwise `Component` (`type: "cdn"`). All have `scope: "global"`, `attaches` to `Internet`, and `fulfils` the edge | `plan.legacy_id` |
| `cloudflare_zone_subscription` | Creates nothing. The plan is read from the zone's `plan` | |
| `cloudflare_load_balancer` | A role (`needs` per [the rule below](#load-balancer-members)). `requires` the zone's edge | `zone_id`, `name`, `enabled`, `default_pools`, `fallback_pool`, `region_pools`, `pop_pools`, `country_pools` |
| `cloudflare_load_balancer_pool` | Folded into the members of the load balancer's role | `enabled`, `minimum_origins`, `monitor`, `origins` |
| `cloudflare_load_balancer_monitor` | Creates nothing. Only whether the pool's `monitor` exists is read | |
| `cloudflare_dns_record` (`proxied` true, type `A`, `AAAA` or `CNAME`) | One role per hostname (`needs` per [the rule below](#proxied-records)). `requires` the zone's edge | `zone_id`, `name`, `type`, `content`, `proxied` |
| `cloudflare_dns_record` (other) | Creates nothing. Listed in `// not modeled:` | |
| `cloudflare_r2_bucket` | `R2`, `scope: "global"` | |
| (origin not in the state) | `Component`, `type: "origin"`, `scope: "external"`, `attaches` to `Internet`, `address` is the origin's address | The origin's `address` |

- **Names:** A Cloudflare declaration's name is built from the address by replacing `cloudflare_` with `Cf`. `cloudflare_zone.shop` becomes `CfZoneShop`, and its edge is `CfZoneShopEdge`. An external origin is named from `CfOrigin` and the address.
- **Origin members:** If the origin is a declaration from the state, the role is added to that declaration's `fulfils`. The origin's declaration was already created by the AWS or GCP rules.
- **What the role covers:** The role's members are the origin declarations only. If the origin is a GCP load balancer, the instances behind it are not included. As in T1, the user adds the dependency on what lies behind it.

### Language additions

| Addition | Applies to | Value | Meaning |
|---|---|---|---|
| Field `address` | `Component` | string | The hostname or IP address this component stands for. Only `drift` reads it. It matches origins that are not in the state without depending on `label` |

The reason for not matching by `label` is the same as for `cidr` in T2 ([terraform.md](./terraform.md#language-additions-1)). Users want to rewrite `label`, for example to "ALB on the AWS side".

### Origin resolution

The origin's `address` (`content` in a record) is compared with these attributes of state resources. The declaration of the matching resource is the member.

| Resource | Attribute |
|---|---|
| `aws_lb` | `dns_name` |
| `aws_instance` | `public_ip`, `public_dns` |
| `aws_eip` | `public_ip` (the declaration of the associated `instance`) |
| `google_compute_global_forwarding_rule`, `google_compute_forwarding_rule` | `ip_address` |
| `google_compute_instance` | `network_interface[].access_config[].nat_ip` |

- An address that is the name of a DNS-only record of the state (type A, AAAA or CNAME, not proxied) is first replaced by that record's `content`, up to four steps, with a `// note:` (audit C8). A name several such records share is not followed.
- With no match, one external component is created per address and noted in `// note:`. An origin that lives in another state ends up this way.
- If two or more resources match, none is chosen. The origin becomes an external component and is noted in `// note:`.
- Case is ignored. A trailing `.` is removed before comparing.

### Load balancer members

The basis is Cloudflare's documentation (fetched on 2026-12-05).

- Steering: "If the active pool becomes unhealthy, traffic goes to the next pool in order." Even with a `steering_policy` that does not use order, "Traffic is distributed across all remaining pools according to the traffic steering policy." With any steering, traffic arrives if one pool is healthy. ([Health details](https://developers.cloudflare.com/load-balancing/understand-basics/health-details/))
- Fallback pool: "Fallback pools are important because traffic still might be coming to your load balancer even when all the pools are unreachable (disabled or unhealthy). Your load balancer needs somewhere to route this traffic, so it will send it to the fallback pool." (same page)
- Pool without a monitor: "When no monitor is attached to a pool, the health status is not considered during steering." (same page)
- Weight 0: "An endpoint with a weight of **0** should not receive any traffic sent to that pool (though the endpoint will still receive health monitor requests)." ([Origin-level steering](https://developers.cloudflare.com/load-balancing/understand-basics/traffic-steering/origin-level-steering/))

The pools in use are those of `default_pools` and `fallback_pool` whose `enabled` is not false. The origins in use are those whose `enabled` is not false and whose `weight` is not 0.

| Condition | Role |
|---|---|
| Any pool in use has no `monitor` | Use only the first pool of `default_pools`. `needs` is the number of its origins in use. Traffic is spread without regard to health, so any origin going down is assumed to fail some requests. Noted in `// note:` |
| One pool in use | `needs` is that pool's `minimum_origins`. The members are its origins |
| All pools in use have `minimum_origins` 1 | `needs: 1`. The members are the union of the origins of the pools in use. A pool is healthy if one origin is healthy, so this is exact |
| Otherwise (two or more pools, and some `minimum_origins` is 2 or more) | Use only the first pool of `default_pools` and write it as in the one-pool case. "k per pool, OR across pools" cannot be written, because a role's members can only be components. Redundancy of the other pools is not counted, so the availability comes out low. Noted in `// note:` |

- If the load balancer's `enabled` is false, no role is created, and a `// note:` records it. The documentation says "disabling your load balancer prevents traffic from going to any associated endpoint or fallback pools".
- `region_pools`, `pop_pools` and `country_pools` are not counted, since they affect only some users. If any is non-empty, a `// note:` records it.

### Load balancer rules

The basis is Cloudflare's documentation (fetched on 2026-12-10, audit C3): the [Load Balancing rules](https://developers.cloudflare.com/load-balancing/additional-options/load-balancing-rules/) pages and the `rules` field of the [load balancer API](https://developers.cloudflare.com/api/resources/load_balancers/methods/create/).

- "An empty condition is always true."
- A disabled rule "will no longer be evaluated by this load balancer."
- `fixed_response` is used "to directly respond to the eyeball instead of routing to a pool. If a fixed_response is supplied the rule will be marked as terminates."
- `terminates`: "Stop processing Load Balancing rules and apply the current load balancing logic to the request." Rules run by `priority`, lower first.

The generator reads the enabled rules in the order of `priority`:

| Rule | Reading |
|---|---|
| `condition` is not empty | It applies to some requests only, so it is not counted. A `// note:` records it. The expression is not read, `true` included: the documentation does not say which expressions match every request |
| Empty `condition`, `fixed_response` | Every request gets the fixed response and no origin, so no role is created, as for a disabled load balancer. A `// note:` records it |
| Empty `condition`, `overrides` with `default_pools` or `fallback_pool` | Those pools take the place of the load balancer's for every request, and the members come from them. A `// note:` records it. A second such rule is not counted, because the documentation does not say how the overrides of two rules combine |

A rule with `terminates` ends the reading. The `region_pools`, `pop_pools` and `country_pools` of an override are not counted, as above.

### Proxied records

- **Records with the same hostname become one role.** The documentation says several A/AAAA records can sit on one hostname as a simple way to spread load ("You can have more than one A/AAAA record per hostname, which is a way some domains do simple load balancing"). It does not say traffic is steered by health, so `needs` is the number of members. Any one going down is assumed to fail some requests. The role's `terraform` is the address of the first record of that hostname. The other records are noted in `// note:`.
- **A record with the same hostname as a load balancer creates no role.** The documentation says "LB record takes precedence because it is as specific as the DNS record" ([DNS records](https://developers.cloudflare.com/load-balancing/load-balancers/dns-records/)). It is noted in `// note:`. Wildcard precedence is not handled.

### C2 drift check

As in T1, declarations that have `terraform` are compared.

- **Zone:** The type pair (`BusinessProxy`, `EnterpriseProxy`, plain `Component`) is compared as a `DriftKind`.
- **Role:** `needs` and the set of members are compared. A member is compared by address if it is a state declaration, and by `address` if it is an external component.
- **A role's `requires`:** Only whether it includes the generated edge role is compared. A `requires` the user added is not compared.
- External origin components and edge roles have no `terraform` and are not compared themselves.
- **A record that stopped being proxied, and a disabled load balancer, are `DriftKind`.** T2 decided that no diagnostic is issued when the state no longer creates a declaration for a resource the model names in `terraform` ([T2 drift check](./terraform.md#drift-check-in-t2)). If that rule held for a record that stopped being proxied or a disabled load balancer, the model would keep saying traffic arrives through Cloudflare, and `drift` would stay silent. For `cloudflare_dns_record` and `cloudflare_load_balancer` only, `DriftKind` is issued when the resource the role names no longer creates a role in the state. The rules for other types do not change.
- **`proxied` on a load balancer is not read.** A load balancer that is not proxied still has its answers served by Cloudflare DNS, so it still depends on the zone. Generation and `drift` treat a load balancer with `proxied` false the same as a proxied one. Whether the origin is directly visible to users is handled in compromise resilience, S2c. S2c reads `proxied`, and does not put an unproxied load balancer in the zone's `forwardsTo` ([compromise.md](./compromise.md#s2c-generation)).

### C2 example

<!-- constrained-by ./terraform.md#entry-and-forwarding-targets -->

[edge.tf](../prototype/terraform/edge.tf) puts Cloudflare in front of the GCP configuration of [gshop.tf](../prototype/terraform/gshop.tf). [make_edge_state.py](../prototype/terraform/make_edge_state.py) turns both into one state ([edge.tfstate.json](../prototype/terraform/edge.tfstate.json)).

Generation adds `fulfils: [CfLoadBalancerWww, CfDnsRecordApi]` to `GlobalForwardingRuleApp` of the GCP declarations (the same as [samples/terraform-gcp/generated.infra](../samples/terraform-gcp/generated.infra)), and adds the `import` line and declarations. The full expected output is [edge.expected.infra](../prototype/terraform/edge.expected.infra). The Cloudflare part is:

```ts
import { BusinessProxy } from "cloudflare"

const CfZoneShop: BusinessProxy = { label: "cloudflare_zone.shop", scope: "global", attaches: [Internet], forwardsTo: [CfLoadBalancerWww, CfDnsRecordApi], fulfils: [CfZoneShopEdge], marked: true, terraform: "cloudflare_zone.shop" }
const CfZoneShopEdge: Role = { label: "cloudflare_zone.shop (edge)", needs: 1 }
const CfLoadBalancerWww: Role = { label: "cloudflare_load_balancer.www", needs: 1, requires: [CfZoneShopEdge], terraform: "cloudflare_load_balancer.www" }
const CfDnsRecordApi: Role = { label: "cloudflare_dns_record.api", needs: 1, requires: [CfZoneShopEdge], terraform: "cloudflare_dns_record.api" }
const CfOriginShopAlb123ApNortheast1ElbAmazonawsCom: Component = { label: "shop-alb-123.ap-northeast-1.elb.amazonaws.com", type: "origin", scope: "external", attaches: [Internet], fulfils: [CfLoadBalancerWww], address: "shop-alb-123.ap-northeast-1.elb.amazonaws.com", marked: true }

// note: cloudflare_load_balancer_pool.aws: origin shop-alb-123.ap-northeast-1.elb.amazonaws.com is no resource of the state; CfOriginShopAlb123ApNortheast1ElbAmazonawsCom stands for it
// not modeled: cloudflare_dns_record.mail (cloudflare_dns_record)
```

- The `forwardsTo` of `CfZoneShop` is added by compromise resilience S2c ([compromise.md](./compromise.md#s2c-generation)). Availability checks do not read it.
- `www` uses 2 pools. Both have a monitor and `minimum_origins` 1, so the members are the union of the 2 origins. The disabled origin `203.0.113.99` of pool `aws` is not a member.
- In the hand-written `intent.infra` ([edge.intent.infra](../prototype/terraform/edge.intent.infra)), service `Www` `requires` `CfLoadBalancerWww` and `Api` `requires` `CfDnsRecordApi`. The minimal cut sets checked with the current code are below. Even with origins split across 2 clouds, the Cloudflare zone remains a single point of failure.

| Service | Minimal cut sets |
|---|---|
| `Www` | {CfZoneShop}, {AsiaNortheast1, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom}, {CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, GlobalForwardingRuleApp}, {AsiaNortheast1A, AsiaNortheast1B, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom}, {AsiaNortheast1A, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, InstanceAppB}, {AsiaNortheast1B, CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, InstanceAppA}, {CfOriginShopAlb123ApNortheast1ElbAmazonawsCom, InstanceAppA, InstanceAppB} |
| `Api` | {AsiaNortheast1}, {CfZoneShop}, {GlobalForwardingRuleApp}, {AsiaNortheast1A, AsiaNortheast1B}, {AsiaNortheast1A, InstanceAppB}, {AsiaNortheast1B, InstanceAppA}, {InstanceAppA, InstanceAppB} |

Since P21, the GCP forwarding rule `GlobalForwardingRuleApp` depends on the backend service it forwards to ([terraform.md, entry and forward targets](./terraform.md#entry-and-forwarding-targets)). So a pair that loses both instances `InstanceAppA` and `InstanceAppB` (a combination of zones, regions and instances) also stops the GCP-side origin. Before that, only the forwarding rule looked like a single point of failure on the GCP side.

Drift is checked by rewriting the state as follows.

| State rewrite | Diagnostic |
|---|---|
| Set the zone's `plan.legacy_id` to `pro` | 1 `DriftKind` |
| Set `enabled` of pool `gcp` to false | 1 `DriftMismatch` (members of `CfLoadBalancerWww`) |
| Change the address of origin `alb` in pool `aws` | 1 `DriftMismatch` (members of `CfLoadBalancerWww`) |
| Remove the `monitor` of pool `gcp` | 1 `DriftMismatch` (members of `CfLoadBalancerWww`. Only the first pool `gcp` is used, and `needs` stays 1, the number of its origins) |
| Set `proxied` of record `api` to false | 1 `DriftKind` |
| Delete `cloudflare_load_balancer.www` | 1 `DriftMissing` |
| Set `enabled` of `cloudflare_load_balancer.www` to false | 1 `DriftKind` |
| Rewrite the `label` of an external origin (model side) | No diagnostic |

### Interpretations in C2

<!-- constrained-by #c2-generation-from-terraform -->
<!-- constrained-by ./terraform.md#interpretations-in-t3 -->

The C2 implementation read the points this document had left open as follows. Where in doubt, I chose the reading that proves less. The interpretations of T1 to T3 stand unless written here. The generated output is byte-identical to [edge.expected.infra](../prototype/terraform/edge.expected.infra), so nothing was corrected. The 8 rewrites in the "C2 drift check" table were run in the implementation, and the diagnostic counts and declarations were as written. The minimal cut sets in "C2 example" came out the same on the sample.

**Generated output**

- Declaration order: after the AWS and Google Cloud declarations come the zone (its edge right after it), load balancers, records, then R2. Within one type, state order. Components for origins not in the state go at the end of the file, in the order found.
- Cloudflare `// note:` lines come after the AWS and Google Cloud notes (and after the notes that are moved to the back). The expected output has this order.
- `// not modeled:` lists, in state order, resources of types missing from the mapping table, plus unproxied DNS records (`proxied` not true, or type not `A`, `AAAA` or `CNAME`). A record that gave its name to a load balancer, and a record that is the second or later with the same hostname, are written only in `// note:`. They are either counted in a role or have a reason not to be counted.
- The built-in `cloudflare` type names count as used up only when the state has `cloudflare_` resources. The reason is the same as for `gcp` in T3.
- Names put `Cf` after the module name and drop `cloudflare_` from the type. The edge is the zone declaration's name plus `Edge`, and its `label` is the zone address plus ` (edge)`. This is the same form as the members of Multi-AZ RDS.
- A zone without `plan.legacy_id` becomes a `Component` (`type: "cdn"`), the side that claims no SLA, and a `// note:` records it.
- An R2 bucket writes only `scope: "global"`, as in the mapping table.

**Origin resolution**

- Addresses are compared with one trailing `.` removed and lowercased. The `label` and `address` of an external origin are written in this form too.
- Matches are counted by declaration. An Elastic IP is the declaration of its associated instance. The associated instance's `public_ip` is the same address, so counting by resource would make every instance's Elastic IP "match two or more".
- An Elastic IP with no association, or whose associated instance is not in the state, is a match with no declaration. If it is the only match, it becomes an external component and a `// note:` gives the reason. If it and the other matches make two or more, none is chosen.
- When none is chosen, the `// note:` lists all matching resources.
- There is one external component per address. One `// note:` is written, for the first pool or record that found the address. Roles from the second on only add to `fulfils`.
- If two origins of the same role resolve to the same declaration, there is one member.

**Load balancer**

- The pools in use are `default_pools` in order, then `fallback_pool`. "The first pool of `default_pools`" means the first of the pools in use, that is, the first `default_pools` entry that is not disabled. If all `default_pools` are disabled, it is `fallback_pool`.
- When a pool has no monitor, `needs` is the number of origins in use that become distinct declarations. Counting two origins that become the same declaration as 2 would give a role with too few members.
- A pool whose `minimum_origins` is missing or below 1 is taken as the provider default of 1.
- As in T1's "read integers only", `weight` is read as 0 only for the integer 0. A decimal such as `0.0` is not read, and is taken as non-zero.
- If no pool is in use, a role with no members (`needs: 1`) is written and a `// note:` records it. A `check` diagnostic flags it.
- When `region_pools`, `pop_pools` or `country_pools` is a non-empty object, one `// note:` is written per attribute.
- A load balancer or record whose zone is not in the state gets no `requires`, and a reference `// note:` (the same form as T3) is left.

**Proxied records**

- The same hostname means the same `zone_id` and equal `name` after comparison normalization. Relative names are not completed. The provider writes the full name in the state.
- The load balancer takes precedence regardless of the load balancer's `enabled`: no role is created for a record with literally the same hostname. Whether the record is used when the load balancer is disabled could not be read from the quoted documentation.
- A record without `content` is not a member, and a `// note:` records it.

**Drift check**

- **Zone type:** The T3 type-pair rule is widened to a pair whose default is not a built-in type. The pair is `BusinessProxy` and `EnterpriseProxy`, and the default is the root `Component`. A declaration that extends neither matches only when the state's plan has no type (neither Business nor Enterprise). The message form is the same as in T3.
- **`needs` and members:** Compared only for Cloudflare roles. The `needs` of T1 target groups and T3 backend services are still not compared.
- **How members are compared:** A member that has `terraform` is compared by that address. A member with no `terraform` but an `address` is compared by the normalized `address`. A member with neither is treated as added by hand and not compared. As in T1, addresses the model wrote that are not in the state (themselves `DriftMissing`) and resources in the state that no declaration names (themselves `DriftUnmodeled`) are left out of the comparison. For a role where a model member was dropped because it is not in the state, the state creating more external origins is not a drift either. The state cannot tell the address of the deleted resource, and it makes an external component of the origin at that address. Without this, the rewrite that deletes `GlobalForwardingRuleApp` in the example would give 3 diagnostics: `DriftMissing` plus `DriftMismatch` for `CfLoadBalancerWww` and `CfDnsRecordApi`.
- **`requires`:** An edge role has no `terraform`, so it is matched through members. If any role the model's role `requires` has a member whose `terraform` is that zone's address, the role is taken to include the edge. A `requires` inside `soft(...)` does not count. A down zone does not stop the role through it, so it does not carry the meaning of the generated edge.
- **A record that stopped being proxied:** `DriftKind` is issued when the model writes a `Role`, the state has that record, and no role comes from it. This holds when the record stopped being proxied, when it became the second record of the same hostname, and when it gave its name to a load balancer.
- **A disabled load balancer:** At first the implementation issued no diagnostic, since the document's rule changed only `cloudflare_dns_record` and T2 stayed as it was. The model would keep saying a stopped load balancer was running, so before merge I changed it to the same `DriftKind` as for records.
- Message forms are `needs: model 2, state 1`, `members: model [...], state [...]` (an external origin's address is prefixed with `origin`) and `requires: model has no edge of ...`.
- The `bounds:` line is unchanged. Changing it would change the `drift` output for AWS and Google Cloud.

**Samples and tests**

- [samples/terraform-edge](../samples/terraform-edge/) is one model in 2 files: `generated.infra` (generation output, the same as `edge.expected.infra`) and `intent.infra`. `intent.infra` is [edge.intent.infra](../prototype/terraform/edge.intent.infra), with only the state name in the first comment changed to `edge.tfstate.json`. `check` passes with no errors or warnings. Under `--basis sla`, the C1 `PerfectSla` appears for `CfZoneShop`.
- Tests check the 8 rewrites in the table, and also: a pool with no monitor, one pool, `minimum_origins` of 2 or more, a disabled load balancer, `region_pools`, records with the same name, a load balancer and a record, an origin where none is chosen, and origin resolution per attribute.

## Out of scope

- Cloudflare Tunnel (`cloudflare_zero_trust_tunnel_cloudflared`). The host that runs `cloudflared` is not in the state. Left for a later stage.
- Workers, Pages, Spectrum, Magic Transit.
- Failures of individual edge data centers, and steering by region.
- Wildcard records and load balancer precedence.
- Security settings such as WAF and rate limiting.

## Stages

1. **C1 (implemented):** The built-in module `cloudflare` and the warning `PerfectSla`.
2. **C2 (implemented):** Generation from Terraform, the field `address`, and the drift check. See [Interpretations in C2](#interpretations-in-c2).
3. **Compromise resilience (S2c, implemented):** Forwarding from the zone to the origin, and the origin rule that allows Cloudflare's IP ranges. The design is in [compromise.md](./compromise.md#s2c-generation-from-cloudflare).
