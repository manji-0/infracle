# Compromise resistance: reaching critical data

<!-- constrained-by ./network.md#how-routes-are-chosen -->
<!-- constrained-by ./language-reference.md#checks -->

This document defines a check that finds how many components an attacker must take over to reach critical data. Earlier checks covered what stops. This check covers what gets taken over.

## Question

It answers: "Can an attacker on the internet reach the orders DB by taking over just one machine? If so, which one?"

It answers in the same form as the minimal cut set of failures. A **minimal compromise set** is a set of components that, if the attacker takes over all of them, reaches the target, and that stops reaching it if any one is removed. A minimal compromise set of size 1 is a single point of compromise.

## Approach

- **Both paths and firewalls decide reachability.** Paths use the rules of [network.md](./network.md#how-routes-are-chosen) unchanged. This document adds firewalls to the language.
- **A taken-over component becomes the next foothold.** From a foothold, the attacker can connect to any component the paths and firewalls allow. Taking over a component it can connect to counts as one compromise.
- **Connecting to the target counts as reaching it.** A source the firewall allows is treated as a legitimate user holding credentials. Credentials and permissions (IAM) are handled in a later stage.
- **Anything unknown resolves toward reachable.** The availability checks did not count redundancy they could not see. This check does not count restrictions it cannot see. A component with no firewall is treated as connectable from anyone. Ports, egress rules, and network ACLs are not read. All of these approximations make the target look more reachable than it is.
- **Failures are ignored.** The check asks whether the target is reachable with every component and path up.

## Language additions

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| Type `Firewall` | (root type) | | A rule that accepts connections. Not a basic event. Fields: `label`, `allows`, `allowsAll`, `description`, `terraform` |
| Field `allows` | `Firewall` | List of `Firewall`, `Component`, `Network` | Sources allowed to connect |
| Field `allowsAll` | `Firewall` | Boolean | If true, allows all sources. A rule that allows `0.0.0.0/0` |
| Field `guardedBy` | `Component` | List of `Firewall` | Rules that accept connections to this component. If any one allows, the connection is allowed |
| Field `forwardsTo` | `Component` | List of `Role` | This component relays requests it receives to the members of the role. Load balancers and reverse proxies |
| Field `compromisable` | `Component` | Boolean | Whether the component can be taken over. The default follows `type` ([Component roles](#component-roles)). Writing it overrides the type rule |
| Check `resistsCompromise` | | `(Component or Role, n)` | Assertion: even if the attacker takes over n or fewer components, it cannot connect to the target |
| Chain method `.from(N)` | `resistsCompromise` | `Network` | The network the attacker is on: `N` or any network that is part of it (`partOf`, at any depth), so a network is never safer as an origin than a part of it (P32, audit G2). If omitted, the network named `Internet` |
| Chain method `.withPermissions()` | `resistsCompromise` | none | The attacker also uses the permission sets of what it takes over (P52e, [permission-questions.md](./permission-questions.md#implemented-p52e)). What this document says of a check is about one without it |

**When a firewall allows a source:** firewall `F` allows source `P` in any of these cases.

- `F` has `allowsAll` true.
- `F`'s `allows` contains `P` itself.
- `F`'s `allows` contains a firewall in `P`'s `guardedBy`. This matches an AWS security group rule that names a security group as the source. If `F` names itself, it allows connections between the components `F` guards.
- `F`'s `allows` contains the network `P` attaches to (or, if `P` is the attacker's origin, that network), or an ancestor of it. This matches a rule that names a CIDR as the source.

`allows: [Internet]` allows only sources on the network named `Internet`. `0.0.0.0/0` also covers internal sources, so write `allowsAll: true`.

**What the check does not read:** a firewall with neither `allows` nor `allowsAll` allows nothing. A component with no `guardedBy` can be connected to from anyone.

### Component roles

**Only components that run code (compute) can be taken over.** The attacker is assumed to exploit a vulnerability that runs code on a request it reaches (RCE) to take over compute. A component whose `type` is `"vm"`, `"container"`, or `"function"` is compute and can be taken over. Everything else (load balancers, NAT gateways, DBs, object storage, CDNs, and so on) is never taken over. It is only a target or a relay. Compute that connects to a boundary component such as a load balancer becomes compromisable by this rule automatically. A component with no `type` counts as not compromisable. If the attacker can connect to it, an `Untyped` warning says so. For cases the type cannot decide (a NAT instance on a VM written as `type: "nat"`, a partner's server, on-premises equipment), write `compromisable: true` or `compromisable: false` in the declaration.

| Component | Behavior |
|---|---|
| Has `forwardsTo` (relay) | If the attacker can connect to it, it can connect, under that component's name, to the members of `forwardsTo`. No takeover is needed. If a member is itself a relay, the attacker continues under that member's name (Cloudflare → load balancer → app) |
| Compromisable | If the attacker can connect to it, one compromise takes it over. Once taken over, it can connect to the next components through its own `attaches`. If it is also a relay, both routes exist |
| Not compromisable | Never taken over. It can still be a target |

- **Built-in types:** built-in types have a `type`, so the same rule applies. Nine are compute (`aws.Ec2Instance`, `aws.EcsTask`, `aws.Lambda`, `gcp.GceInstance`, `gcp.GceMemoryOptimizedInstance`, `gcp.CloudRun`, `gcp.CloudRunGpu`, `gcp.CloudRunGpuZonalRedundancy`, `gcp.CloudFunctions`). Each has a `type` of `"vm"`, `"container"`, or `"function"`. Nothing is added to the presets.
- **Roles, links, and networks:** `compromisable` is a field of `Component`. Role members follow their own `type` (the primary and standby of RDS Multi-AZ are `"rdbms"`, so they are not taken over). `Link` and `Network` are never taken over. They only carry connections and run no code to serve as a foothold. An attacker beyond a link is written by setting that network as the origin with `.from`.
- When following a relay, the source of the next connection is the relay component. If the firewall of a component behind a load balancer allows the load balancer's security group, the attacker can send requests through the load balancer to what is behind it. A relay can connect only to the members of `forwardsTo`.

### Connection conditions

A foothold `P` (the attacker's origin network, a taken-over component, or a relay passed through) can connect to component `X` when both of these hold.

1. **Path:** from one of the networks of `P` (the origin itself, or for a component its `attaches`), the path rules reach one of `X`'s `attaches`. Failures are ignored, so one path is enough. The path rules include how a packet arrived: one that came over a peering takes no other hop, and one that came over a VPN or Direct Connect takes no NAT next ([edge-to-edge.md](./edge-to-edge.md#rule)). The packets of `P` start on its networks, so they came over no link.
2. **Firewall:** `X` has no `guardedBy`, or one of them allows the source a packet from `P` shows when it arrives. That is `P`, or the last hop with `type: "nat"` on its way, which puts its own address on the packet ([forwarding.md](./forwarding.md#g1-a-nat-rewrites-the-source)). One way that is carried and admitted is enough.

If the target is a role, reaching any member counts as reaching the target.

## Computation

The check finds minimal compromise sets exactly, up to a size limit (`--max-set`, default 3).

- For each set `S` of compromisable components, it computes the closure of footholds the attacker can reach when allowed to take over only `S`, and checks whether the target is connectable. It examines sets in increasing size and skips any set that contains one already found.
- `resistsCompromise(T, n)` is `met` if there is no minimal compromise set of size n or less. The foothold closure follows relays to any depth. A set of size 0 (the empty set) means the target is connectable from the origin without taking over anything.
- If `n` exceeds `--max-set`, the check examines sets up to `n`.
- **Targets whose reachability is unknown:** if the target (for a role, all its members) has no `attaches`, no path leads to it and no one can reach it. To avoid answering "safe" because the model omitted something, the check does not return `met`. It returns `not decided` with the reason `the target attaches to no network`. The exit code follows the rules of [cli-reference.md](./cli-reference.md#exit-codes): 2 if there is no other unmet.
- Write the empty set as `{}`. If it exists, it is the only minimal compromise set, because every other set contains it.
- The exit code follows [cli-reference.md](./cli-reference.md#exit-codes). It is 1 if any verdict is `unmet`. `compromise` decides only from the `resistsCompromise` verdicts. `verify` decides together with the other verdicts. For a model with no `resistsCompromise`, `compromise` prints no verdict and exits 0.

The [prototype](../prototype/compromise_proto.py) computes the same answer in two independent ways and checks that they agree. One enumerates sets. The other enumerates simple paths in the foothold graph and collects the components taken over along each path.

## Diagnostics

| Diagnostic | Severity | Condition |
|---|---|---|
| `Unguarded` | Warning | A compromisable component with no `guardedBy` is connectable by the attacker from the origin of some `resistsCompromise`, or in a `cannot` with footholds, when the attacker may take over anything. One per component. Tells you the check assumed anyone can connect. Like other warnings, it appears in `check`, `compromise`, and `verify` |
| `Untyped` | Warning | A component with neither `type` nor `compromisable` is connectable by the attacker under the same condition as `Unguarded`. One per component. Tells you the check assumed it cannot be taken over because it has no type. This avoids overstating safety because of an omission. Writing `type` or `compromisable` removes it. Appears in `check`, `compromise`, and `verify` |
| `NoAttackerOrigin` | Error | A `resistsCompromise` omits `.from` and there is no network named `Internet` |
| `WrongKind` | Error | `guardedBy` holds a non-firewall, `forwardsTo` holds a non-role, or `allows` holds something that is not a firewall, component, or network |
| `InvalidClause` | Error | Both `allowsAll: true` and `allows` are written. Or a component with `forwardsTo` is also a path hop |

## Commands

| Command | Output |
|---|---|
| `infracle compromise MODEL [--max-set N]` | For each `resistsCompromise` check, the minimal compromise sets and the verdict. Sets are ordered by size, then by name within a size. S1 does not print the path the attacker takes |
| `infracle verify` | The `resistsCompromise` verdicts, alongside the other checks |

Example output:

```text
bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

resistsCompromise(Orders, 1) from Internet: unmet
  minimal compromise sets (size <= 3): 2
    {AppA}
    {AppC}
```

## Values checked by example

<!-- constrained-by #computation -->

The sample `samples/compromise/shop.infra` is this model. The [prototype](../prototype/compromise_proto.py) holds the same model in Python.

```ts
const Tokyo: Region = { label: "東京" }
const Az1: Zone = { label: "1a", in: Tokyo }
const Az2: Zone = { label: "1c", in: Tokyo }

const Internet: Network = { label: "インターネット", routes: { PublicA: Igw, PublicC: Igw } }
const CorpLan: Network = { label: "社内 LAN", routes: { Vpc: Vpn } }
const Vpc: Network = { label: "shop VPC", in: Tokyo }
const PublicA: Network = { label: "public (1a)", in: Az1, partOf: Vpc, routes: { default: Igw } }
const PublicC: Network = { label: "public (1c)", in: Az2, partOf: Vpc, routes: { default: Igw } }
const PrivateA: Network = { label: "private (1a)", in: Az1, partOf: Vpc, routes: { default: NatA, CorpLan: Vpn } }
const PrivateC: Network = { label: "private (1c)", in: Az2, partOf: Vpc, routes: { default: NatC, CorpLan: Vpn } }
const Vpn: Link = { label: "社内 VPN", type: "vpn", in: Tokyo, between: [Vpc, CorpLan] }
const Igw: Component = { label: "internet gateway", type: "igw", in: Tokyo, attaches: [Vpc, Internet] }
const NatA: Component = { label: "NAT (1a)", type: "nat", in: Az1, attaches: [PublicA] }
const NatC: Component = { label: "NAT (1c)", type: "nat", in: Az2, attaches: [PublicC] }

const AlbSg: Firewall = { label: "alb", allowsAll: true }
const AppSg: Firewall = { label: "app", allows: [AlbSg] }
const BastionSg: Firewall = { label: "bastion (社内から SSH)", allows: [CorpLan] }
const DbSg: Firewall = { label: "db", allows: [AppSg, BastionSg, ReportsSg] }
const ReportsSg: Firewall = { label: "reports (誤って全開)", allowsAll: true }
const AuditSg: Firewall = { label: "audit", allows: [BastionSg] }

const AppRole: Role = { label: "app", needs: 1 }
const Orders: Role = { label: "注文 DB", needs: 1 }
const Alb: Component = { label: "ALB", type: "lb", in: Tokyo, attaches: [PublicA, PublicC], guardedBy: [AlbSg], forwardsTo: [AppRole] }
const AppA: Component = { label: "app (1a)", type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [AppSg], fulfils: [AppRole] }
const AppC: Component = { label: "app (1c)", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [AppSg], fulfils: [AppRole] }
const Bastion: Component = { label: "踏み台", type: "vm", in: Az1, attaches: [PublicA], guardedBy: [BastionSg] }
const DbA: Component = { label: "DB (1a)", type: "rdbms", in: Az1, attaches: [PrivateA], guardedBy: [DbSg], fulfils: [Orders] }
const DbC: Component = { label: "DB (1c)", type: "rdbms", in: Az2, attaches: [PrivateC], guardedBy: [DbSg], fulfils: [Orders] }
const Reports: Component = { label: "社内レポート", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [ReportsSg] }
const Metrics: Component = { label: "メトリクス (FW なし)", type: "vm", in: Az1, attaches: [PrivateA] }
const Audit: Component = { label: "監査ログ", type: "rdbms", in: Az2, attaches: [PrivateC], guardedBy: [AuditSg] }

resistsCompromise(Orders, 1)
resistsCompromise(Orders, 1).from(CorpLan)
resistsCompromise(Metrics, 1)
resistsCompromise(Reports, 1)
resistsCompromise(Audit, 3)
resistsCompromise(Audit, 1).from(CorpLan)
```

For paths, I wrote flows (`Flow`) into the same model without the new syntax and checked them with the current `infracle paths`. The internet reaches the bastion, the corporate LAN reaches the reports server, and `AppA` reaches the metrics server. The internet to the reports server is `Unreachable`. This matches the prototype's path computation.

This is the prototype's output. The implementation is tested to print the same sets and verdicts. The prototype also checks four variations of the model. Put a CDN in front of the ALB and have the ALB allow only the CDN: the sets to the orders DB do not change (relay chain). Make the NAT a NAT instance with `type: "vm"`: {NatA} joins the sets to the metrics server (a path hop can be taken over if it is compute). Writing `compromisable: true` on the NAT without changing `type` gives the same result. Writing `compromisable: false` on the bastion removes the sets from the corporate LAN to the audit log.

```text
unguarded: Metrics
resistsCompromise(Orders, 1).from(Internet): unmet  sets: {AppA}, {AppC}
resistsCompromise(Orders, 1).from(CorpLan): unmet  sets: {AppA}, {AppC}, {Bastion}, {Reports}
resistsCompromise(Metrics, 1).from(Internet): unmet  sets: {AppA}, {AppC}
resistsCompromise(Reports, 1).from(Internet): unmet  sets: {AppA}, {AppC}
resistsCompromise(Audit, 3).from(Internet): met  sets: none
resistsCompromise(Audit, 1).from(CorpLan): unmet  sets: {Bastion}
```

- **The attacker reaches the orders DB by taking over one app machine.** A 3-tier design cannot avoid this, because the app connects to the DB as a legitimate user. This check aims to find the other routes.
- **From the corporate LAN, the bastion and the reports server are also single points of compromise.** The reports firewall is fully open (`allowsAll`), but it sits in a private subnet, so no path leads to it from the internet. From the corporate LAN, the VPN reaches it. This is why the check looks at both paths and firewalls.
- **The bastion's SSH is open only from the corporate LAN, so the internet cannot pass through the bastion.** The audit log allows connections only from the bastion, so taking over three machines from the internet does not reach it.
- **The metrics server has no firewall.** Taking over one app machine reaches it. An `Unguarded` warning appears.

**Handling in `check`:** components that have `guardedBy` or `forwardsTo`, and the targets of `resistsCompromise`, get no `OrphanComponent` even if they fill no role, because the security checks use them. Run the sample without the new syntax through the current `check` and five components get `OrphanComponent`: `Alb`, `Bastion`, `Reports`, `Metrics`, and `Audit`. In S1 all five match one of the above, so the sample's `check` output is as follows, with no `OrphanComponent`.

```text
bounds: static checks only; no numeric bound applies
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

ok
```

**Existing output:** the type name `Firewall` is reserved as a built-in type name. No existing sample or preset declares a name `Firewall`. Existing output does not change by even one byte. Presets do not change either.

## S2a: generation from AWS

<!-- constrained-by #language-additions -->
<!-- constrained-by ./terraform.md#mapping-table-t1-aws -->

`infracle import terraform` writes AWS security groups and load balancer targets in this document's language. `infracle drift` compares them only for models that have `resistsCompromise`, or since P52e a `cannot` with `.withFootholds(n)`, which reads the same fields. GCP is [S2b](#s2b-generation-from-gcp) and Cloudflare is [S2c](#s2c-generation-from-cloudflare).

### Additions to the language and S1

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| Field `keepsSource` | `Component` (one with `forwardsTo`) | Boolean | If true, the firewall of a component behind this relay allows a connection if it allows either the relay itself or the source that connected to the relay. A Network Load Balancer that preserves the client IP. Writing it on a component without `forwardsTo` gives `InvalidClause` |
| `not decided` reason `the origin reaches no component` | `resistsCompromise` | | Ignoring firewalls and allowing the attacker to take over anything, the origin reaches no component by any path. T2 generation writes only the paths the state shows, so a corporate network may have no return path. Without this reason, the check would return `met` with no notice |
| Components that do not get `OrphanComponent` | | | The three from S1 (has `guardedBy` or `forwardsTo`, is a target), plus components named in a firewall's `allows`. Generated external sources and components named by a `/32` rule |

**Meaning of `keepsSource`:** when the attacker arrives at relay `R` with source set `K`, a connection from `R` to a member `X` of `R`'s `forwardsTo` is checked for paths from `R`. The firewall allows it if it allows either `R` or any member of `K`. If `P` connected to `R`, then `K` is `{P}` joined with the set `P` carried, when `R` has `keepsSource`, and empty otherwise. AWS documents say that with client IP preservation the target sees the client's address ("When you disable client IP preservation, the source IP address is the private IP address of the Network Load Balancer"). They also say that naming the NLB's security group in the target's rules lets traffic through even with IP preservation ("Referencing the security group associated with your Network Load Balancer in the security groups associated with your targets ensures that your targets accept traffic from your Network Load Balancer even if you enable client IP preservation"). Allowing both is the union of these two statements.

### Generation

| state | Generation |
|---|---|
| `aws_security_group` | `Firewall`. The name is `SecurityGroup` plus the resource name (T1 naming rule). `label` and `terraform` are the address |
| Rules (a group's `ingress`, `aws_security_group_rule` with `type = "ingress"`, `aws_vpc_security_group_ingress_rule`) | Add the source, by the rules below, to the `allows` of `security_group_id` (the group itself for inline rules). The three forms are read as a union, and a repeated source is kept once. In a refreshed state, a rule from another resource also appears in the group's `ingress`, so the same rule is seen twice |
| `aws_instance.vpc_security_group_ids`, `aws_lb.security_groups`, `aws_db_instance.vpc_security_group_ids` | `guardedBy`. For RDS Multi-AZ, write it on the primary and standby components, not on the role |
| The `forward` action of `aws_lb_listener` and `aws_lb_listener_rule` (`target_group_arn` and `forward.target_group`) | Add the target group's role to the load balancer's `forwardsTo`. Other actions (`redirect`, `fixed_response`, and so on) add nothing |
| `load_balancer_type = "network"`, and any forwarded target group has `preserve_client_ip` not `"false"` | `keepsSource: true` |

**Source rules:**

- `0.0.0.0/0` and `::/0` become `allowsAll: true`. A group with `allowsAll` does not write `allows`.
- `self` is the group itself.
- A group reference (`security_groups`, `source_security_group_id`, `referenced_security_group_id`) becomes that `Firewall` if it is in the state. If the group is not in the state (such as a VPC default group), list the components that have that group in `vpc_security_group_ids` or `security_groups`, and leave a `// note:`.
- A prefix list (`prefix_list_ids`, `prefix_list_id`) cannot be read, so it becomes `allowsAll` with a `// note:`. This reads toward reachable.
- An IP address with no `/` (`10.0.16.2`, `2001:db8::1`) means that one host. It is read as a CIDR with `/32` for IPv4 or `/128` for IPv6. The name of an external source and its note are the same as when the length is written.
- A CIDR is matched against the networks that have a CIDR in the model (the `cidr_block` of the VPCs and subnets in the state, and networks where T2 wrote `cidr`).
  1. If any networks fall inside the CIDR, take all the widest of them (those not contained by another). A child network is allowed when its ancestor is allowed, so the ancestors are enough.
  2. Otherwise, if it is a `/32` (or `/128`) equal to an instance's `private_ip`, take that component.
  3. Otherwise, take the narrowest network that contains the CIDR. It allows more than the CIDR, so leave a `// note:`.
  4. If none match, create an external source component `External<CIDR>` (`type: "external"`, `scope: "external"`, `attaches: [Internet]`, `compromisable: true`) and allow it. It counts as a partner's server that the attacker can take over as a foothold. This is an explicit exception to the S1 rule that only compute is taken over. It has no firewall, so it gets `Unguarded`.

**When `guardedBy` is not written:** if even one of a component's groups is not in the state, do not write `guardedBy` (anyone can connect) and leave a `// note:`. Writing only the known groups would miss the connections the unknown groups allow and underestimate the reachable range. A component whose group attribute is not in the state (an old fixture) also gets no `guardedBy`. Neither does an NLB with empty `security_groups`. The AWS documents say "If you don't assign a security group to your Network Load Balancer, all client traffic can reach the Network Load Balancer listeners".

**When the target group is unknown:** if a `forward` action points to a target group the state does not have, or points to none, leave a `// note:`. A target group whose targets are not in the state (Auto Scaling group, IP, Lambda) becomes a role with no members, as in T1, and stops at `RoleUnderfilled`.

**Order:** write `guardedBy`, `forwardsTo`, and `keepsSource` before `fulfils` and `terraform`. Put `Firewall` and external sources after the last declaration, in state order and in CIDR string order respectively. `allows` is in name order (the state does not preserve the order of a group's rules). The S2a `// note:` lines go after the existing `// note:` lines and before `// not modeled:`. The three generated resource types disappear from `// not modeled:`.

### Drift check

The check compares the following only when the model has at least one `resistsCompromise` or `cannot` with footholds. The `drift` output for models without one does not change, because only those checks read the security fields.

- `Firewall` with `terraform`: `allowsAll` and the set of `allows`. Elements of `allows` are compared by address for a declaration with `terraform`, by `label` (the CIDR) for an external source, and by its CIDR for a network with `cidr`.
- `guardedBy` of a component with `terraform`, and `guardedBy` of the role's primary and standby (reported at the role's declaration, like T3's `attaches` for components). Before comparing, drop firewalls the model writes but the state lacks (they are already `DriftMissing` themselves).
- `forwardsTo` and `keepsSource` of load balancers.
- A security group that is in the state and that no declaration writes is `DriftUnmodeled`.

| State change | Diagnostic |
|---|---|
| Add `0.0.0.0/0` to `ingress` of group `db` | One `DriftMismatch` (`allowsAll` of `SecurityGroupDb`) |
| Delete `aws_security_group_rule.db_from_app` and also remove it from `ingress` of group `db` (after refresh) | One `DriftMismatch` (`allows` of `SecurityGroupDb`) |
| Add the `bastion` group to `vpc_security_group_ids` of `aws_instance.reports` | One `DriftMismatch` (`guardedBy` of `InstanceReports`) |
| Set `vpc_security_group_ids` of `aws_db_instance.orders` to the `app` group | One `DriftMismatch` (`DbInstanceOrders`, the component's `guardedBy`) |
| Make listener `https` forward to the `batch` target group | One `DriftMismatch` (`forwardsTo` of `LbAlb`) |
| Set `preserve_client_ip` of target group `batch` to `"false"` | One `DriftMismatch` (`keepsSource` of `LbNlb`) |
| Delete `aws_security_group.bastion` (the instance keeps the ID) | One `DriftMissing` |
| Add a group that guards nothing | One `DriftUnmodeled` |
| Remove `resistsCompromise` from the model and make any of the above | No diagnostic except `DriftMissing` for a deleted resource |

### S2a example

<!-- constrained-by #s2a-generation-from-aws -->
<!-- constrained-by ./terraform.md#entry-and-forwarding-targets -->

[secure.tf](../prototype/terraform/secure.tf) is shop.tf without Direct Connect, plus three forms of security group, a bastion, a reports server, a metrics server (it writes no group, so it gets the VPC default group), and a batch server behind an NLB with no group. [make_secure_state.py](../prototype/terraform/make_secure_state.py) turns a real unauthenticated `plan` taken with provider 6.x into the state after apply and refresh ([secure.tfstate.json](../prototype/terraform/secure.tfstate.json)). [sg_import.py](../prototype/terraform/sg_import.py) is a prototype that adds this section's rules to the current generation's output. The full expected output is [secure.expected.infra](../prototype/terraform/secure.expected.infra). The security part is:

```ts
const LbAlb: Component = { label: "aws_lb.alb", type: "lb", in: ApNortheast1, attaches: [SubnetPublicA, SubnetPublicC], guardedBy: [SecurityGroupAlb], forwardsTo: [LbTargetGroupApp], requires: [LbTargetGroupApp], fulfils: [LbAlbEntry], marked: true, terraform: "aws_lb.alb" }
const LbAlbEntry: Role = { label: "aws_lb.alb (entry)", needs: 1 }
const LbNlb: Component = { label: "aws_lb.nlb", type: "lb", in: ApNortheast1, attaches: [SubnetPublicA, SubnetPublicC], forwardsTo: [LbTargetGroupBatch], keepsSource: true, requires: [LbTargetGroupBatch], fulfils: [LbNlbEntry], marked: true, terraform: "aws_lb.nlb" }
const LbNlbEntry: Role = { label: "aws_lb.nlb (entry)", needs: 1 }
const SecurityGroupAlb: Firewall = { label: "aws_security_group.alb", allowsAll: true, terraform: "aws_security_group.alb" }
const SecurityGroupApp: Firewall = { label: "aws_security_group.app", allows: [SecurityGroupAlb, SecurityGroupApp], terraform: "aws_security_group.app" }
const SecurityGroupBastion: Firewall = { label: "aws_security_group.bastion", allows: [Cidr192_168_0_0_16], terraform: "aws_security_group.bastion" }
const SecurityGroupBatch: Firewall = { label: "aws_security_group.batch", allows: [External198_51_100_0_24], terraform: "aws_security_group.batch" }
const SecurityGroupDb: Firewall = { label: "aws_security_group.db", allows: [InstanceBastion, SecurityGroupApp, SecurityGroupReports], terraform: "aws_security_group.db" }
const SecurityGroupReports: Firewall = { label: "aws_security_group.reports", allowsAll: true, terraform: "aws_security_group.reports" }
const External198_51_100_0_24: Component = { label: "198.51.100.0/24", type: "external", scope: "external", attaches: [Internet], compromisable: true, marked: true }
// note: aws_instance.metrics: security group sg-default-shop is no security group of the state, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect
```

P21 adds the load balancer's `requires` and the entry roles (`LbAlbEntry`, `LbNlbEntry`) for availability, not for compromise paths ([entry and forwarding targets in terraform.md](./terraform.md#entry-and-forwarding-targets)).

These are the answers of the three checks in [secure.intent.infra](../prototype/terraform/secure.intent.infra). I derived them from the answer of the S1 implementation on the model without `keepsSource` (line 1 below, and batch being `met`), and from the prototype's `keepsSource` variation (partner → NLB → batch).

```text
resistsCompromise(DbInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppC}, {External198_51_100_0_24, InstanceBatch, InstanceReports}
resistsCompromise(DbInstanceOrders, 1) from Cidr192_168_0_0_16: not decided (the origin reaches no component)
resistsCompromise(InstanceBatch, 1) from Internet: unmet  sets: {External198_51_100_0_24}
```

- **Taking over the partner reaches the orders DB with three machines.** The NLB preserves the client IP, so the batch group, which allows only the partner, allows a connection from the partner through the NLB. Batch is in the same subnet as the fully open reports server, and the DB allows the reports group. Without `keepsSource`, this path would be invisible.
- **The check from the corporate network is `not decided`.** T2 generation writes no path from the corporate network to the VPC (the state does not show one). Writing the corporate network's `routes` by hand makes it checkable.
- The warnings are `Unguarded` for `InstanceMetrics` (default group, no `guardedBy`) and `External198_51_100_0_24`. `InstanceMetrics` also gets `OrphanComponent`, as in T1.

**Existing output:** one line, `// note: aws_lb_listener.http: a forward action names no target group the state has`, is added to `import.shop.out` (the listener in the shop fixture has no target group). No other output changes by even one byte.

## S2b: generation from GCP

<!-- constrained-by #s2a-generation-from-aws -->
<!-- constrained-by ./terraform.md#t3-mapping-table -->

`infracle import terraform` writes GCP VPC firewall rules and the forwarding from forwarding rules to backend services in this document's language. It adds one field to the language, `passthrough`, for pass-through load balancers. The rest is written with S2a's `Firewall`, `guardedBy`, and `forwardsTo`. As in S2a, `infracle drift` compares only for models that have `resistsCompromise`.

### Additions to the language and S1 (S2b)

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| Field `passthrough` | `Component` (one with `forwardsTo`) | Boolean | If true, the firewall of a component behind this relay allows a connection only if it allows one of the sources that connected to the relay. The relay itself is not a source. A GCP pass-through Network Load Balancer. Writing it on a component without `forwardsTo`, or together with `keepsSource: true`, gives `InvalidClause` |

**Difference from `keepsSource`:** S2a's `keepsSource` lets a connection through if it allows either the relay itself or the carried source. This is because an AWS NLB can be allowed by naming it in a security group. A GCP pass-through LB does not write its own address in the packet. Written with `keepsSource`, a rule that merely allows the subnet the LB attaches to would allow every source that passes through the LB. For an external pass-through LB, the check would answer that the internet reaches the target without taking over anything (`{}`). `passthrough` builds the source set `K` the same way as `keepsSource` (the one that connected to the relay, joined with the set it carried), but the firewall decides from `K` alone. Paths are checked from the relay, as with `keepsSource`. The [prototype](../prototype/compromise_proto.py) variation (`variant passthrough`) checks the difference between the two readings.

### Reading GCP rules

A GCP VPC firewall has a different shape from an AWS security group. From the provider's attribute descriptions and Google's documents, the check reads it as follows.

- **Rules attach to a network.** Targets are chosen by network tag or service account. A rule with no target applies to all instances on the network (`target_tags` description: "If no targetTags are specified, the firewall rule applies to all instances on the specified network").
- **Ingress that matches no allow is refused.** A VPC has an implied rule that denies ingress ([VPC firewall rules](https://docs.cloud.google.com/firewall/docs/firewalls)). S1 reads a component with no `guardedBy` as connectable from anyone, so for an instance that no rule matches, write a `Firewall` that allows nothing.
- **Rules not in the state are invisible.** An AWS group reflects all its rules in `ingress` after a refresh, but a GCP network does not reflect its own rules. A rule made in another state or in the console is not seen. Reading "no rule in the state" as "deny" could silently answer safe. So a network for which the state has no rule at all is treated as having unknown rules. A network with at least one rule is treated as managed in this state, and the implied deny is written. Even then, a note says that rules outside the state are not seen.
- **Sources are a union.** `source_ranges` and `source_tags` (or `source_service_accounts`) allow if any one matches (`source_ranges` description: "The connection does not need to match both properties for the firewall to apply").
- **Deny and priority are not read.** At equal priority, deny wins over allow (`priority` description: "DENY rules take precedence over ALLOW rules having equal priority"). This stage decides from allow rules only and leaves a note for a deny rule. This reads toward reachable.
- **A disabled rule has no effect.** (`disabled` description: "the firewall rule is not enforced and the network behaves as if it did not exist"). Not reading it is accurate.

### S2b generation

| state | Generation |
|---|---|
| `google_compute_firewall` (`direction` is `INGRESS`, has `allow`, `disabled` is false) | `Firewall`. The name is `Firewall` plus the resource name (T1 naming rule). `label` and `terraform` are the address. Sources go into `allows` or `allowsAll` by the rules below |
| Same (has `deny`, or `disabled` is true) | Not written. Leave a `// note:` |
| Same (`direction` is `EGRESS`) | Not written. No note. S1 does not read egress rules |
| `google_compute_instance` | `guardedBy`: the `Firewall`s attached to the network of its network interface whose target matches, in name order. A target matches as follows. With `target_tags`, the instance has any of the tags. With `target_service_accounts`, `service_account[].email` equals any of them. With neither, all instances match |
| An instance with no matching rule (the network has one or more rules in the state) | `guardedBy`: the per-network implied deny `<network declaration name>ImpliedDeny`. The declaration has the form `const NetworkShopImpliedDeny: Firewall = { label: "google_compute_network.shop (implied deny)" }`, with no `allows` or `terraform`. One per network used, with one `// note:` per network (rules outside the state are not seen) |
| `target` of a forwarding rule (`google_compute_global_forwarding_rule`, `google_compute_forwarding_rule`) is an HTTP(S) proxy (`google_compute_target_http_proxy`, `google_compute_target_https_proxy`, `google_compute_region_target_http_proxy`, `google_compute_region_target_https_proxy`) | `forwardsTo`: the roles of the backend services in the proxy's URL map (`google_compute_url_map`, `google_compute_region_url_map`): `default_service`, `path_matcher[].default_service`, `path_matcher[].path_rule[].service`, `path_matcher[].route_rules[].service` |
| `target` is a TCP or SSL proxy (`google_compute_target_tcp_proxy`, `google_compute_target_ssl_proxy`, `google_compute_region_target_tcp_proxy`) | `forwardsTo`: the role of the proxy's `backend_service` |
| A forwarding rule with `backend_service` (a pass-through load balancer) | `forwardsTo`: that role, plus `passthrough: true` |

**When the forwarding target is unknown:** leave a `// note:` in these cases, so a forwarding rule never silently drops an attack path.

- `target` is a target pool (`targetPools`) or a target instance (`targetInstances`). This stage does not read them.
- `target`, the URL map, or the backend service is not in the state.
- The URL map has route actions (`default_route_action`, `route_action`). Weighted backend services are not read.

If the backend instances are not in the state (managed instance groups), the role has no members, as in the T3 note, and stops at `RoleUnderfilled`. Write the instances by hand in the intent ([S2b example](#s2b-example)).

**Source rules:** match each CIDR in `source_ranges` in the order below, and the first match decides.

1. `0.0.0.0/0` and `::/0` become `allowsAll: true`. An IP address with no `/` is read as a CIDR with `/32` for IPv4 or `/128` for IPv6 (same as S2a). A value that reads as neither a CIDR nor an IP address becomes `allowsAll` with a `// note:`.
2. A CIDR inside Google's frontend and health-check ranges (`130.211.0.0/22`, `35.191.0.0/16`) allows all global external load balancers (a `google_compute_global_forwarding_rule` whose `load_balancing_scheme` is `EXTERNAL` or `EXTERNAL_MANAGED` and whose `target` is a proxy). Connections to the backends of a global external Application Load Balancer come from this range ([External Application Load Balancer overview](https://docs.cloud.google.com/load-balancing/docs/https)). If no such LB exists, allow nothing and leave a `// note:`. This range belongs to Google and does not give the attacker a foothold. Connections that another customer's LB sends from an internet NEG to an external IP come from other ranges (`34.96.0.0/20`, `34.127.192.0/18`) ([Internet network endpoint groups overview](https://docs.cloud.google.com/load-balancing/docs/negs/internet-neg-concepts)).
3. A CIDR inside the Identity-Aware Proxy TCP forwarding range (`35.235.240.0/20`) allows nothing and leaves a `// note:`. This stage does not see paths through IAP ([Out of scope](#out-of-scope)).
4. A CIDR that overlaps a proxy-only subnet (a subnetwork whose `purpose` is `REGIONAL_MANAGED_PROXY`, `GLOBAL_MANAGED_PROXY`, or `INTERNAL_HTTPS_LOAD_BALANCER`) allows the load balancers that use that subnet. A LB that uses it is a forwarding rule on the same network whose `load_balancing_scheme` is `INTERNAL_MANAGED` or `EXTERNAL_MANAGED` and whose `target` is a proxy. For `GLOBAL_MANAGED_PROXY`, it is a global forwarding rule. Otherwise, it is a forwarding rule in the same region. If no LB uses it, leave a `// note:`. If the CIDR is inside the proxy-only subnet, this rule decides. If it is wider, also check rule 5 and take the union.
5. The rest follow S2a CIDR rules 1 to 4. The networks matched are the `ip_cidr_range` of subnetworks that are not proxy-only, and networks where `cidr` is written. A `/32` (or `/128`) is matched against the instance's `network_interface[].network_ip`. If nothing matches, create an external source `External<CIDR>`.

Tag and service account sources work as follows.

- `source_tags`: instances on the same network as the rule that have any of the tags.
- `source_service_accounts`: instances on the same network as the rule whose `service_account[].email` equals any of them.
- If an instance template (`google_compute_instance_template`, `google_compute_region_instance_template`) has that tag or service account, the managed instance group that uses it is allowed (since P51f, [compute-roles.md](./compute-roles.md#implemented-p51f)). A template that no group of the state uses leaves a `// note:`.

**When `guardedBy` is not written:** as in S2a, write no `guardedBy` for an instance whose matching rules are unknown (anyone can connect), and leave a `// note:`.

- The network of the network interface is not in the state (the `default` network, or a shared VPC host project's network).
- The network has no state rule at all (`google_compute_firewall`, whether allow, deny, disabled, or egress).
- A firewall policy is attached to the network (the `attachment_target` of `google_compute_network_firewall_policy_association` or `google_compute_region_network_firewall_policy_association`). This stage does not read policy rules, so it cannot know what connections they allow.

**Rules that match a template:** a rule whose target (`target_tags` or `target_service_accounts`) matches an instance template guards the managed instance group that uses it (since P51f). For a template that no group of the state uses, leave a `// note:`: its instances are not in the state, and the note tells you which rules to put in `guardedBy` when you write them by hand.

**Cloud SQL:** do not write `guardedBy` for `google_sql_database_instance`. A private IP connects to Google's network by peering ([Learn about using private IP](https://docs.cloud.google.com/sql/docs/postgres/private-ip)), and this stage has not confirmed whether the user's VPC rules decide that ingress. It also does not read the authorized networks (`authorized_networks`) of a public IP. Unknown things resolve toward reachable, so anyone a path reaches is read as able to connect.

**Order:** `guardedBy` is in name order. For an instance with only the implied deny, it is in network interface order. `forwardsTo` is in discovery order (for a URL map, the order in the table above), with a repeated role kept once. Write `guardedBy`, `forwardsTo`, and `passthrough` before `fulfils` and `terraform`. After the last declaration, put `Firewall` in state order, implied denies in the state order of networks, and external sources in CIDR string order. S2b `// note:` lines go after the existing `// note:` lines and before `// not modeled:`, ordered as: forwarding rules (state order), rules (state order), instances (state order), rules that match a template (state order of the rules). A repeated sentence is kept once. `google_compute_firewall` disappears from `// not modeled:` for every rule (an allow becomes a `Firewall`, deny and disabled become notes, and egress falls under "egress rules are not read" in the `bounds:` line).

**Note sentences:** they are as in [gfw_import.py](../prototype/terraform/gfw_import.py).

### S2b drift check

<!-- constrained-by #drift-check -->

As in S2a, the check compares only when the model has at least one `resistsCompromise` or `cannot` with footholds.

- `Firewall` with `terraform`: `allowsAll` and the set of `allows`. Elements are compared as in S2a (address for a declaration with `terraform`, `label` for an external source).
- `guardedBy` of `google_compute_instance` components. The implied deny is compared by `label`. Before comparing, drop firewalls that the model writes but that do not become a `Firewall` in the state (missing, disabled, deny, egress).
- `forwardsTo` and `passthrough` of forwarding rules.
- A state rule that the model has as a `Firewall` but that no longer becomes a `Firewall` (disabled, deny, egress) is `DriftKind`. As with Cloudflare's disabled load balancer, it does not pass silently.
- An enabled ingress allow rule that is in the state and that no declaration writes is `DriftUnmodeled`.

This table is checked with [gsecure.tfstate.json](../prototype/terraform/gsecure.tfstate.json) and the example model below.

| State change | Diagnostic |
|---|---|
| Set `source_ranges` of `allow_ssh` to `["192.0.2.0/24"]` | One `DriftMismatch` (`allowsAll` of `FirewallAllowSsh`) |
| Set `source_service_accounts` of `allow_reports_from_app` to the reports service account | One `DriftMismatch` (`allows` of `FirewallAllowReportsFromApp`) |
| Add `"app"` to `tags` of `bastion` | One `DriftMismatch` (`guardedBy` of `InstanceBastion`) |
| Set `disabled` of `allow_ssh` to true | One `DriftKind` (`FirewallAllowSsh`). `guardedBy` of `InstanceBastion` matches, because `FirewallAllowSsh` is dropped before comparing |
| Delete `google_compute_firewall.allow_partner` | One `DriftMissing` |
| Delete `host_rule` and `path_matcher` of URL map `app` | One `DriftMismatch` (`forwardsTo` of `GlobalForwardingRuleApp`) |
| Set `backend_service` of forwarding rule `batch` to the `admin` backend service | One `DriftMismatch` (`forwardsTo` of `ForwardingRuleBatch`) |
| Add an allow rule with no target to network `ops` | One `DriftUnmodeled` and one `DriftMismatch` (`guardedBy` of `InstanceMetrics`, where the model has the implied deny) |
| Attach a firewall policy to network `shop` | Four `DriftMismatch` (`guardedBy` of `InstanceAppA`, `InstanceAppB`, `InstanceBastion`, `InstanceReports`; the state has none) |
| Add an allow rule whose target tag is `"nothing"` | One `DriftUnmodeled` |
| Remove `resistsCompromise` from the model and make any of the above | No diagnostic except `DriftMissing` for a deleted resource |

### S2b example

<!-- constrained-by #s2b-generation -->
<!-- constrained-by ./terraform.md#entry-and-forwarding-targets -->

[gsecure.tf](../prototype/terraform/gsecure.tf) is gshop.tf plus firewall rules, tags, service accounts, a proxy-only subnet, a regional internal Application Load Balancer, a URL map path matcher, and two instances (reports, and metrics on a separate network `ops`). [make_gsecure_state.py](../prototype/terraform/make_gsecure_state.py) turns a real unauthenticated `plan` taken with provider 7.46.2 into the state after apply and refresh ([gsecure.tfstate.json](../prototype/terraform/gsecure.tfstate.json)). [gfw_import.py](../prototype/terraform/gfw_import.py) is a prototype that adds this section's rules to the current generation's output. The full expected output is [gsecure.expected.infra](../prototype/terraform/gsecure.expected.infra). The security part is:

```ts
const InstanceAppA: GceInstance = { label: "google_compute_instance.app[\"a\"]", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_instance.app[\"a\"]" }
const InstanceBastion: GceInstance = { label: "google_compute_instance.bastion", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], guardedBy: [FirewallAllowFromBastion, FirewallAllowSsh], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_instance.bastion" }
const InstanceMetrics: GceInstance = { label: "google_compute_instance.metrics", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_instance.metrics" }
const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_instance.reports" }
const GlobalForwardingRuleApp: CloudLoadBalancing = { label: "google_compute_global_forwarding_rule.app", scope: "global", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_global_forwarding_rule.app" }
const GlobalForwardingRuleAppEntry: Role = { label: "google_compute_global_forwarding_rule.app (entry)", needs: 1 }
const ForwardingRuleAdmin: CloudLoadBalancing = { label: "google_compute_forwarding_rule.admin", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceAdmin], requires: [RegionBackendServiceAdmin], fulfils: [ForwardingRuleAdminEntry], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_forwarding_rule.admin" }
const ForwardingRuleAdminEntry: Role = { label: "google_compute_forwarding_rule.admin (entry)", needs: 1 }
const ForwardingRuleBatch: CloudLoadBalancing = { label: "google_compute_forwarding_rule.batch", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceBatch], passthrough: true, requires: [RegionBackendServiceBatch], fulfils: [ForwardingRuleBatchEntry], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_forwarding_rule.batch" }
const ForwardingRuleBatchEntry: Role = { label: "google_compute_forwarding_rule.batch (entry)", needs: 1 }
const FirewallAllowBatch: Firewall = { label: "google_compute_firewall.allow_batch", allows: [SubnetworkApp], terraform: "google_compute_firewall.allow_batch" }
const FirewallAllowFromBastion: Firewall = { label: "google_compute_firewall.allow_from_bastion", allows: [InstanceBastion], terraform: "google_compute_firewall.allow_from_bastion" }
const FirewallAllowGfe: Firewall = { label: "google_compute_firewall.allow_gfe", allows: [GlobalForwardingRuleApp], terraform: "google_compute_firewall.allow_gfe" }
const FirewallAllowIap: Firewall = { label: "google_compute_firewall.allow_iap", terraform: "google_compute_firewall.allow_iap" }
const FirewallAllowPartner: Firewall = { label: "google_compute_firewall.allow_partner", allows: [External198_51_100_0_24], terraform: "google_compute_firewall.allow_partner" }
const FirewallAllowProxyOnly: Firewall = { label: "google_compute_firewall.allow_proxy_only", allows: [ForwardingRuleAdmin], terraform: "google_compute_firewall.allow_proxy_only" }
const FirewallAllowReportsFromApp: Firewall = { label: "google_compute_firewall.allow_reports_from_app", allows: [InstanceAppA, InstanceAppB], terraform: "google_compute_firewall.allow_reports_from_app" }
const FirewallAllowSsh: Firewall = { label: "google_compute_firewall.allow_ssh", allowsAll: true, terraform: "google_compute_firewall.allow_ssh" }
const NetworkOpsImpliedDeny: Firewall = { label: "google_compute_network.ops (implied deny)" }
const External198_51_100_0_24: Component = { label: "198.51.100.0/24", type: "external", scope: "external", attaches: [Internet], compromisable: true, marked: true }
// note: google_compute_firewall.allow_iap: 35.235.240.0/20 is the range of Identity-Aware Proxy TCP forwarding; the path through IAP is not modeled and nothing is allowed
// note: google_compute_firewall.allow_metrics: the rule is disabled and not enforced; it is not read
// note: google_compute_firewall.deny_blocklist: a deny rule is not read; every allow rule is counted as if no deny rule took precedence
// note: google_compute_network.ops: no rule of the state admits google_compute_instance.metrics, which is counted as refusing every connection; a rule made outside the state is not seen
// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs
```

(`InstanceAppB` has the same shape as `InstanceAppA`. P21 adds the forwarding rules' `requires`, the entry roles (`...Entry`), and the last `// note:` for availability, not for compromise paths ([entry and forwarding targets in terraform.md](./terraform.md#entry-and-forwarding-targets)).)

[gsecure.intent.infra](../prototype/terraform/gsecure.intent.infra) writes the managed-group instance `BatchA` by hand and gives it `guardedBy: [FirewallAllowBatch]`, as the group itself has. The answers of its five checks are below. I derived them by running the model the prototype wrote with this section's rules through the S2a implementation. The S2a implementation has no `passthrough`, so I removed `forwardsTo` from internal LB `batch` for the run. In this example the LB and the backend are on the same subnet, and a connection through the LB has the same source and path as a direct connection from the original source, so the answer does not change.

```text
resistsCompromise(SqlDatabaseInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}
resistsCompromise(InstanceReports, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}
resistsCompromise(BatchA, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion, InstanceReports}, {InstanceBastion, RegionInstanceGroupManagerBatch}
resistsCompromise(InstanceMetrics, 0) from Internet: met  sets: (none)
resistsCompromise(SqlDatabaseInstanceCache, 0) from Internet: unmet  sets: {}
```

- **The managed group is a hop of its own (P51f).** The bastion gets to it through `allow_from_bastion`, and it gets to `BatchA`, one of its own machines, written by hand to stand behind the load balancer.
- **One machine reaches the orders DB.** The bastion is fully open through `allow_ssh` and has an external IP. The app is reached through the global LB (`allow_gfe` allows the LB) and can be taken over. Cloud SQL has no `guardedBy`, so either of them can connect from inside the network.
- **The global LB does not reach reports.** The URL map sends `/reports/*` to the reports backend service, but `allow_gfe` targets only the tag `app`. From the partner's range (`allow_partner`), no path exists, because reports has no external IP.
- **The bastion alone does not reach `BatchA`.** `allow_batch` allows only the app subnet. The bastion can connect to internal LB `batch`, but the LB is `passthrough`, so batch sees the bastion's address, which is not allowed. Written with `keepsSource`, a rule allowing the app subnet the LB attaches to would also allow the bastion through the LB, and the answer would be `{InstanceBastion}`. Taking over reports from the bastion reaches batch from the app subnet.
- **Metrics is not reachable without taking something over.** The rule that targets it, `allow_metrics`, is disabled, and network `ops` has no other rules, so only the implied deny guards it.
- **Cloud SQL with a public IP (`cache`) is reachable without taking anything over (`{}`).** This is because no `guardedBy` is written. This stage does not read authorized networks or Cloud SQL Auth Proxy authentication.
- The only warning is `Unguarded` for `External198_51_100_0_24`.

**Existing output:** the generation for gshop and edge, which have GCP resources, gains the `forwardsTo` and `passthrough` of two forwarding rules and three note lines, one per instance. gshop has no firewall rules, so its rules are treated as unknown and `guardedBy` is not written.

- `import.gshop.out` and `import.edge.out`: they must not differ by even one byte from the prototype (`gfw_import.py`) output.
- `samples/terraform-gcp/generated.infra` and `samples/terraform-edge/generated.infra`: regenerate them and the content must be the same. The other outputs of the two samples (`check`, `avail`, `cuts`, `impact`, `verify`, `paths`, `diagram`), `drift.gcp.out`, and `drift.edge.out` do not change by even one byte. Firewalls appear in no output, and `drift` does not compare security for a model without `resistsCompromise`.
- No other output changes by even one byte.

## S2c: generation from Cloudflare

<!-- constrained-by #s2a-generation-from-aws -->
<!-- constrained-by #s2b-generation-from-gcp -->
<!-- constrained-by ./cloudflare.md#c2-generation-from-terraform -->

`infracle import terraform` writes the relay from a Cloudflare zone to its origins, and the origin rules that allow Cloudflare's IP ranges, in this document's language. It adds nothing to the language. S1's `forwardsTo` and the source rules of S2a and S2b are enough. As in S2a, `infracle drift` compares only for models that have `resistsCompromise`.

I checked the generation rules with the prototype [cf_import.py](../prototype/terraform/cf_import.py) and with a state built from a real `plan` ([S2c example](#s2c-example)). `crates/infracle-cli/tests/terraform_cfsecure.rs` checks generation and the drift check ([Stages](#stages)).

### Reading Cloudflare

From the Cloudflare documents (fetched 2026-12-06), the check reads as follows.

- **Proxied requests arrive from Cloudflare's addresses.** The origin "will stop receiving traffic from individual visitor IP addresses and instead receive traffic from Cloudflare IP addresses" ([Cloudflare IP addresses](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/)). The source the origin's firewall sees is the zone. So the zone is an ordinary relay, with neither `keepsSource` nor `passthrough`.
- **Cloudflare's IP ranges are used by all customers.** The ranges are "shared by all proxied hostnames" (same page). Business and Enterprise can only reduce the addresses shared with other customers ("reduce the number of Cloudflare IPs that their domain shares with other Cloudflare customer domains").
- **Authenticated Origin Pulls with Cloudflare's certificate also does not tell customers apart.** The global setting "only guarantees that a request is coming from the Cloudflare network". Only the per-zone and per-hostname settings that use the customer's own certificate are "exclusive to your account" ([Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)).

The next step is my inference from the last two. The documents do not say it this way. **An attacker reaches even an origin that allows only Cloudflare's ranges, without taking anything over.** The attacker can create their own zone and point its record at the target's address, which sends requests from Cloudflare's ranges. Following this document's "anything unknown resolves toward reachable", the check reads Cloudflare's ranges as allowing `Internet`. Allowing the ranges still has value. It reduces the attackers whose path is unknown and makes traffic pass through Cloudflare's WAF. This check does not read the WAF ([Out of scope](#out-of-scope)).

Reading it as allowing `Internet` still does not fully resolve toward reachable. An attacker whose origin is a network other than the internet (set with `.from`), and an attacker who took over an internal component that can send outbound traffic, can also send through Cloudflare. The check counts these attackers as reaching components behind the modeled system's own zone through that zone, because the zone attaches to `Internet` and relays once a path from the origin reaches it. It does not count paths through another customer's zone to a component that is not behind the modeled system's own zone (the two `.from(SubnetworkApp)` lines in the [S2c example](#s2c-example)). Reading the ranges as `allowsAll` would count them, but it would make internal components with no path from the internet connectable from anyone, and add paths unrelated to Cloudflare's ranges.

### S2c generation

| state | Generation |
|---|---|
| `cloudflare_zone` | Add the roles that C2 creates for the zone's load balancers and proxied records to `forwardsTo` of the zone's component. Load balancers first, then records, each in state order |
| `cloudflare_load_balancer` (`proxied` is true) | Goes into the zone's `forwardsTo`, as above |
| `cloudflare_load_balancer` (`proxied` is not true) | Not put into the zone's `forwardsTo`. The role is still created as in C2 (the DNS answer depends on the zone). Leave a `// note:` (clients connect to the origin directly) |
| `cloudflare_dns_record` (not proxied) | Adds nothing. Whether the origin can be connected to directly is decided by the origin's `attaches` and firewall |
| The zone of a load balancer or record is not in the state | There is no declaration of the relaying zone, so write no `forwardsTo` and leave a `// note:` (the path through Cloudflare is not seen). Make it a separate sentence from C2's reference `// note:` |

The zone's component has `type: "cdn"` (the built-in `BusinessProxy` and `EnterpriseProxy` too), so it is not taken over. It also gets no `guardedBy`, because anyone can send requests to a zone.

**Source rules:** add the following rule to S2a's CIDR rules (AWS) and S2b's `source_ranges` rules (GCP), right after `0.0.0.0/0` and `::/0` (in S2b, right after rule 1).

- A CIDR inside Cloudflare's IP ranges adds `Internet` to `allows` and leaves a `// note:`. It creates no external source. If the same `Firewall` becomes `allowsAll` through another CIDR, it stays `allowsAll`, and neither `Internet` nor a note is added. A CIDR wider than the ranges adds `Internet`, then also checks the remaining rules and takes the union (same as the S2b proxy-only subnet).
- When this rule allows `Internet`, generation writes the `Internet` network. Before S2c, generation wrote `Internet` only when some component attached to the internet (`internet` in `build.rs`). S2c adds this rule to that condition.
- The ranges are these 22, from the [IPv4 list](https://www.cloudflare.com/ips-v4) and the [IPv6 list](https://www.cloudflare.com/ips-v6) fetched on 2026-12-06. The ranges rarely change. When they do, fix this table and the table in the code in the same commit.

```text
173.245.48.0/20  103.21.244.0/22  103.22.200.0/22  103.31.4.0/22  141.101.64.0/18
108.162.192.0/18  190.93.240.0/20  188.114.96.0/20  197.234.240.0/22  198.41.128.0/17
162.158.0.0/15  104.16.0.0/13  104.24.0.0/14  172.64.0.0/13  131.0.72.0/22
2400:cb00::/32  2606:4700::/32  2803:f800::/32  2405:b500::/32  2405:8100::/32
2a06:98c0::/29  2c0f:f248::/32
```

Without this rule, each range would produce an external source `External<CIDR>` (a partner server that can be taken over), and the check would answer "taking over one machine in a Cloudflare range reaches it".

**Order:** write `forwardsTo` before `fulfils` and `terraform` (same as S2a). `allows` is in name order, so `Internet` comes after the external sources. An external source that no rule references any more is not written. An external source for a CIDR wider than the ranges stays. S2c `// note:` lines go after the other `// note:` lines and before `// not modeled:`, ordered as: load balancers and records (state order), rules (`Firewall` state order). A repeated sentence is kept once. The rule note is one note for all CIDRs inside the ranges, and one per CIDR wider than the ranges. In an AWS group, the same CIDR appears twice after refresh (in `ingress` and in the other resource's rule), but the note is written once.

**Note sentences:** they are as in [cf_import.py](../prototype/terraform/cf_import.py).

### S2c drift check

<!-- constrained-by #drift-check -->

As in S2a, the check compares only when the model has at least one `resistsCompromise` or `cannot` with footholds.

- `forwardsTo` of the zone. Roles are compared by `terraform` address. A zone declaration not in the state (already `DriftMissing` itself) is not compared.
- Before comparing, drop from the zone's `forwardsTo` the roles the state no longer creates (a record that stopped proxying, a disabled load balancer; both are C2 `DriftKind`). As with S2b's `guardedBy`, this gives one diagnostic per change.
- The `Internet` element of `allows` is compared as follows. On the state side, it is the generated `Internet` (`Identity::Internet`). On the model side, it is the network named `Internet` with no `terraform` (the one `drift` looks for as the attacker's origin). The current `network_key` compares networks that have neither `terraform` nor `cidr` by `label`, so they do not match as is. The implementation adds this mapping.

This table is checked with [cfsecure.tfstate.json](../prototype/terraform/cfsecure.tfstate.json) and the model of the [S2c example](#s2c-example).

| State change | Diagnostic |
|---|---|
| Set `proxied` of `cloudflare_load_balancer.status` to true | One `DriftMismatch` (`forwardsTo` of `CfZoneShop`) |
| Set `proxied` of `cloudflare_load_balancer.www` to false | One `DriftMismatch` (`forwardsTo` of `CfZoneShop`) |
| Set `proxied` of `cloudflare_dns_record.cms` to false | One C2 `DriftKind`. `forwardsTo` of `CfZoneShop` matches, because the comparison drops that role |
| Set `enabled` of `cloudflare_load_balancer.www` to false | One C2 `DriftKind`. `forwardsTo` matches for the same reason |
| Set `source_ranges` of `google_compute_firewall.allow_cloudflare` to `["198.51.100.0/24"]` | One `DriftMismatch` (`allows` of `FirewallAllowCloudflare`) |
| Add `0.0.0.0/0` to `ingress` of `aws_security_group.cf_only` | One `DriftMismatch` (`allowsAll` of `SecurityGroupCfOnly`) |
| Delete `aws_vpc_security_group_ingress_rule.cf_wide` and also remove it from the group's `ingress` (after refresh) | One `DriftMismatch` (`allows` of `SecurityGroupCfOnly`; `External104_16_0_0_12` disappears) |
| Delete `cloudflare_zone.shop` (the load balancers and records keep `zone_id`) | One `DriftMissing`. `forwardsTo` is not compared |
| Remove `resistsCompromise` from the model and make any of the above | No diagnostic except the C2 diagnostics and `DriftMissing` for a deleted resource |

The diagnostic counts in this table are the design. The implementation stage checks each change with a test.

### S2c example

<!-- constrained-by #s2c-generation -->

[cfsecure.tf](../prototype/terraform/cfsecure.tf) puts Cloudflare in front of the GCP setup of [gsecure.tf](../prototype/terraform/gsecure.tf) and adds a small AWS setup.

- **AWS CMS server (`aws_instance.cms`):** It has a public address. Group `cf_only` allows only two of Cloudflare's IPv4 ranges and one IPv6 range. A separate rule `cf_wide` allows `104.16.0.0/12`. This CIDR contains Cloudflare's `104.16.0.0/13` and `104.24.0.0/14` and is wider.
- **GCP portal (`google_compute_instance.portal`):** It is on network `shop` of `gsecure` and has an external address. Rule `allow_cloudflare` allows only two Cloudflare ranges. No Cloudflare record points to the portal.
- **Cloudflare:** a proxied load balancer `www` (origin is the GCP global LB), an unproxied load balancer `status` and a proxied record `cms` (the origin of both is the CMS server), and an unproxied MX record `mail`.

[make_cfsecure_state.py](../prototype/terraform/make_cfsecure_state.py) joins a real unauthenticated `plan` taken with the providers (aws 6.75.0, google 7.46.2, cloudflare 5.30.0) to `gsecure.tfstate.json` and makes the state after apply and refresh ([cfsecure.tfstate.json](../prototype/terraform/cfsecure.tfstate.json)). The full expected output is [cfsecure.expected.infra](../prototype/terraform/cfsecure.expected.infra), which is the current generation's output passed through the prototype. The parts that change are:

```ts
const CfZoneShop: BusinessProxy = { label: "cloudflare_zone.shop", scope: "global", attaches: [Internet], forwardsTo: [CfLoadBalancerWww, CfDnsRecordCms], fulfils: [CfZoneShopEdge], marked: true, terraform: "cloudflare_zone.shop" }
const SecurityGroupCfOnly: Firewall = { label: "aws_security_group.cf_only", allows: [External104_16_0_0_12, Internet], terraform: "aws_security_group.cf_only" }
const FirewallAllowCloudflare: Firewall = { label: "google_compute_firewall.allow_cloudflare", allows: [Internet], terraform: "google_compute_firewall.allow_cloudflare" }
const External104_16_0_0_12: Component = { label: "104.16.0.0/12", type: "external", scope: "external", attaches: [Internet], compromisable: true, marked: true }
// note: cloudflare_load_balancer.status: the load balancer is not proxied; clients connect to its origins directly, not through cloudflare_zone.shop
// note: aws_security_group.cf_only: 103.21.244.0/22, 173.245.48.0/20, 2606:4700::/32 are within the IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet
// note: aws_security_group.cf_only: 104.16.0.0/12 holds IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet as well as what it holds besides
// note: google_compute_firewall.allow_cloudflare: 162.158.0.0/15, 172.64.0.0/13 are within the IP ranges of Cloudflare, which every Cloudflare customer shares; read as allowing Internet
```

Generation before S2c makes each of the five ranges an external source (`External173_245_48_0_20` and so on). S2c does not write them and allows `Internet`.

[cfsecure.intent.infra](../prototype/terraform/cfsecure.intent.infra) writes the same `BatchA` by hand as `gsecure.intent.infra` and has five checks. These are the answers from passing the expected output through the `infracle compromise` of `b75ced8`. For comparison, I also ran three other models: one with the zone's `forwardsTo` removed, one that reads the `Internet` of the two rules as `CfZoneShop` (only your own zone can send), and the output of generation before S2c.

| Check | S2c | S2c without `forwardsTo` | Own zone only | Generation before S2c |
|---|---|---|---|---|
| `resistsCompromise(SqlDatabaseInstanceOrders, 1)` | unmet {InstanceAppA}, {InstanceAppB}, {InstanceBastion}, {InstancePortal} | Same as left | unmet {InstanceAppA}, {InstanceAppB}, {InstanceBastion} | unmet: the three at left, plus {External162_158_0_0_15, InstancePortal}, {External172_64_0_0_13, InstancePortal} |
| `resistsCompromise(InstanceCms, 0)` | unmet {} | unmet {} | unmet {} | met (the minimal sets are four `External`) |
| `resistsCompromise(InstancePortal, 0)` | unmet {} | unmet {} | met | met |
| `resistsCompromise(InstanceCms, 0).from(SubnetworkApp)` | unmet {} | met | unmet {} | met |
| `resistsCompromise(InstancePortal, 0).from(SubnetworkApp)` | met | met | met | met |

- **CMS is reachable without taking anything over.** The zone relays to the proxied record `cms`, and the group allows Cloudflare's ranges. Generation before S2c reads the ranges as external sources that can be taken over, and answers "it is not reached unless you take over one external machine" (`met`). This is the error S2c fixes. The unproxied `status` does not go into the zone's `forwardsTo`, but the answer does not change.
- **The portal is also reachable without taking anything over.** No Cloudflare record points to the portal, but another customer's zone can send from Cloudflare's ranges. Reading it as own-zone-only gives `met`, and the only route is taking over the bastion ({InstanceBastion}).
- **For an internal attacker, the zone's relay matters.** An attacker in the app subnet can go out to the internet and send requests to the zone, and the zone relays them to the CMS (`{}`). Without `forwardsTo`, this path is invisible and the result is `met`. Since P35 (audit G1) it is `unmet {}` without `forwardsTo` too: the app subnet goes out through Cloud NAT, and what arrives shows the NAT's internet address, which the rule read as `Internet` admits. The portal is `met`, because paths through another customer's zone are not counted (the limit in [Reading Cloudflare](#reading-cloudflare)). Since P35 (audit G1) the sample gives `unmet {}` here: the app subnet's default route goes out through Cloud NAT, a packet arrives at the portal's external address showing the NAT, an internet source, and the rule that reads Cloudflare's ranges as `Internet` admits it. An attacker inside who can reach the internet is at least an internet attacker ([forwarding.md](./forwarding.md#g1-a-nat-rewrites-the-source)).
- **The orders DB is also reachable from the portal with one machine.** The portal is on network `shop`, and Cloud SQL has no `guardedBy`.
- The warnings are `Unguarded` for `External104_16_0_0_12` and `External198_51_100_0_24`, and `OrphanComponent` for `SqlDatabaseInstanceCache`.

**Existing output:** I passed the prototype through the pre-S2c generation output and the states of `shop`, `secure`, `gshop`, `gsecure`, `hybrid`, and `edge`. Only edge changes: `CfZoneShop` gains `forwardsTo: [CfLoadBalancerWww, CfDnsRecordApi]`. I added this line by hand to `samples/terraform-edge/generated.infra` and ran `check`, `avail`, `cuts`, `impact`, and `verify` on both bases, and `paths` and `diagram` (three views). The output and exit code were the same as before the addition (`b75ced8`). The zone `fulfils` its own edge and relays to a role that `requires` that edge, and no diagnostic appears. After implementation, comparing all output with `b75ced8` using `scripts/snap.sh` showed only this one line of `import.edge.out` changed. `drift.edge.out` and the edge sample's output were the same. The test for edge generation compares against the oracle that `scripts/gen-oracle.sh` makes with `cf_import.py` (`crates/infracle-cli/tests/oracle/terraform/edge.cf_import.txt`).

## S3: paths through messages

<!-- constrained-by #connection-conditions -->
<!-- constrained-by #component-roles -->

### S3 question

When an API server puts jobs on a queue and a worker takes them off and processes them, an attacker who takes over the API can take over the worker with a malicious message. This works even if the worker has no inbound rules. The checks up to S2 read only connections, so they cannot see this path. S3 adds paths through **channels**, such as queues and topics.

### S3 language additions

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| Field `deliversTo` | `Component` | List of `Role` | This component is a channel and delivers the messages it receives to the members of the role |
| Field `senders` | `Component` (channel) | List of `Component`, `Role` | Components allowed to put messages in. For a role, its members |
| Field `sendersAll` | `Component` (channel) | Boolean | If true, anyone can put messages in. For when a queue policy allows `Principal "*"` |
| Field `sendersUnread` | `Component` (channel) | Boolean | If true, somebody else may send, and the model does not say who (P54a). [callers.md](./callers.md#decision-3-a-caller-that-the-state-shows-in-part) |
| Field `noUnseenCallers` | `Component`, `Account` | Boolean | If true, nobody calls an imported function or service but whom the model names (P54a). [callers.md](./callers.md#decision-4-a-caller-that-no-state-shows) |

```text
const Jobs: Component = { label: "ジョブのキュー", type: "queue", senders: [ApiRole], deliversTo: [Workers] }
```

### Channel rules

**Permissions alone decide whether something can be put into a channel.** Paths and firewalls are not read. The sender sends to the cloud API with credentials, and the receiver fetches by itself (or a cloud service pushes to the receiver).

- **Who can send:** if `sendersAll` is true, the attacker's origin and every taken-over component. Otherwise, the taken-over components whose name is in `senders` or that are members of a role in `senders`. From the origin, the attacker has no credentials, so it can send only with `sendersAll`.
- **A relay sends to what it forwards to, and nowhere else** (P54a). A relay such as a load balancer has no credentials, so `senders: [Alb]` gives nothing. When its `forwardsTo` names a role with a channel in it, it puts its requests into that channel, whatever `senders` says: it calls. A relay that can be taken over sends as a taken-over component besides.
- **Who receives:** once a message is put into the channel, it reaches all members of `deliversTo`. The receiver's paths and firewalls are not read. If the receiver is a component that can be taken over, one compromise takes it over. If the receiver is another channel, the message is delivered onward from there too (topic → queue → worker). If it is a relay, the attacker is at that relay, as if he had connected to it (P54a). Any other receiver is only a target. A receiver that is several of these is each of them.
- **What a relay shows of a message** (P54a): one without `keepsSource` or `passthrough` shows itself. With one of them it shows a source that the model does not name. A firewall behind it lets that in when it has `allowsAll` or a non-empty `allows`.
- **A channel as a target:** `resistsCompromise(Jobs, n)` checks that the attacker cannot put a message into the queue with n or fewer takeovers.
- **Permissions not written:** a channel with neither `senders` nor `sendersAll` is treated as open to anyone, and the check emits the warning `UnrestrictedChannel`. Like a component with no `guardedBy`, this follows the rule of not counting restrictions it cannot see.
- **Monotonicity:** taking over extra components never reduces who can send. The foothold closure stays monotone in the set of components the attacker may take over. The computation that counts minimal compromise sets in size order ([Computation](#computation)) relies on this property.

### S3 diagnostics

| Diagnostic | Severity | Condition |
|---|---|---|
| `UnrestrictedChannel` | Warning | A component with `deliversTo` and with neither `senders` nor `sendersAll`. Tells you the check assumed anyone can put messages in |
| `NeverConnects` | Warning | Only in a model with `resistsCompromise` or a `cannot` with footholds. A firewall's `allows` names a component that can neither be taken over nor relays (no `forwardsTo`), or a firewall whose every guarded component is such; or a channel's `senders` names a component, or a role whose every member, cannot be taken over, and is no relay that forwards to the channel. The entry admits no attacker, so what it guards or feeds reads as out of reach. A firewall allowing itself is skipped. At the firewall or the channel, one per entry. Write `forwardsTo` on the relay, `compromisable: true`, or `sendersAll: true` when any caller's request becomes a message (P29, A6) |
| `Unattached` | Warning | Only in a model with `resistsCompromise` or a `cannot` with footholds. A component with `guardedBy` or `forwardsTo`, a member of a role some `forwardsTo` names, or a check's target attaches no network, so nothing connects to it or through it. A channel and a member of a role a channel delivers to are reached by a message and are skipped, but for a relay, which connects onward. So is a function or service of an import, which is called, unless it has a `guardedBy`. At the component. Write `attaches` (P29, A6) |
| `ConnectsToFunction` | Warning | Only in a model with `resistsCompromise` or a `cannot` with footholds. A relay forwards to a component of `type: "function"` that somebody wrote by hand, and to no channel that delivers to it. One that the import wrote is called. That is a connection, which its firewall may stop; a call is not stopped. At the relay (P54a) |
| `VacuousClaim` | Warning | `noUnseenCallers: true` where no imported function or service is (P54a) |
| `WrongKind` | Error | `deliversTo` holds a non-role, or `senders` holds something that is neither a component nor a role |
| `InvalidClause` | Error | Both `senders` and `sendersAll: true` are written. `sendersUnread: true` and `sendersAll: true` are both written. `senders`, `sendersAll` or `sendersUnread` is written on a component with no `deliversTo`. A channel also has `forwardsTo` or `guardedBy` (a channel is entered by permission, not by connection, so its firewall is not read) |

### S3 example

These are the values checked with variations of the [prototype](../prototype/compromise_proto.py). Add to the sample `shop` two workers that allow no inbound traffic (`W1`, `W2`, role `Workers`) and a queue `Queue`.

| Variation | Target | Minimal compromise sets |
|---|---|---|
| `senders: [AppRole]`, `deliversTo: [Workers]` | `Workers` | `{AppA}`, `{AppC}` |
| Same | `Queue` | `{AppA}`, `{AppC}` |
| `senders: [AppA]` | `Workers` | `{AppA}` |
| `sendersAll: true` | `Workers` | `{}` |
| `senders: []` | `Workers` | None |
| `senders: [Alb]` (relay only) | `Workers` | None |
| Topic (`senders: [AppRole]`) → queue (`senders: []`) → `Workers` | `Workers` | `{AppA}`, `{AppC}` |
| Also `Workers` sends to a results queue, and `Audit2` reads it | `Audit2` | `{AppA, W1}`, `{AppA, W2}`, `{AppC, W1}`, `{AppC, W2}` |

The prototype gives the same answer with both methods, set enumeration and simple-path enumeration. The existing comparison outputs (`compromise.txt`, `compromise-office.txt`) do not change.

### S3 stages

1. **S3a:** the language additions, computation, and diagnostics. It works on hand-written models.
2. **S3b:** AWS generation. It maps SQS queues, SNS topics and their subscriptions, and Lambda event source mappings to `deliversTo`. It maps the components of roles that an IAM policy allows `sqs:SendMessage` and `sns:Publish` to `senders`. It maps a queue policy with `Principal "*"` to `sendersAll`. When a policy's target cannot be decided (a wildcard, for example), it resolves toward sendable and leaves a note. The design is [S3b: generation from AWS](#s3b-generation-from-aws).
3. **S3c:** GCP generation. Pub/Sub topics and subscriptions, Cloud Run services and functions, and role grants that include publish and receive. The design is [S3c: generation from GCP](#s3c-generation-from-gcp).

S3 reads only the permission to put messages into a channel. Other credentials and permissions (entering a DB or storage through an IAM role) are handled in a [later stage](#stages), as before.

## S3b: generation from AWS

<!-- constrained-by #s3-paths-through-messages -->
<!-- constrained-by #s2a-generation-from-aws -->

`infracle import terraform` writes SQS queues, SNS topics, Lambda functions, and the IAM policies that decide which components may send, in the S3 language. It adds nothing to the language. It adds one thing to the S3a computation ([additions to S3a](#additions-to-s3a)). As in S2a, `infracle drift` compares only for models that have `resistsCompromise`.

I checked the generation rules with the prototype [q_import.py](../prototype/terraform/q_import.py) and with a state built from a real `plan` ([S3b example](#s3b-example)). [terraform_qsecure.rs](../crates/infracle-cli/tests/terraform_qsecure.rs) checks generation and the drift check.

### Reading AWS permissions

<!-- constrained-by #channel-rules -->

As the S3 rules say, permissions alone decide whether something can be put into a channel. A component can send when it meets one of the two conditions below and is not denied. Within one account, an allow from either the identity policy or the resource policy is enough.

- **A policy of the role the component assumes allows it.** An instance assumes the role of its instance profile. A Lambda function assumes the role in `role`. A role's policy is the union of inline policies (`aws_iam_role_policy` and the `inline_policy` that refresh writes onto the role) and attached policies (`aws_iam_role_policy_attachment` and `managed_policy_arns`). The check reads both so it does not depend on what refresh writes onto the role.
- **The channel's resource policy names the component's role and allows it.** A queue's policy is the union of `aws_sqs_queue_policy` and the queue's own `policy`. A topic's policy is the union of `aws_sns_topic_policy` and the topic's own `policy`.

The sending action is `sqs:SendMessage` for a queue and `sns:Publish` for a topic. The actions that write the policy of the channel count too since 2026-12-29, as their holder lets himself send ([callers.md](./callers.md#senders-of-queues-and-topics)). Statements are matched as follows.

- `Action` and `NotAction` match case-insensitively, with `*` and `?` (`sqs:Send*`, `SNS:Publish` in a topic's default policy). `Resource` and `NotResource` match case-sensitively (ARN prefix match `arn:aws:sqs:...:result*`).
- For one component, if any `Deny` in the role's policies matches, it cannot send. A `Deny` in a resource policy is not read (resolves toward reachable).
- **Conditions (`Condition`) are not read.** A conditional `Allow` in an identity policy is read as allowing. A conditional `Deny` is read as not denying. Both leave a `// note:`. This rule resolves toward reachable.

**Managed policies with unknown contents:** the contents of AWS managed policies are not in the state. Reading an unknown policy as "allows every send" would make every function a sender to every channel, because of `AWSLambdaSQSQueueExecutionRole`, which almost every Lambda has (see "no managed-policy table" in the [S3b example](#s3b-example)). So the code holds a table of managed policy documents, and S3b matches the send actions against each whole document.

<!-- constrained-by ./iam-import.md#decision-d-managed-managed-policies-not-in-the-table -->

S3b started the table with the send-related statements of five policies, read from the [AWS Managed Policy Reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/) on 2026-12-06. Since P45 it is the one table of whole documents that the permission sets read too ([iam-import.md](./iam-import.md#decision-d-managed-managed-policies-not-in-the-table)), read again on 2026-12-20:

| Managed policy | What S3b reads from it |
|---|---|
| `AWSLambdaSQSQueueExecutionRole` (v1) | No send (receive, delete, get attributes, logs) |
| `AWSLambdaBasicExecutionRole` (v1) | No send (logs) |
| `AWSLambdaVPCAccessExecutionRole` (v3) | No send (logs, network interfaces) |
| `AmazonSQSFullAccess` (v1) | Allows `sqs:*` on `*` |
| `AmazonSNSFullAccess` (v2) | Allows `sns:*` on `*` |
| `AdministratorAccess` (v1) | Allows `*` on `*` |
| `PowerUserAccess` (v12) | Allows every action but `iam:*`, `organizations:*` and `account:*` (a `NotAction`), so every send |
| `ReadOnlyAccess` (v193), `AmazonSSMManagedInstanceCore` (v2), `AmazonS3ReadOnlyAccess` (v3), `AmazonS3FullAccess` (v2), `AmazonEC2ContainerRegistryReadOnly` (v3), `AmazonECSTaskExecutionRolePolicy` (v1), `CloudWatchAgentServerPolicy` (v4) | No send |

A managed policy not in the table is read as allowing every send, and leaves a `// note:`. A customer managed policy (`aws_iam_policy`) is read from its contents in the state. The nine policies P45 added change S3b only for a role that has one: `AdministratorAccess` and `PowerUserAccess` still allow every send, so only their note goes, and a role with `ReadOnlyAccess` is no longer a sender. No state the repository pins has such a role.

**Principals of a resource policy:**

| Principal | Reading |
|---|---|
| `"*"` or `{"AWS": "*"}`, no condition | `sendersAll: true` |
| `"*"`, and every condition key is one of `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:SourceOrgPaths`, `aws:SourceOwner` | The condition limits it to a service sending on behalf of a resource (inference). Since 2026-12-29 a topic of the state that it names delivers to the queue, and any other source is somebody whom the state does not name ([callers.md](./callers.md#senders-of-queues-and-topics)) |
| `"*"`, other conditions | `sendersAll: true`. Leave a `// note:` (conditions are not read) |
| ARN of a role in the same account | Add the components that assume that role to `senders`, and `sendersUnread: true` where somebody else may |
| The root of the same account | Adds nothing (left to the identity policy) |
| Another account (root or an ARN inside it) | Create an external component `Account<ID>` for each account and add it to `senders`. Leave a `// note:` |
| A service (`Service`) | As in [callers.md](./callers.md#senders-of-queues-and-topics): a topic of the state delivers, no source is `sendersAll: true`, any other is `sendersUnread: true` |

The "conditions that limit it to a service" reading is an inference. The [confused deputy document](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html) lists these keys as conditions that narrow what a service principal does on behalf of a resource. `aws:SourceOwner` is an older SNS key ([SNS document](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html)). A topic's default policy (the form in the [AWS CLI `get-topic-attributes` example](https://docs.aws.amazon.com/cli/latest/reference/sns/get-topic-attributes.html)) is `{"AWS": "*"}` with an `AWS:SourceOwner` condition. Without this rule, every topic would become `sendersAll` (see "do not read conditions on `"*"`" in the [S3b example](#s3b-example)).

**Why another account becomes an external component:** the fact that someone in another account can send counts as an outside component the attacker can take over, like S2a's external source (`External<CIDR>`). Reading it as `sendersAll` would mean "anyone can send" and would not count the need to take over one partner account. But for a channel read as `sendersAll`, no other-account component is created. Anyone can send, so adding a component to take over does not change the answer (the same reason an `allowsAll` group in S2c creates no external source from Cloudflare's ranges).

**Receivers:** the receiver of a queue is the function of a Lambda event source mapping. The receivers of a topic are the subscriptions whose protocol is `sqs` or `lambda` and whose destination is a queue or function in the state. Other subscriptions (`https`, `email`, and so on) deliver outside the state, so they leave only a `// note:`.

**Limits:**

- Components that read a queue by polling (instances, containers) are not visible from the state. Reading IAM `sqs:ReceiveMessage` as a receiver would make that function a receiver of every queue, because `AWSLambdaSQSQueueExecutionRole` allows receive on `*` (see "also read the receive permission as a receiver" in the [S3b example](#s3b-example)). The check does not read it that way, and leaves a `// note:` for a queue with no receiver. Someone writing the model by hand can add receivers.
- A queue with no receiver (`deliversTo: []`) is not a channel under the S3a rules, so as a target it gives `not decided (the target attaches to no network)`. Writing an empty role with no receiver makes it decidable, but a role's `needs` is at least 1, so it gives `RoleUnderfilled`.
- Permissions boundaries, SCPs, session policies, `sts:AssumeRole` chains, and KMS key policies are not read. All of them either reduce who can send or belong to the credentials of a different stage.
- **Who calls a function without a message** is read since P54b: its URLs, its permissions, the rights of the state and what names it, S3 notifications and EventBridge rules among them ([callers.md](./callers.md#implemented-p54b)). An event source mapping and a subscription name the function also by an alias, a version or its name alone. 
- **Who sends to a queue or a topic, whom the state does not name,** is read as for a function since 2026-12-29 ([callers.md](./callers.md#senders-of-queues-and-topics)): a role that no component assumes, a login, a service that sends for some resource, what names the queue. The channel gets `sendersUnread: true`, and a `met` that rests on it is `not decided`. The prototype `q_import.py` does not have this reading.
- A disabled event source mapping (`enabled` is false) does not count as a receiver and leaves a `// note:`. This is the same as C2 not making a role from a disabled load balancer.

### S3b generation

| state | Generation |
|---|---|
| `aws_sqs_queue`, `aws_sns_topic` | `Component`. `type` is `"queue"` or `"topic"`. `in` is the region of the ARN. Write, in order, `senders` (name order) or `sendersAll: true`, `deliversTo`, `fulfils` if it is a topic's receiver, and `terraform` |
| A channel with receivers | A receiver role `<channel name>Readers` (`label` is `"<address> (readers)"`, `needs: 1`, no `terraform`). Same shape as the zone's `Edge` in C2. The channel's `deliversTo` is this one role, and the receivers join it through `fulfils` |
| A queue with no receiver | `deliversTo: []` and a `// note:` |
| `aws_lambda_function` | The built-in `Lambda`. `in` is the region of the ARN. If there is a `vpc_config`, `attaches` has its subnets (in the given order) and `guardedBy` has its groups (name order) |
| Another account | `const Account<ID>: Component = { label: "arn:aws:iam::<ID>:root", type: "external", scope: "external", attaches: [Internet], compromisable: true }`. Same shape as S2a's external source |
| The calls of a function, `aws_lambda_function_url` (P54b) | A channel each, `type` `"call"` or `"url"`, with `sendersUnread` where the state shows a caller in part ([callers.md](./callers.md#what-is-written)) |
| An API of Amazon API Gateway, `aws_apigatewayv2_vpc_link` (P54c) | A channel for each kind of authorization, `type` `"api"`, and a relay, `type` `"vpc-link"` ([callers.md](./callers.md#what-is-written-for-an-api)) |
| `aws_iam_*`, `aws_sqs_queue_policy`, `aws_sns_topic_policy`, `aws_sns_topic_subscription`, `aws_lambda_event_source_mapping` | Not made into declarations. Used for the readings above. Removed from `// not modeled:` |

**A state with nothing else:** so that a state with only queues, topics, functions, and IAM can be written, S3b writes the following.

- It declares the regions of the channel and function ARNs like any other region (`const ApNortheast1: Region = { label: "ap-northeast-1" }`).
- If there is a component of another account, it declares `Internet` (same as the S2c rule; it is written even if no component attaches to the internet).
- If there are functions, it adds `Lambda` to the `aws` import. If there is no import line, it writes `import { Lambda } from "aws"`.
- When a `vpc_config` subnet is not in the state, it drops the subnet from `attaches` and leaves the existing reference `// note:` (`vpc_config.subnet_ids <ID> is not in the state`). When even one group is not in the state, as in S2a it writes no `guardedBy` and leaves the S2a sentence as a `// note:`.

**Order:** after the other declarations, write channels (state order), receiver roles (channel order), functions (state order), and other accounts (ID order). S3b `// note:` lines go after the other `// note:` lines and before `// not modeled:`, in the state order of the resources they name, with notes for other accounts last.

**Note sentences:** they are as in [q_import.py](../prototype/terraform/q_import.py).

### Additions to S3a

<!-- constrained-by #points-interpreted-in-s3a -->

S3a gives `not decided (the target attaches to no network)` when no member of the target attaches to a network (`attaches` is empty) and the target is not a channel. In S3b, a Lambda outside a VPC meets this. It attaches to no network and is reached only by messages.

So when a member of the target is **a member of a role in the `deliversTo` of some channel**, the check also does not give `not decided` for this reason. A receiver that messages are delivered to can be taken over, so the check can decide. Since P54a a function or service of an import may have other callers, so a `met` of it rests on `noUnseenCallers` ([callers.md](./callers.md#implemented-p54a)). The prototype `compromise_proto.py` has no such `not decided` (the Rust interpretation), so the prototype does not change.

I checked this by applying it temporarily. The existing 1228 outputs of `scripts/snap.sh` do not change by even one byte, and all tests pass. Only the verdicts of the five functions that attach to no network in the [S3b example](#s3b-example) change.

### S3b drift check

<!-- constrained-by #drift-check -->

As in S2a, the check compares only when the model has at least one `resistsCompromise` or `cannot` with footholds.

- `senders`, `sendersAll` and, since P54a, `sendersUnread` of channels. Where the state does not show who else sends, what an `override` says of it is the user's word and no difference, as long as it names those whom the state shows. Components are compared by `terraform` address, and other accounts by `label`. The channel of the calls of a function, which no resource of the state is, is compared by its `label` too (P54b): one that no declaration has is `DriftUnmodeled`.
- `deliversTo` of a channel is compared as the set of addresses of the receiver role's members. The receiver role itself and the members' `fulfils` are not compared separately, so one change gives one diagnostic.
- `attaches` and `guardedBy` of functions are compared with the existing comparison used for instances.
- Components not in the state (already `DriftMissing` themselves) are dropped from `senders` and receivers before comparing (same as S2c).

This table is checked with [qsecure.tfstate.json](../prototype/terraform/qsecure.tfstate.json) and the model of the [S3b example](#s3b-example).

| State change | Diagnostic |
|---|---|
| Delete `aws_iam_role_policy.app_send` and also remove it from the role's `inline_policy` | One `DriftMismatch` (`senders` of `SqsQueueJobs`) |
| Empty the `iam_instance_profile` of `aws_instance.app["a"]` | One `DriftMismatch` (`senders` of `SqsQueueJobs`) |
| Delete `aws_sqs_queue_policy.open` and empty the queue's `policy` | One `DriftMismatch` (`sendersAll` of `SqsQueueOpen`) |
| Delete `aws_lambda_event_source_mapping.worker_jobs` | One `DriftMismatch` (`deliversTo` of `SqsQueueJobs`) |
| Add a subscription from topic `orders` to queue `jobs` | One `DriftMismatch` (`deliversTo` of `SnsTopicOrders`) |
| Delete `aws_lambda_function.worker` | One `DriftMissing`. The receivers of `jobs` and the `senders` of `results` are compared without it |
| Remove `resistsCompromise` from the model and make any of the above | No diagnostic except `DriftMissing` for a deleted resource |

The implementation checked the diagnostic counts in this table. The tests are `every_row_of_the_drift_table_gives_one_finding` and `without_resists_compromise_only_a_removed_resource_is_found` in `crates/infracle-cli/tests/terraform_qsecure.rs`.

### S3b example

[qsecure.tf](../prototype/terraform/qsecure.tf) adds six queues, one topic, six functions, and IAM next to [secure.tf](../prototype/terraform/secure.tf). [make_qsecure_state.py](../prototype/terraform/make_qsecure_state.py) turns a real unauthenticated `plan` taken with the provider (aws 6.75.0) into the state after apply and refresh ([qsecure.tfstate.json](../prototype/terraform/qsecure.tfstate.json)) and joins it to the `secure` state. The ARNs of the new resources have the real form (account `111122223333`) so they can be matched against policy `Resource`. The only change to the `secure` state is to attach instance profiles to three instances: app, batch, and reports. The network does not change.

- **ALB → app → `jobs` → `worker`:** the app role can send to `jobs`, and `worker` inside the VPC reads it. `worker` can send to `result*` with `sqs:Send*`.
- **Partner → batch → `orders` → `audit`, `notifier`, https:** the batch role can publish to `orders` through a customer managed policy. The `audit` policy is `"*"` with an `aws:SourceArn` condition. `notifier` is a function outside the VPC and can send to `results`.
- **reports:** allows `sqs:*` on `*`, and has a `Deny` only on sending to `jobs`.
- **`open`:** `{"AWS": "*"}` with no condition. The reader is `intake`.
- **`partner_in`:** the root of another account `444455556666` can send. The reader is `partner_sync`.
- **`orphan`:** no policy and no receiver.
- **`reporter`:** has `AWSLambdaSQSQueueExecutionRole` and `CloudWatchLambdaInsightsExecutionRolePolicy`. Before P48 the second was not in the table, and S3b read `reporter` as a sender of every channel. Since P48 both are in the generated table ([managed-templates.md](./managed-templates.md), Decision 2): `reporter` reads and deletes the six queues and sends to none.
- **`ci`:** a role that no component assumes. It has `AmazonSQSFullAccess` and publish to `orders`.

The expected output is [qsecure.expected.infra](../prototype/terraform/qsecure.expected.infra). The generated part is as follows (excerpt).

```text
const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_sns_topic.orders" }
const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_sqs_queue.audit" }
const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_sqs_queue.jobs" }
const SqsQueueOpen: Component = { label: "aws_sqs_queue.open", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueOpenReaders], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_sqs_queue.open" }
const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_sqs_queue.partner_in" }
const SqsQueueJobsReaders: Role = { label: "aws_sqs_queue.jobs (readers)", needs: 1 }
const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_lambda_function.worker" }
const LambdaFunctionNotifier: Lambda = { label: "aws_lambda_function.notifier", in: ApNortheast1, fulfils: [SnsTopicOrdersReaders], runsAs: [IamRoleNotifier], account: AwsAccount111122223333, shareable: true, marked: true, terraform: "aws_lambda_function.notifier" }
const Account444455556666: Component = { label: "arn:aws:iam::444455556666:root", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityAccount444455556666], account: AwsAccount444455556666, marked: true }
```

[qsecure.intent.infra](../prototype/terraform/qsecure.intent.infra) has the three checks from `secure` and seven checks on functions and queues. These are the answers from passing the expected output through `infracle compromise` (`1fabc35`) with the [additions to S3a](#additions-to-s3a) applied temporarily. For comparison, I also ran these four.

- `compromise` at S3a as is (additions not applied)
- A version with no managed-policy table, reading every AWS managed policy as "allows every send"
- A version that does not read conditions on `"*"` and reads all of them as `sendersAll`
- A version that also reads components with IAM `sqs:ReceiveMessage` as receivers

Sets of size 2 or less are written out, and the rest are given as counts only. `App` is either `InstanceAppA` or `InstanceAppC`, `Partner` is `External198_51_100_0_24`, and the others are declaration names without `Instance` and `LambdaFunction`. The last column adds a receive statement to the table's `AWSLambdaSQSQueueExecutionRole` and also writes `fulfils` on the rows of instances that become receivers. `Reporter` is in many sets of the S3b column because `reporter` has a managed policy not in the table (read as allowing every send).

| Check | S3b | S3a as is | No managed-policy table | Do not read conditions on `"*"` | Also read receive permission as a receiver |
|---|---|---|---|---|---|
| `DbInstanceOrders, 1` | unmet {App} | Same | Same | Same | unmet {App}, {Reports} |
| `DbInstanceOrders, 1` `.from(Cidr192_168_0_0_16)` | met | Same | Same | Same | unmet {Reports}, {App, Worker} |
| `InstanceBatch, 1` | unmet {Partner} | Same | Same | Same | Same |
| `LambdaFunctionWorker, 1` | unmet {App} | Same | Same | unmet {App} and {Notifier, Reporter} | unmet {} |
| `LambdaFunctionReporter, 1` | met {App, Reports}, {App, Worker}, and two of size 3 | not decided | Same as S3b | unmet {Notifier} | unmet {} |
| `LambdaFunctionAuditor, 1` | met {Partner, Batch}, {App, Reports} | not decided | met, with {App, Worker} added at size 2 | unmet {} | unmet {Reports}, {Reporter}, {Partner, Batch} |
| `LambdaFunctionNotifier, 1` | met {Partner, Batch} | not decided | met, with {App, Worker} added | unmet {} | unmet {Reporter}, {Partner, Batch} |
| `LambdaFunctionIntake, 0` | unmet {} | not decided | unmet {} | unmet {} | unmet {} |
| `LambdaFunctionPartnerSync, 0` | met {Account444455556666} and three more | not decided | met, with {App, Worker} added | met, with {Notifier, Reporter} added | met {Account444455556666}, {Reports}, {Reporter} |
| `SqsQueueOrphan, 1` | not decided | not decided | not decided | not decided | unmet {Reports}, {Reporter} |

The S3b column is as of P48. Before it, `reporter` sent to every channel, and the cut sets of `LambdaFunctionAuditor`, `LambdaFunctionNotifier` and `LambdaFunctionPartnerSync` included sets of size 3 through `reporter`; no verdict changed. The other columns are the answers of the time (`1fabc35`). Since P54a the four `met` that ask about a function are `not decided (... may have callers that the model does not name)`, with the same sets, and the one from on-premises is `not decided (the origin reaches no component)` ([callers.md](./callers.md#implemented-p54a)). Since queues and topics are read as functions are, `InstanceReports` sends to `jobs`, whose policy it may write, so `LambdaFunctionWorker` has the set {Partner, Batch, Reports} besides. The sample's `// expect` has the current answers.

- **Taking over one API machine reaches the worker function.** `worker` has no inbound rules, but `jobs` delivers to it. Generation up to S2a writes no functions or queues (`// not modeled:`), so this path was invisible.
- **The reader of `open`, which anyone can put messages into, is reachable without taking anything over** (`{}`). The check from on-premises became `met` because of this queue, and is `not decided` again since P54a. In the S2a sample, the origin could connect to no component, so the result was `not decided (the origin reaches no component)`. Under the S3a rules, the check decides if the origin can put into some channel.
- **Taking over the one other account reaches `partner_sync`** ({Account444455556666}).
- **Paths that use a function attached to no network as a foothold are also counted.** Taking over the partner and batch delivers from the topic to `notifier`. Taking over `notifier` lets it send to `results`, which reaches `reporter` ({Partner, Batch, Notifier}). Without the [additions to S3a](#additions-to-s3a), the five functions attached to no network are not decided.
- **The reading with no table and the reading that ignores conditions over-widen the answer.** Without the table, `worker` could send to every channel because of the managed policy on its execution role. Without reading conditions, the topic's default policy and the `audit` policy become `sendersAll`, and the check would answer that `notifier` and `auditor` are reachable without taking anything over. If receive permission counted as a receiver, `worker` and `reporter` would become receivers of every queue because of their execution role's managed policy, and the check would answer that both are reachable with `{}` through `open`, which anyone can put into. `reports`, which has `sqs:*`, would also become a receiver, and the check would answer that taking over `reports` alone reaches the orders DB. None of these paths exists in the state's real configuration.
- The warnings are `OrphanComponent` and `Unguarded` for `InstanceMetrics`, and `Unguarded` for `External198_51_100_0_24` and `Account444455556666`.

**Existing output:** the existing states have no queue, topic, Lambda, or IAM resources, so generation output does not change. The additions to S3a do not change existing output either ([additions to S3a](#additions-to-s3a)).

## S3c: generation from GCP

<!-- constrained-by #s3-paths-through-messages -->
<!-- constrained-by #s3b-generation-from-aws -->
<!-- constrained-by #s2b-generation-from-gcp -->
`infracle import terraform` writes Pub/Sub topics, Cloud Run services, Cloud Run functions (`google_cloudfunctions2_function`), and the IAM grants that decide which components may publish, in the S3 language. It adds nothing to the language or to the S3a computation. Services and functions that attach to no network are decided by the [additions to S3a](#additions-to-s3a) made in S3b. As in S2a, `infracle drift` compares only for models that have `resistsCompromise`.

I checked the generation rules with the prototype [pg_import.py](../prototype/terraform/pg_import.py) and with a state built from a real `plan` ([S3c example](#s3c-example)). The drift check is verified at the implementation stage ([P16](./roadmap.md#p16-generate-queues-and-topics)).

### Reading GCP permissions

<!-- constrained-by #channel-rules -->

As the S3 rules say, permissions alone decide whether something can be put into a channel. A component can publish when the service account it runs as holds a role that includes publish, on the topic or on its project.

- **The service account a component runs as:** for an instance, the `email` of `service_account`. For a Cloud Run service, `template.service_account`. For a function, `service_config.service_account_email`. A service with no service account specified runs as the Compute Engine default service account ("If you don't specify a service account when the Cloud Run resource is created, Cloud Run uses this service account", [Cloud Run document](https://docs.cloud.google.com/run/docs/securing/service-identity), read on 2026-12-07). Refresh writes that value into the state, so generation reads the state value.
- **Grants:** the union of the topic's `google_pubsub_topic_iam_member`, `google_pubsub_topic_iam_binding`, and `google_pubsub_topic_iam_policy` (the `bindings` in the `policy_data` JSON), and the project's `google_project_iam_member` and `google_project_iam_binding`. A project grant applies only to topics of that project. A topic or subscription is the same whether written with its short name (`orders`) or its full name (`projects/<P>/topics/orders`). For a short name, the project is the `project` of the resource that wrote it.
- **Folder and organization grants and IAM deny policies are not read.** They are normally not in the state. Not reading deny policies is a rule that resolves toward reachable. **Replaced in P54d** ([callers.md](./callers.md#publishers-of-a-topic)): every grant that the permission sets read counts, those on folders and organizations, `google_project_iam_policy` and `pubsub.topics.setIamPolicy` among them. Deny policies stay unread here.
- **Conditions (`condition`) are not read.** A conditional grant is read as granted, and leaves a `// note:`. Same as S3b.

**Roles that include publish:** the Pub/Sub roles page ([IAM roles and permissions: Pub/Sub](https://docs.cloud.google.com/iam/docs/roles-permissions/pubsub), read on 2026-12-07) lists, for each permission, the predefined roles that include it. Generation holds the rows for `pubsub.topics.publish` and `pubsub.subscriptions.consume` in a table in code.

| Permission | Roles (excluding service agent roles) |
|---|---|
| `pubsub.topics.publish` | `roles/admin`, `roles/owner`, `roles/writer`, `roles/editor`, `roles/cloudbuild.builds.builder`, `roles/firebaserules.system`, `roles/pubsub.admin`, `roles/pubsub.editor`, `roles/pubsub.publisher`, `roles/composer.worker`, `roles/iam.dataScientist`, `roles/iam.devOps`, `roles/run.sourceDeveloper`, `roles/storagetransfer.transferAgent` |
| `pubsub.subscriptions.consume` | `roles/admin`, `roles/owner`, `roles/writer`, `roles/editor`, `roles/pubsub.admin`, `roles/pubsub.editor`, `roles/pubsub.subscriber`, `roles/composer.worker`, `roles/iam.dataScientist`, `roles/iam.devOps`, `roles/run.sourceDeveloper`, `roles/storagetransfer.transferAgent` |

- The page also lists service agent roles: 36 for publish and 16 for receive. A role whose name ends in `serviceAgent` or `ServiceAgent` is read as having both. This rule resolves toward reachable. **Replaced in P48** ([managed-templates.md](./managed-templates.md#implemented)): the generated role data lists every role with its permissions, service agent roles included, and S3c reads it as the permission sets do. A `roles/` name the data does not list now holds everything (Decision 7), which replaces the next item.
- A predefined role (`roles/...`) not in the table is read as neither publishing nor receiving. This is the opposite of S3b's "a managed policy with unknown contents allows everything". Google publishes the list of roles that include a permission, so the table can be complete. Reading a role not in the table as "can publish" would raise the senders in the [S3c example](#s3c-example) from 9 to 25, because of roles that only write logs or metrics.
- For a custom role (`google_project_iam_custom_role`), the check reads `permissions` in the state. A custom role not in the state (`projects/<P>/roles/...` and `organizations/<O>/roles/...`) has unknown contents, so it is read as able to publish and receive, and leaves a `// note:`.

**Grant principals (`member`):** since P54d, a service agent, a service account of the project as which nothing runs, and any other form are a trace: `sendersUnread: true` with a note, so a `met` that rests on it is `not decided` ([who the callers are](./callers.md#who-the-callers-are)). The table is what S3c read before.

| Principal | Reading |
|---|---|
| `allUsers`, `allAuthenticatedUsers` | `sendersAll: true` |
| `serviceAccount:<email>`, and some component in the state runs as it | All those components are senders. Since P51f also one that may run as it, a cluster whose pods may, and one that is given its key ([compute-roles.md](./compute-roles.md#senders)) |
| `serviceAccount:` managed by Google (everything of the form `@gcp-sa-<service>.iam.gserviceaccount.com`, including service agents `service-<number>@` and the log sink writer `p<number>-<number>@`; also `@cloudservices.gserviceaccount.com` and `@system.gserviceaccount.com`) | Not counted as a sender. It is the platform itself, and deliveries such as dead letter are read on the receiver side |
| `serviceAccount:` in a project in the state (`@<P>.iam.gserviceaccount.com` where `<P>` is the `project` of some resource in the state; the default `<number>-compute@developer.gserviceaccount.com` also goes here, because the state has no project number), and no component runs as it | Not counted as a sender, and leaves a `// note:` (someone outside the state, such as CI, uses it). Same as S3b's "a role no component assumes" |
| `serviceAccount:` in another project | An external component `Principal<Name>` that the attacker can take over. Same as S3b's other account |
| `user:`, `group:`, `domain:` | Also an external component `Principal<Name>`. A person's account can be taken over too |
| Others (`principal://`, `projectOwner:`, and so on) | Not read, and leaves a `// note:` (`the member <member> is not read for who may publish`). Since P46 the permission sets read `principal://` and `principalSet://` members as identities ([iam-import.md](./iam-import.md#implemented-in-p46)) |

An external principal is created once per `member` string. Its name joins the part before `@` and the first label after `@`, each with the first letter of each word capitalized (`user:ops@example.com` becomes `PrincipalOpsExample`). If names collide, as with `user:ops@example.com` and `group:ops@example.com`, add `2`, `3` from the second one on, in `member` order. A principal that appears only on a `sendersAll` topic creates no component (same as S3b's other account).

### GCP receivers

<!-- constrained-by #channel-rules -->

The receivers of a topic are the targets its subscriptions deliver to, and the functions whose event trigger names the topic.

- **Push subscriptions:** if `push_config.push_endpoint` equals the `uri` or `urls` of a Cloud Run service, or the `url` or `service_config.uri` of a function, or is a path under it, that service or function is the receiver. If it is none of those in the state, leave only a `// note:`.
- **Pull subscriptions:** the receivers are the components that run as a service account holding a role that includes receive (the table above) in a grant on the subscription itself. GCP has no resource like AWS's event source mapping that says who fetches, so the check reads the per-subscription grant in its place. Project grants are not read. A component with project-level receive permission would become a receiver of every pull subscription, and the check would answer with paths the state's real configuration does not have (see "also read project receive permission" in the [S3c example](#s3c-example)). For a pull subscription with no receiver, leave a `// note:`.
- **Subscriptions to BigQuery and Cloud Storage:** they deliver outside the state, so leave only a `// note:`.
- **Dead letter:** the topic in `dead_letter_policy.dead_letter_topic` is also a receiver of the original topic. Pub/Sub forwards undeliverable messages there, so an attacker can reach the receivers of the dead letter topic with messages made to be undeliverable.
- **Event triggers:** a function whose `event_trigger.pubsub_topic` names the topic is a receiver of that topic. The subscription the trigger creates is not in the state.

**Subscriptions fold into the topic.** No one can publish directly to a subscription, so writing two levels, topic and subscription, does not change the verdict. With two levels, a pull subscription with no receiver would count as a channel, and a topic with no receiver would get a verdict (a `met` that does not reflect a real path). The topic's `deliversTo` collects the receivers of all subscriptions into one role.

**A topic with no receiver:** write `deliversTo: []` and a `// note:`. As with S3b's queue with no receiver, the verdict as a target is `not decided`.

**Cloud Run services and functions attach to no network.** Requests arrive through Google's frontend, not at a VPC address. `vpc_access` and `direct_vpc_network_interface` are for outbound traffic, so they are not written in `attaches`. When `ingress` is `INGRESS_TRAFFIC_ALL` (for a function, `ingress_settings` is `ALLOW_ALL`), leave a `// note:` that it can be called from the internet. S3c does not read that path (invoke IAM, `roles/run.invoker`). **Since P54d** it is read, whatever the ingress, as a channel `<Service>Calls` in the place of the note ([callers.md](./callers.md#implemented-p54d)).

### S3c generation

| state | Generation |
|---|---|
| `google_pubsub_topic` | `Component`. `type: "topic"`, `scope: "global"` (a topic has no region). Write, in order, `senders` (name order) or `sendersAll: true`, `deliversTo`, `fulfils` if it is a dead letter receiver, and `terraform` |
| A topic with receivers | A receiver role `<topic name>Readers` (`label` is `"<address> (readers)"`, `needs: 1`). Same shape as S3b |
| `google_cloud_run_v2_service` | The built-in `CloudRun`. `in` is the region of `location`. `fulfils` if it is a receiver. Since P54d also the backend service in front of it and the role of its calls |
| Whoever may call a service or a function (P54d) | A channel `<Service>Calls`, `type` `"call"`, and its role `<Service>CallsReaders`, after every other declaration of the resources |
| `google_cloudfunctions2_function` | The built-in `CloudFunctions`. Same |
| An instance that is a receiver | Add the receiver role after the `fulfils` of its existing declaration |
| A service account of another project, a person | `const Principal<Name>: Component = { label: "<member>", type: "external", scope: "external", attaches: [Internet], compromisable: true }` |
| `google_pubsub_subscription`, `google_pubsub_*_iam_*`, `google_project_iam_*`, `google_service_account` | Not made into declarations. Used for the readings above. Removed from `// not modeled:` |

**Order:** after the other declarations, write topics (state order), receiver roles (topic order), Cloud Run services and functions (state order), and external principals (name order). `// note:` lines go after the other `// note:` lines and before `// not modeled:`, in the state order of the resources they name, with notes for external principals last. Since P54d the calls and the principals that only call come after them. Add `CloudRun` and `CloudFunctions` to the `gcp` import, and declare the region of `location` if it is missing. If there is an external principal, declare `Internet` (same as S3b).

**Note sentences:** they are as in [pg_import.py](../prototype/terraform/pg_import.py).

### S3c drift check

<!-- constrained-by #s3b-drift-check -->

The comparison is the same as S3b. It compares a topic's `senders`, `sendersAll`, `sendersUnread` (P54d), and `deliversTo` (the set of receiver addresses), and compares external principals by `label`. It compares Cloud Run services and functions with the existing comparison (`in`).

This table is checked with [pgsecure.tfstate.json](../prototype/terraform/pgsecure.tfstate.json) and the model of the [S3c example](#s3c-example). The implementation checked the diagnostic counts in this table. The tests are `every_row_of_the_drift_table_gives_one_finding` and `without_resists_compromise_only_a_removed_resource_is_found` in `crates/infracle-cli/tests/terraform_pgsecure.rs`.

| State change | Diagnostic |
|---|---|
| Delete `google_pubsub_topic_iam_member.orders_app` | One `DriftMismatch` (`senders` of `PubsubTopicOrders`) |
| Set `template.service_account` of `google_cloud_run_v2_service.worker` to `shop-pusher` | One `DriftMismatch` (`senders` of `PubsubTopicResults`) |
| Delete `google_pubsub_topic_iam_member.open_all` | One `DriftMismatch` (`sendersAll` of `PubsubTopicOpen`, and since P54d its `sendersUnread`) |
| Delete `google_pubsub_subscription.jobs_worker` | One `DriftMismatch` (`deliversTo` of `PubsubTopicJobs`) |
| Delete `google_pubsub_subscription_iam_member.results_reports` | One `DriftMismatch` (`deliversTo` of `PubsubTopicResults`) |
| Empty the `event_trigger` of `google_cloudfunctions2_function.notifier` | One `DriftMismatch` (`deliversTo` of `PubsubTopicOrders`) |
| Delete `google_cloud_run_v2_service.worker` | One `DriftMissing`. The receivers of `jobs` and the `senders` of `results` are compared without it |
| Remove `resistsCompromise` from the model and make any of the above | No diagnostic except `DriftMissing` for a deleted resource |

### S3c example

[pgsecure.tf](../prototype/terraform/pgsecure.tf) adds eight topics, six subscriptions, two Cloud Run services, two functions, and IAM grants on top of [gsecure.tf](../prototype/terraform/gsecure.tf). [make_pgsecure_state.py](../prototype/terraform/make_pgsecure_state.py) turns a real `plan` taken with a dummy token with the provider (google 7.46.2) into the state after apply and refresh ([pgsecure.tfstate.json](../prototype/terraform/pgsecure.tfstate.json)) and joins it to the `gsecure` state. The `gsecure` state is unchanged. The two app machines run as the `shop-app` service account, and reports runs as `shop-reports`.

- **app → `jobs` → `worker` → `results` → reports:** the app account can publish to `jobs`. A push subscription calls the Cloud Run `worker`, and `worker` can publish to `results` with `roles/pubsub.editor`. The pull subscription of `results` has a `roles/pubsub.subscriber` grant to `shop-reports`. Undeliverable messages of `jobs` go to `jobs-dead`.
- **The grants on `jobs` also include a person (`user:ops@example.com`).**
- **app → `orders` → `notifier`:** `notifier` is a function that reads `orders` through an event trigger. `orders` also has a subscription to BigQuery.
- **`open`:** `allUsers` can publish. A push subscription calls the Cloud Run `intake`, which has no service account specified.
- **`partner-in`:** a service account of another project can publish. The function `partner-sync`, which has no service account specified, reads it through a trigger.
- **`audit`:** `notifier` can publish through a custom role (which includes `pubsub.topics.publish`), and reports through a conditional grant. The pull subscription grants receive to no one.
- **Project grants:** `roles/pubsub.subscriber`, `roles/logging.logWriter` to `worker`; `roles/monitoring.metricWriter` to app; and `roles/editor` to `shop-ci`, which no component uses.
- **`orphan`:** no grant and no subscription.
- **Log sink:** `audit` also has a grant to a Google-managed writer account. It does not count as a sender.

The expected output is [pgsecure.expected.infra](../prototype/terraform/pgsecure.expected.infra). I also took the answers with the prototype for two other states: a Pub/Sub-only state without the `gsecure` resources ([palone.expected.infra](../prototype/terraform/palone.expected.infra); S3c writes the region, `Internet`, and the `gcp` import), and a state joined to the `qsecure` state ([pgq.expected.infra](../prototype/terraform/pgq.expected.infra); S3c notes follow the S3b notes). The generated part is as follows (excerpt).

```text
const InstanceReports: GceInstance = { label: "google_compute_instance.reports", ..., fulfils: [BackendServiceReports, RegionBackendServiceAdmin, PubsubTopicResultsReaders], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, marked: true, terraform: "google_compute_instance.reports" }
const PubsubTopicJobs: Component = { label: "google_pubsub_topic.jobs", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB, PrincipalOpsExample], sendersUnread: true, deliversTo: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, marked: true, terraform: "google_pubsub_topic.jobs" }
const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, marked: true, terraform: "google_pubsub_topic.jobs_dead" }
const PubsubTopicOpen: Component = { label: "google_pubsub_topic.open", type: "topic", scope: "global", sendersAll: true, deliversTo: [PubsubTopicOpenReaders], account: GcpProjectShopSynthetic, shareable: true, marked: true, terraform: "google_pubsub_topic.open" }
const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, marked: true, terraform: "google_pubsub_topic.results" }
const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, marked: true, terraform: "google_cloud_run_v2_service.worker" }
const Cloudfunctions2FunctionNotifier: CloudFunctions = { label: "google_cloudfunctions2_function.notifier", in: AsiaNortheast1, fulfils: [PubsubTopicOrdersReaders, Cloudfunctions2FunctionNotifierCallsReaders], runsAs: [ServiceAccountNotifier], account: GcpProjectShopSynthetic, marked: true, terraform: "google_cloudfunctions2_function.notifier" }
const PrincipalOpsExample: Component = { label: "user:ops@example.com", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityOpsExample], account: GcpDomainExampleCom, marked: true }
```

[pgsecure.intent.infra](../prototype/terraform/pgsecure.intent.infra) has the five checks from `gsecure` (including `BatchA`) and six checks on services, functions, and topics. Below are the answers from passing the expected output through `infracle compromise` (`9530ebf`), compared with the answers of readings I did not choose.

- Do not read pull subscription receivers
- Also read project receive permission as pull receivers
- Read roles not in the table as able to publish too
- Write subscriptions as a channel (`senders: []`) between the topic and the receivers
- Make a person principal only a `// note:`, not an external component

`App` is either `InstanceAppA` or `InstanceAppB`, `Worker` is `CloudRunV2ServiceWorker`, `Ops` is `PrincipalOpsExample`, `Partner` is `PrincipalSyncPartnerProject`, `Notifier` is `Cloudfunctions2FunctionNotifier`, and the others are declaration names without `Instance`. "Same" means the same answer as the S3c column.

| Check | S3c | Do not read pull | Also read project receive | Roles not in table can publish | Subscriptions as a channel | Person as note only |
|---|---|---|---|---|---|---|
| `SqlDatabaseInstanceOrders, 1` | unmet {App}, {Bastion}, {Worker, Reports, Ops} | unmet {App}, {Bastion} | Same | Same | Same | unmet {App}, {Bastion} |
| `InstanceReports, 1` | unmet {App}, {Bastion}, {Worker, Ops} | unmet {App}, {Bastion} | Same | Same | Same | unmet {App}, {Bastion} |
| `BatchA, 1` | unmet {App}, {Bastion, Reports}, {Worker, Reports, Ops} | unmet {App}, {Bastion, Reports} | Same | Same | Same | unmet {App}, {Bastion, Reports} |
| `InstanceMetrics, 0` | met | Same | Same | Same | Same | Same |
| `SqlDatabaseInstanceCache, 0` | unmet {} | Same | Same | Same | Same | Same |
| `CloudRunV2ServiceWorker, 1` | unmet {App}, {Ops} | Same | unmet {App}, {Ops}, {Bastion, Reports} | Same | Same | unmet {App} |
| `CloudRunV2ServiceIntake, 0` | unmet {} | Same | Same | Same | Same | Same |
| `Cloudfunctions2FunctionNotifier, 1` | unmet {App} | Same | Same | unmet {App}, {Worker, Ops} | Same | Same |
| `Cloudfunctions2FunctionPartnerSync, 0` | met {Partner} | Same | Same | met {App}, {Partner}, {Worker, Ops} | Same | Same |
| `PubsubTopicAudit, 1` | not decided | Same | met {Notifier, App}, {App, Reports}, {Bastion, Reports}, {Worker, Reports, Ops} | Same | Same met as the column to the left | Same |
| `PubsubTopicJobsDead, 1` | unmet {App}, {Ops} | Same | Same | Same | Same | unmet {App} |

- **Since P54a** `Cloudfunctions2FunctionPartnerSync, 0` is `not decided`, with the same set: who else calls the function is not in the state ([callers.md](./callers.md#implemented-p54a)). Since P54d `noUnseenCallers` does not settle that alone: `shop-ci`, an Editor as which nothing runs, may call it ([changed verdicts](./callers.md#changed-verdicts-of-p54d)).
- **Taking over the ops person's account reaches the worker** ({Ops}). This is because the grants on `jobs` include a person. With the worker as a foothold, the attacker can publish to `results` and reach reports ({Worker, Ops}). Generation up to S2b writes neither Pub/Sub nor Cloud Run (`// not modeled:`), so neither path was visible.
- **The dead letter topic is reached too, if the attacker can publish to `jobs`.** The only principal allowed to publish to `jobs-dead` is a service agent, but Pub/Sub forwards undeliverable messages.
- **The reader of `open`, which anyone can publish to, is reachable without taking anything over** (`{}`).
- **Taking over one account of another project reaches `partner-sync`** ({Partner}).
- **The readings I did not choose over-widen the answer or drop paths.** Reading project receive permission makes `worker` a receiver of the pull subscriptions of `audit` and `jobs-dead` too. Reading roles not in the table as able to publish makes the check answer that `worker` can publish to every topic, because of the role that lets `worker` write logs. Making subscriptions a channel gives the `audit` topic, which has no receiver, a verdict as a relay. Not reading pull receivers, or making a person only a `// note:`, removes the paths from the ops person to the worker and reports.
- The warnings are `Unguarded` for `External198_51_100_0_24`, `PrincipalOpsExample`, and `PrincipalSyncPartnerProject`, and `OrphanComponent` for `PubsubTopicOrphan`.

**Existing output:** I passed the prototype through the current generation output and all existing states (`shop`, `secure`, `gshop`, `gsecure`, `hybrid`, `edge`, `cfsecure`, `qsecure`). Only `gsecure` and `cfsecure` change: the two `// not modeled:` lines for `google_service_account.app` and `google_service_account.reports` disappear, because S3c reads service accounts as grant principals.

## Stages

1. **S1 (implemented):** the language additions, computation, `infracle compromise`, the `verify` verdicts, and samples. It works on hand-written models. The tests are in `crates/infracle-cli/tests/compromise.rs`. They compare the sample, four variations, and the prototype's `office` model (`python3 prototype/compromise_proto.py office`) with the prototype's output (`crates/infracle-cli/tests/oracle/compromise*.txt`).
2. **S2a (implemented):** AWS generation and the drift check ([S2a: generation from AWS](#s2a-generation-from-aws)). `keepsSource`, `not decided` when the origin reaches nothing, and the `OrphanComponent` exemption for components named in `allows`. The sample is in `samples/terraform-secure/`. The tests for the S1 additions are in `crates/infracle-cli/tests/compromise.rs`, which compare the prototype's four `keepsSource` variations with the prototype's output. The generation and drift tests are in `crates/infracle-cli/tests/terraform_secure.rs`. They check the match with `secure.expected.infra`, the three verdicts of the example, state changes for each case of source rules, `guardedBy`, and listeners, and the diagnostic for each row of the drift table.
3. **S2b (implemented):** GCP generation and the drift check ([S2b: generation from GCP](#s2b-generation-from-gcp)). It adds `passthrough` to the language. Three lines of prototype variations (`variant NLB keepsSource, batch allows the NLB's subnet` and two `variant passthrough`) are added to the prototype's oracle (`crates/infracle-cli/tests/oracle/compromise.txt`). The sample is in `samples/terraform-gcp-secure/`. The `passthrough` tests are in `crates/infracle-cli/tests/compromise.rs`. They compare three variations with the prototype's output, and check that a relay is not itself a source (from `Internet` or from the side) and check chaining. The generation and drift tests are in `crates/infracle-cli/tests/terraform_gsecure.rs`. They check the match with `gsecure.expected.infra`, the five verdicts of the example, state changes for each case the fixture does not cover (rows taken from the output of `gfw_import.py`), the diagnostic for each row of the drift table, and a state combining AWS and GCP. The generation of gshop and edge is compared with the oracle that `scripts/gen-oracle.sh` makes with `gfw_import.py` (`crates/infracle-cli/tests/oracle/terraform/gshop.gfw_import.txt`, `edge.gfw_import.txt`).
4. **S2c (implemented):** Cloudflare generation and the drift check ([S2c: generation from Cloudflare](#s2c-generation-from-cloudflare)). The relay from a zone to its origins, unproxied load balancers, and origin rules that allow Cloudflare's IP ranges. There are no language additions. The sample is in `samples/terraform-cloudflare-secure/`. The tests are in `crates/infracle-cli/tests/terraform_cfsecure.rs`. They check the match with `cfsecure.expected.infra`, the five verdicts of the example, state changes for each case of zone relay and range reading (including a state with no other component attached to the internet), and the diagnostic for each row of the drift table.
5. **S3:** paths through messages ([S3: paths through messages](#s3-paths-through-messages)). Queues and topics are added as relays that are entered by permission and deliver to receivers. S3a is implemented ([points interpreted in S3a](#points-interpreted-in-s3a)). The tests are in `crates/infracle-cli/tests/channels.rs`. They compare the prototype's eight S3 variations with the prototype's output (eight lines are added to `crates/infracle-cli/tests/oracle/compromise.txt`), and check the case where a channel is the target, that relays do not send, and each diagnostic. Unit tests in `crates/infracle-core/src/compromise.rs` check that the closure is monotone. The sample is `samples/compromise/queue.infra`. S3b is implemented ([S3b: generation from AWS](#s3b-generation-from-aws), [points interpreted in S3b](#points-interpreted-in-s3b)). The sample is in `samples/terraform-queue-secure/`, and the tests are in `crates/infracle-cli/tests/terraform_qsecure.rs`. They check the match with `qsecure.expected.infra` and `qalone.expected.infra`, the ten verdicts of the example, state changes for each case of reading IAM (rows taken from the output of `q_import.py`), and the diagnostic for each row of the drift table. S3c is also implemented ([S3c: generation from GCP](#s3c-generation-from-gcp), [points interpreted in S3c](#points-interpreted-in-s3c)). The sample is in `samples/terraform-pubsub-secure/`, and the tests are in `crates/infracle-cli/tests/terraform_pgsecure.rs`. They check the match with `pgsecure.expected.infra`, `palone.expected.infra`, and `pgq.expected.infra` (joined to the S3b state), the eleven verdicts of the example, state changes for each case of reading permissions and subscriptions (rows taken from the output of `pg_import.py`), and the diagnostic for each row of the drift table.
6. **Later stages:** printing the path the attacker takes for each set; credentials and permissions other than channels (IAM roles, service accounts, keys); ports; egress rules; weights for how hard a takeover is.

### Points interpreted in S1

<!-- constrained-by #language-additions -->
<!-- constrained-by #computation -->
<!-- constrained-by #diagnostics -->

Where this document does not decide, I read on the side that says less about safety (the side that counts the target as reachable). Where a point concerns only the shape of the output, I decided on the side that leaves existing output unchanged.

- **How `type` is compared:** it is compared literally with `"vm"`, `"container"`, and `"function"` (case-sensitive). A component with no `type` cannot be taken over unless it writes `compromisable: true`.
- **Output of `not decided`:** the check line is `resistsCompromise(T, n) from N: not decided (the target attaches to no network)`, with the reason in parentheses like other `not decided` results. Nothing was examined, so it prints neither the set-count line nor sets. `verify` gives the same verdict, and the exit code has priority in the order unmet, not decided, met. A role is examined normally if any member has `attaches`.
- **`guardedBy: []`:** an empty list is read the same as no `guardedBy`. Anyone can connect, and the component is subject to `Unguarded`. Reading it as allowing nothing would make a typo look safe.
- **`allowsAll: false`:** writing it together with `allows` is not an error. `InvalidClause` applies only to `allowsAll: true` together with `allows`.
- **When the source is a network origin:** the rule that writes a firewall as a source and the rule that writes a component do not match an origin (a network). What allows an origin is only `allowsAll` and the origin's network or its ancestors.
- **Relay chains:** when a relay has itself as a member of `forwardsTo`, the check does not follow the relay to itself (same as the prototype).
- **When `Internet` is a declaration that is not a network, such as a component:** a check that omits `.from` gives `NoAttackerOrigin`.
- **When `.from` is written twice:** `InvalidClause`.
- **When a component with `forwardsTo` is a path hop:** `InvalidClause` is reported once per hop, at the hop's position in the route table that names the component.
- **`n`:** an integer of 0 or more. `n = 0` asks whether the empty set exists (reachable without taking anything over).
- **Commands that print `Unguarded`:** only `check`, `compromise`, and `verify`, as listed in the diagnostics table. It does not print in `avail`, `cuts`, `impact`, `paths`, or `diagram` (which uses standard error only for diagnostics). It does not print for a model with no `resistsCompromise` (there is no origin).
- **Size limit of `verify`:** `verify` has no `--max-set` and examines up to the default 3 (and a larger `n`). Only for a model that has `resistsCompromise`, `verify` appends `; minimal compromise sets up to size 3, routes and firewalls only, no port, egress rule or credential is read; every element is up` to the end of the `bounds:` line. Output for a model without it does not change.
- **Output order:** `compromise` puts a blank line between checks and prints, for each check, the check line, the set-count line (`minimal compromise sets (size <= L): K`, where `L` is the larger of `--max-set` and `n`), and the sets one per line. If the verdict is `met` and there are no sets, it still prints the count line (`0`). `verify` follows the other verdicts and properties with lines of the same form, with no blank line. Name order is the order of the name strings (Unicode code point order).
- **Position in the example output:** the output example above omitted the diagnostic position (`path:line:col`). Like other diagnostics, it prints the position, so I matched the example to the real output.

### Points interpreted in S2a

<!-- constrained-by #additions-to-the-language-and-s1 -->
<!-- constrained-by #generation -->
<!-- constrained-by #drift-check -->

As in S1, where this document does not decide, I read on the side that counts the target as reachable. Generation order and note sentences match [sg_import.py](../prototype/terraform/sg_import.py).

**Additions to S1**

- **Two reasons for `not decided`:** a check where the target has no `attaches` and the origin reaches nothing prints the target's reason (`the target attaches to no network`). This keeps S1's output unchanged.
- **The origin reaches:** if a path from the origin network reaches any `attaches` of any component, the origin reaches. Firewalls are not looked at. A component that attaches directly to the origin also counts as reached.
- **Chains of `keepsSource`:** the source set a relay carries gains, at each `keepsSource` relay it passes, the one that connected (the origin network, a taken-over component, or the previous relay) and the set that one carried. Passing a relay without `keepsSource` resets it to empty. This is as in the prototype.
- **Components where `keepsSource` may be written:** writing it on a component whose `forwardsTo` is empty (`forwardsTo: []`) or missing is `InvalidClause`, even if the value is `false`. The position is the name of the `keepsSource` field.
- **`OrphanComponent` exemption:** only components named as components in `allows`. Components attached to a network in `allows`, and components guarded by a firewall in `allows`, are not exempted for this reason.

**Generation**

- **Order of `guardedBy`:** group ID order. `allows` is in name order, with a repeated name kept once. `forwardsTo` is in the order found: listeners (state order), then listener rules (state order), with a repeated role kept once.
- **Order of S2a notes:** `guardedBy` notes (instances, then load balancers, then databases, each in state order), group notes (in group state order; within a group, inline `ingress`, then `aws_security_group_rule`, then `aws_vpc_security_group_ingress_rule`, rule by rule; within a rule, CIDR, group reference, prefix list), then listener and listener rule notes. A note with the same sentence is kept once.
- **`aws_lb_listener_rule`:** it reads the forwarding target but stays in `// not modeled:`. This document says three types, the security groups, disappear, and the prototype does the same. A listener whose `load_balancer_arn`, or a rule whose `listener_arn`, is not in the state is not read, with no note.
- **A value that reads as neither a CIDR nor an IP address:** becomes `allowsAll` with the `// note:` `<CIDR> is not a CIDR block; it is counted as allowing every source`. This reads toward reachable.
- **An IP address with no `/`:** read as one host. For IPv4 it appends `/32`, for IPv6 `/128`, to the written string, and from then on it is treated as if the length had been written. `10.0.16.2` and `10.0.16.2/32` are one external source, named `External10_0_16_2_32`.
- **Reading CIDRs:** host bits are dropped (`10.0.11.7/24` becomes `10.0.11.0/24`). The networks matched are the `cidr_block` (IPv4) of VPCs and subnets and networks where T2 wrote `cidr`, and only the same version (IPv4 or IPv6) is compared. A `/32` matches an IPv4 `private_ip`. If two instances have the same address, the later one in the state wins.
- **Names of external sources:** each non-alphanumeric character of the CIDR string becomes `_`, `_` at both ends is dropped, and the result follows `External` (`2001:db8::/32` becomes `External2001_db8___32`). One is created per string written in a rule, so the same range written differently is a different source (an IP address with no length and its `/32` or `/128` count as the same writing). If an external source is created, `Internet` is written even without an internet gateway.
- **A component with a group not in the state:** for RDS Multi-AZ, list the primary and standby.
- **`keepsSource`:** it reads as not preserving the IP only when `preserve_client_ip` is the string `"false"` (case-insensitive) or the boolean `false`. If the attribute is missing, it preserves (the AWS default). An NLB with no target role writes neither `forwardsTo` nor `keepsSource`.
- **The name `Firewall`:** not used for generated declaration names (treated like the names of built-in types).

**Drift check**

- **Values compared:** elements of `allows`, `guardedBy`, and `forwardsTo` are compared by address for a declaration with `terraform`, by `cidr` for a network without it, and by `label` otherwise (external sources, RDS members, hand-written declarations). Generation writes a `label` of the form `aws_db_instance.orders (primary)` for RDS members, so members written in `allows` are compared by this.
- **When `allowsAll` differs:** only the `allowsAll` difference is reported, and `allows` is not compared. If both are `allowsAll`, `allows` is not compared.
- **Components whose `guardedBy` is compared:** only `aws_instance`, `aws_lb`, and `aws_db_instance` (for Multi-AZ, at the role's position, the union of the members), and since P51f the compute of [compute-roles.md](./compute-roles.md#proved-and-assumed). Other components (NAT gateways, GCP and Cloudflare components) are not compared, because the state shows nothing for them. A component from an old fixture with no attribute is compared with empty. `forwardsTo` and `keepsSource` are compared only for `aws_lb`.
- **A model with no `resistsCompromise`:** a `Firewall` with `terraform` is checked only for being in the state (`DriftMissing`). It does not give `DriftKind` either.
- **Messages:** they take the forms `allowsAll: model false, state true`, `allows: model [...], state [...]`, `guardedBy: ...`, `member guardedBy: ...` (at the role's position), `forwardsTo: ...`, and `keepsSource: model true, state false`. The `bounds:` line does not change.

**Sample and tests**

- `samples/terraform-secure/intent.infra` is [secure.intent.infra](../prototype/terraform/secure.intent.infra) with `// expect:` lines added in front, because the test that scans the samples requires them.
- The diagram test required the sample's standard error to be empty. This example prints `OrphanComponent` for `InstanceMetrics` (see "S2a example" above), so I changed it to allow warnings alone.

### Points interpreted in S2b

<!-- constrained-by #additions-to-the-language-and-s1-s2b -->
<!-- constrained-by #s2b-generation -->
<!-- constrained-by #s2b-drift-check -->

As in S2a, where this document does not decide, I read on the side that counts the target as reachable. Generation sentences and order match [gfw_import.py](../prototype/terraform/gfw_import.py). Where this differs from the prototype, I say so.

**Additions to the language and S1**

- **Components where `passthrough` may be written:** as with `keepsSource`, writing it on a component whose `forwardsTo` is empty or missing is `InvalidClause`, even if the value is `false`. The position is the name of the `passthrough` field.
- **Together with `keepsSource`:** only when both are `true` is it `InvalidClause`, at the `passthrough` field. If one is `false`, it is not an error (same as `allowsAll: false` with `allows`).
- **Chains:** the source set gains, at each `keepsSource` or `passthrough` relay it passes, the one that connected and the set that one carried. From a relay behind a `passthrough` relay, the `passthrough` relay itself also counts as "the one that connected", so it enters the set. This is the definition of `K` in this document. Whether the firewall behind allows that relay is decided by how the next relay is read, separately from the fact that the relay is not itself a source.
- **Not a source itself:** taking over a `passthrough` relay does not count a move that connects directly from the relay's position to other components (moves after entering the relay are decided only by the sources it carried). The `Unguarded` check is the same.

**Generation**

- **How references are resolved:** `target`, `url_map`, `backend_service`, and `network` resolve to the resource whose `self_link` or `id` equals the value in one of the referenced types. Failing that, they resolve to the single resource whose trailing `name` equals it. This follows the prototype and differs from how T3 resolves other references.
- **Note for a forwarding target not in the state:** the prototype writes a missing reference as Python `None`, but this writes `(none)` (`backend service (none) is not in the state`, `URL map (none) is not in the state`). It does not occur in the fixture, gshop, or edge.
- **TCP and SSL proxies:** `forwardsTo` is written, but T3's note "`target` is not a proxy" stays as is, to keep T3's output unchanged.
- **Reading CIDRs:** as in S2a. An IP address with no `/` (`10.0.16.2`) is read as one host, `/32` (`/128` for IPv6). This is the same reading as the prototype (Python `ip_network`). The name of an external source is the written string plus the length (`External10_0_16_2_32`). A value that is neither an IP address nor a CIDR becomes `allowsAll` and leaves a note. Generation differs from the prototype only in the note's `(none)` and in the blank line for a state with no notes.
- **Networks matched:** a GCP rule is matched only against GCP subnetworks and networks where `cidr` is written. An AWS group is matched only against AWS VPCs, subnets, and networks where `cidr` is written. A `/32` matches only instances of the same cloud.
- **Order of `guardedBy`:** rules are in name order. For an implied deny alone, it is in network interface order (as in the prototype).
- **An instance with no network interface:** no rule matches and there is no implied deny, so it writes `guardedBy: []` (as in the prototype). S1 reads an empty list the same as no `guardedBy`, which is the side where anyone can connect.
- **A state with no notes:** the prototype leaves one blank line before `// not modeled:` for a state with no `// note:`. This implementation does not.
- **A state combining AWS and GCP:** declarations are ordered as AWS group `Firewall`s (state order), GCP rule `Firewall`s (state order), implied denies (state order of networks), and external sources (one per CIDR string, shared by both clouds, in string order). Notes are the S2a notes followed by the S2b notes. A repeated sentence is kept once overall.

**Drift check**

- **Values compared:** an implied deny is compared by `label` (`google_compute_network.ops (implied deny)`). A `passthrough` difference takes the form `passthrough: model false, state true`. `forwardsTo` and `passthrough` compare forwarding rules (`google_compute_global_forwarding_rule`, `google_compute_forwarding_rule`), and `guardedBy` compares `google_compute_instance`.
- **A rule that does not become a `Firewall`:** the `DriftKind` sentence is ``` `X` is a firewall, but the state's `<address>` makes none: a rule is a firewall when it is an enabled ingress rule that allows ```. This includes rules that have neither allow nor deny. That rule is dropped from both sides before comparing `guardedBy`.

**Sample and tests**

- `samples/terraform-gcp-secure/` has `generated.infra` (the same as `gsecure.expected.infra`) and `intent.infra`, which is [gsecure.intent.infra](../prototype/terraform/gsecure.intent.infra) with `// expect:` lines added in front.
- The test for edge generation used to compare with the T3 prototype's output (`edge.expected.infra`). S2b generation adds `forwardsTo` and notes, so I changed it to compare with an oracle that `gfw_import.py` makes from that output. `edge.expected.infra` is unchanged.
- The cases the fixture does not cover are 52 changes: a network not in the state, a network with no rules, a firewall policy, target pools and target instances, TCP and SSL proxies, references not in the state, route actions, a range with no LB, a CIDR wider than the proxy-only subnet, a `/32` equal to `network_ip`, a CIDR inside a subnet, an unreadable CIDR, a source and target that match a template, instances on two networks, `::/0`, URL map route actions and route rules, two backend services with the same name, load balancer schemes and regions, the three `purpose` values of proxy-only subnets, a CIDR wider than Google's range, and so on. They are compared with the lines that `gfw_import.py` adds to the generation output from before S2b.

## Out of scope

- Whether a vulnerability exists. A component that can be connected to is assumed to be takeoverable.
- The probability of compromise or the time an attack takes.
- Availability after a compromise (attacks that stop a component the attacker took over). Failure scenarios can express these.
- GCP deny rules and priority (S2b decides from allow rules only), and network and hierarchical firewall policies (hierarchical ones attach to organizations and folders and do not appear in a project's state).
- Paths through Identity-Aware Proxy TCP forwarding. IAP relays internet users to internal VMs that have no path. The relay target is decided by IAM, and S1 does not read credentials or permissions, so this path is invisible.
- Cloud SQL authorized networks and Auth Proxy, weighted backend services in URL map route actions, and target pools.
- Cloudflare WAF, rate limiting, Access, and Authenticated Origin Pulls (S2c). All of them depend on the origin verifying a certificate or on the content of the request, and cannot be read from the state. Cloudflare Tunnel is not read either ([cloudflare.md](./cloudflare.md#out-of-scope)).

### Points interpreted in S3a

<!-- constrained-by #s3-language-additions -->
<!-- constrained-by #channel-rules -->
<!-- constrained-by #s3-diagnostics -->

As in S1, where this document does not decide, I read on the side that counts the target as reachable. The output shape did not change. Output for a model with no channels does not change by even one byte (checked with 884 outputs).

- **What is a channel:** a component with at least one member in `deliversTo`. `deliversTo: []` is the same as not writing it in that it does not act as a channel (like `guardedBy: []`). But since it is written, the `InvalidClause` for `senders` and `sendersAll` (no `deliversTo`) is not raised.
- **`sendersAll: false` alone:** read as written, a channel nobody can put into. `UnrestrictedChannel` is not raised. This is the same as `senders: []`. If both `senders` and `sendersAll: false` are written, only `senders` has effect.
- **When `UnrestrictedChannel` is raised:** it appears in `check`, `compromise`, and `verify`, even for a model with no `resistsCompromise`. Unlike `Unguarded`, it is an omission that does not depend on the attacker's origin. It does not appear in `avail`, `cuts`, `impact`, `paths`, or `diagram`. The diagnostic position is the component's declaration, and it comes after `Unguarded` and `Untyped`.
- **The `Unguarded` and `Untyped` scan:** the prototype's `main()` scan works only for models with no channels and does not decide how channels are handled. I decided as follows. A channel is not a target of connections, so it is neither `Unguarded` nor `Untyped`. It is not a foothold either (no connection is made from the position "put into a channel"). A receiver that messages are delivered to was not connected to, so it is neither `Unguarded` nor `Untyped`. But a taken-over receiver is a foothold, so a component with no `guardedBy` that it can connect to gets a warning, like any other foothold. This scan uses the closure for when the attacker may take over anything, so components that can be taken over through a channel also count as footholds.
- **When the target is a channel:** a channel need not have `attaches`, so it does not give `the target attaches to no network`. For a role target, the same holds if any member is a channel.
- **`the origin reaches no component`:** even if the origin reaches no component by any path, if the origin can put into some channel (`sendersAll: true`, or neither `senders` nor `sendersAll` written), the check does not give `not decided` for this reason. A path by message exists. Since P54a this holds only where no function is imported and no senders are unread: in an import an open queue somewhere says nothing of a route that is missing ([callers.md](./callers.md#implemented-p54a)).
- **A channel sending to itself:** a taken-over channel (`compromisable: true`) does not send to itself (same as the prototype).
- **A channel as a path hop:** it does not block. Even if a channel has `attaches` and is a path hop, it is just not a target of connections.
- **`OrphanComponent`:** a component with `deliversTo`, and a component named in `senders`, does not get `OrphanComponent` even if it is not a role member. This is the same treatment as a component named in a firewall's `allows`.
- **When a receiver that is delivered to attaches to no network:** a component that is a member of a role in the `deliversTo` of some channel also does not give `the target attaches to no network` when it is the target ([additions to S3a](#additions-to-s3a)). A component that is not a channel, not such a member, and attaches to no network is `not decided` as before.

### Points interpreted in S3b

<!-- constrained-by #s3b-generation -->
<!-- constrained-by #s3b-drift-check -->
<!-- constrained-by #reading-aws-permissions -->

As in S1, where this document does not decide, I read on the reachable side. Generation sentences and order match [q_import.py](../prototype/terraform/q_import.py). Where this differs from the prototype, I say so.

- **A policy that is not JSON:** the prototype stops. This implementation reads it as having no statements and leaves `// note: <where>: the policy is not JSON; it is not read`. `<where>` is `<role address> (<name>)` for an inline policy, and the resource's address for a customer managed policy or a resource policy.
- **A role not in the state:** the prototype stops. This implementation does not count an instance as a component that assumes a role when its instance profile's `role` is a role not in the state. The same holds when a function's `role` points to a role not in the state.
- **How assuming components are counted:** profiles are looked up by name and roles by `name`. If two have the same name, the later one in the state wins.
- **`Condition`:** an empty `Condition` (`{}`) is also read as having a condition. Keys are lowercased and written in name order in the `// note:`.
- **Wildcards:** only `*` and `?` (`[` stays a literal character). IAM has no character classes. The prototype uses Python `fnmatch`, which reads `[seq]` as a character class. ARNs and action names have no `[`, so the two are the same except for patterns containing `[`.
- **When the ARN is not determined:** if a queue, topic, or function has no `arn`, `import` and `drift` stop with ``<address>: the state has no `arn` ``. If the ARN has no region or account, they stop with ``<address>: the ARN `<ARN>` does not name a region and an account``.
- **How a function's `guardedBy` is compared:** as with instances, a function with no `vpc_config` is also compared as a component with no groups.
- **Another account named by a `sendersAll` channel:** no component is created and no `// note:` is left ([the reason another account becomes an external component](#reading-aws-permissions) in "Reading AWS permissions"). The design table did not decide this case, so I matched the S2c rule for `allowsAll` and Cloudflare's ranges. I fixed the prototype the same way.
- **A channel with no `senders` written:** the drift check reads it as open to anyone (`sendersAll: true`). This is the same as the S3 rules.
- **Roles in `senders`:** the drift check compares the members of the role as components.
- **Number of diagnostics:** one per declaration. If both `senders` and `deliversTo` differ, they are joined into one diagnostic with `; `. When `sendersAll` differs, `senders` is not compared (same as `allowsAll` and `allows`).

### Points interpreted in S3c

<!-- constrained-by #s3c-generation -->
<!-- constrained-by #s3c-drift-check -->
<!-- constrained-by #reading-gcp-permissions -->

As in S3b, where this document does not decide, I read on the reachable side. Generation sentences and order match [pg_import.py](../prototype/terraform/pg_import.py). Where this differs from the prototype, I say so.

- **Order of services and functions:** write all Cloud Run services, then the functions. Same as the prototype.
- **Service agent roles (until P48, which reads the role data instead):** a role whose name ends in `serviceagent`, case-insensitively, is read as able to publish and receive. This is wider than the "`serviceAgent` or `ServiceAgent`" in [Reading GCP permissions](#reading-gcp-permissions) and leans toward reachable. The prototype does the same.
- **When it stops:** a topic with no `name`, and a service or function with no `location`, stop `import`. The prototype stops too.
- **Grants and subscriptions with no `topic`:** a grant is skipped with no `// note:`. A subscription leaves `// note: <address>: the topic  is not in the state`. The prototype stops in both cases. In the provider schema `topic` is required, so this does not appear in a real state.
- **A condition `title` of null:** the `// note:` writes it as empty (`the condition  is not read`). The prototype writes `None`.
- **Child modules:** resources in child modules are also read. The prototype reads only the root module.
