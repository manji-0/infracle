# Network and flow availability

<!-- constrained-by ./language-reference.md#up-conditions -->
<!-- constrained-by ./ts-syntax.md#rules -->
<!-- derived-from ./metrics.md#metrics-and-status -->

This document sets the design for adding network elements to the language: VPCs, subnets, the internet, and dedicated lines. It decides from paths where traffic can reach, and it computes the availability of each flow exactly.

## Questions

The design answers three questions.

- By which path does `App1` reach the payment provider? Which flows have no path?
- What is the availability of that flow (pipe)? Which sets of events cut it?
- How does a flow outage affect service availability, `survives`, `tolerates`, and `meetsRto`?

The current model cannot write a flow. `shop.infra` expresses per-zone egress by making a NAT gateway a member of a role called `EgressA`, and `App1` `requires` that role. This form cannot check which subnet reaches where, and it cannot express the failure of a link such as a dedicated line.

## Policy

- **Routing tables decide reachability.** Reachability is not plain graph reachability. In a graph, a path would exist from `PrivateA` through the VPC into `PublicA` and out through the internet gateway. In reality, the private subnet's routing table sends outbound traffic only to the NAT, so that path does not exist. The dependency that `shop.infra` expressed with a role, that a NAT is needed per zone, also disappears. Routes depend on the source network and the destination, and the design follows that.
- **A flow (`Flow`) is a circuit node.** A flow's availability is written with AND and OR of basic events. The checks that read the circuit (`avail`, `cuts`, `impact`, `survives`, `tolerates`, outage count, and the temporal explorer) handle flows as they are.
- **Keep it monotone.** When there are several candidate routes, a flow is reachable if any candidate reaches (dynamic routing is assumed). A link coming back never makes something unreachable. Minimal cut sets and importance assume the structure function is monotone.
- **If you write nothing, nothing changes.** A model without networks produces output that does not differ by one byte.

## Additions to the language

<!-- constrained-by ./language-reference.md#relation-fields -->

Three built-in types are added. Like `Domain`, each is a root type and can be extended with `interface`.

| Type | What it is | Basic event | Clauses |
|---|---|---|---|
| `Network` | A segment in which packets move according to routing tables: a VPC, a subnet, the internet, an on-premises LAN, a Transit Gateway routing table | Only if at least one availability number (`sla`, `estimate`, `mtbf`, `mttr`) is written | `label`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `description`, `in`, `partOf`, `routes` |
| `Link` | A line that connects two networks: a dedicated line, a VPN tunnel, peering, a Transit Gateway attachment | Yes, unless it is `partOf` a network | `label`, `type`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `description`, `in`, `between`, `entersAt`, `partOf` |
| `Flow` | A connection from endpoint to endpoint. A pipe | No | `label`, `description`, `from`, `to` |

The relation clause `attaches` is added to `Component`, and `Flow` can appear in the `requires` of `Component`, `Role`, and `Service`.

| Clause | Applies to | Value | Meaning |
|---|---|---|---|
| `in` | `Network`, `Link` | List of domains | The domains it sits in. Same as `in` on `Component` |
| `partOf` | `Network` | One network | The parent network. A subnet's parent is the VPC. When the parent stops, the child stops. Networks that share a parent reach each other by the local route |
| `partOf` | `Link` | One network, one of its ends | The link is no basic event and fails exactly when that network fails: a Transit Gateway attachment is part of its gateway ([tgw-route-tables.md](./tgw-route-tables.md#shape)). It takes no numbers |
| `routes` | `Network` | Routing table of the form `{ destination: hop, ... }` | [How routes are chosen](#how-routes-are-chosen) |
| `between` | `Link` | List of exactly two networks | The two ends of the line. It has no direction |
| `entersAt` | `Link` | One network or a list, each part of one end | Where a packet crossing toward that end lands: the route table of a Transit Gateway the attachment is associated with ([forwarding.md](./forwarding.md#n4-a-route-table-chosen-by-the-attachment)), or the attachment's subnet in the VPC. Several entries under one end are alternatives |
| `attaches` | `Component` | List of networks | The component's interfaces. It sends and receives on those networks |
| `from`, `to` | `Flow` | One component or network | The start and end of the flow. Traffic starts at the start, and the return traffic is assumed to take the same path |
| `requires` | `Component`, `Role`, `Service` | List of roles or flows | Flows can also be written. `soft(...)` can wrap them |

A routing table is written as a TypeScript object. A key is a destination network name or `default`. A value is one hop, a list of hops, or `drop`. A hop is a component or a link. `drop` drops the packet ([tgw-route-tables.md](./tgw-route-tables.md#shape), item 6).

```ts
const PrivateA: Network = { label: "private (1a)", in: Az1, partOf: Vpc,
  routes: { default: NatA, OnPrem: [Dx1, Dx2] } }
```

A `Network` may omit availability numbers because a VPC or subnet does not stop by itself. It stops together with its zone and its parent. Requiring `estimate: 100` would tell the reader nothing. A network that does stop by itself, such as the internet or an on-premises LAN, gets numbers.

A `Link` or `Component` without numbers has no probability, as before, and its availability is `not decided`.

### Arguments to checks

The first argument of `survives` and `tolerates` can be a `Flow` as well as a `Service`. "The flow from `App1` to the payment provider survives `LoseAz2`" can be written without creating a service.

```ts
survives(PayA, LoseAz2)
tolerates(LedgerA, 1)
```

`meetsRto` and `meetsRpo` still take only a `Service`, because a flow has no `rto` target and no data.

## How routes are chosen

<!-- constrained-by #additions-to-the-language -->

The path of a flow `from → to` starts at the `from` network. It looks up the routing table of each network in turn until it reaches the destination network.

1. **Start and end networks.** If an endpoint is a network, it is that network. If it is a component, it is any network in its `attaches` that is not marked `uncertain(...)`. The search runs for each pair of start and end networks, and the flow reaches if any pair reaches. This is how a load balancer with nodes in several zones is expressed.
2. **Arrived?** If the current network is the end network, it has arrived.
3. **Collect candidates.** For the current network `N` and the end network `D`, collect these candidates.
   - **Local route:** If some network is an ancestor of (or equal to) both `N` and `D` (following `partOf`), take the deepest one, `P`. It is a candidate. The path goes through `P` and reaches `D` directly. Subnets in the same VPC reach each other this way.
   - **Explicit route:** If a key in the `routes` of `N` is an ancestor of (or equal to) `D`, it is a candidate. The key `default` matches any destination.
4. **Pick the deepest key.** Among candidates, pick the one whose key network is deepest in the `partOf` tree. `default` has depth 0. This is the same idea as longest-prefix-match routing. If there are no candidates, this path does not reach. If the chosen route is `drop`, the path does not reach either: the packet is dropped here and does not fall to a broader key or to `default`. `Unreachable` then says `it is dropped at N`.
5. **Follow the hops.** Move to the next network for each hop of the chosen route that is not marked [`uncertain(...)`](#routes-that-may-be-missing).
   - If the hop is a component, move to all of its `attaches` except the network we came from and those marked `uncertain(...)`.
   - If the hop is a link, move to its opposite end. An end of the link must be `N` or an ancestor of `N`. A dedicated line attached to a VPC can be used from that VPC's subnets. When both ends are `N` or its ancestors (a link from a subnet to its own VPC), the packet is at the end nearest `N` and moves to the other one, whichever end `between` lists first. If the link has `entersAt` entries part of the end reached, the packet lands in each of them instead, as alternatives. A Transit Gateway attachment lands in its route table on the gateway's side and in its subnet on the VPC's side.
   - A packet that crossed a link with `type: "peering"` is delivered in the network it arrived in or by its local route, and takes no other hop: a peering is not transitive and has no edge to edge routing ([forwarding.md](./forwarding.md#n7-a-peering-does-not-forward)). The Terraform import writes peerings this way.
   - A packet that crossed a link with `type: "vpn"` or `type: "directconnect"` is not sent through a hop with `type: "nat"` until it has crossed some other hop. A local route keeps that state. A role hop moves it only through its members that are not NATs, so a role of NATs only is cut. When the role has a NAT member, a path through it also needs `k` of those other members up, `k` the role's quorum, and is written once per set, `Egress[ProxyB]` in `paths`; with fewer than `k` of them the role is cut too ([P43](./edge-to-edge.md#a-role-of-a-nat-and-other-members-p43)). Where a hop is cut, the network is a dead end, which `Unreachable` names. A transit gateway, as a component or as an attachment link, is such another hop ([edge-to-edge.md](./edge-to-edge.md#rule)).
   - For a local route, move to `D`.
6. **Never return to a network already passed.** A path is a path that visits each network at most once (a simple path).

When there are several hops, the flow reaches if any one path reaches. This is the monotonicity in [Policy](#policy). Partial outages, in which equal-cost multipath (ECMP) leaves some paths cut midway, are not expressed.

### Attachments that may be missing

<!-- derived-from ./terraform.md#routes-that-the-state-does-not-settle -->

`attaches: [SubnetA, uncertain(Internet)]` says that the component is on `SubnetA`, and that nobody knows whether it is on `Internet` (P62). Neither answer is safe for every check, so each check takes the one that goes against what it would claim.

| Who reads it | Reading |
|---|---|
| A [flow](#how-routes-are-chosen), at its ends and at its hops, and so `verify`, `survives` and the other availability checks | The component is not on `Internet` |
| [`resistsCompromise`, `cannot`](./compromise.md#approach), `compromise` | It is on `Internet` |
| [`can`](./language-reference.md#permission-sets) | Not known. A verdict that depends on it is `not decided`, and names it |
| `diagram --view network` | It is drawn inside the networks that it is on, with a dotted line to `Internet` |

- `import terraform` writes the mark on `Internet`, and on the networks of a part whose subnets the state does not hold ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)).
- **To settle it,** write the list without the mark: `override Web { attaches: [SubnetA, Internet] }`, or `[SubnetA]`.
- A flow whose only path takes such an attachment is `Unreachable`, and the message says that there is one. A flow endpoint or a hop with nothing but marked networks is `NotAttached`.
- The members of a [role hop](./transitions.md#e3-a-role-as-a-hop) have to agree in the marks as well.

### Routes that may be missing

<!-- derived-from ./terraform.md#routes-that-the-state-does-not-settle -->

`routes: { default: [NatA, uncertain(NatB)] }` says that the table sends through `NatA`, and that nobody knows whether it sends through `NatB` (P68). The mark means what it means [in `attaches`](#attachments-that-may-be-missing).

| Who reads it | Reading |
|---|---|
| A [flow](#how-routes-are-chosen), and so `verify`, `survives` and the other availability checks | The hop carries nothing. It is no second way beside `NatA` either |
| [`resistsCompromise`, `cannot`](./compromise.md#approach), `compromise` | The hop carries the packet, and a hop with `type: "nat"` shows its own address |
| [`can`](./language-reference.md#permission-sets) | Not known. A login over a table with such a hop for its destination is `not decided` |
| `diagram --view network` | The label of the edge ends with `(uncertain)` |

- **An entry with nothing but marked hops may be missing as a whole.** The packet would then fall to the next broader key, or to the local route. An attacker may use both, also on one way, which errs toward `unmet`. A flow uses neither, and is `Unreachable`.
- **To settle it,** write the table without the marks: `override SubnetA { routes: { default: NatA } }`, or `routes: {}`.
- A mark takes one hop: a component, a link or a role. `drop` takes none.

### When a path is up

A single path is up when all of the following are up.

- Every network the path passes through, including the start and end networks. A network is up when its own basic event (if any), its `in` domains, and its `partOf` parents are all up.
- The common ancestor `P` used by a local route.
- Every hop on the path. A component hop is up under the existing rule for components: itself, its `in` domains, and the roles and flows it hard-depends on. A link is up when itself and its `in` domains are up. A link with `partOf` is up when that network is up.

The endpoint components themselves are not included. A flow expresses the availability of the pipe, and each node expresses the availability of its endpoint. What requires a flow requires its ends too ([What requires a flow](#what-requires-a-flow)). So if `App1` writes `requires: [PayA]`, the availability of `App1` is its own availability AND that of the pipe AND that of `PayGw`.

A flow is up when any path is up (OR over all paths). Multiplying per-path availabilities would be wrong when paths share a zone or a link. This is the same error found with shared zones (a claimed 99.99978% against a correct 99.94990%). The flow is expressed with circuit AND and `AtLeast { k: 1 }`, and the BDD computes it exactly.

### What requires a flow

<!-- constrained-by #when-a-path-is-up -->

A way to a stopped server is of no use. Until P55 a service that required only the flow to a load balancer was `met` with the load balancer down. So whatever writes a flow in `requires` (a component, a role, a service or a permission set) also requires what stands at its ends, `to` and `from`. The start counts since P56: a service that required only the flow from a server to a database was `met` with the server down.

| An end of the flow | What is required besides |
|---|---|
| A component that fulfils no role | The component |
| A component that fulfils roles | Each of those roles, not the component |
| A component of a role that is one shard of a `mode: "shards"` role | The `mode: "shards"` role |
| A network | Nothing. It is on every path |
| A component with `scope: "external"` at the start | Nothing. It is a user of what the flow leads to, as a browser or a sender of metrics is, and that a user is down is no outage of the service |

- **Held as the flow is.** `soft(F)` is soft on its ends, and a grace or `start(F)` applies to it too.
- **Why the role and not the member.** The way to a database is written to its primary, as `to` names no role. A standby takes over when the primary stops, so to count the primary alone gave a wrong `unmet` in three of the experiment models.
- **An end that needs the dependant is left out,** since the two would form a cycle. All ends are added first, and those on a cycle are taken out, so the order of the declarations does not matter. It is silent where the dependant is an end of the flow or a role that an end fulfils: a server that requires the way from itself, as most do, or a load balancer that requires the way to itself. Elsewhere the warning `FlowEndNotCounted` says that only the flow is counted.
- **A flow asked about by itself is still the pipe:** `survives(F, S)`, its cut sets and its availability leave both ends out.
- **An end without a figure** leaves the availability `not decided`, as any part without one. Give the payment provider an `estimate`.
- **The dependency is in the model once** (`crates/infracle-core/src/flow_ends.rs`), so every check reads it: availability, cut sets, recovery time, data loss, the temporal properties and `can(...).during(S)`. The diagram has no line for it, since it draws the end with the flow. `drift` does not report it as a `requires` that the state lacks.

**Limits.**

- **A flow to one member of a redundant role** does not say that this member is needed. With it down and the role up, the dependant is up.
- **An external start that the service lives on**, as a partner that has to send its data, is read as a user, so the service is up with it down. Write a role with the partner in it in `requires`.

**What was checked.** [`prototype/flows/ends.py`](../prototype/flows/ends.py) computes the rule again in another language, on random models. The author of the code wrote it, from the rule and after the code, so it finds slips and not a wrong reading that both share. It draws models with cycles, soft flows, and ends in no role, one or two. On 20,000 models (seed 500000) its verdicts of `survives` and `meetsRto` and its warnings are the binary's; the ends decide a verdict in 9,829 of them. It sees each of its seven wrong readings (`--mutant`). The permission questions draw such flows too ([`during.py`](../prototype/permissions/language/during.py)): 32,930 checks on 400 models, no difference. Of 27 mistakes planted in the code of P55 and 4 in that of P56, the tests see every one.

### Example

```ts
const Internet: Network = { label: "インターネット", estimate: 99.99,
  routes: { PublicA: Igw, PublicB: Igw } }
const Vpc: Network = { label: "shop VPC", in: Tokyo }
const PublicA: Network = { label: "public (1a)", in: Az1, partOf: Vpc, routes: { default: Igw } }
const PrivateA: Network = { label: "private (1a)", in: Az1, partOf: Vpc,
  routes: { default: NatA, OnPrem: [Dx1, Dx2] } }
const Igw: Component = { label: "internet gateway", type: "igw", estimate: 99.999, in: Tokyo,
  attaches: [Vpc, Internet] }
const NatA: Component = { label: "NAT (1a)", type: "nat", mtbf: 4000h, mttr: 30m, in: Az1,
  attaches: [PublicA] }
const PayA: Flow = { label: "app (1a) → 決済", from: App1, to: PayGw }
```

- `PayA` has exactly one path: `PrivateA → NatA → PublicA → Igw → Internet`. For the destination `Internet`, `PrivateA` has no local route and no explicit route, so `default`, which is `NatA`, is chosen. No path enters `PublicA` through the VPC local route and leaves through `Igw`, because a local route is a candidate only when the destination is in the same VPC.
- The flow from `Internet` to `App1` has no path, because the routing table of `Internet` lists only public subnets as destinations. This matches reality: the internet cannot reach a private subnet.
- `Igw` attaches to both `Vpc` and `Internet`. From `Internet` to `PublicA`, the path enters `Vpc` at `Igw` and reaches `PublicA` by the local route.

### Diagnostics

| Diagnostic | Severity | Condition |
|---|---|---|
| `Unreachable` | error | A flow has no path. The message lists the networks where routing ran out and the destinations, in name order |
| `NotAttached` | error | An endpoint of a flow, or a component used as a hop, has no `attaches`, or none without `uncertain(...)` |
| `LinkNotAttached` | error | A link used as a hop is attached neither to the current network nor to any of its ancestors. The position is that name in the routing table |
| `RoleHopUnattached` | error | A role used as a hop has a member on other networks than the rest, or members on no network. The position is that name in the routing table. A role hop is read in [transitions.md](./transitions.md#e3-a-role-as-a-hop) |
| `InvalidClause` | error | A routing table key is the network itself or one of its ancestors (a local route cannot be overridden). `between` does not have exactly two names. `entersAt` is not part of exactly one end. The same name appears twice |
| `PartOfCycle` | error | `partOf` forms a cycle |
| `PathLimit` | error | One flow has more than 1024 paths. The message gives a lower bound on the count |
| `WrongKind` | error | A `routes` key is not a network, a hop is neither a component nor a link, and so on |

A component used as a route hop and a component that is a flow endpoint do not become `OrphanComponent` even if they are not role members, because they are in use.

If a component `requires` a flow and a hop of that flow `requires` that component, it is a dependency-cycle error, as before.

## Effect on each check

<!-- constrained-by ./rto.md#computing-the-recovery-time -->
<!-- constrained-by ./rpo.md#computing-the-loss -->

| Check | Treatment |
|---|---|
| `avail` | Flow outages enter the service availability. After the services, it prints the availability of each flow (end to end) and of each link (alone) |
| `cuts` | After the services, it prints the minimal cut sets of each flow |
| `impact` | Basic events of links and networks also appear in the importance table. It reads the circuit, so no new rule is needed |
| `paths` (new command) | Prints one line per path for each flow. It does not depend on the basis |
| `survives`, `tolerates` | A flow can be the first argument. `fails` and `destroys` in a scenario can name networks and links |
| Outage count (`maxOutages`) | It reads the circuit, so link failures count toward the outage count |
| `meetsRto` | A flow's `T` is the minimum over paths of the path's `T` (the maximum of `T` over the path's elements). A network's `T` is the maximum of itself (`maxRepair` if failed), its `in` domains, and its parent. A link's `T` is the maximum of itself and its `in` domains |
| `meetsRpo` | A flow holds no data. The hard dependencies followed to decide `NoDataRole` do not enter its paths, but they do reach [its end](#what-requires-a-flow) |
| `sla` basis | A link or network with `sla` folds into one event, like a component. Its `in` domains leave the structure function and count as hidden events of `VacuousUnderSla`. The `partOf` parent does not leave (same as `requires`) |
| Temporal explorer | Basic events of links and networks can also fail and be repaired. A flow is a circuit gate, so property evaluation reads it as is. A link failure does not imply a partition (`Isolate`). Partitions stay events per failover member, as before |

A flow's availability is built into the circuit once, and every check reads the same gate. Only `recovery`, which walks the model directly, walks the flow's paths itself. It shares the list of paths found when the circuit was built.

### Output example

The flow and link part of `avail` takes this form.

```text
flows
  UserIn   利用者 → ALB            99.98441%
  PayA     app (1a) → 決済         99.92631%
  LedgerA  app (1a) → 台帳 (社内)  99.91549%
links
  Dx1      専用線 1 (TY2)          99.87456%
```

The value of link `Dx1` alone is its own availability AND that of site `TY2`: 399675/400177.

`paths` takes this form.

```text
PayA  app (1a) → 決済
  PrivateA -> NatA -> PublicA -> Igw -> Internet
LedgerA  app (1a) → 台帳 (社内)
  PrivateA -> Dx1 -> OnPrem
  PrivateA -> Dx2 -> OnPrem
```

The output of the implementation (N1) is this form plus two points. Neither changes the example values. The actual output is in [cli-reference.md](./cli-reference.md#flows-and-links).

- `paths` starts with the same `bounds:` line and blank line as the other commands, and flows are in declaration order. A segment reached by a local route is written `local(P)`, as in `Internet -> Igw -> Vpc -> local(Vpc) -> PublicA`. A role hop that needs some of its members after an edge link names them in brackets, as in `Egress[ProxyB]` ([cli-reference.md](./cli-reference.md#paths)).
- The `avail` table aligns the name and label columns to the longest value across `flows` and `links` together. Width counts display width (kanji and kana take 2 columns), so the columns in the example stay aligned even when a `Dx2` row or a `PayB` row is added. After the service sections, `cuts` adds one section per flow, such as `flow PayA "app (1a) → 決済"`.

## Values for checking against the example

[The prototype](../prototype/network_proto.py) computes the same rules in two independent ways. One enumerates paths and takes the OR. The other simulates forwarding for each state of the events. The two availabilities match as rational numbers in every event state (2^13 states).

The numbers are: `Tokyo` (mtbf 43800h, mttr 2h), `Az1` and `Az2` (8760h, 4h), dedicated-line sites `TY2` and `OS1` (17520h, 6h), `Internet` (99.99%), `Igw` (99.999%), `NatA` and `NatB` (4000h, 30m), `Dx1` and `Dx2` (4380h, 4h).

| Flow | Setup | Availability (estimate basis) | Rational | Minimal cut sets |
|---|---|---|---|---|
| `UserIn` (Internet → Lb) | Lb is in `PublicA` and `PublicB` | 99.98441% | 597266748572787/597359854437500 | {Igw}, {Internet}, {Tokyo}, {Az1, Az2} |
| `PayA` (App1 → PayGw) | | 99.92631% | 484401255939/484758476125 | {Az1}, {Igw}, {Internet}, {NatA}, {Tokyo} |
| `LedgerA` (App1 → Ledger) | Both dedicated lines at `TY2`, attached to `PrivateA` | 99.91549% | 2628523438059375/2630746577271659 | {Az1}, {TY2}, {Tokyo}, {Dx1, Dx2} |
| `LedgerA` | Split between `TY2` and `OS1`, attached to `Vpc` | 99.94964% | 7680540693806325000/7684410752210515939 | {Az1}, {Tokyo}, {Dx1, Dx2}, {Dx1, OS1}, {Dx2, TY2}, {OS1, TY2} |
| `LedgerB` (App2 → Ledger) | Dedicated lines attached only to `PrivateA` | no path | | `Unreachable` |
| `UserToApp1` (Internet → App1) | | no path | | `Unreachable` |

- Combining the availabilities of the two paths of `LedgerA` as independent counts site `TY2` and `Az1` twice, and gives a value 8.420e-04 higher than the correct one.
- Splitting the dedicated lines across two sites removes the single-event cut set of site `TY2` and replaces it with pairs. Showing this difference is the job of per-flow availability and minimal cut sets.
- `NatB` is not in `PayA`, because outbound traffic from `App1` goes only to the NAT in zone 1a. The dependency that `shop.infra` expressed with the role `EgressA` comes out of the routing table.

The implementation has tests that reproduce the values in this table as rational numbers. Samples are in `samples/network/`, with the verdict on the first line as `// expect:`.

## Stages

1. **N1 Language and circuit.** The three types, `attaches`, flows in `requires`, flows in `survives` and `tolerates`, route selection, diagnostics, `avail`, `cuts`, `paths`, `meetsRto`, the `sla` basis, and the temporal explorer. Tests and samples reproduce the values in the table above. For existing samples that write no networks, the outputs of `check`, `avail`, `cuts`, `impact`, and `verify` on both bases are checked to be byte-identical to the output before the work.
2. **N2 Built-in types.** Add link and network types to `aws` and `gcp`, such as Transit Gateway, Direct Connect, Site-to-Site VPN, Cloud Interconnect, and Cloud VPN, each with the basis of its SLA. They follow the policy in [presets.md](./presets.md). Implemented. The types included, the redundant-configuration SLAs that were not included, and the open decisions are in [presets.md](./presets.md#network-presets). Cloud Interconnect is not a type, because a single circuit has no SLA and the SLA attaches to the whole configuration.
3. **N3 Rewrite an existing sample.** Add a version of `shop.infra` that replaces `EgressA` and `EgressB` with routing tables and flows. The old form can still be written. Implemented. The new version is `samples/metrics/shop-routed.infra`, and `shop.infra` has not changed by one character. Servers attach to the zone's private subnet, and the default route points to that zone's NAT gateway. Servers `requires` the flows `PayA` and `PayB` to the payment provider. `paths` prints a single path for `PayA`, `PrivateA -> NatA -> PublicA -> Igw -> Internet`, so the "per-zone egress" that the role used to state comes out of the routing table. The internet gateway `Igw` and the internet `Internet`, which the role version did not state, are added as basic events, and each is a single-event cut set. The 10 verdicts are the same as for `shop.infra`. The test is `crates/infracle-cli/tests/network.rs`. Besides the paths of `paths`, it checks two more things. The minimal cut sets equal those of `shop.infra` plus `{Igw}` and `{Internet}`. The availability equals the `shop.infra` value times the availabilities of the two events, as rational numbers. The entry point (load balancer) was not rewritten. Later, in [P19](./roadmap.md#p19-architecture-view), the role dependencies were rewritten in request-path order (`Ingress` depends on `AppTier`, and `AppTier` depends on `Database` and `Payment`). All hard dependencies are required, so numbers and verdicts do not change. Only the path shown in the `meetsRto` explanation gets longer.

### Points interpreted in N1

<!-- derived-from #how-routes-are-chosen -->
<!-- derived-from #diagnostics -->

In implementing N1, these points were not decided by this document or were ambiguous. They were decided as follows. Each stays consistent with the document and leans to the conservative side.

- **The first model in the prototype cannot be written as stated.** The prototype also gives `PrivateB` the route `OnPrem: [Dx1, Dx2]`, but the two dedicated lines attach only to `PrivateA`. In this language, the hops `Dx1` and `Dx2` in the routing table of `PrivateB` are `LinkNotAttached`, and the path search does not run. The prototype treats an unattached link as a dead end, so it counts `LedgerB` as "no path". The sample `samples/network/shop-network.infra` removes that route from `PrivateB` and does not write `LedgerB`. The case where `LedgerB` is `Unreachable` (the table row) is tested with a version where `PrivateB` has no route to the dedicated lines.
- **The path search has a step limit.** Besides more than 1024 paths, more than 2^20 search steps is also `PathLimit`. This covers models whose routing tables branch and try countless paths that reach nowhere. The search does not enter a network that cannot reach the destination.
- **When a named key matches, `default` is not a candidate.** A routing table picks one entry by longest match. For traffic to `Out` with `{ default: Gw, Out: Wan }`, only `Wan` is on the path, and `Gw` is not. To add a path, write `Out: [Wan, Gw]`.
- **When both endpoints are in the same network, there is one path.** If the start and end networks are the same, the path is that one network, with no hops.
- **Writing a network without numbers in `fails` or `destroys` warns and stops nothing.** That network has no basic event, so the scenario stops nothing. The warning `VacuousScenario` points at the position of the network's name. To stop it, write the domain it sits in.
- **`routes` can be written only in declarations.** It cannot appear in an `interface` default or constraint. Writing it there is `InvalidClause`, for the same reason relation clauses cannot be defaults.
- **A `Link` without numbers is also a basic event.** Without numbers its availability is `not decided`. A link is assumed to fail, so it cannot be omitted as a `Network` can.
- **A routing table or flow with an unresolved name does not produce `Unreachable`.** If there is even one name without a target, a `between` error, or a `partOf` cycle, the path search does not run. This keeps one mistake from also producing a "no path" diagnostic.
- **`NotAttached` is reported once per component, at the first place it is used.** For a hop, that is the name in the routing table. For an endpoint, it is the position of the flow's declaration.
- **`PartOfCycle` is reported once, from the first network in declaration order, in the form `A -> B -> A`.** The cycle is cut and the other checks continue. The path search does not run.
- **`InvalidClause` also covers these: the same key twice in a routing table, the same hop twice in the same route, a network named `default`, and a `partOf` with two or more networks.** They extend "the same name appears twice" in the diagnostics table.
- **`.over("level")` fails only domains of that level.** Links and networks have no level, so `tolerates(..., n).over("zone")` and the property `.over("zone")` do not fail them. The partition `.over("partition")` is also unchanged.
- **A flow can be an argument of `up`, `down`, and `recovers`.** The kinds of state read by the temporal explorer's conditions and property forms now include networks, links, and flows. A flow is a circuit gate, so it is read directly from the state.
- **The `impact` blast radius table has service columns only.** Rows for events also list links and networks that have numbers, but there are no per-flow columns. Use the per-flow sections of `cuts` and `survives` to see the effect on a flow.
- **When a flow's availability is `not decided`, the exit code is 2.** This is the same as for a service, even if no service uses the flow.
- **Paths are ordered by the pair of start and end networks, then by hop order in the routing table.** The count and set of paths do not depend on the order. The order matters for the `paths` display and for choosing among paths with the same time in the `meetsRto` path display.

## Out of scope

- Ports, security groups, network ACLs, and firewall rules. Reachability is decided by routes alone.
- CIDR and prefix length. Routing table keys are network names, and the longest match is decided by depth in the `partOf` tree.
- Bandwidth, latency, throughput, and capacity.
- Asymmetric return paths. The return is assumed to take the same path.
- Route priority (BGP attributes, static route preference) and partial ECMP outages. A flow reaches if any path reaches.
- DNS resolution. Name resolution is expressed with a role (`Resolve`), as before.
- Partitions derived from link failures. The temporal explorer's partition stays the `Isolate` per failover member.
- Writing a role as an endpoint (`to: Database`). Which member of a role to reach changes with the failover state, so the role's state would have to be split for each user. Write a member component as the endpoint.
