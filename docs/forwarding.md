# What a hop does to a packet: source rewriting, ingress route tables, peering (P35, G1, N4, N7)

<!-- derived-from ./audit-2026-12.md#g-compromise-semantics-p32 -->
<!-- derived-from ./audit-2026-12.md#pessimistic-or-loud-findings-p34 -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->
<!-- constrained-by ./compromise.md#connection-conditions -->

Status: implemented (P35). The user took the recommended answer to every **Decision** (2026-12-15). Over every model, only the G1 repro, its control and `samples/terraform-cloudflare-secure` change (G1); N4 and N7 change no existing model.

## The problem

Today a hop only moves a packet: a component carries it to its other networks, a link to its other end, and the next network's `routes` decide again. Three things a real hop does are lost.

| ID | What cannot be written | Repro | Direction of the error |
|---|---|---|---|
| G1 | A NAT on the path replaces the source address, so an allowlist on the far side sees the NAT, not the sender | `network/cases/01-snat-allowlist.infra`: the vault allows only the NAT's address; `compromise` says `met` with no set, although taking over `App` reaches the vault | Optimistic |
| N4 | A Transit Gateway looks a packet up in the route table of the attachment it came in on, so a spoke-to-spoke packet can be sent through an inspection VPC and back | `network/cases/07a-hairpin-strict.infra`: `Unreachable`, because the TGW would be visited twice with one table. The workaround `07d` writes each attachment twice, which makes it two independent failures | Loud, or wrong figures with the workaround |
| N7 | A packet that came over a VPC peering is only delivered inside the peer VPC: it is never sent on through another peering, a NAT, an internet gateway or a VPN | `network/cases/13b-peering-subnet-level.infra`: `SubA -> P1 -> SubB -> P2 -> SubC` is found | Optimistic |

The three share one cause: the walk's state is the network a packet is in, and nothing about how it got there. Each fix below adds the least such state that it needs.

## G1: a NAT rewrites the source

### Rule

On a path, the source a firewall at the end sees is the last hop with `type: "nat"` before it, or the sender when the path has none. [Connection condition 2](./compromise.md#connection-conditions) reads that source instead of the foothold: `X` has no `guardedBy`, or one of them allows the source seen on some path from the foothold to `X`. The usual forms still apply to the seen source: the NAT itself, a firewall in its `guardedBy`, or a network it attaches to.

- In the repro, `App`'s only path to the vault is `PrivateA -> NatA -> PublicA -> Igw -> Internet`, so the vault sees `NatA` and allows it: `{App}` becomes a compromise set of size 1, and the verdict `unmet`.
- It cuts both ways: a firewall that allows `App` no longer admits `App`'s traffic that goes out through a NAT. That is also what the network does.
- Relays (`forwardsTo`) already open a new connection under their own name ([compromise.md](./compromise.md#component-roles)), so a load balancer or proxy written as a relay needs nothing new.
- Availability is not affected: whether a packet arrives does not depend on its source address.

**Decision 3: which hops rewrite.** Recommended: `type: "nat"`, which `aws.NatGateway`, `gcp.CloudNat` and the Terraform import already write. Compromise already reads `type` (which types can be taken over). The other option adds a field, `rewritesSource: true`, for a transparent proxy written as a route hop; no model or audit case has one.

### What changes in the code

`compromise` today asks [`reaching`](../crates/infracle-core/src/network.rs) only for the set of networks that can reach a target. It must now learn, per start network, which sources can be seen at the target: a forward search over pairs (network, last NAT so far), at most networks × (NATs + 1) states.

### Existing models

One model names a NAT in an allowlist: the repro. The other direction (a firewall that allows a component whose path to it crosses a NAT) is measured by running `compromise` over every model before and after.

## N7: a peering does not forward

### Why `13a` and `13b` differ today

In `13a` the peering links join the two VPC networks. A packet that crosses `P1` lands in `VpcB`, which has no `routes`, so only the local route remains: `AtoC` is `Unreachable`, which is right. In `13b` the links join the subnets, so the packet lands in `SubB` and `SubB`'s table sends it over `P2`. The language cannot tell a peering from a dedicated line, so it forwards. The Terraform import writes a peering between the two VPCs ([terraform.md](./terraform.md#t2-hybrid-connections-and-vpc-to-vpc)), the `13a` form, so only hand-written models hit this.

### What the vendors document

- AWS: peering is not transitive, and there is no edge to edge routing: a peer cannot use this VPC's internet gateway, NAT device, VPN or Direct Connect ([vpc-peering-basics](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html)).
- Google Cloud: "VPC Network Peering does not provide transitive routing", and static routes to the default internet gateway can be neither exported nor imported ([vpc-peering](https://cloud.google.com/vpc/docs/vpc-peering)). Exported custom routes can let a peer use a VPN tunnel or Interconnect. Cloud NAT serves the subnets in its own configuration; that it does not serve a peer is inferred, not stated ([nat overview](https://cloud.google.com/nat/docs/overview)).

### Rule

A packet that crossed a link with `type: "peering"` is delivered in the network it arrived in, or by its local route; it takes no other hop. The walk carries one flag, "came over a peering".

- `13b`, with `type: "peering"` on its links, becomes `Unreachable`, like `13a`.
- Not expressible: Google Cloud's exported custom routes to a VPN or Interconnect. A model that needs it writes the link without `type: "peering"` and gets today's reading.

**Decision 4: how a peering is marked.** Recommended: `type: "peering"`, which the import already writes and which needs no new field. The other option is a field `transitive: false` on any link.

### Existing models

One model has `type: "peering"` links (`samples/terraform-hybrid/`). None of its paths takes a hop after a peering, so nothing changes.

## N4: a route table chosen by the attachment

### What the vendors document

AWS: an attachment is associated with exactly one route table, and "when a packet comes from one attachment, it is routed to another attachment using the route that matches the destination IP address" ([tgw-route-tables](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-route-tables.html), [how-transit-gateways-work](https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html)). That the lookup uses the table of the attachment the packet came in on is **inferred**: no page read states it in one sentence. The documented centralized-egress and inspection setups only work that way.

### Language

Each TGW route table is a `Network` that is `partOf` the TGW network. A link gets an optional `entersAt`: a packet that crosses the link toward the end that is the table's parent lands in that table, not in the parent.

```ts
const Tgw: Network = { label: "transit gateway", in: R, sla: 99.99 }
const RtSpokes: Network = { label: "spokes table", in: R, partOf: Tgw, routes: { default: AttI } }
const RtInsp: Network = { label: "inspection table", in: R, partOf: Tgw, routes: { SpokeA: AttA, SpokeB: AttB } }
const AttA: Link = { label: "att a", between: [SpokeA, Tgw], entersAt: RtSpokes }
const AttB: Link = { label: "att b", between: [SpokeB, Tgw], entersAt: RtSpokes }
const AttI: Link = { label: "att insp", between: [InspVpc, Tgw], entersAt: RtInsp }
```

- The path of `07a` becomes `SpokeA -> AttA -> RtSpokes -> AttI -> InspVpc -> Fw -> InspOut -> AttI -> RtInsp -> AttB -> SpokeB`. Every network is visited once, so paths stay simple. `AttI` appears twice, as one failure.
- A table names any attachment in its `routes`: the attachment's end is the TGW, an ancestor of the table, which the rule from audit N6 already reads.
- The TGW's `sla` applies to both tables through `partOf`, since a network is up only when its parents are.
- Two tables never reach each other by the local route, because no endpoint is inside the TGW network.
- `entersAt` must name a network that is `partOf` exactly one end of the link (`InvalidClause` otherwise).
- No new walk state is needed: `entersAt` only changes where a link lands.

**Decision 5: N4's form, and its basis.** Recommended: `entersAt` as above, on the inferred AWS rule, with the inference written in the reference. The other forms are a table per ingress on one network (needs a nested object literal, which the grammar forbids), or the `07d` workaround (an attachment written twice is two failures).

**Decision 6: the Terraform import of TGW route tables.** Recommended: not in P35. Today the import models a TGW only when the default route table is proven, and leaves a `// note:` otherwise ([terraform.md](./terraform.md#t2-hybrid-connections-and-vpc-to-vpc)). Generating `entersAt` from `aws_ec2_transit_gateway_route_table_association` is a follow-up stage once the language form is settled.

P41 did that follow-up: the import now writes a TGW with route tables of its own in this form, with attachments `partOf` the gateway, `entersAt` lists and the route value `drop` ([tgw-route-tables.md](./tgw-route-tables.md#implemented)).

## Left open: a VPN or Direct Connect leaving through a NAT gateway

Repro `10-edge-to-edge.infra` sends on-premises traffic over Direct Connect and out through the VPC's NAT gateway to the internet. The NAT gateway page says a NAT gateway can route traffic *to* transit gateways and virtual private gateways, and that "connections must always be initiated from within the VPC containing the NAT gateway" ([vpc-nat-gateway](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html)). No page read says whether traffic that *arrives* over a virtual private gateway may leave through it. Centralized egress through a transit gateway attachment is documented ([how-transit-gateways-work](https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html)). As for C10, this is not settled by analogy: P35 leaves it as it is (the path is found) and the roadmap keeps it open.

P42 settles it: the NAT gateway basics page says a NAT gateway takes no traffic from a VPN or Direct Connect on a virtual private gateway, and does through a transit gateway. A packet that came over a link with `type: "vpn"` or `"directconnect"` is not sent through a NAT until it has crossed some other hop ([edge-to-edge.md](./edge-to-edge.md)).

## What else reads it

- `paths`, `cuts`, `avail` and the flow figures read N4 and N7 through `find_paths`.
- `compromise` reads N4, N7 and G1 through `reaching`, which today returns the set from a precomputation that ignores how a packet arrived. With N7 it must search pairs (network, came over a peering); the precomputation stays only as an over-approximation used to prune.
- The language server's completion and hover learn `entersAt`.

## Acceptance

- The repros: `01-snat-allowlist` unmet with `{App}`; `01-control` (the vault allows the app's private subnet) goes from unmet to met, since what arrives shows the NAT's address; `07a` rewritten with `entersAt` finds the one path through the firewall, and its cut sets are `07d`'s with one event per attachment; `13b` with `type: "peering"` is `Unreachable`; `13a` and `10` unchanged.
- A brute-force check on random small networks: enumerate every walk under the three rules directly, and compare the paths and the reach sets with the implementation.
  - Built after P42 (2026-12-19), not with P35: `prototype/forwarding/oracle.py BINARY [count] [seed]`. It shares no code with the implementation. It generates random models with an `Internet`, an on-premises network, two VPCs with subnets, and sometimes a transit gateway with route tables and `entersAt` attachments; links are `vpn`, `directconnect`, peerings or untyped; NATs, internet gateways, an appliance and compute sit on random networks; every network gets random entries, `drop` included. It enumerates every simple path of eight flows per model by [the route rules](./network.md#how-routes-are-chosen) and compares them with `infracle paths`. It computes the minimal compromise sets of a guarded target up to size 2, from `Internet` and from the on-premises network, by [the connection conditions](./compromise.md#connection-conditions), and compares them with `infracle compromise`.
  - On 1,000 models (seed 7): 8,000 flows, 3,667 with a path, 2,000 compromise checks, 0 differences. It also counts the answers that change when it switches one rule off in itself: N4 117, N7 20, P42 7, G1 77.
  - Mutations of `network.rs`, each caught on 300 models (seed 7) with exactly as many differences as switching the rule off in the oracle: the seen source left as the sender (G1, 18), `entersAt` ignored (N4, 42), the peering flag never set (N7, 8), the edge flag never set (P42, 2).
- Mutations that must fail it: the peering flag dropped; the seen source left as the sender; `entersAt` ignored.
- The all-model comparison of `paths`, `cuts`, `avail` and `compromise`, with each change explained.
