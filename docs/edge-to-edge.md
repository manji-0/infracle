# A VPN or Direct Connect leaving through a NAT gateway (P42)

<!-- derived-from ./forwarding.md#left-open-a-vpn-or-direct-connect-leaving-through-a-nat-gateway -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->
<!-- constrained-by ./compromise.md#connection-conditions -->

Status: implemented (P42). The user took the recommended answer to every Decision (2026-12-17). The role of a NAT and other members that P42 left open is implemented in [P43](#a-role-of-a-nat-and-other-members-p43).

## The problem

Repro `prototype/audit/2026-12-09/network/cases/10-edge-to-edge.infra` sends office traffic over Direct Connect into a private subnet, and out through the subnet's NAT gateway to a SaaS. Today `paths` finds `OnPrem -> Dx -> PrivateA -> NatA -> PublicA -> Igw -> Internet`, and `cuts` reports five cut sets of size 1. AWS does not forward this traffic, so the flow is really `Unreachable`. The error is optimistic for `avail`, `paths` and `cuts`. It is also optimistic for `compromise`, because a foothold on premises seems to reach the internet through the NAT.

P35 left this open because no page it read settled it ([forwarding.md](./forwarding.md#left-open-a-vpn-or-direct-connect-leaving-through-a-nat-gateway)). The NAT gateway basics page now settles it:

- "You can't route traffic to a NAT gateway from Site-to-Site VPN or Direct Connect using a virtual private gateway."
- "You can route traffic to a NAT gateway from Site-to-Site VPN or Direct Connect if you use a transit gateway ... instead of a virtual private gateway."
- "You can't route traffic to a NAT gateway through a VPC peering connection." N7 already covers this case: a packet that came over a peering takes no other hop.

Source: [nat-gateway-basics](https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-basics.html) (read 2026-12-17).

## Rule

A packet that comes over a link with `type: "vpn"` or `type: "directconnect"` is not sent through a hop of `type: "nat"` until it has crossed some other hop first.

- **The state:** the walk keeps one more flag, "came over an edge link". Crossing a link of either type sets the flag. Crossing any other hop clears it ([Decision 1](#decisions)). A local route is not a hop, so it keeps the flag.
- **While the flag is set:** a route whose hop is a NAT does not move the packet. The network becomes a dead end for that path, as with a peering (N7). A role hop drops only its NAT members, so a role with other members still moves the packet through them.
- **Why the flag tells the two gateways apart:** in the model, a connection on a virtual private gateway is a link whose end is a VPC network. This is what the Terraform import writes, and it is the only form it writes, because a VPN on a transit gateway is left as a `// note:`. A connection on a transit gateway written as a network (P41) is a link to the gateway's network. Reaching the VPC from there means crossing an attachment link, which clears the flag. A transit gateway written as a component is a hop too, so it also clears the flag.

In the repro, the flow becomes `Unreachable` with `PrivateA` as the dead end, and `compromise` no longer reaches `Saas` from `Pc`.

## Decisions

**Decision 1: which hops clear the flag.** Recommended: any hop other than an edge link. A transit gateway attachment clears it, as the page says. An appliance in the VPC, such as a firewall instance with source/destination checks off or a proxy, sends the packet on from its own interface. No page read says whether a NAT gateway then accepts it, so this reading keeps such paths found. The alternative is that only a link with `partOf` a transit gateway, or a component of `type: "tgw"`, clears the flag. That reading cuts paths through appliances on the strength of no page.

**Decision 2: Google Cloud.** The same type words are used by `gcp.HaVpn`, `gcp.ClassicVpn` (`type: "vpn"`) and `gcp.CloudNat` (`type: "nat"`), so a rule written on types applies to them too. Google's pages could not be read in this session (docs.cloud.google.com is blocked). A search found only that Public NAT does not use routes whose next hop is a VPN tunnel, and that Hybrid NAT translates traffic from a VPC to on-premises. Neither says whether traffic that arrives from on-premises may leave through Public NAT. Recommended: apply the rule to both clouds. Public NAT translates the source ranges of the subnets it is configured for, and an on-premises address is in none of them. That argument is by analogy, so the memo marks it as such, and it can be dropped once a page is read. The alternative limits the rule to AWS. That needs the declaration's preset type names (today kept only on `terraform` references) to reach the walker, or a new field.

**Decision 3: the internet gateway.** Recommended: not in P42. A packet from on premises whose next hop is the internet gateway directly (no NAT) is also very likely dropped, since the internet gateway translates only addresses that have a public IP in the VPC. No page read says so, so the path stays found, and the case stays open in the roadmap.

**Decision 4: VPN connections on a transit gateway in the Terraform import.** Recommended: not in P42. They remain a `// note:`. The rule does not depend on them, because every connection the import writes is on a virtual private gateway.

## What else reads it

- `paths`, `cuts`, `avail` and the flow figures read the rule through `find_paths`. `Walker::aim`'s precomputed moves (`next`) must leave out a NAT move made right after an edge link, as they leave out the peering case (`peered_ends`).
- `compromise` reads it through `reaching`, which searches pairs of a network and how the packet arrived. The flag joins the peering flag there.
- The source a firewall sees (G1) is unchanged: a path that is not taken has no source.

## Acceptance

- Repro `10` becomes `Unreachable`. Three new cases stay found: the same office traffic through a transit gateway written as a network (`OnPrem -> Vpn -> TgwNet -> Attach -> PrivateA -> NatA -> ...`), the same through a component transit gateway, and (with Decision 1 as recommended) through a firewall instance before the NAT. Traffic from the VPC to on premises over the same links (`shop-network*`) is unchanged.
- An oracle written before the implementation and independent of it: `prototype/forwarding/walks.py BASELINE TEST [count] [seed]`. It generates random small models: on premises reaches a subnet over a link of each type (`vpn`, `directconnect`, `peering`, `attachment`, none), directly, through a transit gateway network or through a transit gateway component, and the subnet leaves through a NAT, a firewall then a NAT, a role of NATs, a role of a NAT and a proxy, or the internet gateway. Each flow is in a file of its own. The expected paths are the baseline binary's (before P42) less those where a NAT hop comes right after an edge link. The rule only prunes, so that filter is exact. On 1,000 models (seed 7), 3,377 of 4,000 flows have a path, and 67 lose all of them. It checks only this rule; [`oracle.py`](./forwarding.md#acceptance) checks N4, N7, G1 and this rule together.
- Mutations that must fail it: the flag never set; the flag not cleared by a hop; the flag cleared by a local route; `compromise` ignoring the flag.
- The all-model comparison of `paths`, `cuts`, `avail` and `compromise`, with each change explained. A grep finds three sample models with an edge link and a NAT (`samples/network/shop-network*.infra`). Their paths through the links go toward on premises, so no change is expected there.

## Implemented

<!-- derived-from #rule -->

`network.rs` follows the [Rule](#rule). The walk's state is a network and whether the packet came over an edge link. The language tests are in `tests/network.rs` and `tests/compromise.rs`. Where the design left a point open, or the implementation reads it differently, it is listed here.

- **Exact, not an over-approximation.** `Walker::aim` works out the moves from both states of every network. `reaches` and the dead ends are kept per state. `find_paths` prunes with them as before, and they are exact: a packet that came over an edge link and reaches only a NAT is not walked past it.
- **`compromise` reads `arrivals`.** There is no function `reaching`. `arrivals` walks backwards over the states from the target and returns those that came over no link: a foothold sends packets of its own.
- **The dead end.** A network where a NAT hop is cut is a dead end, even when another hop of the same route moves the packet on. Only a flow with no path names it.
- **The repro writes no type.** `10-edge-to-edge.infra` writes `Dx` with no `type`, so the rule does not apply to the file as it is, and its path is still found. The tests add `type: "directconnect"` to it, and then the flow is `Unreachable` at `PrivateA`. The file and the `.out` files of `network/cases` are audit records, which no script under `network/` writes, and they stay as they are.
- **A local route ends the path.** A local route goes straight to the destination, so no hop follows one. That it keeps the flag cannot be observed: a mutant that clears the flag there passes every test and the oracle. The test that comes closest delivers by a local route after the line (`OnPrem -> Dx -> PrivateA -> local(Vpc) -> PublicA`).
- **A role of a NAT and another member.** After an edge link the path still named the role, and `avail` and `cuts` read the role's up condition. With the NAT member up and the other down, the role read as up though no member carries the packet. P43 closes this: such a path also names the members that carry it ([A role of a NAT and other members](#a-role-of-a-nat-and-other-members-p43)).
- **Checks.** `walks.py` reports `flow diffs 0` on 1,000 models (seed 7: 3,377 flows with a path before, 67 left with none) and on 300 models each for seeds 1 to 5. The all-model comparison of `paths`, `cuts`, `avail`, `verify` and `compromise` over `samples/` and `prototype/`, file by file and directory by directory, changed nothing: no model there has a typed edge link followed by a NAT. `p41-checks/run.sh` prints the same as before.

## A role of a NAT and other members (P43)

<!-- derived-from #implemented -->

### The problem

A route can name a role as its hop. After an edge link, P42 drops the role's NAT members from the walk, so a role with a NAT and, say, a proxy still moves the packet through the proxy. But the path names only the role, and `avail`, `cuts`, `impact` and `meetsRto` read the role's own up condition: `needs` of all its members. With the NAT up and the proxy down, the role is up, and the flow reads as up though no member carries the packet. The error is optimistic.

No model under `samples/` or `prototype/` has such a role on a route: every role with a NAT member is reached through the NAT itself, never named as a hop (a scan of route values against roles that a NAT fulfils found none). The fix changes no figure today. It closes a hole that a hand-written model, or the generator in `walks.py` (`mixed-role`), can reach.

### Rule

After an edge link, a role hop is carried by its members that are not NATs, its *carriers*. A path through such a hop needs the role up and, in addition, `k` of the carriers up, where `k` is what the role's quorum asks (`needs`, or `needs + 1` for a role that blocks writes without a standby). The path is written once for each set of `k` carriers, and the set is part of the path. Without an edge link before it, or when the role has no NAT member, a role hop reads as today.

- **Why the role stays.** The role's own condition keeps what only the role knows: its `requires`, its SLA contract and its switchover term. The carriers add only what the edge link takes away.
- **Why one path per set.** A path is a conjunction. "The role and `k` of the carriers" is a union of conjunctions, one per set, which every reader of `Path::elements` already reads as the union of paths. No new gate is needed.
- **Fewer carriers than `k`.** No set exists, so the hop does not move the packet: a dead end, as for a role of NATs only today.

### Decisions

The user took every recommended Decision (2026-12-20).

**Decision 1: how a path names the carriers.** Recommended: a path holds the carriers it needs for each role step, and `Path::elements` adds them as components. `paths` writes them after the role, `Egress[ProxyB]`. A role step that needs no carriers is written as today, so no output changes for any model. The alternatives: (a) a new circuit node, the role with some members held down, which reads the role exactly but repeats the role's gate (quorum units, failover, contract, shards) for each variant; (b) the path names the carrier components instead of the role, which drops the role's `requires`, contract and switchover term, and so is optimistic in its own way.

**Decision 2: `needs` above 1.** Recommended: `k` carriers, as the [Rule](#rule-1) says. For a role without `replicas`, one member per unit and `k` its quorum, the role and `k` carriers reads exactly "k carriers up", since a carrier's node holds its `requires` and placement. The alternative is one carrier whatever `needs` says: it reads reachability, as `compromise` does, but is optimistic for a role that needs several members to carry the load.

**Decision 3: roles that switch.** A failover role whose primary is the NAT carries edge traffic only after the proxy has taken over. "The role and the proxy up" reads it as carried while the NAT still serves. Recommended: read it as the Rule says, and record this as optimistic and left open: the role's gate would have to say which member serves. The alternative is a `check` warning on a switching role with a NAT and another member on a route after an edge link. No model has one, so a warning would only describe a model nobody wrote.

**Decision 4: roles with `replicas`, `mode: "shards"` or `quorum`.** These are data roles and not hops in any model. Recommended: not in P43; they read as today, and the memo says so. The alternative applies the Rule with the quorum's units in place of members, a carrier unit being one with no NAT member.

### What else reads it

- `compromise` is unchanged: it asks whether a packet can get through, and one carrier lets it through whatever `needs` says. It already drops NAT members after an edge link (`carriers` in `network.rs`).
- `find_paths` must keep the dead end of the Rule (fewer carriers than `k`) and expand the sets. `Walker::aim`'s moves and dead ends are per state (network, came over an edge link), so the count of carriers joins the test that today asks whether any carrier is left.
- `check`'s dependency check and the recovery time read `Path::elements`, so they follow without change.

### Acceptance

- An oracle written before the implementation and independent of it: `prototype/forwarding/carriers.py BINARY [count] [seed]`. Each model sends traffic from on premises over a link (`vpn`, `directconnect` or untyped) to a subnet whose default route names a role of one to four members, each a NAT or a proxy, in a zone or the region, with `needs` from 1 to 3; a member or the role may require another component. It computes the flow's minimal cut sets up to size 3 by brute force over every set of events and compares them with `infracle cuts`; a flow with fewer carriers than `needs` must be `Unreachable`. With `P43_NO_RULE=1` it expects the reading from before P43, and agrees with that binary on 300 models each for seeds 1 to 3. With the rule, today's binary differs on 352 of 1,000 models (seed 7); in 205 of them the rule changes the cut sets, the rest are flows with too few carriers.
- The all-model comparison of `paths`, `cuts`, `avail`, `verify` and `compromise` changes nothing.

### Implemented

<!-- derived-from #rule-1 -->

`network.rs` follows the [Rule](#rule-1), `model.rs` holds the carriers on the path, and `render.rs` writes them. The language tests are in `tests/network.rs` and `tests/compromise.rs`. Where the design left a point open, or the implementation reads it differently, it is listed here.

- **The path holds the carriers.** `Path` has a list of carriers per step, empty except on a role step that needs some. `Path::elements` adds them as components after the hops. The circuit, the recovery time, the dependency check and `tests/cross_check.rs` read only `elements`, so they follow without change. The only other readers of a path's steps are `paths` and the architecture diagram, which draws the role and drops repeated arrows.
- **The written form.** `paths` writes the set in brackets after the role, members in declaration order and separated by `, `: `Egress[ProxyB, ProxyC]`. The flow has one path line per set, the sets in the order of the members (`[B, C]`, `[B, D]`, `[C, D]`). A step with no carriers is written as before, so no output of any model changed.
- **Paths only.** `Walker` knows whether it finds paths or answers `compromise`. For paths, `Walker::aim`'s moves and dead ends cut a role hop with fewer carriers than `k`, so `reaches` and the dead ends stay exact. For `compromise` (`arrivals`) only P42's test applies: any carrier lets the packet through.
- **`k`** is `Model::quorum(r).k`: `needs`, or `needs + 1` for a role with `withoutStandby: "block"`.
- **Roles left as they were (Decision 4).** A role with `replicas`, `mode: "shards"` or `quorum: "majority"` (which `quorum` on any other role makes an `InvalidClause`) reads as before. `mode: "consensus"` is not in the design's list and is not left out: its `k` is `needs`, which `check` makes a majority, so the Rule reads it as written. No model's `paths` output changed, so none has one on a route after an edge link with a NAT member.
- **Switching roles (Decision 3).** A failover role follows the Rule: with the NAT as its primary, the path reads the role and the proxy up, so the flow reads as carried while the NAT still serves. This is optimistic and left open: the role's gate would have to say which member serves.
- **The path limit** counts each set: 12 carriers taken 6 at a time give 924 paths, 13 give 1,716 and a `PathLimit` error. The sets are made one at a time, and the walk stops at the limit.
- **Checks.** `carriers.py` reports `diffs 0` on 1,000 models (seed 7: the rule changes the cut sets in 205, and 326 flows have too few carriers) and on 300 models each for seeds 1 to 5. `walks.py` strips the bracket when it reads `paths` (its `mixed-role` shape needs 1 and has one proxy, so its paths are the same but for the bracket, and its expectation is unchanged): `flow diffs 0` on 1,000 models (seed 7: 3,377 flows with a path and 67 left with none, as in P42) and on 300 each for seeds 1 to 5, against a baseline built from before P42 (and also 0 against the binary from before P43). `oracle.py` (no roles) reports `diffs 0` with its defaults (200 models), on 1,000 models (seed 7) and on 300 each for seeds 1 and 3. On seed 2 it reports one `compromise` diff (model 119, from `OnPrem`), which the binary from before P43 reports too; it is not P43's and is left open. With a service on a component that requires the needs-1 flow, the proxy down now takes the service down in `survives`, `impact` and `meetsRto`, which read the carrier through `elements`; the NAT down still does not. The all-model comparison of `paths`, `cuts`, `avail`, `verify` and `compromise` over the 1,047 files and 427 directories under `samples/` and `prototype/` (7,370 runs) changed nothing. Mutants that fail a test or the oracle: `k` = 1 (three tests, `carriers.py` 212 diffs); `k` = `needs` instead of the quorum (the `withoutStandby: "block"` test); carriers left out of `elements` (two tests, 205 diffs); the dead end applied to `compromise` (the compromise test); the rule applied without an edge link (one test, 256 diffs); a role of copies expanded (one test).
