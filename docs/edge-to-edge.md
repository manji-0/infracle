# A VPN or Direct Connect leaving through a NAT gateway (P42)

<!-- derived-from ./forwarding.md#left-open-a-vpn-or-direct-connect-leaving-through-a-nat-gateway -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->
<!-- constrained-by ./compromise.md#connection-conditions -->

Status: implemented (P42). The user took the recommended answer to every Decision (2026-12-17).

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
- An oracle written before the implementation and independent of it: `prototype/forwarding/walks.py BASELINE TEST [count] [seed]`. It generates random small models: on premises reaches a subnet over a link of each type (`vpn`, `directconnect`, `peering`, `attachment`, none), directly, through a transit gateway network or through a transit gateway component, and the subnet leaves through a NAT, a firewall then a NAT, a role of NATs, a role of a NAT and a proxy, or the internet gateway. Each flow is in a file of its own. The expected paths are the baseline binary's (before P42) less those where a NAT hop comes right after an edge link. The rule only prunes, so that filter is exact. On 1,000 models (seed 7), 3,377 of 4,000 flows have a path, and 67 lose all of them. Like the cases of `network/cases`, it does not check N4 or G1: P35's acceptance named a brute-force check of them that was never built.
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
- **A role of a NAT and another member.** After an edge link the path still names the role, and `avail` and `cuts` read the role's up condition. With the NAT member up and the other down, the role reads as up though no member carries the packet. This is optimistic and left open: a path would need to name the members that carry it.
- **Checks.** `walks.py` reports `flow diffs 0` on 1,000 models (seed 7: 3,377 flows with a path before, 67 left with none) and on 300 models each for seeds 1 to 5. The all-model comparison of `paths`, `cuts`, `avail`, `verify` and `compromise` over `samples/` and `prototype/`, file by file and directory by directory, changed nothing: no model there has a typed edge link followed by a NAT. `p41-checks/run.sh` prints the same as before.
