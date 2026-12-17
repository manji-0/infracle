# Which member serves after a switchover (P35, H2)

<!-- derived-from ./audit-2026-12.md#h-switchover-accounting-p32 -->
<!-- constrained-by ./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role -->

Status: implemented (P35) for roles with one serving member. The user took the recommended answer to both **Decisions** (2026-12-15). Roles with several serving members and spares: implemented (P39), see [Roles that need several members](#roles-that-need-several-members-p39); the user took the recommended answer to its four Decisions (2026-12-17). The exact Markov chain in [`prototype/failback/ctmc.py`](../prototype/failback/ctmc.py) checks the first-order figures on random roles of two to four members needing one to three, some in a zone that can also stop the service, with and without failback (192 cases, within 0.9%; up to five members, within 1.2%).

## The problem

The switchover term counts the transitions where an event stops the member marked `primary` while the service stays up once a standby serves ([formal.md](./formal.md#availability-and-slo-verdict)). It assumes the declared primary is always the one serving. That holds only if the role fails back: the primary takes over again as soon as it is repaired. Even then, the failback is a second switchover, which the term never charges.

Without failback, the member that took over keeps serving. The next switchover happens when *it* fails. The audit's simulation (`prototype/audit/2026-12-09/avail/sim_primary.py`, two members, mttr 1h) shows the count is wrong both ways:

| Members | Real, no failback | Real, failback | Counted today |
|---|---|---|---|
| Solid primary (mtbf 10,000h), flaky standby (100h) | 1.77 /y | 1.82 /y | 0.91 /y |
| Flaky primary (100h), solid standby (10,000h) | 1.72 /y | 171.82 /y | 85.91 /y |
| Both 1,000h | 8.68 /y | 17.15 /y | 8.58 /y |

Today's count is optimistic by up to 2x when the standby is flakier, and pessimistic by about 50x when the primary is.

## What the vendors document

| Service | Fails back on its own? | Basis |
|---|---|---|
| Cloud SQL HA | No | Documented: the standby "continues to be the primary instance, even after the original instance comes back online"; failback is a manual step ([high-availability](https://cloud.google.com/sql/docs/mysql/high-availability)) |
| Aurora | Not described | The cluster endpoint "always represents the current primary instance"; no failback is mentioned ([Concepts.AuroraHighAvailability](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Concepts.AuroraHighAvailability.html)) |
| RDS Multi-AZ instance | Not described | The failover page describes the DNS switch to the standby and nothing after the old primary returns ([Concepts.MultiAZ.Failover](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.Failover.html)) |
| keepalived (VRRP) | Unknown | No official page with the preemption default could be read |

So no vendor default is assumed below. Only Cloud SQL is documented, and it does not fail back.

## Language

A new field on a role that has `switchover`:

```ts
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, failback: 30s }
```

- `failback: <duration>`: when the declared primary is repaired while a standby serves, the role switches back, and the service is down for that duration. `failback: 0s` is a graceful failback that costs nothing, which is exactly today's reading.
- No `failback`: the role does not fail back. The member that took over keeps serving.

## Readings

Let `f_i` be the frequency of switchover transitions if member `i` were the one serving: today's term computed with `i` as the primary (the same events, the same P1 rule that a branch which rides it out costs nothing).

- **With `failback`:** the declared primary serves, as today. Each switchover is followed by a failback, so the term is `f_P × switchover + b_P × failback` in first order. `b_P` counts every move off the primary, not only the ones that cost a switchover: when a zone outage stops the primary and the service together, the move costs nothing, but the primary comes back with the zone to a service that is up, and taking over again stops it. The outage count adds `b_P` failbacks a year when `failback` is above 0.
- **Without `failback`:** the serving member moves. The time on each member is the long-run share of a chain over the members whose steps are every event that moves the role, costed or not. An event moves the role from `i` when it stops `i` and leaves another member up, to one of the members it leaves up (with everything else up), with equal chance. The term is `Σ_i π_i f_i × switchover`.
  - With independent members this is `π_i ∝ 1 / f_i`, so the rate is `n / Σ_i (1 / f_i)`. For two members it is `2 f_P f_Q / (f_P + f_Q)`, which matches the simulation (1.75, 1.73 and 8.76 a year for the three rows above).
  - A move that costs nothing still moves the role. In `samples/checkout/checkout.infra` the zone of the primary is a single point of failure: its outages stop the service, and the role is on the standby when the zone is back. A weight of `1 / f_i` missed that, and the exact chain was 45% away on some roles.
  - After a stop of every member, the member that served last serves again. With failback, the primary does. Both readings follow from counting a move only when another member is up after the event.
  - With three members or more, the next serving member is any of the ones the event leaves up, with equal chance. Priorities (Aurora failover tiers) are not read; the doc of the field says so.
  - When the chain can end in several closed classes (a member that never fails, say), each class gets the chance of reaching it from the declared primary.
- The `switchover share` of `impact` splits the same way: event `e`'s share is `Σ_i π_i share_i(e)`, so the shares still sum to the term.
- [`prototype/failback/ctmc.py`](../prototype/failback/ctmc.py) solves the exact chain over which events are up and who serves, for roles of two and three members, some in a zone that can also stop the service, and compares the count with `infracle avail`: 96 cases within the first-order tolerance.

What stays on the declared primary: the structure (who is needed is unchanged), H1's degraded reading, `meetsRpo` (which copy is newest) and the split-brain explorer. These read one primary and do not depend on who served last in first order. `meetsRto` is unchanged.

**Decision 1: the default.** Recommended: no `failback` means the role does not fail back. It is the only documented behavior (Cloud SQL), and it is the reading where symmetric members give the same figure as today. The other option keeps today's reading as the default (`failback: 0s` implied) and adds a way to say "no failback"; that leaves today's 2x optimism in every model that does not write the field.

**Decision 2: which roles.** Recommended: the roles with one serving member (`mode: "failover"`, and an E1 role with `needs: 1` and one `primary`). A k-of-n role with spares (E1/E2) keeps the declared serving set: which spares serve after several takeovers is a walk over subsets, and no model or audit case needs it yet. It moves to P36 with F2 and F3. (P36 left it out again; [P39](#roles-that-need-several-members-p39) designs it.)

## Existing models

A prototype computed `f_P` and `f_Q` with the real CLI, by running `avail` on each model and on a copy with `primary` moved to the other member (`p35/h2impact.py` in the session's scratch, two-member single-role models only):

- 77 models have a failover role with `switchover`. 47 could be measured (18 import other files, 5 have several failover roles, 5 have more than two members, 2 do not run `avail`).
- Under Decision 1's recommended default, 38 of the 47 move by under 5%: their members are symmetric, so `n / Σ 1/f_i = f`. Two samples move a little: `checkout/checkout.infra` and `failover/failover-checkout.infra`, 99.88280% to 99.88271%, verdict unchanged.
- The 9 that move more are audit repros made for this (`avail/p/prim_a`, `prim_b`, `neg`, `recovery/c1`, `c1s`, `i1h`, `real/dr_site`, `avail/p/fo2`). Two SLO verdicts change, both from unmet to met: `prim_b.infra` (flaky primary), which is the audit's point, and `neg.infra` (P2's clamping repro, whose primary fails every few hours: its term goes from 589% to 1.18%).

The implementation reruns this over every model with the real code, including the ones the prototype skipped.

The first implementation weighed each member by `1 / f_i`, its costed switchovers only, and paired each failback with a costed switchover. With members in a zone that can also stop the service, the exact chain was up to 45% away. Counting every move changed, against that first implementation, over all 1,046 models:

- `samples/checkout/checkout.infra` and its two copies in `failover/` and `variants/` 99.88272% to 99.88271%, `recovery/i1h.infra` and `real/k8s_slots.infra` by under 0.1% of their term: a zone that stops the service also moves the role.
- `real/capacity.infra` from `met` to `not decided`: the standby requires `Cap2`, which has no `mtbf`, and a role without failback can end up on the standby. The first implementation fell back to the primary's count without saying so. A role with failback reads only the moves off the primary, so a standby without `mtbf` leaves it decided.
- `avail/p/mask.infra` and three `probe-rpo-*` models list more events without `mtbf` in their `not decided`. In `impact`, every event that moves such a role has a `not decided` share, where the first implementation printed 0 for some.

## What else reads it

- `formal.md` defines the term; its section gets the two readings.
- `cross_check.rs` and the prototype oracle compare the term; the oracle gets the `n / Σ 1/f_i` reading.
- The Lean model reads the structure only, so it does not change.

## Acceptance

- [`prototype/failback/ctmc.py`](../prototype/failback/ctmc.py), the exact chain over which events are up and who serves, for roles of two and three members, some in a zone that can also stop the service, with and without failback: every case agrees with `infracle avail` within the first-order tolerance. It replaced the simulation planned here, since an exact chain has no noise.
- Mutations that must fail it or the random-model brute force in `crates/infracle-core/tests/outage.rs`: the declared primary's `f_P` used without failback; the failback duration dropped; weights by costed switchovers only; the next member drawn from all others rather than the ones the event leaves up; a move counted with no other member up.
- `crates/infracle-cli/tests/failback.rs` pins what neither check reaches: a failback another branch rides out costs nothing, the member that served last serves again after a stop of every member (a redraw fails it), and a standby without `mtbf` leaves only a role that fails back decided.
- The all-model comparison: only the models listed above, plus any the prototype skipped, with each change explained.

## Roles that need several members (P39)

<!-- derived-from ./ordered-failures.md -->

A k-of-n role with spares (`needs: 3`, three members marked `primary`, one spare: [transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role), E2) is read today as if its declared primaries always serve, and `failback` on it is `InvalidClause`. That is the reading P35 removed for one serving member.

### How far today's count is off

`prototype/failback/ctmc.py` now builds the exact chain for any `needs`: the state is which events are up and which members hold the role's slots. On 48 random roles (3 members needing 2, 4 needing 2, 4 needing 3, some in a shared zone), against today's binary:

| Reading | Today against the exact chain |
|---|---|
| No failback (the spare keeps the slot) | From 0.5x to 7x: 11.6/y counted where the chain gives 24.2/y, 90.5/y where it gives 12.8/y |
| Failback | About 0.5x: every switchover is followed by a failback, and `failback` cannot be written |

`samples/transitions/k8s.infra` (3 pods on 4 nodes, all alike) is the one existing model with such a role. Its members are symmetric, so the chain without failback gives today's count: 36.36/y both.

### Readings

The role has `needs` slots. Its state is the set of members holding them, one of `C(n, needs)` sets. Both readings of [Readings](#readings) carry over, with "the serving member" read as "the set that serves":

- **Without `failback`:** an event moves the role when it stops a member of the set `S` that serves and leaves a member outside `S` up (everything else up). The members of `S` it stops give up their slots. The members up outside `S` take them, with equal chance over which ones when there are more than slots. The term is `Σ_S π_S f_S × switchover`, with `π_S` the long-run share of the chain over the sets and `f_S` today's term computed with `S` as the primaries.
- **With `failback`:** the declared primaries serve. Each primary that comes back takes its slot back from a spare, and that costs `failback` when the service is up. One event that stopped several primaries brings them back together: one failback. A return costs only when the spares up took every slot the event stopped (with everything else up): a role left short is down until the primaries are back, and serves again from them at no cost. The term is `f_P × switchover + b_P × failback`, as for one serving member.
- With `needs: 1` both are the readings above, unchanged.

What stays on the declared primaries: the structure, H1's degraded reading, `meetsRto`, `meetsRpo` and `start(X)`. A takeover that waits for a `start` target is a second failure, as for one serving member. The `switchover share` of `impact` splits by `π_S`, as above.

**Decision 1: the default.** Recommended: no `failback` means a spare that took over keeps its slot, as P35 decided for one serving member. Kubernetes does not move a pod back when its node returns. The other option keeps today's reading for k-of-n roles only, which leaves the error above and two defaults for one field.

**Decision 2: short of spares.** An event can stop more members of `S` than there are spares up: a zone outage in `k8s.infra` stops two nodes with pods while one spare is up. Recommended: the spares up take what slots they can, and the other slots stay with the members that held them, who serve again when they are back. With `needs: 1` this is "the member that served last serves again". Kubernetes behaves this way: the pod left pending is scheduled once a node is back. The other option is no move at all while the role is short, which ignores that the spare took a slot.

**Decision 3: which roles.** Recommended: a role with `switchover` whose `primary` members number `needs`, fewer than its members (E2), and the failover roles as today. A role where every member serves (E1) has no spare to move to, so `failback` stays `InvalidClause` there.

**Decision 4: the size of the chain.** The chain has `C(n, needs)` states, and each set needs its own term `f_S`. Recommended: past 256 sets (`needs: 5` of 10 members is 252) the switchover term is not decided, with a reason that names the role and the count, as [`MAX_USERS`](./shares.md) does for classes of users. The other option is to read the declared set past the cap with a warning, which is today's error, silent in the figure.

### Acceptance

- `prototype/failback/ctmc.py` with 3 members needing 2, 4 needing 2 and 4 needing 3, some in a shared zone, with and without failback: every case within the first-order tolerance, and the cases with `needs: 1` unchanged.
- Mutations that must fail it or `crates/infracle-core/tests/outage.rs`: the declared set read without failback, a slot taken by a spare that is down, a move counted with no spare up, the failback cost dropped, and a failback counted per primary for an event that stopped two.
- Every model with one serving member byte-identical; `k8s.infra` within rounding.
- The deadline is checked inside the loop over sets, so the language server stops on time.

### Changed in the implementation

- **The cap stays at 256 sets, and a role near it takes minutes.** The long-run shares are exact rationals, and the solve's numbers grow as long as the chain's determinant. With fraction-free elimination, roles in two zones with members of mixed mtbf took 1.6 s for 70 sets (4 of 8 members), 4.3 s for 66 (2 of 12), 11 s for 126 (4 of 9), 22 s for 120 (3 of 10) and 247 s for 252 (5 of 10). The implementation first proposed 70; the user kept 256 (2026-12-17). Past 256 the term is `not decided` (`ServingSetsPastCap`), never a figure read on the declared set. Lumping members that are alike, as [twin-classes.md](./twin-classes.md) does for users, would shrink the chain; it is not built.
- **A failback costs only when the spares took every slot.** The design charged a failback for every move off the declared set. When an event stops more primaries than there are spares up, the role is short, so down, and the primaries take their slots back as it comes up again: the exact chain charges nothing, and charging it gave 20.91 a year where the chain gives 3.485 (two primaries in a zone that fails every 500 hours, one spare outside it; `crates/infracle-cli/tests/failback.rs`). With `needs: 1` a move always fills the one slot, so nothing changes there.
- The deadline is also read inside the solve, once per row.
