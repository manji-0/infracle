# Which member serves after a switchover (P35, H2)

<!-- derived-from ./audit-2026-12.md#h-switchover-accounting-p32 -->
<!-- constrained-by ./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role -->

Status: implemented (P35). The user took the recommended answer to both **Decisions** (2026-12-15). The exact Markov chain in [`prototype/failback/ctmc.py`](../prototype/failback/ctmc.py) checks the first-order figures on random roles of two and three members, some in a zone that can also stop the service, with and without failback (96 cases, within 0.9%).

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

**Decision 2: which roles.** Recommended: the roles with one serving member (`mode: "failover"`, and an E1 role with `needs: 1` and one `primary`). A k-of-n role with spares (E1/E2) keeps the declared serving set: which spares serve after several takeovers is a walk over subsets, and no model or audit case needs it yet. It moves to P36 with F2 and F3.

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
