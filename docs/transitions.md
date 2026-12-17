# Switching time beyond one primary, and dependencies needed only to start (P33)

<!-- derived-from ./audit-2026-12.md#e-and-f-concepts-the-language-lacks-p33 -->

Status: E1, E2, E3 and F1 implemented. The samples are in `samples/transitions/`. The user took the recommended answer to every **Decision** (2026-12-15).

## The problem

The [December 2026 audit](./audit-2026-12.md#e-and-f-concepts-the-language-lacks-p33) found six things the language cannot say. This document designs four of them (E1, E2, E3, F1) and proposes to move two (F2, F3).

| ID | What cannot be written today | Direction of the error |
|---|---|---|
| E1 | A takeover in a k-of-n role: a pod rescheduled, a DNS shift, a leader election. It costs 0 | optimistic |
| E2 | N active members plus a spare with a takeover time (`FailoverNeedsOne`) | optimistic |
| E3 | A redundant hop (a firewall pair) with a switchover: a route cannot name a role (`WrongKind`) | optimistic |
| F1 | A dependency needed only to start or to switch: `soft` ignores it, a hard edge counts it all the time | both |
| F2 | A share of users: a service is up, degraded or down for everyone | both |
| F3 | Failures at different times in one scenario | optimistic |

## Existing models this must not change

- 47 models write `primary(R)` on a role without `mode: "failover"` and get `NotFailover` (`primary` has no effect). Most are generated or copied database roles (`samples/cost/shop.infra`). None of them writes `switchover`, so under this design `primary` stays unread there and the warning stays.
- 2 models write `switchover` on a role without `mode` and get `NotFailover`: `prototype/audit/2026-12-09/avail/p/swplain.infra` (the repro of this gap) and the single-node ElastiCache case `t5-ec-nofailover`. A role with one member has no takeover, so the second does not change.
- 1 model writes `mode: "failover"` with `needs` above 1 and gets `FailoverNeedsOne`: the E2 repro. It is rewritten as a role without `mode`, below.

The acceptance test includes a run over every model: only models that use the new forms, plus `swplain.infra`, may change.

## E1 and E2: switchover on a k-of-n role

### Language

`switchover` can be written on any role with more than one member. It is the time from losing a member that serves to the load being served again by the members left.

Which members serve:

- The members marked `primary(R)` serve and the others are spares. The number of `primary` members must equal `needs` (`PrimaryCountNotNeeds` otherwise). This is E2: `needs: 2` with two `primary` members and one spare.
- With no `primary` member, every member serves. This is E1: a DNS shift between two active regions, or pods spread over every node.

`mode: "failover"` keeps what it adds (fencing, `replication`, the split-brain check) and keeps `needs: 1` (`FailoverNeedsOne`). The first draft dropped that rule, but `meetsRpo` and the split-brain explorer read one primary per failover role: several writers with their own standbys are another design. A role without `mode` cannot hold `replication`, so E2 is written there and neither check is touched. `FailoverNeedsOne` now says how to write it.

`NotFailover` narrows: it stays for `primary(R)` on a role with no `switchover` and no `mode: "failover"`, where nothing reads it, and for `switchover` on a role with one member (at the role, since the member count is known only there).

**Decision 1 (how spares are marked), taken.** `primary` marks the serving members, as above. The alternative is a new `spare(R)` marker on the spares, which leaves the 47 `primary` warnings untouched in meaning but adds a word. With `primary`, the rule "exactly `needs` primaries, or none" is the one new rule.

### Up condition

The structure does not change: the role is up while `needs` members are up. A spare is read as able to serve, as a standby is today.

### `avail`

The switchover term ([outage.md](./outage.md#outages-from-switchover)) generalizes "the primary" to "a serving member":

```text
F_sw = Σ_r Σ_e w_e × Pr[ some serving member of r up with e up and down with e down
                           ∧ S up with e down ∧ S down with e down and r switching ]
```

The P1 rule stays: a switchover the service rides out on another branch costs nothing. P3 stays: `switchover: 0s` costs nothing. A transition that takes down two serving members of one role counts once for that role. Which members serve moves with the takeovers, unless the role has `failback`: [failback.md](./failback.md#roles-that-need-several-members-p39) (P39).

**Decision 2 (every member serves, and F2 is missing), taken: count it for everyone.** In `real/activeactive.infra` a region failure stops half the users for 150 s. Without shares (F2) the term counts it as a 150 s outage for everyone: pessimistic by the share, where today it counts 0. Recommended: read it so and say so in the output's bounds line. The alternative is to accept `switchover` without `primary` only once F2 exists.

### `meetsRto`

A failover role's `T` is today `min(T(primary), min(T(standby) + switchover))`. It generalizes as:

- With `primary` members: `T` is the `needs`-th smallest of `{T(p) : p primary} ∪ {T(s) + switchover : s spare}`. With `needs: 1` this is today's formula.
- With every member serving: let `T_k` be the `needs`-th smallest member `T`. `T` is the larger of `T_k` and, for each member `m` down at 0, `min(T(m), T_k + switchover)`: its share moves `switchover` after enough members are up, unless it is back first.

`replication: "none"` keeps its rule (a spare without data is not promoted while the primaries keep their copy).

### What else reads it

| Reader | Reading |
|---|---|
| `survives`, `tolerates`, `cuts` | Member count only, as for a failover role today |
| H1 levels (`fullyUp`) | A serving member that is degraded keeps the role `degraded`, as a degraded primary does |
| `--basis sla` | A role folded by `sla` has no members to switch: no term, as today |
| `soft(X, g)` | A `switchover` at most `g` does not reach the edge, as in [delayed.md](./delayed.md#approximations) |
| `replicas`, `mode: "consensus"` | `switchover` on them is `InvalidClause` in this stage: a ring re-routes per datum and a consensus store elects a leader, which are different takeovers. A leader election is written on a plain role over the voters |
| Temporal checks, fencing | Unchanged: `fencing` stays on `mode: "failover"` only |
| Lean | Not mirrored yet: `Degraded.lean`'s failover gate and `Recovery.lean`'s failover constructor read one primary, and the level oracle draws circuits with one serving member |

## E3: a role as a hop

A route's next hop (`routes: { default: FwPair }`) can name a role whose members are all on the same networks, and on one at least (`RoleHopUnattached` otherwise). A packet comes out where a member would carry it. The path then goes through the role: the flow requires the role's gate, so its `switchover` enters the flow's figures, the same as a service that requires the role (99.98841% and a term of 0.00331% for the `12c` figures).

- `paths` prints the role as one hop (`In -> FwPair -> Out`).
- `compromise` reads reachability between networks (`network::reaching`), which a role hop joins as a member would.
- The network diagram draws an edge from the network to each member: whichever serves carries the packet. The architecture view prints the role's name in the chain.
- A component that relays (`forwardsTo`) cannot be a member of a role hop, as it cannot be a hop (`InvalidClause`).
- A list of components (`[FwA, FwB]`) keeps its meaning: alternatives with no switchover.

## F1: a dependency needed only to start

### Language

`start(X)` in `requires`: `X` is needed only for a transition of the subject, never while it runs.

- On a component: the component cannot come back from its own failure (or its domain's) while `X` is down. The `kms_start` case: the secret is decrypted at boot.
- On a role with `switchover`: a spare cannot take over while `X` is down. The `i1` and `k8s` cases: an orchestrator or a control plane moves the load. Kafka's leader election over the controllers is this case.
- On a role without `switchover`, or on a service, it is `InvalidClause`: there is no transition to need it.

### Readings

| Check | Reading |
|---|---|
| Structure (`survives`, `avail`, `tolerates`, `cuts`) for a role | The role is up while `needs` members are and either every `start` target is up or every serving member is: with `X` down nothing takes over. For a failover role this is `primary ∨ (standby ∧ X)`. It is pessimistic only where `X` failed after the takeover, which needs two failures. Under `--basis sla` a role folded by its contract does not read `start`: the contract covers the takeover |
| Structure for a component | No edge at time 0: a running component does not need `X`. In the copy read at `t` past a grace (`X@t`, [delayed.md](./delayed.md#up-condition)), a component down at 0 (itself or its placement) is back only if `X@t` is up too, so a grace waits for what a member needs to start, as `meetsRto` does |
| `VacuousScenario` | A scenario that fails only a `start` target of a component the services reach is not vacuous: a restart reads it |
| `meetsRto` | A component down at 0 (itself or its placement) waits for `T(X)`: its `T` is the maximum of today's terms and `T(X)`. A takeover waits for it: `T(s) + switchover` becomes `max(T(s), T(X)) + switchover`, and the path names `X` when it waited (`recovers at 16m by repair of Cp via PodSlots (switchover 6m) -> ControlPlane`) |
| `meetsRpo` | Not read: `X` holds none of the subject's data |
| Temporal checks | Not read |
| `avail` term for a component | None. A start that waits needs the component and `X` down together (second order), like the failures during a switchover that the term already leaves out. The bounds line says so |
| Diagram | A dashed line labeled `start` |

**Decision 3 (name), taken.** `start(X)`, one word for both attachment points. The alternative is two words, `start(X)` on components and `switch(X)` on roles.

## F2 and F3: proposed to move out of P33

**Decision 4, taken.** Move F2 and F3 to a new stage P36, design first, as N4 and N7 moved to P35.

- F2 (shares) changes what availability means: a request-weighted figure next to the all-users one, in `avail`, `survives` and the SLO verdict. It touches every reader, while E1 to F1 each touch one gate.
- F3 (ordered failures) gives scenarios a time order. `meetsRpo` reads every failure at time 0 today; a stale sync standby (`recovery/c1s.infra`) needs the standby's down time before the primary's loss.

## Acceptance

- The hand figures in the repro comments: `k8s.infra` about 220 min a year from 3 serving nodes × 12.2 failures × 6 min (and the gap to `k8s_slots.infra`'s 38.41 a year explained), `activeactive.infra` 150 s per region failure, `12-ha-hop-role.infra` the same term as `12c`, `i1.infra` and `kms_start.infra` waiting for the orchestrator and KMS.
- The prototype brute force (`infracle_proto.py`) extended first, then cross-checked on random circuits with spares and `start` edges, then mutation tests (a spare that costs nothing; `start` read as hard; the `min(T(m), switchover)` dropped).
- A run over every model with zero differences outside the models that use the new forms and `swplain.infra`.
