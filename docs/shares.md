# A share of users: a service up for some and down for others (P36, F2)

<!-- derived-from ./audit-2026-12.md#e-and-f-concepts-the-language-lacks-p33 -->
<!-- constrained-by ./transitions.md#f2-and-f3-proposed-to-move-out-of-p33 -->
<!-- constrained-by ./degraded.md#additions-to-the-language -->

Status: implemented in P36. The user took every recommended Decision.

## The problem

A service has one level for everyone: up, degraded or down. A cell or shard architecture has no such level. In [`real/shards.infra`](../prototype/audit/2026-12-09/real/shards.infra), four cells each serve a quarter of the users. Losing one cell stops a quarter of the users and leaves the rest untouched. A request-ratio SLO burns 15 minutes of budget for a one-hour outage of one cell.

Today the model has three ways to write this, and none of them is the figure such an SLO measures:

| Service | Written as | Availability | What it says |
|---|---|---|---|
| `Lenient` | one role, `needs: 1`, `degradedBelow: 4` | 99.99954% | up while any cell serves: optimistic |
| `Strict` | one role, `needs: 4` | 99.79068% | down when any cell stops: pessimistic |
| `PerUser` | one user's cell only | 99.94500% | right here, but only because the cells are alike |

The request-weighted availability is the mean, over the users, of the availability each user sees. Expectation is linear, so it is the mean of the per-cell figures, whatever the cells share (zones, the region, a common database). With four unlike cells (one flaky, one slow to repair, `cells4.infra` in the session's scratch), the per-cell figures are 99.94500%, 99.79539%, 99.94500% and 99.79539%, and the share served is their mean, 99.87020%. No existing form gives it.

## Language

```ts
const Cells: Role = { label: "cells", mode: "shards" }
const C1: Component = { label: "cell 1", in: Z1, mtbf: 2000h, mttr: 1h, requires: [Db1], fulfils: Cells }
```

- `mode: "shards"`: each member serves its own share of the users, and only that share. A user's request reaches the service through the member that holds the user. The member brings its `requires`, so a cell can be a stack: a component that needs its own failover database, its own cache, and so on.
- `needs`, `degradedBelow`, `switchover`, `replication`, `replicas` and `primary(...)` are `InvalidClause` on a shards role: a share does not move to another member.
- Members serve equal shares. **Decision 3** covers unequal ones.
- A shards role reached through another shards role (shards of shards) splits each share again: a user is in one member of each, drawn independently.

## Reading: a user is a draw

A class of users is a choice of one member of each shards role. The service, for one class, is the circuit with every shards role replaced by the chosen member. Every reading below is either the mean over classes (each with the same share) or the worst class.

- The mean: one circuit per class, each read as today. The availability, the Birnbaum importances, the outage frequency and the switchover term are linear in the share, so their means are the figures over users. A failover role inside a cell counts its switchovers in the classes that reach it, which is its users' share. The classes are the product of the members of every shards role; past 4,096 the means are `not decided (TooManyUsers)`.
- The worst user: the circuit with each shards role reading every member (`needs` all of them). For a function that only gets worse as events fail, "some class down" is exactly "the role with every member down": the class that picks a stopped member of each shards role sees the same inputs. So `cuts` and `tolerates` read that one circuit, and `meetsRto` and `meetsRpo` read every member's recovery and data. The levels of `survives` and the blast radius take the lowest level over the classes directly, since a degraded primary of a failover role can raise a level when it stops (audit H1).
- The design first proposed hidden BDD variables for the choice. They would have had to be kept out of every reader that lists events (cuts, importance rows, the `mtbf` checks); a circuit per class needs none of that.

## Which reader reads which user

**Decision 1: what the SLO verdict and the figures read.** Recommended: the mean over users, as below. The other option keeps every reader on "everyone" (the service is down when any user is down, like `Strict`) and only adds a printed share. That leaves the pessimism the audit found in every model that writes `mode: "shards"`.

| Reader | Recommended reading | Why |
|---|---|---|
| `availability (exact)`, the `slo` verdict | mean over users | a request-ratio SLO is this figure |
| a new line `everyone served` | all users up at once | the old `Strict` figure, printed beside it |
| `fully up` | mean over users | same as availability |
| `outages` | mean over users of each user's outage frequency, and its mean length | stays consistent: `F × mean = 1 - A` per user, so for the mean too |
| switchover term | mean over users | linear; a shard's failover counts for its users only |
| `impact` importances and shares | mean over users | linear |
| `cost` downtime | mean over users | downtime cost is per request |

**Decision 2: what the checks that look for a failure read.** Recommended: the worst user, so a cell is a single point of failure for its users.

| Reader | Recommended reading | Printed |
|---|---|---|
| `cuts`, `tolerates` | a set is a cut when some user is down (`∃ choice`) | the share each cut stops, e.g. `{C1} (25% of users)` |
| `survives` | met when every user is up or degraded | the share down, e.g. `unmet [down for 25%]` |
| `meetsRto` | the latest recovery over users | the member that decided it |
| `meetsRpo` | the largest loss over users | unchanged otherwise |
| `degradedBelow` levels | per user, then the worst user | |

The other option reads "everyone down" here: `{C1}` is no cut, and `survives(Lenient, LoseCell)` stays met. That hides a full outage of a quarter of the users from `tolerates(S, 1).over("zone")`, which is the check a cell architecture is meant to pass for most users and fail for some.

A threshold (`survives(S, X).atLeast(75%)`) is not proposed. It can be added later without changing any of the readings above.

**Decision 3: unequal shares.** Recommended: equal shares only, in P36. A weight would be `fulfils: share(Cells, 2)` (twice the users of a member of weight 1), the same wrapper form as `primary(...)`. No model or audit case needs it yet.

## What does not read it

- `--basis sla`: a shards role cannot be folded by an `sla` (`InvalidClause` if it has one), and its members' contracts fold as today. A provider SLA never covers a share.
- The temporal explorer, `singleActive` and the split-brain search do not read shards roles; a property that names one is `WrongKind`, like a property on a role it does not apply to today.
- The Lean model reads the structure of one user. The one-hot choice is not in Lean; `formal.md` says so.
- Diagrams draw a shards role like any role, with `shards` in its label.
- `import terraform` generates a shards role for one resource: an ElastiCache group with cluster mode, whose members are roles ([cluster-mode.md](./cluster-mode.md), P37). Elsewhere a shard is a naming or routing convention, not a resource type.

## Existing models

No model writes `mode: "shards"` (checked over the 1,047 `.infra` files). Every reading above applies only to a service that reaches a shards role, so no existing figure or verdict changes. The all-model comparison must show zero differences.

## Checked

[`prototype/shards/oracle.py`](../prototype/shards/oracle.py) generates models with one or two shards roles (2 to 5 members), members in shared zones and a common dependency, shares of shares, and a failover role with or without `failback` inside a cell. It compares `infracle verify` with brute force over every failure set and every class (availability, `everyone served`, the cut sets and their shares, `survives` and its share, the outage frequency) and with the mean of `infracle avail` over the per-class models (availability, switchover term, outages): 80 of 80 agree. Four mutations each fail it: the worst user read as the best, the mean read as a sum, a shards role read as `needs: 1`, and the structure frequency summed rather than averaged.

## Acceptance

- `real/shards.infra` rewritten with `mode: "shards"`: `availability (exact)` 99.94500%, `everyone served` 99.79068%, `survives(…, LoseCell)` unmet for 25%.
- The four unlike cells: 99.87020%, the mean of the four per-cell figures.
- An exact check: random models with two shards roles, members that share zones and a common dependency, compared against brute force over every user class (the product of the members) and every failure set. This is the case the first H2 check left out.
- Mutations: the choice read as a failing event (it shows up in cuts); the worst user replaced by the mean in `tolerates`; a share of `1/n` replaced by `1`.
