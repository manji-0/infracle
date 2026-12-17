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
- Members serve equal shares unless written otherwise: [Unequal shares](#unequal-shares-p40) (P40).
- A shards role reached through another shards role (shards of shards) splits each share again: a user is in one member of each, drawn independently.

## Reading: a user is a draw

A class of users is a choice of one member of each shards role. The service, for one class, is the circuit with every shards role replaced by the chosen member. Every reading below is either the mean over classes, each weighted by its share (equal without `share`: [Unequal shares](#unequal-shares-p40)), or the worst class.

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

## Unequal shares (P40)

<!-- derived-from #which-reader-reads-which-user -->
<!-- constrained-by ./twin-classes.md -->

Status: implemented in P40; the user took the recommended answer to all three Decisions (2026-12-17). [Implemented](#implemented) lists what the design did not say.

P36 left unequal shares out (Decision 3 above). Two cases need them:

- Cells of different sizes. A cell that holds 3/4 of the users at 99.9% and one that holds 1/4 at 99.0% serve 99.675% of the requests. The equal reading prints 99.45%, and a cut of the small cell reads `(50% of users)` where it stops 25%.
- ElastiCache cluster mode with custom `slots` ([cluster-mode.md](./cluster-mode.md), Decision 4). The import writes a `// note:` today and reads the shards as equal.

### Language

```ts
const Big: Component = { label: "cell 1", in: Z1, fulfils: share(Cells, 3) }
const Small: Component = { label: "cell 2", in: Z2, fulfils: Cells }
```

- `share(R, w)` in `fulfils`, on a component or a role that is a member of the shards role `R`: the member serves `w` parts of `R`'s users, against the sum over its members. A member written without `share` has weight 1. `w` is a positive number.
- `share` on a role that is not `mode: "shards"` is `InvalidClause`, as `primary` is on a shards role. `share(R, 0)` is `InvalidClause`: a member that serves no one is not a member.

### Readings

- A class of users is still one member of each shards role, drawn independently. Its weight is the product, over the shards roles, of its member's weight over the role's total. With every weight 1 that is `1/n`, today's reading.
- Every mean of [Which reader reads which user](#which-reader-reads-which-user) becomes the mean weighted by class: availability, `fully up`, outages, the switchover term, the importances and `cost` downtime.
- The share a worst-user reader prints (`(25% of users)`, `[down for 25%]`, the blast radius) is the total weight of the classes down.
- Twins ([twin-classes.md](./twin-classes.md)) need no new rule. Classes in one orbit have the same figures, so an orbit stands for the total weight of its classes instead of their count. Two classes whose members differ only in weight stay twins.
- `MAX_USERS` still counts classes.

**Decision 1: what `w` is.** Recommended: a relative weight, any positive number, with no sum to meet. ElastiCache slot counts go in as written (`share(Shard1, 5462)`), and a cell sized in customers needs no arithmetic. The other option is a percentage of the users (`share(Cells, 40%)`) whose sum must be 100%. It reads more directly, but it needs a rule for sums that do not add up, and it changes all of a role's members when one is added.

**Decision 2: the ElastiCache import.** Recommended: when the shards' slot counts differ by more than one, write `share(<shard role>, <slots>)` on each shard role's `fulfils` instead of the `// note:` P37 writes. The note stays, shorter: a share of the slots is a share of the requests only when keys and traffic are spread evenly. AWS's own even split (5,462, 5,461 and 5,461) writes no `share`, so every state imported today keeps its text. The other option keeps the note and equal shares, as P37 decided.

**Decision 3: drift.** Recommended: `drift` compares each shard's share, as its total weight over the role's, with the state's slot counts, within one slot. A model written by hand with `share` on a group whose slots are even reports the difference, and so does one without `share` on uneven slots. The other option leaves shares out of `drift`, which then misses an uneven reshard.

### Existing models

No model writes `share`. With every weight 1 the readings are today's, so the all-model comparison must show no difference outside the import fixtures with uneven slots, where the note becomes `share` (Decision 2).

### Acceptance

- `prototype/shards/oracle.py` with random weights on the members of one or two shards roles, shares of shares, and a failover role inside a cell: the means, the cut and `survives` shares, and the outage frequency agree with brute force over every class, each class weighted, and with the weighted mean of `infracle avail` over the per-class models.
- Mutations that must fail it: a weight read as 1; the weight of a class summed over its roles instead of multiplied; the cut share read as a class count; an orbit weighted by its size instead of its total weight.
- The import of a state with uneven slots writes `share`, and `drift` on it is clean; changing one shard's slots in the state makes `drift` report it.
- The language server completes `share(` in `fulfils`.

### Implemented

- `share(R)`, `share(R, 2h)` and `share(R, 0)` are `InvalidClause` with one message. A negative weight or `share(R, 40%)` is a syntax error, as wherever a number is written. `share(R, 1)` reads as no `share`. A malformed `fulfils` lists `share(Name, 2)` among the forms it takes: the one change in the all-model comparison (one audit model, three runs).
- An `override` can give a member its share (`override Big { fulfils: share(Cells, 3) }`), which is how an imported model is edited.
- The import keeps every shard's slots, not written, for `drift`. A state without `node_group_configuration` gives no slots, so no share is compared. The note on uneven slots no longer names the ranges: each `share` writes its count.
- `drift` reports `shares: model [33.3%, 33.3%, 33.3%], state [60.6%, 33.3%, 6.1%]` on the group, largest first. Shards have no names to match on (as for `member zones`), so the shares are compared in order of size. They are compared only when the model and the state have as many shards: a shard added or removed is a `member zones` difference alone. The `bounds:` line of `drift` is unchanged.
- `prototype/shards/oracle.py` printed a share with Python's float format, which rounds a tie to even: 5/16 of the users read 31.2%, where the CLI, as for every figure, rounds half up to 31.3%. Weighted shares hit the tie (3 of 200 seeds); the oracle now rounds half up.
- Checked: `prototype/shards/oracle.py`, about half of whose models carry weights, 200 of 200; the cluster-mode and ordered-failure oracles 200 of 200 each, and `prototype/failback/ctmc.py` 192 cases with no mismatch, as before. The import of the 25 Terraform states in the repository is unchanged: none has uneven slots. Each mutation fails the oracle or a test: a weight read as 1 (oracle 98 of 200, `shards.rs`, `cluster_mode.rs`); a class's weight summed over its roles from 0 (oracle 84 of 200, `the_share_of_a_class_is_the_product_over_its_shards_roles`); the cut share read as a class count (oracle 98 of 200, `shards.rs`); an orbit weighted by its size (oracle 98 of 200, `twin_classes_read_the_figures_of_every_class`, which now also checks the orbits' mean against each class's own figure weighted by its share); the share comparison taken out of `drift` (three tests of `terraform_datastores.rs`).
- `verify` on the 90 shards of `prototype/cluster-mode/scale.py`, with `quorum`: 8.63 s, against 8.64 s before (median of five), with byte-identical output.
