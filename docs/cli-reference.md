# infracle CLI reference

<!-- constrained-by ./design.md#checks -->
<!-- constrained-by ./design.md#output-guarantees -->
<!-- constrained-by ./network.md#effect-on-each-check -->
<!-- constrained-by ./compromise.md#commands -->

This document defines the `infracle` subcommands, flags, exit codes, and output format. The language syntax is in [language-reference.md](./language-reference.md).

## Subcommands

```text
infracle check  <path>
infracle avail  <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
infracle cuts   <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N]
infracle impact <path> [--basis estimate|sla] [--bdd-nodes N]
infracle verify <path> [--basis estimate|sla] [--max-cut N] [--bdd-nodes N] [--faults N] [--state-cap N]
infracle paths  <path>
infracle compromise <path> [--max-set N] [--smt2 DIR]
infracle compromise <path> --who NAME [--smt2 DIR]
infracle diagram <path> [--view placement|network|architecture]
infracle cost <path>... [--basis estimate|sla] [--bdd-nodes N]
infracle presets [<module>]
infracle import terraform <state.json> [-o <file> [--check]] [--guardrails <state.json>...]
infracle drift  <path> <state.json> [--guardrails <state.json>...]
infracle lsp
```

`<path>` is a `.infra` file, or a directory that holds a `MODEL` file ([MODEL](#model)). For a directory, the CLI reads every `.infra` file under it in path order and treats them as one model. A file with an `export interface` (a library) is not a member. It is read only when something `import`s it. A library outside the model directory is also readable through an `import` path. If you pass a library file, the CLI resolves the library, prints its diagnostics, and treats it as a model with no services ([import.md](./import.md)).

| Subcommand | Output |
|---|---|
| `check` | Static-check diagnostics only. No numbers are computed |
| `avail` | Per service: basic events, exact availability, failover term, availability with switchover, probability of being up through the soft dependencies, SLO verdict, outage count and mean length, and the `maxOutages` verdict. If the model has flows (`Flow`) and links (`Link`), the per-service sections are followed by availability per flow (end to end) and per link (alone). See [Flows and links](#flows-and-links) |
| `cuts` | Minimal cut sets per service and per flow |
| `impact` | Blast radius per basic event and importance per service. See [impact](#impact) |
| `verify` | All of `avail`, `cuts`, and `impact`, plus the verdict of every `survives`, `tolerates`, `meetsRto`, `meetsRpo`, `property`, `resistsCompromise`, `cannot`, and `can` |
| `paths` | One line per path for each flow. It reads no numbers, so it does not depend on the basis. See [paths](#paths) |
| `compromise` | The minimal compromise sets and verdict of each `resistsCompromise` check, then what each permission set comes to hold, read, write and delete, and the verdict of each `cannot` and `can`. It reads no numbers. See [compromise](#compromise) |
| `diagram` | The model's Mermaid diagram on standard output, with single points of failure marked. See [diagram](#diagram) |
| `cost` | Per model: the monthly price of the parts, the expected monthly cost of downtime of each service, and the total. With two or more paths, a table that compares the models. See [cost](#cost) |
| `presets` | The list of built-in module `interface`s. See [presets](#presets) |
| `import terraform` | A `.infra` generated from a Terraform state, on standard output or in the `-o` file. See [import terraform](#import-terraform) |
| `drift` | The differences between the model and a Terraform state. See [drift](#drift) |
| `lsp` | Runs the language server on standard input and output. See [lsp](#lsp) |

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--basis estimate` or `sla` | `estimate` | The basis of the computation. `estimate` uses `estimate` and `mtbf`/`mttr`. `sla` uses only `sla` |
| `--max-cut N` | 3 | The largest minimal cut set to enumerate. It does not affect the `tolerates` search |
| `--bdd-nodes N` | 500000 | The BDD node limit. A computation that exceeds it is `not decided`. The switchover term drops the nodes no later role reads once the table holds half of it, so there it bounds the nodes held at once |
| `--faults N` | 1 | The number of faults a property without `.faults(n)` may cause |
| `--state-cap N` | 1000000 | The limit on the states one property search keeps. A property that exceeds it without finding a counterexample is `not decided` |
| `--max-set N` | 3 | `compromise` only. The largest minimal compromise set to enumerate. A check whose `n` in `resistsCompromise(T, n)` is larger than this searches up to `n` |
| `--smt2 DIR` | none | `compromise` only. Also writes the queries of each permission set and each `cannot` as SMT-LIB 2 files in `DIR` (created if missing): `<Set>.smt2` and `cannot-<i>.smt2`, `i` counting the `cannot` checks from 1, `can-<i>.smt2` for each `can`, and the files of the [checks that join the two](#checks-that-join-the-two). Each query is preceded by a comment with the answer the CLI took, so another solver can check it. A set's file also holds the solve that stops its rounds and the disjunctions that answer its goals together, then one query per goal with the answer the block prints ([permissions.md](./permissions.md#implemented)). A check with a pattern as its subject adds files ([below](#a-pattern-as-the-subject)) |
| `--who NAME` | none | `compromise` only, and not with `--max-set`. Prints only who reaches the component, role or permission set `NAME` ([Who reaches a target](#who-reaches-a-target)) |

Only `verify` reads `--faults` and `--state-cap`. `avail`, `cuts`, and `impact` accept them and ignore them. `--max-cut` does not affect `impact`. `--basis` does not affect properties, `meetsRto`, or `meetsRpo`. These always read the structure on the `estimate` basis. `--basis sla` prints no outage frequency.


## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every verdict is met, and no figure is missing and no limit is exceeded |
| 1 | At least one verdict is unmet, or there is an error (a diagnostic error, an unreadable file, or a bad flag or argument) |
| 2 | At least one verdict is not decided, and none is unmet |

The `resistsCompromise`, `cannot` and `can` verdicts follow the same rule. `compromise` decides the exit code from these verdicts alone. `verify` combines them with the other verdicts. For a model with no `resistsCompromise`, `compromise` prints no verdict and exits 0.

Unmet takes priority over not decided. The tool never treats `not decided` as `met`. An availability, failover term, or cut set that cannot be computed also counts as not decided.

Before it prints a counterexample to a property, the tool replays it. It checks that the counterexample breaks the condition and, for a liveness property, that the behavior is fair. A counterexample that fails this check is a bug in the checker, not a verdict. The verdict word is then `tool bug`, with the reason `a counterexample failed its self-check`, and the exit code is 1. This is distinct from `unmet`.

## Output format

<!-- constrained-by ./temporal.md#search -->

Output goes to standard output. The first line is always the `bounds:` line. It names the bounds of what the command computes. The `bounds:` line of `verify`:

```text
bounds: exact availability by ROBDD (node cap 500000); cut sets up to size 3; basis estimate; failover term first order
```

`avail` and `impact` list no cut set: their line is `bounds: exact availability by ROBDD (node cap 500000); basis estimate; failover term first order`. `cuts` reads no probability: its line is `bounds: minimal cut sets up to size 3 by ROBDD (node cap 500000); basis estimate`. The `bounds:` line of `check` is `bounds: static checks only; no numeric bound applies`. The `bounds:` line of `paths` is `bounds: simple paths from the route tables, at most 1024 per flow; no figure is read`.

For `verify` on a model with properties, the `bounds:` line ends with `; properties by exhaustive search (state cap N, faults F unless a property sets its own)`. For `verify` on a model with `resistsCompromise`, it also ends with `; minimal compromise sets up to size 3, routes and firewalls only, no port, egress rule or credential is read; every element is up`. Where the model has an imported function or service, or a channel with `sendersUnread`, it says `routes, firewalls and who may send or call` instead of `routes and firewalls`. The `bounds:` line of `compromise` is in [compromise](#compromise).

`check`, `compromise`, and `verify` print the `Unguarded` and `Untyped` warnings for a model with `resistsCompromise` or a `cannot` with footholds ([compromise.md](./compromise.md#diagnostics)). For a model with a channel (a part with `deliversTo`) that has neither `senders` nor `sendersAll`, they print the `UnrestrictedChannel` warning even without `resistsCompromise` ([compromise.md](./compromise.md#s3-diagnostics)). Other commands do not print these warnings.

Diagnostics follow the `bounds:` line. Errors come first, in source order. The format is `path:line:col: severity[Code]: message`. If there is an error, the output ends there. If there is no error, `check` ends with `ok`. When `avail`, `impact`, or `verify` runs with `--basis sla`, an event whose `sla` is 100 gets a `PerfectSla` warning, in the same order as the other warnings ([cloudflare.md](./cloudflare.md#warning-for-a-100-sla)). The same three commands also print `DegradedBelowUnderSla` when a role with `sla` writes `degradedBelow` and the contract makes it unreadable ([degraded.md](./degraded.md#rust-changes)). Warnings do not change the exit code.

The diagnostics for the corruption items (`corrupts`, `maxDetection`, `retention`) have this form. The conditions for each code are in [language-reference.md](./language-reference.md#diagnostics).

```text
m.infra:14:10: error[DetectionMissing]: scenario `Bad` corrupts a role but has no `maxDetection`
m.infra:4:11: error[RetentionMissing]: component `Snap` backs up role `Db`, which scenario `Bad` corrupts, but has no `retention`
m.infra:14:10: error[InvalidClause]: scenario `Idle` has `maxDetection` but corrupts no role; no check reads it
m.infra:20:1: error[InvalidClause]: `corrupts` needs role `Cache` to have a `replication` clause
m.infra:9:11: warning[UnusedBackupClause]: component `Spare` has `retention` but backs up no role; no check reads it
```

The diagnostics for `degradedBelow` have this form. Only `avail`, `impact`, and `verify` with `--basis sla` print `DegradedBelowUnderSla`. Its position is the name of `degradedBelow`.

```text
m.infra:20:54: error[DegradedBelowUnderNeeds]: role `AppTier` has degradedBelow 1 under its needs 2; a role that serves is not degraded
m.infra:20:54: warning[DegradedBelowUnreachable]: role `AppTier` has degradedBelow 3 but 2 member(s); it is never up
samples/degraded/degraded.infra:21:49: warning[DegradedBelowUnderSla]: role `Database` has `degradedBelow` but its `sla` covers its members under --basis sla; no level read sees it lose them; use --basis estimate to count them
```

After the diagnostics comes one section per service.

```text
service Checkout "注文確定"
  basic events:            11: App1, App2, Az1, Az2, Db1, Db2, Dns, Lb, NatA, PayGw, Tokyo
  availability (exact):    99.88363%
  switchover term:         0.00093%
  avail. with switchover:  99.88271%
  fully up:                99.78375%
  slo 99.9% / 30d: unmet  (expected downtime 50.7 min, budget 43.2 min)
  outages:                 not decided (RateMissing: Dns, Lb, NatA, PayGw)
  minimal cut sets (size <= 3): 10
    {Az1}
    {Dns}
    {App1, App2}
```

- `basic events` is the number of basic events the service depends on structurally, and a list of them in name order.
- `availability (exact)` is the exact availability computed with an ROBDD. It is a percentage to 5 decimal places. Rounding is done on the exact rational.
- `switchover term` is the sum, over each role that switches, of the switchover frequency times `switchover`. A switchover is a transition where one event's fault stops the serving member, the service stays up once a standby serves, and the service is down while the role switches (a switchover another branch rides out costs nothing). Without `failback`, the member that took over keeps serving, so each member's switchovers count in proportion to the time it serves; with `failback`, the primary serves and each move off it, costed or not, is followed by a failback of that length ([failback.md](./failback.md)). The formula is in [formal.md](./formal.md#availability-and-slo-verdict). It is a first-order approximation that ignores faults during a switchover.
- `avail. with switchover` is `1 - ((1 - availability) + failover term)`, and 0% when that sum passes 1: the first-order term counts overlapping switchovers each in full, and the line says so.
- `fully up` is the probability that no part is degraded: every soft dependency is up, and every role with `degradedBelow` has its spare members up. It equals the probability that the service level is `up`.
- `everyone served` appears only for a service that reaches a `mode: "shards"` role. The figures above it, the `slo` and `outages` lines and `impact` are then means over users, each class of users (one member of each shards role) weighted by its share: the product of its members' `share` weights over their roles' totals, equal without `share`. `everyone served` is the chance every user is served at once. A cut set or a `survives` that stops only some users carries the share it stops, as in `{C1}  (25% of users)` and `unmet  [down for 25%]`; the blast radius prints it after the service, as in `down S (25%)` ([shares.md](./shares.md)). Past 4,096 classes the means are `not decided (TooManyUsers)`.
- The `slo` line is the verdict of comparing the unavailability `(1 - availability) + failover term` with `1 - slo`, as exact rationals. It shows the expected downtime and the error budget in minutes over the period. A service without `slo` has no such line.
- `avail. (mtbf/mttr)` is an availability consistent with the outage frequency. It comes from `mtbf / (mtbf + mttr)` of each event and does not use `estimate`. It appears only when it differs from `availability (exact)`.
- `outages` shows the outage count per year `F + F_sw`, the mean length of one outage, and a breakdown. `structure` is the structural outage `F = Σ I(e) × w_e` and its mean per outage `(1 - A) / F`. `switchover` is the switchover outage `F_sw` and its mean `U_sw / F_sw`. One year is 8760 hours. The mean length is in minutes with 1 decimal place. The count has 2 decimal places. A part with an outage count of 0 shows no mean. If an event in the service's support lacks `mtbf` or `mttr`, the line is `not decided (RateMissing: A, B)`. Under `--basis sla` it is `not decided (NoRatesUnderSla)`.
- `outage objective N/y` appears only for a service with `maxOutages`. It is `met` if `F + F_sw` is at most `N`, `unmet` if it is greater, and `not decided` if `outages` is `not decided`, for the same reason. Without `maxOutages`, a `not decided` on the `outages` line alone does not count toward the exit code.
- `ranges over: every place of P` appears where the service needs a component P with `in: oneOf(...)`. Every figure of the section is then the lowest and the highest over the placements, as `99.90000% to 99.95000%`, and a list `more, by where P is` follows the minimal cut sets with those that stop the service in some placements only. A figure that leaves out a zone that the model does not declare counts as not decided for the exit code ([unknown-placement.md](./unknown-placement.md#figures)).
- `minimal cut sets` are sorted by size ascending, then by name within a size. A cut set of size 1 is a single point of failure.

In a model where every event has `mtbf` and `mttr`, `outages` shows numbers. This is `Checkout` in `samples/checkout/checkout-outage.infra`.

```text
  slo 99.9% / 30d: met  (expected downtime 26.7 min, budget 43.2 min)
  avail. (mtbf/mttr):      99.95761%
  outages:                 12.19 per year, mean 18.7 min  (structure 6.83/y x 32.6 min; switchover 5.37/y x 1.0 min)
  outage objective 15/y:   met
```

`verify` adds an importance table at the end of each service section, and prints the blast radius table after all the service sections. See [impact](#impact). Then it prints a blank line and the assertions in declaration order.

```text
survives(Checkout, LoseAz1): unmet  [down]
  asserted at samples/checkout/checkout.infra:51:1
survives(Checkout, LoseCache): met  [degraded]
meetsRto(Checkout, LoseAz1): not decided (RepairUnbounded: Az1; mean recovery 4h from mttr)
meetsRto(Checkout, LoseApps): unmet  (recovers at 2h by repair of App1 via AppTier; objective 15m)
  asserted at samples/checkout/checkout.infra:54:1
meetsRto(Checkout, LoseCache): met  (recovers at 0s; objective 15m)
meetsRpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
tolerates(Checkout, 1).over("zone"): unmet  counterexample {Az1}
  Az1 declared at samples/checkout/checkout.infra:8:8
```

- `survives` appends `[up]`, `[degraded]`, or `[down]` after the verdict. A check with `.fullyUp()` writes `.fullyUp()` in its heading, as in `survives(Api, LoseAz2).fullyUp(): unmet  [degraded]`. It is unmet unless the level is `up`. When unmet, `asserted at` shows the assertion's position. A member that holds the data of a `corrupts` role is judged as down at time 0.
- When `tolerates` is unmet, the output shows the smallest cut set as the counterexample and the declaration position of each of its basic events. A `tolerates` with `.fullyUp()` writes `.fullyUp()` after `.over(...)`. It also counts the cut sets of faults that leave the service `degraded`. An empty cut set is `counterexample {}`, with no declaration-position line.
- `meetsRto` shows, in parentheses after the verdict, the time the service comes back, the chain of nodes that decided it, and the objective. When unmet, `asserted at` also shows the assertion's position. See [`meetsRto`](#meetsrto).
- `meetsRpo` shows, in parentheses after the verdict, the span of data lost, and the role and reason that decided it. When unmet, `asserted at` also shows the assertion's position. See [`meetsRpo`](#meetsrpo).

### meetsRto

<!-- derived-from ./rto.md#verdict -->

A `meetsRto(S, Sc)` line shows the following in parentheses after the verdict.

```text
meetsRto(Checkout, LoseAz1): met  (recovers within 60s by switchover of Database; objective 15m)
meetsRto(Checkout, LoseApps): unmet  (recovers at 2h by repair of App1 via AppTier; objective 15m)
meetsRto(Checkout, LoseAz1): not decided (RepairUnbounded: Az1; mean recovery 4h from mttr)
```

- `down from S, recovers at T` appears for a scenario with `after`: the longest outage began at the event time `S`, and the objective is compared with `T - S` ([ordered-failures.md](./ordered-failures.md)).
- `recovers at T` is the exact recovery time. It appears when no faulted event without `maxRepair` exists, or none affects the result.
- `recovers within T` appears when the verdict is met and a faulted event without `maxRepair` could make recovery earlier. `T` is the time if that event never came back, so it is the worst case.
- `recovers no earlier than T` appears when the verdict is unmet and a faulted event without `maxRepair` could make recovery later. `T` is the time if that event came back at once, so it is the best case.
- `by repair of X` means the repair of `X` decided the time. `by switchover of R` means the time that failover role `R` takes to switch to an already running standby decided it. When the time is 0, nothing decided it, so `by` is omitted.
- `via A -> B` lists the nodes between the service and the `by` target. When a failover role's standby waited for a repair and then switched, the switchover time is added as `R (switchover 60s)`. When several paths decide the same time, the output shows the shortest, and among equals the one declared first.
- `by restore of R from B` is the time when `R` was restored from a usable backup `B`. This applies when all members that hold `R`'s data were lost through `destroys`, or `R` was corrupted through `corrupts`. For corruption, time 0 is when the corruption is noticed. The time to notice is not included. If `B` must come back first, the path includes `B`. A restore onto a member starts once the member is up as well: `by repair of M, then restore of R from B`, or a path through the member marked `(restore of R from B, <time>)` when it waited for something it depends on. With no usable backup, it is `recovers at never`.
- `RepairUnbounded` under `not decided` lists, in name order, the events without `maxRepair` whose repair the verdict waits for, and the backups without `maxRestore` whose restore the verdict waits for. `mean recovery` is the recovery time computed with `mttr` as the repair time. It is not used in the verdict. It is omitted when a needed `mttr` is missing.
- Times use the largest unit that gives a count above 1: `60s`, `15m`, `4h`, `24h`.

### meetsRpo

<!-- derived-from ./rpo.md#verdict -->

A `meetsRpo(S, Sc)` line shows, in parentheses after the verdict, the loss, the role that decided it, and the reason. The deciding role is the one with the largest loss among the roles with `replication` that the service reaches through hard dependencies. On a tie, it is the role declared first.

```text
meetsRpo(Checkout, LoseAz1): met  (loss 0s: Database fails over to Db2, replication sync; objective 5m)
meetsRpo(Checkout, LoseAz1): met  (loss 5s: Database fails over to Db2, replication async, maxLag 5s; objective 5m)
meetsRpo(Checkout, LoseBothAzs): unmet  (loss 24h: Database restores from Snap, backupInterval 24h; objective 5m)
meetsRpo(Checkout, LoseTokyo): unmet  (loss unbounded: Database lost Db1, Db2 and its backups Snap)
meetsRpo(Checkout, BadMigration): unmet  (loss 30h: Database rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)
meetsRpo(Checkout, BadMigrationShort): unmet  (loss unbounded: Database corrupted and no backup outlives detection; objective 5m)
```

- `R keeps its primary` is the line when the primary is not down. The loss is 0.
- `R fails over to X, replication sync` and `R fails over to X, replication async, maxLag T` are the lines when a standby `X` that is not lost is promoted.
- `R waits for the repair of its only copy` is the line when the primary is the only member that still holds data. The loss is 0.
- `R restores from B, backupInterval T` is the line when all members are lost and `R` is restored from the backup `B` with the smallest `backupInterval` among the backups not lost.
- `R lost A, B and its backups C` is the line when both the members and the backups are lost. The loss is `unbounded`. It has no upper limit, so no `objective` is added. With no backups, it is `and has no backups`.
- `B lost its data, and what R flushed there is on no member` is the line when the scenario destroys a backup `B` with `flushes: true`. The loss is `unbounded`, and no `objective` is added.
- `R rolls back to B, backupInterval T + maxDetection D` is the line when a scenario `corrupts` `R`, and `R` is rolled back to the usable backup `B` with the smallest `backupInterval`. The loss is `T + D`. Standbys and the replication mode are not counted.
- `R corrupted and no backup outlives detection` is the line when `R` is `corrupts`ed and no backup is usable. The same form applies when the only backups were lost through `destroys`. The loss is `unbounded`, but a corruption line does add an `objective`. A usable backup is one that was not lost through `destroys` and satisfies `retention >= backupInterval + maxDetection`.
- A service that reaches no role with `replication` is `not decided (NoDataRole)`. No data was checked, so the tool does not report a loss of 0 as met.
- `not decided (MaxLagMissing: R fails over to S, replication async with no maxLag)` is the verdict when a failover to the standby S of an `async` role R with no `maxLag` sets the loss and no known loss is already over the `rpo`. Otherwise the loss depends only on declared limits, and a service with a data role is decided.

After the assertions come the `property` lines, in declaration order.

```text
property NoSplitBrain: unmet  [17 states]
  declared at samples/failover/failover.infra:16:10
  singleActive(Database)  "two members never accept writes at once"
  counterexample, a shortest path:
    1. Fail(Isolate:Db1)
    2. Detect(Database)
    3. Promote(Database,Db2)
  state reached: down {Isolate:Db1}; Database active Db2 (serving), believed by Db1, Db2
property DbSelfHeals: met  [17 states]
  declared at samples/failover/failover.infra:19:10
  recovers(Orders).faults(1)  "one failure recovers by failover alone"
```

- The first line is `property <Id>: <verdict>  [<states> states]`. The state count is the number of states the search for that property kept.
- The next 2 lines are the declaration position (the position of `Id`), then the chain as written and the label. They appear whatever the verdict.
- A safety counterexample is the shortest path to a state that breaks the condition. It lists the actions with numbers and shows the final state with `state reached`.
- A liveness counterexample is a weakly fair behavior. Its numbered actions run in this order: prefix, bridge, loop. The prefix is before `--- down from here on`. After it comes the bridge, from that state to a fair end. If the end is a stop, the output ends with `--- stops: no weakly fair action is enabled`. If it is a fair component, `--- then repeats forever` is followed by the repeating actions.
- The action names are `Fail(e)`, `Repair(e)`, `Detect(Role)`, `Resume(Role)`, `Promote(Role,Member)`, and `StepDown(Role,Member)`. A partition event is `Isolate:Member`, written as in `Fail(Isolate:Db1)`.

### Flows and links

<!-- derived-from ./network.md#output-example -->

If the model has a `Flow` or a `Link`, `avail` and `verify` print `flows` and `links` tables after all the service sections. `flows` shows the availability of each flow (end to end). `links` shows the availability of each link (alone). If a table has no entries, its table and heading are not printed.

```text
flows
  UserIn   利用者 → ALB            99.98441%
  PayA     app (1a) → 決済         99.92631%
  LedgerA  app (1a) → 台帳 (社内)  99.91549%
links
  Dx1      専用線 1 (TY2)          99.87456%
```

- One line is a name, a label, and an availability. The name column and the label column are 2 characters wider than the longest value across `flows` and `links` together. The availability column is aligned. Width is display width: kanji and kana count as 2, everything else as 1.
- The availability of a flow comes from `estimate` and `mtbf`/`mttr` on the `estimate` basis, and from `sla` on the `sla` basis. A zone or link that several paths share is counted once. The availability of a link is the AND of the link itself and its `in` domains.
- A flow or link with an event in its support that has no figure is `not decided (no figure for A, B)`. The exit code is 2.

`cuts` and `verify` print one section per flow after the service sections, in declaration order. The form is the same as the service's minimal cut sets.

```text
flow PayA "app (1a) → 決済"
  minimal cut sets (size <= 3): 5
    {Az1}
    {Igw}
    {Internet}
    {NatA}
    {Tokyo}
```

The `verify` output comes in this order: service sections, `flows` and `links`, per-flow cut sets, the blast radius table, assertions, properties, `resistsCompromise`. A `resistsCompromise` line has the same form as in [compromise](#compromise), with no blank line between checks. `survives` and `tolerates` take a flow as well as a service as an argument, and the verdict has the same form. The `impact` blast radius table and importance table also list the basic events of links, and of networks that have figures.

## paths

`infracle paths <path>` prints the paths of each flow. It reads no numbers, so it has no `--basis` or other flags. The paths come from the route tables when the model is loaded. They are the same paths as the circuit paths that `avail`, `cuts`, and `verify` read. The first `bounds:` line and the diagnostics are the same as in other commands. If there is an error, the output ends there.

```text
bounds: simple paths from the route tables, at most 1024 per flow; no figure is read

UserIn  利用者 → ALB
  Internet -> Igw -> Vpc -> local(Vpc) -> PublicA
  Internet -> Igw -> Vpc -> local(Vpc) -> PublicB
PayA  app (1a) → 決済
  PrivateA -> NatA -> PublicA -> Igw -> Internet
LedgerA  app (1a) → 台帳 (社内)
  PrivateA -> Dx1 -> OnPrem
  PrivateA -> Dx2 -> OnPrem
```

- Each flow gets a `name  label` line, followed by one line per path. Flows are in declaration order.
- One path line joins the networks it passes through with hops (components or links). A segment reached by a local route is written `local(P)`. `P` is the common ancestor network that the local route passes through.
- After a link of `type: "vpn"` or `"directconnect"`, a role hop with a NAT member needs `k` of its members that are not NATs, `k` the role's quorum. The path line names them in brackets after the role, in declaration order, as in `OnPrem -> Dx -> PrivateA -> Egress[ProxyB, ProxyC] -> PublicA`, and the flow has one path line per set of `k` such members ([edge-to-edge.md](./edge-to-edge.md#a-role-of-a-nat-and-other-members-p43)). Any other hop is written by its name alone.
- Paths are ordered by the pair of start and end networks, then by the hop order of the route tables.
- If there is no flow, the output is `no flows`. The exit code is 0.

## compromise

<!-- constrained-by ./compromise.md#computation -->

`infracle compromise [--max-set N] <path>` prints the minimal compromise sets and the verdict for each `resistsCompromise` check. It reads no numbers, so it has no `--basis` or other computation flags. The first `bounds:` line and the diagnostics are the same as in other commands. If there is an error, the output ends there. This is the start of the output for `samples/compromise/shop.infra`.

```text
bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

resistsCompromise(Orders, 1) from Internet: unmet
  minimal compromise sets (size <= 3): 2
    {AppA}
    {AppC}

resistsCompromise(Audit, 3) from Internet: met
  minimal compromise sets (size <= 3): 0
```

- Each check prints a blank line, a `resistsCompromise(T, n) from N: verdict` line, a line with the number of sets, and one line per set. Checks are in declaration order. `N` is the origin network. For a check that omits `.from`, it is `Internet`.
- `L` in `size <= L` on the count line is the larger of `--max-set` and `n`. The verdict is `met` if there is no set of size `n` or smaller.
- A check whose target (all members, for a role) has no `attaches` prints only the line `resistsCompromise(T, n) from N: not decided (the target attaches to no network)`, with no count line or sets. If no other check is unmet, the exit code is 2.
- A check whose target has `attaches` but where no component is reachable from the origin by a route (firewalls are not considered) also prints only one line: `resistsCompromise(T, n) from N: not decided (the origin reaches no component)`. A check that matches both prints the target's reason.
- A check that rests on who sends or calls, which the model leaves open, prints the reason and the sets that hold for what the model says: `resistsCompromise(Fn, 0) from Internet: not decided (Fn may have callers that the model does not name)`. The others are `the senders of Q are not all read` and, for a relay that a message gets to, `Link attaches to no network`. Several are separated by `; `, and names by `, ` ([language-reference.md](./language-reference.md#calls-through-the-provider)). When the target attaches to no network and may have such callers, this is the reason and not the line above.
- Sets are sorted by size, then by name within a size, and each set's members are in name order. The empty set is written `{}`. If it exists, it is the only set.
- The attacker's path is not printed for a check without `.withPermissions()`.
- A check with `.withPermissions()` prints more, below.
- If there is no `resistsCompromise`, no permission set, no `cannot` and no `can`, the output is only the `bounds:` line and the diagnostics. The exit code is 0.

### Checks that join the two

<!-- constrained-by ./language-reference.md#a-compromise-with-permissions -->
<!-- constrained-by ./permission-questions.md#implemented-p52e -->

`.withPermissions()` and `.withFootholds(n)` print how the attacker gets there. This is from `samples/permissions/footholds.infra`:

```text
resistsCompromise(Orders, 1) from Internet with permissions: unmet
  minimal compromise sets (size <= 3): 1
    {Web}
  exploited: Web
  runs the attacker's code without a hole: Nightly
  Internet connects to Web, which is exploited
  Web runs as Deploy
  Deploy writes Nightly
  Nightly connects to Orders

cannot(Support, "delete", Backups) from Internet with footholds 1: unmet
  exploited: Web
  runs the attacker's code without a hole: Nightly
  Internet connects to Web, which is exploited
  Web runs as Deploy
  Deploy writes Nightly
  Nightly runs as Archive
  Archive deletes Backups from Private (Nightly)
```

- `exploited:` names the holes, as few as can be, or `none`. `runs the attacker's code without a hole:` names the components of the chain that he takes over by a permission. It is left out when there are none. They are in no minimal compromise set.
- The chain has one step per line, each after those it needs, and works with exactly these holes. For a `resistsCompromise` it is that of the first set. Beside the steps of a `cannot` there are `N connects to C`, `C forwards to D`, `X puts a message in Q`, `Q delivers to C`, `C unlocks S`, and `the code on C deletes it`. `compute started on N` and `compute that is started` stand for what a `pass` starts.
- `from Private (Nightly)` after a deed says from where it is sent, and whose place that is. It is printed when a condition on the network matters.
- A pattern as the subject prints `reached by` first. The chain is that of the first subject.
- `not decided (QFn attaches to no network)` names each component whose missing `attaches` matters, and [who may send or call](#compromise) is named as in the plain check. The minimal sets of a `resistsCompromise` are printed beside it, and hold for what the model says.
- **`--max-set`** applies to `.withPermissions()` as to the plain check. A `.withFootholds(n)` searches up to its `n`.
- **`--smt2`** writes `resists-<i>.smt2` for the `i`th `resistsCompromise` with `.withPermissions()`, and for a `cannot` with footholds `cannot-<i>.smt2`, or `cannot-<i>-<Subject>.smt2` for each subject of a pattern. A second file that ends in `-unattached` holds the question with what names no network on every network, when it was asked. It ends in `-open` where the model leaves somebody out who may send or call, and lets each of them do so as well. The answers in them are those of the search that decides the check, so another solver checks one against the other.
- The `bounds:` line of a model with one of them says `routes and firewalls, and in a check with permissions what they allow; no port or egress rule is read` for a `resistsCompromise`, and ends with `; with footholds: connections by routes and firewalls, no port or egress rule is read; every element is up` for a `cannot`.

### Permission sets

<!-- constrained-by ./permissions.md#output -->

After the `resistsCompromise` checks, `compromise` prints one block per permission set in declaration order, then one line per `cannot` in source order, each after a blank line. This is the end of the output for `samples/permissions/escalation.infra`.

```text
permission set Reader "read only"
  holds: Reader
  read: AppA, AppC, Jobs, OrdersA, OrdersC
  write: none
  delete: none

cannot(App, "delete", OrdersA): unmet
  App assumes Deployer
  Deployer passes Admin from CorpLan
  Admin deletes OrdersA

cannot(Ci, "hold", Admin) from Internet: met

cannot(Reader, "write", "*"): met

cannot(AppA, "read", Audit): unmet
  AppA runs as App
  App assumes Deployer
  Deployer passes Admin from CorpLan
  Admin reads Audit
```

- A set block lists, in name order, the sets held (the set itself among them) and the components read, written and deleted (`none` when there are none), the attacker sending from anywhere.
- `from N` after a `cannot` appears when the check has `.from(N)`. The target is written as in the check, in quotes for a pattern.
- An unmet `cannot` prints one chain, one step per line: `C runs as S` (a component subject's start, naming the sets the chain uses), `S assumes T`, `S passes T`, `S grants T` (a set, an account, or a component whose policy it rewrites), `S revokes X` (a set, `Policy` or `Guardrail`), `S creates T` (before the first step on a created set), `S writes C` followed by `C runs as T1, T2` when the write takes compute over, with a line `D takes its code from C` between them for each component that the code goes through (`codeFrom`), and the last step (`S reads C`, `S writes C`, `S deletes C`; for `"hold"`, the step that gains the set). Steps are in the round they happen, then by text. Where a component has `admits`, the line `C admits S` comes before the step that rests on the entry. Where the reader needs the key, the step is `S reads C, decrypting with K`. Where the data goes with its key, the last line is `C is encrypted with K, so its data is lost`, after the step that deletes `K`. Where a set reads a secret for what it holds, `S reads C` is followed by `C unlocks T1, T2`. After a `grant` of a component, the last step may be `a principal outside reads C`: the policy now names a principal of the attacker's own. A step ends with ` from N` when a condition of the deciding set covers the request (`elsewhere` for a network the model does not declare). The last step is the request done in the earliest round.
- `verify` prints the `cannot` lines and chains after the `resistsCompromise` lines, with no blank line and no set block.
- The `bounds:` line ends with `; permissions: every escalation, conditions on the source network only` in `compromise` when the model has a permission set or a `cannot`, and in `verify` when it has a `cannot`.
- An unmet `cannot` makes the exit code 1. A `cannot` is never `not decided`, but with `.withFootholds(n)` or when a deadline stops it.
- Two warnings name a `cannot` whose subject decides it before any statement is read (P46): `VacuousSubject`, a component that runs as no set (without `.withFootholds`) or a pattern of which `.except` leaves no subject (`met`), and `HeldFromStart`, a `"hold"` whose target names a set held from the start (`unmet`; a pattern leaves those sets out since P47). They do not change the exit code.

#### A pattern as the subject

<!-- constrained-by ./permission-questions.md#output-and-diagnostics -->

An unmet `cannot` with a pattern as its subject first prints every subject that reaches the target, then the chain of the first one. The sets come first and then the components, each in name order. This is from `samples/permissions/duties.infra`:

```text
cannot("*", "delete", Ledger) except Admin: unmet
  reached by CiDeploy, Console
  CiDeploy assumes Admin
  Admin deletes Ledger

cannot("*", both(write(Repo), write(Prod))) except Admin: unmet
  reached by CiDeploy, Console, Runner
  CiDeploy assumes Admin
  Admin writes Repo
  CiDeploy writes Prod
```

- The methods are printed as `except`, `besides`, `from`, whatever order the model writes them in, with the names in the order written.
- The chain of a `both` has the steps to every deed, then the deeds in the order written. A line that two deeds share is printed once.
- The chain is the one that the check of that subject alone prints.
- **`--smt2`:** each subject has a formula of its own, shared by every check that sends from the same place. From anywhere it is `<Set>.smt2`, the file of the set's block, or `<Component>.smt2`. From a network it is `<Subject>-from-<Network>.smt2`. `cannot-<i>.smt2` says in comments which file answers for each subject, then holds the formula that the chain is read from. When the check is met there is no chain, and the comments are all it holds. Subjects that start with the same sets share the file of the first one.

#### `can`

<!-- constrained-by ./permission-questions.md#decision-1-what-can-claims -->
<!-- constrained-by ./language-reference.md#permission-sets -->

The verdicts of `can` come after those of `cannot`, in source order, each with its reason. This is from `samples/permissions/breakglass.infra`:

```text
can(Operator, "delete", Db) from Office: met
  Operator assumes Glass
  Glass deletes Db

can(Operator, "delete", Db): unmet
  Operator does not delete Db from Private, elsewhere

can(Operator, "write", Db): unmet
  Operator does not write Db
  an attacker reaches it, as `cannot` reads the model:
    Operator assumes Glass from Office
    Glass grants Glass
    Glass writes Db

can(Dba, "write", Db): not decided
  rests on the route to Db from Private, elsewhere, which the model does not prove

can(Auditor, "read", Db) from Office: not decided
  rests on Auditor.allow: read(Db)
```

- **`met`** prints the chain, one step per line. Where the places differ in their chain, each chain stands under a line `from N, M:`.
- **`unmet`** prints which member of the target fails and from which places. When an attacker with the same subject reaches the target, the chain that the `cannot` of it would print follows, indented. Search for the reasons and this chain comes after every verdict, so a deadline costs a reason before it costs a verdict.
- **`not decided`** prints a line `rests on ...` for each thing that has to be settled, and none can be left out. There may be another such list. The lines are:
  - `Owner.field: statement`, a mark;
  - `the account of X, which the model does not give`;
  - `whether the owner of X lets in a set of another account`;
  - `the route to X from N, which the model does not prove`;
  - `which key the data of X is under`;
  - with `.during`: `what has to be up to use X, which the state does not show`; `what X requires, which the state does not show in full`; `whether the data of X can be reached while it is down`; `whether X is up: the scenario names it, and it has no event of its own`;
  - `a target: the check names none`;
  - `what the import did not say: ...`, with the declarations that have a `terraform` address and no `marked: true`.
- **`during S`** follows the check. An `unmet` that is due to the outage names what is down, of which nothing can be left out, and the way that works once that is up. An attacker's chain is not printed there. This is from `samples/permissions/outage.infra`:

  ```text
  can(Operator, "delete", Db) during LoseIdp: unmet
    Operator does not delete Db while Az1 is down
    with that up:
      Operator deletes Db

  can(Backup, "read", Db) during LoseDb: not decided
    rests on whether the data of Db can be reached while it is down, which the model does not say
  ```

- **`takes X as denying nothing, as `noUnseenDenials` of A says`** follows the chain or the list when the verdict needs the claim of an account.
- The `bounds:` line ends with `; can: by the rights the model writes, not that the call succeeds (quotas, deletion protection and passwords are not read)` when the model has a `can`. With a `.during` it adds `; during: what is degraded counts as up, and a standby as soon as the primary is down, before `switchover` has passed`.
- The exit code is 0 for `met`, 1 for `unmet` and 2 for `not decided`, as everywhere. A check that a deadline stops is `not decided`, never `met`. With `--smt2`, `can-<i>.smt2` holds the queries of the check with the answers taken.

#### Who reaches a target

<!-- constrained-by ./permission-questions.md#decision-6-a-pattern-as-the-subject-and-who-can-reach-x -->

`infracle compromise <path> --who NAME` answers the question without a check. For a component or a role (any member) it prints who reads, writes and deletes it. For a permission set it prints who comes to hold it.

```text
who reaches Ledger "ledger"
  read: Admin, CiDeploy, Console, Operator, Viewer
  write: Admin, CiDeploy, Console
  delete: Admin, CiDeploy, Console
```

- Each name is a subject of `"*"`, on its own and from anywhere: every permission set without `createdBy`, and every component that runs as two sets or more, or as a set with `createdBy`. The list of a deed is the one that `cannot("*", "deed", NAME)` prints. `none` stands for an empty list.
- Nothing else is printed but the `bounds:` line and the diagnostics. No check is judged, so the exit code is 0, or 1 for an error in the model or a `NAME` that is no component, role or permission set.

## diagram

<!-- constrained-by ./diagram.md -->

`infracle diagram [--view placement|network|architecture] <path>` writes the model's Mermaid `flowchart` to standard output, with single points of failure marked. How the diagram is built and its rules are in [diagram.md](./diagram.md).

- `--view` is `placement` (default), `network`, or `architecture`. `architecture` is the diagram for reviews and documents. It connects parts in the order of the request's path and draws single points of failure at two strengths ([architecture view](./diagram.md#architecture-view)). It accepts neither `--basis` nor the other computation flags, because single points of failure depend on the structure alone.
- Standard output has only the diagram. It has no `bounds:` line and no Markdown fence. Diagnostics go to standard error.
- If the model has an error, the command prints the same diagnostics as `check`, prints no diagram, and exits 1. If there are only warnings, it prints the warnings and then the diagram, and exits 0.
- If the single-point-of-failure computation exceeds the BDD node limit, the command prints the reason, prints no diagram, and exits 2.

This is the placement view of `samples/failover/failover.infra`.

```text
flowchart TB
  %% infracle diagram --view placement
  %% single points of failure: none
  subgraph Az1["Az1<br/>zone a"]
    Db1["Db1<br/>db primary"]
  end
  subgraph Az2["Az2<br/>zone c"]
    Db2["Db2<br/>db standby"]
  end
  Database(["Database<br/>db<br/>failover, 1 of 2"])
  Orders[["Orders<br/>orders"]]
  Db1 -->|primary| Database
  Db2 --> Database
  Orders --> Database
  classDef spof stroke:#c00,stroke-width:3px
```

## not decided

When the tool cannot decide a verdict, the verdict word is `not decided (reason)`. These are the reasons beside those of [compromise](#compromise). `impact` uses the same reasons.

| Reason | Meaning |
|---|---|
| `no figure for A, B` | A basic event in the service's support lacks a figure the basis needs. It is not treated as 1.0 |
| `FailoverRateMissing: R: E has no mtbf` | The basic event E that stops the primary of role R has no `mtbf`, so no fault rate can be computed. The verdict is not decided from a partial sum |
| `PlacementsDisagree: depends on where P is; unmet with P in Z` | The verdict is not the same in every place that the `oneOf` of P allows. The example is a placement where it is unmet, or not decided ([unknown-placement.md](./unknown-placement.md#the-checks)) |
| `ZoneNotDeclared: P may be in a zone that the model does not declare, which has no figure` | The `oneOf` of P names a region, so P may be in a zone without a figure. A verdict that needs a figure of every placement is not decided |
| `TooManyPlacements: ...` | The components with `oneOf` can be in over 4,096 places together, and the check or the figure has to try each |
| `PlacementOpen: ...` | A property reaches a component with `oneOf` |
| `BDD node cap N exceeded` | The BDD node count exceeded the limit |
| `RateMissing: A, B` | The outage frequency needs `mtbf` and `mttr` of the basic events A and B in the service's support, and one of them is missing. `estimate` is no substitute |
| `NoRatesUnderSla` | `--basis sla` has no fault rates, so the outage frequency cannot be computed |
| `VacuousUnderSla: E absorbed by A, B` | Under `--basis sla`, the event E that an assertion faults is hidden, covered by the `sla` nodes A and B in the service's circuit. The tool does not print anything that reads as `met`, because that would make an unchecked configuration look checked. It is also `not decided` when the remaining circuit shows `unmet`. Several events are separated by `;` |
| `RepairUnbounded: E, F; mean recovery T from mttr` | A `meetsRto` verdict depends on the repair of events E, F without `maxRepair`, or on the restore of backups E, F without `maxRestore`. It waits for an unbounded time, so it is neither met nor unmet. `mean recovery` is a reference value computed from `mttr`. It is omitted when a needed `mttr` is missing |
| `MaxLagMissing: R fails over to S, replication async with no maxLag` | A `meetsRpo` loss is a failover to the standby S of the `async` role R, which has no `maxLag`, so the loss has no bound. A known loss over `rpo` makes the verdict `unmet` instead |
| `NoDataRole` | The `meetsRpo` service reaches no role with `replication` through hard dependencies. There is no data to compute a loss from, so it is not met |
| `state cap N reached` | The property search reached the state limit N and found no counterexample. A counterexample may lie in states it did not reach, so the verdict is not `met`. If a counterexample is found before the limit, that verdict takes priority |

Even when availability is `not decided`, the cut sets and assertions that depend on the structure alone are printed.

## Examples

```text
$ infracle verify samples/checkout/checkout-fixed.infra
$ infracle avail samples/checkout/checkout-fixed.infra --basis sla
$ infracle cuts samples/checkout/checkout.infra --max-cut 2
$ infracle impact samples/checkout/checkout-fixed.infra --basis sla
$ infracle check models/
$ infracle verify samples/failover/failover.infra --faults 2
$ infracle verify samples/failover/failover-fenced.infra --state-cap 3
$ infracle paths samples/network/shop-network.infra
$ infracle cuts samples/network/shop-network-split.infra
```

The 2nd computes availability from the contract floors alone. It does not meet the SLO, so the exit code is 1. In `verify` on the same basis, an assertion that faults a zone becomes `not decided (VacuousUnderSla: ...)`. If the model has no SLO and nothing else is unmet, that assertion alone makes the exit code 2. The 4th computes the blast radius and importance from the contract floors alone. Events covered by a contract are `not decided`, so the exit code is 2. The 6th sets the number of faults to 2 for properties without `.faults(n)`. In the 7th, the state limit is 3, so both properties are `not decided`, and the exit code is 2. The 8th prints the paths of each flow in the network example. The 9th prints the minimal cut sets of the services and flows in the variant that splits the dedicated line across 2 sites.

## impact

`infracle impact <path>` prints an importance table per service and a blast radius table for the whole model. The first `bounds:` line and the diagnostics are the same as in other commands. `verify` prints the same tables. The importance table goes at the end of each service section. The blast radius table goes after all the service sections.

```text
service Checkout "注文確定"
  importance (Birnbaum), by I(e) descending:
    PayGw  I(e)  99.98911%  gain   0.04999%  switchover share   0.00000%
    Lb     I(e)  99.94411%  gain   0.00500%  switchover share   0.00000%
    ...
    Az1    I(e)   0.20918%  gain   0.00010%  switchover share   0.00009%
    ...
    Db1    I(e)   0.09544%  gain   0.00005%  switchover share   0.00042%

blast radius (one basic event down at a time):
  Az1: down -; degraded Checkout
  Db1: down -; degraded -
  Dns: down Checkout; degraded -
```

- The importance table has one line per basic event in the service's support. It is sorted by `I(e)` descending, and by name on ties.
- `I(e)` is the Birnbaum importance `A(e up) - A(e down)`. It fixes the event as up or down in the same BDD as the other events and computes it as an exact rational. `A = A(e down) + p_e × I(e)` holds.
- `gain` is the availability increase if the event never failed, `A(e up) - A`. It equals `I(e) × (1 - p_e)`.
- `switchover share` is the part of the `switchover term` that this event causes. It is the frequency of transitions where the event's fault stops the primary, the service stays up once the standby serves, and the switchover stops it, times `switchover`, summed across roles. The sum over all events is the `switchover term`. It is not included in `I(e)`. A member of a failover role has a small `I(e)` and a large `switchover share`, because another member takes over. Without `failback`, the share splits between the members by the time each serves.
- Percentages have 5 decimal places and are rounded on the exact rational.
- The blast radius table has one line per event, in name order. For each event, it lists in name order the services that go down (`down`) and the services that are degraded (`degraded`) when only that event breaks. If there are none, it shows `-`. A service that neither goes down nor degrades appears in neither column. The verdict is the same as `survives` for a scenario that faults only that event. A role with `degradedBelow` marks the services that depend on it as `degraded` in the row of an event that takes it below its spare count.
- The events are all fault domains, components, and links, plus the networks that have figures. With `--basis sla`, roles with `sla` are also added. The service columns of the table hold services only. Flows are not listed.

With `--basis sla`, an event covered by an `sla` node in the service's circuit is `not decided`. In the importance table, these appear in name order after the numeric lines. In the blast radius table, the service's line appears indented under the event's line.

```text
    Az1       not decided (VacuousUnderSla: Az1 absorbed by App1, Database, NatA)
  Az1: down -; degraded -
    Checkout: not decided (VacuousUnderSla: Az1 absorbed by App1, Cache, Database, NatA)
```

A service whose availability is `not decided` prints the single line `  importance: not decided (reason)` in place of the table. The reason is the same as for availability. Only the `switchover share` of an event without `mtbf` becomes `not decided (FailoverRateMissing: ...)` within that line. If there is a `not decided`, the exit code is 2.

## cost

`infracle cost <path>...` adds the monthly price of the parts (`monthlyCost`) to the expected cost of downtime (`downtimeCost` per hour times the unavailability of each service over a 730-hour month), for each model and side by side. It takes only `--basis` and `--bdd-nodes`. A price or a figure that is missing is `not decided` with the names, never 0. The exit code is 1 if any model has an error, else 2 if any figure is `not decided`, else 0. There is no verdict. The computation, the missing figures, and the output are in [cost.md](./cost.md).

## presets

`infracle presets [<module>]` lists the built-in `interface`s that `import` can read. Without a module, it lists all modules. It reads no model and prints no `bounds:` line.

```text
<module>.<Id>  extends <Type>  "<label>"  <field>...  source = "<source>"  asOf = "<date>"
```

Example:

```text
aws.Ec2Instance  extends Component  "EC2 単一インスタンス"  type: "vm"  sla = 99.5  in: Zone  source = "https://aws.amazon.com/compute/sla/"  asOf = "2026-12-03"
```

- One `interface` is one line. They are in module order, then file order.
- `<field>` is a default `name = value` or a constraint `name: constraint`. Fields appear in the order written, except `label`, `source`, and `asOf`. `source` and `asOf` come last. The label comes right after `extends`.
- If there is no `interface`, the output is `no built-in interfaces`. The exit code is 0.
- A name that is not a built-in module prints the reason to standard error and exits 1.

## import terraform

<!-- constrained-by ./terraform.md#mapping-table-t1-aws -->
<!-- constrained-by ./terraform.md#t3-gcp -->
<!-- constrained-by ./cloudflare.md#c2-generation-from-terraform -->
<!-- constrained-by ./compromise.md#s2a-generation-from-aws -->
<!-- constrained-by ./compromise.md#s2b-generation-from-gcp -->
<!-- constrained-by ./terraform-flow.md#what-the-command-adds -->

`infracle import terraform <state.json> [-o <file> [--check]] [--guardrails <state.json>...]` writes a skeleton model to standard output from the JSON that `terraform show -json` prints for a state. It reads no model and prints no `bounds:` line. The supported resources, the declarations it generates, and the decisions it makes are in [terraform.md](./terraform.md), and for Cloudflare in [cloudflare.md](./cloudflare.md#c2-generation-from-terraform).

```text
// generated by infracle import terraform from shop.tfstate.json
import { Ec2Instance, InternetGateway, NatGateway, RdsMultiAz, SiteToSiteVpn, Subnet, Vpc } from "aws"

const ApNortheast1: Region = { label: "ap-northeast-1" }
...
const SubnetPrivateA: Subnet = { label: "aws_subnet.private[\"a\"]", in: ApNortheast1a, partOf: VpcShop, routes: { default: NatGatewayNatA, Cidr192_168_0_0_16: VpnConnectionOnprem }, terraform: "aws_subnet.private[\"a\"]" }
...

// note: aws_dx_connection.ty2: no private virtual interface reaches a VPC; no link is written
// note: aws_subnet.private["a"]: route 192.168.0.0/16 -> aws_vpn_gateway.vgw: aws_vpn_connection.onprem is the gateway's only connection; that it carries the route is assumed
```

- Line 1 is a `// generated by` line with the name of the source file (without its directory), followed, when the import read a generated table, by the tables and their fetch dates (`, read with the AWS managed policies fetched 2026-12-21 and the Google Cloud predefined roles fetched 2026-12-21`; [managed-templates.md](./managed-templates.md), Decision 4). Next come the `import` lines, one per module, for only the types used. The order is `aws`, `gcp`, `cloudflare`. If no type is used, there is no `import` line.
- The resources it reads are those of AWS (T1, T2, and the S2a security groups and load balancer targets), Google Cloud (T3, and the S2b firewall rules and forwarding rule targets), and Cloudflare (C2). One state may contain any of them.
- Declarations are written in this order: regions, zones, Direct Connect locations, `Internet`, resources. `label` is first and `terraform` is last. A declaration with no resource (a network for a destination CIDR, a peer VPC that is not in the state, a Cloud SQL HA member) has no `terraform`. A destination-CIDR network has `cidr`. A VPC network and a global load balancer have no `in`, and a global load balancer has `scope: "global"`. Cloudflare declarations come after AWS and Google Cloud ones. A zone edge role and an origin component that is not in the state have no `terraform`. An origin that is not in the state has `address`. After those come these declarations, which end the file: the `Firewall`s of AWS security groups (in state order), the `Firewall`s of Google Cloud firewall rules (in state order), the `Firewall`s of the networks' implied denies (in state network order), and the components of the external sources that the rules allow (in CIDR string order, shared by both clouds) ([compromise.md](./compromise.md#generation), [S2b](./compromise.md#s2b-generation)). A part's `guardedBy`, `forwardsTo`, `keepsSource`, and `passthrough` come before `fulfils`, and its `runsAs` after it.
- For a state with IAM, the file ends with the `Account` declarations and the `PermissionSet`s: IAM roles and users, then service accounts, in state order, then the created sets, then the identities outside the state in name order, with the `Opened…` sets of P50e among them ([P45](./terraform.md#permission-sets-p45), [P47](./grant-scope.md)). A set writes `allow` always, `deny` when it has one, `policies` when a document holds a deny (each such document a `Policy` declared before the set), `trusts` as a list, `account`, and `anyone` or `createdBy` when they apply; a service account writes no `trusts`. Components of a state with IAM carry `account`, and those with a policy of their own `shareable: true`. A KMS key writes `admits` when its key policy is read whole, and a store with a customer key `encryptedWith`. A secret writes `unlocks` with the logins it holds, and one that a database names and the state holds no resource of is a component without `terraform`; no value of a secret is ever printed ([P50d](./data-policies.md#implemented-p50d)). A state that holds a bucket, table, secret, key, queue, topic or function gets these declarations without IAM too ([P50](./data-policies.md#implemented-p50a-and-p50b)).
- On a `Component`, a `PermissionSet`, a `Policy` and a `Guardrail`, `marked: true` comes just before `terraform`. What the state does not prove is written `.uncertain()` or `uncertain(X)`, and what no state shows is a `Guardrail` whose name starts with `Unread` (P52b, [iam-import.md](./iam-import.md#marks-p52b)). No other command answers differently for them, but for [`uncertain(Internet)` in `attaches`](./network.md#attachments-that-may-be-missing), which no flow uses (P62).
- The end has `// note:` lines for things such as routes that were not copied, and `// not modeled:` lines for managed resources that are not in the mapping table and for DNS records that Cloudflare does not proxy. Cloudflare `// note:` lines come after the AWS and Google Cloud ones. The S2a `// note:` lines (security groups and listeners) come after those. The S2b `// note:` lines (forwarding rules, firewall rules, and rules that apply to instances and templates) come next, then those of S3b and S3c, then the entries of load balancers. The notes of the permission sets come last. Since P46 a set whose statements name a service with no row of the action table, or a GCP role that holds no permission of it, says so in one note, and so does a managed policy of the table that gives nothing ([P46](./iam-import.md#implemented-in-p46)).
- It prints nothing else to standard output. The same state gives the same bytes.
- A JSON that is not a state (including `plan` JSON), an unreadable file, a state that lacks an attribute the generation rules need, and a GCP zone name that does not end in `-<letter>` print the reason to standard error and exit 1. Nothing goes to standard output.
- If `<state.json>` is `-`, the command reads standard input. The source name on line 1 is `standard input`.
- `-o <file>` writes to `<file>` instead of standard output. It writes only when generation succeeds, so on failure `<file>` stays as it was. If `<file>` exists, is not empty, and its first line does not start with `// generated by infracle import terraform`, the command does not write and exits 1.
- `--check` works only with `-o`. It writes nothing. It exits 0 if the generated output equals `<file>` from line 2 onward, and 1 if it differs or `<file>` does not exist. For a file from before the import wrote marks (P52b) the message says so. Usage is in [terraform-flow.md](./terraform-flow.md).
- `--guardrails` takes one or more states that hold the guardrails of this one, usually the organization's. Of each, the organization's structure, SCPs, RCPs and delegation policy, GCP deny policies and the projects and folders are read (`aws_organizations_*`, `data.aws_organizations_policies_for_target`, `google_iam_deny_policy`, `google_project`, `google_folder`), and the IAM that may lift them, with the same rules as the imported state's (`aws_iam_*`, `google_service_account`, and the `_iam_` resources of service accounts, projects, folders and the organization). The rest is left out; the IAM of other resources is named in a `warning:` line on standard error. The `n`th state's resource at an address the imported state has is read as `module.guardrails_<n>.<address>`, and its AWS role, user or group with the name of one of the imported state's as `<name>.guardrails_<n>`, each with a `warning:` line. Line 1 still names the imported state alone ([guardrail-import.md, Decision 14](./guardrail-import.md#decision-14-guardrails-held-in-another-state)).

## drift

<!-- constrained-by ./terraform.md#drift-check -->
<!-- constrained-by ./terraform.md#drift-check-in-t3 -->
<!-- constrained-by ./cloudflare.md#c2-drift-check -->
<!-- constrained-by ./compromise.md#drift-check -->
<!-- constrained-by ./compromise.md#s2b-drift-check -->
<!-- constrained-by ./iam-import.md#drift -->

`infracle drift <path> <state.json> [--guardrails <state.json>...]` prints the differences between the model and the state for declarations that have a `terraform` item. `<path>` is a `.infra` file or a directory. The compared items and the meaning of the diagnostics are in [terraform.md](./terraform.md#drift-check).

```text
bounds: declarations with a `terraform` address, compared on in, partOf, attaches, between, entersAt, the routes the state proves, the zones and attachments of a role's parts, the target groups a component fulfils and the targets a load balancer requires; no figure is read
samples/terraform/generated.infra:14:7: error[DriftMissing]: `NatGatewayNatA` writes terraform `aws_nat_gateway.nat["a"]`, which the state does not have
```

- Only for a model with `resistsCompromise` or a `cannot` with footholds, the command also compares a firewall's `allowsAll` and `allows`, a component's `guardedBy`, a load balancer's and forwarding rule's `forwardsTo`, `keepsSource`, and `passthrough`, and a channel's `senders`, `sendersAll`, `sendersUnread` and `deliversTo`. The channel of the calls of a function or of a Cloud Run service, `<Function>Calls`, has no `terraform` and is compared by its `label` (P54b, P54d), also for a model with `cannot` or `can`; one that the model lacks is `DriftUnmodeled`. Where the state does not show who else sends, an `override` that says it is no difference, and `noUnseenCallers` is not compared. It reports as `DriftUnmodeled` every security group and every enabled inbound allow rule that no declaration writes ([compromise.md](./compromise.md#drift-check), [S2b](./compromise.md#s2b-drift-check)). If a rule in the state does not become a `Firewall` (disabled, deny, or egress) but the model writes it as a `Firewall`, the diagnostic is `DriftKind`. For a model without `resistsCompromise`, a firewall with `terraform` is compared only for whether it is in the state. The `bounds:` line is the same in both cases.
- Only for a model with `cannot` or `can`, or a `resistsCompromise` with `.withPermissions()`, the command also compares a permission set's `allow`, `deny`, `trusts`, `account` and `policies`, a `Policy`'s `allow`, `deny` and `account`, and a component's `runsAs`, `shareable`, `encryptedWith`, the `unlocks` of a secret, the `admits` of an `aws_kms_key` and, for one with a policy of its own, `account`. What a set `requires` is not compared, since no state holds it. A set with `terraform` is compared by address; a set without it, with the identity of the same `label`. A set gives one `DriftMismatch` at most, its fields joined by `; ` ([iam-import.md](./iam-import.md#drift)). A `Guardrail` is compared on `deny`, `allow`, `bounds`, `over` and `managedFrom`, by address and label, since the guardrails of one attachment, or a boundary and its role, share an address: one the state no longer makes is `DriftMissing`, one no declaration names is `DriftUnmodeled` with its label. Without either check the fields are not compared, but `DriftMissing` and `DriftUnmodeled` still are, as for sets. `--guardrails` reads the same extra states as `import terraform` ([guardrail-import.md, Decision 15](./guardrail-import.md#decision-15-drift-of-guardrails)).
- For the same models, the marks are compared as well (P52b): a right that the model proves and the state does not is a `DriftMismatch`, and so is the reverse. An `override` may settle what the state does not prove. A generated guardrail `Unread...` that the model lacks is `DriftUnmodeled`. Of a declaration without `marked: true` no mark is compared, and the output ends with a line that starts with `note:`. It counts such declarations and names the command that writes the file again. The exit code does not change ([iam-import.md](./iam-import.md#drift-of-the-marks)).
- The first line is the `bounds:` line. Next come the `check` diagnostics (model errors and warnings). If the model has an error, the command prints the diagnostics and exits 1. It does not compare differences.
- Then come the drift diagnostics. `DriftMissing`, `DriftMismatch`, and `DriftKind` are errors with the declaration position (`path:line:col`), in source order. There is one per declaration. `DriftKind` also appears when the type the state selects and the declared type do not match, for the type pairs that generation selects by attribute: Transit Gateway Multi-AZ, GCP instance machine family, load balancer Tier, Cloud SQL HA edition, and Cloudflare zone plan. It also appears for a role that writes a Cloudflare DNS record, when that record in the state no longer creates the role (for example, when proxying stopped).
- `DriftUnmodeled` is a warning. It is a diagnostic about a state resource, so its position is the state file. The form is `<state.json>: warning[DriftUnmodeled]: ...`. It follows the errors, in state order.
- If there is no drift diagnostic, the command prints a blank line and `ok` and exits 0. `check` warnings alone do not change the exit code.
- If there is even one drift diagnostic, the exit code is 1, even for warnings alone.
- An unreadable state, `plan` JSON, or an unreadable model prints the reason to standard error and exits 1.
- If `<state.json>` is `-`, the command reads standard input. A diagnostic attached to the state file uses `standard input` in place of the path.

## lsp

<!-- constrained-by ./lsp.md#scope -->

`infracle lsp` runs the language server (LSP) for editors on standard input and output. It takes no arguments. It runs until the client sends `shutdown` and `exit`, then exits with code 0. It sends the same diagnostics as `check`. It answers go to definition, find references, hover, outline, completion, and rename, and it reads change notifications for `.infra` and `MODEL` files on disk. Calling the command `infracle.verify` shows the `verify` verdicts on the lines that have them. The behavior and scope are in [lsp.md](./lsp.md).

## MODEL

<!-- constrained-by ./lsp.md#model-scope -->

A file named `MODEL` marks its directory as one model. The CLI, the language server, and `scripts/snap.sh` all read this marker. They do not read its contents. The `MODEL` files in the samples hold a description of the directory.

- The language server walks up from the opened file to the first directory that has a `MODEL`, and resolves the `.infra` files under it as one model. A library (a file with `export interface` that declares and checks nothing, [import.md](./import.md#libraries-and-model-members)) is resolved first as a single file, even if it is under a `MODEL`. A file that exports and also declares or checks is a member.
- `scripts/snap.sh` runs the samples with each directory that has a `MODEL` as one target, and each other `.infra` file as its own target.
- The CLI reads only a directory with a `MODEL` as one model. If you pass a directory without a `MODEL`, it does not read it. It prints `error: <dir> has no MODEL file: ...` and exits 1. This prevents mistaking a directory like `samples/checkout/`, which holds variants of one design (each an independent model), for a single model. Pass variants one file at a time.
- A directory under a model directory that has its own `MODEL` is a separate model. The outer model does not read the files under it. This matches how the language server picks the model of a file by the nearest `MODEL`. Both collect files with the same function (`infracle_lsp::workspace::model_files`).
- When collecting files, the tool follows symbolic links. A link to a directory outside the model is also followed, and the files under it are read as members.
  - A link that points to the directory being walked, or to a directory above it, is not followed. The current directory lies below it, so following it would keep reading the same directory. The skipped link is not reported.
  - If two paths reach the same file, it is read once, as the first one in path order.
  - A `.infra` path that cannot be read, such as a link to a file that is gone, is still a member. The CLI prints `error: cannot read <path>: ...` and exits 1, so the model is never checked without it. The language server loads it empty and reports `UnknownModule` ("cannot read") on that path, an error, so the editor does not show the model clean either. A link with another extension is not a member and is not reported.
