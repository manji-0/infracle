# Key infrastructure design metrics and the scope of checking

<!-- constrained-by ./design.md#core-semantics-basic-events-and-the-structure-function -->
<!-- constrained-by ./design.md#out-of-scope -->

This document lists the main metrics used in infrastructure design reviews. For each one, it sets how far an infracle model can check it. Missing metrics are added to the language and the checks in stages.

## Goal

A design review needs numbers or verdicts for these questions. The goal is to answer all of them from the model.

- How much downtime? (availability, outage count and length)
- What failure causes downtime? (single points of failure, redundancy, blast radius)
- How fast does it recover? (RTO)
- How much data is lost? (RPO)
- Can data corrupted by a bad write be restored from a backup? (logical corruption and retention)
- Where does a change help most? (importance)

The list covers only reliability metrics that follow from combinations of failures. Performance and scalability from the non-functional requirements list are out of scope. Cost is a sum over the answers above, not a new reliability metric, and `infracle cost` computes it ([cost.md](./cost.md)). [Metrics out of scope](#metrics-out-of-scope) gives the reasons.

## Metrics and status

| Metric | Question | Status | Stage |
|---|---|---|---|
| Availability and SLO | Does the expected availability meet the SLO? | `avail`. It computes both bases and gives a verdict on the SLO | done (P1) |
| Error budget | Does the expected downtime fit the SLO's allowance? | `avail` prints the expected downtime and the allowance | done (P1) |
| Single points of failure and redundancy | How many failures cause downtime? Which parts stop the service alone? | `cuts`, `tolerates(S, n)` | done (P1) |
| Zone and region failure tolerance | Does a given failure cause downtime? | `survives`, `tolerates(S, n).over("level")` | done (P1) |
| Failover correctness | Can writes go to two places? Does it recover without repair? | `singleActive`, `recovers`, `always` | done (P3) |
| Capacity degradation | When redundancy is lost, can we tell "running but with no margin"? | Implemented (`degradedBelow`) | P4 |
| Blast radius | When a part fails, which services stop and which degrade? | `impact` prints, per basic event, the services that stop and the services that degrade | done (P7) |
| Importance | Which part's improvement raises availability most? | `impact` prints, per service, the Birnbaum importance, the gain from an improvement, and the failover-term share | done (P7) |
| Outage frequency and length | How many outages a year? How many minutes does one last on average? | `avail` prints outages per year, the mean length, and the split between structure and switchover, and compares them with `maxOutages` | done (P8) |
| RTO | How long until a given failure is recovered? | `meetsRto(S, Sc)` computes the recovery time from `maxRepair`, `maxRestore`, and `switchover`, and compares it with the `rto` of `Service` | done (P9) |
| RPO | How much time's worth of data does a given failure lose? | `meetsRpo(S, Sc)` computes the loss from `replication`, `maxLag`, `backupInterval`, and the `destroys` clause, and compares it with the `rpo` of `Service` | done (P10) |
| Logical corruption and retention | Can data corrupted by a bad write be restored? How much is lost and how long does recovery take? | The `corrupts`, `maxDetection`, and `retention` clauses let only backups that survive until detection count; `meetsRpo` and `meetsRto` compute the loss and the recovery time | done (P11) |
| Cost | What does a design cost per month, parts and downtime together? | `cost` adds `monthlyCost` of the parts to the expected downtime times `downtimeCost`, and compares models | done (P26) |

## Metrics out of scope

These metrics are not quantities that follow from combinations of failures, so the language does not handle them.

- **Latency and throughput.** They need a load and queue model. The failure structure function does not determine them.
- **Cascading failures, planned outages, and correlated failures outside the domains.** These stay out of scope, as in "Out of scope" in [design.md](./design.md#out-of-scope).

## Plan by stage

<!-- constrained-by #metrics-and-status -->

Each stage builds on the existing structure function and BDD. When a number is missing, the verdict is `not decided`. Missing numbers are never filled by guessing.

### P7 Blast radius and importance

The implementation is `Analysis::importance` and `Analysis::blast_radius` in `crates/infracle-core/src/analysis.rs`. The output format is in [cli-reference.md](./cli-reference.md#impact). The stage follows the policy below. Points the implementation had to interpret are in "Points interpreted in P7" at the end of the section.

- The new command `infracle impact` lists, for each basic event, the services that stop and the services that degrade when that event fails alone. It is the same as evaluating `survives` for every event.
- Importance is the Birnbaum importance `I(e) = P(S works | e works) - P(S works | e fails)`. The BDD computes it exactly. The larger the value, the more an improvement of the event raises availability.
- Under the structure function alone, the importance of a failover primary is nearly 0, because the standby takes over. In practice, a primary failure costs `switchover` of downtime whenever the service stops while the role switches. So the importance table has a separate column for the part of the `avail` failover term that the event causes.
- Under `--basis sla`, an event absorbed by a contract is `not decided` (`VacuousUnderSla`) in both blast radius and importance.
- No new numbers are needed. A model for which `avail` can be computed also gets importance.
- Check: for every event, `A = A(e fails) + p_e × I(e)` holds as a rational number, and `A` equals the `avail` value. The blast radius equals a brute-force `survives` run.
  - Unit tests in `crates/infracle-core/src/analysis.rs` check the identity for every event of every service in every sample, on both bases.
  - For the blast radius, the test builds, per event, a model that adds a scenario with that single event in `fails` and a `survives` assertion. It compares the result with the `impact` table. This is `crates/infracle-cli/tests/impact.rs`.
  - `prototype/infracle_proto.py` computes importance independently by enumerating all states. `scripts/gen-oracle.sh` writes the result to `crates/infracle-cli/tests/oracle/`. The test compares it line by line with the `verify` output.

#### Points interpreted in P7

- **Event range.** The blast radius table has one row for every fault domain and component. Under `--basis sla`, roles that have `sla` also get rows, because a contract folds a role into one basic event. A scenario cannot fail a role, so role rows cannot be checked against `survives`.
- **`not decided` under `--basis sla`.** The absorption test is the same as for `survives`. The blast radius uses a circuit that treats soft dependencies as hard. Importance uses a circuit with hard dependencies only. An event still in the circuit counts as absorbed if a contract covers another path, because the circuit underestimates the event's effect.
- **Importance of absorbed events.** An event that is not in the service's support still gets a row in the importance table if it was absorbed. The row reads `not decided (VacuousUnderSla: ...)`. These rows follow the numeric rows, in name order.
- **Other `not decided` cases.** For a service whose availability is `not decided`, the output has no table, only one line with the same reason. When an event has no `mtbf`, the failover-term share cannot be computed. Then only the `switchover share` column of that row is `not decided (FailoverRateMissing: ...)`. `I(e)` and `gain` are still printed.
- **Gain.** The gain from making an event perfect is `A(e works) - A`. It equals `I(e) × (1 - p_e)` and is printed as a probability.
- **`switchover share`.** It splits the `avail` failover term into per-event shares. The sum over all events equals the term. It is not part of `I(e)`. It is a separate column.
- **Exit code.** If the blast radius or importance has a `not decided`, the exit code is 2, as for `avail`. The same holds for `verify`.
- **Order.** Importance is sorted by `I(e)` descending, with ties in name order. The blast radius is in event name order, and its service lists are in name order.
- **Monotonicity.** The structure function is monotone, so `I(e) ≥ 0`. A unit test checks this.

### P8 Outage frequency and length

The implementation is `Analysis::outage_figures` in `crates/infracle-core/src/analysis.rs`. The design is in [outage.md](./outage.md). The output format is in [cli-reference.md](./cli-reference.md#output-format). Interpreted points are in "Points interpreted in P8" at the end of the section.

- A service's outage frequency is `Σ_e I(e) × w_e` plus `F_sw`, the number of outages caused by failover switchover. `w_e = 1 / (mtbf + mttr)` is the failure frequency of event `e`. It is not `1 / mtbf`, because an event can fail only while it is up. The mean outage length is the outage probability divided by the outage frequency.
- The frequency needs `mtbf` and `mttr`. If any event in the support lacks one, the frequency is `not decided` (`RateMissing`). `estimate` is not used.
- The `Service` clause `maxOutages` (outages per year) sets a target for `F + F_sw`.
- Check: the product of outage frequency and mean outage length equals the unavailability `(1 - A) + U_sw`.
  - `prototype/infracle_proto.py` computes the transition frequencies independently by enumerating all states. `scripts/gen-oracle.sh` writes the result to `crates/infracle-cli/tests/oracle/`, and the test compares it line by line with the `verify` output. The sample is `samples/checkout/checkout-outage.infra`.
  - `crates/infracle-core/tests/outage.rs` uses 300 random models. It checks that `F`, `F_sw`, and `U_sw` equal the brute-force transition frequencies as rational numbers. It also checks that frequency times mean equals the unavailability.
  - `prototype/outage_proto.py` checks the closed form of the switchover frequency against transition counting and a simulation that advances the chain in time (FO).
  - The same file reproduces the prototype numbers in [outage.md](./outage.md): 6.8262 structural outages, a mean of 32.6 minutes, and `A` of 99.95761%.
  - The three verdict values are shown by the `// expect` header of `checkout-outage.infra` and by `crates/infracle-cli/tests/outage.rs`.

#### Points interpreted in P8

- **Probability basis.** `I(e)` and `A` in the frequency use `mtbf / (mtbf + mttr)` for every event in the support. They do not use `estimate`, even for events that have it. When the value differs from `availability (exact)` in `avail`, a separate `avail. (mtbf/mttr)` row shows it. That row also appears when `avail` is `not decided`.
- **Switchover term.** `F_sw` is the frequency of transitions in which the service is up and one event's failure stops a failover primary, but the service does not stop once the standby serves, and is down while the role switches. For each event `e`, add `w_e × Pr[states in which that transition occurs]`. This counts transitions the same way as the structure term. Transitions that stop the service are counted only by the structure term. The formula is in [formal.md](./formal.md#availability-and-slo-verdict). Before FO, the term was the sum of `1 / mtbf` over events that stop the primary alone. It also counted the time while `e` was failed, and it counted transitions that stop the service twice, once here and once in the structure term.
- **Probability of `U_sw`.** The frequency side computes `U_sw` with the probability `mtbf / (mtbf + mttr)`. The `switchover term` of `avail` uses a probability on the same basis as availability, so the values differ if any event has `estimate`. For such an event, `w_e` is `estimate / mtbf` on the `avail` side and `1 / (mtbf + mttr)` on the frequency side.
- **Counting details for switchover.** `F_sw` is not 0 even when `switchover` is 0. If one transition stops the primaries of several roles, each role counts separately, as in the `avail` term.
- **Units and rounding.** One year is 8760 hours. Counts round to 2 decimal places and mean lengths to 1 decimal place in minutes. Rounding is done on the exact rational. The output example in [outage.md](./outage.md) writes the switchover mean as `1 min`, but the actual output is `1.0 min`.
- **When the count is 0.** If the structure count and the switchover count are both 0, no mean is printed. If only one is 0, no mean is attached to that breakdown.
- **`not decided` and the exit code.** A service with `maxOutages` is judged like `slo`: unmet is 1 and `not decided` is 2. If a service without `maxOutages` has a `not decided` `outages` row, the exit code does not change. Otherwise every existing sample without `mtbf` would exit with 2.
- **`--basis sla`.** The `outages` row and the `outage objective` row are both `not decided (NoRatesUnderSla)`.
- **Value of `maxOutages`.** It is a number greater than 0, and fractions are allowed. A string or 0 is `InvalidClause`. A negative number is a lexical error, `Syntax`.
- **`// expect`.** The entry `outages <Service> met|unmet|notdecided` reads the `outage objective` row.
- **Unchecked item.** The property that the mean outage time goes to 0 as `mttr` goes to 0 is checked only by a unit test with `mttr` equal to 0. The limit itself is not examined.

### P9 RTO

The implementation is `crates/infracle-core/src/recovery.rs`. The design is in [rto.md](./rto.md). The output format is in [cli-reference.md](./cli-reference.md#meetsrto). Interpreted points are in "Points interpreted in P9" at the end of the section.

- For each scenario, it computes the time until the service is back and compares it with the `rto` of `Service`. The assertion is `meetsRto(Service, Scenario)`. The role's switchover time is renamed `switchover`. Input and target do not share a name, for the same reason `sla` and `slo` are separate.
- The repair-time input is the clause `maxRepair`, separate from the mean `mttr`. `mttr` is a mean, not a bound. A verdict of met derived from a mean would read as a guarantee, so the verdict does not use it.
- `maxRepair` is written only for events whose repair you can promise yourself, such as an application VM. It is not written for cloud zones or managed services, so no vendor bound is invented.
- Take an event that destroys storage (`destroys`), where every data-holding member of a role with `replication` is lost. Repair alone does not recover it. Recovery waits for a backup that was not lost to come up, then restores in the time of the new clause `maxRestore`. A backup without `maxRestore` is an event without a bound, like one without `maxRepair`. With no backup, the role does not recover. If any member keeps its data, this rule does not apply and the old behavior holds.
- An event without `maxRepair` is bracketed by two times: `T_bound`, which treats it as never recovering, and `T_free`, which treats it as recovering at once. If `T_bound` is within the target, the verdict is met. If `T_free` exceeds the target, it is unmet. Otherwise it is `not decided` (`RepairUnbounded`).
- The structure is read on the `estimate` basis, as in the property checks.
- Check: a simulation that advances time and evaluates the state directly at each time matches the closed-form recovery time.
  - The Python prototype `prototype/rto_proto.py` compares both `T_bound` and `T_free` with the simulation, for every single event and every pair of events in the samples and for each scenario. It also checks monotonicity. The simulation visits only the times at which the state can change (sums of `maxRepair` and switchover). `scripts/gen-oracle.sh` writes the output to `crates/infracle-cli/tests/oracle/rto/`, and `crates/infracle-cli/tests/oracle.rs` compares it with the Rust values and verdicts.
  - In `crates/infracle-core/tests/cross_check.rs`, Rust uses 300 random models with 12 failure sets each. It compares both `T_bound` and `T_free` with a simulation written separately from the implementation. The models include failover roles, k-of-n roles, `in` chains, soft dependencies, and events without `maxRepair`.
  - The three verdicts are shown by the two samples in `samples/checkout/` and by `crates/infracle-cli/tests/rto.rs`.

#### Points interpreted in P9

- **Role renaming.** `rto` was renamed to `switchover`. No alias for the old name exists, so writing `rto` on a role gives `UnknownClause`. The diagnostic is now `SwitchoverMissing`. The headings in the `avail` output also changed, to `switchover term` and `avail. with switchover`, to fit the 24-character heading column. The column of the importance table is `switchover share`. Numbers, verdicts, state counts, and counterexamples are unchanged.
- **Time notation.** Output times use the largest unit that gives a count greater than 1: `60s`, `15m`, `4h`, `24h`. It writes `60s`, not `1m`, which matches the output examples in [rto.md](./rto.md).
- **Time for met.** If a failed event without `maxRepair` could be sped up, the result is `recovers within T`. `T` is the worst time, taking that event as never recovering. If every such event has `maxRepair` or does not affect the result, the result is `recovers at T`.
- **Time for unmet.** If a failed event without `maxRepair` could delay recovery, the result is `recovers no earlier than T`. `T` is the best time, taking that event as recovering at once.
- **Chain.** When several paths determine the same time, the output shows the shorter path, and if they tie, the earlier declared. When the time is 0 there is no chain, and the output is only `recovers at 0s`.
- **Events to wait for.** `RepairUnbounded` lists the failed events without `maxRepair` that can change the verdict alone, under a good choice of how the other events are split between recovering and not recovering. It omits events outside the service's support and events whose standby already takes over. With 13 or more failed events without `maxRepair`, it decides nothing and lists them all.
- **Mean recovery time.** The value attached to `not decided` is the recovery time that treats `mttr` as the repair time and a failed event without `mttr` as never recovering. It is printed if finite and omitted if the service never recovers.
- **`--basis`.** `meetsRto` gives the same output under `--basis sla`. `VacuousUnderSla` does not occur.
- **Restore time (a rule added after P10).** A restore from backup `B` takes `T(B) + maxRestore(B)`. If `B` is down, recovery waits for its repair and then restores. With several backups, take the minimum. The restore onto a member starts once the member is up too, so a member's `T` is `max(its repair T, T(B)) + maxRestore(B)` (P32, audit D3; before, the larger of its repair `T` and the restore time).
- **Members that keep data.** If any data-holding member is not lost, lost members do not count. Rebuilding replicas is not part of service recovery. With `replication: "none"`, only the primary holds data. While the primary keeps it, the standby is not promoted (P32, audit D1). If the primary is lost, the standby also waits for the restore.
- **Restore without a bound.** A backup without `maxRestore` counts like an event without `maxRepair`. If the same component fails and also has no `maxRepair`, that is one event. Repair and restore are both taken as never recovering, or both as recovering at once. `RepairUnbounded` prints the component name.
- **Restore cycle.** If a backup has a hard dependency on the role it restores, the restore waits for itself and never recovers (`never`).
- **Out of scope.** `maxRestore` on a component that is not a backup is not read and not checked.

### P10 RPO

The implementation is `crates/infracle-core/src/loss.rs`. The design is in [rpo.md](./rpo.md). The output format is in [cli-reference.md](./cli-reference.md#meetsrpo). Interpreted points are in "Points interpreted in P10" at the end of the section.

- A role that holds data can state its replication mode `replication` (`sync`, `async`, `none`) and, for `async`, the lag bound `maxLag`. A component that stores backups states `backupInterval` and the clause `backsUp: [<Role>]`.
- An event that destroys storage is written with the new scenario clause `destroys: [<Domain or Component>]`. It includes `fails`, so the meaning of `survives`, `meetsRto`, `VacuousScenario`, and `impact` does not change.
- For each scenario, it computes the time span of lost data and compares it with the `rpo` of `Service`. The assertion is `meetsRpo(Service, Scenario)`. The loss table is the five rows of the typed enum `Rule`, in the same order as the table in [rpo.md](./rpo.md#computing-the-loss).
- The loss follows from declared bounds only. If a failover goes to the standby of an `async` role with no `maxLag`, that loss is unknown, and a verdict that is not already unmet is `not decided` (`MaxLagMissing`). If the service has no role with `replication` reachable through hard dependencies, there is no data to check, and the verdict is `not decided` (`NoDataRole`).
- Check: the six rows in [rpo.md](./rpo.md#values-for-checking-against-the-example) are compared with hand-computed values.
  - The three samples in `samples/rpo/` reproduce the six rows, and the `// expect` header on each sample's first line checks the verdicts. `crates/infracle-cli/tests/rpo.rs` compares one whole output line for each row.
  - `crates/infracle-core/tests/rpo.rs` uses 300 random models with 20 failure sets each. It checks that loss is monotone and that sync never loses more than async.
  - No Python prototype is built. The loss has a closed form, and the six table rows plus the random properties above serve as the independent check.

#### Points interpreted in P10

- **`destroys` includes `fails`.** The implementation also puts `destroys` events into `fails`. Writing an event already in `fails` into `destroys` does not change the failure set.
- **Lost data.** A component's data is lost if the component, or the domain it sits in, is written in `destroys`. It is also lost if that domain is contained in a domain reached by following `in`.
- **Is the primary down?** The check uses the `estimate`-basis structure (placement, `in`, members, hard dependencies). The primary is down if `recover_node` does not bring it back at time 0.
- **Primary.** For a `mode: "failover"` role, the primary is the member marked `primary`. For a role with one member, it is that member.
- **Roles with `none`.** Only the primary holds the members' data. Standbys do not count. If the primary is lost, the role relies on backups.
- **Choosing the role.** A service's loss is the maximum loss among the roles it can reach. On a tie, the output gives the reason of the earliest declared role.
- **Range of `maxLag` and `backupInterval`.** Both can be 0. `backsUp` for a role without `replication` is `InvalidClause`. `maxLag` on a role that is not `async` is the warning `UnusedMaxLag` ([rpo.md](./rpo.md)). Either way an unread setting does not look checked.
- **`backsUp` components.** They are not members of the role, so they are excluded from `OrphanComponent`.
- **Exception to monotonicity for `async`.** More lost events do not always mean more loss. In an `async` role, if the standby to be promoted is lost, no promotion happens and the primary waits for repair. The loss then drops from `maxLag` to 0. This follows from rows 2 and 3 of the table in [rpo.md](./rpo.md#computing-the-loss), as the table says. The service is down longer but loses no writes. It does not occur with `sync` or `none`.
- **`--basis`.** `meetsRpo` gives the same output under `--basis sla`.

### P11 Logical corruption and retention

The implementation is `usable_backups` in `crates/infracle-core/src/loss.rs` and `Restore` in `recovery.rs`. The design is in [corruption.md](./corruption.md). The output format is in [cli-reference.md](./cli-reference.md#meetsrpo). Interpreted points are in "Points interpreted in P11" at the end of the section.

- It adds the clauses `corrupts` and `maxDetection` (scenario) and `retention` (component). Time 0 is when the corruption is noticed.
- A backup of the corrupted role is usable if `destroys` did not lose it and `retention >= backupInterval + maxDetection`. Loss and recovery time decide this with the same function, `usable_backups`.
- The loss is the smallest `backupInterval` among usable backups, plus `maxDetection`. With no usable backup, the loss has no bound. Standbys and replication modes do not count.
- The recovery time follows the rule that each member of the corrupted role waits for `max(T, restore time)`. It is the same as for a role that lost data to `destroys`, and only usable backups are candidates.
- `survives` and `VacuousScenario` count every member of the corrupted role as an event that stopped at time 0.
- Check: the eight rows in [corruption.md](./corruption.md#values-for-checking-against-the-example) are compared with hand-computed values.
  - The six samples `samples/rpo/checkout-corruption*.infra` reproduce the eight rows, and the `// expect` header checks the verdicts. `crates/infracle-cli/tests/corruption.rs` compares each whole output line of `meetsRpo`, `meetsRto`, and `survives` for each row.
  - `prototype/rto_proto.py` finds the usable backups by enumerating corruption times and backup times, and writes the recovery times to `crates/infracle-cli/tests/oracle/rto/`. `crates/infracle-cli/tests/oracle.rs` compares them with the Rust values and verdicts.
  - `crates/infracle-core/tests/cross_check.rs` compares the recovery time with a simulation that decides usable backups by enumeration, on random models.
  - `crates/infracle-core/tests/corruption.rs` checks properties of retention, detection time, and replication mode on random models.
  - Results are recorded in [corruption.md](./corruption.md#implementation-results).

#### Points interpreted in P11

- **Time notation.** Output times have the same form as in P9. The `6h5m` in the design table is `365m` in the output, because it uses the largest unit that gives a count greater than 1.
- **Usable backup test.** A backup is unusable without both retention and interval. A missing `retention` is `RetentionMissing`, and a missing `backupInterval` is `BackupIntervalMissing`. Both are errors, so this case cannot arise inside a check.
- **Backup that sets the loss.** Among usable backups, the one with the smallest `backupInterval`. On a tie, the earliest declared. The loss is `backupInterval + maxDetection`. `maxDetection` is the same for every backup, so the smallest interval gives the smallest loss.
- **Output for `NoUsableBackup`.** Both rows have unbounded loss. The existing `Lost` row does not include the target, but the corruption row includes `objective`, as in the design example.
- **Diagnostic position.** `DetectionMissing`, and `InvalidClause` for `maxDetection` in a scenario without `corrupts`, point at the scenario declaration, because the clause has no position. `RetentionMissing` points at the component declaration, one per component. If several scenarios `corrupts` the same role, the output names the first scenario. `InvalidClause` for `corrupts` on a role without `replication` points at the predicate.
- **`corrupts` with `fails`.** If a corruption scenario also has `fails` events, they stop as before and wait for repair. A member's `T` is the larger of its own repair and its restore. If a usable backup is itself down, recovery waits for its repair and then restores.
- **`corrupts` with `destroys`.** Even if `destroys` loses every member of the corrupted role, the corruption rule decides the loss. The corruption rule comes before the table, and `destroys` affects only the test for usable backups.
- **Members that `survives` stops.** Every member of the corrupted role stops, including `replication: "none"` standbys. A standby holds no data it could serve instead, and `meetsRto` also makes every member wait for the restore. This keeps the two checks consistent. Since P32 (audit D1) a `replication: "none"` role is its primary in every check, so a `destroys` that loses the primary also stops the role in `survives`, as `meetsRto` waits for the restore.
- **`--basis sla`.** If a role has `sla`, like `Database`, `survives` gives `not decided (VacuousUnderSla: Db1 absorbed by Database; Db2 absorbed by Database)`. The contract covers the members that would stop, as it does for the existing `fails`. `meetsRpo` and `meetsRto` do not depend on `--basis`.
- **Roles the service cannot reach.** Corruption of a role the service cannot reach through hard dependencies affects neither the service's loss nor its recovery time. This is the same as for the existing `destroys`.

## How it was carried out

The stages were implemented in the order P7, P9, P10, P8, P11, and all are done. P4 (capacity degradation) is also implemented.

- P7 came first because it needs no new input and worked at once on existing models.
- RTO and RPO came before P8 because design reviews ask for them right after availability.
- P8 came last among them because it gives values only for models with `mtbf` and `mttr`.

For each stage, the design document was written first, and the numbers were checked with a prototype or a small example before implementation. The sample that tries the metrics together is in `samples/metrics/`.
