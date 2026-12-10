# Logical corruption and retention (P11)

<!-- derived-from ./metrics.md#metrics-and-status -->
<!-- constrained-by ./rpo.md#computing-the-loss -->
<!-- constrained-by ./rto.md#recovery-after-data-is-lost -->

This document sets the check for logical corruption, such as a mistaken delete or a bad write. For a corrupted role, it finds whether a backup within its retention period can restore it, how much data the restore loses, and how long it takes.

## Question

The check answers "A wrong migration corrupted the order DB, and we noticed 6 hours later. Can `Checkout` be restored? Is the data loss within 5 minutes? Does it recover within 15 minutes?"

The difference from `destroys` is as follows.

- `destroys` loses the storage itself. If a replica was not lost, you can promote it.
- Corruption spreads to every replica through the replication mechanism, which works correctly. This holds for both `sync` and `async`. Only a backup that captured a point before the corruption can restore the data.
- A backup is usable only if it still exists when the corruption is noticed. So retention matters, not just the backup interval.

## Additions to the language

| Addition | Applies to | Value | Meaning |
|---|---|---|---|
| Clause `corrupts` | `Scenario` | List of roles | In the scenario, the data of the roles is logically corrupted |
| Clause `maxDetection` | `Scenario` | duration | Upper bound on the time from the corruption occurring until it is noticed. 0 or more |
| Clause `retention` | `Component` | duration | Lower bound on how long a backup is kept without deletion. 0 or more |

- If a `corrupts` role has no `replication`, it is `InvalidClause`. As with `backsUp`, it cannot be written on a role that holds no data.
- A scenario with `corrupts` and no `maxDetection` is the error `DetectionMissing`.
- A component that `backsUp` a `corrupts` role and has no `retention` is the error `RetentionMissing`.
- `maxDetection` in a scenario without `corrupts` is read by no check. It is `InvalidClause`.
- `retention` falls under `UnusedBackupClause`, because no check reads the `retention` of a component that does not `backsUp`.

```text
const Snap: Component = { label: "スナップショット (S3)", type: "s3", backupInterval: 24h, retention: 7d,
  maxRestore: 10m, in: Tokyo, backsUp: Database }

const BadMigration: Scenario = { label: "誤ったマイグレーション", maxDetection: 6h, corrupts: [Database] }

meetsRpo(Checkout, BadMigration)
meetsRto(Checkout, BadMigration)
```

## Time origin

<!-- constrained-by ./rto.md#computing-the-recovery-time -->

In a corruption scenario, time 0 is when the corruption is noticed. The corruption happened somewhere between time `-maxDetection` and time 0.

- Until it is noticed, the service appears to run. It stops from time 0, when the corruption is noticed and writes are stopped.
- The recovery time of `meetsRto` counts from time 0. The time to notice does not count in the recovery time.
- The loss of `meetsRpo` counts back into the past from time 0.

This origin keeps the model readable as "the event happens at time 0, and the service stops from then", as with `destroys`. One could add the time to notice to the recovery time, but the service is not stopped during that time, so that reading would disagree with `survives`.

## Usable backups

<!-- constrained-by #time-origin -->

A backup `B` of a corrupted role `R` is usable when both of the following hold. `meetsRpo` and `meetsRto` use the same test.

1. The data of `B` was not lost by `destroys` in the same scenario.
2. `retention(B) >= backupInterval(B) + maxDetection`.

The reason for 2 is as follows. If the corruption happens at time `c`, the newest backup taken before `c` was taken after `c - backupInterval`. At the time the corruption is noticed, `c + maxDetection`, its age is at most `backupInterval + maxDetection`. If the retention is at least that, the backup is certain to still exist.

With a shorter retention, depending on how the backup times line up with the corruption time, every clean backup may already be gone. This check uses only values that can be guaranteed as upper bounds, so such a backup counts as unusable.

- Equality is usable. A backup whose age has just reached the retention counts as still existing.
- A backup with a retention shorter than `backupInterval` is unusable even when `maxDetection` is 0.
- A backup taken exactly at the time of the corruption counts as containing the corruption.

## Computing the loss

<!-- constrained-by #usable-backups -->

The loss of a corrupted role is decided by the rule below, before the table in [rpo.md](./rpo.md#computing-the-loss).

| Condition | Loss |
|---|---|
| A usable backup exists | The minimum of their `backupInterval + maxDetection` |
| No usable backup | unbounded |

- A restore loses every write from the time the backup was taken to the time the corruption was noticed. Some writes after the corruption are correct, but they were written on top of a corrupted state, so they count as loss.
- Standbys and replicas do not count, because the corruption has spread to them.
- The loss of a role that is not corrupted is decided by the existing table. The loss of a service is still the maximum of the roles' losses.

## Computing the recovery time

<!-- constrained-by ./rto.md#recovery-after-data-is-lost -->
<!-- constrained-by #usable-backups -->

A corrupted role is treated like a role whose data-holding members were all lost by `destroys`. The only difference is the test for usable backups.

- The `T` of a member of the corrupted role is the minimum, over usable backups `B`, of `max(T, T(B)) + maxRestore(B)`: the restore onto it starts once both it and `B` are up ([rto.md](./rto.md#recovery-after-data-is-lost)). The member itself has not failed, so its own `T` is normally 0. With no usable backup, it never recovers.
- A backup without `maxRestore` is an unbounded event, as in [rto.md](./rto.md#verdict).

`meetsRpo` chooses the backup with the smallest `backupInterval`, and `meetsRto` chooses the backup that restores fastest. The two may choose different backups. Each verdict is met if its own backup is chosen, but meeting both at the same time is not guaranteed. This mismatch already exists with `destroys`, and this stage does not fix it.

## What other checks read

| Check | How it reads corruption |
|---|---|
| `meetsRpo` | [Computing the loss](#computing-the-loss) |
| `meetsRto` | [Computing the recovery time](#computing-the-recovery-time) |
| `survives` | It decides as if every member of the corrupted role stopped at time 0. A `replication: "none"` standby also stops, because it has no data to serve instead |
| `VacuousScenario` | As with `survives`, it counts every member of the corrupted role as a stopped event |
| `impact`, `avail`, `cuts`, `tolerates` | They do not read scenarios, so they do not change |
| Temporal explorer | It does not read scenarios, so it does not change |

## Verdict and output

The verdict rules remain those of `meetsRpo` and `meetsRto`. A row decided by the corruption rule is printed in this form.

```text
meetsRpo(Checkout, BadMigration): unmet  (loss 30h: Database rolls back to Snap, backupInterval 24h + maxDetection 6h; objective 5m)
meetsRpo(Checkout, BadMigrationShort): unmet  (loss unbounded: Database corrupted and no backup outlives detection; objective 5m)
meetsRto(Checkout, BadMigration): met  (recovers at 10m by restore of Database from Snap via Database; objective 15m)
```

- `rolls back to B` is a row that restored to the usable backup `B`.
- `no backup outlives detection` is a row with no usable backup. It takes this form even when the only backups were lost by `destroys`.

## Values for checking against the example

The expected values were computed by hand for a model that adds `retention` and a corruption scenario to `samples/rpo/checkout-restore.infra`. `Snap` has `backupInterval: 24h` and `maxRestore: 10m`, and `Checkout` has `rto: 15m` and `rpo: 5m`. `Snap` never stops, so `T(Snap)` is 0.

| Row | Change | Usable backups | Loss | `rpo` | Recovery time | `rto` |
|---|---|---|---|---|---|---|
| 1 | `retention: 7d`, `maxDetection: 6h` | `Snap` | 30h | unmet | 10m | met |
| 2 | `retention: 30h` (equality) | `Snap` | 30h | unmet | 10m | met |
| 3 | `retention: 29h` | none | unbounded | unmet | never recovers | unmet |
| 4 | Row 1 with `destroys: [Snap]` (a scenario clause) | none | unbounded | unmet | never recovers | unmet |
| 5 | Row 1 with `Pitr` (`backupInterval: 5m`, `retention: 7d`, `maxRestore: 30m`) | `Snap`, `Pitr` | 6h5m (`Pitr`) | unmet | 10m (`Snap`) | met |
| 6 | Row 5 with `maxDetection: 0s` | `Snap`, `Pitr` | 5m (`Pitr`) | met | 10m (`Snap`) | met |
| 7 | Row 1 with `Database` as `replication: "async", maxLag: 5s` | `Snap` | 30h | unmet | 10m | met |
| 8 | `retention: 12h`, `maxDetection: 0s` | none | unbounded | unmet | never recovers | unmet |

- Row 2 is the equality boundary. Row 3 is one hour short, so every clean backup may be gone.
- Row 5 is an example where `meetsRpo` and `meetsRto` choose different backups.
- Row 7 shows that the loss does not drop even though `Db2` remains. With `destroys`, the loss would be the 5 seconds of `maxLag`.
- Row 8 is an example where the retention is shorter than the interval.
- In every row, `survives(Checkout, Sc)` is unmet, because the members of `Database` stop at time 0.

## Checking

- The eight rows of the table above are reproduced by the samples and by the comparison tests in `crates/infracle-cli/tests/`.
- Random models check these properties.
  - A longer `retention` never increases the loss and never delays the recovery time.
  - A longer `maxDetection` never decreases the loss.
  - The loss of a corrupted role does not depend on the `replication` mode.
- Corruption is added to the simulations in `prototype/rto_proto.py` and `crates/infracle-core/tests/cross_check.rs`. The simulation does not call the closed form. It finds the usable backups directly, by enumerating corruption times and backup times.

## Out of scope

- **Delayed replicas.** A standby that applies changes after a fixed delay can protect against corruption, but v1 does not handle it.
- **Propagation of corruption between roles.** It does not handle another role that reads corrupted data and is corrupted in turn. List the roles in `corrupts` in the scenario.
- **Restore to a chosen corruption time.** Restore to an arbitrary point through a transaction log is approximated by writing a small `backupInterval`.
- **Choosing a backup that meets RTO and RPO together.** This is as written in [Computing the recovery time](#computing-the-recovery-time).

## Implementation results

<!-- derived-from #checking -->

The implementation follows the design, and no rule was changed. The usable-backup test is in one place, `usable_backups` in `crates/infracle-core/src/loss.rs`, and both the loss `role_rule` and the recovery-time `Solver` call it. `corrupts`, `maxDetection`, and `retention` are in [language-reference.md](./language-reference.md), and the output format is in [cli-reference.md](./cli-reference.md#meetsrpo). Interpreted points are in "Points interpreted in P11" in [metrics.md](./metrics.md#p11-logical-corruption-and-retention).

The eight table rows are reproduced by six samples in `samples/rpo/`.

| Row | Sample | Scenario |
|---|---|---|
| 1, 4 | `checkout-corruption.infra` | `BadMigration`, `BadMigrationAndSnap` |
| 2 | `checkout-corruption-edge.infra` | `BadMigration` |
| 3 | `checkout-corruption-short.infra` | `BadMigration` |
| 5, 6 | `checkout-corruption-pitr.infra` | `BadMigration`, `BadMigrationInstant` |
| 7 | `checkout-corruption-async.infra` | `BadMigration` (includes `LoseDb1` for comparison) |
| 8 | `checkout-corruption-below-interval.infra` | `BadMigrationInstant` |

`crates/infracle-cli/tests/corruption.rs` compares whole output lines of `meetsRpo`, `meetsRto`, and `survives` for all eight rows. `survives` is `unmet  [down]` in all eight rows. The three lines in "Verdict and output" in the design match the output except for scenario names. The `BadMigrationShort` line appears in the sample as the `BadMigration` of `checkout-corruption-short.infra`. Only the loss `6h5m` of row 5 in the table is `loss 365m` in the output, because output times use the largest unit that gives a count greater than 1.

The prototype `prototype/rto_proto.py` does not decide usable backups with `retention >= backupInterval + maxDetection`. It enumerates, on a grid of the greatest common divisor of the three durations, the start time of the backups and the corruption time. It checks whether the newest backup taken before the corruption still exists at the time of noticing. A backup taken at the same time as the corruption contains it and is not counted. The grid exhausts the worst cases because only the age of the newest backup matters, and both the start time of the backups and the corruption time can be moved onto grid times.

| Model | Pairs compared | Result |
|---|---|---|
| `checkout-corruption.infra` | 107 | all match, all monotone |
| `checkout-corruption-pitr.infra` | 122 | all match, all monotone |
| `checkout-corruption-async.infra` | 107 | all match, all monotone |
| `checkout-corruption-edge.infra` | 106 | all match, all monotone |
| `checkout-corruption-short.infra` | 106 | all match, all monotone |
| `checkout-corruption-below-interval.infra` | 106 | all match, all monotone |

The pairs are single and double failures and each scenario, and both `T_bound` and `T_free` are counted. `crates/infracle-cli/tests/oracle.rs` compares the recovery times and `meetsRto` verdicts written by the prototype with the Rust values. The comparison covers nine samples, with 17 recovery-time rows and 16 verdict rows. Existing comparison files do not change. Regenerating with `scripts/gen-oracle.sh` produces no difference beyond the six new files.

`crates/infracle-core/tests/cross_check.rs` compares the recovery time with a time-stepping simulation on 300 random models with 12 failure sets each. Backups get intervals of 1h, 90m, and 3h and retentions from 30m to 12h, and two random scenarios `corrupts` one or two roles with replication. The simulation also decides usable backups by enumeration.

| Item | Count |
|---|---|
| Comparisons (`T_bound` and `T_free` counted separately) | 7200 |
| Of these, comparisons that include a corruption scenario | 1474 |
| Times corruption changed the recovery time | 831 |
| Usable backups (total over backups of corrupted roles) | 952 |
| Backups unusable for lack of retention | 820 |
| Backups whose retention was exactly `backupInterval + maxDetection` | 116 |

Everything matched. Weakening `>=` to `>` in `retention >= backupInterval + maxDetection` makes both this comparison and `oracle.rs` fail.

`crates/infracle-core/tests/corruption.rs` checks the following properties on random models. Each property also checks that the result actually changes in many of the compared variations, so that it cannot pass on trivial models.

| Property | Comparisons | Times the result changed |
|---|---|---|
| A longer `retention` never increases the loss and never delays recovery | 48000 | loss dropped 6180, recovery sped up 7302 |
| A longer `maxDetection` never decreases the loss and never speeds up recovery | 57600 | loss rose 45363, recovery slowed 4509 |
| The loss and recovery time of a corrupted role are the same for `sync`, `async`, and `none` | 7200 | loss was finite 5722 |

In total, 194 tests pass: the 160 up to P10 plus 34 added. `cargo fmt --check` and `cargo clippy --workspace --all-targets -- -D warnings` also pass.
