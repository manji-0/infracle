# Data-store checks: buckets, tables, secrets, keys and their policies (P50)

<!-- derived-from ../../../docs/data-policies.md#checks -->

These checks were written before any implementation, from [data-policies.md](../../../docs/data-policies.md) alone. Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `checks.py` | 47 Terraform states built with the audit labs (`../audit/awslab.py`, `gcplab.py`) and the organization of `../guardrails/checks.py`: 57 flips and 7 controls | `python3 prototype/permissions/datastores/checks.py [--today \| --selfcheck] [B]` |
| `expected/<case>.infra` | The declarations the import must write for the case, derived by hand | used by `--selfcheck` |
| `expected/<case>.wrong.infra` | A rejected reading; its first line names the check it must change | used by `--selfcheck` |
| `oracle.py` | The P47 oracle with `grant` on a component, `shareable`, `admits`, `encryptedWith` and `unlocks`, and 11 mutants. `--p50b` generates only `grant` and `shareable`, `--p50c` adds `admits` and `encryptedWith`, and `--p50d` adds `unlocks` | `python3 prototype/permissions/datastores/oracle.py B [count] [seed] [--today \| --p50b \| --p50c \| --p50d]` |
| `keys.py` | Random KMS key policies, grants and secrets as Terraform states, against a second writing of AWS's evaluation. Fails when the rules reach what the binary calls `met`, and when the binary reaches more than the rules outside the places its header lists | `python3 prototype/permissions/datastores/keys.py B [count] [seed]` |
| `logins.py` | Random secrets, databases, boundaries, sessions and policies as Terraform states, with values the state shows whole, in part or not at all, against a second writing of AWS's rules. Fails like `keys.py`. It also fails when an import prints a value, and counts apart what Decision 9 leaves out by its own words | `python3 prototype/permissions/datastores/logins.py B [count] [seed]` |
| `gcp.py` | Random projects, folders, grants, custom roles, deny policies, keys and secrets of Google Cloud as Terraform states, against a second writing of Google's rules over the role data of P48. Fails like `keys.py`. It also fails when an import prints a value, and counts apart what Decision 9 leaves out | `python3 prototype/permissions/datastores/gcp.py B [count] [seed]` |
| `core.infra`, `load.py` | 22 hand-derived verdicts; each mutant must change one of them. With a binary, it asks the binary for those the implemented fields decide | `python3 prototype/permissions/datastores/load.py --core [B]` |
| `availability.py` | What a bucket and a key change in nine commands on every tracked model, and the migration of one intent. `--after` is for the implementation | `python3 prototype/permissions/datastores/availability.py B [--after]` |
| `sources.py`, `data/` | The 58 AWS rows against the service reference and the 26 Google rows against P48's role data and the deny-policy list; with the downloaded pages, every quote | `python3 -I prototype/permissions/datastores/sources.py [--pages DIR]` |
| `sweep.py` | Which tracked states the Decisions reach | `python3 prototype/permissions/datastores/sweep.py B` |
| `perf.py` | The P49 budgets on models that gain stores, secrets, store policies and keys. A full run takes 10 to 20 minutes and must run alone; `--quick` leaves out the budgets over 10 s | `python3 prototype/permissions/datastores/perf.py B [--quick] [--only COLUMN]` |

A store has no declaration on today's binary, so most checks have no verdict there. `--today` expects `none` for them, and asserts instead the lines of the import that state the premise: the store is `not modeled`, the action has no row. Eight flips do have a verdict today: the logins behind secrets (`d-sec-01`, `02`, `04`, `g-sm-01`), `lambda:AddPermission` (`d-lam-01`, two checks), a restore alone (`d-res-01`) and the Data API without a secret (`d-data-01`).

The states are written by hand. They show what the import must do with an attribute, and they do not prove what a provider writes there.

## Results on the binary of `1901b67` (2026-12-22)

| Command | Result |
|---|---|
| `checks.py --today` | 57 flips, 7 controls, 51 premises; failures 0 |
| `checks.py` | failures 57: the 57 flips, 49 with no verdict and 8 with today's. The controls pass |
| `checks.py --selfcheck` | 57 flips, 7 controls, 32 wrong-import checks; failures 0. Today's binary gives the same verdicts on the expected files of `d-res-01` to `03`, which need no new syntax |
| `load.py --core` | 22 checks, 11 mutants, failures 0. The binary rejects `core.infra`, whose fields it does not know |
| `oracle.py B 300 4242 --today` | ok: 300 models in P47 syntax agree with the binary and with `../p47/oracle.py`; 296 with a new field are rejected; every mutant changes at least 7 of them. 3 minutes; the default of 100 models takes about one |
| `availability.py` | ok: 613 models, no exit code differs except for 31 whose cost is no longer decided, no line of an unlisted kind |
| `availability.py --after` | FAIL, as it must before the implementation: the stores warn and `property` explores more states |
| `sweep.py` | 30 states, 9 reached |
| `sources.py --pages` | 52 AWS rows, 17 Google rows, 37 quotes, problems 0 |
| `perf.py` | rows over the P49 budget 0, run alone; the figures are in [Decision 14](../../../docs/data-policies.md#decision-14-cost) |

`oracle.py` without `--today` is the comparison for the implementation: every model must agree.

## Results on P50a and P50b (2026-12-22)

`LATER` in `checks.py` lists the flips that a later stage answers. They are printed with their stage and do not fail the run. One that starts to pass fails it, until its line is removed.

| Command | Result |
|---|---|
| `checks.py` | 57 flips, 7 controls; left to a later stage 11 (P50c: `d-kms-01`, `d-kms-04`; P50d: `d-kms-06`, `d-sec-01`, `d-sec-02`, `d-sec-04`, `d-res-01`, `d-data-01`; P50e: `g-sm-01` twice, `g-kms-01`); failures 0 |
| `checks.py --selfcheck` | 32 wrong-import checks; failures 0. Four wrong files (`d-s3-06`, `d-s3-09`, `d-gr-01`, `g-gcs-04`) also empty the guardrail that the import now writes, so that each still encodes its rejected option |
| `oracle.py B 500 4242 --p50b`, and seeds 7 and 99 | ok, every model agrees |
| `load.py --core B` | 3 checks, failures 0 |
| `availability.py B --after` | 613 models, 9 commands: 0 exit codes differ apart from the cost check; 30 models lose a decided cost (`CostMissing` of the store); 0 lines of any other kind; the migration by `override const` gives the same 37 `verify` lines |
| `perf.py B` | 11 rows in 4 columns, 0 over the budget, by the table below |

Seconds, median of three runs, one benchmark at a time. Other programs were running (load average 2.5 to 4.7 on 18 cores).

| Model, sets, command | Budget | Base | Stores | Stores and secrets | Stores with policies |
|---|---|---|---|---|---|
| `audit-chain` 100 `compromise` | 2.0 | 1.01 | 1.17 | 1.46 | 1.33 |
| `audit-chain` 200 `compromise` | 20.0 | 10.64 | 12.19 | 15.06 | 13.68 |
| `audit-chain` 400 `verify` | 2.0 | 0.56 | 0.56 | 0.72 | 0.68 |
| `chain` 400 `verify` | 6.0 | 2.39 | 2.38 | 3.04 | 2.87 |
| `audit-sparse` 100 `compromise` | 3.0 | 1.36 | 1.44 | 1.86 | 1.62 |
| `audit-sparse` 200 `compromise` | 35.0 | 18.66 | 19.56 | 26.37 | 20.54 |
| `sparse` 400 `compromise` | 4.0 | 1.89 | 2.27 | 3.18 | 2.85 |
| `dense` 100 `compromise` | 4.0 | 1.87 | 1.96 | 2.85 | 2.21 |
| `dense` 200 `compromise` | 50.0 | 16.49 | 19.62 | 31.16 | 22.57 |
| `guarded` 400 `compromise` | 8.0 | 3.96 | 4.37 | 5.02 | 5.13 |
| `guarded` 400 `verify` | 0.1 | 0.02 | 0.02 | 0.03 | 0.02 |

Before a set block left out the terms that the principal outside gives too, `audit-sparse` 200 with policies took 41.06 s, over its budget of 35. On 100 sets the change took the formula of a block from 2408 to 713 variables; the stores without policies have 661. The rounds (11.8) stay as they were.

## Results on P50c (2026-12-22)

`d-kms-01` and `d-kms-04` left `LATER`. `d-kms-06` stays with P50d: it asks about the login a secret holds.

| Command | Result |
|---|---|
| `checks.py` | 57 flips, 7 controls; left to a later stage 9 (P50d: `d-kms-06`, `d-sec-01`, `d-sec-02`, `d-sec-04`, `d-res-01`, `d-data-01`; P50e: `g-sm-01` twice, `g-kms-01`); failures 0 |
| `checks.py --selfcheck` | 32 wrong-import checks; failures 0 |
| `oracle.py B 500 4242 --p50b` and `--p50c`, and seeds 7 and 99 | ok, every model agrees. With `--p50c` each of the 10 mutants changes at least 16 of the 500 models of seed 4242 |
| `load.py --core B` | 19 checks, 10 mutants, failures 0 |
| `keys.py B 3000 4242`, and seeds 7, 99, 1, 2 and 3 | 270000 checks, about a fifth reached by AWS's rules; false `met` 0; wider than the rules only where its header says so |
| `availability.py B --after` | ok |
| `perf.py B` | 11 rows in 5 columns, 0 over the budget, by the table below |

`keys.py` found several wrong `met` while the import was written. The rules that fix them are tested in `crates/infracle-cli/tests/terraform_keys.rs`.

Seconds, median of three runs, one benchmark at a time (load average 2 to 5 on 18 cores).

| Model, sets, command | Budget | Base | Stores | Stores and secrets | Stores with policies | Stores with keys |
|---|---|---|---|---|---|---|
| `audit-chain` 100 `compromise` | 2.0 | 1.40 | 1.56 | 1.93 | 1.77 | 1.77 |
| `audit-chain` 200 `compromise` | 20.0 | 13.14 | 15.20 | 18.73 | 15.62 | 14.61 |
| `audit-chain` 400 `verify` | 2.0 | 0.61 | 0.61 | 0.77 | 0.73 | 0.67 |
| `chain` 400 `verify` | 6.0 | 2.58 | 2.58 | 3.35 | 3.05 | 2.74 |
| `audit-sparse` 100 `compromise` | 3.0 | 1.37 | 1.46 | 1.95 | 1.66 | 1.65 |
| `audit-sparse` 200 `compromise` | 35.0 | 18.13 | 19.11 | 27.65 | 22.79 | 22.10 |
| `sparse` 400 `compromise` | 4.0 | 2.01 | 2.45 | 3.44 | 3.27 | 2.83 |
| `dense` 100 `compromise` | 4.0 | 1.83 | 2.21 | 2.66 | 2.48 | 2.47 |
| `dense` 200 `compromise` | 50.0 | 18.49 | 22.45 | 29.17 | 26.68 | 25.89 |
| `guarded` 400 `compromise` | 8.0 | 3.94 | 4.67 | 5.19 | 5.64 | 5.16 |
| `guarded` 400 `verify` | 0.1 | 0.02 | 0.02 | 0.03 | 0.02 | 0.02 |

The first two rows were measured while the machine was still settling. In alternating runs afterwards, against the binary of `0c1fe2a` on the base models, the medians were 1.03 s against 1.01 (`audit-chain` 100), 1.37 against 1.33 (`audit-sparse` 100), 2.55 against 2.35 (`chain` 400) and 11.01 against 9.92 (`audit-chain` 200). With other programs running (load average 7), `audit-sparse` 200 took 33.5 s against 29.8 on the older binary, close to its budget of 35. A model without the new fields is thus 2 to 12% slower, with the same output.

## Results on P50d (2026-12-23)

The six P50d entries left `LATER`: `d-kms-06`, `d-sec-01`, `d-sec-02`, `d-sec-04`, `d-res-01` and `d-data-01`.

| Command | Result |
|---|---|
| `checks.py`, `--selfcheck` | 57 flips, 7 controls; left to a later stage 3 (P50e: `g-sm-01` twice, `g-kms-01`); 32 wrong-import checks; failures 0 |
| `oracle.py B 500 4242 --p50b`, `--p50c` and `--p50d`, and seeds 7 and 99 | ok, every model agrees |
| `load.py --core B` | 22 checks, 11 mutants, failures 0 |
| `keys.py B 1000 4242`, and seeds 7 and 99 | 45000 checks; false `met` 0 |
| `logins.py B 2000 4242`, and seeds 7 and 99 | 96000 checks, 28794 reached by AWS's rules; false `met` 0; wider than the rules only where its header says so; 388 left out by the words of Decision 9 |
| `availability.py B --after` | ok |
| `perf.py B` | 11 rows in 5 columns; one over the budget under load and none when measured again, by the table below |

`logins.py` found one wrong `met` while the import was written, and tests written by hand four more. Each has a test in `crates/infracle-cli/tests/terraform_secrets.rs`.

**The secret of a restored copy, for Oracle only (2026-12-23).** The import first let RDS keep the password of a restored copy for every engine. It now does so for Oracle, or an engine the state does not give, as the AWS pages say. `logins.py` no longer excuses the wider reading: at `B 1000 4242` the build of `07d3fb2` fails 129 of 16000 checks, all `unmet` that neither the rules nor their wider form reach. The current build passes that seed, 7 and 99, with no false `met`.

Seconds, median of three runs, one benchmark at a time. Another program was compiling during the first rows (load average 12 falling to 3 on 18 cores).

| Model, sets, command | Budget | Base | Stores | Stores and secrets | Stores with policies | Stores with keys |
|---|---|---|---|---|---|---|
| `audit-chain` 100 `compromise` | 2.0 | 1.02 | 1.26 | 1.56 | 1.40 | 1.39 |
| `audit-chain` 200 `compromise` (1) | 20.0 | 11.17 | 14.80 | 24.77 | 20.72 | 14.79 |
| `audit-chain` 400 `verify` | 2.0 | 0.62 | 0.62 | 0.84 | 0.74 | 0.67 |
| `chain` 400 `verify` | 6.0 | 2.57 | 2.58 | 3.40 | 3.05 | 2.74 |
| `audit-sparse` 100 `compromise` | 3.0 | 1.34 | 1.44 | 1.93 | 1.63 | 1.65 |
| `audit-sparse` 200 `compromise` | 35.0 | 21.04 | 19.11 | 29.28 | 23.97 | 23.47 |
| `sparse` 400 `compromise` | 4.0 | 2.02 | 2.39 | 3.69 | 3.32 | 2.87 |
| `dense` 100 `compromise` | 4.0 | 1.81 | 2.15 | 2.83 | 2.49 | 2.45 |
| `dense` 200 `compromise` | 50.0 | 19.39 | 23.20 | 32.16 | 27.04 | 26.81 |
| `guarded` 400 `compromise` | 8.0 | 3.95 | 4.75 | 5.57 | 5.63 | 5.20 |
| `guarded` 400 `verify` | 0.1 | 0.02 | 0.02 | 0.03 | 0.02 | 0.02 |

(1) Over the budget of 20 s with secrets and with policies, while that program ran. Measured again at a load average of 3: 17.33 s with secrets (17.32 to 17.34), and 15.44 s with policies against 15.53 on the binary of `ae0f535`. `../perf/targets.py` ran under the same load and had two rows over: `audit-chain` 100 at 2.74 s and `audit-sparse` 200 at 35.37 s. Measured again in alternating runs they take 1.01 s against 0.99 on `ae0f535`, and 18.99 against 18.72.

**The secrets column is a new model.** Each secret holds the login of a database, which runs as no set, as an import writes it. A login that reads and writes a component with `runsAs` is one more escalation, and goes over the budgets: 49 s for `audit-sparse` 100 (budget 3), 3.4 s for `audit-chain` 100 (budget 2) and 9.4 s for `sparse` 400 (budget 4). The same edges written with `runsAs` take 45, 2.9 and 7.9 s on `ae0f535`, so most of that is the graph and not the field.

## Results on P50e (2026-12-23)

`LATER` is empty: `g-sm-01` (twice) and `g-kms-01` left it. No expected verdict changed, and `g-kms-02` is `met` as before.

| Command | Result |
|---|---|
| `checks.py`, `--selfcheck` | 57 flips, 7 controls; left to a later stage 0; 32 wrong-import checks; failures 0 |
| `gcp.py B 8000 5`, and seeds 99, 2026 and 31337 | 2672796 checks, 191510 reached by Google's rules; false `met` 0; wider than the rules only where its header says so; 622 left out by the words of Decision 9 |
| `logins.py B 1000 4242`, `keys.py B 500 4242` | false `met` 0; wider than the rules only where their headers say so |
| `sources.py` | 58 AWS rows, 26 Google rows, problems 0. The quotes were checked against the pages when each row was added |

`gcp.py` found four wrong `met` that were older than P50e, and one of P50e: a private key whose line breaks are written as `\n` was not known again. It fails on each of 15 mistakes put into the import one at a time (`3000 77` for each, and `8000 5` for nobody a policy is opened to; the signing key shows as an `unmet` the rules do not explain, the others as a false `met`): a grant that reaches no project below, an assumed place taken as proven, `allUsers` bound by a rule with exceptions, nobody a policy is opened to, one denied permission that closes a deed, a denial condition and an exception ignored, a ring grant that reaches no key, only the first version read, a value or a rotation that raises no doubt, a signing key that opens nothing, a secret that only a version names dropped, and the rows of decapsulation and backup taken away.

The evaluator did not change, so `oracle.py` and `perf.py` have no new figures.

## Results after P50e (2026-12-23)

`gcp.py` now draws a second folder, which may lie in the first, and rules that name the service accounts of a folder or of a project by its number. So its worlds differ from those of the figures above. On `1500 5` the binary of `93a2cda` gives 156 false `met`, and the binary with [these changes](../../../docs/data-policies.md#after-p50e) gives 0, with nothing wider than the rules outside its header.

**Since P51c (2026-12-25)** the rules of `gcp.py` hold the Compute Engine default account of each project, an Editor that whoever may act as every account of the project reaches ([Decision 11](../../../docs/compute-roles.md#decision-11-googles-default-accounts)). Without it, about 3,400 `unmet` of each run of 4,000 states had no explanation. With it, `B 4000` with seeds 4242, 7, 99 and 61225 has none, and no false `met`.

**Since P85 (2027-01-03)** `gcp.py` draws an AlloyDB instance too, perhaps without its cluster, with the number of its project or with a list of its IAM users. Its worlds differ from the earlier ones again. `B 400` with seeds 5, 99, 2026, 7, 4242 and 31337 has no false `met` and no `unmet` without an explanation. With `LOST=1` each instance has the number of its project and no cluster: `B 300` with seeds 5, 99 and 2026 has none either. The project may be one that the state holds nothing else of.

`out/` holds the generated files and is not tracked.
