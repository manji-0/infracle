# Data-store checks: buckets, tables, secrets, keys and their policies (P50)

<!-- derived-from ../../../docs/data-policies.md#checks -->

These checks were written before any implementation, from [data-policies.md](../../../docs/data-policies.md) alone. Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `checks.py` | 39 Terraform states built with the audit labs (`../audit/awslab.py`, `gcplab.py`): 46 flips and 7 controls | `python3 prototype/permissions/datastores/checks.py [--today \| --selfcheck] [B]` |
| `expected/<case>.infra` | The declarations the import must write for the case, derived by hand | used by `--selfcheck` |
| `expected/<case>.wrong.infra` | A rejected reading; its first line names the check it must change | used by `--selfcheck` |
| `oracle.py` | The P47 oracle with `grant` on a component, `shareable`, `admits`, `encryptedWith`, `unlocks` and `createdBy` on a component, and 12 mutants | `python3 prototype/permissions/datastores/oracle.py B [count] [seed] [--today]` |
| `core.infra`, `load.py` | 20 hand-derived verdicts; each mutant must change one of them | `python3 prototype/permissions/datastores/load.py --core` |
| `availability.py` | What a bucket and a key change in nine commands on every tracked model, and the migration of one intent | `python3 prototype/permissions/datastores/availability.py B` |
| `sources.py`, `data/` | The 53 action rows against the AWS service reference; with the downloaded pages, every quote | `python3 -I prototype/permissions/datastores/sources.py [--pages DIR]` |
| `perf.py` | The P49 budgets on models that gain stores and secrets | `python3 prototype/permissions/datastores/perf.py B [--quick]` |

A store has no declaration on today's binary, so most checks have no verdict there. `--today` expects `none` for them, and asserts instead the lines of the import that state the premise: the store is `not modeled`, the action has no row. Seven flips do have a verdict today: the logins behind secrets (`d-sec-01`, `02`, `04`), `lambda:AddPermission` (`d-lam-01`, two checks), a restore alone (`d-res-01`) and the Data API without a secret (`d-data-01`).

The states are written by hand. They show what the import must do with an attribute, and they do not prove what a provider writes there.

## Results on the binary of `1901b67` (2026-12-22)

| Command | Result |
|---|---|
| `checks.py --today` | 46 flips, 7 controls, 43 premises; failures 0 |
| `checks.py` | failures 46: the 46 flips, 39 with no verdict and 7 with today's. The controls pass |
| `checks.py --selfcheck` | 46 flips, 7 controls, 25 wrong-import checks; failures 0 |
| `load.py --core` | 20 checks, 12 mutants, failures 0. The binary rejects `core.infra`, whose fields it does not know |
| `oracle.py B 300 4242 --today` | ok: 300 models in P47 syntax agree with the binary and with `../p47/oracle.py`; 292 with a new field are rejected; every mutant changes some model. 148 s; the default of 100 models takes about 50 s |
| `availability.py` | ok: 613 models, no exit code differs except for 31 whose cost is no longer decided, no line of an unlisted kind |
| `sources.py --pages` | 53 rows, 31 quotes, problems 0 |
| `perf.py` | see [Decision 14](../../../docs/data-policies.md#decision-14-cost) |

`oracle.py` without `--today` is the comparison for the implementation: every model must agree. `key-by-any-set` and `outsider-unbound` change only 3 and 2 of the 300 random models, so `core.infra` holds a check for each.

`out/` holds the generated files and is not tracked.
