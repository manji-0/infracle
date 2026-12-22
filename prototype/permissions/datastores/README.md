# Data-store checks: buckets, tables, secrets, keys and their policies (P50)

<!-- derived-from ../../../docs/data-policies.md#checks -->

These checks were written before any implementation, from [data-policies.md](../../../docs/data-policies.md) alone. Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `checks.py` | 47 Terraform states built with the audit labs (`../audit/awslab.py`, `gcplab.py`) and the organization of `../guardrails/checks.py`: 57 flips and 7 controls | `python3 prototype/permissions/datastores/checks.py [--today \| --selfcheck] [B]` |
| `expected/<case>.infra` | The declarations the import must write for the case, derived by hand | used by `--selfcheck` |
| `expected/<case>.wrong.infra` | A rejected reading; its first line names the check it must change | used by `--selfcheck` |
| `oracle.py` | The P47 oracle with `grant` on a component, `shareable`, `admits`, `encryptedWith` and `unlocks`, and 11 mutants | `python3 prototype/permissions/datastores/oracle.py B [count] [seed] [--today]` |
| `core.infra`, `load.py` | 22 hand-derived verdicts; each mutant must change one of them | `python3 prototype/permissions/datastores/load.py --core` |
| `availability.py` | What a bucket and a key change in nine commands on every tracked model, and the migration of one intent. `--after` is for the implementation | `python3 prototype/permissions/datastores/availability.py B [--after]` |
| `sources.py`, `data/` | The 53 AWS rows against the service reference and the 17 Google rows against P48's role data and the deny-policy list; with the downloaded pages, every quote | `python3 -I prototype/permissions/datastores/sources.py [--pages DIR]` |
| `sweep.py` | Which tracked states the Decisions reach | `python3 prototype/permissions/datastores/sweep.py B` |
| `perf.py` | The P49 budgets on models that gain stores and secrets. A full run takes 10 to 16 minutes and must run alone; `--quick` leaves out the budgets over 10 s | `python3 prototype/permissions/datastores/perf.py B [--quick]` |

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
| `sources.py --pages` | 53 AWS rows, 17 Google rows, 37 quotes, problems 0 |
| `perf.py` | rows over the P49 budget 0, run alone; the figures are in [Decision 14](../../../docs/data-policies.md#decision-14-cost) |

`oracle.py` without `--today` is the comparison for the implementation: every model must agree.

`out/` holds the generated files and is not tracked.
