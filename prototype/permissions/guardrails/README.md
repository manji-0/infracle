# Guardrail-import checks: SCPs, RCPs, permissions boundaries, GCP deny policies (P53)

<!-- derived-from ../../../docs/guardrail-import.md#checks -->

These checks were written before the implementation, from [guardrail-import.md](../../../docs/guardrail-import.md) alone. Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `checks.py` | 31 cases built with the audit labs (`../audit/awslab.py`, `gcplab.py`) plus guardrail resources: 16 flips, 18 controls and a drift check | `python3 prototype/permissions/guardrails/checks.py [--today \| --selfcheck] [B]` |
| `expected/<case>.infra` | The `Account`, `Guardrail` and set declarations the import must write for the case, derived by hand from the memo. The tags `GI<n>` name its Decisions | used by `--selfcheck` |
| `expected/<case>.wrong.infra` | A rejected option (a row of P47's first table, or a quick reading). Its first line names the check it must change | used by `--selfcheck` |

`--selfcheck` lays each expected file over the binary's import (a declaration of the same name replaces the import's) and computes the verdicts with the P47 oracle's loader (`../p47/load.py`). The oracle reads one new field, `managedFrom` (Decision 4).

## Results on the binary of `b816efc` (2026-12-21)

| Command | Result |
|---|---|
| `checks.py --today` | 16 flip checks, 18 control checks, 1 drift check; failures 0. Every state imports without an error |
| `checks.py` | failures 17: the 16 flips (each `unmet`, since no guardrail is read) and the drift check (the edited SCP is not named). Every control passes |
| `checks.py --selfcheck` | 16 flips, 18 controls, 15 wrong-import checks; failures 0. Each wrong import changes the control it names |
| `../p47/run_core.sh --oracle`, `../p47/run_p45.sh --selfcheck` | as expected, with `managedFrom` in the oracle |
| `../p47/oracle.py B 300 4242` | (A) `diffs 0`; (B) `diffs 0`, none rejected |

The controls pass on today's binary only because it reads no guardrail. The wrong-import checks are what show that each control separates the memo's reading from the rejected one.

`out/` holds the generated files and is not tracked.
