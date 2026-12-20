# Guardrail-import checks: SCPs, RCPs, permissions boundaries, GCP deny policies (P53)

<!-- derived-from ../../../docs/guardrail-import.md#checks -->

These checks were written before the implementation, from [guardrail-import.md](../../../docs/guardrail-import.md) alone. Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `checks.py` | 34 cases built with the audit labs (`../audit/awslab.py`, `gcplab.py`) plus guardrail resources: 17 flips, 20 controls and a drift check | `python3 prototype/permissions/guardrails/checks.py [--today \| --selfcheck] [B]` |
| `expected/<case>.infra` | The `Account`, `Guardrail` and set declarations the import must write for the case, derived by hand from the memo. The tags `GI<n>` name its Decisions | used by `--selfcheck` |
| `expected/<case>.wrong.infra` | A rejected option (a row of P47's first table, or a quick reading). Its first line names the check it must change | used by `--selfcheck` |

`--selfcheck` lays each expected file over the binary's import (a declaration of the same name replaces the import's) and computes the verdicts with the P47 oracle's loader (`../p47/load.py`). The oracle reads one new field, `managedFrom` (Decision 4).

## Results on the binary of `b816efc` (2026-12-21)

| Command | Result |
|---|---|
| `checks.py --today` | 17 flip checks, 20 control checks, 1 drift check; failures 0. Every state imports without an error |
| `checks.py` | failures 18: the 17 flips (each `unmet`, since no guardrail is read) and the drift check (the edited SCP is not named). Every control passes |
| `checks.py --selfcheck` | 17 flips, 20 controls, 17 wrong-import checks; failures 0. Each wrong import changes the control it names |
| `../p47/run_core.sh --oracle`, `../p47/run_p45.sh --selfcheck` | as expected, with `managedFrom` in the oracle |
| `../p47/oracle.py B 300 4242` | (A) `diffs 0`; (B) `diffs 0`, none rejected |

The controls pass on today's binary only because it reads no guardrail. The wrong-import checks are what show that each control separates the memo's reading from the rejected one.

`out/` holds the generated files and is not tracked.

**Corrected 2026-12-21 (the user).** `g-scp-10` (an SCP that denies `LeaveOrganization`, with no delegation policy in the state) was a flip whose expected file wrote `revoke(ScpGuard111111111111)` into the guardrail's `deny`. With no delegation policy, 111111111111 is in `managedFrom`, so `DetachPolicy`, `UpdatePolicy` and `DisablePolicyType` also lift the SCP, and the oracle then answered `met` for `IamRoleAdmin` (`"*"` in that account), which AWS does not give. A guardrail's `Deny` writes `revoke(G)` only when it covers every route that lifts `G` for the sets it binds ([Decision 5](../../../docs/guardrail-import.md#decision-5-what-each-organizations-action-lifts), Decision 16). `g-scp-10` is now a control that stays `unmet`, with `g-scp-10.wrong.infra` the old reading; the new flip `g-scp-10b` adds a delegation policy naming 222222222222, which leaves leaving as the only route. The counts above were recomputed on the 751bdd0 binary after the change.

**Corrected 2026-12-21 (the coordinator, after the implementation).** `g-pb-03`, `g-pb-06` and `g-rcp-01`'s wrong files redeclared only the guardrail of the rejected option, and left the sets it also changes to the import. On the implementation's import those sets already carry the memo's reading (`IamRoleAtk`'s `revoke(BoundaryAtk)`, the copied `write(SqsQueueJobs)`, the bounded created set), so `--selfcheck` failed the three wrong-import checks. A wrong file now encodes the whole rejected option, derived by hand from its text: every declaration it changes is redeclared, and a declaration it would not write (`IamRoleCreated111111111111Ec2Only`) is redeclared as a set nobody creates, trusts or holds, since the overlay cannot remove one. `--selfcheck` gives failures 0 on both the 751bdd0 binary and the implementation.

**Added 2026-12-21 (the coordinator's ruling on `--guardrails`).** A case may hold a second state, its organization's, given with `--guardrails` (`case(..., guardrails=[...])`); a binary without the option (751bdd0) imports the workload's state alone. `g-org-01` and `g-gdorg-01` are flips (an SCP and a deny policy of the organization's state bind atk); `g-org-02` and `g-gdorg-02` are controls (a management role atk may assume, and `roles/iam.denyAdmin` granted to atk on the organization, both in the organization's state, lift them), each with a wrong file in which the organization's IAM is not read. Counts after: `checks.py` 19 flips, 22 controls, 1 drift check; `--today` (751bdd0) failures 0; `--selfcheck` 19 wrong-import checks, failures 0 on both binaries.

