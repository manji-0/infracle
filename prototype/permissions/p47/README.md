# P47 checks: grant adds, revoke lifts, guardrails, account scope

<!-- derived-from ../../../docs/grant-scope.md#checks -->

These checks were written before P47's implementation, from [grant-scope.md](../../../docs/grant-scope.md) alone. Each one failed on the binary before P47 and passes on the P47 implementation (branch `p47-grant-scope`). Run every command from the repository root. `B` is the binary under test (default `target/release/infracle`).

| File | What it checks | Run |
|---|---|---|
| `oracle.py` | Random models. With `P47_NO_RULE=1`, P44's syntax and rules must give `diffs 0` against the binary. By default, P47's rules on P44's syntax, and models in the new syntax, must differ. It also counts what each mutant would change | `P47_NO_RULE=1 python3 prototype/permissions/p47/oracle.py B 1000 4242`, and the same without `P47_NO_RULE` |
| `load.py` | Computes the `holds:` lines and verdicts of one `.infra` file with the oracle, under P47's rules or P44's (`--p44`) | `python3 prototype/permissions/p47/load.py FILE [--p44]` |
| `checks.py` | The audit probes and the new cases: every flip and every control in the memo's Fixes table, plus the O8 agreement between the S3b and S3c reading and the permission sets | `python3 prototype/permissions/p47/checks.py [--today] [B]` |
| `expected/` | The `p45-checks` answers under P47 (`aws.expected`, `gcp.expected`), and the permission sets the import must write (`aws.p47.infra`, `gcp.p47.infra`) | `sh prototype/permissions/p47/run_p45.sh [B]`, and `--selfcheck` to compute the answers from `*.p47.infra` with the oracle |
| `core.infra` | Hand-written probes of X1, `revoke`, scope, outsiders and created sets, with an `// expect:` line | `sh prototype/permissions/p47/run_core.sh [B]`, and `--oracle` to check the oracle |

## Results on the P47 binary (2026-12-20)

| Command | Result |
|---|---|
| `oracle.py B 1000 4242` and seed `7` | (A) P44 syntax: `diffs 0`; (B) new syntax (994 of 1,000 use it): `diffs 0`, none rejected, on each seed |
| `P47_NO_RULE=1 oracle.py A 1000 4242` and seed `7`, `A` the binary of `a30772e` | `diffs 0` on each: the P44 rules still describe the binary before P47 |
| `checks.py` | 32 flip checks, 31 control checks, 7 agreement checks; failures 0 |
| `checks.py --today A` | the same counts; failures 0 |
| `run_p45.sh` and `run_p45.sh --selfcheck` | same as both expected files |
| `run_core.sh` and `run_core.sh --oracle` | as expected |

**Changed at implementation:** `aws-6g` (a creator with `Action: "*"` that is denied the delete and its own policy edits) moved from the controls to the flips. Before P47 the binary writes the denied policy edits as a denied `grant` of the set itself, so its verdict is `met`, and `load.py --p44` agrees; under P47 the created role escapes the deny, so it is `unmet`. `aws-6h` asks the same state about the created set by name. That makes 32 flips, not 30. `expected/aws.p47.infra` gained the created sets ([grant-scope.md, Pinned outputs](../../../docs/grant-scope.md#implemented)), and `aws.expected` was recomputed with `--selfcheck`.

## Results on the binary before P47 (2026-12-20)

| Command | Result |
|---|---|
| `P47_NO_RULE=1 oracle.py B 1000 4242` and seed `7` | `diffs 0` on each |
| `oracle.py B 500 4242` | (A) P44 syntax: `diffs 326`; Decision 1 changes 0, Decision 6 alone 315, Decision 14 7. (B) new syntax: `diffs 498`, all 498 rejected by the binary. Mutants change: guardrail-ignored 143, revoke-as-grant 58, scope-ignored 74, created-bound-by-creator 0, grant-lifts-deny 0, lift-keeps-allows 8, anyone-not-held 101, trust-both-sides 208, over-ignored 25, hold-counts-start 11 |
| `checks.py --today` | 30 flip checks, 31 control checks, 7 agreement checks; failures 0. Rerun on main `a30772e` (P46): `gcp-24c`'s set verdict was already fixed by P46, so it is a control, and its S3c half is the agreement check `D15 S3c publisher` |
| `checks.py` | failures 36: the 30 flip checks and the 6 agreement checks that need P47 (`aws-82`'s agreement holds today). Every control passes |
| `run_p45.sh --selfcheck` | same as both expected files |
| `run_p45.sh` | differs (28 lines): 3 `gcp` verdicts and the `holds:` lines |
| `run_core.sh --oracle` | as expected. Every mutant changes at least one of its verdicts |
| `run_core.sh` | differs: every error the binary prints names a P47 construct (`Account`, `Policy`, `Guardrail`, `revoke`, `account`, `policies`, `anyone`, `createdBy`) |

The three mutants that decide no random model (`created-bound-by-creator`, `grant-lifts-deny`, and `lift-keeps-allows` since the fix below) are separated by `core.infra` (`Creator`, `Locked`, `Remover4`) and by `checks.py` (`aws-6f`).

**Generator, 2026-12-20:** a random `Policy` takes the account of the set it is attached to, because a `Policy` attached across accounts is the error `PolicyAccount`. The draw order is unchanged, so every other part of a model stays as it was.

**Fixed on 2026-12-20, before the implementation:** the oracle dropped every allow of a revokable `Policy`, even for a request that the `Policy` allows and does not deny. That made holding more shrink damage, and it contradicted the memo, where each request picks which revokable documents are gone. `core.infra`'s `Keeper` pins the fixed reading (`unmet`; the old oracle said `met`). After the fix, `P47_NO_RULE=1` still gives `diffs 0`, `core.infra` and both `run_p45.sh --selfcheck` inputs are unchanged, and on seed 4242 `lift-keeps-allows` changes 0 random models, where it changed 8 before.

`out/` holds the generated files and is not tracked.
