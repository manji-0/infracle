# Checks for the permission questions of P52

<!-- derived-from ../../../docs/permission-questions.md#checks -->

Written before any implementation, from [permission-questions.md](../../../docs/permission-questions.md) alone. Since P52a the binary is asked for the forms it reads: a pattern as the subject, `.except`, `both`, `.besides` and `--who`. Run every command from the repository root. `B` is the release build.

| File | What it checks | Run |
|---|---|---|
| `semantics.py` | The proposed rules by explicit fixpoints, on the P51 oracle (`../compute/oracle.py`), and 27 rejected readings, each named by its Decision | used by the others |
| `core.infra` | 80 verdicts derived by hand, one beside each check | read by `load.py --core` |
| `load.py` | `--core`: `semantics.py` gives the verdicts, each rejected reading but one changes a verdict, the two extreme worlds answer for all of them, and the binary gives the verdict of each sentence it reads, with the list of who reaches the target. `--today`: what the binary says to each form of a later stage. With a file: every verdict, and what a `not decided` rests on | `python3 prototype/permissions/language/load.py --core B`, `--today B`, or `FILE.infra` |
| `oracle.py` | Random models against the binary where it can answer, and against every settling of the marks where it cannot. `--forms`: only the forms of P52a. `--keep DIR` writes their models, for `../perf/smt2_check.py z3` | `python3 prototype/permissions/language/oracle.py B [count] [seed] [--forms] [--jobs N]` |
| `mutants.py` | Plants a mistake at a time in the code of P52a: `load.py`, `oracle.py --forms` or a test must see each | `python3 prototype/permissions/language/mutants.py [--jobs N] [NAME...]` |
| `imports.py` | Nine Terraform states: what `can` says of an import without marks and with them. It has the one rejected reading that `core.infra` cannot hold | `python3 prototype/permissions/language/imports.py [B]` |
| `notes.py`, `data/notes.txt` | Which way each note of the import errs. With files, it sorts their notes | `python3 prototype/permissions/language/notes.py [FILE.infra ...]` |

## Results with P52a (2026-12-26)

| Command | Result |
|---|---|
| `load.py --core B` | 80 checks, 26 rejected readings, 41 asked of the binary, 10 of them with who reaches the target, failures 0 |
| `load.py --today B` | 6 forms refused, all of later stages; failures 0 |
| `oracle.py B 800 1` | differences 0; no rule untried |
| `oracle.py B 800 4242` | 2 differences, both in `worlds` ([below](#what-they-do-not-show)); no rule untried |
| `oracle.py B 800 777` | 1 difference, in `worlds`; no rule untried |
| `oracle.py B 800 20261 --forms`, `oracle.py B 800 777 --forms` | differences 0; no rule untried |
| `mutants.py` | 30 mistakes, all seen: 28 in the first run, and 2 when run again by name, after a crash of the oracle was mended and a test added |

The generator of random models changed with P52a, so a seed draws other models than in the results below.

## Results on `b497598`, before P52a (2026-12-26)

| Command | Result |
|---|---|
| `load.py --core B` | 80 checks, 26 rejected readings, 26 asked of the binary, failures 0 |
| `load.py --today B` | 10 forms refused, each with a diagnostic, and the fifth question answered; failures 0 |
| `oracle.py B 2000 1`, `oracle.py B 2000 4242` | differences 0; no rule untried |
| `imports.py B` | 9 cases, failures 0 |
| `notes.py` | 256 notes: gives 43, denies 14, key 1, place 1, beside 12, less 89, other 96; failures 0 |

## What they do not show

- **`oracle.py B 800 777` and `oracle.py B 800 4242` fail in `worlds`,** on one and two models. It is a finding about the memo's rule for `can` (P52c) and not about the binary, whose answers have no difference there ([Two findings](../../../docs/permission-questions.md#two-findings-for-the-user)).
- `semantics.py` and the binary follow the same memo. A rule that the memo has wrong is wrong in both, as with a component that runs as a created set.
- The oracle has no route tables: two networks reach each other when they share a parent.
- The join as a whole has no second implementation. Its permission half is compared with the binary through one component that runs as all the attacker holds, its network half through `resistsCompromise` without permissions. The rest is 11 verdicts of `core.infra`.
- `.during` stops the components a scenario names. A failed zone and `corrupts` are not read.
- The marks of `imports.py` are written by hand. They show what the import must write, and not that it can.
- Which way a note errs is a judgement, one regular expression per kind.
