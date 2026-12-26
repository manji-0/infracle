# Checks for the permission questions of P52

<!-- derived-from ../../../docs/permission-questions.md#checks -->

Written before any implementation, from [permission-questions.md](../../../docs/permission-questions.md) alone. Since P52a the binary is asked for the forms it reads: a pattern as the subject, `.except`, `both`, `.besides` and `--who`. Run every command from the repository root. `B` is the release build.

| File | What it checks | Run |
|---|---|---|
| `semantics.py` | The proposed rules by explicit fixpoints, on the P51 oracle (`../compute/oracle.py`), and 29 rejected readings, each named by its Decision | used by the others |
| `core.infra` | 86 verdicts derived by hand, one beside each check | read by `load.py --core` |
| `load.py` | `--core`: `semantics.py` gives the verdicts, each rejected reading but one changes a verdict, the two extreme worlds answer for all of them, and the binary gives the verdict of each sentence it reads, with the list of who reaches the target. `--today`: what the binary says to each form of a later stage. With a file: every verdict, and what a `not decided` rests on | `python3 prototype/permissions/language/load.py --core B`, `--today B`, or `FILE.infra` |
| `oracle.py` | Random models against the binary where it can answer, and against every settling of the marks where it cannot. `--forms`: only the forms of P52a. `--keep DIR` writes their models, for `../perf/smt2_check.py z3` | `python3 prototype/permissions/language/oracle.py B [count] [seed] [--forms] [--jobs N]` |
| `alone.py` | A pattern against every set and every component asked alone, by the binary only, so that a wrong rule for who is a subject shows | `python3 prototype/permissions/language/alone.py B [count] [seed]` |
| `mutants.py` | Plants a mistake at a time in the code of P52a: `load.py`, `oracle.py --forms` or a test must see each | `python3 prototype/permissions/language/mutants.py [--jobs N] [NAME...]` |
| `imports.py` | Nine Terraform states: what `can` says of an import without marks and with them. It has the one rejected reading that `core.infra` cannot hold | `python3 prototype/permissions/language/imports.py [B]` |
| `notes.py`, `data/notes.txt` | Which way each note of the import errs. With files, it sorts their notes | `python3 prototype/permissions/language/notes.py [FILE.infra ...]` |

## Results with P52a (2026-12-26)

| Command | Result |
|---|---|
| `load.py --core B` | 86 checks, 28 rejected readings, 46 asked of the binary, 15 of them with who reaches the target, failures 0 |
| `load.py --today B` | 6 forms refused, all of later stages; failures 0 |
| `oracle.py B 800` with seeds 1, 777 and 4242 | differences 0; no rule untried |
| `oracle.py B 800 31337 --forms` | differences 0; no rule untried |
| `alone.py B 800 4242` | differences 0 |
| `mutants.py` | 34 mistakes, all seen |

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

- `semantics.py` and the binary follow the same memo. A rule that the memo has wrong is wrong in both, as it was with a component that runs as a created set ([corrected](../../../docs/permission-questions.md#two-corrections-of-this-memo)). `alone.py` closes that gap for who is a subject, and for nothing else.
- The oracle has no route tables: two networks reach each other when they share a parent.
- The join as a whole has no second implementation. Its permission half is compared with the binary through one component that runs as all the attacker holds, its network half through `resistsCompromise` without permissions. The rest is 11 verdicts of `core.infra`.
- `.during` stops the components a scenario names. A failed zone and `corrupts` are not read.
- The marks of `imports.py` are written by hand. They show what the import must write, and not that it can.
- Which way a note errs is a judgement, one regular expression per kind.
