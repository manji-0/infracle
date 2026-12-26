# Checks for the permission questions that have no form yet (P52)

<!-- derived-from ../../../docs/permission-questions.md#checks -->

Written before any implementation, from [permission-questions.md](../../../docs/permission-questions.md) alone. Run every command from the repository root. `B` is the binary, here the release build of `b497598`.

| File | What it checks | Run |
|---|---|---|
| `semantics.py` | The proposed rules by explicit fixpoints, on the P51 oracle (`../compute/oracle.py`), and 26 rejected readings, each named by its Decision | used by the others |
| `core.infra` | 78 verdicts derived by hand, one beside each check | read by `load.py --core` |
| `load.py` | `--core`: `semantics.py` gives the verdicts, each rejected reading but one changes a verdict, the two extreme worlds answer for all of them, and the binary gives the verdicts of today's sentences. `--today`: what the binary says to each new form. With a file: every verdict, and what a `not decided` rests on | `python3 prototype/permissions/language/load.py --core B`, `--today B`, or `FILE.infra` |
| `oracle.py` | Random models against the binary where it can answer, and against every settling of the marks where it cannot | `python3 prototype/permissions/language/oracle.py B [count] [seed]` |
| `imports.py` | Eight Terraform states: what `can` says of an import without marks and with them. It has the one rejected reading that `core.infra` cannot hold | `python3 prototype/permissions/language/imports.py [B]` |
| `notes.py`, `data/notes.txt` | Which way each note of the import errs. With files, it sorts their notes | `python3 prototype/permissions/language/notes.py [FILE.infra ...]` |

`oracle.py` with 2,000 models takes about 45 seconds on four processes.

## Results on `b497598` (2026-12-26)

| Command | Result |
|---|---|
| `load.py --core B` | 78 checks, 25 rejected readings, 25 asked of the binary, failures 0 |
| `load.py --today B` | 10 forms refused, each with a diagnostic, and the fifth question answered; failures 0 |
| `oracle.py B 2000 1`, `oracle.py B 2000 4242` | differences 0; no rule untried |
| `imports.py B` | 8 cases, failures 0 |
| `notes.py` | 256 notes: gives 53, denies 17, key 1, less 89, other 96; failures 0 |

## What they do not show

- The oracle has no route tables: two networks reach each other when they share a parent.
- The join as a whole has no second implementation. Its permission half is compared with the binary through one component that runs as all the attacker holds, its network half through `resistsCompromise` without permissions. The rest is 11 verdicts of `core.infra`.
- `.during` stops the components a scenario names. A failed zone and `corrupts` are not read.
- The marks of `imports.py` are written by hand. They show what the import must write, and not that it can.
- Which way a note errs is a judgement, one regular expression per kind.
