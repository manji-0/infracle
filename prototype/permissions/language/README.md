# Checks for the permission questions of P52

<!-- derived-from ../../../docs/permission-questions.md#checks -->

Written before the implementation, from [permission-questions.md](../../../docs/permission-questions.md) alone. Since P52a the binary is asked for the forms it reads: a pattern as the subject, `.except`, `both`, `.besides` and `--who`, since P52c for every `can`, since P52d for its `.during`, and since P52e for the checks that join the permissions with the network. Run every command from the repository root. `B` is the release build.

| File | What it checks | Run |
|---|---|---|
| `semantics.py` | The proposed rules by explicit fixpoints, on the P51 oracle (`../compute/oracle.py`), and 122 rejected readings, each named by its Decision | used by the others |
| `outage.py` | What is up while a scenario lasts, by recursion over the declarations, from the documents of the language | used by `semantics.py` |
| `core.infra` | 174 verdicts derived by hand, one beside each check | read by `load.py --core` |
| `join.infra` | 78 verdicts of the joined checks derived by hand, with a case for each departure of P52e from the memo | read by `load.py --core` |
| `calls.infra` | 67 verdicts derived by hand from [callers.md](../../../docs/callers.md) (P54a): messages for relays, relays that call, senders that are not read, callers that no state shows, claims and overrides | read by `load.py --core` and `crates/infracle-cli/tests/calls.rs` |
| `load.py` | `--core`: `semantics.py` gives the verdicts, each rejected reading but one changes a verdict, the two extreme worlds answer for all of them (for a check with `.during`, for every settling of what the outage leaves unknown in these two), and the binary gives the verdict of each sentence it reads, with the list of who reaches the target. `--today`: what the binary says to each form of a later stage. With a file: every verdict, and what a `not decided` rests on | `python3 prototype/permissions/language/load.py --core B`, `--today B`, or `FILE.infra` |
| `oracle.py` | Random models against the binary where it can answer, and against every settling of the marks where it cannot. A `can` is asked of both: the verdict, the chain, the places and that what a `not decided` rests on is enough and none of it can be left out. `--forms`: only the forms of P52a. `--can`: only `can`. `--one SEED`: one model. `--keep DIR` writes their models, for `../perf/smt2_check.py z3` | `python3 prototype/permissions/language/oracle.py B [count] [seed] [--forms\|--can] [--one SEED] [--keep DIR] [--jobs N]` |
| `during.py` | Random models for `.during` and `requires` of a set, with zones, routes, flows, roles of each mode, keys and imported parts: the verdict against `semantics.py`, by the extremes and for a quarter of the checks by every settling; the chain; what an `unmet` is laid on; `survives` of a service that needs the same part; one more failure; a scenario that touches nothing. `--readings` counts what each rejected reading changes. `--keep DIR` writes the models | `python3 prototype/permissions/language/during.py B [count] [seed] [--readings] [--keep DIR] [--jobs N]` |
| `joined.py` | Random models with permissions, route tables, NATs, links, relays, channels, and functions that somebody may call: every joined check of the binary, and each plain `resistsCompromise`, against `semantics.py`, which tries every set of holes; the minimal sets, the subjects, each step of the chain, and whether what a `not decided` names is enough and all needed; that one caller more moves no verdict toward `met`; and relations between answers of the binary alone. `--readings` counts what each rejected reading of the join changes, `--reading NAME` for one. `--keep DIR` writes the models | `python3 prototype/permissions/language/joined.py B [count] [seed] [--readings]` |
| `alone.py` | A pattern against every set and every component asked alone, by the binary only, so that a wrong rule for who is a subject shows | `python3 prototype/permissions/language/alone.py B [count] [seed]` |
| `mutants.py` | Plants a mistake at a time in the code of P52a, P52c, P52d (`during:*`), P52e (`join:*`) and P54a (`calls:*`): `load.py`, `oracle.py`, `during.py`, `joined.py` or a test must see each | `python3 prototype/permissions/language/mutants.py [--jobs N] [NAME...]` |
| `imports.py` | 76 Terraform states, one or more for each class of mark: what `can` says of the import as the binary writes it, by the binary and by `semantics.py`, what the verdict rests on, and what it would say without the marks. It has the one rejected reading that `core.infra` cannot hold | `python3 prototype/permissions/language/imports.py [B] [-v]` |
| `sound.py` | Random states of AWS and Google Cloud: `can` on the import against an evaluator of the providers' own rules, which reads neither the import nor its tables. `met` where it says no is a failure, and so is a kind of question that is never `met` | `python3 prototype/permissions/language/sound.py B [--seeds N] [--first N] [--cloud aws\|gcp\|aws-word\|gcp-word] [--jobs N] [--keep DIR] [--why 'KIND DEED']` |
| `import_mutants.py` | Takes away one mark of the import at a time, at every place that writes one: `imports.py`, `sound.py` or a test must see each | `python3 prototype/permissions/language/import_mutants.py [--jobs N] [--list] [PART OF A NAME...]` |
| `short.py` | Whether `noUnseenDenials` of an account means the same as `override X { deny: [] }` for each guardrail that it settles: verdicts, what they rest on, `drift` and `import --check`, on random states | `python3 prototype/permissions/language/short.py B [--seeds N] [--first N]` |
| `cost.py` | What `can` costs: the models of `../perf/gen.py`, components of unknown account, the largest tracked states | `python3 prototype/permissions/language/cost.py B` |
| `marks.py` | Whether P52b changes nothing but the marks, and P52c nothing but `unseenIn` (`--before COMMIT`): every tracked model on two binaries, and every tracked state, or those of a directory, imported by both | `python3 prototype/permissions/language/marks.py models\|states R B [--before COMMIT] [STATE or DIR ...]` |
| `share.py` | How much `can` would decide of the tracked states, and how much once the user settles what no state shows | `python3 prototype/permissions/language/share.py B [STATE ...]` |
| `notes.py`, `data/notes.txt` | Which way each note of the import errs. With files, it sorts their notes | `python3 prototype/permissions/language/notes.py [FILE.infra ...]` |

The callers of a function in a state (P54b) have checks of their own in [`../../callers`](../../callers): `probe.py` (the cases of the design), `callers.py` (random states against a second reading of the state, and the rule of the findings), `tracked.py` (that rule on every tracked state), `mutants.py` (mistakes in the import, each of which `callers.py` or a test must see) and `sources.py` (the quotes of [callers.md](../../../docs/callers.md)).

## Results with P54a (2026-12-29)

`R` is the binary of `8a553fa`.

| Command | Result |
|---|---|
| `load.py --core B` | 319 checks, 67 of them in `calls.infra`, 122 rejected readings, all asked of the binary, failures 0 |
| `joined.py B 500` with seeds 5, 6 and 7, on an earlier state of the code | differences 1, from a relation that was drawn too wide (below); code on a relay that calls was not tried, and is since |
| `joined.py B 600` with seeds 11 and 12, `joined.py B 250 13` | 15,279 verdicts and 30,036 comparisons with one caller more, differences 0. Seeds 11 and 12 counted no code on a relay that calls, since the count looked for another line of the chain; 13 has it four times, and no claim whose loss changes a verdict, which 11 and 12 have |
| `mutants.py 'calls: *'` | 41 mistakes; 3 were unseen, got a case in `calls.rs`, and are seen. Of nine of the older mistakes whose code moved, one was unseen, since the case for it is now a call; `UuVm` in `join.infra` is for it |
| `../perf/smt2_check.py z3 B Z3` on 45 models of `joined.py` and `calls.infra`, `Z3` 5.5.0 | 23,896 queries in 2,243 files, files where z3 differs 0. In the files that end in `-open`, 74 answers are `sat` and 207 `unsat`. `calls.infra` was not among them: the binary refuses it whole, since an `override` needs a file that extends another, and the script did not say so. It does now |
| The last code: `load.py --core B` | 343 checks, 123 rejected readings, all asked of the binary, failures 0 |
| The last code: `mutants.py 'calls: *'` and the older mistakes of the join | 124 mistakes, 3 unseen. Two got a case in `calls.infra` (`I11Db`, `I12Any`), one had to be placed again after its code moved; all three are seen |
| The last code: `../perf/smt2_check.py z3 B Z3` on 24 models of `joined.py`, and on `calls.infra` with each `override` in a file that extends the rest | 11,096 and 3,515 queries, files where z3 differs 0 |
| `joined.py B 150 77`, since it draws a function behind a relay with a store that admits the function alone | differences 0, every form tried. In 7 plain checks and 4 with permissions the answer turns on the relay calling the function |
| The same on a binary in which a relay calls no function that it forwards to, which `joined.py` did not see before | differences 29 |
| `mutants.py` on the 18 mistakes that only `joined.py` had seen, with the models as they are drawn now | unseen 0 |
| `joined.py B 300` with seeds 61 and 62 | differences 0. Neither has a chain that needs a source that a message does not say, a form that came up 3 times in 1,490 models before the change and 6 times in 1,050 since |
| `marks.py models R B` | 1,630 models: 20 differ, all of them with an imported function or service, or with the list of fields in an error. In 18 of them no verdict does |
| 500 models of the `joined.py` before P54a, on `R` and `B` | 14 differ beyond the new warning `ConnectsToFunction`. In each a channel delivers to a relay or to another channel, or a relay forwards to a channel |
| `../../forwarding/oracle.py B 300` | diffs 0 |
| 200 functions and 200 roles, half of them senders of every function; user CPU of `verify` | 0.02 to 0.11 s per model of two or three checks. `infracle.verify` in the language server answers 8 checks in 0.15 s, and in 0.05 s with a deadline of 0.02 s, all `not decided`. A plain check whose attacker can take over a hundred functions took `R` over 40 s |

`joined.py` found that `semantics.py` left out "elsewhere" among the places of a component on no network, when it is read as on any. The binary had it right. It also found that a component with a `deliversTo` that can be taken over was not, in the binary, and that a plain check left a relay on no network out of doubt when it only calls. The relation drawn too wide asked of a plain check that no other part on no network would do instead of the one it names.

## Results with P52e (2026-12-28)

`R` is the binary of `7e873b8`.

| Command | Result |
|---|---|
| `load.py --core B` | 243 checks, 69 of them in `join.infra`, 98 rejected readings, all asked of the binary, 15 with who reaches the target, failures 0. It takes four minutes |
| `load.py --today B` | 14 forms refused, failures 0 |
| `joined.py B 1500 88000` on the last code; before it, 1200 from 5000, 600 from 31000, 250 from 777 | differences 0 and nothing untried; the run of 1200 had one report, from a relation that was drawn too wide (below) |
| `joined.py B 100 9000 --readings`, `joined.py B 400 9100` with `--reading` for those that the first did not reach | each rejected reading of the join changes a verdict but `attached-network-alone` and `both-with-holes-of-its-own`, which `join.infra` holds alone |
| `mutants.py 'join: *'` | 73 mistakes. The first run of 64 left 3 unseen; two got a test, and the third showed a test that asked a model with an error and so saw nothing. Those and 9 more were run after it: unseen 0 |
| `mutants.py` with the names of P52a | 34 mistakes, unseen 0. Those in `can` were not run again |
| `import_mutants.py` | NOT run as a whole. 23 of its 155 places were, among them the one in `drift.rs`, the only file of the import that P52e changed: unseen 0. The rest was stopped at one to two minutes a place. `marks.py states` says that both binaries import the same |
| `../perf/smt2_check.py z3 B Z3` on 250 models of `joined.py`, `join.infra` and the sample, `Z3` 5.5.0 | 98,358 queries in 10,870 files, files where z3 differs 0 |
| `marks.py models R B`, `marks.py states R B` | 1,869 models, 4,623 files of `--smt2`, and 30 states: differing 0. Models with the new methods are left out. On the 250 models of `joined.py` and two more, with each joined check asked plainly as well: `R` without the joined lines, and `B` without and with them, print the same 3,973 blocks of plain checks and sets |
| `oracle.py B 1500 760001`, `oracle.py B 1500 760002 --can`, `oracle.py B 300 710002 --forms`, `alone.py B 400 710004`, `during.py B 300 710005` | differences 0. Each of the first two leaves one rule untried and exits with 1 for it. `oracle.py B 2500 63500` tries every rule, differences 0 |
| `imports.py B`; `sound.py B` with 300 states of `aws` from 71000000 and of `gcp` from 72000000 | 76 cases, failures 0; 13,897 questions, wrong 0 |
| `checks.py` of `../p47`, `../guardrails`, `../templates`, `../compute`, `../datastores` | failures 0 |
| Again on the last code, which reads less of what a channel feeds as out of reach: `load.py --core B`, `joined.py B 1000` from 80100001 and from 80200001, `oracle.py B 2500 63500`, `alone.py B 400 80400001`, `during.py B 300 80500001`, `marks.py models\|states R B` | 250 checks, 76 of them in `join.infra`, 100 rejected readings, failures 0; 22,000 verdicts, differences 0 and nothing untried; differences 0 in the others; differing 0 |

The review found a false `met` that no run above could see, since `semantics.py` had it from the same memo: a component without `attaches` that a channel feeds was out of the doubt, also behind a relay and in an import. With the rule corrected, `joined.py` 150 from 70700001 has 2 differences on the binary before and none on the one after. It draws no part that an import wrote, so `join.infra` and `joined.rs` alone hold that half.

`joined.py` found one mistake in the code: compute that is written as the last step of a chain was not named as running the attacker's code. It found two in `semantics.py`: a plain `resistsCompromise` read `codeFrom` and `encryptedWith`, which made it `unmet` too often, and the closure stopped one round too early after a `pass`, which made a check `met` too often. The binary was right in both.

The relation "one thing more never helps the defender" was wrong for two checks with one more `runsAs`, and is now told by what the check asks: a component leaves a pattern of which it no longer matches every set, and `"hold"` with a pattern leaves out what is held from the start.

`oracle.py` asks the join as it is now: one component that runs as all the attacker holds. Before, it ran as the sets of what is taken over, which leaves out the logins of it.

## Results with P52d (2026-12-28)

`R` is the binary of `c583962`.

| Command | Result |
|---|---|
| `load.py --core B` | 174 checks, 73 rejected readings, 163 asked of the binary, 15 of them with who reaches the target, failures 0 |
| `load.py --today B` | 11 forms refused, failures 0 |
| `during.py B 1500 9000001`; 700 from 8100001; before the marks were drawn, 1500 from 7000001 and 800 from 400001 | 123,316, 57,010, 122,864 and 65,336 checks, differences 0. Each kind of doubt has checks of all three verdicts but the target that is down, whose doubt never ends in a `met` |
| `during.py B 700 90001 --readings` | each rejected reading of the outage changes a verdict but `down-place-asks-plainly`, which `core.infra` holds alone |
| `mutants.py 'during:*'` | 57 mistakes. The first run left 4 unseen and one did not build; a case of `core.infra`, two tests and a correction of the mistake were added, and those 5 run again: unseen 0 |
| `mutants.py` for the mistakes in `can` of P52c, whose code changed | 81 mistakes, unseen 0; one did not build at first and was run again. The 34 of P52a and those of `noUnseenDenials` that no verdict reads were not run again |
| `../perf/smt2_check.py z3 B Z3` on 350 models of `during.py`, `Z3` 5.5.0 | 300,430 queries, files where z3 differs 0 |
| `marks.py models R B`, `marks.py states R B` | 1,869 models, 4,623 files of `--smt2`, and 30 states: differing 0 |
| `oracle.py B 3000 62000 --can`, `oracle.py B 500 64000 --forms`, `oracle.py B 2500 63500`, `alone.py B 300 91` | differences 0; no rule untried |
| `imports.py B`; `short.py B --seeds 300 --first 7000000`; `sound.py B` with 600 states of `aws` from 41000000 and of `gcp` from 42000000 | 76 cases, failures 0; differences 0; 28,300 questions, wrong 0 |
| `checks.py` of `../p47`, `../guardrails`, `../templates`, `../compute`, `../datastores` | failures 0 |
| Again on the last code, from other seeds: `during.py` 900 from 880001, `sound.py` with 1,200 states of `aws` from 5520001 and of `gcp` from 5530001, `oracle.py` 2500 from 5600001 and 2500 from 63500 in four parts, `marks.py`, `mutants.py 'during: a check that rests*' 'during: no warning*'` | 74,140 checks, differences 0; 56,248 questions, wrong 0; differences 0, where the first run exits with 1 since it never tried `policy-is-detached`, and the four parts try every rule between them; differing 0; 4 mistakes, unseen 0 |

`during.py` found two mistakes in the code while it was written. A part of the import that is repaired within a grace was taken for whole, which gave a `met` that nobody knows. And without `.from`, a place that fails was asked the question of the plain check, so that one more failure turned an `unmet` into a `not decided`.

## Results with the policies of functions and projects (2026-12-28)

What `aws_lambda_resource_policy` and `aws_codebuild_resource_policy` allow is read ([data-policies.md, Decision 8](../../../docs/data-policies.md#decision-8-a-functions-resource-policy)). `sound.py` draws the first; its states are otherwise the same. The second is in `terraform_function_policy.rs` alone. `R` is the binary of `14ff28d`.

| Command | Result |
|---|---|
| `sound.py R --cloud aws --seeds 3000 --first 21000000` | 88,508 questions, wrong 0; 121 that are truly allowed are `unmet` |
| The same on `B` | wrong 0; truly allowed and `unmet` 0 |
| `sound.py B --cloud aws --seeds 4000 --first 31000000` | 117,992 questions, wrong 0; truly allowed and `unmet` 0 |
| The same for `aws-word` | 117,992 questions, wrong 0; truly allowed and `unmet` 500. There the state holds policies that cannot be read |
| `marks.py states R B` | 30 tracked states, differing 0. None holds a build project |
| `import_mutants.py "function's policy" "a trace: a policy"` | 14 mistakes, unseen 0. The other places were not run again |
| `marks.py models R B` | 1,869 models, 4,623 files of `--smt2`, differing 0 |
| `imports.py B`, `share.py B`, `checks.py` of `../p47`, `../guardrails`, `../templates`, `../compute`, `../datastores` | failures 0; `share.py` as below |

## Results after a trace in the state stopped being settled (2026-12-28)

The review of P52c found that `noUnseenDenials` settled denials of which the state holds a part ([A trace in the state](../../../docs/permission-questions.md#a-trace-in-the-state)). `R` is the binary of `aae671c`, `B` that of `3cd2028`. `can.rs` did not change, so `oracle.py` and `alone.py` were run before the correction only.

| Command | Result |
|---|---|
| `oracle.py B 1500 90210`, `oracle.py B 3000 555001 --can`, `alone.py B 800 90210` on `6e49e42` | differences 0; no rule untried |
| `load.py --core B` | 110 checks, failures 0 |
| `imports.py B` | 76 cases, failures 0. The binary of `6e49e42` fails 5 of them |
| `sound.py --cloud aws-word --seeds 800 --first 100`, the same for `gcp-word`, on `6e49e42` | 37,419 questions, wrong 298 |
| The same on `B` | wrong 0 |
| `sound.py B --cloud aws --seeds 1500 --first 9100000`, `gcp` from 9300000 | 70,039 questions, wrong 0 |
| `sound.py B --cloud aws-word --seeds 2500 --first 9200000`, `gcp-word` from 9400000 | 117,147 questions, wrong 0. In AWS 288 that are truly allowed are `unmet`: the policy of the key is not read, and it names the set. The import has a note there |
| `short.py B` | 1,200 states, differences 0 |
| With the policies of functions and projects that the import does not read, on the final code: `sound.py` with 1,200 states of `aws-word` from 9500000, 800 of `aws` from 9600000 and 800 of `gcp-word` from 9700000 | 73,134 questions, wrong 0. It draws neither of the two resources; a test of `terraform_marks.rs` does |
| `oracle.py B 1500 90333 --can` on the final code | differences 0; no rule untried |
| `marks.py states` on 800 states of `aws-word` and 800 of `gcp-word`, with the tracked ones | `verify` and `compromise` answer as `aae671c` does. The imports differ in what stands for unread denials, and in 34 states in the mark that `sqs:PurgeQueue` lost |
| `share.py B` | of 265 questions that are not `unmet`, met 0 as imported, 138 with `noUnseenDenials`, 142 once attached policies are settled too |
| `marks.py models R B --before aae671c` | 1,869 models, 4,623 files of `--smt2`, differing 0. Write the `out/` of `../p47`, `../guardrails` and `../templates` with `R` first |
| `import_mutants.py "a trace" UnreadPolic doubt` | 46 mistakes, unseen 0. The places that these words do not name were not run again |
| `checks.py` of `../p47`, `../guardrails`, `../templates`, `../compute`, `../datastores` | failures 0 |

## Results with P52c (2026-12-28)

`R` is the binary of `0607131`, the last one without `can`. `B` is built from the last change of `crates/` but tests.

| Command | Result |
|---|---|
| `load.py --core B` | 110 checks, 42 rejected readings, 96 asked of the binary, 15 of them with who reaches the target, failures 0 |
| `load.py --today B` | 10 forms refused, failures 0 |
| `oracle.py B 3000 --can` with seeds 20261228, 77001 and 88002, `oracle.py B 3000 88003`, `oracle.py B 800 53 --forms`, `alone.py B 800 54` | differences 0; no rule untried |
| `imports.py B` | 70 cases, failures 0 |
| `sound.py B --cloud aws --seeds 4000 --first 15000000` | 118,356 questions: met 7%, unmet 61%, not decided 32%. Truly allowed 11,420, of them met 8,190 and unmet 0. Wrong 0 |
| `sound.py B --cloud gcp --seeds 4000 --first 15000000` | 69,446 questions: met 15%, unmet 58%, not decided 27%. Truly allowed 13,243, of them met 10,213 and unmet 0. Wrong 0 |
| `short.py B --seeds 3000` from 3000000 and from 5000000 | 12,000 states, differences 0 |
| `share.py B` | of 265 questions that are not `unmet`, met 0 as imported, 158 with `noUnseenDenials` on every account, 164 once attached policies are settled too. All 1,731 questions of a round take the binary about 0.14 s |
| `cost.py B` | [the table of the memo](../../../docs/permission-questions.md#the-encoding-and-what-it-costs) |
| `marks.py models R B --before 0607131` | 1,869 models, 4,623 files of `--smt2`, differing 0. Models with a `can` are left out, and so are the names of the new fields and of `can` in the lists of an error message |
| `marks.py states R B --before 0607131`, the tracked states and 3,313 random ones | 3,344 states, differing by `unseenIn` alone |
| `../perf/smt2_check.py z3 B Z3` on 602 models with `can`, `Z3` 5.1.0 | 74,185 queries, files where z3 differs 0 |
| `mutants.py` | 119 mistakes, 85 of them in `can` and `noUnseenDenials`, unseen 0 |
| `import_mutants.py 'marks.rs doubt' 'org.rs write_org_guards' 'resource.rs'` | the 29 places that write an `Unread...` guardrail or read a resource policy: unseen 0. The other 99 were not run again |
| `../p47`, `../guardrails`, `../templates`, `../compute`, `../datastores`: `checks.py`; `run_p45.sh`, `run_core.sh`, `load.py --core`, and `oracle.py B 300 5` | failures 0, differences 0 |

The oracle found two mistakes in the code while it was written, a `met` where the language says no and a `not decided` where it says yes, and one in `semantics.py`: a `Policy` without an `account` lives in the account of its set, and the rules here read it as in none.

## Results after `sqs:PurgeQueue` stopped proving (2026-12-28)

`R` is the binary of `aae671c`.

| Command | Result |
|---|---|
| `imports.py B` | 58 cases, failures 0 |
| `sound.py B --cloud aws --seeds 3000 --first 5000000` | 88,964 questions, wrong 0. It no longer takes `sqs:PurgeQueue` for a way to delete a queue |
| Imports by `R` and by `B` of 1,500 states of `sound.py` with their organizations, and of the tracked states | They differ in `delete` on queues alone. More rights are marked. A Deny of `sqs:PurgeQueue` alone, and a boundary that leaves it out alone, are marked no longer: `sqs:DeleteQueue` deletes the queue whatever they say |
| `share.py B` | as below |
| `import_mutants.py "empty a queue"` | seen |

## Results with P52b (2026-12-28)

`R` is the binary of `dd6a053`.

| Command | Result |
|---|---|
| `load.py --core B` | 89 checks, 29 rejected readings, 47 asked of the binary with their marks, 15 of them with who reaches the target, failures 0 |
| `load.py --today B` | 4 forms refused, all of later stages; failures 0 |
| `oracle.py B 800` with seeds 1 and 4242, `oracle.py B 800 31337 --forms`, `alone.py B 800 4242` | differences 0; no rule untried |
| `imports.py B` | 56 cases, failures 0 |
| `sound.py B --cloud aws --seeds 10000 --first 200000` | 296,084 questions: met 5%, unmet 61%, not decided 33%. Truly allowed 29,730, of them met 15,341 and unmet 0. Wrong 0 |
| `sound.py B --cloud gcp --seeds 10000 --first 200000` | 173,231 questions: met 15%, unmet 58%, not decided 27%. Truly allowed 32,856, of them met 25,130 and unmet 0. Wrong 0 |
| `sound.py B`, `--cloud aws --seeds 5000 --first 1300000`, the same with 3000 from 2600000, and `--cloud gcp --seeds 3000 --first 2600000`, on the final code | 288,493 questions, wrong 0. The two rows above ran before the last five corrections |
| `import_mutants.py` | 10 mistakes added with the last corrections, all seen. Before them, 116 places: 113 seen, 3 that change nothing, each with its reason in the script. One whole run (67 minutes with 6 jobs) left 6 unseen; tests were added and those places run again |
| `marks.py models R B` | 1,869 models, 4,623 files of `--smt2`, differing 0. It reads the `out/` of `../p47`, `../guardrails` and `../templates`: write them with `R` first, as [../perf](../perf/README.md) says, or `R` cannot read their marks |
| `marks.py states R B` | 30 tracked states and 2,610 random ones, differing 0 |
| `share.py B` | of 265 questions that are not `unmet`, met 0 as imported, 158 once the guardrails and the policies of functions are settled, 164 once attached policies are too |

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
- `oracle.py` has no route tables: two networks reach each other when they share a parent. `joined.py` has them.
- The join has a second implementation in `semantics.py`, written from the documents, and it follows the same memo. Which rules there are, such as that a `pass` starts compute on every network, rests on `join.infra` and on nobody else. `joined.py` draws no transit gateway, and about a dozen components; `join.infra` has one.
- `outage.py` does not know which packets cross a VPN, a Direct Connect or a peering, nor a NAT that a firewall has to admit. `during.py` draws none of them. `survives` is the independent word on what is up, and it reads the circuit that `can` reads.
- `sound.py` draws a role of another account, users, boundaries, resource policies, key policies, trusts, service control policies and the common conditions, on eight kinds of component of AWS and five of Google Cloud. It draws no group, no cluster, no compute but one function, never a component as the subject, no resource control policy, no organization policy and no public grant. Whether an action does its deed is written there by hand from the providers' pages, for those kinds. For the other rows `proves.tsv` is the only evidence.
- Which way a note errs is a judgement, one regular expression per kind.
