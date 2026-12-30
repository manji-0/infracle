# Questions about permissions that have no form (P52)

<!-- derived-from ./audit-permissions-2026-12.md#cannot-be-expressed -->
<!-- constrained-by ./permissions.md#the-check-cannot -->
<!-- constrained-by ./grant-scope.md#semantics -->
<!-- constrained-by ./compromise.md#computation -->
<!-- constrained-by ./sat-performance.md#decision-1-what-a-chain-may-depend-on -->

Status: **the user took every recommended Decision (2026-12-26). P52a to P52e are implemented ([P52a](#implemented-p52a), [P52b](#implemented-p52b), [P52c](#implemented-p52c), [P52d](#implemented-p52d), [P52e](#implemented-p52e)).** The user confirmed the [departures of P52e](#departures-from-decisions-9-and-10) on 2026-12-28. The checks are in [`prototype/permissions/language/`](../prototype/permissions/language/README.md). Statements about "today" were run on the binary of `b497598`.

## Overview

The audit lists questions that no sentence can ask ([X3](./audit-permissions-2026-12.md#cannot-be-expressed)). This memo gives each a form.

| Question | Today | Proposed |
|---|---|---|
| Can the break-glass role do it? | `can` is `UnknownPredicate` | `can(Glass, "delete", Db).from(CorpLan)` with three verdicts |
| Can it with the identity provider down? | No form | `.during(LoseIdp)`, and `requires` on a permission set |
| Who can reach X? Does nobody but these? | A pattern as the subject is `WrongKind` | `cannot("*", "delete", Db).except(Admin)` |
| Does no one hold both A and B? | No form | `cannot("*", both(write(Repo), write(Prod)))` |
| Does it come to hold any other set? | **Answered since P47** | A list of sets that are expected: `.besides(Viewer)` |
| What does a credential reach together with a foothold? | Each check sees its own half | `resistsCompromise(Db, 1).withPermissions()`, `cannot(...).withFootholds(n)` |

**The weightiest Decision is the first.** Everything the import does not know is read as reachable. That is safe for `cannot`. For `can` it is the wrong way round, and nothing in the model says where it happened. The import writes this same line for three different policies:

```ts
const IamRoleAtk: PermissionSet = { label: "aws_iam_role.atk", allow: [delete(DbInstanceOrders)], ... }
```

- an Allow of `rds:DeleteDBInstance`;
- the same Allow under `aws:MultiFactorAuthPresent`, which is not read;
- the same Allow beside a Deny without a second factor, which is dropped.

The difference is in a `// note:`, which is a comment. `imports.py` checks that the three lines are equal.

No existing sentence changes its meaning under any recommendation here. The oracle finds no difference from the binary on 4,000 random models ([Checks](#checks)).

## What is true today

Each row was run. The first five are in `load.py --today`, the next three in `core.infra`, where the binary is asked as well.

| Sentence | Answer | What it shows |
|---|---|---|
| `can(Glass, "delete", Db)` | `UnknownPredicate` | No positive requirement |
| `cannot("*", "delete", Db)` | `WrongKind`, "expected a name" | No subject pattern |
| `cannot(Glass, both(...))` | `Syntax` | No conjunction |
| `.except`, `.besides`, `.withFootholds`, `.withPermissions` | `UnknownMethod` | |
| `cannot(Lone, "hold", "*")` for a set with no way out | **`met`** | The fifth question has an answer |
| `cannot(JDeploy, "delete", JDb).from(Internet)`, where `JDeploy` may replace a function in the VPC whose role deletes the database from the VPC | **`met`** | A place gained on the way is not counted. Without `.from` it is `unmet` |
| `resistsCompromise(JDb, 1)` on the same model, with a web server that runs as `JDeploy` | **`met`** | The network check reads no credential |
| `cannot(VLift, ...)` and `cannot(VHold, ...)`, where one lifts a guardrail and the other deletes behind it | both `met` | One subject at a time. A component that runs as both gives `unmet`, so two stolen credentials can be asked today |

**The fifth question is no longer open.** [iam-import.md](./iam-import.md#implemented-in-p46) says that `cannot(X, "hold", "*")` is always `unmet`, and the audit's X3 says the same. P47's [Decision 14](./grant-scope.md#decision-14-hold-with-a-pattern) changed that: a pattern leaves out the sets held from the start. The binary does so.

**An unread `cannot` is not a `can`.** One can pin `cannot(Glass, "delete", Db)` as `unmet` in a `// expect:` line. It then says that an attacker reaches the deed by *some* route, from *some* place, if everything unread is in his favour. A set that may only `grant` itself rights passes, and so does a role whose Deny was dropped.

## Decisions

Each Decision gives its options, what they cost, a recommendation and the strongest argument against it. Following the user's rule, no option is recommended because it is quick.

### Decision 1: what `can` claims

<!-- constrained-by ./iam-import.md#conditions -->
<!-- constrained-by ./iam-import.md#reading-a-statement -->

| Option | Effect | Cost |
|---|---|---|
| (a) `can` is `met` when `cannot` is `unmet` | In the nine imported cases of `imports.py` it is always `met`. In one that is right. In the others it is false, or the state does not say | None |
| (b) `can` is `met` or `unmet` on hand-written sets, and always `not decided` on imported ones | Never false. Says nothing where most models come from | Small |
| **(c) Three verdicts over marks.** The import marks what it does not know (Decision 2). `met`: true however each mark is settled. `unmet`: false however each is settled. `not decided`: it depends, and the output names the marks | Sound both ways, and it says what to look up | Marks in the language and in every reader of the import |
| (d) As (c), but `unmet` in place of `not decided` | Two verdicts. A break-glass role behind an unread condition looks broken | As (c) |

**Recommended and taken (2026-12-26): (c).** The repository has `not decided` for this already: a `resistsCompromise` on a target with no network. The exit code follows [the same rule](./cli-reference.md#exit-codes).

`met` claims this and no more: *by what the model writes, the subject may do the deed from every place asked about, using only rights it is given.* It does not claim that the call succeeds. Quotas, deletion protection and a wrong password are not in the model. The `bounds:` line should say so.

`unmet` needs no mark: the widest reading fails. It can still be a false alarm on an import, where a right is "read as giving nothing". That errs to the safe side of a requirement, and the note is there. Only `met` needs the marks.

**Strongest argument against:** on a real import most answers will be `not decided` at first, because no state shows every guardrail (Decision 2). A user may read that as a tool that cannot answer.

### Decision 2: how an assumption reaches the verdict

<!-- constrained-by ./guardrail-import.md#decision-14-guardrails-held-in-another-state -->
<!-- constrained-by ./guardrail-import.md#decision-16-which-deeds-a-guardrails-deny-covers -->
<!-- constrained-by ./compute-roles.md#proved-and-assumed -->

Two kinds of thing are uncertain: a right that may not be there, and a denial that may be. The second is not in the model at all today.

**The mark** is `.uncertain()` on a statement, and `uncertain(X)` in a list of names, as `soft(X)` and `caller(K)` are written.

| Place | What a mark means | `cannot` and `compromise` read it as | `can` |
|---|---|---|---|
| `allow`, a guardrail's ceiling, `admits`, `trusts`, `runsAs`, `unlocks` | It may be missing | There | Needs it: `not decided` |
| `deny` of a set, a `Policy` or a `Guardrail` | It may hold | Not there | Is stopped by it: `not decided` |
| `encryptedWith: [uncertain(caller(K))]` | The reader may need the key | `[K]` | Needs the key, or is `not decided` |

So the marks change no answer of today.

**An account that is not known is an assumption too.** The import leaves `account` out of a bucket, because no attribute says whose it is ([data-policies.md, Decision 13](./data-policies.md#decision-13-accounts-guardrails-compromise-and-notes)). The evaluator then reads it as in everybody's scope and behind no guardrail with `over`. No mark is needed, since the missing field shows it: for `can`, a generated component without `account` may be in any account of the model, or in one that the model does not name. `can` is `met` only when all of these agree. Case `perimeter` of `imports.py` is a bucket behind a resource control policy that the state does hold, and would be `met` without this rule. A generated *set* without an account makes the check `not decided`, since it cannot be placed. A hand-written declaration without one is read as written.

| Option | Effect | Cost |
|---|---|---|
| (a) One flag per set: "something here is not proven" | One unread condition on one statement makes every `can` of the set `not decided`, and the output cannot say why | Small |
| **(b) Marks on statements and names, and `marked: true` on each generated declaration.** An import from before the marks lacks the flag, and every `can` on that model is `not decided` until the state is imported again | Precise. An old file is not trusted by mistake | Every reader that errs toward reachable must write its mark. Generated files change, and `drift` compares marks |
| (c) The opposite default: the import marks what it has **proven** (`.proven()`, `closed: true` for "no deny is missing") | A reader that forgets gives `not decided`, not a false `met` | Every generated line changes. A dropped Deny leaves no name to print. A hand-written statement needs either the mark or a rule that tells the two apart |

**Recommended and taken (2026-12-26): (b), with the mark forced by the types of the importer.** A note that widens should not compile without saying which mark it writes, and a row of the action table should not compile without its `proves` column (below). Tests alone would not hold this.

**What has to be marked.** `notes.py` sorts the 256 shapes of notes that the binary prints on the states of the check directories and the tracked models:

| Way it errs | Shapes | Example | Mark |
|---|---|---|---|
| Gives more | 43 | "the Allow is read without it"; `iam.serviceAccounts.setIamPolicy` "is read as assume"; "what it unlocks is not proved" | On the allow, trust, `runsAs` or `unlocks` |
| Denies less | 14 | "a Deny whose condition on ... is dropped"; "no ceiling is written for it" | A marked deny |
| May need a key | 1 | "its reader needs the key too, object by object" | `uncertain(caller(K))` |
| Account not known | 1 | "its ARN names no account" | None: the rule above |
| Either way, on a step `can` never takes (Decision 4) | 12 | `iam:CreateAccessKey` "is read as pass" | None |
| Gives less | 89 | "read as giving nothing" | None. A false `met` for `cannot`. For `can` at worst a false `unmet` |
| Says nothing of rights | 96 | Networks, switchovers | None |

So 58 of 256 shapes need a mark. **For `runsAs` the importer has the bit already:** `Field::RunsAs` carries `sure` for each set, `drift` lets an override drop a set that is not sure ([Proved and assumed](./compute-roles.md#proved-and-assumed)), and the generated text leaves the bit out. The mark there is that bit written down, so the two cannot disagree. Allows, trusts and dropped denies have no such bit.

Three widenings have **no note** today, so the notes are not enough:

1. **One action stands for a deed.** `read(Db)` is written for `rds:CreateDBSnapshot`, which copies the data to a place the role may not read. For an attacker that counts. For an operator it does not. Each row of the action tables needs a second column: whether that action alone *is* the deed for somebody who does his work. `s3:GetObject` proves `read`. `rds:CreateDBSnapshot` does not.
2. **A part stands for the whole.** `s3:GetObject` on `data/public/*` becomes `read` of the bucket. An allow is proven only when it covers the whole resource. (There is a note for stores, and none for other kinds.)
3. **Guardrails outside the state.** Service control policies and deny policies usually lie in the state of the organization, and the import prints no note when they are missing. It would then write one more guardrail, here for AWS:

```ts
const UnreadGuardrails: Guardrail = { label: "service control policies of 111111111111, not in the state",
  deny: [any("*").uncertain()], bounds: [AwsAccount111111111111] }
```

It makes every `can` in that account `not decided`, and the output names it. Two things settle it: `--guardrails ORG_STATE`, which exists, or `override UnreadGuardrails { deny: [] }`, which is then the user's own claim. Leaving it out would give `met` for a role that an SCP stops.

**Strongest argument against:** the `proves` column is a judgement per row, for every row of the AWS and Google tables, each to be checked against a page. A wrong `proves` is a false `met`. Option (b) of Decision 1 has no such risk.

### Decision 3: for whom, on what and from where

`cannot` asks whether *some* choice works. `can` has to ask whether *every* one does.

| Part | `cannot` | `can` |
|---|---|---|
| `.from(N)` | Some place in `N` | Every place in `N`: `N` and each network that is part of it |
| No `.from` | Some network, or `elsewhere` | Every network, and `elsewhere` |
| A role or a pattern as the target | Some member | Every member |
| A component as the subject | Any set it runs as | The same: its code picks the set |
| A target that names nothing | `met`, with `UnmatchedPattern` | `not decided`, with the warning |
| Requests of one chain | Each from its own place | All from one place: an operator sits somewhere |
| `"any"` | Any of the three deeds | Refused. Write one check per deed |

| Option | Effect | Cost |
|---|---|---|
| (a) Some place, as `cannot` | A role that works from one floor passes for the whole office | One meaning of `.from` |
| **(b) Every place, as in the table** | `allow: [delete(Db).from(CorpLan)]` with no `.from` on the check is `unmet`, and the output says from where | Two meanings of `.from` |

**Recommended and taken (2026-12-26): (b).** A requirement that holds in one of the places it names is not met. **Strongest argument against:** the same method means "some" on one check and "every" on the other. The reference has to say it in the first sentence.

### Decision 4: which steps count as access

<!-- constrained-by ./permissions.md#escalation -->
<!-- constrained-by ./data-policies.md#decision-9-what-a-secret-unlocks -->

| Option | Effect | Cost |
|---|---|---|
| (a) The subject's own statements only | Misses the usual break-glass: a person assumes a role | Small |
| **(b) Own statements, `assume`, and reading a secret that `unlocks` a login** | What an operator does without changing anybody's rights | A second closure with fewer steps |
| (c) Every escalation | A role that may `grant` itself rights "can" do everything. So can one that may overwrite a function | None |

**Recommended and taken (2026-12-26): (b).** The evaluator is also wide by itself, apart from the import. This is each such rule, and what `can` does with it:

| Rule of the evaluator | For `can` |
|---|---|
| `grant`, `revoke`, `pass`, a takeover by `write`, a created set, the principal that a rewritten policy lets in | Not a step |
| A `Policy` may be detached for one request and used in the next | Never detached. Its denies hold |
| `delete(K)` deletes what the key encrypts; `write` of a source writes what runs it (`codeFrom`) | Not the deed asked about |
| **Of several `caller(K)`, one key is enough** | Every key. The data may be under any of them |
| A login reaches its database whatever the network says ([data-policies.md, Decision 9](./data-policies.md#decision-9-what-a-secret-unlocks)) | The routes and a firewall that is written must lead from the place to the target. Otherwise `not decided`. A target that attaches to no network has no such condition |
| A target with no account is in everybody's scope and behind no `over` | A generated one may be in any account (Decision 2) |
| `anyone` sets are held | Held as well: what everybody may do, the operator may |

A login that opens an API and no database looks the same in the model. This is why a missing route gives `not decided` and not `unmet`.

**Strongest argument against:** some teams run break-glass by letting an administrator grant himself a role. Under (b) that is `unmet`. The output should then add that an escalation reaches it, and a later stage may add a method that allows `grant`.

### Decision 5: access while something is down

<!-- constrained-by ./language-reference.md#up-conditions -->

Break-glass access is for an outage. Every permission check ignores failures today.

| Option | Effect | Cost |
|---|---|---|
| (a) Ignore failures, and say so in `bounds:` | `can` is `met` for a role that is entered through the provider that is down | None |
| **(b) `.during(Scenario)`, and a field `requires: [Role]` on a permission set: what has to be up to use it** | `can(OpSso, "delete", Db).during(LoseIdp)` is `unmet`, and the same for a set that signs in with a hardware key is `met` | A field, and the up condition of a scenario, which `survives` computes already |
| (c) `.tolerates(n)`: for every failure of n parts there is a way | Covers failures nobody thought of | "For every failure, some chain" is no single question to a SAT solver. It needs one query per failure set, or the minimal cut sets of the access |

**Recommended and taken (2026-12-26): (b), with one named scenario per check.** It is one evaluation, and (c) can be added on top of it.

- The sets on the way must have their `requires` up. A secret or a key that is read on the way must be up.
- **The target need not be up.** To restore or restart a stopped database is what the access is for.
- A set with no `requires` under `.during` gets a warning. The state does not say what a person signs in with, so the import writes no `requires`. `requires: []` says that nothing is needed.
- `cannot` and `resistsCompromise` do not read the field. An attacker is not stopped by an outage.

Two of these points give a false `met` when they are taken by the letter, and P52d [departs from them](#two-departures-from-decision-5).

**Strongest argument against:** `requires` on a permission set is a new link between two halves of the tool that share none today, for a field that only hand-written models will have. (a) with a separate `survives` on the identity provider says part of it.

### Decision 6: a pattern as the subject, and who can reach X

<!-- constrained-by ./sat-performance.md#targets -->

`cannot("Ci*", "delete", Db)` asks about each set that matches, each on its own. `.except(Admin, "Break*")` takes subjects out.

| Option | Effect | Cost |
|---|---|---|
| (a) A pattern and no exceptions | `cannot("*", "delete", Db)` is always `unmet`, because an administrator exists | Small |
| **(b) `.except` takes out subjects only.** A set that *becomes* an excepted one stays a subject | "Nobody but Admin" fails when the CI role can assume Admin. That is the finding the user wants | A method |
| (c) `.except` allows every way through an excepted set too | The CI role passes, and the way through it is not shown | A method |

**Recommended and taken (2026-12-26): (b).** The rest of the meaning:

- **Components count too.** Two sets in one component reach more together than each does alone (`VBox` in `core.infra`). So a component is a subject when it runs as two sets or more, or as a created set, all of them match, and none is excepted. Leaving components out gives a false `met`.
- A created set is no subject on its own: it does not exist yet. Its creators are. A component that runs as one is a subject, since nobody else stands for it ([corrected in P52a](#two-corrections-of-this-memo)).
- `.from`, roles and patterns as targets keep their meaning.
- **"Who can reach X"** is the output of an `unmet` check: it lists every subject that reaches the target, and prints the chain of the first. For a question without an assertion, `compromise MODEL --who Db` reads the set blocks backwards and asks the solver nothing new. It needs components with two sets as blocks of their own.

**Cost.** One formula per subject instead of one per check. The verdict of each subject can use the rounds and the shared goals of the set blocks ([Decision 2 of sat-performance.md](./sat-performance.md#decision-2-the-encoding-of-the-set-blocks)), so several pattern checks share one formula per subject. Only the chain that is printed needs the literal formula. `verify` with such a check then costs about what the blocks of `compromise` cost. Their budgets are 4 s for `sparse` 400, 8 s for `guarded` 400 and 20 s for `audit-chain` 200, and chains of 400 have none, at about 110 s. One formula with the start as assumptions was measured in P49 and won only on `dense`. Nothing was timed for this memo.

A set block is read from anywhere, so a pattern check with `.from(N)` shares no formula with the blocks, only with other checks from the same `N`.

**Strongest argument against:** `verify` moves from the cost of five formulas to the cost of `compromise` with one innocent line.

### Decision 7: separation of duties

`cannot(X, both(write(Repo), write(Prod)))` is `unmet` when `X` reaches each of the deeds, by any escalation. `both` takes two or more deeds, `hold(S)` among them.

| Option | Effect | Cost |
|---|---|---|
| **(a) `both(...)` in place of the deed and the target of `cannot`** | Takes `.from`, a pattern and `.except` as they are | A form of the arguments |
| (b) A check of its own, `separated(...)` | Reads well alone. Repeats subject, `.from` and exceptions | A check |
| (c) Only what a set may do directly | Misses a developer who may assume the releaser, which is the case that matters | |

**Recommended and taken (2026-12-26): (a), by escalation.** The two deeds may be done from two places and at two times. Since holding is monotone and each request picks its own place, `both` is `unmet` exactly when both single `cannot` are. The oracle checks that against the binary on every model. So it needs one formula and no new theory. Its `met` is as safe as that of `cannot`.

**What it does not say:** one person with two credentials is two subjects. Write a component that runs as both, or a set that both trust. A list of subjects held together is left out, because that component says it today.

**Strongest argument against:** `both` puts a statement-like form in a place where the other checks take a string and a name. (b) keeps `cannot` regular.

### Decision 8: any other set

<!-- constrained-by ./grant-scope.md#decision-14-hold-with-a-pattern -->

`cannot(X, "hold", "*")` means "any set it does not hold from the start", and works. What is missing is a list of the sets that are meant to be held.

| Option | Effect | Cost |
|---|---|---|
| (a) Nothing new. Correct the two documents | An operator who may assume a break-glass role fails the check, though that is intended | None |
| **(b) `.besides(S, ...)` on a `"hold"` with a pattern takes those sets out of the target.** What they lead to still counts | `cannot(Ops, "hold", "*").besides(Glass)` is `met` only when `Glass` leads nowhere else | A method |
| (c) `.except` for this too | One word. With a pattern on both sides nobody can tell which it narrows | None beyond Decision 6 |

**Recommended and taken (2026-12-26): (b), and the documents corrected.** **Strongest argument against:** (b) is a convenience. Today one can write one `cannot` per set that is not expected, though a set that is added later is then not covered.

### Decision 9: which check owns the join

<!-- constrained-by ./permissions.md#decision-5-how-results-meet-compromise -->
<!-- constrained-by ./permissions.md#where-the-attacker-sends-from -->
<!-- constrained-by ./compromise.md#channel-rules -->

The two checks see two halves. `cannot` follows credentials from fixed places. `resistsCompromise` follows connections and reads no credential.

| Option | Effect | Existing verdicts |
|---|---|---|
| (a) `resistsCompromise` always reads permissions | One question, one answer. This is what P44 foresaw | Every model with `runsAs` may change, every imported one among them |
| **(b) One joined closure with two ways in, each asked for by name.** `resistsCompromise(T, n).withPermissions()` starts with no credential. `cannot(X, "deed", T).from(N).withFootholds(n)` starts with `X`, and the attacker may exploit n components | Both questions of the audit, and each keeps its own goal: to reach the target, or to do one deed | None. A check without the method is read as today |
| (c) A new check `resistsAttack(...)` | A clean name. Three checks of one family, and the difference has to be explained | None |

**Recommended and taken (2026-12-26): (b).** Its closure:

- **Holding.** Code taken over holds the sets in its `runsAs`. Holding goes on as in `cannot`.
- **Places.** The attacker sends from its origin, and from the networks of each component whose code is its own. A component that attaches to no network may be anywhere, so it gives every place. (P52e reads both [wider](#departures-from-decisions-9-and-10).)
- **Taking over.** A component it connects to, or that a message reaches, can be exploited. A component that a held set may `write` runs its code without an exploit.
- **Channels.** A set that may `write` a channel is a sender, beside `senders`.
- **Reaching the target** in `resistsCompromise`: to connect to it, as today, **or** a held set may `read`, `write` or `delete` it.

It only grows with each component that may be exploited, so the search for minimal sets stays as it is.

**A store has no network.** `resistsCompromise(Bucket, 1)` is `not decided` today. With `.withPermissions()` the permissions are the only way in, so it is decided for the store kinds. Another target without `attaches` stays `not decided` unless a permission reaches it.

**Cost.** Per check one formula, with an input per component that may be exploited, a bound on how many are on, and one bit per component in each round. A place can be used from the round in which it is gained. A minimal set is a model that is then shrunk, and is blocked before the next query: about one query per set and per component of it. This fits batsat. It is **not prototyped**, and neither is its size measured. (P52e measured it against a search and [took the search](#the-search-and-what-it-costs).)

**Strongest argument against:** `resistsCompromise(Db, 1): met` keeps standing in a report although one stolen role reaches the database. A user who does not know the method is told less than the tool knows. A warning on a plain `resistsCompromise` in a model with `runsAs` would name it, but changes the output of every such model.

### Decision 10: how the two halves are joined

| Question | Options | Recommended and taken (2026-12-26) |
|---|---|---|
| Does a takeover by `write` count against n? | (a) Yes, "as one compromise" ([P44, Decision 5](./permissions.md#decision-5-how-results-meet-compromise)). **(b) No** | **(b).** n is the number of holes that have to exist. To replace a function's code with a right one holds needs none. Under (a) `resistsCompromise(JDb, 1)` is `met`, although one hole in the web server is enough |
| From where are requests sent? | (a) From anywhere, as in `cannot`. **(b) From the places gained** | **(b).** Under (a) every condition on the network is void, and the join would not need the network |
| Is a connection enough? | **(a) Yes, as today.** (b) Only with a set that permits the deed | **(a).** (b) is what a database with its own login needs, and the model does not say which deeds need a connection and which an API call. Under (b) an open database without a set is `met` |

**Strongest arguments against:**

- **The first row.** A minimal compromise set then no longer lists every component on which the attacker runs code, only those that need a hole. The output should name the others in the chain.
- **The second row.** `cannot(KWeb, "delete", KDb)` is `unmet` while the joined check on the same web server is `met`, because a stolen key that works from anywhere is no longer assumed to be carried anywhere. An attacker who also has a machine in the corporate network is not in the question.
- **The last row.** The audit's words, "a credential *combined with* a network position", can be read as (b): the attacker needs both. That would need a mark on each deed that travels over the network, for each kind of target. It would make verdicts narrower, so it can be added later with a method of its own.

### Decision 11: the order

<!-- constrained-by #decision-1-what-can-claims -->
<!-- constrained-by #decision-2-how-an-assumption-reaches-the-verdict -->

| Stage | Content |
|---|---|
| P52a | Pattern subjects, `.except`, `.besides`, `both`, the list of who reaches it, `--who`. No effect on the import |
| P52b | `uncertain` and `marked`, and every mark of the import: the notes, the `proves` column, the unread guardrails. `drift` compares them, and compares permissions for a model with a `can` too. `cannot` does not change |
| P52c | `can` |
| P52d | `.during` and `requires` |
| P52e | The join |

| Option | Effect |
|---|---|
| **(a) The marks before `can`** | No version of the tool gives a false `met` on an import |
| (b) `can` first, on hand-written models, with every imported set `not decided` | Sooner useful. The rule for imported sets is thrown away one stage later |

**Recommended and taken (2026-12-26): (a).** **Strongest argument against:** P52b is the largest stage and shows nothing to the user until P52c.

### Decision 12: the short way to say that no denial is missing

<!-- constrained-by #decision-2-how-an-assumption-reaches-the-verdict -->
<!-- constrained-by ./iam-import.md#marks-p52b -->
<!-- constrained-by ./grant-scope.md#guardrails -->

The user decided on 2026-12-28 that there is to be a short way to write "no denial is missing that the state does not show". Until then each `UnreadGuardrails` and `UnreadPolicies` takes an `override` of its own. A state of three accounts has up to seven of them, and their names shift when an account is added.

What it may settle is narrow: a denial that lies **wholly outside** the state, where a state never shows it. Those are the service control policies, the resource control policies, the deny policies and perimeters of `UnreadGuardrails`, and the policies of functions, build projects, repositories and tables of `UnreadPolicies`. It does not settle a policy that another state may attach to a user or a role (`UnreadAttachmentsOf...`, open question 2 of P52b), or a Deny that the state shows and the import reads in part (`UnreadDeny...`, `UnreadTrusts`, `UnreadKeyOf...`, `Unread<policy>` of an organization, a marked `deny` of a set or a `Policy`).

| Option | Effect | Cost |
|---|---|---|
| (a) One `override` for several names: `override UnreadGuardrails, UnreadPolicies { deny: [] }` | No change to the import | The user still lists generated names. Nothing keeps `UnreadTrusts` out of the list |
| (b) A flag of the import, `--no-unseen-denials` | The generated file has no such guardrail | The claim is in a shell history, not in the model. `import --check` needs the flag again, and no verdict can say that it relies on it |
| (c) A method, `can(...).withNoUnseenDenials()` | Said where it is used | It is a fact about an account, and would be repeated on every check. Two checks of one model could disagree about it |
| **(d) A field of the account:** `override AwsAccount111111111111 { noUnseenDenials: true }` | One line for each account, or one for what the accounts are `partOf`. The import records on each declaration it may settle where the unseen denials would lie, `unseenIn: [AwsAccount111111111111]` | Two fields. The text of a generated file changes once, so `import --check` asks for a new import |

**Recommended and taken: (d).** (The user asked for the short form and left its shape open. The shape is for the user to confirm.)

- **It is said for each account.** A service control policy binds an account, and whoever knows that there is none knows it of an account or of an organization. One claim for a whole model would cover the account that is added next year. `noUnseenDenials` on an `Account` counts for every account below it (`partOf`), so an organization, a folder and a project work alike.
- **It settles a declaration when every account in `unseenIn` is claimed.** `UnreadPolicies` is one declaration for the components of all accounts, so with one account claimed of two it stays as it is.
- **A trace in the state is not settled.** Where the state holds a part of what may deny, the claim leaves it ([A trace in the state](#a-trace-in-the-state)).
- **The kind is recorded and not guessed.** Only a guardrail with `unseenIn` is settled, and the import writes that field on the two kinds above. No name or label is read. A guardrail of a state read with `--guardrails` has no such field, and one that is hand-written has it only when its author writes it.
- **It means `override X { deny: [] }` for each declaration it settles,** in `can`, `cannot`, `compromise` and `drift`. A `deny` that an `override` writes itself is the later word, and the claim does not touch it.
- **A verdict says that it relies on it.** A `can` prints, for each account, which declarations it took as denying nothing, and only those that it needs.
- **A claim that settles nothing is a warning** (`VacuousClaim`), for instance on a file generated before `unseenIn`.
- **Where the account is not known** there is no `Account` to write it on: the policies of an account that the state does not name, and a resource policy of a component without `account`. The `override` with `deny: []` remains for them.

**It speaks of repositories and tables too.** Another state may hold the policy of an ECR repository or a DynamoDB table, as it may attach a policy to a user. The claim covers the first and not the second: no attribute of a repository or a table shows a policy, and `UnreadPolicies` has stood for both kinds since P52b.

**Strongest argument against:** the one word makes two claims. "No service control policy denies this" is known by whoever runs the organization, and "no policy of a function denies this" by whoever deploys the function. Somebody who writes the field for the first reason also makes the second claim, and nothing in the line says so. The verdict names both declarations, which is after the fact. Option (a) keeps them apart at the price of generated names. A second argument: a claim in the model does not expire. An organization that attaches its first deny policy tomorrow makes a `met` false without any change to the model or its states, and only `--guardrails` would show it.

## How the solver answers `can`

<!-- constrained-by ./permissions.md#why-a-solver-and-the-encoding -->

batsat stays. The formula of a round is an equivalence, so its goal can be asked for false as well as for true.

- One variable for the place, shared by all requests, one free input per mark, and one variable for the account of each generated component that has none.
- **`met`:** no place and no settling of the marks makes the goal false. One query, and `met` when it is unsatisfiable.
- **`unmet`:** the marks set to the widest reading, some place makes the goal false whatever the accounts are. With no component of unknown account that is one query. Otherwise it asks that no choice of the accounts makes the goal true from every place at once, so the goal is built once per place, or the accounts are gone through one by one. P52c has to measure which.
- **What it rests on:** marks are dropped one by one while the answer stays `met`. One query per mark at most, for the check that is `not decided`.

The second query needs that the widest reading decides for all of them. That holds because every rule `can` keeps grows with what allows and shrinks with what denies, for the marks. It does not hold for accounts: no one account is the widest for every rule ([corrected in P52a](#two-corrections-of-this-memo)). It is checked and not only argued: the oracle settles the marks and the accounts in every possible way and gets the same verdict.

This section is the design as it was before P52c. What was built, with its costs, is in [Implemented (P52c)](#the-encoding-and-what-it-costs). `--smt2` would write one file per check for each new form, with its queries and answers, as for a `cannot`. The language server must print the verdicts of the CLI ([lsp.md](./lsp.md#how-to-check-stage-3)), so it runs every new form under the same deadline.

## Output and diagnostics

```text
can(IamRoleAtk, "delete", DbInstanceOrders): not decided
  rests on IamRoleAtk.allow: delete(DbInstanceOrders)
can(OpUser, "delete", Db): met
  OpUser assumes Glass
  Glass deletes Db
cannot("W*", "delete", Ledger) except WAdmin: unmet
  reached by WCi
  WCi assumes WAdmin
  WAdmin deletes Ledger
```

- A `met` `can` prints its chain, since the chain is the evidence. An `unmet` one says from which place or on which member it fails.
- `InvalidClause`: `"any"` in `can`; `both` with one deed; `.except` without a pattern as the subject; `.besides` without a `"hold"` and a pattern; `.withFootholds` twice.
- `UnmatchedPattern` also for a subject pattern and for a name pattern of `.except`. A subject pattern that matches nothing is `met`, as a target pattern is.
- `HeldFromStart` stays as it is. `VacuousSubject` also speaks when `.except` leaves no subject of a pattern.

## Checks

In [`prototype/permissions/language/`](../prototype/permissions/language/README.md), written without a change to `crates/`:

- **`core.infra`**, by `load.py --core`: 80 verdicts derived by hand. Each of 26 rejected readings changes at least one. The 26 sentences that exist today get the same verdict from the binary. One verdict was first derived wrongly: `cannot(JInside, ...).withFootholds(1)` is `unmet`, because a hole in the web server also leads to the function.
- **`load.py --today`**: what the binary says to each new form, and to the fifth question.
- **`oracle.py`**: random models with networks, relays, channels and marks. Two seeds of 2,000 models have no difference. On each model it compares:
  - every sentence of today with the binary, the minimal sets of `resistsCompromise` included;
  - a pattern, `both` and `.besides` with the binary's answers to the single `cannot` they stand for;
  - `can` by the two extreme worlds with `can` by every world, each account of an unplaced component included;
  - a `met` `can` with the binary's `cannot`, which must be `unmet`;
  - the rights an attacker of the join ends with, with the binary's answer for one component that holds them.
- **`imports.py`** (before P52b, with marks written by hand): nine states. In each the binary says `unmet`, and without the rules of Decision 2 `can` would be `met`. With them one is `met` and eight are `not decided`.
- **`notes.py`**: which way each note errs.

**Not covered.** The network half of the join has no route tables in the oracle, only networks that share a parent. The closure of the join as a whole has no second implementation: each half is compared with the binary, and the whole with 11 hand-derived verdicts. The oracle of that time did not read `corrupts`, or a failed zone, in `.during`; [P52d](#checks-of-p52d) has one that does. No provider was asked, and the truth column of `imports.py` is this memo's reading.

## Found on the way

- **`language-reference.md` said "With several `caller(K)`, it needs every key". The binary asks for one of them**, and so do the oracle of P50 and the comment in the code. For `cannot` one is the wide reading. The user chose to correct the sentence (2026-12-26), and it is corrected.
- [iam-import.md](./iam-import.md#implemented-in-p46) and X3 of the audit were out of date on `cannot(X, "hold", "*")` (Decision 8). Both have a correction now.

## Implemented (P52a)

<!-- derived-from #decision-6-a-pattern-as-the-subject-and-who-can-reach-x -->
<!-- derived-from #decision-7-separation-of-duties -->
<!-- derived-from #decision-8-any-other-set -->
<!-- constrained-by ./sat-performance.md#decision-2-the-encoding-of-the-set-blocks -->

Branch `p52a-impl`, 2026-12-26: Decisions 6, 7 and 8, the output, and `compromise --who`. The code is `crates/infracle-core/src/permissions/each.rs` (the subjects of a pattern, the answers of each, `who`), `Build::cannot` in `permissions/mod.rs`, `resolve/permissions.rs` (the forms) and `model.rs` (`Attackers`, `Goal`, `Aim`). How to write the forms is in [language-reference.md](./language-reference.md#permission-sets), and what is printed is in [cli-reference.md](./cli-reference.md#a-pattern-as-the-subject).

**How a pattern is answered.** Each subject has one formula, built and asked as a set block is. Whether it reaches the target is an answer of that formula, and `both` is the conjunction of its answers. Checks that send from the same place share the formulas, and subjects that start with the same sets share one. In `compromise` the set blocks have answered already for every set that sends from anywhere. The chain is read from the formula that a `cannot` with one subject has, so the chain of a pattern is the one that the check of its first subject prints.

**What the memo left open, and what was done:**

- **`.besides` in a `both`** narrows every `hold` with a pattern in it, and no named one.
- **`.besides` takes names and no pattern,** as `semantics.py` reads it. Its purpose is a list of sets that are expected.
- **`HeldFromStart`** also speaks for a pattern: `cannot("*", "hold", Admin)` is unmet by `Admin` itself, and the warning says so. In a `both` nothing warns, since the other deed decides.
- **`--who` prints only its answer** and judges no check, so its exit code says nothing about the checks.
- **`anyone` sets** are subjects, because a pattern of a subject is matched against the names of all sets but created ones. Everybody holds such a set, so excepting it leaves nobody else out.
- **Identities outside the state** (`Identity...` of an import) are ordinary sets, so `"*"` asks about them too.
- **Deadline.** The checks with one subject are decided first. A pattern of which one subject was stopped is `not decided`.

**Where it departs from the memo:** `--smt2` writes no single file per check. The formulas are shared, so each subject's formula has a file, and `cannot-<i>.smt2` names them and holds the formula of the chain.

### Two corrections of this memo

<!-- constrained-by #decision-6-a-pattern-as-the-subject-and-who-can-reach-x -->
<!-- constrained-by #how-the-solver-answers-can -->

1. **A component that runs as a created set is a subject.** The first implementation followed Decision 6 as it was written: every set of the component has to match, and no pattern matches a created set. That gave a false `met` without a warning. In this model `cannot("*", "delete", Db)` was `met`, while `cannot(Box, "delete", Db)` and `cannot(Solo, "delete", Db)` are `unmet`:

   ```ts
   const A: PermissionSet = { label: "a", trusts: [] }
   const Made: PermissionSet = { label: "made by A", allow: [delete(Db)], createdBy: [A], trusts: [] }
   const Box: Component = { label: "box", type: "vm", in: R, runsAs: [A, Made] }
   const Solo: Component = { label: "solo", type: "vm", in: R, runsAs: Made }
   ```

   The reason for leaving created sets out is that their creators stand for them. `A` may do nothing any more, so it stands for neither machine. Now the pattern and `.except` are matched against the name of a created set of a component as against any other of its sets, and one such set is enough to make the component a subject. A created set is still no subject on its own. No tracked model changes: none has such a component. `semantics.py` had the same mistake, so the oracle could not see it. It now has the rule, and the old one is a rejected reading (`created-takes-component-out`).
2. **For P52c: a component without an account is not always in the widest place.** The section on [how the solver answers `can`](#how-the-solver-answers-can) said so. A `deny` with a pattern covers a component without an account too, and does not cover one that lies in another account. So the widest reading can say `unmet` where a possible account gives `met`. `OpBlind` in `core.infra` is such a case, and the wider generator of P52a found three more. `unmet` is now asked for every possible account, and the old rule is a rejected reading (`no-account-is-widest`).

### Cost of the pattern checks

<!-- constrained-by ./sat-performance.md#targets -->

The strongest argument against Decision 6 holds: `verify` moves to the cost of `compromise`. That cost is lower than the memo expected, since P51 made the formulas cheaper to build. `compromise` on a chain of 400 sets takes 1.3 s, and not 110 s.

Seconds, one core, the machine otherwise idle, on the models of `perf/`. Each model is grown by one machine per four sets that runs as two or three of them, and by four checks with `"*"`, one of which sends from one network (`targets.py`, column `each`):

| Model | Command | Got | Budget |
|---|---|---|---|
| `audit-chain` 200 | `verify` | 0.35 | 1 |
| `audit-chain` 400 | `verify` | 2.53 | 6 |
| `chain` 400 | `verify` | 2.56 | 6 |
| `audit-sparse` 100 | `verify` | 0.61 | 1.5 |
| `audit-sparse` 200 | `verify` | 5.28 | 12 |
| `sparse` 400 | `verify` | 0.16 | 0.5 |
| `dense` 100 | `verify` | 0.23 | 0.6 |
| `dense` 200 | `verify` | 1.25 | 3 |
| `dense` 400 | `verify` | 9.01 | 20 |
| `guarded` 400 | `verify` | 0.21 | 0.5 |
| `chain` 400 | `compromise` | 3.11 | 8 |
| `audit-sparse` 200 | `compromise` | 6.52 | 15 |
| `dense` 200 | `compromise` | 1.53 | 4 |
| `guarded` 400 | `compromise` | 0.41 | 1 |
| `audit-sparse` 400 | `verify` | 94 (one run, beside another) | none |

- **`audit-sparse` at 400 sets has no budget.** Its set blocks alone take over a minute on the reference binary as well (79 s, measured beside the run of the table). In the language server such a check is `not decided` at the default deadline of 30 s.
- One formula for all subjects together would answer a `met` check in one solve, because the attacker who holds every subject reaches at least what each one does. It was measured at 0.01 to 0.02 s on every shape and is not built: the budgets are met without it, and an unmet check needs the formula per subject anyway.

### Checks of P52a

- **`load.py --core B`:** the binary gives the 46 verdicts of `core.infra` that it can read, and the 15 lists of who reaches the target.
- **`oracle.py`** asks the binary for eight random checks in the new forms per model, and for `--who`. It compares the verdict, the list, and the chain with that of the first subject alone. The models have components that run as several sets, created and `anyone` ones among them, exceptions that reach the target themselves, patterns that match nothing, roles, guardrails, accounts and `.from`. It fails when one of these was never drawn. There is no difference on 800 models at each of the seeds 1, 777 and 4242 in full, and 31337 with `--forms`.
- **`alone.py`** asks the binary for every set and every component alone, and compares that with `"*"`. It reads no rule for who is a subject. No difference on 800 models, and 10 on 200 with the binary before the [first correction](#two-corrections-of-this-memo).
- **`mutants.py`** plants 34 mistakes in the new code, one at a time. Every one is seen. One more, a pattern decided before the checks with one subject, was planted by hand and is seen by a test of `lsp_verify.rs`.
- **z3** gives the CLI's answer to all 19,290 queries of 150 of the oracle's models.
- **Tests:** `crates/infracle-cli/tests/permission_questions.rs`, `each.rs` for a check that is stopped between two subjects, and `samples/permissions/duties.infra`.
- **No existing output changes:** `check`, `avail`, `cuts`, `paths`, `impact`, `cost`, `verify`, `compromise`, `diagram` and `compromise --smt2` of all 1,321 other tracked models equal the binary of `04b3f53` byte for byte. So do 18,933 rows of `perf/baseline.py` recorded with it, `--smt2` files included. The one tracked model that changes is `core.infra` of these checks, which has sentences of all stages and is an error in both.

### Limits

- `.except` takes no component. To accept one that runs as `A` and `B`, except `A` or `B`, which also leaves that set out as a subject.
- `--who` has no budget. On `audit-sparse` 200 it took 2.8 s.
- The language server completes nothing inside a check, as before P52a.
- Two deeds in a `both` are one attacker's. Two people are two subjects ([Decision 7](#decision-7-separation-of-duties)).

## Implemented (P52b)

<!-- derived-from #decision-2-how-an-assumption-reaches-the-verdict -->
<!-- derived-from #decision-11-the-order -->
<!-- constrained-by ./iam-import.md#marks-p52b -->
<!-- constrained-by ./guardrail-import.md#decision-14-guardrails-held-in-another-state -->

Branch `p52b-impl`, 2026-12-28: the marks in the language, every mark of the Terraform import, and `drift` of the marks. How to write a mark is in [language-reference.md](./language-reference.md#permission-sets). What the import marks, and what settles a mark, is in [iam-import.md](./iam-import.md#marks-p52b). The import writes marks on what it wrote before, and `UnreadGuardrails` and its like beside it. No verdict, output or `--smt2` file of an existing model changes.

**The types.** Each right, trust, admission and ceiling entry of the importer is built with a `Proof`, `Proven` or `Assumed`, and there is no default. A note is written through the method that says which way it errs, and gets its mark from it: `gives` returns the `Proof` that the right needs, `denies` a `Dropped` that a marked `deny` is made of, `key` a `KeyNeed`. Leaving the result unused does not compile. Each row of the action tables has a `Proves`: alone, where the state shows a fact, or not at all. A unit test ties every row that proves to a line of `proves.tsv` with the page and the sentence.

**Where it departs from the memo:**

- **More than one guardrail stands for what no state shows.** The memo has `UnreadGuardrails`. A resource policy, a trust policy or a deny policy that is not read has no set to carry its marked `deny`, so each has a guardrail of its own ([the table](./iam-import.md#marks-p52b)). AWS gets a second `UnreadGuardrails` for resource control policies where a set lives outside the account.
- **`UnreadGuardrails` bounds everyone in Google Cloud**, over the project, since a deny policy binds the caller of any project.
- **An organization in the state settles AWS only when the state lists what is attached at each level.** Another state may attach a policy that this one does not show. `--guardrails` is the user's word that the given states hold everything.
- **A dropped Deny is not swallowed by `any("*").uncertain()`.** Otherwise the `override` that says "nothing else is attached" would also drop a Deny that the state shows. The random check found it.
- **An allow with a pattern is written in two parts.** `any("*")` becomes `any("*").uncertain()` with the names that it proves beside it, as in `delete(Db, Queue)`. Some kinds of component have no action that does the deed alone, so the pattern as a whole is not proven. The rights are the same.
- **Policies that another state may attach have guardrails of their own, `UnreadAttachmentsOfUsers` and `UnreadAttachmentsOfRoles`,** and no mark on the set. An `override` that says that there are none then leaves each Deny that the state shows.
- **`codeFrom` takes `uncertain(X)` too.** The importer has the bit. `can` never reads it (Decision 4).
- **A mark in an `override`** counts as the user's claim for `drift`.

**A file from before the marks.** Every command reads it as before. With a `cannot` in the model, `drift` compares it as it was generated, exits as before, and adds one line:

```text
note: 4 declarations of a resource without `marked: true`: what the state does not prove of them is not compared. `infracle import terraform <state> -o <file>` writes a generated file again with its marks
```

`import terraform STATE -o FILE --check` exits 1, as it does for any file that the state would write differently, and adds: `It was written before the import marked what a state does not prove`. What makes `drift` compare permissions is one function, `asks_of_permissions` in `drift.rs`. P52c adds `can` there.

### What `can` would decide of the tracked states

`share.py` asks `semantics.py` about each set and each component of a resource in the tracked states, three deeds each: 1,755 questions. 1,490 are `unmet`. Of the other 265:

| What the user has settled | `met` |
|---|---|
| Nothing | 0 |
| `UnreadGuardrails` and `UnreadPolicies` | 158 (60%) |
| The policies that another state may attach as well | 164 (62%) |

**No tracked state gives a `met` as it is imported,** because none holds its organization and none was given one with `--guardrails`. That is the price of the third widening of Decision 2.

The 101 that stay open:

| Question | Count | Why |
|---|---|---|
| `read` and `write` of a machine or a group of machines | 21 | No action does it alone. `ec2:CreateSnapshot` copies a disk, and `ssm:SendCommand` needs a document as well |
| `delete` of an SQS queue | 18 | The set holds `sqs:DeleteMessage`, which deletes one message, or `sqs:PurgeQueue`, which empties the queue |
| `write` and `delete` of an EKS cluster or its nodes | 17 | The set is the role of the cluster or of its nodes. How far that goes inside the cluster is not read |
| `read` and `write` of a database | 14 | IAM gives a snapshot, a restore or a new password, and not the data |
| `read` of a Pub/Sub topic | 10 | The topic has no subscription in the state, or one that pushes or exports |
| Any deed of a service account | 7 | The state does not show that the account is enabled |
| Others | 14 | A fact that the state does not show (the replicas of a Cloud SQL instance), a condition, or `actAs` |

### Which rows prove

The tables were gone through row by row, 521 rows in all. 83 are for steps that `can` never takes. 45 prove their deed alone, and 23 where the state shows a fact. These 68 have a line each in `proves.tsv`. The other 370 do not prove their deed. Among them are 13 that empty a component and leave it. A row that nobody could establish does not prove.

**To empty a store is not to delete it** (decided by the user, 2026-12-28). `dynamodb:DeleteItem`, `s3:DeleteObject`, `ecr:BatchDeleteImage`, `secretmanager.versions.destroy`, `storage.objects.delete` and their like destroy what a component holds, one item a call. `sqs:PurgeQueue` empties a queue in one call. The store is still there after each of them, so none proves `delete`. `cannot` reads them as `delete`, as before, since the damage is the same.

- `delete` of a bucket is never proven. The action that deletes the bucket itself (`s3:DeleteBucket`, `storage.buckets.delete`) has no row for it, and needs an empty bucket.
- `sqs:PurgeQueue` proved `delete` until that day. `sqs:DeleteQueue` is now the one action that does, so a Deny of `sqs:PurgeQueue` alone, or a boundary that leaves it out alone, no longer casts a doubt on it. The import marks more rights on a queue and fewer denials. A `can` can so become `met` where it was `not decided`, for somebody who has `sqs:DeleteQueue` and nothing against it.

### Corrections for P52c

<!-- constrained-by #how-the-solver-answers-can -->

1. **A set's own allow is not enough for a component of another account.** A generated bucket without `account` may be of another account, whose owner has to let the set in as well. Its own `read(Bucket)` therefore gives nothing in the worlds where the bucket lies elsewhere. The rule of Decision 2 looked only at guardrails. The same holds once an `override` gives the bucket its `account`: the statements of sets of other accounts give nothing for `can`. `semantics.py` has the rule, and the old reading is rejected (`own-allow-is-enough-abroad`). The solver needs to know that the account of a generated component comes from an `override`.
2. **`unmet` keeps the wide reading.** The owner may let the set in, so those statements still count there.

### Checks of P52b

The commands and results are in [the README](../prototype/permissions/language/README.md#results-with-p52b-2026-12-28).

- **`sound.py`** draws states of AWS and Google Cloud and compares `can` on the import with an evaluator of the providers' rules, which reads neither the import nor its tables. No `met` is wrong. No `unmet` is either on the states that it drew then. P52c found a wrong `unmet` where [the policy of a key is not read](#a-trace-in-the-state). It found four missing marks. States built by hand found five more, on forms that it does not draw: a machine without a metadata endpoint, a trust that does not let the service in, access scopes, a grant on a topic, and an `override` that took a Deny of the state with it. A deed that the state allows and that is never `met` fails the check, but for the write of a bucket and the deletion of a key in Google Cloud, which no single permission does.
- **`imports.py`** has 56 states, one or more for each class of mark, and says what each verdict rests on.
- **`import_mutants.py`** takes away one mark at a time, at every place that writes one. Of 116 places, 113 are seen by a check or a test, and 3 change nothing, each with its reason in the script.
- **`marks.py`** compares with the binary of `dd6a053`. An import differs by marks alone on 30 tracked states and 2,610 random ones, and `verify` and `compromise` answer both the same. No output of 1,869 other models changes, `--smt2` included.
- **The earlier checks** of `prototype/permissions` pass. They found one defect: the import panicked on a Google state that names an account by its email alone and has a deny policy that is read in part.

### Limits of the marks

- **Two actions that do a deed only together prove nothing.** Among them: a versioned bucket (`s3:DeleteObject` with `s3:DeleteObjectVersion` and `s3:ListBucketVersions`), an Aurora cluster (`rds:DeleteDBCluster` with `rds:DeleteDBInstance`), an EKS cluster (`eks:DeleteCluster` with `eks:DeleteNodegroup` and `eks:DeleteFargateProfile`), a replicated secret (`secretsmanager:DeleteSecret` with `secretsmanager:RemoveRegionsFromReplication`), a push to or a pull from ECR, a write to a bucket of Google Cloud (`storage.objects.create` with `storage.objects.delete`), and the update of a Cloud Run service with `iam.serviceAccounts.actAs`. `can` says `not decided` for a role that has both.
- **What the model does not hold at all is not marked:** the policy of a VPC endpoint, a session policy, the rights of a login inside a database, quotas, and whether deletion protection is on. `can` is about permissions ([Decision 1](#decision-1-what-can-claims)).
- **A write to a store under a customer key** is not proven, since the key action for it (`kms:GenerateDataKey`) has no row.
- **An AWS managed policy is read from the table** when the state does not hold its document, as before. AWS may have changed it since the table was fetched, and `can` believes the table.
- **The state has to be refreshed.** In a plan or a mocked state, `disabled` of a service account is null, and its set is marked.
- **What keeps a component from its own rights** is read for the metadata service of EC2, the trust policy of a role and the access scopes of Google Cloud ([iam-import.md](./iam-import.md#marks-p52b)). A hop limit, a firewall on the machine or a scope that is enough for the deed asked about is not read.

### Open questions of P52b

1. Is deleting every item of a store the `delete` of the store? **Decided 2026-12-28: no**, one item a call or all at once ([Which rows prove](#which-rows-prove)).
2. A policy that another state attaches to an IAM user may hold a Deny, and nothing in the state shows it. The import puts every user in `UnreadAttachmentsOfUsers`, so no `can` of a user is `met` without an `override`. The other reading would trust the state and give a false `met` for a user of several states.
3. No resource shows the policy of a Lambda function or a CodeBuild project. The import marks each of them with `UnreadPolicies`, and one `override` settles all.

## Implemented (P52c)

<!-- derived-from #decision-1-what-can-claims -->
<!-- derived-from #decision-3-for-whom-on-what-and-from-where -->
<!-- derived-from #decision-4-which-steps-count-as-access -->
<!-- derived-from #decision-12-the-short-way-to-say-that-no-denial-is-missing -->
<!-- constrained-by ./iam-import.md#marks-p52b -->

Branch `p52c-impl`, 2026-12-28: `can(X, "deed", T)` with `.from(N)`, and `noUnseenDenials`. How to write them is in [language-reference.md](./language-reference.md#permission-sets), and what is printed in [cli-reference.md](./cli-reference.md#can). No verdict, output or `--smt2` file of a model without `can` changes.

`can` has a closure of its own (`crates/infracle-core/src/permissions/can.rs`). It shares no rule with the closure of `cannot`, because each wide rule there would be a way to a false `met`. The chain that shows how an attacker gets there anyway is the one that `cannot` prints for the same subject.

### Corrections of this memo by P52c

The first seven follow the memo to a false `met`. A ninth kind, of the short form, is in [A trace in the state](#a-trace-in-the-state). `load.py --core` and `imports.py` have a case for each. The eighth was a mistake of the code.

1. **A plain key beside a `caller(K)`.** `encryptedWith: [K, caller(L)]` asks nobody for a key in `cannot`, since the data may be under `K` alone. It may be under `L` as well. `can` rests on `which key the data of X is under` (`Mixed` in `core.infra`).
2. **An imported firewall or network proves no route.** Decision 4 says that "the routes and a firewall that is written must lead from the place to the target". The import writes who may connect and not to which port, and reads no network ACL. A login behind a group that opens port 22 alone was `met` (`login-behind-another-port` in `imports.py`). So only what somebody wrote by hand proves a route. A firewall, network, link or hop of the import does not, be it a network at either end, above one of them or on the way. A database that is attached to several networks has to be reached on each, and a firewall that is behind a NAT has to admit the NAT.
3. **A generated database that attaches to no network** is one whose network the import did not read. Decision 4 has no condition for it. It is `not decided`. A store, such as a bucket, needs no network.
4. **An own right by way of a role.** [Correction 1 of P52b](#corrections-for-p52c) covers the sets that act on the component themselves. It holds for each set on the way as well: a role of account A that is assumed from B has a right on a component of B only if the owner lets it in (`StrayToo` and `Shelf`).
5. **`override` of an `account`** says where a component lies, and not that its owner lets others in (`Moved`). The same for `override const`.
6. **A generated set without an account.** Nobody knows which guardrails bind it, so nothing it may do is proven (`Nobody`, `NobodyToo`). The memo has the rule for components alone.
7. **A generated declaration without `marked: true`** says nothing of what the import doubted. The memo has the rule for the declarations on the way. A missing `Guardrail` is on no way, so one unmarked declaration makes every `met` of the model `not decided`. A file from before P52b has to be imported again. **A hand-written model that names `terraform` addresses pays for this too:** it needs `marked: true` on each of them.
8. **A pattern in `any("*")` and the trust of another account.** A set of another account that `T` trusts may assume it by a statement that covers `assume` across accounts. The first version of the code read `any("*")` as one, and the language does not. The oracle found it.

Two more that the memo leaves open:

- **A pattern as the subject** is refused (`InvalidClause`). "Everybody who is named so can" is a sentence somebody may want, but Decision 6 defines the subjects of a pattern for attackers, and leaves out sets and components by rules that would be wrong here.
- **`"hold"`** is a deed of `can`, as Decision 3 has it for `cannot`: the subject may assume the set.

**What did not turn out to be wrong:** a `Deny` with a pattern stops at the account of its set, so a denial of another account's components might be missed. The import writes those names beside the pattern (`boundary-elsewhere-and-another-account`).

### The encoding and what it costs

One formula per check. Its inputs are the doubts, each true when it is settled for the subject, and for each component of unknown account a choice of one among the accounts of the model, one outside it, and none. **The place is no variable.** Places that no condition and no route tells apart are one group, and the goal is built once per group.

- **`met`:** no choice of the inputs makes the goal of some group false. One query.
- **`unmet`:** with every doubt settled for the subject, no choice of the accounts makes the goals of all groups true at once. One query. P52c had to choose between this and going through the accounts one by one. A place as a variable would need "for some account, for all places", which one query does not answer. With the goals built per group it is a plain conjunction, and the accounts are inputs. Going through them takes (accounts + 2) to the power of the components on the way. That way was not built, so this is an argument and not a measurement; what is measured below is that the one query is cheap.
- **What it rests on:** a list of doubts that is enough for `met` and of which none can be left out. Doubts are dropped in stretches that are halved when one of them is needed, so a few that matter among many cost few queries.
- **The order of a run:** first the verdict of every check, then the reasons, then the attacker behind an `unmet`. So a deadline takes the chain of the attacker first and a verdict last. A check that is stopped is `not decided (Stopped ...)`.

Measured by `cost.py` in user CPU seconds, with other work on the machine. The timer has steps of 0.01 s, and most rows are below it:

| Model | Checks | Time |
|---|---|---|
| `../perf/gen.py` with 200 sets, each shape, a fifth of the rights and a guardrail over everybody marked | 5 | at most 0.04 s |
| The same with 400 sets; `chain` is the slowest and rests on 161 doubts | 5 | 0.14 s |
| One component of unknown account, among 200 accounts with a guardrail each, 20 networks | 1 | below 0.01 s |
| A chain of 64 secrets of unknown account, 20 accounts, all 64 in the answer | 1 | 0.02 s |
| A login to a database from each of 50, 200 and 500 networks | 1 | below 0.01 s, 0.01 s, 0.07 s |
| `pgsecure`, every set on every component as imported, reasons included | 414 | 0.01 s |
| `qsecure`, the same | 312 | 0.01 s |
| The search for the attacker alone (the same questions as `cannot`), 400 sets, slowest shape (`dense`) | 5 | 0.06 s |

The language server answers the model of 200 sets with five `can` in 0.035 s. With a deadline of 0.01 s, three of five are `not decided` and none is a wrong `met`. The routes of a login are worked out without a look at the deadline: with 500 networks the answer came after 0.075 s instead of 0.01 s.

### The short form

`noUnseenDenials: true` on an `Account` is [Decision 12](#decision-12-the-short-way-to-say-that-no-denial-is-missing). `short.py` compares it with an `override` of each guardrail on random states of both clouds: 12,000 states, with part of the accounts claimed, some of them by the organization or folder above. Every `can` and `cannot` has the same verdict and rests on the same things, listed in any order, and `drift` says the same. `import --check` reads the generated file, which neither form touches, so it passes for both.

On the tracked states the claim settles 138 of the 265 questions that are not `unmet`, and 142 once attached policies are settled too. [The overrides of P52b](#what-can-would-decide-of-the-tracked-states) settled 158 and 164. The 20 that are left are on queues and topics of states with `policy: null`, which nobody refreshed. A refresh settles them.

### A trace in the state

<!-- constrained-by #decision-12-the-short-way-to-say-that-no-denial-is-missing -->
<!-- constrained-by ./guardrail-import.md#decision-3-which-accounts-an-attachment-binds -->

The first version put `unseenIn` on every `UnreadGuardrails` and `UnreadPolicies`. In P52b these stood for more than what no state shows, and the review of P52c found that the claim gave a false `met` in each of these cases:

| What the state holds | What the import did with it | Now |
|---|---|---|
| A service control policy that denies the deed, attached to the account, without the management account of the organization | The import binds nobody on a guess, with a note | `UnreadGuardrails` without `unseenIn` |
| An attachment of a policy that is in no state, a policy without its content or without an attachment, a list with an id that is not read | The same | The same |
| An access boundary or a perimeter of Google Cloud | Not read | The same. Beside `--guardrails` it was no doubt at all, so `can` was `met` without any claim. That mistake is of P52b |
| A policy of a queue, a topic, a secret, a bucket, a table or a repository that is not valid, or that nobody refreshed | `UnreadPolicies` | `UnreadPolicyOf<component>` |
| A key whose policy is not known, or a multi-Region key. Whom it lets in is not known either, and the policy in the state may leave the subject out | `UnreadPolicies` | `UnreadPolicyOf<key>` |
| A Google Cloud deny policy without its rules | Nothing | `UnreadDeny<policy>` |

`unseenIn` stays on `UnreadGuardrails` when the state holds no trace of such a policy, or places the account and reads each policy above it. It stays on `UnreadPolicies` for the kinds whose policy no attribute shows, as long as no resource holds one. The policy of an ECR registry counts for each of its repositories, so where it is not in the state it is a doubt as well. P52b missed that one.

<!-- constrained-by ./data-policies.md#decision-8-a-functions-resource-policy -->

**The policy of a function or a project** is in the state where it holds an `aws_lambda_resource_policy` or an `aws_codebuild_resource_policy`. P52c read neither. Since 2026-12-28 what they allow is read ([data-policies.md, Decision 8](./data-policies.md#decision-8-a-functions-resource-policy)). One that is read, is for the component itself and denies none of the actions of the table leaves no doubt. Otherwise the component has an `UnreadPolicyOf<component>`, which `noUnseenDenials` does not settle.

**A file that P52b generated** from a state with `policy: null` has the old `UnreadPolicies`. `drift` compares it and exits 1, where it exited 0, until the state is imported again. On a refreshed state nothing changes for `drift`.

**A wrong `unmet` remains.** When the policy of a KMS key is not read, it may let in a set by name that no policy of its own lets use the key. The import does not know that and `can` says `unmet`, with a note on the key in the generated file. That is the safe side of a requirement ([Decision 1](#decision-1-what-can-claims)).

`sound.py --cloud aws-word` and `gcp-word` draw such states. The binary before the correction gave 298 false `met` in 37,419 questions, the one after it none.

### Checks of P52c

The commands and results are in [the README](../prototype/permissions/language/README.md#results-with-p52c-2026-12-28). The binary now answers every `can` that `semantics.py` did: `load.py --core`, `oracle.py` with every settling of the marks and accounts by brute force, `imports.py`, `sound.py` and `share.py` ask both and fail where they differ. `mutants.py` plants mistakes in the code of `can`, one or more for each row of the table of Decision 4.

### Limits of `can`

- **A route is one that connects.** Whether the path is up is read with `.during` alone. Ports are not in the language, so a hand-written firewall that admits a network admits it to the database.
- **A right on a component of another account** is believed as it is written, except on a key (`admits`) and where the account came from an `override`. The import writes one without a mark only where the policy of the owner lets the set in. A hand-written model has no sentence for that policy, so `can` takes the right for enough, as `cannot` does.
- **The seven [limits of the marks](#limits-of-the-marks)** hold: what the model does not hold at all casts no doubt.
- **The two implementations follow one memo.** `sound.py` does not read it, and draws no login, no component as the subject, and no route. Those rest on `core.infra`, on the oracle and on the cases of `imports.py`.

## Implemented (P52d)

<!-- derived-from #decision-5-access-while-something-is-down -->
<!-- derived-from #implemented-p52c -->
<!-- constrained-by ./language-reference.md#up-conditions -->
<!-- constrained-by ./delayed.md -->

Branch `p52d-impl`, 2026-12-28: `can(...).during(S)` and `requires` on a `PermissionSet`. How to write them is in [language-reference.md](./language-reference.md#permission-sets). No verdict, output or `--smt2` file of a model without the new words changes.

### Two departures from Decision 5

The user confirmed both (2026-12-28).

Each is a commit of its own, and the letter stays in `semantics.py` as a rejected reading that changes verdicts of `core.infra`.

1. **"The target need not be up."** So it is for `delete`, and for `hold`, whose target is a set. By the letter, `can(OpRoot, "read", NetDb).during(LoseNetDb)` is `met`: an operator reads a database that is down with a login of that database. Nothing answers the login, so it is `unmet`, for each deed. A `read` or `write` by the API of the provider is `not decided`. A bucket whose zone failed may serve or not, a stopped machine takes a new image, and the model says neither. The example of the Decision, to restore or restart, has no deed of its own in the language. `write` stands for it, and is `not decided` too.
2. **"A set with no `requires` gets a warning."** That holds for a set that somebody wrote. Every set of an import lacks the field, because the import cannot know it, so by the letter every check on an import is `met` however people sign in, with a warning beside it. Such a set is `not decided`, and the verdict names what settles it: an `override` with `requires`, `[]` for nothing. The same for a component of the import that has to be up, as a member of a role that a set requires, a secret or a key. The import does write a `requires` where the state shows one, and that is no word on the rest. The alternatives are `met` with a warning for both (`unwritten-is-nothing`), and `not decided` for both (`unwritten-is-in-doubt`).

### What is needed, and what is down

**Down is the notion of the language.** `can` reads the circuit that `survives` reads, with the same stopped events: `fails` (one with `after` too), `destroys`, and each member of a role in `corrupts`. Zones, parents, `needs`, modes, `replicas`, shares, `requires` and flows follow from the gates. A set that requires a flow requires [its ends](./network.md#what-requires-a-flow) too (P55, P56). Only the leaves differ: they are literals of the check's formula, because some are not known. Three choices:

- **The estimate basis, always.** Under `sla` a contract hides the zone of what it covers.
- **The core reading.** What is degraded serves. It is the one reading that a further failure never raises. A role with `mode: "shards"` needs every member, since nobody says whose share the operator is in.
- **Everything has happened.** `after` orders the events, and an operator acts once all are there.

It is generous in four places, and `bounds:` names the first two: a plain `soft(X)` that is down leaves its subject up; a standby serves before `switchover` has passed; `soft(X, g)` counts on a `maxRepair` within `g`; and `start(X)` is not read for what never stopped.

**What has to be up** is in the table of [language-reference.md](./language-reference.md#permission-sets). The memo says less, or something else, in these places:

- **Every key counts, whoever holds it.** The memo speaks of "a key that is read on the way". A key without `caller` is read by the service and not by the operator, and the data is as closed without it. So is the data under a key whose own key is down.
- **The place.** Each network of `.from(N)` has to be up, or the check is `unmet`. Without `.from` a network that is down is asked about as if it stood, with its zone and parents, and with everything else as the scenario has it. To leave the place out would make a check over no place `met`. To fail the check would make every outage of any network fail every check without `.from`. The first version asked there what the check asks with nothing down, and then one more failure could raise a verdict (`LoseAll` in `core.infra`).
- **The way of a login.** A route of which some paths are up connects. One that the model proves and that is cut to one of several networks is `not decided`. Every path cut is `unmet`, also where the model does not prove the route.
- **What the scenario names and cannot stop.** A network without a figure and a link that is `partOf` a network are no events, so `fails: [Hall]` stops nothing. Whoever wrote it means that it is down. A check that needs it is `not decided`.
- **What an imported part needs does not come back with the part.** `soft(X, 1h)` counts `X` as back when its `maxRepair` is within the hour. Of an imported `X` nobody knows what else it needs, so the doubt stays (`OpSlow`). The oracle found this one, as a `met`.

### Checks of P52d

`semantics.py` has the rules, and `outage.py` what is up, written from the documents without a circuit and without the Rust. `during.py` draws models with zones, networks, routes, relays, flows, roles of each mode, keys, logins, denials and imported parts, and compares:

- each verdict of the binary with both extremes and with every settling of what is not known;
- `survives` of a service that needs a part with the check of a set that needs the same part;
- a scenario with the same one and a failure more, which must not raise a verdict;
- a scenario that touches nothing with no scenario, where no set needs anything;
- the chain that is printed, and what an `unmet` lays the failure on.

The commands and results are in [the README](../prototype/permissions/language/README.md#results-with-p52d-2026-12-28).

### Limits of `.during`

- **Time is not read.** Whether the way is open an hour later, when a session has ended or a grace is over, is not asked.
- **The two implementations follow one set of documents.** `survives` is the only independent word on what is down, and it reads the same circuit as `can`.
- **`requires` of a set is believed.** A list that leaves something out gives a `met`.
- **A generated role or network** shows no doubt of its own, only its members do.
- **The warnings cost a pass over the sets per check.** `check` of a chain of 1,500 sets with one `.during` takes 0.1 to 0.2 s, and with 30 of them 2.7 s. The editor runs it on each change, with no deadline.

## Implemented (P52e)

<!-- derived-from #decision-9-which-check-owns-the-join -->
<!-- derived-from #decision-10-how-the-two-halves-are-joined -->
<!-- constrained-by ./compromise.md#computation -->
<!-- constrained-by ./compromise.md#channel-rules -->
<!-- constrained-by ./grant-scope.md#semantics -->

Branch `p52e-impl`, 2026-12-28: `resistsCompromise(T, n).withPermissions()` and `cannot(X, "deed", T).from(N).withFootholds(n)`. How to write them is in [language-reference.md](./language-reference.md#a-compromise-with-permissions), and what they print is in [cli-reference.md](./cli-reference.md#checks-that-join-the-two). No verdict, output or `--smt2` file of a model without the new methods changes.

**The closure is one list of rules, and every rule only adds.** Each turns facts the attacker has (a position, a held set, code on a component, a place to send from, a lifted denial) into one more, and none asks for a fact that is missing. So one more hole, right, network or `runsAs` never takes a way in away. The network half asks the code of `resistsCompromise` what a position connects to, and the permission half asks the table of `cannot` which statements cover a request. Neither is written a second time (`crates/infracle-core/src/permissions/join.rs`).

### Departures from Decisions 9 and 10

Each letter below would give a false `met`, or a `met` that rests on something the model does not say. It stays in `semantics.py` as a rejected reading that changes a verdict of `join.infra`, where the examples are.

1. **From where a component sends.** "From the networks of each component whose code is its own" is too narrow in two ways (`only-its-own-networks`, `attached-network-alone`):
   - **The parts of a network.** The attacker of `cannot(...).from(N)` is on the parts of `N`. A machine that attaches to `Site` may stand in `Room`, which is part of it, so it meets `.from(Room)` (`BBox`).
   - **What its packets go through.** A server behind a NAT shows the address of the NAT, and that is an address of the public subnet and of the internet. `cannot(NApp, "read", NStore)` with a statement `.from(Edge)` is `unmet`, and by the letter `met`. The same over a line to a network that has an endpoint of the provider (`CBox`). So a request can come from each network that a hop of the route tables puts the packet into, with its parts. It ends at `Internet`: what goes on from there shows an address of the internet (`DBox`).

   The packets of the origin are read the same way with `.withFootholds(n)`, also with n = 0. A plain `cannot(...).from(N)` is read as before, so `cannot(CRole, "delete", CStore).from(Branch)` is `met` and `unmet` with `.withFootholds(0)`.

2. **No `.from`.** The memo does not say from where the attacker connects. A `cannot` without `.from` sends from every place, so with footholds it connects from every network as well (`without-from-connects-from-nowhere`, `AWeb`). "The internet" would be a guess that the check does not write.

3. **Compute, relays and targets on no network.** "It may be anywhere, so it gives every place" is about sending, and holds. That somebody may connect to it is not said, and plain `resistsCompromise` reads it as out of reach. By that, `cannot(Nil, "delete", QStore).withFootholds(1)` is `met` beside a function without `attaches` that may delete the store (`unattached-is-out-of-reach`). The check is now asked a second time, with each such component on every network and behind the firewalls it names. When that makes it `unmet`, it is `not decided (QFn attaches to no network)`, with the components that matter. `attaches` or `compromisable: false` settles it. Three limits of the doubt:
   - What a channel delivers to is entered by a message, and the model says who sends (`UFn`, `fed-is-in-doubt`). This holds only where nothing else speaks of connections. It does not hold for a component behind a relay or with a `guardedBy` (`UbFn`, `UcFn`, `fed-behind-a-relay-is-safe`), nor for one that an import wrote (`UeRun`, `fed-in-an-import-is-safe`): a Cloud Run service that the internet may call has no `attaches`, and only a `// note:` says so. Since P54a nobody connects to such a part. Who may call it is asked instead, and to give it a network with nothing leading to it, as this memo advised, settles nothing any more: `noUnseenCallers: true` does ([callers.md](./callers.md#implemented-p54a)). The first version left all of them out of the doubt, which was a false `met`.
   - A store is entered by its permissions alone, as Decision 9 has it.
   - A role is asked member by member. Plain `resistsCompromise(RPair, 0)` is `met` when one member is on a network and out of reach, and the other is on none (`one-attached-member-answers-for-all`).

   **An import pays for this:** a function that is in no VPC has no `attaches`, so a check that it could change is `not decided` until somebody says one or the other. For one that nobody but its queue calls, put it on a network of its own, which leads out and which nothing leads to: `const Managed: Network = { label: "...", routes: { default: Out } }`, `const Out: Link = { label: "...", between: [Managed, Internet] }` and `override Fn { attaches: [Managed] }`. The way of the messages stays, and `drift` finds no difference. A `guardedBy` that admits nobody gives the same verdict, but `drift` compares that field. `compromisable: false` also takes away the takeover by a message.

4. **An origin that reaches no component.** `resistsCompromise` answers `not decided`, since a route may be missing. A `cannot` with one foothold or more asks the same of the network, so it answers the same (`lost-origin-is-met`). With `.withFootholds(0)` nobody has to connect, and it is decided.

5. **What a takeover gives.** The memo names the sets of `runsAs` and the places. Code on a component also gives:
   - the logins it holds, its `unlocks` (`HBox`, `owned-gives-runs-as-alone`);
   - the component itself, to read, write and delete (`owner-does-nothing-to-it`), so what takes its code from it is taken over too: one hole in a build server is one in all it builds (`GBuild`, `code-on-a-source-is-not-its-code`);
   - the use of a key it keeps, for whoever may read the data under it (`HVault`, `owned-key-is-closed`), and the loss of that data;
   - what it sends as a channel, when it is one.

   Every way to run code gives all of it: a hole, a `write` on the component, and a `write` on what holds its code (`FDev`, `code-from-gives-no-place`).

6. **`pass` starts compute.** `cannot` holds the set that is passed and is done, since it sends from everywhere. Here the attacker sends from places, and who may pass a set starts the machine where he likes: on every network and behind every firewall. So he sends from everywhere, connects from every network, and to what admits a firewall (`ODev`, `pass-starts-nowhere`, `started-compute-has-no-firewall`). This is the widest rule of the join. The model does not say in which networks a set may start compute.

7. **A component as the subject** is in the attacker's hands whatever its kind. A workflow that is no compute has its place and its messages as well (`IFlow`, `YApp`, `only-compute-subjects-act`). For the same reason a pattern asks about every component of which it matches all sets. Without footholds a component with one set is as good as that set and is left out ([Decision 6](#decision-6-a-pattern-as-the-subject-and-who-can-reach-x)). With them it has a network, which the set has not (`component-behind-its-set`).

8. **`both` and `"hold"`.** All deeds of a `both` are done with one choice of at most n holes (`both-with-holes-of-its-own`). A pattern of `"hold"` leaves out the sets that the subject holds from the start, and none that a hole gives (`gained-is-held-from-the-start`).

### The search, and what it costs

The rules are written once per model, and only as far as some attacker gets with every hole open. A check then turns facts on and off over them. It goes through sets of holes by size, and only through components that are near when their hole is used, so no set is tried of which a part does nothing. The closure of a set is that of the set before it and what one more hole adds, and it is taken back afterwards. Each question of a check, the pattern's subjects included, uses the same rules.

This departs from [Decision 9](#decision-9-which-check-owns-the-join), which expected a formula for batsat. Both were built and timed on the random shapes of `../prototype/permissions/perf/joined.py`:

| Model | Search | Formula, built and solved |
|---|---|---|
| 100 sets, `dense` | 1.2 to 1.8 ms | 30 to 33 ms (80,000 clauses) |
| 100 sets, `guarded` | 0.4 to 0.6 ms | 47 to 63 ms |
| 100 sets, `flat` | 0.05 ms | 9 to 18 ms |
| Worst case, 50 holes, n = 3 | 10 ms | 39 ms |
| Worst case, 100 holes, n = 3 | 130 ms | 780 ms |
| Worst case, 200 holes, n = 3 | 2.1 s | 10.9 s |
| Worst case, 50 holes, n = 4 | 241 ms | 188 ms |
| Worst case, 400 holes, n = 2 | 125 ms | 10.9 s |

In the worst case every hole leads somewhere and the goal needs one more than n, so every set of n holes is tried. The search grows with the number of holes to the power of n, and the formula would win from about n = 4 on. Nobody has such a model yet: it takes components that all connect to each other and none of which leads to the target with n holes. A deadline stops the search between two sets, and the check is then `not decided`.

**The formula is still written, by `--smt2`.** Each file has the answer of the search in it, so another solver checks one against the other. z3 does ([Checks](#checks-of-p52e)).

### Checks of P52e

- **By hand:** `join.infra`, 76 checks, each rule with a case. `load.py --core` asks both `semantics.py` and the binary, and shows that each of the rejected readings of the join changes a verdict there or in `core.infra`.
- **At random:** `joined.py` draws models with permissions, networks, route tables, NATs, links of each type, relays that keep the source, and channels. `semantics.py` tries every set of holes. Compared are the verdicts, the minimal sets, the subjects a pattern lists, and each step of the printed chain with exactly the holes and takeovers it names.
- **Between answers of the binary:** more holes never help the defender; a plain `resistsCompromise` or `cannot` that is `unmet` is so with permissions and with footholds; without a permission set the minimal sets are those of the plain check; and one more statement that allows, one more `runsAs`, or one more network on a component that has one, never makes an `unmet` check `met`. Two cases are left out of the last, and only where they apply: one more set can take a component out of the subjects of a pattern, which has to match every set of it, and `"hold"` with a pattern leaves out what is held from the start. In both the check asks less. A NAT or gateway gets no network more: that is another route table, and gives nothing.
- **Mistakes planted in the code:** `mutants.py 'join: *'`.

The commands and results are in [the README](../prototype/permissions/language/README.md#results-with-p52e-2026-12-28).

### Limits of the join

- **A connection is enough** ([Decision 10](#decision-10-how-the-two-halves-are-joined)), and no port or egress rule is read.
- **A call through the provider is no connection.** The import writes the function URLs of AWS and the right to invoke a Lambda function as channels since P54b, Amazon API Gateway since P54c, and Cloud Run services and functions since P54d. Since P54a a check that is `met` only because nobody calls an imported function or service is `not decided` and names it, in a VPC or not, until `noUnseenCallers: true` ([callers.md](./callers.md#implemented-p54a)). Write the way in as a channel: `const Gateway: Component = { label: "...", type: "gateway", scope: "global", sendersAll: true, deliversTo: [Called] }`, with a role `Called` that the function fulfils. This memo advised `forwardsTo` or `attaches: [Internet]` until 2026-12-29. Both are stopped by the function's security group, so they gave a false `met` ([callers.md](./callers.md#findings)).
- **A login by a permission asks no connection.** `read(Db)` of a set that a secret unlocks is a `read` from the places gained. Whether the database can be reached from there is not asked, as in `cannot`.
- **A request comes from one place.** What a condition on the network asks is met by the address the provider sees. The model has no word for which hop of a route that address belongs to, so each counts.
- **The account of a component that is not written** is read as `cannot` reads it.
- **Nothing is down.** Every element is up, as in `resistsCompromise`.

## Left out

- **`can` through `grant`** for teams that break the glass by granting (Decision 4).
- **`can` for every failure of n parts** (Decision 5, option (c)).
- **Several attackers.** Collusion of two people is two subjects.
- **Conditions as more than marks.** A second factor could become a condition as the source network is, and `can(...).withMfa()` could then be decided. That needs a design of its own.
- **Ports, egress rules and sessions**, as in the checks this builds on.

## Open questions

1. Should a plain `resistsCompromise` warn when the model has `runsAs` (Decision 9)? Yes, decided 2026-12-28: `PermissionsNotRead`, unless a check with `.withPermissions()` asks the same.
2. How many rows of the action tables are `proves`? Answered in P52b: [68 of 521](#which-rows-prove).
3. Does an `Account` need a way to say "no guardrail is missing" that is shorter than the override of Decision 2? Yes, decided 2026-12-28: [Decision 12](#decision-12-the-short-way-to-say-that-no-denial-is-missing).
4. If the network of `.from(N)` is itself down in the scenario, `can` should be `unmet`, since nobody sends from there. It is, since [P52d](#what-is-needed-and-what-is-down).
5. May a target that is down be read or written, and does an imported set without `requires` need something? P52d answers `not decided` to both, against [the letter of Decision 5](#two-departures-from-decision-5). The user confirmed both on 2026-12-28, and that without `.from` [a network that is down is asked about as if it stood](#what-is-needed-and-what-is-down).
