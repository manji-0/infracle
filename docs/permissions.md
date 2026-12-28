# Permission sets: the damage of a stolen credential (P44)

<!-- derived-from ./compromise.md#stages -->
<!-- constrained-by ./compromise.md#s3-paths-through-messages -->
<!-- constrained-by ./compromise.md#reading-aws-permissions -->
<!-- constrained-by ./compromise.md#component-roles -->
<!-- constrained-by ./language-reference.md#checks -->

Status: implemented in P44, and changed by P47 ([grant-scope.md](./grant-scope.md)). The user took the recommended Decisions below but two: a grant lifts the granted set's denies (Decision 4), and the Terraform import is a stage of its own (Decision 6). P47 replaced Decision 4 (a grant no longer lifts denies; `revoke` does) and the both-sides rule of `assume` (a same-account trust that names the caller is enough). The sections [Evaluation of one request](#evaluation-of-one-request), [Escalation](#escalation) and the [encoding](#why-a-solver-and-the-encoding) describe P47.

## The problem

`infracle compromise` answers "which machines must an attacker take over to connect to the orders DB". It treats a source a firewall admits as a legitimate user holding credentials, and leaves credentials and permissions to a later stage ([compromise.md](./compromise.md#approach), [stages](./compromise.md#stages)). S3 reads one permission, who may put a message into a channel (`senders`, `sendersAll`), and the Terraform import reads AWS IAM policies and GCP grants for that one permission only ([reading AWS permissions](./compromise.md#reading-aws-permissions), [reading GCP permissions](./compromise.md#reading-gcp-permissions)).

Most of the damage of a real breach goes through credentials, not connections: a CI token that can assume the deploy role, a function whose role may `iam:PassRole` an admin role to a new function, an app role that may rewrite its own policy. None of these can be written today. The question this stage answers is:

> If an attacker takes over this permission set (or a component that runs as it), what can it read, write and delete, and which other permission sets does it come to hold, by any chain of escalations?

and the assertion form of it:

> Taking over `App` never lets the attacker delete the orders DB.

## Language

```ts
const App: PermissionSet = {
  label: "app role",
  allow: [read(Orders), write(Jobs), assume(Deployer)],
  deny: [delete("*")],
}
const Deployer: PermissionSet = {
  label: "deploy role",
  allow: [write("App*"), pass(Admin).from(CorpLan)],
  trusts: [App, Ci],
}
const Admin: PermissionSet = { label: "admin", allow: [any("*")], trusts: [] }
const Ci: PermissionSet = { label: "CI", allow: [assume(Deployer)] }

const AppA: Component = { label: "app (1a)", type: "vm", in: Az1, runsAs: [App], fulfils: [AppRole] }

cannot(App, "delete", Orders)
cannot(Ci, "hold", Admin).from(Internet)
```

The forms with a pattern as the subject, `.except`, `both(...)` and `.besides` came with P52a and are defined in [permission-questions.md](./permission-questions.md#implemented-p52a).

### Additions

| Addition | Attaches to | Value | Meaning |
|---|---|---|---|
| Type `PermissionSet` | (root type) | | One identity and everything it may do: an IAM role with its policies, a service account with its grants, a user. Not a basic event. Fields: `label`, `allow`, `deny`, `trusts`, `description`, `terraform` |
| Field `allow` | `PermissionSet` | List of statements | What the set may do |
| Field `deny` | `PermissionSet` | List of statements | What the set may not do, whatever `allow` says |
| Field `trusts` | `PermissionSet` | List of `PermissionSet` | Who may assume this set (the trust policy). Left out: any set whose own `allow` permits `assume` on it. `trusts: []`: no one |
| Field `codeFrom` | `Component` | List of `Component` | What holds the code it runs: a `write` on one of them is a `write` on this component, through a chain too (P51g, [compute-roles.md, Decision 7](./compute-roles.md#decision-7-code-that-is-pulled)) |
| Field `runsAs` | `Component` | List of `PermissionSet` | The identities the component's code runs as (instance profile, Lambda role, service account) |
| Check `cannot` | | `(PermissionSet or Component, "action", target)` | Assertion: an attacker holding the subject never does `action` on `target`, by any chain of escalations |
| Chain method `.from(N)` | `cannot` | `Network` | The attacker sends its requests from `N` or a network that is part of it. Left out: from anywhere |

P47 adds `Account` (with `partOf`), the field `account`, `Policy` with the field `policies`, `Guardrail` (`deny`, a ceiling `allow`, `bounds`, `over`), the deed `revoke`, `grant` on an `Account`, accounts in `trusts`, and the fields `anyone` and `createdBy` ([grant-scope.md, Additions](./grant-scope.md#additions-to-the-language)). P53 adds `managedFrom: [Account]` on a `Guardrail`: a pattern of a set whose scope holds one of those accounts (or a set with no account) matches the guardrail, which otherwise only a guardrail with an `account` allows ([guardrail-import.md, Decision 4](./guardrail-import.md#decision-4-who-may-lift-an-organization-guardrail)).

### Statements

A statement is `action(target, ...)` followed by zero or more conditions:

| Action | Applies to | Meaning |
|---|---|---|
| `read` | components | Read the data the component holds |
| `write` | components | Change the component's data, configuration or code |
| `delete` | components | Destroy the component or its data |
| `assume` | permission sets | Take on the set as one's own identity (`sts:AssumeRole`, `iam.serviceAccounts.getAccessToken`). Needs the target's `trusts` too ([escalation](#escalation)) |
| `pass` | permission sets | Start compute that runs as the set, and so hold it (`iam:PassRole` with a launch permission, `iam.serviceAccounts.actAs`). The target's `trusts` is not read: the compute service is the one trusted |
| `grant` | permission sets, accounts | Attach any policy to the set (`iam:PutRolePolicy`, `iam:AttachRolePolicy`), or change the allow policy of the account (`setIamPolicy` on a project, folder or organization). It adds and lifts nothing |
| `revoke` | permission sets, `Policy`, `Guardrail` | Lift one layer: a set's own `deny`, a document, a guardrail (`iam:DeleteRolePolicy`, `iam:DetachRolePolicy`) (P47) |
| `any` | all | Every action that applies to the target, `revoke` included |

- **Targets:** a name or a pattern. A name is a component, a role (its members, at any depth) or a permission set, and must be of a kind the action applies to (`WrongKind` otherwise; `any` takes both kinds). A pattern is a string with `*` (any run of characters, the empty run included) and `?` (one character), matched case-sensitively against the **declaration names** of the kinds the action applies to: `read("Orders*")` matches the components whose names start with `Orders`; `assume("*")` matches every permission set. The matcher is the one `terraform/iam.rs` uses for resources.
- **Conditions** (all must hold, as the keys of an IAM `Condition` block):
  - `.from(N, ...)`: the request comes from `N` or a network that is `partOf` it, at any depth (`aws:SourceVpc`, `aws:SourceIp` on a CIDR the model names).
  - `.notFrom(N, ...)`: the request comes from none of them, nor from their parts. A request from [elsewhere](#where-the-attacker-sends-from) is from none of them.
- **Nothing else.** There is no `NotAction`, `NotResource`, tag or time condition in P44 ([left out](#left-out-of-p44)).

### Evaluation of one request

<!-- constrained-by ./grant-scope.md#adds-and-removes -->
<!-- constrained-by ./grant-scope.md#scope -->

A request is (set `s`, action `a`, target `x`, source network `n`). `s` permits it when all four hold ([grant-scope.md, Adds and removes](./grant-scope.md#adds-and-removes)):

1. **Some document of `s` allows it and does not deny it:** `s`'s own `allow`; the granted `any("*")`, when `s` is granted within a scope that covers `x`; or a `Policy` of `s` whose `allow` covers the request at `n` and whose `deny` does not.
2. **Every deny that covers it is lifted:** `s`'s own `deny` only if `s` is revoked, and each covering `Policy` only if that `Policy` is revoked.
3. **Every guardrail that bounds `s` lets it through or is revoked:** the target lies outside its `over`, or its `deny` does not cover the request and its ceiling, if any, does.
4. **The request is in scope:** a name always covers; a pattern covers `x` when `x` or `s` has no account, or `x`'s account is within `s`'s, or the target admits `s` ([scope](./grant-scope.md#scope)).

An explicit deny wins over any allow, and a request no allow covers is refused, as in AWS's evaluation logic. **A set is evaluated alone.** A component that runs as two sets acts as each of them in turn: a deny in one never limits the other, as with two IAM roles. A deny that must bind every set is a `Guardrail`.

### Where the attacker sends from

The attacker chooses the source network of each request, from its **positions**:

- With `.from(N)` on the check: `N` and every network that is part of `N` at any depth (an attacker on a network is also on its parts, as `resistsCompromise` reads it since P32).
- Without it: every network the model declares, and **elsewhere**, a network the model does not declare (the internet as a whole, a laptop, another cloud). This is the house rule that what is not written resolves toward reachable: a stolen key can be used from anywhere.
- The per-set listing of `compromise` reads every set from anywhere.

Each request picks its own position. The same request (same set, action and target) has the same answer at every point of a chain.

### Escalation

<!-- constrained-by ./grant-scope.md#adds-and-removes -->
<!-- constrained-by ./grant-scope.md#scope -->

The attacker starts by **holding** the subject (a permission set, or every set in a component's `runsAs`) and every set marked `anyone`. Holding is monotone: nothing the attacker does makes it lose a set. In each round, for each set `s` it holds:

- **assume:** the attacker holds `T` when `T`'s `trusts` names `s` (or `s`'s account) and the two are in one account, which is enough on its own; or when `s` permits `assume` on `T` and `T`'s `trusts` is left out (same account) or names `s` or an account that holds `s` (another account).
- **pass:** if `s` permits `pass` on `T`, the attacker holds `T`.
- **grant:** if `s` permits `grant` on a set `T`, `T` is granted `any("*")` within `T`'s scope; on an account `A`, `s` is granted `any("*")` within `A`. The grant adds a document and lifts nothing: every deny, `Policy` and guardrail still binds. Since `any` includes `revoke`, a granted set may lift its own deny one round later, unless that deny also covers `revoke`.
- **revoke:** if `s` permits `revoke` on a set, a `Policy` or a `Guardrail`, that layer is lifted for every later request. A pattern reaches a `Guardrail` with an `account` in `s`'s scope, or with a `managedFrom` account within it; a guardrail with neither is lifted only by name.
- **write on compute:** if `s` permits `write` on a component that can be taken over (the rule of [component roles](./compromise.md#component-roles): `type` `"vm"`, `"container"` or `"function"`, or `compromisable: true`), the attacker runs its own code there and holds every set in that component's `runsAs` (`lambda:UpdateFunctionCode`, `ssm:SendCommand`). A `write` on a component that its `codeFrom` names, or on one of theirs, does the same (P51g).
- **created sets:** a set whose `createdBy` names a held set is held through its `trusts` or a `pass` like any other set. No pattern matches it, and no deny of its creator binds it.

Rounds repeat until nothing changes. **Damage** is then every (action, component) with action `read`, `write` or `delete` that some held set permits, and every held set.

The power of the attacker is monotone in what it holds: more sets, grants or revokes never permit less. So the closure is a least fixpoint, and the minimal-set search of `compromise.rs` could later read it ([Decision 5](#decision-5-how-results-meet-compromise)).

### The check `cannot`

`cannot(X, "action", target)` is **met** when no chain of escalations from `X` reaches the damage, and **unmet** otherwise, with one chain as the counterexample.

- `X`: a `PermissionSet` (the attacker holds it, and controls no component) or a `Component` (the attacker holds its `runsAs`).
- `"action"`: `"read"`, `"write"`, `"delete"` or `"any"` (any of the three) on a component, a role (any member) or a pattern matching component names; or `"hold"` on a permission set or a pattern matching set names (the attacker comes to hold it, by any route). A pattern leaves out the sets held from the start (P47 Decision 14).
- `.from(N)`: the attacker's positions, as [above](#where-the-attacker-sends-from).
- The verdict is never `not decided`: the model is finite and the search is complete ([Decision 3](#decision-3-how-escalation-is-bounded)). With `.withFootholds(n)` (P52e) it can be, since a component may name no network ([language-reference.md](./language-reference.md#a-compromise-with-permissions)).
- `compromise` and `verify` both print it. The exit code follows [cli-reference.md](./cli-reference.md#exit-codes): 1 if any `cannot` is unmet.

### Diagnostics

| Diagnostic | Severity | Condition |
|---|---|---|
| `WrongKind` | Error | `runsAs` or `trusts` names something that is not a permission set; a statement names a target the action does not apply to; `.from`/`.notFrom` names a non-network; `cannot`'s subject is not a set or a component; its target is not of the kind its action takes |
| `InvalidClause` | Error | A statement that is not `action(target, ...)` with an action of the table; a statement with no target; a condition other than `.from`/`.notFrom`, or one with no network; `cannot` with an action not in its list, or with `.from` twice |
| `UnmatchedPattern` | Warning | A pattern in a statement, or a pattern of `cannot` (since P52a the subject and one in `.except` as well as the target), matches no declaration of the kinds it is matched against. A typo in an `allow` would hide damage, so it does not pass silently. One per pattern |
| `NotShareable` | Warning | A `grant` names a component without `shareable: true`: it has no policy to rewrite, so the statement gives nothing there (P50, [data-policies.md, Decision 5](./data-policies.md#decision-5-rewriting-the-policy-is-grant-on-the-component)). Since P50c also a `grant` in its `admits` |
| `AdmitsNoAccount` | Warning | An `admits` lets an account in, and a set that relies on the entry has no `account` (P50c, [data-policies.md, Decision 6](./data-policies.md#decision-6-a-kms-keys-own-policy)) |
| `KeyNotRequired` | Warning | `caller(K)` beside a key without `caller`: no reader is asked for a key (P50c, [data-policies.md, Decision 7](./data-policies.md#decision-7-data-under-a-key)) |
| `VacuousSubject` | Warning | `cannot`'s subject is a component with no `runsAs` (or `runsAs: []`): the attacker holds no set, so the check is `met` with nothing to escalate from. Since P52a also when `.except` leaves no subject of a pattern. The verdict does not change (P46, [iam-import.md](./iam-import.md#implemented-in-p46)) |
| `HeldFromStart` | Warning | A `"hold"` whose target names a set the attacker holds from the start (the subject, a set of a component subject's `runsAs`, or an `anyone` set): the check is `unmet` whatever the sets allow. The verdict does not change (P46). A pattern never warns, since it leaves those sets out (P47). With a pattern as the subject it warns when one of the subjects is that set or runs as it (P52a) |
| `PolicyAccount` | Error | A `Policy` and a set it is attached to both carry an account, and the two differ (P47) |

A component with `runsAs` gets no `OrphanComponent`, like the other components the security checks read. Neither does a data store with no figure that these checks read (P50, [data-policies.md, Decision 1](./data-policies.md#decision-1-what-a-store-is-in-the-model)).

### Output

`compromise` prints, after the `resistsCompromise` checks, one block per permission set in declaration order, then one block per `cannot` in source order:

```text
permission set App "app role"
  holds: Admin, App, Deployer
  read: AppA, AppC, Audit, Jobs, OrdersA, OrdersC
  write: AppA, AppC, Audit, Jobs, OrdersA, OrdersC
  delete: AppA, AppC, Audit, Jobs, OrdersA, OrdersC

cannot(App, "delete", OrdersA): unmet
  App assumes Deployer
  Deployer passes Admin from CorpLan
  Admin deletes OrdersA
```

- Each block starts with a blank line. The set block lists, in name order, the sets held (the set itself among them) and, for each of `read`, `write`, `delete`, the components (`none` when there are none). It reads the set from anywhere.
- The `cannot` line is `cannot(X, "action", target) from N: verdict` with `from N` only when `.from` is written; `target` is the name or the pattern as written (in quotes for a pattern).
- An unmet `cannot` prints its chain, one step per line, in the order the steps happen. The steps are `C runs as S` (a component subject's start), `S assumes T`, `S passes T`, `S grants T` (a set or an account), `S revokes X` (a set, `Policy` or `Guardrail`), `S creates T` (before the first step on a created set), `S writes C` (followed by the line `C runs as T1, T2` when the write takes compute over), and the last step, `S reads C`, `S writes C`, `S deletes C`, or, for `"hold"`, the step that gains the set. A step ends with ` from N` when a condition of the deciding set covers the request, `N` being the network the attacker sent from (`elsewhere` for a network not in the model). A `"hold"` of the subject itself prints no step. The chain is one the solver found, not necessarily the shortest ([Implemented](#implemented) gives the rule that picks it).
- `verify` prints the `cannot` lines and their chains after the `resistsCompromise` lines, with no blank line and no set block.
- **The `bounds:` line:** for a model with a permission set, `compromise` appends `; permissions: every escalation, conditions on the source network only`. `verify` appends the same for a model with a `cannot`. A model with neither prints the line it prints today, byte for byte.
- `compromise --smt2 DIR` also writes, for each set block and each `cannot`, the formula it solved and the queries it asked as an SMT-LIB 2 file (`DIR/<name>.smt2`, numbered for `cannot`; the files of a check with a pattern as its subject are in [cli-reference.md](./cli-reference.md#a-pattern-as-the-subject)), so any SMT solver can check them ([Decision 1](#decision-1-the-solver-and-how-it-is-linked); the layout since P49 is in [Implemented](#implemented)).

## Why a solver, and the encoding

For the fragment of P44 the answer is a least fixpoint over a finite model, and that is how the [oracle](#acceptance) computes it. A solver earns its place on the parts that are existential, and on the questions the next stages ask:

- **Conditions:** each request is permitted when *some* position makes an allow's conditions true and *every* deny's false. With several condition keys, that is a satisfiability question, not a lookup.
- **Counterexamples:** one satisfying assignment is the chain to print; no separate search is written.
- **What comes next:** "no k stolen credentials together reach the DB" (a cardinality constraint over the start, the analogue of minimal compromise sets), conditions on numeric ranges (a CIDR as a bit-vector, a time window), and names outside the model (a role the attacker can create that matches `arn:...:role/app-*`, a string-theory question). None of these is a fixpoint. P44 builds the encoding and the solver interface on the smallest fragment where two independent methods can be compared exhaustively.

**The encoding of one subject.**

<!-- constrained-by ./grant-scope.md#fixpoint-and-encoding -->

Let `S` be the permission sets, `C` the components, `A` the accounts, `P` the `Policy` and `G` the `Guardrail` declarations. Each round `k` has these monotone bits ([grant-scope.md](./grant-scope.md#fixpoint-and-encoding)):

- `h[s][k]`: the attacker holds `s`;
- `g[s][a][k]`: `s` is granted `any("*")` with scope `a`, for each account and "none";
- `r[s][k]`, `r[p][k]`, `r[q][k]`: the own deny of `s`, the `Policy` `p`, the `Guardrail` `q` is revoked.

`K` is the number of bits. Every round turns on at least one, or the closure is fixed, so `K` rounds reach the fixpoint and the unrolling stops at the first round equal to the one before.

- One context variable per request `(s, a, x)` whose statements have a condition: a finite-domain variable over the attacker's positions, encoded one-hot (exactly one of `src[s,a,x] = p` for each position `p`). A condition `.from(N)` is the disjunction of the positions that are `N` or part of it. A request with no conditional statement has a constant answer and no variable.
- `perm_k(s, a, x)` is the four-part rule of [Evaluation of one request](#evaluation-of-one-request) with the bits of round `k`: (own allow ∨ ⋁ over `a'` covering `x` of `g[s][a'][k]` ∨ ⋁ over `p` of (`p` allows ∧ ¬`p` denies)) ∧ (¬own deny ∨ `r[s][k]`) ∧ ⋀ over covering `p` of `r[p][k]` ∧ ⋀ over binding `q` of `r[q][k]`, at that request's context. Scope is applied when patterns are expanded.
- `h[s][0]` ⇔ `s` is a start set or `anyone`; every `g` and `r` bit is false at round 0.
- `h[t][k+1]` ⇔ `h[t][k]` ∨ ⋁ over `s` of `h[s][k]` ∧ (trust(t, s) ∨ `perm_k(s, assume, t)` ∧ admits(t, s) ∨ `perm_k(s, pass, t)` ∨ ⋁ over compute `c` with `t` in its `runsAs` of `perm_k(s, write, c)`).
- `g` and `r` bits turn on the same way from `perm_k(s, grant, ·)` and `perm_k(s, revoke, ·)`.
- A goal, such as "delete on `c`", is ⋁ over `s` of `h[s][K]` ∧ `perm_K(s, delete, c)`; "hold `t`" is `h[t][K]`.

Each round depends only on the round before, so no cycle of escalations can support itself (an encoding `h[t] ⇔ start ∨ ⋁ h[s] ∧ edge` without rounds would let two sets that assume each other hold each other from nothing).

**The theory.** Booleans, and finite domains encoded one-hot: patterns are expanded to the names they match before encoding, so the formula is propositional (an eager, bit-blasted encoding of finite-domain SMT). The SMT-LIB files declare only `Bool` constants, so z3, cvc5 or any SAT-backed solver reads them. String and regex theory (QF_S) would decide patterns against names that are not in the model; it is not in P44.

**Queries.** For each subject the formula is built once and each goal is asked under an assumption (incremental solving): `n + 3|C|` queries for a set block, one for a `cannot`. Since P49 a set block reads its goals from models and asks the rest together ([sat-performance.md](./sat-performance.md#decision-2-the-encoding-of-the-set-blocks)).

## Decisions

The user took the recommended option for Decisions 1, 2, 3 and 5, and the alternatives for 4 (a grant lifts the granted set's denies) and 6 (the Terraform import comes next, in its own stage) (2026-12-20).

### Decision 1: the solver and how it is linked

No SMT solver is installed on this machine (no `z3`, `cvc5` or `yices`, and no `cmake`). Measured on 2026-12-20:

| Option | Build | Portability and CI | License |
|---|---|---|---|
| `z3` crate, `vendored` feature | builds Z3 from source with the `cmake` crate (`z3-src` 504.0.0, a 5.3 MB crate, 30 MB of C++); needs `cmake` and a C++ compiler. Fails here: no `cmake`. Several minutes per clean build where it works | every developer and CI image needs `cmake` and a C++ toolchain | MIT |
| `z3` crate, `gh-release` feature | downloads a prebuilt Z3 from GitHub at build time (`reqwest`, `rustls`, `zip` in the build tree) | a build needs the network and GitHub's release to stay; offline builds break | MIT |
| `z3` crate, system library | `pkg-config` finds an installed `libz3` | every machine installs Z3 (brew, apt) | MIT |
| External solver binary, SMT-LIB over a pipe | none | the binary must be on `PATH`; without it every verdict is `not decided`. `cargo test` cannot check the feature where it is absent; results depend on the installed version | whatever is installed |
| **Pure-Rust SAT solver (`batsat` 0.6)** behind an interface, with the finite-domain encoding above | one crate plus `bit-vec`, no native code; a clean build of a crate using it takes 2.7 s alone | builds wherever Rust does; `cargo test` checks it everywhere | MIT |
| A solver written in the repository (as `bdd.rs`) | none | as above | MIT (ours) |

**Recommended: `batsat`, behind a small `Solver` interface, plus the SMT-LIB files of `--smt2`.** It keeps `cargo build` working with Rust alone, as the README promises, and lets `cargo test` check every verdict. It is a SAT solver, not an SMT solver: the theories it decides are the finite domains P44 needs, and no more. The `--smt2` files let z3 or cvc5 check the same queries outside the build, which is also a second, independent solver for the acceptance. If a later stage needs strings or bit-vectors, the interface takes a second backend (an external solver over SMT-LIB, or `z3` behind a cargo feature) without touching the encoding. The alternatives: `z3` vendored is the most capable, but changes how everyone builds and does not build on this machine; the external binary keeps the build but leaves the feature unchecked wherever Z3 is absent; an in-repo solver avoids a dependency, but a CDCL solver with clause learning is more code to trust than the feature itself.

### Decision 2: the shape of the language

**Recommended: a `PermissionSet` root type whose `allow` and `deny` are lists of call-form statements (`read(Orders)`, `assume(Deployer).from(CorpLan)`), `trusts` on the set, `runsAs` on a component; a set is one identity, evaluated alone.** The call form is the form `fulfils` and `requires` already take (`primary(R)`, `soft(X, 1h)`, `share(R, 2)`), and the chain method is the one `resistsCompromise` takes. A fixed list of seven actions keeps the model provider-neutral; the import maps provider actions onto them ([Decision 4](#decision-4-which-escalations), [Decision 6](#decision-6-what-the-terraform-import-reads)).

Alternatives:

- **Object statements**, closer to IAM JSON: `allow: [{ actions: ["read", "write"], on: [Orders], from: [CorpLan] }]`. One statement covers several actions, but it is longer for the common case and the parser takes objects only for `routes` today.
- **Provider action strings** (`"s3:Get*"`, `"sts:AssumeRole"`) with a table from actions to the seven effects. Patterns over actions would then mean something, but every hand-written model would depend on the table, and a GCP model would read AWS words.
- **A principal type holding several sets evaluated together**, so that a deny in one set binds the others (an IAM role with several policies, or a permissions boundary). More faithful to one AWS role with several attached policies, but a set would no longer be the unit the user asked to check, and "take over this set" would depend on who else holds it.

### Decision 3: how escalation is bounded

**Recommended: unroll `K = 2n` rounds in one formula** (`n` permission sets): complete, because every round adds a held set or a grant or the closure is fixed. The solver returns the chain with the verdict.

Alternatives:

- **The fixpoint outside the solver**, with the solver deciding single requests only. Simpler formulas, but then the solver decides only conditions, and the chain needs its own search.
- **A user bound** (`--max-hops N`), with `met` meaning "not within N hops". Smaller formulas for huge models, but `met` would then be an approximation the verdict would have to say.
- **Rank variables** (a least-fixpoint encoding with an order on sets) instead of rounds: one copy of the variables, but an arithmetic or order encoding P44 does not otherwise need.

### Decision 4: which escalations

**Changed by P47:** a grant adds and lifts nothing; the deed `revoke` lifts a layer ([grant-scope.md, Decision 1](./grant-scope.md#decision-1-what-grant-gives)). The text below records the P44 choice.

**Taken: `grant` also removes the set's denies (the first alternative below).** The rest of the recommendation stands.

**Recommended: `assume` (both the caller's allow and the target's `trusts`), `pass` (no trust read), `grant` (adds an unconditional `any("*")`; the granted set's own `deny` stays), and `write` on compute (holds the compute's `runsAs`).**

Alternatives:

- **`grant` also removes the set's denies.** An attacker who can attach a policy can often detach one too (`iam:DeleteRolePolicy`); reading it so resolves further toward reachable, but makes a deny guardrail on a set worthless as soon as anyone can grant to it, which is the case the user most wants to see.
- **Leave `write` on compute to the compromise check.** It keeps the permission check free of the compute rule, but misses `lambda:UpdateFunctionCode`, one of the commonest escalations.
- **Read `pass` as needing trust too.** AWS checks only that the service is trusted, so this would hide real paths.

### Decision 5: how results meet `compromise`

**Recommended: `compromise` prints the set blocks and the `cannot` verdicts, `verify` prints the `cannot` verdicts, with the same exit-code rule; `resistsCompromise` does not read permissions in P44.** A model with no permission set and no `cannot` prints exactly what it prints today.

Alternatives:

- **`resistsCompromise` reads permissions too:** a foothold that holds a set permitting any action on the target reaches it; a set permitting `write` on a channel makes its components senders; a set permitting `write` on compute takes it over as one compromise. This is the natural next stage (the closure stays monotone, so the minimal-set search needs no change), but it changes the meaning of every `resistsCompromise` in a model that writes `runsAs`, and how it composes with `senders` (a union, or `senders` replaced) needs its own design.
- **A separate command `infracle permissions`.** Cleaner output, but `verify` would still need the verdicts, and the user asked for the existing commands.

`senders` and `sendersAll` keep their meaning: a set's `write` on a channel is listed as damage and does not add senders in P44.

P52e has the join, asked for by name: `resistsCompromise(...).withPermissions()` and `cannot(...).withFootholds(n)` ([permission-questions.md](./permission-questions.md#implemented-p52e)). There a takeover by `write` costs no compromise, and a set that writes a channel is a sender. A check without the method is as decided here.

### Decision 6: what the Terraform import reads

**Recommended: nothing in P44.** The language is checked on hand-written models first, as S1 was before S2a.

The next stage would read `aws_iam_role` (its `assume_role_policy` as `trusts`), its inline and attached policies (with the managed-policy table S3b started), instance profiles and Lambda roles as `runsAs`, and map actions onto the seven (`s3:GetObject` → `read`, `sts:AssumeRole` → `assume`, `iam:PassRole` with a launch action → `pass`, `iam:Put*Policy` and `iam:Attach*Policy` → `grant`), with `terraform/iam.rs`'s matcher; GCP would read project and service-account grants (`roles/iam.serviceAccountUser` → `pass`, `roles/iam.serviceAccountTokenCreator` → `assume`).

## What else reads it

- `check`: the new diagnostics; components with `runsAs` exempt from `OrphanComponent`.
- `avail`, `cuts`, `impact`, `paths`, `diagram`, `cost`: a permission set is not a basic event and is not drawn. Their output does not change.
- The language server: completion and hover of the new type and fields come from the type registry, as for `Firewall`. The statement forms inside `allow` are not completed in P44.
- `import terraform` reserves the name `PermissionSet` (no generated declaration takes it); `drift` does not read permission sets. Since P45 the import writes sets and `drift` compares them for a model with a `cannot` ([iam-import.md](./iam-import.md#drift)).

## Left out of P44

`NotAction`/`NotResource`, conditions other than the source network (MFA, tags, time, IP ranges as numbers), permission boundaries and SCPs (a deny every set inherits), sessions with fewer rights than the role, resources an attacker could create, and k stolen credentials together.

P47 adds guardrails (the shape of boundaries, SCPs and GCP deny policies, not yet their import) and principals an attacker creates (`createdBy`) ([grant-scope.md](./grant-scope.md)).

## Existing models

No model writes `PermissionSet`, `runsAs` or `cannot` (checked over the 1,050 `.infra` files). Two messages list names and gain the new ones: an unknown field of a component lists `runsAs`, and an unknown check lists `cannot`. The all-model comparison must show no other difference.

## Acceptance

- An oracle written before the implementation and from this document alone, `prototype/permissions/oracle.py` (removed in P47; its P44 rules live on as `P47_NO_RULE=1` of [`prototype/permissions/p47/oracle.py`](../prototype/permissions/p47/README.md)): random small models (sets, components that run as them, roles, networks with `partOf`, allow and deny with names, patterns and conditions, `trusts`, escalation chains and cycles not reachable from the start), the per-set damage and every `cannot` verdict computed by an explicit fixpoint with no solver, compared with `infracle compromise`; each counterexample chain replayed step by step against the rules. No difference on at least 1,000 models over several seeds, and coverage counters that show denies, patterns, conditions, grants, write-takeovers, trust refusals, chains of three or more hops and cycles each deciding some answer.
- Mutants that must each be caught by the oracle or a test: deny ignored; a pattern read as a literal name; escalation stopped after one round; conditions dropped; `trusts` ignored; `grant` not read.
- The `--smt2` files of the sample models, given to z3, give the answers the CLI printed.
- Every existing model's `avail`, `cuts`, `paths`, `verify` and `compromise` output equals the output of the binary built from `b3e0dbd`.
- Samples in `samples/permissions/` with `// expect:` lines; language tests in `crates/infracle-cli/tests/permissions.rs`.

## Implemented

<!-- derived-from #acceptance -->

The Decisions are implemented as the user took them ([Decisions](#decisions)). The first implementation kept a granted set's denies, as recommended; the change to lifting them touched only `perm` and the chain's reading of it. The code is `crates/infracle-core/src/permissions/` (`formula.rs`: the solver interface, batsat behind it, Tseitin gates with constants folded, the SMT-LIB text; `mod.rs`: the formula of each subject, the set blocks, the verdicts and chains, `UnmatchedPattern`), `resolve/permissions.rs` (statements and `cannot`), and the wiring in `render.rs` and the CLI.

What the implementation fixed that this document left open:

- **Granting goes on.** A granted set permits everything, `grant` and `pass` included, so it may grant and pass any set. Once a held set is granted, every set the model declares is within reach.
- **A deny binds until the set is granted.** A set held but never granted keeps its denies; a set granted loses them, even for requests its own allow covers. The rule changes the answer of few random models (3 to 4 of each 1,000 in the oracle), since a granted set can usually reach another set without that deny; `a_grant_helps_only_a_set_the_attacker_holds_and_lifts_its_denies` and the guardrails sample check it directly.
- **The rounds stop early.** Each round is a function of the one before, so the unrolling stops at the first round equal to the one before it, never past `2n` (since P47, never past the bound `K` of [grant-scope.md](./grant-scope.md#fixpoint-and-encoding)). For a `cannot`, *equal* means the same literals, so its formula, variable numbering and query, and with them its chain, are those of P44's rule. Since P49 a set block's rounds also stop at the first round equal to the one before as a function, asked by one solve per round: no bit of the new round can be on where the old one is off for any choice of the positions ([sat-performance.md, Decisions 1 and 3](./sat-performance.md#decision-3-when-the-rounds-stop)).
- **Which chain is printed.** The last step is the request done in the earliest round, then by deed, target name and set name; a `"hold"` takes the set held earliest, then by name. Each held set is explained by the first round it is held in, from a set held in the round before, in name order, trying `assume`, then `pass`, then a `write` on compute in name order; a request only a grant allows is explained by the earliest grant. Steps print in the round they happen, then by text, with a takeover's `S writes C` and `C runs as ...` kept together. A component subject's first line names only the sets of its `runsAs` that the chain uses. Every value a chain reads comes from the solved model; no gate is built after the solve.
- **The `bounds:` clause** is appended by `compromise` when the model has a permission set or a `cannot`.
- **`--smt2`** names the files `<Set>.smt2` and `cannot-<i>.smt2` (`i` from 1). Each query is `push`, `assert`, `check-sat`, `pop`, after a comment with the answer the CLI took. A `cannot-<i>.smt2` holds its formula and its one query. Since P49 a `<Set>.smt2` holds what the block solved ([Decision 4](./sat-performance.md#decision-4-what---smt2-writes)): the formula, a query `round k+1 turns on a bit round k has off` after each round the literal test does not stop (the last `unsat` where it stops the rounds), the queries `some of N open goals` that answer the goals together, and then, after a comment line, one query per goal (`hold T`, `read C`, `write C`, `delete C`, in the block's order) with the answer the block prints: `sat` for a goal true in the model of a query above, `unsat` for one in an unsatisfiable disjunction. z3 checks each of them on its own.
- `PermissionSet` is reserved in the names the Terraform import gives, and `drift` lists `runsAs` as a field it does not compare (until P45, which compares it for a model with a `cannot`).

Checked:

- The oracle: `diffs 0` on 4,000 models (seeds 21 to 24, 1,000 each) on the final binary; on the binary built from `b3e0dbd`, `diffs 50` of 50 and exit 1. Each coverage counter (patterns matching two names, chains of three steps or more, chains replayed, cycles, fixpoints of three rounds or more) and each mutant the oracle computes on itself (deny, literal, one round, conditions, trust, grant, takeover) is between 196 and 765 of each 1,000 models.
- Mutants of `permissions/mod.rs`, each caught by the oracle (300 models, seed 1) and by the language tests: deny ignored (50 diffs, 5 tests), a pattern read as a literal name (113, 7), one round only (176, 5), `trusts` ignored (46, 1), the grant not read (182, 2), the takeover dropped (61, 3), conditions dropped (111, 4), `.notFrom` read as `.from` (91, 2).
- z3 5.5.0 reads the `--smt2` files of both samples (19 files, 189 queries) and of 200 random oracle models (1,318 files, 14,005 queries) and gives every answer the CLI took.
- All 1,050 existing models through `avail`, `cuts`, `paths`, `verify` and `compromise` against `b3e0dbd`: 20 differences, all one message, the unknown-field list of `Component` that now names `runsAs` (4 files, 5 commands each); with `runsAs, ` removed, all 5,250 runs equal the old binary byte for byte, stdout, stderr and exit code. No existing model hits the unknown-check message, which now names `cannot`.
- Build: a clean release build takes 10.58 s against 10.36 s for `b3e0dbd` on the same machine; batsat brings one dependency (`bit-vec`); the binary grows from 7.79 MB to 8.04 MB.

- After the change to Decision 4: the oracle (with the mutant `grant-keeps-deny` added) gives `diffs 0` on seeds 7, 8 and 9, 1,000 models each; the binary that keeps the denies differs on 3 of 1,000 (seed 7) and fails two language tests.

Left open: the Terraform import reads no IAM policy (Decision 6, the next stage; done in P45, [iam-import.md](./iam-import.md#implemented)); `compromise` does not combine a stolen credential with network takeovers; the conditions are the source network only.
