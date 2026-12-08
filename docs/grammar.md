# Grammar cleanup: relations become declaration clauses

<!-- constrained-by ./design.md#language -->
<!-- constrained-by ./language-reference.md#types-and-declarations -->

This document moves relations from predicates into declaration clauses and writes durations without quotes.

## Reason

Of the 788 lines in all samples, 382 (48%) were relation predicates: `placed`, `fulfils`, `requires`, `within`, `fails`, `destroys`, `corrupts`, `backs_up`. Most map one to one onto a declaration. A reader must find a declaration and 2-3 predicates for each part and match them up.

Making relations declaration clauses puts a part's properties, placement, and role in one place. It cuts the line count roughly in half.

The earlier policy was to give the syntax the same shape as rdra-ish (declarations plus relation predicates). This change departs from it, because most relations in an infracle model depend on a declaration. infracle still borrows the declaration shape, the diagnostic format, `module`, and `import` from rdra-ish.

## Change

### Relation clauses

| Clause | Applies to kind | Value | Predicate it replaces |
|---|---|---|---|
| `in` | `domain` | list of domains | `within(D, Parent)` |
| `in` | `component` | list of domains | `placed(C, D)` |
| `fulfils` | `component` | list of roles. An item can take `primary` | `fulfils(C, R)`, `fulfils(C, R).primary()` |
| `requires` | `component`, `role`, `service` | list of roles. An item can take `soft` | `requires(X, R)`, `requires(X, R).soft()` |
| `backs_up` | `component` | list of roles | `backs_up(C, R)` |
| `fails` | `scenario` | list of domains or components | `fails(Sc, X)` |
| `destroys` | `scenario` | list of domains or components | `destroys(Sc, X)` |
| `corrupts` | `scenario` | list of roles | `corrupts(Sc, R)` |

- Separate list items with `,`, as in `requires Resolve, Ingress, AppTier`.
- A list item can take the same word as the old chain method. `fulfils Database primary` replaces `.primary()`. `requires Session soft` replaces `.soft()`. The only words allowed are `primary` in `fulfils` and `soft` in `requires`. Any other word reads as the name of the next clause.
- Only relation clauses can hold a `,` list. A `,` in a value clause (such as `sla 99.9, 99.5`) is `Syntax`.
- Writing the same clause twice is `InvalidClause`, as before. Merge them into one list.
- Names in a list can be forward references or references to another file, like any other declaration. A missing name is `UnknownReference`. A wrong kind is `WrongKind`. Both are reported at that name's position in the list.
- Writing the same name twice in one list is `InvalidClause`. The rules for `primary`, `PrimaryMissing`, and `PrimaryAmbiguous` are unchanged.
- Relation clauses cannot appear in a profile (`UnknownClause`). A profile defines values, not a configuration.

### What stays a predicate

Assertions and properties are not relations, so they keep the predicate form.

- `survives(S, Sc)`, `tolerates(S, n)`, `tolerates(S, n).over(level)`, `meets_rto(S, Sc)`, `meets_rpo(S, Sc)`
- The `property` forms (`single_active`, `always`, `recovers`) and their chain methods

The chain methods `.primary()` and `.soft()` become words on a list item. Writing a removed predicate name gives `UnknownPredicate`, and the message names the clause that replaces it.

### Durations

Write a duration as a number followed directly by a unit: `45m`, `1.5h`, `60s`, `30d`.

- The lexer reads a duration token when a number is followed, with no space, by `s`, `m`, `h`, or `d`, and no identifier character follows that.
- A quoted duration (`"45m"`) is `InvalidClause`. The message tells the user to remove the quotes.
- `as_of` dates stay strings.

## Example

```text
domain Tokyo "ap-northeast-1"   level region  mtbf 43800h mttr 2h
domain Az1   "ap-northeast-1a"  level zone    mtbf 8760h  mttr 4h  in Tokyo

component App1 "app (1a)"  from aws.Ec2Instance  mtbf 720h mttr 45m max_repair 2h
  in Az1  fulfils AppTier  requires EgressA
component Db1  "RDS primary (1a)"  type rdbms  mtbf 2000h mttr 1h  in Az1  fulfils Database primary
component Db2  "RDS standby (1c)"  type rdbms  mtbf 2000h mttr 1h  in Az2  fulfils Database

role AppTier  "注文 API"  requires Database, Session soft
role Database "注文 DB"   mode failover  switchover 60s  replication sync

service Checkout "注文確定"  slo 99.9  rto 15m  rpo 5m
  requires Resolve, Ingress, AppTier, Database, Payment

scenario LoseAz1 "1a 全断"  fails Az1

survives(Checkout, LoseAz1)
meets_rto(Checkout, LoseAz1)
```

## Migration

The language is not public yet, so the old form gets no transition period.

- The script `scripts/migrate-grammar.py` does the conversion, not hand edits. It moves relation predicates into the matching declaration clauses and removes quotes from durations. The same script converts the samples, the built-in presets, the models embedded in Rust tests, and the prototype inputs.
- The conversion keeps predicate order as the list order of each declaration. After conversion, role member order is the component declaration order. The script fails in two cases: this order differs from the original `fulfils` order, and a relation's subject is declared in a different file. Order can affect the choice among temporal counterexamples and among recovery-time ties.
- The migration runs in two stages: duration tokens first, then relations. After each stage, confirm the outputs match and commit.
- Fix the code examples and prose in the documents, and the old predicate names in diagnostic messages.
- Also update the parsers of the Python prototypes (`infracle_proto.py`, `temporal_proto.py`, `rto_proto.py`) to the new form, because the outputs for checking come from the prototypes.

## Verification

- Before and after conversion, the outputs of `check`, `avail`, `cuts`, `impact`, and `verify` match for every sample, on both bases. Only the line and column numbers on diagnostics and assertions may differ.
- The output files for checking do not change when regenerated after the prototype fix.
- Each new diagnostic (undefined name in a list, wrong kind, duplicate in a list, `,` in a value clause, quoted duration, removed predicate name) yields exactly one diagnostic.
- The random model generators (`cross_check.rs`, `outage.rs`, `rpo.rs`) are changed to generate the new form, and the coverage floor and test counts do not change.
- No removed predicate name followed by `(` and no quoted duration remains anywhere in the repository. Only the tests that check the removal and this document may keep them.
- Show the line reduction as the sample line counts before and after conversion.
