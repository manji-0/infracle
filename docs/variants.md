# Model variants

<!-- constrained-by ./import.md -->
<!-- constrained-by ./lsp.md#model-scope -->
<!-- derived-from ./roadmap.md#p14-model-boundaries-and-sharing-between-variants -->

This document defines a mechanism that builds a model (a variant) from another model by writing only replaced, deleted, and added declarations. Today the only way to make a variant is to copy the base file whole and edit it. The variants in `samples/checkout/` and `samples/failover/` are mostly copies of the base file's declarations.

## Rewrites that variants need

This compares today's sample variants with their base models, by declaration.

| Variant | Base | Same | Rewritten | Deleted | Added |
|---|---|---|---|---|---|
| `checkout-fixed` | `checkout` | 17 | `App1`, `App2`, `NatA`, `AppTier` | `Egress`, `LoseApps`, `meetsRto(Checkout, LoseApps)` | 3 |
| `checkout-outage` | `checkout` | 12 | 9 | Same as `checkout-fixed` | 4 |
| `failover-checkout` | `checkout` | 18 | `App1`, `App2`, `Database`, `Checkout` | `LoseApps` and 3 `meetsRto` | 2 |
| `failover-fenced` | `failover` | 7 | `Database` | None | 0 |
| `failover-partition` | `failover` | 5 | `Database` | 2 properties | 2 |
| `failover-always` | `failover` | 5 | `Database` | 2 properties | 5 |

Every variant has rewrites, and most have deletions. Some of the deleted items are unnamed statements (`meetsRto(...)`). A mechanism that only imports the base file and adds to it cannot write these variants.

Importing only some `const` declarations by name is also rejected. `fulfils` and `backsUp` rewrite the contents of the role on the other side. Importing only the role gives a different thing, a role with no members. What you import is the whole base model.

## Syntax

Part of `checkout-fixed` (the replacements of `App2` and `AppTier` are left out).

```text
// checkout-fixed.infra
module shop.checkout_fixed
extends "./checkout.infra"

override const App1: Component = { label: "app (1a)", type: "vm", sla: 99.5, mtbf: 720h, mttr: 45m,
  maxRepair: 2h, in: Az1, fulfils: AppTier, requires: [EgressA] }
override const NatA: Component = { label: "NAT gateway (1a)", type: "nat", sla: 99.99,
  estimate: 99.99, in: Az1, fulfils: EgressA }
const NatB: Component = { label: "NAT gateway (1c)", type: "nat", sla: 99.99, estimate: 99.99,
  in: Az2, fulfils: EgressB }
const EgressA: Role = { label: "外向き通信 (1a)", needs: 1 }
const EgressB: Role = { label: "外向き通信 (1c)", needs: 1 }

delete Egress
delete LoseApps
delete meetsRto(Checkout, LoseApps)
```

- `extends "<path>"` says this file is a variant of the model at that path. A file can have only one. Put it after `module` and `import` and before the first declaration.
- Path rules are the same as for `import` of a user module ([import.md](./import.md#syntax)). The path starts with `./` or `../` and ends in `.infra`. It is joined as a string, and `.` and `..` are folded.
- `override const X: T = { ... }` replaces the declaration `X` in the base model. Fields are not merged. The body you write is the whole new body of `X`. The type `T` may differ from the base.
- `delete X` removes the declaration `X` (a `const`, including a `Property`) from the base model.
- `delete <check>` removes a check call (such as `survives(...)`, `meetsRto(...)`, `tolerates(...).over("zone")`) from the base model. The text of the call decides which one. The comparison ignores whitespace and comments. If the base model has two or more identical checks, all are removed. Identical checks give the same answer, so keeping one has no point.
- Every other `const` and check is added to the base model.

`extends` is the same word as in `interface X extends Y`. Both mean "inherit the base and change only what is written". `override` is the TypeScript word for replacing a class member from a parent. `delete` is the TypeScript word for removing an object field.

## Semantics

The variant model is built in this order:

1. Build the base model. If the base itself has `extends`, build that first.
2. Apply `delete` and `override` to the base model.
3. Add the variant's `const` declarations and checks.
4. Resolve the resulting set of declarations and checks as one model.

The ordering rules are fixed too, because some outputs (such as check results) follow the written order.

- A replaced declaration stays in the base position.
- A removed item leaves the order.
- Added items come after the base model, in the order written in the variant.

The base model's `module`, `import`, and `interface` also pass to the variant. The variant can refer by name to the types the base model imported and to the `interface` declarations in the base file. The variant's own `module` and `import` also take effect.

## Errors

Nothing is dropped silently. If something removed is still used, that is an error.

| Error | Diagnostic | Position |
|---|---|---|
| The name in `override` is not declared in the base model | `NotInBase` | The name in `override` |
| The name or check in `delete` is not in the base model | `NotInBase` | The target of `delete` |
| `override` or `delete` appears twice for the same name or the same check | `InvalidClause` | The second one |
| A name is declared that the base model already declares, without `override`. This includes writing `const X` after `delete X` | `DuplicateDeclaration`. The message adds "write `override const`" | The name in the variant |
| A remaining declaration or check still refers to a removed name | `DeletedInUse`. Lists the name and position of every referrer | The name in `delete` |
| A file without `extends` has `override` or `delete` | `NotInBase` | The `override` or `delete` |
| The base file is missing, unreadable, or a library | `UnknownModule`. The message separates the reasons | The string in `extends` |
| Following `extends` leads back to itself | `ImportCycle` | The `extends` string that closes the cycle |
| Two `extends`, or an `extends` after a declaration | Syntax error | The second one, or the `extends` |

An example of `DeletedInUse`. Suppose `checkout-fixed` writes `delete Egress` but forgets to replace `NatA`. `NatA` has `fulfils: Egress` in the base `checkout.infra`.

The line and column in the next diagnostic are shown as an example.

```text
checkout-fixed.infra:14:8: error[DeletedInUse]: `Egress` is deleted, but checkout.infra:21:23 (`NatA`) still refers to it; override or delete `NatA`
```

The position is the `delete` line, not the referrer (in the base file), because the variant is what needs fixing. A second reason is that you see it on the spot when you open the variant in the language server.

Other diagnostics on declarations in the base file (for example `OrphanComponent` after a role is removed) appear at the base file's position in the CLI. How the language server shows them is described [below](#language-server).

## Overriding fields (B3)

<!-- constrained-by #semantics -->
<!-- constrained-by ./terraform-flow.md#layout -->

`override const` replaces a whole declaration. That is right for a hand-written base, but wrong for a generated one. In the layout of [terraform-flow.md](./terraform-flow.md#layout), adding one figure (`estimate`, `monthlyCost`) to a generated component means copying its whole body into `intent.infra`. The copy does not follow the state: when Terraform changes the component, the copy keeps the old fields until `drift` complains. The built-in types the generator uses (`Ec2Instance`, `GceInstance`) cannot carry a user's default either, so an `interface` default does not help.

A field override writes only the fields that change:

```text
extends "./generated.infra"

override InstanceAppA { estimate: 99.9, monthlyCost: 140 }
override NatGatewayNatA { monthlyCost: 45 }
```

- `override X { ... }`, with no `const` and no type, overrides the fields of the base declaration `X`. Every field it writes replaces the base field of the same name, or is added if the base has none. Every other base field stays.
- A written field replaces the whole value. A list is not appended to and an object is not merged: `attaches: [A]` is the new list.
- The type stays the base's. To change the type or drop a field, write `override const`.
- The written fields count as the declaration's own when its type's defaults are laid under it. A field override of `mtbf` and `mttr` therefore also drops a type's `estimate`, because `estimate`, `mtbf`, and `mttr` are taken from the type together or not at all ([language-reference.md](./language-reference.md#interface)).
- A replaced field keeps its place in the body, and an added field goes after the base fields. Diagnostics on a written field point at the variant.
- In a chain, a field override applies to the declaration as the files before it left it (a field override after an `override const` changes the replacement).

The name says which form it is: `override const X: T = {` replaces, `override X {` overrides fields. Both count as the one clause a file may write for a name.

Errors are those of `override const`:

| Error | Diagnostic | Position |
|---|---|---|
| The base model declares no `X` | `NotInBase` | The name |
| `X` is an `interface` | `NotInBase` | The name |
| A file without `extends` has a field override | `NotInBase` | The name |
| The file already has an `override` or `delete` for `X` | `InvalidClause` | The second one |
| A field written twice in one field override | `InvalidClause`, as in any body | The second one |
| `override X` followed by anything but `{` or `const` | Syntax error | After the name |

When the base cannot be built, a field override is dropped: there is nothing to apply it to, and the only error is the one on `extends`. A field override in a member of a `MODEL` directory, and in a library, is reported like a `delete` there.

### What a field override is

The declaration keeps its identity: it is still the base declaration, at the base position. Go to definition from another declaration leads to the base. The name in `override X` refers to the base declaration, as the name in `delete X` does, so go to definition from it jumps to the base and a rename of `X` rewrites it.

### Drift

`drift` reports a difference of a field-overridden declaration at the name in the last `override X` of the chain that writes a field `drift` compares (`in`, `partOf`, `attaches`, `between`, `routes`, `fulfils`, a role's `needs` and `requires`, `terraform`, and, in a model with a `resistsCompromise`, the security fields). A field override that writes only fields `drift` does not compare (`estimate`, `monthlyCost`, `label`) leaves the location where it was: the generated declaration, the name in an `override const` that replaced it, or an earlier field override that writes a compared field. So when `intent.infra` pins `in` and `priced.infra` extends it to add `monthlyCost`, a stale pin is reported in `intent.infra`. When `generated.infra` was not regenerated, the difference is reported there. The list is `compared` in `terraform/drift.rs`.

When Terraform changes a field that no override writes, regenerating carries the new value through; that is the difference from `override const`.

Writing a field that the generator derives from the state (`in`, `attaches`, `forwardsTo`) is allowed. It works as a pinned value: `drift` reports it as soon as the state disagrees.

## Where it can be used

In the first stage, both the variant and the base model are limited to single-file models.

- If a member of a directory that has `MODEL` writes `extends`, that is `InvalidClause`.
- If the target of `extends` is a member of a directory that has `MODEL`, only that one file is read as the base model.

Using a directory model as the base of a variant will be added once an example needs it.

## Language server

- Opening a variant resolves one model whose sources are the variant and the base files (everything reachable). The reader for base files is the same as for libraries. It reads an open buffer if there is one, and the disk contents otherwise.
- Opening a base file gives the one-file model of that file. It does not read variants.
- **Diagnostics:** Of the diagnostics in the variant's model, those at positions in the variant file are shown as they are. Of those at positions in base files, only the ones that do not appear when the base file is resolved as a model by itself (new ones that the variant's rewrites caused) are shown, on the `extends` string, in the form `in <path>:<line>:<col>: <message>`. Diagnostics the base model already has appear in the base file's buffer, so the variant does not repeat them. The exception is a base whose own model has no open document: nobody publishes it, so its errors are shown on the `extends` string as well (its warnings are not). Before P29 (A8) a variant of an unopened, broken base looked clean. The base file's buffer never shows the variant's diagnostics.
- **Hover:** On a declaration that `override X { ... }` changes, hover shows its fields with every override of the chain applied, as the model reads them.
- **Go to definition:** The `X` in `override const X`, the `X` in `override X {` and the `X` in `delete X` point to the declaration of `X` in the base model. You can jump from the variant to the base declaration.
- **Rename:** Renaming a name declared in a base file also rewrites the variant files that write that name in `override` or `delete` and the variant files that refer to it. Variants are searched under the workspace folders, including ones that are not open. This is the same as for library names ([lsp.md](./lsp.md#rename)).

## Stages

- **B1:** Syntax, assembly, resolver diagnostics, CLI, `samples/variants/`, and equivalence tests. The language server goes as far as resolving the variant and the base files when a variant is opened (go to definition reaches the base file).
- **B2:** In the language server, diagnostics at base-file positions shown on `extends`, and rename and the reference list reaching variants. Implemented.
- **B3:** Field overrides ([above](#overriding-fields-b3)). Syntax `Item::Patch` (name, fields, span), applied in assembly after `override const` rules; `Model.field_overrides` lists, for a declaration's name span, each field override's name and the fields it writes; `drift` reports at the last one that writes a field it compares. Implemented.

## Implementation shape

- **Syntax:** Add `extends: Option<Extends>` (path and position) to `File`. Add these two to `Item`:
  - `Const` gets `overrides: bool`, which stands for `override const`.
  - Add `Delete`, which holds a name or a check call.
  - `override` and `delete` are read as reserved words only at the start of a statement.
- **Assembly:** Before `resolve::load`, build the list of the base model's items, apply `delete` and `override`, and add the variant's items. Items keep the `FileId` and position of their original file. Reading the base file uses the same reader (`Reader`) as libraries.
- **`DeletedInUse`:** Pass the set of removed names to the resolver. Instead of reporting `UnknownReference` for such a name, the resolver collects the reference positions. At the end it reports one `DeletedInUse` per name, at the `delete` position.
- **Check matching:** Compare the text of a check call as a token sequence (ignoring whitespace and comments). The token sequence comes from the parser's lexer.
- **Prototype:** The prototype (`prototype/infracle_proto.py`) does not read `extends`. The new samples are not part of the prototype comparison. The equivalence check below covers them.

## How to check

- **Existing output:** The 1040 output files from before the work (`scripts/snap.sh`) do not change by even one byte. Files increase only by the new samples.
- **Equivalence:** In the new `samples/variants/`, rewrite `checkout-fixed`, `checkout-outage`, `failover-checkout`, `failover-checkout-fixed`, `failover-partition`, and `failover-always` so that they `extends` the base file. The base files are today's `samples/checkout/checkout.infra` and `samples/failover/failover.infra`, pointed to with `../`. Today's samples do not change. `failover-checkout-fixed` does `extends` on `samples/variants/failover-checkout.infra`. This is a real example of an `extends` chain. Compare the output of each command with that of today's hand-copied variants. Only these two differences are allowed:
  - File paths, and line and column numbers.
  - The order of lines that follow the written order, because added declarations come last. Compare these as sets of lines.

  During design, I reordered the declarations of the 7 hand-copied variants to the order the assembly rules give (replacements at the base position, additions last) and ran 13 commands. Apart from paths, lines, and columns, no output differed by even one byte. In today's samples, the ordering rules never change an answer.
- **Files with a different `module`:** Check that even when the base and the variant have different `module` names, the variant can use the base file's local `interface` declarations and imported types. With a `MODEL` directory of two files, this already works (checked during design). Today's `checkout.infra` has no `interface` or `import`, so this is tested together with the error examples.
- **Error examples:** For every row of the table above, check that the fixed diagnostic is reported and that the tool does not exit abnormally. Also check that `DeletedInUse` lists every referrer and that check matching ignores whitespace and comments.
- **Language server:** Open a variant and check these:
  - You can jump to the base declaration.
  - Diagnostics at base-file positions appear on the `extends` string.
  - Renaming a name in the base file also rewrites `override` and `delete` in the variant.

## Open items

- Replacing and deleting an `interface`. No current variant needs it.
- Making a directory model a variant or a base model.

These two are default choices that can be reversed later.

## Implementation status

Stages B1, B2 and B3 are implemented.

- The syntax is `File.extends` (`Extends`: the path and the string position), `Const.overrides`, and `Item::Delete` (`DeleteTarget::Name` or `DeleteTarget::Check`). `Const.span` of an `override const` starts at `override`. `override`, `delete`, and `extends` are statement-leading words only when a name follows `override` or `delete`, or a string follows `extends`. A field name `delete: true` still reads as before. `extends` goes after `module` and `import` and before the first declaration. A `module` or `import` after `extends` is also a syntax error.
- Assembly is in `resolve/variants.rs`. `load_reading` applies `assemble` to the members left after separating libraries. The base file is read by the same reader (`Reader`) as libraries and enters the `SourceMap` under the `FileId` of its path, normalized by the same rules. Items keep the `FileId` and position of their original file. The base files stay in `Model.base_files`.
- The resolver reads the assembly result as a sequence of files (base, then variant). The order of `const` declarations is recorded in `Model.declaration_order`. The diagram reordering (`placement`, `network`) uses `Model::declared_at`, not the file number and position, so a replaced declaration is ordered at the base position.
- Referenced names are looked up in one place, `node` in `args.rs`. For a removed name, that place collects the reference position and the referrer (a declaration name or a check name) instead of reporting `UnknownReference`. At the end it reports one `DeletedInUse` per name. If there are several referrers, it lists all of them in position order.
- `Ref` records the `X` in `delete X` and the `X` in `override const X` as pointing at the name of the base declaration. The argument names of a check being deleted also point at the base declaration. For the name in `override const X`, the `Ref` to the base declaration comes before the declaration's own `Ref`. Go to definition takes the earlier `Ref`.
- The language server still resolves a file with `extends` as a one-file model. The reader returns the open buffer, or the disk if there is none. The base file's buffer shows only the diagnostics from opening the base model (files in `Model.base_files` are not sent from the variant's model).

### Stage B3 implementation

- **Syntax:** `Item::Patch(Patch)` (`id`, `fields`, `span`). The parser reads `override` followed by a name (not `const`) and `{` as a field override, with the same body reader as a declaration. `override <name>` followed by anything else is a syntax error at the token after the name, and its message names both forms.
- **Assembly:** `Resolver::patch` in `resolve/variants.rs`, in the same loop as `override_const`, and sharing its `Touched.names`, so a name has one clause per file (`twice`). It merges into the base `Const` in place: a written field replaces the base field of the same name where the base has one and this patch has not yet replaced it; otherwise it is pushed after the base fields. A field written twice therefore reaches the resolver twice, and its existing "field is given twice" `InvalidClause` fires at the second one, in the variant. A name that is not found, or is an interface, is `NotInBase` and the patch is dropped.
- **References:** the name after `override` gets a `Ref` to the base declaration and `note_replaced`, as the name after `delete` does. Go to definition and rename needed no other change.
- **`Model.field_overrides`:** maps the name span of a declaration to its field overrides, base first, each with the name after `override` and the names of the fields it writes. `drift` (`location` in `terraform/drift.rs`) reports a declaration at the last one that writes a field `compared` lists for its kind, and at the declaration when none does.
- **Dropped:** with an unbuildable base, or in a member of a `MODEL` directory (`without_deletes`), a field override is dropped, so the only error is the one on `extends`. In a library it is `UnknownKind`, as `delete` is.

### Stage B2 implementation

- **Diagnostics on `extends`:** `Workspace::forwarded` (`crates/infracle-lsp/src/workspace.rs`). Each time it resolves a variant (a one-file scope that has `extends`), it resolves each file in `base_files` alone in its own scope (`scope_of`) and matches diagnostics by (code, position, message). It adds only the diagnostics that do not appear alone to the variant's `extends` string, plus the errors that do appear alone when no open document belongs to the base's own scope, with the same severity and code, as `in <path>:<line>:<col>: <message>`. For a file that is open, the standalone resolution uses the current buffer. For a file that is not open, it resolves from the disk contents. It is computed on every re-resolution of the variant, so an edit in the base buffer, whether the base is open or closed, shows up in the diagnostics of open variants. Every change re-resolves all open models, so editing a base resends the open variants that `extends` it (including ones in the middle of a chain).
- **Chain diagnostics:** For a chain with two or more base files (`C extends B extends A`), each file is compared against its own standalone scope. If a diagnostic at a position in `B` also appears when `B` is opened alone, it is not shown on the `extends` of `C`.
- **Reference identity:** `identity` in `crates/infracle-lsp/src/rename.rs` counts a replacing declaration at the name position of the declaration it replaces. It follows the `Ref` that the resolver places on the name in `override const X` (pointing at the replaced declaration) (`Lineage`). In a chain of `override` (`C` replaces `B`'s replacement), the resolver also adds a `Ref` pointing further back at the name position of `B`'s replacement (`Resolver::note_replaced`). The name at any position in the chain points at the same declaration. This fixed the B1 bug where renaming from the name in `override const X` missed the use sites inside the variant.
- **Search scope:** If the declaration is in a library file, all scopes in the workspace (as before). If it is in another file, it resolves the open scopes, the file's own scope, and every file with `extends` under the workspace folders (`Workspace::variant_scopes`), and collects references. If the base file is a member of a directory that has `MODEL`, it looks at that directory's model. A variant whose `extends` chain does not reach the file has no references and does not affect the result.
- **Rename check:** In every scope that has references, check that the diagnostic count does not increase. A scope where the name is found counts even if the new position is a duplicate. If a variant declares a `const` with the same name, rename is refused through `DuplicateDeclaration` in the variant's model.

### Points filled in during design

These are decisions on points this document did not cover. All are default choices that can be reversed later.

- Whether a file is a member of a directory that has `MODEL` is decided by the number of files on the loading side. When the model has two or more members, `extends` is `InvalidClause`. When a `MODEL` directory has only one `.infra` file, it cannot be told from a one-file model and is read as a variant.
- An `extends` target that does not start with `./` or `../` (`"aws"` or `"base.infra"`) is `UnknownModule`, as an absolute path is.
- When the base cannot be built (the base file is unreadable, is a library, or forms a cycle), the variant's `override const` is read as a plain `const` and `delete` is dropped. The only error is the one on `extends`, and `NotInBase` does not follow.
- When `override` gives `NotInBase`, the `const` stays. Otherwise declarations that use the name would follow with `UnknownReference`.
- If `override` or `delete` appears twice for the same name, the second is dropped. A `delete` after an `override` and an `override` after a `delete` both count as second.
- Using `override` or `delete` on a name that is an `interface` gives `NotInBase`, and the message says an `interface` is not a valid target.
- When `const X` gives `DuplicateDeclaration`, that `const` is dropped. The base `X` stays (after `delete X`, `X` is gone).
- The rule for `const X` after `delete X` applies only within one file. A name removed by a file in the middle of a chain is, from the files above it, a name not in the base model, so `const X` can declare it.
- The referrer in `DeletedInUse` is written as `` `NatA` `` for a declaration and ``check `meetsRto` `` for a check. The location is `path:line:col`.
- `delete <check>` looks for the check in every file of the base model's chain. A check that the same variant added is not a target of removal.

These are the decisions made in stage B2 on points this document did not cover. All are default choices that can be reversed later.

- The diagnostics shown on the `extends` string are those at positions in every base file of the `extends` chain (including variants in the middle). They go only to that variant's own `extends`. The `extends` of a variant in the middle gets its diagnostics from that variant's resolution when that variant is opened.
- "Diagnostics the base file shows alone" are the diagnostics from resolving the file's scope (`scope_of`) alone. If the variant and the base are members of a directory that has `MODEL`, they are that directory's diagnostics.
- Diagnostics are matched on code, byte position within the file, and message. If two identical diagnostics exist, neither is shown.
- In go to definition, the name in a variant's `override const X` points at the base declaration directly below it (the replacement, if a file in the middle of the chain replaces it). In rename and the reference list, it counts as the same name as the first declaration in the chain.
- Variants are searched for among the `.infra` files with `extends` under the workspace folders. Members of a directory that has `MODEL` cannot have `extends`, so they are not searched. Symbolic links are followed. If the spelling of a folder path and a buffer path differ (before and after following a link), the same real path means the same file. The language server calls one file by one path: the buffer path if it is open, the path under the workspace folder if it is not open, and otherwise the path with all links followed.
- When a rename conflicts because a variant declares the same name, the error is `DuplicateDeclaration` from the variant's model. No dedicated wording is added.
