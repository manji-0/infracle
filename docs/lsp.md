# Language server

<!-- constrained-by ./import.md#implementation-shape -->
<!-- constrained-by ./language-reference.md -->

This document defines the first stage of the `.infra` language server (LSP). Its goal is to show the static-check diagnostics that `infracle check` prints in the editor while you type. It also adds go to declaration and a display of values with type defaults folded in. Defaults live inside an `interface`, so reading a `const` line does not show values such as `sla` or `mttr`.

## Scope

The first stage includes the following.

| Feature | LSP request | Content |
|---|---|---|
| Diagnostics | `textDocument/publishDiagnostics` | The same diagnostics as `check`, with the same error and warning distinction |
| Go to definition | `textDocument/definition` | To a declaration, an `interface`, or the declaration of an `import`ed name |
| Find references | `textDocument/references` | Every position that uses a name |
| hover | `textDocument/hover` | For a `const`: the type, and the values and origins of the fields with defaults folded in; for a declaration a variant changes with `override X { ... }`, the fields with every such override applied. For a type name: its fields, defaults, constraints, `source`, and `asOf` |
| Outline | `textDocument/documentSymbol` | The `interface`s and `const`s of the file |

What it leaves out, and why:

- **Analysis results (`verify`, `avail`, and so on):** The BDD computation gets heavier with model size, and `not decided` appears when it hits a limit. It does not run on every keystroke. The form that calls it as a command is defined in [stage 3](#stage-3-analysis-results).
- **Completion and rename:** Completion must read the context of a line that is being written (and so is syntactically broken). Rename is added after checking that find references is correct. Both belong to the next stage.

## Model scope

The following rules decide which model an opened file belongs to.

- Walk up from the file's directory. If there is a directory with a file named `MODEL`, the first such directory is the model. The server reads the same files as when you pass that directory to the CLI.
- Otherwise, the single file is the model.
- When a library ([import.md](./import.md#libraries-and-model-members)) is opened, this rule applies before the two above. Even if the library is under a directory with a `MODEL`, the server resolves that one library. This matches passing a library to the CLI.

`MODEL` is a marker that the CLI, the language server, and `scripts/snap.sh` all read ([cli-reference.md](./cli-reference.md#model)). In the first stage, the CLI read a directory as one model without a `MODEL`, and its answer differed from the language server's. Now the CLI also does not read a directory without a `MODEL`, so both treat the same set of files as the model. A directory under the model directory that has its own `MODEL` is a separate model, and the outer model does not read it.

## Reader

The server passes `resolve::load_reading` a reader (`Reader`, [import.md](./import.md#implementation-shape)) that prefers the open buffer and reads from disk when there is none. Unsaved changes also show up in the diagnostics of other files.

- Sync is full-text (`TextDocumentSyncKind::Full`). On every change, the server re-resolves every model that an open document belongs to. The model of the changed document alone is not enough. Changing a library also changes the diagnostics of an open model that `import`s it. Resolution is only parsing, name resolution, and type checking. It runs no analysis. The time it takes on the largest sample model is measured and written in this document.
- After re-resolving, the server resends the diagnostics of every file in the model. A diagnostic that was fixed is cleared by sending an empty list.

## Reference index

Go to definition, find references, and hover all answer from one table.

```text
Model.refs: Vec<Ref>
Ref { at: Span, to: Target }          // where the name is written, and what it points to
Target = Decl(Span)                   // the position of the name in the const declaration
       | Type { module: Option<..>, span: Span }   // the position of the interface name: built-in module, library, or model
```

- The resolver looks up names through two main paths. For a declaration's name, `Resolver.node` (`resolve/args.rs`) calls `Model::lookup`. For a type's name, `Resolver.find_type` (`resolve/types.rs`) does the lookup. Where these two and the place that registers `import`ed names (`resolve/modules.rs`) resolve a name successfully, each adds one `Ref`. A name that does not resolve becomes a diagnostic, as before, and does not enter the table.
- A missed record fails silently. So a test checks, for every sample, that every identifier in a reference position has either a `Ref` or a diagnostic.
- The position of a declaration itself is also a `Ref` (pointing to itself). This lets find references work on a declaration's name.
- An `interface` in a built-in module has no file on disk. Go to definition returns nothing, and hover shows the body of the `interface`.
- Find references sees only the models the language server has resolved. Asking for references to a library type does not return references in models that are not open.
- The origin of a default value in hover comes from `FieldDefault.origin` (the name of the `interface` that wrote the default), which the type table already has.

## Paths

The client passes documents as absolute `file://` URIs. The server converts a URI to an absolute path, folds `.` and `..` as strings, and uses the result as the reader key and the source name. When it sends diagnostics, it converts the path back to a URI. The CLI keeps the form of the path the user passed ([import.md](./import.md#syntax)). The server's paths are absolute, so they are not used to compare output files.

## Position units

By default, LSP counts positions in UTF-16 code units. `.infra` strings contain Japanese, so sending byte positions as they are would shift every position after the Japanese text.

- At initialization, if the client lists `utf-8` in `positionEncoding`, the server picks `utf-8`. Otherwise it counts in UTF-16.
- The conversion is in one function, tested on a line that contains Japanese.

## Implementation shape

- It lives in a new crate, `crates/infracle-lsp`. Its dependencies are `lsp-server` and `lsp-types` (a synchronous implementation that brings in no async runtime).
- It starts with `infracle lsp` (standard input and output). The project keeps a single executable.
- The language server only reads the results of resolution and has no check rules. Today's `infracle check` adds, to the `load` diagnostics, the diagnostics of `Checked::new` (which calls `check::check`) and the compromise warnings (`Unguarded` and so on) inside the CLI (`crates/infracle-cli/src/main.rs`). This combination moves into one function in core, and both `check` and the language server call it. Then the two sets of diagnostics cannot differ.

## How to check

- **Diagnostics match:** For every sample, the set of diagnostics the server sends (code, position, message) equals the output of `infracle check`.
- **Integration tests:** A test starts `infracle lsp` and sends `initialize`, `didOpen`, `didChange`, `definition`, `references`, and `hover` over JSON-RPC, then checks the answers. It checks positions after a Japanese string in both UTF-16 and UTF-8. It checks that you can go from a library name to the library's declaration. It checks that editing an open library resends the diagnostics of the open model that `import`s it.
- **A real client:** Start Neovim headless, connect with `vim.lsp.start`, and check that diagnostics and go to definition come back. The steps are kept in `docs/lsp.md`.
- **Existing output:** The output files from before the work do not change by 1 byte. Adding `Model.refs` should not change the analysis output.

## Stage 2: completion, rename, and disk changes

<!-- constrained-by #reference-index -->

### Disk changes

- If the client allows dynamic registration, the server registers `workspace/didChangeWatchedFiles` for `**/*.infra` and `**/MODEL`. On a notification, it discards the disk-side copy of the reader and re-resolves every model that an open document belongs to. When a `MODEL` is added or removed, the scope of an open file also changes.
- For a client that does not allow dynamic registration, changes are picked up with the next document change, as before.
- It does not read `didSave`. The content has already arrived through `didChange` before the save.

### Completion

A line that is being written is syntactically broken, so completion does not re-resolve the current body. It reads the tokens before the cursor backward to decide the context. It takes candidates from the **last model that resolved** (the most recent resolution for that document's scope).

| Context | Example (`|` is the cursor) | Candidates |
|---|---|---|
| Type annotation | `const X: |`, `override const X: |` | The `interface`s in scope, the `import`ed names, and the built-in kinds (`Component`, `Role`, and so on) |
| Field name | `const X: Vm = { label: "x", |`, `override const X: Vm = { |`, `override X { |` | The fields the type's root kind can have that are not yet written in this body. Required fields come first. A default from the type is shown in the detail. In `override X {` the type is that of the declaration `X` in the last model that resolved, and a field the base writes is offered, since the override may write it again |
| Value of a relation field | `in: |`, `fulfils: [A, |`, `requires: [|` | The declarations in scope of the kind the field accepts (for `in`, a fault domain; for `fulfils`, a role). If the type restricts the field by type, as in `in: Zone`, only declarations of that type and its child types. It uses the same test as the `TypeMismatch` check (`Registry::is_a`) |
| `import` names | `import { | } from "aws"` | The names the module `export`s that are not yet imported |
| `import` path | `from "./|` | The `.infra` files and directories at the path relative to the file that writes the `import`. Only libraries are offered |

- The kind that a field accepts comes from the same table the resolver uses for type checks. A separate table written for completion would drift from the checks.
- When no context matches, the server returns an empty list. It does not guess and list every name.

### Rename

- It answers `textDocument/prepareRename` and `textDocument/rename`. From the reference index, it rewrites the declaration and every position that points to it.
- Built-in kinds and built-in module names cannot be renamed (`prepareRename` returns an error).
- The new name must follow the identifier rules. The server re-resolves the model in scope with the rewritten body. If that adds diagnostics, it returns an error and no edit. Name collisions (`DuplicateDeclaration`, `NameOverlap`) are also caught here.
- **Library names:** A name a library `export`s is also `import`ed from models that are not open. So for finding references to and renaming a library name, the server resolves every model under the workspace folder (directories with a `MODEL`, and the other `.infra` files), including those that `import` the library. This lifts the limit stated in the first stage, "find references sees only the models the language server has resolved", for library names.
- **Variant names:** A name declared in the original file is also written by the variants that `extends` that file (including later links in the chain). It appears as `override const X`, `delete X`, the arguments of a `delete`d check, and ordinary use positions. So, for a declaration in a non-library file too, the server resolves every file with `extends` under the workspace folder, together with that file's scope, and collects references ([variants.md](./variants.md#language-server)). The name in `override const X` counts as the same name as the original `X`. A rename from any of these gives the same edit: the original declaration, `override const X`, `delete X`, or a use position. The check that no diagnostics are added runs on every variant model that has a reference. It rejects the rename if a variant declares the same name.
- The `A` in `import { A }` points to the library's declaration, so the importing side is rewritten to the same name (there is no alias syntax).

### How to check (stage 2)

- **Completion:** Integration tests check the set of candidates for each context in the table. For field names, they check one root kind at a time.
- **Rename:** The tests cover a name inside a model, a library name (imported by a model that is not open), a colliding name (rejected), and a built-in name (rejected). For every declaration of every sample, the tests rename it to the original name plus a suffix and check two things. First, after the rewrite, the output of `infracle check`, with the new name changed back to the original and column positions ignored, equals the original output. Second, renaming back restores the original body with no byte different.
- **Disk changes:** Rewrite a file that is not open on disk, send the notification, and check that the diagnostics of the open model change.
- **Neovim:** Add completion and rename to the check script.
- **Existing output:** The output files from before the work do not change by 1 byte.

## Stage 3: analysis results

<!-- constrained-by #implementation-shape -->

This stage shows the `verify` verdicts (`met`, `unmet`, `not decided`) on the lines that have them. It is the part the first stage left to "decide in a later stage".

### Analysis time (measured)

On the 49 sample models, `infracle verify` took under 10 ms each, including process startup. The slowest is `samples/metrics/shop-routed.infra` at 8.3 ms. The total over the 49 models is 193 ms.

On large models, the time goes from seconds to minutes. The test model has 8 zones and R roles with `needs: 2`. Each role has 4 parts with `mtbf` and `mttr`. There is one service, and it `requires` every role.

| R | Parts | `verify` | `avail` | `infracle.verify` |
|---|---|---|---|---|
| 20 | 80 | 4.4 s | 2.4 s | 2.3 s |
| 60 | 240 | 47.7 s | 24.7 s | 24.5 s |
| 150 | 600 | Did not finish after 1 minute, stopped | | |

The `infracle.verify` column was measured on the language server after implementation (from sending the request to receiving the answer, with a 600 s deadline).

This is the breakdown for the model with R = 20.

- The `verify` time splits about evenly between the outage count computation (`avail` takes 2.2 s) and the importance table (`impact` takes 2.3 s). Each computes the BDD probability twice as an exact rational for each supporting basic event. The language server does not compute the importance table, which has no verdict, so its time is about the same as `avail`.
- Availability alone takes 0.04 s (`avail` on a version with parts written with `estimate`).
- Simplifying the ratio, for example `mtbf: 999h`, still gives 2.6 s for `avail`, so the size of the numbers is not the cause.
- In none of these examples did the model hit the `bdd_nodes`, `max_cut`, or `state_cap` limit, and no `not decided` appeared.

**The current limits do not bound the running time.** They count BDD size and search states, not the number of probability computations. So the language server has a time deadline and cancellation, separate from the limits.

### How to call it

- It runs through the command `infracle.verify` of `workspace/executeCommand`. The argument is the URI of one open document, and the server analyzes the model in that document's scope ([Model scope](#model-scope) in the first stage). For a document that is not open, it returns an error. It does not run on every save or keystroke.
- The settings are the same as the CLI `verify` defaults (`--basis estimate`, `--max-cut 3`, and so on). If you pass `{ "basis": "sla" }` as the second argument of the command, the server analyzes on the `sla` basis.
- The analysis runs on another thread. The thread that receives the request copies the open buffers and returns at once, and it keeps answering keystrokes, completion, and other requests. The other thread re-resolves from the copy and then analyzes. Resolution takes about 1 ms, so there is no need to pass an already resolved model.
- If the model in scope has an error (when `check` would exit 1), the server returns an error and does not analyze. The CLI `verify` also does not analyze when there is an error.
- A single library has nothing with a verdict, so the server returns an empty result. For a variant, it analyzes the variant model with the original folded in.

### How it is shown

Verdicts appear as diagnostics on the lines that have them. The diagnostic `source` is `infracle verify`.

| Owner of the verdict | Diagnostic position | Message |
|---|---|---|
| `slo` | The name of the `Service` declaration | Same as the CLI line `slo ...: unmet (...)` |
| Outage count objective | The name of the `Service` declaration | Same as the CLI line `outage objective ...` |
| `survives`, `tolerates`, `meetsRto`, `meetsRpo` | The check statement (`span` of the `Assertion`) | Same as the CLI check line |
| Properties such as `always` | The property statement (`span` of the `Property`) | Same as the CLI property line |
| `resistsCompromise` | The check statement (`span` of the `CompromiseCheck`) | Same as the CLI compromise line, with the chain for `.withPermissions()` |
| `cannot` | The check statement (`span` of the `CannotCheck`) | Same as the CLI `cannot` line, with the chain of an unmet one |
| `can` | The check statement (`span` of the `CanCheck`) | Same as the CLI `can` lines: what it fails on, or what it rests on |

- The warnings that `verify` adds on top of `check` (`PerfectSla` and `DegradedBelowUnderSla` with `--basis sla`) also appear as warnings together with the verdicts. Like the verdicts, they disappear when they go stale.
- Severity is: `unmet` is a warning, and `not decided` is information. `met` is not shown, because marking everything that passes would fill the file with marks. The command's answer returns a count per verdict (`{ "met": 7, "unmet": 2, "notDecided": 1 }`). The client can use it to show that the run finished and how many results there are.
- `publishDiagnostics` replaces all of a file's diagnostics. So the server keeps the diagnostics of the last analysis for each file and sends them together with the `check` diagnostics.
- **Stale verdicts are cleared.** If any file in the model's scope changes (`didChange` or a disk change), the server discards that model's analysis diagnostics and resends only the `check` diagnostics. If the old verdicts stayed after an edit, an `unmet` that the user thinks is fixed would look unfixed.
- If analysis is never called, the diagnostics sent are the same as today. `the_server_publishes_what_check_prints_for_every_sample_model` still passes unchanged.
- The messages are the same strings as the CLI output. At design time, the message code was in the CLI crate (`crates/infracle-cli/src/render.rs`), and the language server could not call it (the CLI depends on the language server crate). So the module that builds the CLI output moves to core, and a function that returns the message for each verdict is added. The CLI and the language server both call it. The language server has neither analysis rules nor messages, and only places the verdicts that core returns at positions. The CLI output does not change by 1 byte.

### Deadline and cancellation

- The core analysis can take a stop token (`Stop`). It holds a deadline time and a flag that other threads can set (`Arc<AtomicBool>`).
- The token is checked once per iteration of each long loop: before building the BDD, per basic event in the outage-count and failover-frequency computation, per state in the property search, per compromise check, and, for the permission checks, before each `cannot`, before each round of its formula and inside each solve (batsat's `stop` callback, polled before each decision; P49). In the model with R = 20, one probability computation takes a dozen or so milliseconds (178 computations for 89 events, 2.2 s in total), so the delay before stopping is about that long.
- When the token is set, that verdict becomes `not decided` (a new reason, `Stopped`). Intermediate values are not shown. Verdicts already produced are returned as they are, so even if the deadline hits, the finished verdicts are visible.
- `infracle.verify` does not check the model a second time: it takes the diagnostics that the document has since it was opened or edited (`Checked::known`). Until 2026-12-31 it did, before it looked at the deadline, which took seconds in a debug build for a `can(...).during(...)` over 1,500 permission sets.
- The deadline is not a strict bound. The token is checked once per iteration, and at every node of a walk over a built diagram (a probability, the importances, the cut sets), after its branches; the importances look at it before they reduce each fraction too. The cycle search after a property search and one compromise check do not stop midway, and neither does building the diagram. The compromise check is checked per check, not per candidate. A `cannot` stops within one round or within 64 decisions of its solve.
- The default deadline is 30 seconds. You can change it with `{ "verifyTimeoutSeconds": n }` in `initializationOptions`.
- The flag is set in three cases. First, `$/cancelRequest` for a running `infracle.verify`. Second, a change to a file in the model's scope (the result would be discarded, so there is no point in continuing). Third, a new `infracle.verify` for the same model (it stops the previous analysis before starting). A cancelled request gets a `RequestCancelled` error, as the LSP rules require, and no diagnostics are sent.
- The CLI passes no token (no deadline and no flag). The CLI output and exit code do not change.

### How to check (stage 3)

- **Verdicts match:** For every sample (49 models) and both bases, the set of analysis diagnostic messages sent after `infracle.verify` equals the set of verdict lines of `infracle verify`. `met` does not appear in diagnostics, so the count in the command's answer is compared with the number of `met` lines in the CLI output.
- **Position:** An integration test checks, for each owner of a verdict, that the diagnostic lands on the right line.
- **Stale verdicts:** After an analysis, rewriting a file in scope clears the analysis diagnostics, and only the `check` diagnostics are sent.
- **Deadline and cancellation:** The test uses the model above. When the deadline hits, an answer comes back, and the slow verdicts become `not decided` (`Stopped`). Sending `$/cancelRequest` returns `RequestCancelled`. A `hover` sent during analysis is answered before the analysis finishes. The numbers and times are in the implementation's [procedures checked](#procedures-checked-stage-3).
- **Neovim:** The check script calls `infracle.verify` and checks that an `unmet` diagnostic appears and disappears after a rewrite.
- **Existing output:** The output of `scripts/snap.sh` does not differ from before the work by 1 byte.

## Dependencies

Implement this after [P12](./roadmap.md#p12-import-of-user-modules). It uses `resolve::load_reading`, which takes a reader as an argument, and library resolution.

## Implementation status

Implemented (stage 1, stage 2, and stage 3).

- **Building the diagnostics:** `check::diagnose(model, diags)` (`crates/infracle-core/src/check.rs`) combines the `load_reading` diagnostics, the `Checked::new` diagnostics, and, when there is no error, the compromise warnings (`Unguarded` and so on). `infracle check` and the language server call it. The `check` output does not change, and the 1040 files of `scripts/snap.sh` do not differ from before the work by 1 byte.
- **Reference index:** `Model.refs: Vec<Ref>`. `Ref { at: Span, to: RefTarget }`, and `RefTarget = Decl(Span) | Type { key, span: Option<Span> }`. The `key` of `Type` is the key of the type table (looked up through `Model.registry`; for a built-in type, `span` is `None`). Whether an `interface` is from a built-in module can be told from the path of the file that holds `span` (`<builtin>/aws.infra`). It is recorded in `Resolver.node`, `Resolver.find_type`, the registration of `import`ed names (`bind_imports`), the type annotation of a `const` (`build_const`), and the declaration name (pointing to itself). `crates/infracle-core/tests/refs.rs` checks on all samples that every identifier in a name-use position has either a `Ref` or a diagnostic (`default` in a route table is not a name, so it is excluded).
- **Scope rules:** In order: a library (has `export interface` and declares and checks nothing, judged from the contents of the open buffer), then the nearest ancestor directory with a `MODEL`, then the single file. A directory model reads the `.infra` files on disk, plus buffers under that directory that are open (and not yet on disk). The reader prefers open buffers and falls back to disk.
- **Variant diagnostics:** When it resolves a variant (the scope of one file that has `extends`), it takes the diagnostics at positions in the original files reached through `extends` that do not appear when that file is resolved alone. It shows them on the variant's `extends` string as `in <path>:<line>:<col>: <message>`. When no open document belongs to the original file's own model, nobody publishes that model, so the original's own errors are shown there too; its own warnings are not (P29, A8). It does not show variant diagnostics in the original file's buffer ([variants.md](./variants.md#stage-b2-implementation)).
- **Where diagnostics go:** On every change, the server re-resolves every model that an open document belongs to, and sends the diagnostics of that model's files. It sends to every open file every time, even when empty. It sends an empty list to a file that had diagnostics and now has none. For an open file, only the model in that file's own scope sends. For example, the diagnostics of an open library are not sent from the resolution of a model that `import`s it. The single-library model sends them.
- **Position:** `LineIndex` in `crates/infracle-lsp/src/position.rs` converts between byte positions and LSP positions in one place. At initialization, it picks `utf-8` if the client lists it, and UTF-16 otherwise. It is tested on a line with Japanese and emoji in both units. `paths.rs` converts between URIs and paths (it folds `.` and `..` as strings and percent-encodes Japanese and spaces).
- **Answers:** Go to definition, find references (follows `includeDeclaration`), hover, and the outline. On the name of an `override const X`, hover shows that declaration, which the model reads, and not the one it replaces. For a `const`, hover folds the type's defaults and the values the `interface` fixes into the fields written, and marks each folded field with its origin as `// from <interface>`. The fields are the ones the model reads: on a declaration that `override X { ... }` changes, those of every override in the chain are applied (`Model.field_overrides`), so a field an override writes replaces its default and is not marked. For a type name, it shows `extends`, defaults, and constraints (inherited ones with their origin), and for an `interface` of a built-in module it also adds the body. Go to definition for a built-in module `interface` returns nothing. Find references does not return positions inside a built-in module's body.
- **Not included:** It does not read `didSave` (the body arrives through `didChange`).

### Stage 2 implementation

- **Type table:** Completion reads the same table the resolver uses for checks. The field names and shapes come from `Root::fields()` (`crates/infracle-core/src/types.rs`), and the kind of the other side of a relation field comes from `Shape::Relation { to, word }`. No table was added for completion. "Required fields" use a new `FieldSpec.required`, set on `label` (all roots), `holds` (`Property`), `between` (`Link`), and `from` and `to` (`Flow`). The resolver that emits `MissingField` also looks up which field is missing from this mark. Relation fields (`between`, `from`, `to`) are checked when relations are read (`resolve/relations.rs`). The others (`label`, `holds`) are checked when declarations are built (`resolve/declarations.rs`). `FieldSpec::missing` builds the message from the field's shape. A field for which the type requires a kind such as `Duration` (a `Kind` in `TypeEntry.constraints`) also counts as required. A field for which the type has a default does not count as required.
- **Completion context:** `crates/infracle-lsp/src/complete.rs`. If the cursor line is inside a string, it is the path context (only right after `from "`). If it is inside a comment, the result is empty. Otherwise, it reads tokens (`infracle_syntax::lex`) backward from the cursor and, for each bracket nesting, collects the sequence of marks since the nearest separator (`,`, or a `field name:` at the start of a line). It stops reading at the start of a statement (`const`, `interface`, `import`, `export`, `module`, or `override` at the start of a line). A body is that of `const X: T = {`, `override const X: T = {`, or `override X {`, whose type is the one the model gives `X`. A half-typed identifier is not part of the context. If the sequence matches one of the 5 shapes, it offers candidates. Otherwise the result is empty.
- **Source of candidates:** `Workspace.good` holds, per scope, "the last model that had no syntax error and resolved". A resolution with errors does not replace it (for a scope that has never resolved without a syntax error, the latest resolution is used). Type annotations come from `Registry.scope`. Field names come from the root of the type found with `Registry.lookup`. Relation values come from `Model::declarations()` (declaration names and kinds). The names in `import { }` and the paths in `from "./` come from the module bodies (`MODULES` for built-ins, a buffer or a disk file for libraries) and from directories, not from the model. They need the names of modules not yet imported.
- **Disk changes:** At initialization, if the client lists `workspace.didChangeWatchedFiles.dynamicRegistration`, the server registers `**/*.infra` and `**/MODEL` with `client/registerCapability` (the ID is the string `infracle-watch`) after `initialized`. On a notification, it re-resolves every model that an open document belongs to. The reader always rereads the buffer or the disk, so there is no disk copy to discard. Adding or removing a `MODEL` takes effect as is, because the scope is decided again at every resolution.
- **Rename:** `crates/infracle-lsp/src/rename.rs`. A name's identity is the file path and byte position of the declaration's name (for a built-in kind, the type key), because file numbers differ between models. When the declaration is in a library file, the server resolves every scope under the workspace folder (excluding directories that start with `.`, `target`, and `node_modules`) and collects references. For a declaration in any other file, it looks at the document's scope, the scope of the file with the declaration, and the scopes of variants (files with `extends`) under the folder. The same function answers find references (`textDocument/references`), so references to a library name also return positions in models that are not open.
- **Rename checks:** The new name must be a single identifier token. Words such as `const` and `from` can be written as declaration names, so there are no reserved words. If the rewritten body adds syntax errors, the next check rejects it. The server re-resolves every scope that has a reference, using the body with the change written in, and if the count of any diagnostic code rises, it returns an error instead of the edit. The diagnostics it compares against, for the current body, are also re-resolved by the same function. The check goes by the change in diagnostic counts, so a declaration whose name has meaning cannot be renamed. Renaming the network named `Internet`, which a `resistsCompromise` without `.from` looks for, adds `NoAttackerOrigin`, so it is rejected (7 of the 14 `Internet` declarations in the samples, the ones `resistsCompromise` relies on). Counts miss a rename that removes a diagnostic or moves one, so two rules come before them (audit X3). The new name must not be written yet where the renamed name's namespace reaches: not declared, not used, and not left undeclared. That covers the model's own files and the library files the rename edits. A built-in module's names, and a library's names, count only through an `import` the model writes. Otherwise a dangling use would be captured, or a second declaration would trade its `DuplicateDeclaration` for one on the renamed name. And no scope may have a syntax error, and the error names the file, because a use in text that does not parse is in no reference and would keep the old name.
- **Position units:** A reference's position is counted, in the chosen unit, from the body of the buffer or disk file of the model where the reference was found. A completion position is counted from the open document's body with the same `LineIndex`.

### Resolution time

The largest sample model is `samples/terraform-pubsub-secure` (2 files, 15115 bytes). In a release build, `scripts/lsp-resolve-time.py samples/terraform-pubsub-secure 100` sends 100 full-text `didChange` messages to the open file and measures the time until the answer to the request sent right after each one. The server processes them in order, so resolution and the diagnostics send are done by then. The result was a minimum of 0.54 ms, a median of 0.57 ms, and a maximum of 0.75 ms (2026-12-07, an Apple laptop). This includes the pipe round trip, so it is an upper bound on resolution alone. The other results are these: `samples/terraform-cloudflare-secure` (2 files, 12259 bytes) has a median of 0.72 ms, `samples/terraform-gcp-secure` (2 files, 9128 bytes) 0.46 ms (same day), `samples/library` (4 files) 0.84 ms, and `samples/network` (3 files forming 3 models, 14040 bytes) 0.60 ms. Re-resolving on every keystroke is fast enough.

### Procedures checked

- **Diagnostics match:** `the_server_publishes_what_check_prints_for_every_sample_model` in `crates/infracle-cli/tests/lsp.rs` compares the diagnostics the server sent (file, line, column, severity, code, message) with the output of `infracle check`, for the same targets as `scripts/snap.sh` (49 models).
- **Integration tests:** The other tests in the same file start `infracle lsp` and check: the position-unit choice in `initialize`, `didOpen`, `didChange`, `didClose`, `definition` (from a model to the library in `samples/library/lib`), `references`, `hover`, `documentSymbol`, positions after Japanese (UTF-16 and UTF-8), the resend of an open model's diagnostics when an open library is edited, and the presence or absence of a `MODEL`.
- **Neovim:** It starts `nvim` 0.12 headless. At the repository root, run the following after `cargo build --release`.

  ```text
  nvim --headless -u NONE -l scripts/nvim-lsp-check.lua
  ```

  The script connects to `target/release/infracle lsp` with `vim.lsp.start` (another binary can be set in the environment variable `INFRACLE`). It checks that the diagnostic for an unsaved error appears in `vim.diagnostic` and disappears when fixed, and that the definition of `WebVm` in `samples/library/shop.infra` returns `samples/library/lib/web.infra`. If everything passes, the exit code is 0. Neovim lists `utf-8`, so this run uses `utf-8` positions.

### Procedures checked (stage 2)

- **Completion:** `crates/infracle-cli/tests/lsp_edit.rs`. It checks: type annotations; field names (for each of the 10 root kinds, the set derived from the table, with required fields first); that a written field drops out of the candidates; that the bodies of `override X {` and `override const X: T = {` complete as a new declaration of the type does, fields and relation values; that defaults appear in the detail; values of relation fields (`in`, `fulfils`, `fulfils: [A, `, `primary(`, `requires: [soft(`, `attaches`, `guardedBy`, `senders`, `from` of `Flow`, and `in` and `fulfils` where a type constraint narrows the other side's type); names in `import { }` (built-ins and libraries, excluding those already imported); paths in `from "./` (only libraries and directories); that positions with no context (after a value, in a comment, in a string) give an empty list; and that candidates come from the last resolved model even when the body has a syntax error.
- **Rename:** A name inside a model (the same edit from the declaration and from a use position), rewriting an `import` name, a library name that a model that is not open `import`s (find references and rename), rejection of colliding names (`DuplicateDeclaration`, `NameOverlap`), rejection of a name that is not an identifier, and rejection of built-in kinds and built-in module names.
- **Sweep over all samples:** `renaming_every_declaration_of_every_sample_keeps_the_model_and_is_undone_by_renaming_back` in the same file copies `samples` and renames every declaration of every sample (`const`, `interface`, `export interface`; 1088 in all) to its name plus the suffix `Renamed`. It checks that after the rewrite, the `infracle check` output of every model that reads the file equals the original output once the new name is changed back and columns are ignored. It also checks that renaming back restores the rewritten file with no byte different. Renaming a library name (116 of them) also rewrites files that are not open. It checks that the 7 `Internet` declarations (above) are rejected.
- **Variants:** `crates/infracle-cli/tests/lsp_variants.rs`. The same edit from the original declaration, from `override const`, and from `delete`. Edits to the original and to variants (open and not open). The arguments of a `delete`d check. Rejection of a collision in a variant. A name that exists only in a variant, and a variant of that variant. Find references. Editing the original resends the diagnostics of an open variant. A sweep that renames and restores `samples/variants/` and all 83 names in its originals. The Neovim check script gained 5 items: the `extends` diagnostic, go to definition from `override const`, rename from the original, and rename from `delete` to the same name (20 items, exit code 0). The check script now returns exit code 1 if any item fails (before, `qa!` ended it first and the code was always 0).
- **Disk changes:** Rewriting a file that is not open on disk and sending the notification changes the diagnostics of an open model. Adding or removing a `MODEL` changes the scope. The content of the registration request (2 patterns), and that no request goes to a client that does not list dynamic registration.
- **Neovim:** `scripts/nvim-lsp-check.lua` gained completion (types, fields, values of relation fields, and empty after a value) and rename (refusing `prepareRename` on a built-in, the body after applying the edit, and refusing a colliding name).

  ```text
  ok   completion after `const C: ` offers the types
  ok   completion in a body offers the fields not yet written
  ok   completion after `in: ` offers the domains only
  ok   completion after a value offers nothing
  ok   prepareRename on the built-in kind `Zone` is refused
  ok   prepareRename on `A` answers
  ok   rename of `A` answers with edits
  ok   the declaration and its use were renamed in the buffer
  ok   renaming onto an existing name is refused
  ```

- **Existing output:** The 1040 files of `scripts/snap.sh` do not differ from before the work by 1 byte.

### Stage 3 implementation

<!-- derived-from ./sat-performance.md#decision-6-the-language-server-runs-the-cannot-checks -->

- **Where the messages live:** The module that builds the CLI output (`render.rs`) moved from `crates/infracle-cli/src` to `crates/infracle-core/src` with no change to its contents. `render::verdicts` returns the verdicts that `verify` prints (`slo`, the outage count objective, checks, properties, `resistsCompromise`) together with the position they belong to (`span`), the `met`/`unmet`/`not decided` kind, and the line `verify` prints. Diagrams, cut sets, and the importance table have no verdict, so they are not computed. A service with neither `slo` nor an outage count objective does not even get its availability computed. The 1312 files of `scripts/snap.sh` do not differ from before the work by 1 byte.
- **Stop token:** `infracle_core::stop::Stop` (a deadline time and an `Arc<AtomicBool>`). `Analysis`, `Temporal`, and `Attack` take it with `stopping(stop)`. When the token is set, availability and the like become `NotDecided::Stopped`, properties become `PropertyVerdict::Stopped`, and compromise checks become `not decided (Stopped: ...)`. The CLI passes no token.
- **`cannot` (P49):** `render::verdicts` takes the `Stop` and, after the compromise checks, asks `permissions::analyse` for every `cannot`, as `infracle verify` prints them; each verdict sits on its check statement with the CLI's line, and an unmet one with its chain. `analyse` checks the token before each check and before each round of its formula, and batsat's `stop` callback checks it during each solve (on the first poll and every 64th, sticky once it stops); a stopped check is `not decided (Stopped: ...)`. Until P49 the server left every `cannot` out ([sat-performance.md](./sat-performance.md#decision-6-the-language-server-runs-the-cannot-checks)).
- **A pattern as the subject (P52a):** such a check has one formula per subject, so it can use up the deadline by itself. `analyse` therefore decides every check with one subject first, whatever their order in the file. A check with a pattern is `not decided` when the token stops any of its subjects or the chain, even if another subject was already found to reach the target: the list would not be whole ([permission-questions.md](./permission-questions.md#implemented-p52a)).
- **How it runs:** `crates/infracle-lsp/src/verify.rs` and `Jobs` in `server.rs`. On a request, the server hands the latest resolution (`Arc<Resolved>`) of the open document's scope to a thread and returns. It receives the thread's result through `crossbeam-channel` and `select!`s on it in the same loop that reads requests. Only one analysis runs per scope.
- **Stale verdicts:** Verdicts are kept per scope together with the resolution they read. On every re-resolution, the server compares the set of files in scope (path and body). If they differ, it discards the verdicts. It also sets the flag on a running analysis, using the same comparison.
- **Variants:** Verdicts and warnings from the original file are shown on the variant's `extends` string as `in <path>:<line>:<col>: <line>`. This is the same form as variant diagnostics.
- **Differences from the design:** The document must be open. The diagnostics do not say which basis they were computed on (the caller of the command passes the basis).

### Procedures checked (stage 3)

- **Verdicts match:** `the_verdicts_are_what_verify_prints_for_every_sample_model_and_basis` in `crates/infracle-cli/tests/lsp_verify.rs` checks, for 49 models and both bases, that the counts in the command's answer (`met`, `unmet`, `notDecided`) equal the number of verdict lines of `infracle verify`. It checks that every diagnostic emitted appears in the `verify` output as is, that the severity fits the verdict, and that no `met` is emitted. It also checks that the set of warnings `verify` adds to `check` equals the set the language server emits (the test fails if the warnings are turned off, which was verified).
- **Position and stale verdicts:** In `samples/checkout/checkout.infra`, it checks that `slo` lands on the name of `const Checkout: Service`, that checks land on the check statement, that a `met` check gets nothing, and that adding one comment line clears the verdicts. An `unmet` property (`samples/failover/failover-always.infra`), `resistsCompromise` (`samples/compromise/shop.infra`; a `met` one gets nothing), and an outage count objective (`Storefront` in `samples/checkout/checkout-outage.infra`) each land on their own line. A check in the original file appears on the variant's `extends` line with `in <path>:51:1: ` added.
- **A model with errors, and a document that is not open:** Both return an error.
- **Deadline:** The test builds the model above with R = 40 and adds `maxOutages`. The deadline starts at 0.05 seconds and doubles until `slo` appears as `unmet`; the outage count objective is then `not decided (Stopped: ...)`, since the deadline hit after availability had finished and before the outage count had. A fixed deadline failed when other work slowed the machine. The outage count takes over ten times as long as the availability here, so some doubling falls between them. This test does not see a check of the token that is missing in one of the loops; the unit tests of `bdd.rs` count the checks and do. Measured on this model in a debug build, a deadline of 1 second was answered 3.9 seconds late before the importances checked the token at each fraction, and 0.03 seconds late after.
- **Stop-token path:** `crates/infracle-core/tests/stop.rs` checks that passing a token with the flag set makes availability `NotDecided::Stopped`, every property `PropertyVerdict::Stopped`, and every compromise check `not decided (Stopped: ...)`.
- **`cannot` (P49):** the sample comparison counts the `cannot` lines too. `each_cannot_sits_on_its_check_with_the_line_and_chain_verify_prints` checks the two permission samples and `prototype/permissions/audit/core/c1.infra`: the counts are the CLI's (2/2, 4/2 and 5/3 met/unmet), and each unmet check shows the CLI's line and chain on its own statement. `a_cannot_past_its_deadline_is_not_decided_and_the_answer_comes_back` gives a chain of 400 sets a 0.1 s deadline: five `notDecided` checks, answered in time; without the check before each round it fails (4.95 s, verified). `tests/stop.rs` checks that a raised token leaves every `cannot` and every set block not decided; unit tests stop a pigeonhole solve at its deadline and a formula before its first round. `prototype/permissions/perf/lsp_probe.py` on the release binary: the three files give the CLI's counts, and `chain` 400 with a 0.1 s deadline answers in 0.110 s with 5 `notDecided` (2 met and 3 unmet in 2.75 s without one, as the CLI).
- **Cancellation:** It checks that a `hover` sent during analysis gets an answer, and that `$/cancelRequest`, a document change, and a new run on the same model each return `RequestCancelled` (-32800). Removing the step where a new run stops the previous one makes that test fail, which was verified. Removing the step that sets the cancellation flag also makes it fail, and removing the comparison that discards stale verdicts makes the position test fail, both verified.
- **Neovim:** `scripts/nvim-lsp-check.lua` gained 3 items: the counts in the answer of `infracle.verify`, an `unmet` `slo` appearing as a warning on the `Service` line, and its disappearing after a rewrite (23 items, exit code 0).
