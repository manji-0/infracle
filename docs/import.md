# User module import

<!-- constrained-by ./presets.md#import-and-built-in-modules -->
<!-- constrained-by ./ts-syntax.md#import -->

This document defines how a file can read the `interface` declarations of another user-written file with `import`. Today `import` reads only built-in modules (`aws`, `gcp`, `cloudflare`). To reuse a user `interface` in several models, you must copy the same definition into each model.

## Scope

- Only `export interface` can be read. Reading a `const` (a component or role) from another file is not part of this stage. Reading `samples/checkout/` and similar directories gave `DuplicateDeclaration`, because the variant models were read as one model. That is fixed in stage A of [P14](./roadmap.md#p14-model-boundaries-and-sharing-between-variants). Sharing between variants is stage B of P14.
- `import` keeps its current reach: the whole model. If any one file of the model imports a name, every file of the model can refer to it. Scoping per file would change the answers of existing models, so it is a separate issue.

Both are defaults that can be reversed later.

## Syntax

```text
// lib/app.infra
import { Ec2Instance } from "aws"

export interface AppVm extends Ec2Instance {
  mtbf = 720h
  mttr = 45m
}
```

```text
// shop.infra
import { AppVm } from "./lib/app.infra"

const App1: AppVm = { label: "app (1a)", in: Az1, fulfils: AppTier }
```

- A `from` string that starts with `./` or `../` names a user file. The path is relative to the directory of the file that writes the `import`, and includes the `.infra` extension. Any other string is a built-in module name, as before.
- An absolute path (a string starting with `/`) is not allowed (`UnknownModule`).
- Paths are joined as strings, and `.` and `..` are folded. A `..` after a symlink goes back to the directory that holds the link, not to the link target (same as shell `cd`). The path shown in a diagnostic is built from the path the user passed, by the same rule. So the output does not depend on the machine that runs it.
- Reading a file follows symlinks. The real path, with all links followed, decides which file it is.
  - If another path through a link reaches the same file, it is the same library. The file is read once, and the model names it by the path that reached it first.
  - If `import` and `extends` lead back to the same file through a link, it is a cycle (`ImportCycle`). The reader does not keep following a loop of links.

## Libraries and model members

A file with at least one `export interface` and nothing but `module`, `import`, and `export interface` is a **library**. The file's content alone decides this, not where it is imported from. Deleting an `import` line never changes the model's members. The language server can also decide from the one open file whether it is a library.

- A library holds only `module`, `import`, and `export interface`, as a built-in module does, except that built-in modules cannot hold `import`.
- A file that also holds a `const`, an `interface` without `export`, a check call, an `override`, a `delete`, or an `extends` is a member, whatever it exports. Its `export interface` is then one of the model's own interfaces. Importing it is `UnknownModule` (not a library). Until P29 (A7) such a file was a library: a member with one `export interface` lost its declarations and checks without a word when nothing imported it, and an imported one gave `UnknownKind` at each `const`.
- When you pass a directory, the `.infra` files below it that are not libraries are the model's members. Libraries are not members. They are read only when imported. The loader (`load.rs`) walks down into subdirectories, so `lib/` can sit under the model directory.
- A library that nobody imports gets only syntax-error reports.
- A file without `export` (the current `types.infra` style; see [presets.md](./presets.md#import-and-built-in-modules)) stays a member and can be referenced without `import`. Importing such a file gives `UnknownModule` (not a library).

## Library names

- `import { A } from "./x.infra"` takes only names that `x.infra` declares with `export interface`. A missing name is `UnknownReference`, as for built-in modules.
- An `import` inside a library works only inside that library. A library can use an `Ec2Instance` it imported from `aws` in `extends` and in field types. The name does not enter the importing model (no re-export).
- A type's identity is the pair of the library's normalized path and the name. Importing the same library by two paths reads it once and gives the same type. Two files of a model importing the same name from the same library do not cause `NameOverlap`.
- Importing the same name from different libraries (or a built-in module) into one model is `NameOverlap`. No alias syntax is added (same as the T3 decision in [presets.md](./presets.md)).
- An `import` whose chain leads back to itself is `ImportCycle` (error). The position is the `import` string that closes the cycle.
- A missing file, an unreadable file, and a file that is not a library are all `UnknownModule`, at the module string. The message tells the reasons apart.

## Passing a library directly

When you pass a library file to a command, it resolves that library and prints diagnostics. It also reads what the library imports. A library has no members, so the analysis sees the same thing as a model with no services. The language server uses the same resolution when it opens a library.

## Implementation shape

- `resolve::load` stays pure. It takes a reader that returns the body for a path. The CLI passes the file system, tests pass a table, and the language server passes the open buffers.
- The library check runs in core, after parsing. The directory loader (`crates/infracle-cli/src/load.rs`) still just passes all files.
- Other places that read a directory (the test loader in `analysis.rs`, `crates/infracle-cli/tests/common/mod.rs`) go through the same entry point. If they did not, they would join libraries as members.
- Loading a built-in module (`resolve/modules.rs`) and loading a library are one routine. They differ only in where the body comes from.

## How to check

- **Existing output:** the 936 output files recorded before the work (`scripts/snap.sh`) do not change by one byte. The number of files grows only by the new samples.
- **Equivalence:** a model that imports from a library and a model that writes the same `interface` directly give the same output for `check`, `avail`, `cuts`, `impact`, and `verify`, except for paths, lines, and columns. This is the same shape as the P6 expansion equivalence.
- **Error examples:** a missing file, an absolute path, a file that is not a library, a name that is not exported, a cycle, the same name from different libraries, and a `const` inside a library. Each gives its defined diagnostic and does not crash. Importing the same library by two paths gives no diagnostic, and this is checked too.
- **Prototype:** the prototype (`prototype/infracle_proto.py`) does not read models with `interface`. So the new samples stay out of the numeric comparison with the prototype, and the equivalence test covers them.
- **Sample:** `samples/library/` is one model directory (holds `MODEL`), with the library under `lib/`.

## Implementation status

Implemented (P12).

- `resolve::load_reading(sources, modules, read)` is the entry point. `load` and `load_with` are calls with a reader that reads nothing. The CLI passes the file-system reader in `model` of `load.rs`, and the test loader in `analysis.rs` goes through the same entry point.
- Built-in modules and libraries load in one routine in `resolve/modules.rs` (`load_unit`). They differ in where the body comes from (an embedded string, or a passed file or the reader), and only libraries can hold `import`.
- A library type's key is `<normalized path>#<name>`. A built-in type's key is `<module>.<name>`. Messages show a library type by name only. Name resolution inside a library sees only that library's `import` and the built-in types. It cannot see model names.
- A library that is among the passed files uses that body without calling the reader. When there are no members (only libraries were passed), all libraries are resolved.
- Classification depends on content only, so writing `export interface` in a model file turns that file into a library. The earlier `InvalidClause` (`export` is for built-in modules) no longer appears.
- Tests: `crates/infracle-core/tests/library.rs` (error examples and the diamond), `crates/infracle-cli/tests/library.rs` (equivalence and passing a library directly), `samples/library/`.
