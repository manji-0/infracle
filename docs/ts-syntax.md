# Typed notation modeled on TypeScript

<!-- derived-from ./grammar.md -->
<!-- constrained-by ./network.md#additions-to-the-language -->

This design lets users write parts with types. The notation resembles TypeScript, and types are distinguished by name (nominal typing). The example below rewrites `samples/metrics/shop.infra`.

## Idea

Three TypeScript tools map directly onto three roles.

| TypeScript | Meaning in infracle | Current notation |
|---|---|---|
| `interface X extends Y { ... }` | The type of a part. Carries defaults and constraints | `profile X ... of component` (defaults only) |
| `const A: X = { ... }` | A declaration. Inherits the values and constraints of type `X` | `component A ... from X` |
| Function call `f(a, b)` | A check | `survives(Checkout, LoseAz1)` (unchanged) |

The checker enforces a type's constraints at write time. For example, it catches these mistakes:

- Placing a part whose type says `in: Zone` in a region.
- Attaching an `of role` preset to a component (today's `WrongKind`).
- Omitting a clause the type requires (such as `mtbf`).

The domain hierarchy (`level region`) also becomes a type. Writing `const Az1: Zone = { ... }` removes the need for `level zone`.

## Rewritten example

```ts
module shop.metrics
import { Ec2Instance, NatGateway, S3Standard, Route53HostedZone, ElbMultiAz, RdsMultiAz } from "aws"

// ---- types --------------------------------------------------------------------
interface Rdbms extends Component {
  type: "rdbms"
  in: Zone                    // can only be placed in a zone
  mtbf: Duration              // required
  mttr: Duration
}

// ---- fault domains -------------------------------------------------------------
const Tokyo: Region = { label: "ap-northeast-1",  mtbf: 43800h, mttr: 2h }
const Az1:   Zone   = { label: "ap-northeast-1a", mtbf: 8760h,  mttr: 4h, in: Tokyo }
const Az2:   Zone   = { label: "ap-northeast-1c", mtbf: 8760h,  mttr: 4h, in: Tokyo }
const Osaka: Region = { label: "ap-northeast-3",  mtbf: 43800h, mttr: 2h }

// ---- components ----------------------------------------------------------------
const Dns: Route53HostedZone = { label: "Route 53", scope: "global", mtbf: 8000h, mttr: 10m,
  fulfils: Resolve }
const Lb: Component = { label: "ALB", type: "lb", mtbf: 8000h, mttr: 20m, in: Tokyo,
  fulfils: Ingress }
const App1: Ec2Instance = { label: "app (1a)", mtbf: 720h, mttr: 45m, maxRepair: 2h,
  in: Az1, fulfils: AppTier, requires: [EgressA] }
const App2: Ec2Instance = { label: "app (1c)", mtbf: 720h, mttr: 45m, maxRepair: 2h,
  in: Az2, fulfils: AppTier, requires: [EgressB] }
const NatA: NatGateway = { label: "NAT gateway (1a)", mtbf: 4000h, mttr: 30m,
  in: Az1, fulfils: EgressA }
const NatB: NatGateway = { label: "NAT gateway (1c)", mtbf: 4000h, mttr: 30m,
  in: Az2, fulfils: EgressB }
const Db1: Rdbms = { label: "RDS primary (1a)", mtbf: 2000h, mttr: 1h,
  in: Az1, fulfils: primary(Database) }
const Db2: Rdbms = { label: "RDS standby (1c)", mtbf: 2000h, mttr: 1h,
  in: Az2, fulfils: Database }
const Snap: S3Standard = { label: "スナップショット (大阪)", backupInterval: 1h, maxRestore: 30m,
  in: Osaka, backsUp: Database }
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external",
  mtbf: 4000h, mttr: 30m, fulfils: Payment }

// ---- roles ---------------------------------------------------------------------
const Resolve:  Role       = { label: "名前解決", needs: 1 }
const Ingress:  ElbMultiAz = { label: "L7 負荷分散", needs: 1 }
const AppTier:  Role       = { label: "注文 API", needs: 1, requires: [Database] }
const EgressA:  Role       = { label: "外向き通信 (1a)", needs: 1 }
const EgressB:  Role       = { label: "外向き通信 (1c)", needs: 1 }
const Database: RdsMultiAz = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s,
  fencing: true, replication: "sync" }
const Payment:  Role       = { label: "決済", needs: 1 }

// ---- service and its objectives ------------------------------------------------
const Checkout: Service = { label: "注文確定", slo: 99.9, window: 30d, maxOutages: 20,
  rto: 15m, rpo: 5m,
  requires: [Resolve, Ingress, AppTier, Database, Payment] }

// ---- scenarios and assertions --------------------------------------------------
const LoseAz1:       Scenario = { label: "1a 全断", fails: [Az1] }
const LoseTokyoData: Scenario = { label: "東京リージョンのデータ喪失", destroys: [Tokyo] }

survives(Checkout, LoseAz1)
tolerates(Checkout, 1).over("zone")
meetsRto(Checkout, LoseAz1)
meetsRpo(Checkout, LoseAz1)
meetsRto(Checkout, LoseTokyoData)
meetsRpo(Checkout, LoseTokyoData)

const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ",
  holds: singleActive(Database) }
const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }
```

The preset side looks like this. The constraints on `type` and `in` are added in stage 2 of the migration.

```ts
export interface Ec2Instance extends Component {
  label = "EC2 単一インスタンス"   // a note; declarations do not inherit it
  sla = 99.5                       // a default; a declaration can override it
  type: "vm"                       // a constraint; another value in a declaration is a type error
  in: Zone
  source = "https://aws.amazon.com/compute/sla/"
  asOf = "2026-12-03"
}
export interface RdsMultiAz extends Role {
  sla = 99.95
  mode: "failover"                 // forbids any use other than failover
}
```

## Comparison

| Aspect | Current notation | TS-like |
|---|---|---|
| Size (shop.infra, excluding comments and blank lines) | 45 lines, 2194 characters | 49 lines, 2783 characters (excluding the `Rdbms` type definition). Lines grow about 10%, characters about 30%. The growth is `{ }`, `:`, `,`, and quotes |
| Reader | Must learn a custom word order | Anyone who knows TS can read the structure |
| Editor support | Must build our own | Must build our own (it is not real TS) |
| Where the type goes | One `from` clause | The `: X` annotation, in the same position on every declaration |
| How checks are written | Unchanged | Unchanged (already function-call form) |

## Decisions

1. **Do not make it real TypeScript.** TS types are structural subtypes. Types with the same shape are the same type. `Zone` and `Region` have the same fields, so a region could be passed where `in: Zone` is written. `Ec2Instance` and `RdsSingleAz` also have the same shape, so mix-ups go unchecked. These mix-ups are exactly the errors infracle wants types to stop. So infracle is its own language that only looks like TS, and types are distinguished by name. The cost is that `tsc` and editor completion do not work, so editor support must be built separately.
2. **Write defaults as `x = v` and constraints as `x: T`.** In TS, `sla: 99.5` reads as a constraint: "nothing but 99.5". Following TS class initializers, an overridable default is written with `=`.
3. **Write relations on the part, as today.** For example, `fulfils: AppTier`. Writing `members: [App1, App2]` on the role would split placement and use across two places.
4. **Write field names and check names in camelCase.** Examples: `maxRepair`, `backsUp`, `meetsRto`, `singleActive`. This matches the TS look.

## Rules

### Built-in types

| Type | Base declaration | Fields |
|---|---|---|
| `Domain` | `domain` | `label`, `description`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `in` |
| `Region`, `Zone` | `domain ... level region`, `level zone` | Same as `Domain`. Built in as `interface Zone extends Domain { level: "zone" }` |
| `Component` | `component` | `label`, `description`, `type`, `scope`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `backupInterval`, `maxRestore`, `retention`, `monthlyCost`, `in`, `fulfils`, `requires`, `backsUp`, `attaches` |
| `Role` | `role` | `label`, `description`, `sla`, `needs`, `mode`, `switchover`, `fencing`, `replication`, `maxLag`, `requires` |
| `Service` | `service` | `label`, `description`, `slo`, `window`, `rto`, `rpo`, `maxOutages`, `downtimeCost`, `requires` |
| `Scenario` | `scenario` | `label`, `description`, `maxDetection`, `fails`, `destroys`, `corrupts` |
| `Property` | `property` | `label`, `holds` |
| `Network` | none (network addition) | `label`, `description`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `monthlyCost`, `in`, `partOf`, `routes` |
| `Link` | none (network addition) | `label`, `description`, `type`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `monthlyCost`, `in`, `between` |
| `Flow` | none (network addition) | `label`, `description`, `from`, `to` |

- The type alone decides the domain hierarchy. A declaration cannot write `level`. For a level other than `zone` and `region`, create a type, as in `interface Rack extends Domain { level: "rack" }`. A domain declared as `Domain` has no level.
- `label` is required. It replaces the `"Label"` of today's declarations.

### `interface`

```ts
interface Rdbms extends Component {
  type: "rdbms"       // constraint: the value equals this; omitted in a declaration, it takes this value
  in: Zone            // constraint: the target type is Zone or a type that extends Zone
  scope: "global" | "external"  // constraint: equals one of these
  mtbf: Duration      // constraint: required; the type is Duration, number, string, or boolean
  sla = 99.5          // default: a declaration can override it
}
```

- `extends` takes exactly one base: a built-in type or another `interface`. A cycle is an error.
- A child type can override a parent's defaults. It cannot loosen a parent's constraint. A default or constraint that contradicts a parent's constraint is an error.
- One field cannot have both a default and a constraint.
- A field the base type lacks is an error (today's `UnknownClause`).
- Today's profile label, `source`, and `as_of` become the `interface` annotations `label = "..."`, `source = "..."`, and `asOf = "..."`. `infracle presets` prints them. Declarations do not inherit them.
- An unused `interface` gives a warning (today's unused-profile warning).

### Declaration

```ts
const App1: Ec2Instance = { label: "app (1a)", mtbf: 720h, in: Az1, fulfils: AppTier }
```

- The type annotation is required. The value is the type's defaults and literal constraints overlaid with the declaration's own values. The declaration's value wins, as today.
- Separate fields with `,`. A trailing `,` is allowed. Newlines have no meaning.
- A value is a string `"..."`, a number, a duration such as `720h`, `true` or `false`, a name, or a list `[A, B]`. Only `routes` also takes an object literal `{ destination: hop, ... }`. Keys are names or `default`, and values are a name or a list of names. Nesting is not allowed, and the literal in any other field is `InvalidClause`. Today's `on`/`off` become `true`/`false`. The words for `level`, `scope`, `type`, `mode`, and `replication` become strings.
- Relation fields (`in`, `fulfils`, `requires`, `backsUp`, `attaches`, `partOf`, `between`, `from`, `to`, `fails`, `destroys`, `corrupts`) take one name or a list. Today's `primary` and `soft` are written `fulfils: primary(Database)` and `requires: [Database, soft(Session)]`. A dependency with a grace is `soft(Compaction, 1h)` ([delayed.md](./delayed.md)).
- Names resolve regardless of declaration order. Role member order is the component declaration order, as today.

### Checks and properties

```ts
survives(Checkout, LoseAz1)
tolerates(Checkout, 1).over("zone")
meetsRto(Checkout, LoseAz1)
const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ", holds: singleActive(Database) }
```

- Checks stay function calls, with camelCase names. The level in `.over(...)` is a string.
- The expression form `always(up(A) or up(B))` does not change.

### import

- `import { Ec2Instance, RdsMultiAz } from "aws"` imports types from a built-in module by name. The `aws.X` form is gone.
- A string starting with `./` or `../`, as in `from "./lib/x.infra"`, names a user library (a file with `export interface`). The design is in [import.md](./import.md).
- An imported name that overlaps another declaration or type is an error.
- The `module` declaration stays as it is.

### Diagnostics for the old form

The language is not public yet, so the old form gets no transition period. A line that starts with an old declaration word (`domain`, `component`, `role`, `service`, `scenario`, `profile`, `property`) and a `from` clause each yield one error that shows the new form. Old check names (such as `meets_rto`) and snake_case field names also yield an error that shows the new name. The diagnostics for relation predicates and quoted durations, added in the previous migration, are removed.

## Migration

- The script `scripts/migrate-ts.py` does the conversion. It covers the samples, the built-in presets, the models embedded in Rust tests, the prototype inputs, and the code examples in documents.
- The migration runs in two stages.
  1. **Change the notation only.** Move every current profile value to a default (`=`). The meaning does not change, so the output matches the pre-conversion output.
  2. **Add constraints to the presets.** For example, `in: Zone` on `Ec2Instance` and `mode: "failover"` on `RdsMultiAz`. Confirm that no sample violates an added constraint. For a sample that does, decide whether the model or the constraint is wrong, and record the decision in the document.
- Also update the parsers of the Python prototypes (`infracle_proto.py`, `temporal_proto.py`, `rto_proto.py`) to the new form, because the outputs for checking come from the prototypes.

## Verification

- Before and after stage 1, the outputs and exit codes of `check`, `avail`, `cuts`, `impact`, and `verify` match for every sample, on both bases. Only these may differ: line and column numbers, the spelling of check and field names (`meets_rto` and `meetsRto`, `.over(zone)` and `.over("zone")`, and so on), and the wording of diagnostics that quote syntax. A mapping table in the comparison script absorbs the spelling differences, and the table is kept.
- The output files for checking do not change when regenerated after the prototype fix.
- Each new diagnostic (constraint violation, wrong referenced type, missing required field, field not in the base type, `extends` cycle, name overlap, old form) yields exactly one diagnostic.
- The random model generators (`cross_check.rs`, `outage.rs`, `rpo.rs`) are changed to generate the new form, and the coverage floor and test counts do not change.
- No line starting with an old declaration word remains anywhere in the repository. Only the tests that check the old-form diagnostics and history documents such as `docs/grammar.md` may keep them.

## Implementation decisions

Stage 1 of the implementation settled points this document left open, and corrected points that proved wrong in implementation.

<!-- derived-from #rules -->

### Rule additions

- **An `interface` and a `const` with the same name are `DuplicateDeclaration`.** `NameOverlap` applies when a name matches a built-in type name (`Zone`, `Component`, and so on), or when an `import`ed name overlaps another type, declaration, or `import`. Each name overlap is one diagnostic.
- **A relation field in an `interface` body can hold only a constraint.** A default such as `in = A` is `InvalidClause`. Relations are the configuration of each declaration. Making one a type default would hide its use on the type side.
- **An error in a value inherited from a type appears at the position of the `const` type annotation.** The message gets `(inherited from `X`)`. An error in a value the declaration wrote appears at that value's position. This matches the current rule for `from` fields.
- **A value that violates a constraint is discarded as if unread.** So one error never yields both `ConstraintViolation` and `InvalidClause`, and a violating value for a required field does not add `MissingField`.
- **A relation survives a `TypeMismatch`.** A name whose referenced type is wrong stays placed as a node. Otherwise the displaced part would get `UnplacedComponent` too, and one error would become two diagnostics.
- **An `import` name that could not be imported is reported once, at the `import` position.** Declarations that use the name as a type get no follow-up diagnostics. The position of `UnknownModule` is the module string.
- **An `interface` without `extends` is `Syntax`.** The message shows the form `interface X extends Component { ... }`.
- **`export` applies to built-in modules and library `interface`s.** A file with `export interface` is a library and is not a member of the model ([import.md](./import.md)). A built-in module with any item other than `export interface` is `UnknownKind`. A library also cannot contain items other than `module`, `import`, and `export interface`.
- **`label` is required.** Omitting it is `MissingField`. `Property` also requires `holds`. The `label = "..."` in an `interface` is an annotation and declarations do not inherit it.
- **An error in the spec example was fixed.** The `interface` example `mode: "failover" | "quorum"` used a field `Component` does not have. The union example is now `scope: "global" | "external"`.
- **A bad default is treated like a bad constraint.** It is `ConstraintViolation` when a default violates its own type's constraint, or when a child's default or constraint violates a parent's constraint. A child may narrow a constraint to a range that still satisfies the parent's.
- **Only an `interface` can write `level`.** In a declaration it is `InvalidClause`, and the message tells the user to set the level through the type annotation. The level name `"partition"` is reserved for `.over("partition")`, so an `interface` cannot write it as `level`.
- **`fencing` is `true` or `false`.** Today's `on` and `off` are `InvalidClause`. For `level`, `scope`, `type`, `mode`, and `replication`, an unquoted word is likewise `InvalidClause`.

### Diagnostics for the old form

- A line that starts with an old declaration word is one `OldForm` diagnostic. The message shows the form `const A: Component = { label: "...", ... }`. The parser skips the following fields and emits no further diagnostics.
- Each of these is also one `OldForm` diagnostic that shows the new form: `import aws`, a `from` field, old check names (`meets_rto`, `meets_rpo`, `single_active`), snake_case field names (`max_repair`, `backup_interval`, `max_restore`, `max_lag`, `max_outages`, `max_detection`, `backs_up`, `as_of`), and the unquoted level name in `.over(zone)`.
- Of the diagnostics added in the previous migration, the dedicated diagnostic for quoted durations is removed. A quoted duration is the same `InvalidClause` as any value of the wrong type. The dedicated diagnostic for relation predicates (such as `placed(A, D)`) is also removed. `UnknownPredicate` lists the available check names.

### Output and migration

- **Command output headings do not change.** Examples: `service Checkout "注文確定"` and `property NoSplitBrain: ...`. Output is in the reader's terms and separate from the notation users write. The headings must also stay the same so that the verification's "may differ" list stays limited to line and column numbers, the spelling of check and field names (`meetsRto` and so on, `.over("zone")`), and the wording of diagnostics that quote syntax.
- **The one-line form of `infracle presets` is `<module>.<Id>  extends <Type>  "<label>"  <name> = <value> or <name>: <constraint>...  source = "..."  asOf = "..."`.** Fields appear in the order written in the `interface`. The comparison script rewrites the previous form into this form, and removes the constraints added in stage 2 from the new list, before comparing.
- **The migration script appends `Profile` to a profile whose Id equals a built-in type name.** Example: `profile Zone` becomes `interface ZoneProfile`. When there is no collision, the Id is used as is.
- **Domain levels are built with `interface`.** `level rack` becomes `interface Rack extends Domain { level: "rack" }` and `const R1: Rack = { ... }`. `level zone` and `level region` are the built-in `Zone` and `Region`.
- **The output files for checking keep the prototype's spelling.** The prototype reads the new notation and prints with the previous names (`max_repair`, `meets_rto`) internally. So regenerating with `scripts/gen-oracle.sh` leaves `crates/infracle-cli/tests/oracle/` unchanged to the byte. The tests convert check names and `.over("zone")` back to the previous spelling before comparing.
- **The numbers in the comparison table differed from the measurement.** Measured, excluding comments and blank lines, `samples/metrics/shop.infra` was 45 lines and 2365 characters (including newlines) before the migration, and 47 lines and 2821 characters after. Lines grew about 4% and characters about 19%, because the `Rdbms` type is not used. The table's 49 lines and 2783 characters are an estimate that excludes the type definition, and are right as a rough scale.
- **Stage 2 is done.** Constraints were added to the built-in presets. The list, and the reasons some were not added, are in [presets.md](./presets.md#constraints-in-presets). What follows is the record at the time of stage 1: every built-in preset kept only defaults (`=`) and no constraints were added. The constraint mechanism (literals, unions, type names, required fields, `extends` chains, new diagnostics) was implemented and checked with test models (`crates/infracle-core/tests/interfaces.rs`).
