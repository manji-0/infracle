# Working with Terraform

<!-- derived-from ./terraform.md#commands -->
<!-- constrained-by ./variants.md#where-it-can-be-used -->
<!-- constrained-by ./terraform.md#drift-check -->

For systems built with Terraform, this document defines how to lay out the model, how to keep the model in step as the system changes, and how to check it in CI. What maps to which declaration is defined in [terraform.md](./terraform.md), [cloudflare.md](./cloudflare.md#c2-generation-from-terraform) and [compromise.md](./compromise.md#s2a-generation-from-aws). This document decides only the usage on top of those.

## The question

- When the system changes, how do I fix the model?
- Can I avoid losing the numbers, services, flows and checks I added by hand, each time I fix it?
- In CI, how do I confirm that the model matches the current system and that the checks pass?

In the old procedure, generation ran once, and after that you read the `drift` diagnostics and fixed the generated file by hand. The generator knows how to write declarations, but regenerating would overwrite the hand edits, so it could not be used.

## Overall structure

Terraform integration is a pair: a generator that reads the state and maps it to declarations, and `drift`, which compares the mapped declarations with the state. What is mapped is split into stages by cloud and by kind of check, and each document defines its own. This document defines the usage on top of them.

| Stage | What it maps | Section that defines it | Status |
|---|---|---|---|
| T1 | AWS placement, network, paths, redundancy | [T1 in terraform.md](./terraform.md#mapping-table-t1-aws) | Implemented |
| T2 | AWS hybrid connections and between VPCs | [T2 in terraform.md](./terraform.md#t2-hybrid-connections-and-vpc-to-vpc) | Implemented |
| T3 | GCP placement, network, paths, redundancy | [T3 in terraform.md](./terraform.md#t3-gcp) | Implemented |
| C2 | Cloudflare zones, DNS, load balancers | [C2 in cloudflare.md](./cloudflare.md#c2-generation-from-terraform) | Implemented |
| S2a, S2b, S2c | Compromise paths: firewalls and forwarding targets (AWS, GCP, Cloudflare) | [S2a in compromise.md](./compromise.md#s2a-generation-from-aws), [S2b](./compromise.md#s2b-generation-from-gcp), [S2c](./compromise.md#s2c-generation-from-cloudflare) | Implemented |
| S3b, S3c | Compromise paths: queues and topics (AWS, GCP) | [S3b in compromise.md](./compromise.md#s3b-generation-from-aws), [S3c](./compromise.md#s3c-generation-from-gcp) | Implemented |
| Flow | How to lay out the model, regeneration, CI | This document | Implemented (P20) |
| Entry | Load balancer entry role and dependency on forwarding targets | [Entry and forwarding targets in terraform.md](./terraform.md#entry-and-forwarding-targets) | Implemented (P21) |
| P45 | Permission sets: IAM roles, users and service accounts, outside identities, `runsAs` | [Permission sets in terraform.md](./terraform.md#permission-sets-p45) | Implemented (P45) |
| T3b | GCP hybrid connections | [Stages in terraform.md](./terraform.md#stages) | Not started |
| T4 | Configuration before apply (`plan`) | [Stages in terraform.md](./terraform.md#stages) | Not started |

Every stage takes the same single state as input and produces the same single generated file. Adding a stage does not change the layout or procedure in this document.

## Layout

Keep generated files and hand-written files apart.

```text
infra/model/
  generated.infra   written by infracle import terraform; do not edit by hand
  intent.infra      written by hand; the first line is extends "./generated.infra"
```

`intent.infra` is a variant of `generated.infra` ([variants.md](./variants.md)). Do not place `MODEL`. Pass `intent.infra` to commands.

```ts
// intent.infra
extends "./generated.infra"

// add figures to a generated declaration; write only the fields that change
override InstanceAppA { mtbf: 2000h, mttr: 1h, monthlyCost: 140 }

// not in the state: outside parties, services, flows, scenarios, checks
const PayGw: Component = { label: "payment gateway", type: "external", scope: "external",
  attaches: [Internet] }
const PayA: Flow = { label: "app (1a) → 決済", from: InstanceAppA, to: PayGw }
const LoseAz1: Scenario = { label: "1a 全断", fails: [ApNortheast1a] }

survives(PayA, LoseAz1)
```

- To add or change fields of a generated declaration, write `override X { ... }` in `intent.infra`. The fields you write replace the generated ones and every other field still follows the state. To change the type or drop a field, write the whole declaration with `override const`. Do not edit `generated.infra`.
- A data store the import now declares (an S3 bucket, a DynamoDB table, a secret, a KMS key, a Cloud Storage bucket) may already be written by hand in `intent.infra`, from before the import read stores. The model then has two declarations of one resource, and no permission reaches the hand-written one. Make the hand-written one an override of the generated name, and rename its uses. `override S3BucketLoki { estimate: 99.99 }` adds figures and keeps `account`, `terraform` and every permission field of the state. `override const S3BucketLoki: S3Standard = { ... }` takes the preset too, but then you must write `account`, `terraform` and `shareable` again where the generated declaration has them. `drift` reports the ones you leave out.
- Removing a generated declaration with `delete` is discouraged. The resource of a removed declaration is something no declaration maps, so `drift` keeps reporting `DriftUnmodeled` (see the table below).
- The syntax is that of variants: `extends`, `override` (both forms) and `delete` ([variants.md](./variants.md#overriding-fields-b3)).
- Members of a directory that has `MODEL` cannot write `extends` ([variants.md](./variants.md#where-it-can-be-used)). If your hand-written additions are only additions, with no `override` or `delete`, the old layout is still fine: two files in a `MODEL` directory. The nine `samples/terraform*` use this form.

## Procedure

**First time:**

```sh
terraform show -json | infracle import terraform - -o infra/model/generated.infra
```

Then write `intent.infra` by hand.

**Each time the system changes:** Rewrite `generated.infra` with the same command, then run `infracle check infra/model/intent.infra` and `infracle drift infra/model/intent.infra -` (state on standard input). The hand edits are in `intent.infra`, so they remain.

**CI:**

```sh
terraform show -json > "$RUNNER_TEMP/state.json"
infracle import terraform "$RUNNER_TEMP/state.json" -o infra/model/generated.infra --check
infracle drift infra/model/intent.infra "$RUNNER_TEMP/state.json"
infracle verify infra/model/intent.infra
```

| Step | Meaning of exit code 1 | How to fix |
|---|---|---|
| `import --check` | Regenerating would change `generated.infra` | Run without `--check` and commit the diff |
| `drift` | An `override` in `intent.infra` does not match the state, or you did not regenerate | Fix that `override` |
| `verify` | A check is not satisfied | Fix the system or the model |

After `import --check` confirms the generated file equals the current state, `drift` effectively compares only the hand-written declarations (`override const`, the fields of an `override X { ... }`, and hand-written declarations that have `terraform`). Generated declarations already equal the state.

A state contains secrets. In CI, write it to the runner's temporary directory, and do not put it in the repository. Locally, pass it on standard input so it never reaches disk.

## What happens on regeneration

These results come from changing the state of `samples/terraform`. The tests are in [terraform_flow.rs](../crates/infracle-cli/tests/terraform_flow.rs).

| Change in state | Effect on hand-written content | Diagnostic |
|---|---|---|
| A resource is added | None. Generated declarations increase | None. A `OrphanComponent` warning if the component belongs to no role |
| A resource that is not `override`n changes | None. The regenerated declaration has the new value | None |
| A field of a resource changes, and an `override X { ... }` does not write that field | None. The regenerated field has the new value, and the override's fields stay | None |
| A field of a resource changes, and an `override X { ... }` writes that field | The override keeps the old value (it pins the field) | `DriftMismatch` from `drift`. The location is the name after the last `override` that writes a field `drift` compares, here the pin in `intent.infra`. An override that writes only figures, such as the prices of `priced.infra`, does not move it |
| A resource that is replaced whole with `override const` changes | The `override const` keeps the old body | `DriftMismatch` from `drift`. The location is the `override const` in `intent.infra`, or a later `override X { ... }` that writes a field `drift` compares |
| A resource that is `override`n or `delete`d disappears | Nothing to replace | `NotInBase` from `check`. The location is in `intent.infra` |
| (State unchanged) A generated declaration is `delete`d | No declaration maps the removed declaration's resource | `DriftUnmodeled` from `drift` (a warning, but exit code 1). Regeneration does not remove it |
| A resource that `intent.infra` references disappears | The reference dangles | A name error from `check`. The location is in `intent.infra` |

In every case, results never change silently. The place to fix by hand is always inside `intent.infra`. As the last row shows, `delete` on a generated declaration keeps failing CI's `drift`, so do not use it.

**Declaration names are built from the Terraform address** (`aws_instance.app["a"]` becomes `InstanceAppA`). A number is added only when two addresses give the same name, such as `aws_instance.app_a` and `aws_instance.app["a"]`.

**`-o` keeps the names of the file it writes over.** A declaration whose label the file already has gets the name the file gives it. A new declaration never takes a name the file has, including the name of a resource that is gone. So a new resource never takes over the name an `override` in `intent.infra` uses (audit C1). When a resource's address changes, as with a `moved` block, the old name is not reused: `check` reports `NotInBase` on the override, and you rename it in `intent.infra`.

- Standard output and `> generated.infra` start from no file, so they give fresh names. Keep `generated.infra` and write it with `-o`, or names can move when the state gains a resource whose name sorts first.
- `--check` compares with the file using the file's names. It checks that the declarations follow the state, not how names were assigned.

## What the command adds

`infracle import terraform <state> [-o <file> [--check]]`

| Option | Meaning |
|---|---|
| `<state>` is `-` | Read the state JSON from standard input. Line 1, `// generated by ... from`, says `standard input` |
| `-o <file>` | Write to `<file>` instead of standard output. Only when generation succeeds, it writes to a temporary file in the same directory and renames it, so a failure leaves `<file>` as before. Nothing goes to standard output |
| `--check` | Usable only with `-o`. It does not write `<file>`. It exits 0 if the generated content is byte-identical to `<file>` from line 2 onward, and otherwise prints the reason to standard error and exits 1. Line 1 is not compared, because what follows `from` on line 1 depends on how the state was passed (a file name or `standard input`), not on the model's content |

- If a file exists at the `-o` target and its line 1 does not start with `// generated by infracle import terraform`, nothing is written and the exit code is 1. This prevents overwriting a hand-written file (`intent.infra`) by mistake. It applies to `--check` too.
- An empty file is treated as absent. Redirecting with `> generated.infra` and failing to generate leaves an empty file.
- With `--check`, if `<file>` is absent or empty, the exit code is 1.
- Without `-o`, the output is byte-for-byte the same as before.

`drift` also reads `<state>` from standard input when it is `-`.

## Decisions

- **No command that calls terraform.** Passing `terraform show -json` on standard input takes one line. If infracle called terraform, it would have to handle the working directory, workspace and backend authentication. That is Terraform's job.
- **Hand edits to a generated file are not detected.** Detecting them needs a fingerprint of the generated content written into the file. That would change the generated files of the nine samples and every expected output. `-o` does not overwrite a file that is not generated, which prevents mix-ups. If someone writes hand edits into `generated.infra`, CI's `import --check` fails, so they notice.
- **`override const` replaces a declaration whole, and `override X { ... }` changes fields.** Adding a figure to a generated declaration with `override const` meant copying its body, and the copy went stale after regeneration. The fields-only form (P27) removes that case. A written field that the generator also derives from the state (`in`, `attaches`) works as a pinned value, which `drift` reports as soon as the state disagrees. A whole `override const` can still go stale, and `drift` reports it at the position in `intent.infra` as before.
- **`drift` keeps counting an intended `delete`.** `drift` reports a resource that is in the state but that no declaration maps, instead of silently dropping it. Marking `delete` as "decided not to map" and excluding it from `DriftUnmodeled` would change what `drift` means. I decide it after a need shows up. Until then, keep the generated declaration and just do not use it.
- **The `MODEL` directory form stays.** If you only add things, that form works fine with regeneration. Moving the nine samples would change many tests and snapshots with no visible difference for users.

## Out of scope

- Reading the configuration before apply (`plan`). This is [T4 in terraform.md](./terraform.md#stages). It is needed to check at the PR stage.
- Splitting `intent.infra` into several files. A variant's base and the variant are each limited to one file ([variants.md](./variants.md#where-it-can-be-used)).
- Line-by-line merging of generated files and hand edits. Hand edits live in a separate file, so it is not needed.
