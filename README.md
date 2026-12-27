# infracle

<!-- derived-from ./docs/design.md -->

infracle is a DSL and toolchain. You write infrastructure as typed declarations, and it checks service availability, failure combinations, fault tolerance, and resistance to compromise. It builds a model skeleton from a Terraform state and finds where the model and the state disagree.

It answers these questions:

- What is the service availability? Does it meet the SLO?
- Which failure combinations stop the service? Which are single points of failure (SPOFs)?
- After a named failure (such as a full outage of one zone), does the service keep running or run degraded?
- Does it tolerate any n failures? Does it satisfy timing properties such as failover order?
- Which components must an attacker take over to reach a target?

## Example

An API with two VMs in the same zone ([samples/shared-zone](./samples/shared-zone/shared-zone.infra)).

```ts
module demo.shared_zone

const Az1: Zone = { label: "zone a", estimate: 99.95 }

const Vm1: Component = { label: "vm 1", type: "vm", estimate: 99.9, in: Az1, fulfils: Web }
const Vm2: Component = { label: "vm 2", type: "vm", estimate: 99.9, in: Az1, fulfils: Web }

const Web: Role = { label: "web", needs: 1 }

const Api: Service = { label: "API", slo: 99.99, window: 30d, requires: [Web] }

tolerates(Api, 1)
```

```console
$ infracle avail samples/shared-zone/shared-zone.infra
service Api "API"
  basic events:            3: Az1, Vm1, Vm2
  availability (exact):    99.94990%
  ...
  slo 99.99% / 30d: unmet  (expected downtime 21.6 min, budget 4.3 min)

$ infracle cuts samples/shared-zone/shared-zone.infra
service Api "API"
  minimal cut sets (size <= 3): 2
    {Az1}
    {Vm1, Vm2}
```

Multiplying availability along the edges gives 99.99978%, which seems to meet the SLO. That product ignores that both VMs depend on one zone. infracle treats the zone and each component failure as independent basic events and computes exactly, with a BDD, the probability that the structure function is true. The approach is in [docs/design.md](./docs/design.md).

## Usage

Building needs Rust (edition 2021).

```sh
cargo build --release
target/release/infracle --help
```

| Command | Purpose |
|---|---|
| `check` | Structural errors and warnings |
| `avail` | Exact availability of each service, the failover term, and the SLO verdict |
| `cuts` | Minimal cut sets of each service and each flow |
| `impact` | For each basic event, the services that stop or run degraded, and its importance to availability |
| `paths` | The path of each flow, found by following the routing tables |
| `verify` | Availability, cut sets, all assertions and properties |
| `compromise` | Minimal compromise sets and the verdict of each `resistsCompromise`; what each permission set comes to hold and do, and each `cannot` and `can` |
| `diagram` | Mermaid diagram. `--view architecture` draws a review diagram in the order of the request path and marks SPOFs |
| `import terraform` | Write a model skeleton from a Terraform state (AWS, GCP, Cloudflare) |
| `drift` | Differences between declarations that have a `terraform` address and the state |
| `lsp` | Language server |
| `presets` | List of the types in the built-in modules (`aws`, `gcp`, `cloudflare`) |

The exit code is 0 if everything is met, 1 if anything is unmet or an error occurs, and 2 if something is not decided and nothing is unmet. A not decided result is never treated as met. Flags and output formats are in [docs/cli-reference.md](./docs/cli-reference.md).

## Documents

| Document | Contents |
|---|---|
| [design.md](./docs/design.md) | Core design: basic events, structure function, language, checks |
| [language-reference.md](./docs/language-reference.md) | Language reference |
| [cli-reference.md](./docs/cli-reference.md) | CLI reference |
| [temporal.md](./docs/temporal.md) | Temporal properties and the native explorer |
| [degraded.md](./docs/degraded.md), [metrics.md](./docs/metrics.md) | Degraded operation, blast radius and importance, outage frequency and length |
| [outage.md](./docs/outage.md) | Outage frequency and length |
| [rto.md](./docs/rto.md), [rpo.md](./docs/rpo.md), [corruption.md](./docs/corruption.md) | RTO, RPO, logical corruption |
| [replicas.md](./docs/replicas.md), [delayed.md](./docs/delayed.md) | Replica rings, dependencies that stop the dependant only after a grace |
| [cost.md](./docs/cost.md) | Monthly price of the parts plus expected downtime cost, compared across variants |
| [network.md](./docs/network.md), [compromise.md](./docs/compromise.md) | Network layers and resistance to compromise |
| [terraform-flow.md](./docs/terraform-flow.md) | How to keep the model in step with the Terraform configuration, and the CI check |
| [terraform.md](./docs/terraform.md), [cloudflare.md](./docs/cloudflare.md) | Generation from Terraform and the drift check |
| [presets.md](./docs/presets.md), [import.md](./docs/import.md), [variants.md](./docs/variants.md) | Built-in modules, user modules, variants |
| [formal.md](./docs/formal.md) | Lean 4 proofs and how they map to the implementation |
| [lsp.md](./docs/lsp.md), [diagram.md](./docs/diagram.md) | Language server and diagrams |
| [roadmap.md](./docs/roadmap.md) | Implementation stages and progress |

## Repository layout

| Path | Contents |
|---|---|
| `crates/infracle-syntax` | Parser |
| `crates/infracle-core` | Name resolution, checks, availability, cut sets, temporal properties, resistance to compromise, Terraform |
| `crates/infracle-emit` | Diagram output |
| `crates/infracle-lsp` | Language server |
| `crates/infracle-cli` | CLI and integration tests |
| `presets/` | Built-in modules `aws`, `gcp`, `cloudflare`, and the sources of their figures |
| `proofs/lean/` | Lean 4 proofs |
| `samples/` | Sample models. The `// expect:` line in each file gives the expected verdict |
| `prototype/` | Prototype that reproduces the design figures, and Terraform fixtures |
| `scripts/` | Helpers such as the output baseline (`snap.sh`) |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --workspace -- -D warnings
cargo test --workspace
```

`scripts/snap.sh OUT_DIR` writes every CLI output the repository pins. If `cmp` finds all files identical before and after a change, the change did not alter any output.

## License

MIT (the `license` field in `Cargo.toml`).
