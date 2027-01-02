# infracle implementation plan

<!-- derived-from ./design.md -->

This plan sets the order in which the design in [design.md](./design.md) is implemented as a Rust tool, in stages. Each stage is one change that can be verified. When a stage ends, update the document it wrote and the checkboxes in this plan.

## Decisions made

On 2026-12-03 the operator decided the following.

- Verification of temporal properties is included. As in rdra-ish, implement a native explorer that does not rely on TLC. The design is in [temporal.md](./temporal.md).
- Prove the safety of the degraded semantics in Lean 4 before implementing it in Rust. Decide stage by stage whether to implement it.
- Proceed in stages, writing the documents as the work goes.

## Stages and dependencies

| Stage | Contents | Depends on | Files touched |
|---|---|---|---|
| P1 | Syntax, static checks, structure function, availability, cut sets, assertions, CLI | None | `Cargo.toml`, `crates/`, `scripts/gen-oracle.sh`, `docs/language-reference.md`, `docs/cli-reference.md` |
| P2 | Lean 4 proofs of the structure function and the degraded semantics | None | `proofs/lean/` |
| P3 | Native explorer for temporal properties | P1 | `crates/infracle-core/src/temporal/`, `crates/infracle-cli/`, `docs/temporal.md`, `samples/` |
| P4 | Degraded semantics in Rust | P1, P2 | `crates/infracle-core/`, `docs/language-reference.md` |
| P5 | Diagram, LSP | P1 | `crates/infracle-emit/`, `crates/infracle-lsp/` |
| P6 | Profiles and built-in presets (`profile`, `from`, `import aws`) | P1 | `crates/infracle-syntax/`, `crates/infracle-core/src/resolve.rs`, `crates/infracle-cli/`, `presets/`, `docs/presets.md` |
| P7 | Blast radius and importance (`impact`) | P1 | `crates/infracle-core/src/analysis.rs`, `crates/infracle-cli/`, `docs/metrics.md` |
| P8 | Outage frequency and length | P7 | `crates/infracle-core/`, `docs/metrics.md` |
| P9 | RTO check | P1 | `crates/`, `samples/`, `prototype/rto_proto.py`, `docs/rto.md` |
| P10 | RPO check | P9 | `crates/`, `samples/`, `docs/rpo.md` |
| P11 | Logical corruption and retention | P10 | `crates/`, `samples/rpo/`, `prototype/rto_proto.py`, `docs/corruption.md` |
| F | Formalization, refactoring, proofs. Details in [the F section](#f-formalization-refactoring-proofs) | P2, P9 | `crates/infracle-core/`, `proofs/lean/`, `docs/formal.md`, `scripts/snap.sh` |
| P12 | `import` of user modules (`export interface` in a library) | P6 | `crates/infracle-core/src/resolve/`, `crates/infracle-cli/`, `samples/library/`, `docs/import.md` |
| P13 | Extract minimal cut sets from the BDD | P4, F2 | `crates/infracle-core/src/analysis.rs`, `crates/infracle-core/src/bdd.rs`, `proofs/lean/`, `docs/formal.md` |
| P14 | Model boundaries and sharing between variants | P5, P12 | `crates/infracle-cli/src/load.rs`, `crates/infracle-lsp/src/workspace.rs`, `docs/cli-reference.md` |
| P15 | Generate resistance to compromise from Cloudflare (S2c) | S2b, C2 | `crates/infracle-core/src/terraform/`, `docs/compromise.md`, `docs/cloudflare.md`, `samples/` |
| P16 | Generate queues and topics (S3b for AWS, S3c for GCP) | S3a, S2a, S2b | `crates/infracle-core/src/terraform/`, `docs/compromise.md`, `samples/` |
| P17 | Rewrite existing samples with network layers (N3) | N1 | `samples/network/`, `docs/network.md` |
| P18 | Call analysis from the language server | P5 | `crates/infracle-lsp/`, `docs/lsp.md` |
| P19 | Architecture view | P5, N3 | `crates/infracle-emit/`, `crates/infracle-cli/tests/`, `docs/diagram.md`, `samples/metrics/shop-routed.infra` |
| P20 | A workflow for living with Terraform (a layout where manual changes survive regeneration, and a CI check) | T1, B1 | `crates/infracle-cli/src/terraform.rs`, `docs/terraform-flow.md`, `samples/terraform-flow/` |
| P21 | Load balancer entry and dependency on its targets | S2a, S2b, P20 | `crates/infracle-core/src/terraform/`, `docs/terraform.md`, `samples/terraform*/` |
| P22 | Replica rings (`replicas`, `spreadOver`) | P4, F3 | `crates/infracle-core/`, `crates/infracle-emit/`, `docs/replicas.md`, `docs/language-reference.md`, `samples/replicas/` |
| P23 | Data loss in replica rings (`replicas` and `replication: "sync"`) | P10, P22 | `crates/infracle-core/src/loss.rs`, `crates/infracle-core/src/recovery.rs`, `docs/replicas.md`, `docs/rpo.md`, `samples/replicas/` |
| P24 | Dependencies that take effect after a delay (`soft(X, 1h)`) | P4, P9 | `crates/infracle-core/src/circuit.rs`, `crates/infracle-core/src/recovery.rs`, `crates/infracle-syntax/`, `docs/delayed.md`, `docs/language-reference.md`, `samples/delayed/` |
| P25 | One question per view (fold roles in the architecture view, drop dependency lines from the placement view) | P19, P22 | `crates/infracle-emit/`, `crates/infracle-cli/tests/diagram.rs`, `docs/diagram.md` |
| P26 | Cost of a design: monthly price of the parts plus expected downtime cost (`infracle cost`) | P1, P8, P24 | `crates/infracle-core/src/analysis.rs`, `crates/infracle-cli/src/cost.rs`, `docs/cost.md`, `samples/cost/` |
| P27 | Field overrides: add or change fields of a base declaration without copying it (`override X { ... }`) | B2, P20, P26 | `crates/infracle-syntax/`, `crates/infracle-core/src/resolve/variants.rs`, `crates/infracle-core/src/terraform/drift.rs`, `docs/variants.md`, `samples/terraform-flow/` |
| P28 | Generate managed data stores from Terraform: Aurora, ElastiCache, Memorystore (T5) | T1, T3, P21 | `crates/infracle-core/src/terraform/`, `presets/`, `docs/terraform.md`, `samples/terraform*/` |
| P29 | Diagnose inputs that drop a dependency or a figure silently (audit A) | P28 | `crates/infracle-core/src/resolve/`, `crates/infracle-core/src/check.rs`, `crates/infracle-lsp/`, `docs/audit-2026-12.md` |
| P30 | SLA presets that check their members (audit B) | P6 | `presets/`, `crates/infracle-core/src/analysis.rs`, `docs/presets.md` |
| P31 | Terraform generation and drift gaps (audit C) | P28 | `crates/infracle-core/src/terraform/`, `docs/terraform.md` |
| P32 | Recovery that promotes only copies holding data; switchover accounting; compromise through source rewriting (audit D, H, G) | P9, P10, P23 | `crates/infracle-core/src/recovery.rs`, `crates/infracle-core/src/loss.rs`, `crates/infracle-core/src/analysis.rs`, `crates/infracle-core/src/compromise.rs`, `docs/rto.md`, `docs/rpo.md` |
| P33 | Switching time for k-of-n roles and hops; dependencies needed only for a transition (audit E1 to E3, F1) | P32 | `crates/infracle-core/`, `docs/transitions.md` |
| P34 | Pessimistic and loud findings: switchover term while a branch serves, clamping, literal constraints by value, deep nesting, long-running `tolerates`, language server robustness (audit P, N, X) | P29 | `crates/` |
| P35 | Language for failback and for a hop that rewrites the source address (audit H2, G1) | P32 | `crates/infracle-syntax/`, `crates/infracle-core/`, `docs/` (design first) |
| P36 | Shares of users, and failures at different times in one scenario (audit F2, F3) | P33 | `docs/` (design first) |
| P37 | ElastiCache cluster mode as a shards role of its shards: a role as a member of a shards role, `quorum: "majority"` | P36 | `docs/cluster-mode.md` (design first) |
| P38 | The cost of `verify` with `quorum`: twin classes of users read once | P37 | `crates/infracle-core/`, `docs/twin-classes.md` |
| P39 | Failback of k-of-n roles with spares: the serving set moves | P35 | `crates/infracle-core/`, `docs/failback.md` |
| P40 | Unequal shares of users: `share(R, w)` on a member of a shards role, the ElastiCache import and `drift` | P38 | `crates/infracle-core/`, `docs/shares.md` |
| P41 | Transit Gateway route tables in the Terraform import: attachments `partOf` the gateway, `entersAt` lists, the route value `drop`, `drift` | P35 | `crates/infracle-core/`, `docs/tgw-route-tables.md` |
| P48 | Generated templates: every AWS managed policy and GCP predefined role, from the official pages, pinned with date and checksums; every O6 row of the action table tagged page or inference, and the missing rows | P53 | `docs/managed-templates.md` (design first), `scripts/gen-aws-managed-policies.py`, `scripts/gen-gcp-predefined-roles.py`, `prototype/permissions/templates/`, `crates/infracle-core/src/terraform/` |
| P53 | Read guardrails from Terraform: SCPs, RCPs and the organization's structure, permissions boundaries, GCP deny policies (runs before P48 to P52) | P47 | `docs/guardrail-import.md` (design first), `prototype/permissions/guardrails/`, `crates/infracle-core/src/terraform/` |
| P50 | Data stores, keys and resource policies in the permission model: S3, DynamoDB, Secrets Manager, KMS, Cloud Storage; what a secret or a key unlocks (audit O8, X2) | P48, P49 | `docs/data-policies.md` (design first), `prototype/permissions/datastores/`, `crates/infracle-core/src/permissions/`, `crates/infracle-core/src/terraform/` |
| P51 | Compute that runs as a role: ECS, EKS, Auto Scaling groups, CodeBuild, CloudFormation, Glue, Batch, Step Functions, managed instance groups, GKE, Cloud Run jobs, Composer; what it is given and the code it pulls (audit O4) | P48, P50 | `docs/compute-roles.md` (design first), `prototype/permissions/compute/`, `crates/infracle-core/src/permissions/`, `crates/infracle-core/src/terraform/` |
| P52 | Questions about permissions that have no form: a positive requirement (`can`), a pattern as the subject and who can reach X, separation of duties, credentials joined with footholds (audit X3) | P44, P47, P49 | `docs/permission-questions.md` (design first), `prototype/permissions/language/`, `crates/infracle-core/src/permissions/`, `crates/infracle-core/src/compromise.rs`, `crates/infracle-core/src/terraform/` |
| P54 | Who may call a function: function URLs, the right to invoke, API Gateway, load balancers with a function as the target, Cloud Run; a call as a message in the compromise checks | P52 | `docs/callers.md` (design first), `prototype/callers/`, `crates/infracle-core/src/compromise.rs`, `crates/infracle-core/src/terraform/` |
| P55 | Three ways to write a model that gave a wrong `met`: a service on a flow alone, a ring as a plain `needs`, a write acknowledged by fewer copies than a read needs | P22, P23 | `docs/network.md`, `docs/replicas.md`, `crates/infracle-core/src/flow_ends.rs`, `prototype/flows/` |
| P56 | What requires a flow requires its start too, but for an external one | P55 | `docs/network.md`, `crates/infracle-core/src/flow_ends.rs`, `prototype/flows/` |
| P57 | Losing the flush target of a ring loses what was flushed (`flushes`); the TGW checks in the tests | P23, P55 | `docs/replicas.md`, `crates/infracle-core/src/loss.rs`, `crates/infracle-cli/tests/` |
| P58 | A Google Cloud backend service behind a `url_mask` gets its members in the import | P54 | `docs/callers.md`, `crates/infracle-core/src/terraform/` |
| P59 | Regions behind a Google Cloud load balancer stand in for each other only where the state shows that it leaves one that fails | P58 | `docs/callers.md`, `crates/infracle-core/src/terraform/failover.rs` |
| P60 | `QuorumUnstated` asks wherever a plain role serves without two of its members, also above half | P55, P59 | `docs/replicas.md`, `crates/infracle-core/src/check.rs` |
| P61 | `import terraform` reads what a state only names: the network of a subnet, an address on the Internet behind a backend service, and backend buckets | T3 | `docs/terraform.md`, `crates/infracle-core/src/terraform/gcp.rs` |
| P62 | `import terraform` writes `uncertain(Internet)` in the `attaches` of a machine, a public load balancer and a public database of AWS where the state does not settle the routes of their subnet | P51, P61 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P63 | `import terraform` writes the networks of the VPC as `uncertain(...)` in the `attaches` of an `aws_lb` whose subnets the state does not hold | P62 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P64 | `import terraform` writes the networks of the VPC as `uncertain(...)` in the `attaches` of an `aws_instance` whose subnet the state does not hold | P63 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P65 | `import terraform` marks every network that compute is only assumed in as `uncertain(...)`, and proves those that all hosts of a task share | P64 | `docs/compute-roles.md`, `crates/infracle-core/src/terraform/position.rs` |
| P66 | `import terraform` writes the networks of the VPC as `uncertain(...)` in the `attaches` of a public database whose subnets the state does not hold | P64 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P67 | `import terraform` declares the subnet of an `aws_nat_gateway` that the state does not hold, so the import passes `check` | P61, P62 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P68 | `routes` takes `uncertain(X)`, which an attacker goes through and a flow does not. `import terraform` writes the default route of a subnet so where the state does not show it | P62, P67 | `docs/network.md`, `docs/terraform.md`, `crates/infracle-core/src/network.rs` |
| P69 | `drift` takes a zone that the model writes where the state does not hold it, if it agrees with the region and the subnets that the state shows | P67 | `docs/terraform.md`, `crates/infracle-core/src/terraform/drift.rs` |
| P70 | `import terraform` reads the zones of the nodes of an ElastiCache group without shards from `node_group_configuration` | P28, P69 | `docs/terraform.md`, `crates/infracle-core/src/terraform/datastores.rs` |
| P71 | An ElastiCache group without automatic failover stops with the zone of any node that may be the primary | P69, P70 | `docs/terraform.md`, `crates/infracle-core/src/terraform/datastores.rs` |
| P72 | The standby of a Multi-AZ RDS is in each zone it may be in, where the state does not say which | P69, P71 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P73 | An attacker goes on by a Transit Gateway, a network interface or a VPN gateway that the state does not hold, where the default route goes there | P68 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P74 | So does a route for other addresses than `0.0.0.0/0`, to a VPC that the state shows on that Transit Gateway | P73 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs` |
| P75 | So does a route to a firewall endpoint, a core network and the other targets, and to a target that the state holds without showing where it sends on | P73, P74 | `docs/terraform.md`, `crates/infracle-core/src/terraform/registry.rs`, `crates/infracle-core/src/terraform/hybrid.rs` |
| P76 | A part of Cloud SQL, ElastiCache or Memorystore whose zone the state does not name stops with each zone it may be in | P70, P71, P72 | `docs/terraform.md`, `crates/infracle-core/src/terraform/datastores.rs`, `crates/infracle-core/src/terraform/gcp.rs` |
| P77 | The primary of Memorystore is where it serves from after a failover | P76 | `docs/terraform.md`, `crates/infracle-core/src/terraform/datastores.rs` |
| P78 | A part in one of several zones, and apart from the others of its role: `oneOf` and `apart` in the language, the checks on failures over every placement, the figures as a range, and the import | P76, P77 | `docs/unknown-placement.md`, `crates/infracle-core/src/placements.rs`, `prototype/placement/` |
| P79 | A route to a peering or a NAT gateway leads to each network that it is the longest prefix for, private NAT gateways included | P41, P75 | `docs/terraform.md`, `crates/infracle-core/src/terraform/prefixes.rs`, `prototype/forwarding/prefixes.py` |
| P80 | A VPN connection carries each destination that a static route of it has, and a route leads to each destination that it is the longest prefix for | P79 | `docs/terraform.md`, `crates/infracle-core/src/terraform/hybrid.rs` |
| P81 | The routes that a VPN gateway propagates into a table: those of static connections are routes of it, and those of BGP may lead anywhere behind the gateway | P80 | `docs/terraform.md`, `crates/infracle-core/src/terraform/hybrid.rs` |
| P82 | VPC Network Peering of Google Cloud: each subnetwork gets to those of the peer | P79 | `docs/terraform.md`, `crates/infracle-core/src/terraform/gcp_peering.rs`, `prototype/forwarding/gcp_peering.py` |
| P83 | A machine of Google Cloud is on the network that it names where the state does not hold its subnetwork, or its network either | P61, P82 | `docs/terraform.md`, `crates/infracle-core/src/terraform/compute_gcp/network.rs` |
| P84 | Cloud SQL, Memorystore and load balancers of Google Cloud are on the network that they name where the state does not hold it | P83 | `docs/terraform.md`, `crates/infracle-core/src/terraform/compute_gcp/network.rs` |

P1 and P2 are independent and proceed in parallel. P3 and P4 build on P1.

## Common shape

<!-- constrained-by ./design.md#core-semantics-basic-events-and-the-structure-function -->

Every check reads one `Circuit`. A `Circuit` is a directed acyclic graph of gates built from the model.

```rust
pub enum Gate {
	Event(EventId),                          // the basic event is up
	And(Vec<Edge>),                          // an Edge is a GateId and whether it is soft
	AtLeast { k: u32, spare: u32, of: Vec<GateId> },   // k-of-n; spare is degradedBelow - needs
	Failover { role: RoleId, k: u32, spare: u32, members: Vec<GateId>, primary: usize },
}
```

- Static checks (availability, cut sets, `survives`, `tolerates`) read `Failover` as `AtLeast { k: needs, spare }`.
- The P3 explorer reads `Failover` from the role's state (which member is active, and whether a switchover is in progress). This way the static checks and the temporal checks share one circuit.
- One `Circuit` is built per basis (`estimate` or `sla`). How soft dependencies are treated is chosen at evaluation time by `Mode` (`Core` or `Full`).

Numbers are exact rationals. A percentage string converts directly to a rational and never goes through floating point.

## P1 Syntax and static checks

- [x] Depends on: none
- [x] Files: `Cargo.toml`, `crates/infracle-syntax/`, `crates/infracle-core/`, `crates/infracle-cli/`, `crates/infracle-cli/tests/`, `scripts/gen-oracle.sh`, `docs/language-reference.md`, `docs/cli-reference.md`
- [x] Change: the CLI `infracle`, which reads `.infra` and runs `check`, `avail`, `cuts`, and `verify`
- [x] Visible result: `infracle verify samples/checkout/checkout.infra` prints the same figures and verdicts as the prototype
- [x] Verification: an integration test that compares the `// expect` lines of all samples with the CLI verdicts. A figure comparison with the prototype's output. Three controls: a missing figure, a missing `mtbf`, and a cycle in `requires`

## P2 Proofs in Lean 4

- [x] Depends on: none
- [x] Files: `proofs/lean/`
- [x] Change: define the structure function and the three-valued degraded level in Lean 4 and prove their properties
- [x] Visible result: `lake build` passes with no `sorry`
- [x] Verification: `lake build` exits 0. `grep -r sorry proofs/lean` is empty. List the proven theorems in `proofs/lean/README.md`

The properties to prove:

1. The structure function is monotone in the set of failures. Adding failures never brings a stopped node back up. The procedure that lists minimal cut sets in ascending size depends on this property.
2. The three-valued level (down < degraded < up) is monotone in the set of failures.
3. A level of degraded or better is equivalent to the structure function over hard dependencies alone being true.
4. A level of up is equivalent to the structure function, with soft dependencies treated as hard, being true.
5. Adding capacity degradation (`needs k`, `degradedBelow: m`: degraded when fewer than m members are up) keeps properties 2 to 4.

## P3 Native explorer for temporal properties

- [x] Depends on: the P1 merge
- [x] Files: `crates/infracle-syntax/`, `crates/infracle-core/src/temporal/`, `crates/infracle-core/tests/`, `crates/infracle-cli/`, `scripts/gen-oracle.sh`, `docs/temporal.md`, `docs/language-reference.md`, `docs/cli-reference.md`, `samples/failover/`
- [x] Change: the transition system, properties, and search algorithm of [temporal.md](./temporal.md)
- [x] Visible result: `infracle verify samples/failover/failover.infra` shows a split-brain counterexample for the configuration without fencing, and `infracle verify samples/failover/failover-fenced.infra` shows met for the configuration with fencing. The directory cannot be read as a whole. Its files declare the same IDs and give `DuplicateDeclaration`, so check one file at a time
- [x] Verification: self-check of counterexamples (replay and fairness check). Comparison with the prototype's verdicts, state counts, and shortest paths. Comparison with the static `tolerates`. A control where the state-count limit gives `not decided`

## P4 Degraded semantics in Rust

- [x] Depends on: the P1 and P2 merges
- [x] Design: [degraded.md](./degraded.md)
- [x] Change: put the three-valued level proven in P2 into `Circuit` evaluation. Replace the degraded verdict of `survives`, which evaluated soft dependencies twice, with level evaluation
- [x] Verification: confirm properties 3 and 4 of P2 on the Rust side with property tests on random circuits (`circuit.rs`). Compare `Circuit::level` and the structure function at every gate with the answers of the Lean evaluator (`proofs/lean/oracle/level.json`) (`circuit/level_oracle.rs`)
- [x] Effect on verdicts: a check without `.fullyUp()` does not swap met and unmet. What changes is the level in `survives`, the `fully up` probability in `avail`, and the `degraded` column of the blast radius in `impact` ([degraded.md](./degraded.md#rust-changes))
- [x] Stage A (Rust): build one circuit per basis, and replace `SoftMode` with a choice of reading, `Mode` (`Core`, `Full`). Add `Circuit::level`, which `survives` uses. Output does not change by one byte from the baseline
- [x] Stage L (Lean, parallel to A): add `spare` to `Gate.failover` and show that the static reading is `atLeast k spare`. A checker executable that calls `Circuit.level`, and the checking file `proofs/lean/oracle/level.json`
- [x] Stage B (after A): change `full (soft deps up)` in `avail` to `fully up`. That line is the only output difference
- [x] Stage C (after A and L): `degradedBelow`, `DegradedBelowUnderNeeds`, `DegradedBelowUnreachable`, and a warning for clauses that `--basis sla` does not read (`DegradedBelowUnderSla`). A test that compares Rust `level` with the checking file. Existing output does not change, and new samples are added
- [x] Stage D (after C): the chained method `.fullyUp()` on `survives` and `tolerates`. It requires the level to be `up`, and `tolerates` counts the minimal cut sets of `Mode::Full`. When a `degradedBelow` folded by `--basis sla` is read, the result is `not decided`. It is also implemented in the prototype and checked against `degraded.infra`

## P5 Diagram and LSP

- [x] Depends on: the P1 merge
- [x] Design (diagram): [diagram.md](./diagram.md)
- [x] Design (language server): [lsp.md](./lsp.md). Implementation comes after [P12](#p12-import-of-user-modules) (done)
- [x] Change (diagram): `infracle diagram`. `crates/infracle-emit/`
- [x] Change (language server): `infracle lsp`, `crates/infracle-lsp/`. `Model.refs`, `check::diagnose`
- [x] Verification (diagram): snapshot tests of diagrams
- [x] Change (language server, stage 2): completion, rename, and notification of changes on disk. The design is in [lsp.md](./lsp.md#stage-2-completion-rename-and-disk-changes)
- [x] Verification (language server): diagnostics match `check` on all samples, a JSON-RPC integration test, and Neovim (`scripts/nvim-lsp-check.lua`)

## P12 `import` of user modules

<!-- derived-from ./import.md -->

- [x] Depends on: the P6 merge
- [x] Design: [import.md](./import.md)
- [x] Change: `from "./x.infra"` reads a user library (a file with `export interface`). A library does not become a member of a directory model. `ImportCycle`. `resolve::load` takes a reader as an argument
- [x] Verification: the 936 existing output files do not change. The output of an `import`ed model matches that of a directly written model. Each error example gives its fixed diagnostic

## P13 Extract minimal cut sets from the BDD

<!-- constrained-by ./formal.md -->

Extract minimal cut sets by recursion on the BDD, not by brute force over candidate combinations (`minimal_sets` in `minimal.rs`). Brute force evaluates the BDD `C(n, k)` times, so it is slow with many events.

| Shape | k=3 before | k=3 after | k=4 before | k=4 after |
|---|---|---|---|---|
| 30 roles x 4 members, 3 zones (123 events) | 0.20 s | 0.00 s | 6.60 s | 0.00 s |
| 40 roles x 4 members, 3 zones (163 events) | 0.53 s | 0.00 s | 25.26 s | 0.00 s |
| 1 role with 40 members, `needs: 37` (91,391 cut sets) | 0.00 s | 0.00 s | 4.67 s | 0.05 s |

How it was measured: `infracle cuts --max-cut k` on the release build of main from `da2c932` onward, real time from `/usr/bin/time -p`. The model generators are `scripts/bench/cutsets_tiers.py` (`30 4` and `40 4`) and `scripts/bench/cutsets_wide.py` (`40`). "After" is after stage R, measured three times each, alternating with the pre-change binary. In the same rounds, the pre-change binary took 0.15 to 0.16 s, 4.92 to 5.36 s, 0.47 to 0.52 s, 21.03 to 21.93 s, 0.00 s, and 4.55 to 4.63 s. The outputs all match.

In the pre-change run with 163 events and k=4, about 80% of the time went to the scan that looks for a combination containing an already found set (`covered`). Instrumented measurement gave 19.6 s for the scan and 5.5 s for BDD evaluation (28,368,807 evaluations, 695,561 skipped combinations).

For the samples, I ran `cuts`, `cuts --max-cut 5`, and `verify` on all 39 models under both bases (234 cases), 15 times each, alternating with the pre-change binary, and compared the minimums. The totals were 714.6 ms and 716.6 ms, and nothing got slower by more than 10% and 1 ms. The largest difference, `verify` on `samples/failover/failover-checkout.infra` (0.38 ms), was measured again three times at 60 runs each, and the difference was a fluctuation of +/-0.07 ms.

- [x] Depends on: the P4 and F2 merges
- [x] Stage R (Rust): replace only `cut_sets` in `analysis.rs` with BDD recursion. The size limit is used inside the recursion, and the memo is keyed by (node, remaining size). It builds no set family without a limit. Events not in `only` are always up, as now. Output order is by size, then by name, sorted after extraction. The counterexample of `tolerates` is the first set. It adds no new way to reach `not decided`. Compromise sets (`compromise.rs`) stay on `minimal_sets`
- [x] Check of the premise of stage R: that the extracted answer represents the whole family of stopping sets depends on the stopping function being monotone (Lean `stops_upward_closed`, `CutTree.pred_iff_covered`). The correctness of the extraction itself does not depend on monotonicity (stage L2). Test that the Rust BDD satisfies it: for every BDD node, low implies high, for services and flows, `Core` and `Full`, and both bases
- [x] Stage L2 (Lean, parallel to R): define the recursion over a decision tree (a BDD with no sharing), assume monotonicity, and show that the answers of size `k` or less match the F2 specification (the minimal sets of `Minimal`) exactly. Memoization and sharing remain a bridge on the Rust side. Result: `CutTree.mem_minsol`. The match did not need monotonicity. It needed only that each path reads an event once (never checks the same event twice). Monotonicity is needed for the answer to represent the function (`CutTree.pred_iff_covered`) and for replacing the containment test with an evaluation of `low` ([Lean README](../proofs/lean/README.md#extraction-from-a-decision-tree))
- [x] Verification: the 1040 pre-change output files do not change by one byte. On random circuits (failover, `spare`, soft edges, both readings, random `only`, k from 0 to n+2), the new extraction and `minimal_sets` match. A differential sweep against the pre-change binary (`--max-cut` up to 5, models that include `tolerates`, `.fullyUp()`, and `.over()`) shows 0 differences. Neither the three shapes in the table above nor any sample gets slower. Result: 1040 files match under `cmp`. `false_sets_are_the_minimal_sets_of_the_circuit` in `bdd.rs` matches, and fails if the containment test is removed. `scripts/sweep-cutsets.py` (1,000 random models and the samples) ran 12,468 times with 0 differences, and a build without the containment test disagreed in 483 of 1,068 runs

## P14 Model boundaries and sharing between variants

<!-- constrained-by ./lsp.md#model-scope -->

The files in `samples/checkout/` and `samples/failover/` are not pieces of one model. They are variants of the same design (original, fixed version, outage version, and so on). `module` names and expected answer lines differ. Passing a directory used to stop with `DuplicateDeclaration` because the CLI read a directory without `MODEL` as one model too, and its rules differed from the language server's. Being unable to import a `const` was not the cause.

- [x] Stage A: the CLI also reads a directory as one model only when it has `MODEL`. A directory without `MODEL` gets guidance and is not read. A directory with its own `MODEL` below a model directory is a separate model, and the CLI and the language server collect files with the same function (`model_files`) ([cli-reference.md](./cli-reference.md#model)). Verification: the 1040 output files do not change (no run passes a directory without `MODEL`). CLI and language server tests for `samples/checkout` without `MODEL` and for nested `MODEL`
- [x] Stage B1: sharing between variants. The design is in [variants.md](./variants.md). `extends "./x.infra"` inherits the whole base model, `override const` replaces a declaration, and `delete` removes declarations and checks. If a removed name is still referenced, it is `DeletedInUse`, not dropped silently. The language server resolves the variant and the base file as one model, and go to definition reaches the base declaration. Verification: the 1040 output files do not change. The 6 variants in `samples/variants/` give the same output as today's hand-copied variants, apart from paths, lines, and columns (only the 3 `diagram --view placement` outputs differ in the order of identical lines, because added declarations come last). A test for every row of the error table
- [x] Stage B2: in the language server, diagnostics at base-file positions shown on the variant's `extends` string, and rename in the base file reaching variants that write the name in `override` and `delete`. Verification: the 1196 output files do not change. 10 tests in `crates/infracle-cli/tests/lsp_variants.rs` (diagnostics on `extends` and resending when the base buffer is edited; renaming from any of the base declaration, `override const`, and `delete`; check arguments; rejecting a conflict in a variant; the reference list; and a round trip of all 83 names of a variant and its base). 5 variant items in the Neovim check script

## P15 Generate resistance to compromise from Cloudflare

<!-- constrained-by ./compromise.md#stages -->
<!-- constrained-by ./cloudflare.md#c2-generation-from-terraform -->

This is S2c of [compromise.md](./compromise.md#stages). As with S2a (AWS) and S2b (GCP), `infracle import terraform` writes compromise paths from Cloudflare resources, and `infracle drift` compares them.

- [x] Depends on: the S2b and C2 merges
- [x] Design: [compromise.md](./compromise.md#s2c-generation-from-cloudflare). No language addition. A zone relays through `forwardsTo` to the load balancer and the record roles it proxies. The Cloudflare IP ranges are used by all customers, so a rule that allows those ranges is read as allowing `Internet` (an inference; I checked on a hand-written model how it differs from a reading that allows only the own zone)
- [x] Preparation: the fixture `prototype/terraform/cfsecure.tf` (a real `plan`, joined with the `gsecure` state by `make_cfsecure_state.py`), the prototype `cf_import.py`, and the expected outputs `cfsecure.expected.infra` and `cfsecure.intent.infra`. I compared the 5 verdicts of the example across the S2c reading, S2c without `forwardsTo`, the own-zone-only reading, and generation before S2c. The zone relay shows up in the `.from(SubnetworkApp)` check. On the existing state, the prototype changes only one line of the `edge` output. The drift table is checked at implementation
- [x] Change: generation and the drift check, and the sample `samples/terraform-cloudflare-secure/`
- [x] Verification: compare with the pre-change run using `scripts/snap.sh`, and only one line of `import.edge.out` changed. `terraform_cfsecure.rs` checks the match with the expected files, the verdicts of the example, and every row of the drift table

## P16 Generate queues and topics

<!-- constrained-by ./compromise.md#s3-paths-through-messages -->

This is S3b (AWS SQS, SNS, and IAM policies) and S3c (GCP Pub/Sub, Cloud Run and functions, and IAM grants) of [compromise.md](./compromise.md#s3-paths-through-messages).

- [x] Depends on: the S3a merge
- [x] Preparation (S3b): the fixture `prototype/terraform/qsecure.tf` (a real `plan`, joined with the `secure` state by `make_qsecure_state.py`), the prototype `q_import.py`, and the expected outputs `qsecure.expected.infra` and `qsecure.intent.infra`
- [x] Design (S3b): [compromise.md](./compromise.md#s3b-generation-from-aws). No language addition. It reads `senders` and `sendersAll` from IAM policies and resource policies, and holds the contents of 5 AWS managed policies in a table. A `"*"` with a condition limited to a service does not count as a sender (an inference). Another account is an external component. One addition to S3a (a channel's receivers are judged even when they are not attached to a network). I compared the 10 verdicts of the example across 5 readings: S3b, S3a unchanged, no table, ignoring conditions, and reading receive permission as a receiver too. The drift table is checked at implementation
- [x] Change (S3b): the addition to S3a, generation and the drift check, and the sample `samples/terraform-queue-secure/`
- [x] Verification (S3b): pre-change output does not change. Tests for the match with the expected files, the verdicts of the example, and every row of the drift table (`crates/infracle-cli/tests/terraform_qsecure.rs`)
- [x] Preparation (S3c): the fixture `prototype/terraform/pgsecure.tf` (a real `plan`, joined with the `gsecure` state by `make_pgsecure_state.py`), the prototype `pg_import.py`, and the expected outputs `pgsecure.expected.infra` and `pgsecure.intent.infra`
- [x] Design (S3c): [compromise.md](./compromise.md#s3c-generation-from-gcp). No language addition. Google's list of the roles that include publishing and receiving is held in a table, and a predefined role not in the table does not publish. A pull receiver is read from a grant on the subscription itself. A subscription folds into its topic. A service account from another project, and a person, are external components. I compared the 11 verdicts of the example across S3c and 5 readings I did not choose
- [x] Change (S3c): generation and the drift check, and the sample `samples/terraform-pubsub-secure/`
- [x] Verification (S3c): pre-change output does not change except 2 lines, for `gsecure` and `cfsecure`. Tests for the match with the expected files, the verdicts of the example, and every row of the drift table (`crates/infracle-cli/tests/terraform_pgsecure.rs`)

## P17 Rewrite existing samples with network layers

<!-- constrained-by ./network.md#stages -->

This is N3 of [network.md](./network.md#stages).

- [x] Change: add a version of `EgressA` and `EgressB` in `samples/metrics/shop.infra` written with routing tables and flows. Keep the old way of writing (`samples/metrics/shop-routed.infra`)
- [x] Verification: the 10 verdicts match `shop.infra`. Tests of paths, minimal cut sets, and exact rational equality of availability (`crates/infracle-cli/tests/network.rs`). Existing output does not change

## P18 Call analysis from the language server

<!-- constrained-by ./lsp.md -->

This is the form that [lsp.md](./lsp.md) said it would decide in the next stage: showing the results of `verify` and `avail` from the language server. BDD computation is heavy, so it does not run on every keystroke.

- [x] Design: [stage 3 of lsp.md](./lsp.md#stage-3-analysis-results) (invoke by command, show verdicts as diagnostics, deadline and cancellation)
- [x] Implementation: [implementation of stage 3 in lsp.md](./lsp.md#stage-3-implementation)

## P19 Architecture view

<!-- constrained-by ./diagram.md#architecture-view -->

The placement view and the network view are diagrams for checking, and they draw declarations as they are. Add a diagram usable for review and documents: it connects components in the order of the request path and writes each SPOF where it sits. The dependencies in `samples/metrics/shop-routed.infra` are also rewritten in path order.

- [x] Design: [the architecture view in diagram.md](./diagram.md#architecture-view)
- [x] Implementation: `infracle diagram --view architecture`

## P20 A workflow for living with Terraform

<!-- constrained-by ./terraform-flow.md -->

This replaces the procedure of generating once and then reading `drift` diagnostics to fix the generated file by hand. Manual changes go in `intent.infra`, a variant of `generated.infra`, and `generated.infra` is rewritten whole whenever the configuration changes.

- [x] Preparation: I checked in a prototype what happens to manual changes on regeneration. If an `override`n resource changes, `drift` reports it, and if it disappears, `check` reports it, both at positions in `intent.infra`. No new syntax is needed
- [x] Design: [terraform-flow.md](./terraform-flow.md)
- [x] Change: `-` (standard input), `-o`, and `--check` for `import terraform`. `-` for `drift`. The sample `samples/terraform-flow/`
- [x] Verification: `crates/infracle-cli/tests/terraform_flow.rs` checks the 5 rows of "what happens on regeneration" in the design and the command contract. The output of `import` without `-o` and of `drift` does not change

## P21 Load balancer entry and targets

<!-- constrained-by ./terraform.md#entry-and-forwarding-targets -->

A generated load balancer only had its target roles in `forwardsTo` and did not depend on them. So in a configuration with a load balancer, verdicts came out stronger than reality unless you wrote `requires` by hand. Of the gaps found in the 12-configuration experiment ([patterns/README.md](../prototype/terraform/patterns/README.md)), this one hits the most configurations.

- [x] Preparation: I applied the prototype `prototype/terraform/entry_import.py` to the generated files and confirmed that the verdicts match the hand-written dependencies in `gcp-global-lb-2region` and `gcp-cloudrun-sql`. The `check` diagnostics do not change on any sample
- [x] Design: [entry and targets in terraform.md](./terraform.md#entry-and-forwarding-targets)
- [x] Change: the generator writes `requires`, the entry role, and `// note:`. I rewrote the generated files of the samples, the prototype's expected values (`prototype/terraform/*.expected.infra`), and the examples in `compromise.md` and `cloudflare.md`
- [x] Verification: the output of the prototype and the generator is byte-identical on 10 samples and 12 configurations. `scripts/gen-oracle.sh` applies `entry_import.py` at the end of the prototype chain, and the test compares against that output. Two tests in `terraform.rs` check that a service depending on the entry stops when it loses its targets (they fail if `requires` is removed) and check entry name collisions
- [x] Remaining: if a service depends only on a flow, the verdict was too strong. Fixed in P55 ([what requires a flow](./network.md#what-requires-a-flow))

## P22 Replica rings

<!-- constrained-by ./replicas.md -->

In the Loki and Cortex experiment ([prototype/distributed/README.md](../prototype/distributed/README.md)), writing a ring with 3 replicas and quorum 2 plainly as one role gave `met` even after losing 2 members in different zones. Writing it correctly needed a logical component that does not exist and a role per zone.

- [x] Preparation: I confirmed in an experiment that the hand-written three-layer shape (zone roles, a logical component, a ring) gives the expected verdicts for Loki 14 and Cortex 30. This shape is the reference for comparison
- [x] Design: [replicas.md](./replicas.md)
- [x] Change: the role fields `replicas` and `spreadOver`. `Model::quorum` returns the unit and k, and the circuit (`circuit.rs`), recovery time (`recovery.rs`), checks (`check.rs`), and the sentences of the placement view read it. There is no new gate. The sample `samples/replicas/`
- [x] Verification: I rewrote the two models of the experiment in the new syntax (`probe-ring-replicas.infra`), and the verdicts, cut sets, and availability match the hand-written shape. `crates/infracle-cli/tests/replicas.rs` checks that the two ways of writing the sample match and that 7 shapes are rejected. The time-step simulation in `cross_check.rs` counts stopped units independently and compares them with recovery time. Both tests fail under two mutations: putting the k formula back to `needs`, and making unit recovery the first member
- [ ] Remaining: a plain `needs: 2` still gives a strong verdict, with a warning since P55. Drawing "Q of R" in the architecture view is not included. Ring data loss is P23

## P23 Data loss in replica rings

<!-- constrained-by ./replicas.md#data-loss -->

In the Loki and Cortex experiment, loss of data before a flush could not be written. The workarounds either reported loss 0 even after losing the disks of 2 members in different zones, or reported pessimistically.

- [x] Preparation: `expected.md` of the experiment holds the expected data loss, written before the check (4 rows for Loki, 4 for Cortex). This is the reference for comparison
- [x] Design: [data loss in replicas.md](./replicas.md#data-loss). I rewrote "k-of-n is not included" in [rpo.md](./rpo.md)
- [x] Change: allow `replication: "sync"` on a `replicas` role. `role_rule` in `loss.rs` gets 2 rows that count units that lost data (`QuorumKept`, `QuorumLost`). A ring that lost data does not wait for a restore (`lost` in `recovery.rs`). The sample `samples/replicas/ring-rpo.infra`
- [x] Verification: `prototype/distributed/*/probe-rpo-replicas.infra` reproduced the 8 rows of `expected.md` and 2 added for Loki (disks of 2 members in different zones, and 2 members in the same zone). `rpo.rs` compares the loss of random rings with an enumeration of replica placements and acknowledgement sets, and checks that adding more broken items never lowers the loss. The simulation in `cross_check.rs` independently counts that a ring holding data does not wait for a restore. Replacing `needs` with `replicas`, and making a ring wait for a restore, each make a test fail
- [ ] Remaining: a write acknowledged by fewer members than the quorum is written with `acks` since P55, and a flush target with `flushes` since P57. Without them the verdict stays strong; only the second gives a warning

## P24 Dependencies that take effect after a delay

<!-- constrained-by ./delayed.md -->

In the Loki and Cortex experiment, a dependency that takes effect some time after a stop, such as a compactor or a flush to object storage, could not be written. With `soft` it stayed `degraded` forever, and with hard a restart of a few minutes counted as an outage.

- [x] Preparation: `expected.md` of the experiment holds the expectations, written before the check (Cortex D1 to D9, Loki L1 to L4). This is the reference for comparison
- [x] Design: [delayed.md](./delayed.md)
- [x] Change: `soft(X, g)` in `requires`. `Hold` in `Dep` (hard, soft, soft with a grace). The circuit makes a soft edge to `X` and a hard edge to `X@g`, where `X@g` is a copy that treats events whose `maxRepair` is `g` or less as up (`Builder::at` in `circuit.rs`). There is no new gate. `meetsRto` counts `T(X)` only when `T(X) > g`. The diagram shows a dotted line `soft 1h`. The sample `samples/delayed/`
- [x] Verification: `prototype/distributed/*/probe-delay*.infra` reproduced Cortex's 9 rows and Loki's 4 rows (Query's expected downtime of 46.2 min equals the soft value, and the grace on GCS gives the same value as hard). The time-step simulation in `cross_check.rs` checks that the circuit's `down` matches "stopped at some time" (12000 cases) and that recovery time matches. `crates/infracle-cli/tests/delayed.rs` checks failover (the term is 0 if the switchover is inside the grace, and counted once if the role is reached both hard and through a grace), `--basis sla` (a folded event is not hidden by the grace), and `meetsRpo`. I also put the grace into the models of the temporal checks (`recovers` and `tolerates`). Each of these mutations makes a test fail: reading the grace as hard, making the boundary `<`, dropping the time of a nested grace, and, in recovery time, reading the grace as hard and changing the boundary
- [ ] Remaining: the length of an outage cannot be written per scenario (override `maxRepair` in a variant). Overlap of failures at or below the grace is not counted (an optimistic first-order approximation; measured on 2026-12-31 and left as it is, [approximations](./delayed.md#approximations)). The grace counts from time 0 of the failure, so a nested grace is pessimistic. A failure beyond the limit counts in full (up to `g` extra per outage). The placement of a rescheduled pod (7c) cannot be written

## P25 One question per view

<!-- constrained-by ./diagram.md#questions -->

In the Loki and Cortex experiment, the architecture view had 120 to 265 lines and was unreadable. It expanded a role into lines from each member of the depending component to each member of the depended-on role. It also did not draw "2 of 3". The cause was that one view tried to answer both the request flow and where each component sits.

- [x] Prototype: I compared a shape with the role as a node that keeps its members (the Cortex ring went from 265 lines to 71, still unreadable) and a shape that folds the members (26 lines). On a small sample, folding a failover role made the primary's zone disappear
- [x] Design: [questions in diagram.md](./diagram.md#questions). The architecture view answers the request flow, SPOFs, and the shape of redundancy. The placement view answers what is where
- [x] Change: the architecture view folds a role that has 2 or more members and is not a failover into one node, and places it in the members' common domain. A domain that became empty is not drawn unless it is a strong SPOF. The SPOFs of folded members are written on the node. The placement view does not draw roles, services, flows, or dependency lines, adds a `fulfils` row to each component, and stacks them 6 at a time vertically with `~~~`
- [x] Verification: unit tests (folding, not folding failover, a common domain, an empty domain, the strong and weak marks of folded members, the `fulfils` row, stacking 6 at a time). Each of 8 mutations makes a test fail. On all samples, the SPOFs in the list are drawn and carry a mark (a folded member is a row of the node). I rendered the Cortex and Loki diagrams and checked them. An independent review reproduced six problems; five are fixed and pinned by tests (a role sharing a member with another role, including a failover role, is no longer folded; an emptied domain stays when it is a listed single point of failure or a drawn part is also placed in it, and an empty weak one carries its mark; a folded node names strong and weak members; a node whose members share two innermost domains is dotted to the second), each fix checked by a mutation
- [ ] Remaining: the lines of a folded role are the union of the dependencies that any member has, and which member depends on which (such as a NAT per zone) is not drawn. A node that folds a logical component placed nowhere falls outside the region. A line from a service to an external sender (`Ingest --> Prometheus` in Cortex). The order of zones is left to Mermaid. Because a folded node's lines are that union, dropping a solid line that another path reaches can hide a service's direct dependency on a role behind another role (independent review, case 6); what reaches what is unchanged. A failover role that requires a flow starting at its primary draws a line from the standby too (older than P25)

## P26 Cost

<!-- constrained-by ./cost.md -->

`avail` says how much downtime a design has, but not whether removing it pays. A second zone doubles the app servers and removes most of the downtime, and the answer depends on what an hour of downtime costs.

- [x] Design: [cost.md](./cost.md)
- [x] Change: `monthlyCost` on `Component`, `Link`, and `Network`, `downtimeCost` on `Service` (`Shape::Amount`). `Analysis::cost` returns a `CostReport`. The unavailability is the `(1 - availability) + failover term` of the `slo` line, from one helper (`unavailability` in `analysis.rs`). `infracle cost <path>... [--basis] [--bdd-nodes]` prints each model and a compare table. The sample `samples/cost/`
- [x] Verification: `crates/infracle-cli/tests/cost.rs` checks the two hand-computed cases of the design, every row of the missing-figures table, the compare table, the exit codes, and `--basis sla`. The output example in `docs/cost.md` is checked against the real output. An exact-rational test in `analysis.rs` checks `downtime = U x 730 x downtimeCost` against `avail`. Dropping the failover term, reading a missing price as 0, and a 720-hour month each make a test fail
- [ ] Remaining: no cost per incident, no cost of lost data, and usage is not modeled ([limits in cost.md](./cost.md#limits))

## P27 Field overrides

<!-- constrained-by ./variants.md#overriding-fields-b3 -->

A generated declaration can take a figure or a price only by copying its whole body into `intent.infra`, and the copy stops following the state. `cost` needs a price on every part, so a model generated from Terraform could not be priced in practice.

- [x] Design: [field overrides in variants.md](./variants.md#overriding-fields-b3)
- [x] Change: `override X { fields }` merges fields into the base declaration (`Item::Patch`, `Resolver::patch`); `Model.field_overrides` makes `drift` report a field-overridden declaration at the last override that writes a field it compares
- [x] Verification: merge in place, list replaced whole, the type kept, chains, every error row (and the dropped cases) in `crates/infracle-core/tests/variants.rs`; parser tests; rename and go to definition in `lsp_variants.rs`; in `terraform_flow.rs`, regeneration carrying a changed field through a field-overridden declaration, a pinned field reported at the name after `override`, a price-only override in a later file leaving the difference at the pin, at an `override const` or at a stale generated declaration, and `override const` keeping the old body; `compared` in `drift.rs` checked against every field of the kinds `drift` follows; a generated model priced only by field overrides has a decided total (`cost.rs`, `samples/terraform-flow/priced.infra`). Breaking the merge, the `drift` mapping, the reference to the base, or the one-clause check each fails a test

## P28 Managed data stores from Terraform

<!-- constrained-by ./terraform.md#t5-managed-data-stores -->

In the pattern experiment, a service that needs Aurora, ElastiCache or Memorystore kept `met` when the state lost a replica, because the generator did not map them and `drift` could not see them ([patterns/README.md](../prototype/terraform/patterns/README.md#gaps-found)).

- [x] Design: [T5 in terraform.md](./terraform.md#t5-managed-data-stores)
- [x] Change: the mapping, the `MemorystoreRedisStandardHa` preset, `switchover` figures with sources ([SOURCES.md](../presets/SOURCES.md#5-failover-times)), `drift` on the new roles, and `replication: "async"` without `maxLag` as a `not decided` `meetsRpo` ([rpo.md](./rpo.md#verdict)). What T5 left open is in [Interpretations in T5](./terraform.md#interpretations-in-t5)
- [x] Verification: `crates/infracle-cli/tests/terraform_datastores.rs` generates each row of the T5 table from the pattern states changed by the test. One hand-written `intent.infra` per pattern resolves against every changed state. The three experiment cases give `unmet` from the generated model alone: `survives(Orders, LoseA)` with the Aurora reader removed and with one ElastiCache node, `survives(Api, LoseZoneA)` with Memorystore `BASIC`; each is `met` on the unchanged state. `drift` reports a removed reader, a moved reader, cache nodes in one zone, a moved Memorystore replica and the type in both directions. Five deliberate breaks (primary choice, member zones, the automatic-failover gate, the drift type comparison, a missing `maxLag` read as 0) each fail a test. The pinned CLI outputs of `scripts/snap.sh` are unchanged but for `infracle presets`, with the new samples and states added

## P29 Silent inputs

<!-- derived-from ./audit-2026-12.md#a-inputs-that-drop-a-dependency-or-a-figure-without-a-diagnostic-p29 -->

The [December 2026 audit](./audit-2026-12.md) found inputs that the tool accepts and then ignores in a way that makes a verdict stronger. Each becomes a diagnostic, or the input is read as written.

Rules, decided after counting how many existing models (samples, presets, prototypes, generated fixtures) each would touch. A warning does not change the exit code, so a CI that runs `check` stays green; the point is that the input is no longer silent.

| ID | Rule | Kind | Why this kind |
|---|---|---|---|
| A1 | `maxRepair` below `mttr` on the same event, after type defaults and `override` are applied: `MaxRepairBelowMttr` at `maxRepair` | warning | 14 declarations in 7 `samples/rpo/` files write `mttr: 1h, maxRepair: 5m` for an RDS node. An error would stop them |
| A2 | `switchover` on a role, or `primary(R)` naming a role, without `mode: "failover"`: `NotFailover` at the field or the name; neither is read | warning | A generated ElastiCache role loses `mode` when the group drops to one node. An `override X { switchover: ... }` written in `intent.infra` would then become an error from a state change alone (same reasoning as `UnusedMaxLag` in P28). `fencing` stays an error. P33 may give `switchover` a meaning on k-of-n roles; the warning then narrows |
| A3 | A `Service` whose `requires` has no hard entry (none, empty, or only `soft(...)`): `NoHardRequirement` at the service | warning | The 100% figure follows from the rules. The silence is the defect |
| A4 | `estimate`, `mtbf` and `mttr` are one group. If a declaration (with its overrides) writes any field of the group, none of the type's defaults for the group apply. `sla` is not in the group | language rule | The declaration's own figures are more specific than its type's. Writing only `mtbf` then gives the diagnostic a declaration without a type would get |
| A5 | A relation constraint in a type (`in: Zone`) also requires the field: a declaration of the type with no `in` is `ConstraintViolation` at its name, whatever its `scope` | error | 0 of 418 declarations of a constrained preset type lack `in` |
| A6 | Only in a model with `resistsCompromise`. (a) `NeverConnects`: a firewall's `allows` names a component that is not compromisable and has no `forwardsTo`, or a firewall whose every guarded component (one at least) is such; or a channel's `senders` names a component, or a role whose every member, that is not compromisable (a relay never sends). A firewall allowing itself is skipped. (b) `Unattached`: a component with `guardedBy` or `forwardsTo`, a member of a role in some `forwardsTo`, or a `resistsCompromise` target, that attaches no network; channels and members of a role a channel delivers to are reached by a message and skipped. Both warnings name the field to write | warning | `type` is free text, so the rules key on structure, not on `type: "lb"` |
| A7 | A member of a `MODEL` directory is a member whatever it exports | fix | Root cause in member classification |
| A8 | The language server reads a variant's unopened base from disk and reports the base's errors at the `extends` line | fix | |
| A9 | A `MODEL` member that cannot be read (a dangling symlink) is an error | error | |

- [x] A1 to A9, one commit each, each reproduction turned into a test that fails with the fix removed
- [x] `prototype/audit/2026-12-09/avail/fuzz.py` rerun after A1, A2, A4: 0 differences (seeds 0 to 5999, none rejected)
- [x] The A table of [audit-2026-12.md](./audit-2026-12.md) names the fixing commit of each row

## P30 SLA presets that check their members

<!-- derived-from ./audit-2026-12.md#b-sla-presets-claim-more-than-the-members-support-p30 -->

Under `--basis sla` a role with `sla` folded into one event whatever its members looked like, and the members' own `requires` vanished with them.

| ID | Rule | Kind | Why this kind |
|---|---|---|---|
| B2 | A folded role is its own event and `needs` of its members (units) with their `requires` up. A member's `requires` targets are not hidden (`VacuousUnderSla`); its placement still is | semantics | The contract covers the members, not what they depend on. No sample changes output |
| B1 | A role with `slaAcross: "<level>"` folds only with `needs` 1 and members that the model does not put all in one domain of the level (a member in no domain of the level does not count against it); otherwise `SlaConditionUnmet` and its members count. Thirteen role presets set `slaAcross = "zone"` ([presets.md](./presets.md#conditions-of-a-role-sla)) | warning (`slaAcross` without `sla` is `InvalidClause`) | Every quoted page counts downtime only when all members (or the endpoint) fail, and states the zone condition. A warning keeps a generated model whose cluster shrank resolving. The first draft also put it on `ElbMultiAz`; that warned on all 9 samples that write the load balancer as one regional member, so ELB and the GKE regional control plane state the condition by type name. The review found that counting an unplaced member against the condition turned 9 generated RDS, Cloud SQL and ElastiCache audit cases from 99.95 to `not decided`, though the vendor places their standby |

- [x] The expected answers of B1 checked against the vendor pages first: the downtime definitions are quoted in [SOURCES.md](../presets/SOURCES.md#4-constraints)
- [x] `prototype/audit/2026-12-09/avail/fuzz_sla.py` rewritten from the new rule: the binary before B2 gives 28 differences on seeds 0 to 399, the new one 0 on seeds 0 to 2999
- [x] `avail`, `verify`, `cuts` and `impact` under both bases on the 164 models under `samples/` and `prototype/` (audit reproductions excluded): no output changes after B1 and B2
- [x] Each reproduction is a test that fails with its fix removed

## P30 to P34

<!-- derived-from ./audit-2026-12.md -->

- [x] P30: audit B1, B2
- [x] P31: audit C1 to C10. C4 (the state of a stopped EC2 instance) and C9 (private NAT) were confirmed against the vendors' documentation before the fix. The single-node ElastiCache group with no `preferred_cache_cluster_azs` that P29 (A5) left unresolvable is a cache in the region since C6. The repros F5 and F5b write `condition = "true"`, which Cloudflare does not document as an expression: the fix reads the documented empty condition, and a `true` rule stays a note
- [x] P32: audit D1 to D5, H1, G2. Separate errors from readings of the spec (D3) before fixing. Fix the contradiction between the table and the prose of [rto.md](./rto.md) first. Done: D1 (a `replication: "none"` standby holds no data and is not promoted while the primary keeps its copy, in every check), D2 (a member back empty serves nothing while another kept the data), D3 (a restore onto a member starts once the member is up), G2 (an attacker on a network is also on its parts). D4 (`mode: "consensus"`: a store that loses a majority's disks restores every member from one backup, [consensus.md](./consensus.md)). D5 (a ring waits for the units that kept their data while they are enough to serve, [replicas.md](./replicas.md#up-condition); of the 39 models with `destroys`, only the repro changed). `Recovery.lean` mirrors D1 to D3, and its examples cover D4; it has no rings. H1 (a primary that serves degraded keeps its failover role `degraded`, whatever the idle standbys; [degraded.md](./degraded.md#additions-to-the-language)). `Gate.level` in `Degraded.lean` reads the primary, so `level_mono` and `level_eq_up_iff` hold on circuits without failover roles, `level_not_mono` is the H1 circuit, and the count reading keeps the old theorems; `Mode::Full` is no longer monotone, and the cut sets of `.fullyUp()` stay exact. H2 and G1 need new language and moved to P35
- [x] P33: audit E1 to E3, F1. The design is in [transitions.md](./transitions.md); F2 and F3 moved to P36. Done: E1 and E2 (`switchover` on a role without `mode` and with two members or more: the members marked `primary`, as many as `needs`, serve and the others are spares, or every member serves; `mode: "failover"` keeps `needs: 1`, since `meetsRpo` and the split-brain explorer read one primary), E3 (a route hop can name a role, whose members must be on the same networks). The Lean model still has one serving member. F1 (`start(X)` in `requires` on a component or a role that switches: a component down from its own failure comes back only once `X` is up, and a takeover waits for `X`; a running component never reads it). The samples are in `samples/transitions/`
- [x] P34: audit P1 to P4, N6, X1 to X3. Done: P1 (a switchover another branch rides out costs nothing: the service must be down with the role's timed gates read as false; the audit's `sites.infra` went from 17.50 to 0.02 switchovers a year), P2 (no availability below 0), P3 (no outage of length 0), P4 (literal constraints compare numbers and durations by value), N6 (a link between a network and its ancestor leads away from the sender, whatever the order of `between`), X1 (the work runs on a thread with a 1 GiB stack: a 50,000-deep nesting checks without a crash), X2 (`tolerates` finds the first cut set without listing them, every importance comes from one pass, and `at_least` past the members is false at once: `mid_24` to `mid_30` and `big.infra` verify at once), X3 (the language server survives a huge `verifyTimeoutSeconds` and a body that does not parse, registers its watchers after the first `initialized`, refuses a rename that would capture a use, merge declarations or miss text that does not parse, and hovers an `override const` as written). A 12,000-deep `requires` chain no longer crashes but does not finish: the exact ratios of one probability grow with the depth (profiled: the time is in their gcd). The language server's deadline does stop it: every walk over a built diagram reads `Stop`, after the branches where the products on the way back up take the time (a 3 s `verifyTimeoutSeconds` answers `not decided` at 3.2 s on that chain). N4 and N7 need new language and moved to P35
- [x] P35: the design is in [failback.md](./failback.md) (H2) and [forwarding.md](./forwarding.md) (G1, N4, N7); the user took every recommended Decision. Done: H2 (`failback: <duration>`; without it a role with one serving member stays on whoever took over, each member's switchovers weighted by the time on it, from every move including those an outage of the whole service causes; checked against the exact chain with members in a shared zone), G1 (a firewall past a `type: "nat"` hop sees the NAT; the Cloudflare sample's insider now reaches the portal and the CMS through Cloud NAT), N4 (`entersAt` on a link lands a packet in a Transit Gateway route table; the AWS rule is inferred), N7 (a `type: "peering"` link delivers in the peer and forwards nothing). Left open: VPN or Direct Connect out through a NAT gateway (repro `10`, undocumented), the import of TGW route tables, failback of k-of-n roles with spares. Audit H2 (failback cannot be written: only the declared primary's failures count as switchovers), G1 (a NAT or proxy on a path does not become the source an allowlist sees), N4 (a route table chosen by the attachment traffic enters through, as for Transit Gateway inspection, cannot be written) and N7 (a network reached over a link forwards onward with its own table: peering is read as transitive). Design first. For N7, AWS documents that VPC peering is not transitive and has no edge to edge routing (a peer cannot use this VPC's internet gateway, NAT device, VPN or Direct Connect), while a transit gateway routes between its attachments by its route tables ([vpc-peering-basics](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html), [how-transit-gateways-work](https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html)): a link needs a kind, or a transit hub its own form. Whether traffic from a VPN or Direct Connect may leave through a NAT gateway is not stated in the NAT gateway pages, and the Google Cloud pages are still to be read
- [x] P36: the design is in [shares.md](./shares.md) (F2) and [ordered-failures.md](./ordered-failures.md) (F3); the user took every recommended Decision. Done: F2 (`mode: "shards"`: each member serves its own users; the figures are means over classes of users, one circuit per class, and the checks that look for a failure read the worst user, with the share it stops; checked by `prototype/shards/oracle.py` against brute force and the per-class models), F3 (`after(X, d)` in `fails` and `destroys`, `withoutStandby: "async" | "block"`; a standby still down when the primary stops missed the writes since it stopped, and `meetsRto` reads the longest outage from the event that began it; checked by `prototype/ordered/oracle.py`). Changed in the implementation: the `block` column of the design's table read a promoted standby as serving alone, against its own rule; the role needs a second member after a takeover too. `after` in `corrupts` is left out. Left open: k-of-n failback (Decision 3), unequal shares, the P35 leftovers (VPN or Direct Connect out through a NAT gateway, the import of TGW route tables). `lsp_verify`'s `a_run_past_its_deadline_gives_what_it_decided_and_stops_the_rest` is ignored under `cargo test --release`: optimized, the outage frequency finishes within milliseconds of the availability, so no deadline falls between them; it runs in the debug profile
- [x] P37: the design is in [cluster-mode.md](./cluster-mode.md); the user took every recommended Decision. Done: a role can be a member of a shards role (`fulfils` on a role), `quorum: "majority"` on a shards role, and `import terraform` declares an ElastiCache group with cluster mode as a shards role of its shards, each a failover role of its nodes placed from `node_group_configuration`, with the coverage read from its parameter group. Checked by `prototype/cluster-mode/oracle.py` against brute force. Which gate the quorum is, is an inference AWS does not document (the reading of open-source Redis Cluster, no promotion without a majority of primaries, is not offered). Left open: `verify` with `quorum` runs each failover shard's switchover count once per class (28 s with 20 shards, the BDD node cap with 90; addressed in P38); a replica added in a zone its shard already uses is not reported by `drift`; unequal shares
- [x] P38: the design is in [twin-classes.md](./twin-classes.md). Done: probabilities read in integers, k-of-n built top down, a switching role's service read from the service's diagram, the nodes no later role reads dropped between switchover counts, both figures of the switchover rows read from one build, and classes whose shards are alike but for their names read once through a renaming checked on their circuits. `verify` with `quorum` and 90 shards takes 8.7 s (the node cap before); no figure of any model changed
- [x] P39: the design is in [failback.md](./failback.md#roles-that-need-several-members-p39); the user took every recommended Decision. Done: a role with `needs` members marked `primary` and spares moves between sets of `needs` members as failover roles move between members, each set's switchovers weighted by its long-run share; `failback` on such a role brings the primaries back with one failback per event. Checked by `prototype/failback/ctmc.py` with up to 5 members needing 2 to 4 and by the brute force over random models. Changed in the implementation: the cap stays at 256 sets, where the exact solve takes minutes (247 s at 252), and a failback costs only when the spares took every slot the event stopped. Of all models only `samples/transitions/k8s.infra` changed: its term is the same, and the spare's share of it is no longer 0. Left open: lumping alike members to lift the cap
- [x] P40: the design is in [shares.md](./shares.md#unequal-shares-p40); the user took every recommended Decision. Done: `fulfils: share(R, w)` weighs a member of a shards role, each class of users by the product of its members' shares, an orbit of twins by its classes' total; the ElastiCache import writes `share(<group>, <slots>)` on uneven slots, and `drift` compares each shard's share with its slots within one slot. Checked by `prototype/shards/oracle.py` with weights, 200 of 200. Changed in the implementation: shards are compared in order of size, only when the model and the state have as many; the oracle rounds a share half up, as the CLI does. Of all models only the hint of a malformed `fulfils` changed
- [x] P41: the design is in [tgw-route-tables.md](./tgw-route-tables.md); the user took every recommended Decision. Done: a `Link` with `partOf` and no numbers fails with its network and is no event; `entersAt` takes a list and lands in every entry under the end crossed toward; the route value `drop` falls to no broader key and makes a flow `Unreachable` with `dropped at`. The import decides each Transit Gateway on its own resources and writes one with tables of its own as the gateway `Network`, a table `Network` per zone and an attachment `Link` per zone, the routes read by longest prefix; `drift` compares tables and attachments. Checked by `prototype/terraform/patterns/p41-checks/run.sh`, written before the implementation, which matches both expectations exactly. Changed in the implementation: zone copies share their resource's address and differ by label, a table no attachment uses is a note, and a subnet route's partial overlap stays a note ([Implemented](./tgw-route-tables.md#implemented)). Of all models and states only the two TGW patterns changed. Left open: the inspection pattern
- [x] P42: the design is in [edge-to-edge.md](./edge-to-edge.md); the user took every recommended Decision. Done: a packet that came over a link with `type: "vpn"` or `"directconnect"` is not sent through a hop with `type: "nat"` until it has crossed some other hop. A role hop drops only its NAT members. The rule applies to Google Cloud's types too. `paths`, `cuts`, `avail` and `compromise` read it through one walk over (network, came over an edge link). Checked by `prototype/forwarding/walks.py`, written before the implementation: `flow diffs 0` on 1,000 models. Changed in the implementation: the repro `10` writes its line with no `type`, so the tests add one, and the file stays as it is. No other model changed. Left open: the internet gateway after an edge link, VPN connections on a transit gateway in the import, and a role of a NAT and another member, which `avail` reads as up while only the NAT is ([Implemented](./edge-to-edge.md#implemented); done in P43)
- [x] P43: the design is in [edge-to-edge.md](./edge-to-edge.md#a-role-of-a-nat-and-other-members-p43); the user took every recommended Decision. Done: after an edge link, a path through a role hop with a NAT member needs the role and `k` of its members that are not NATs (its carriers), `k` the role's quorum, written once per set of `k` carriers; `paths` writes the set after the role, `Egress[ProxyB, ProxyC]`, and fewer carriers than `k` is a dead end. `Path::elements` adds the carriers, so `avail`, `cuts`, `impact`, `meetsRto` and the dependency check follow without change. `compromise` is unchanged: one carrier lets a packet through. Checked by `prototype/forwarding/carriers.py`, written before the implementation: `diffs 0` on 1,000 models (seed 7) and on 300 each for seeds 1 to 5; `walks.py` strips the bracket and still reports 0 diffs. No model under `samples/` or `prototype/` changed. Roles with `replicas`, `mode: "shards"` or `quorum` read as before (Decision 4). Left open: a switching role whose primary is the NAT reads as carried while the NAT still serves (Decision 3; [Implemented](./edge-to-edge.md#implemented-1))
- [x] P44: the design is in [permissions.md](./permissions.md); the user took the recommended Decisions but two: a grant lifts the granted set's denies (Decision 4), and the Terraform import is the next stage (Decision 6). Done: `PermissionSet` (`allow`, `deny`, `trusts`), `Component.runsAs` and the check `cannot(X, deed, target).from(N)`. `compromise` prints what each set comes to hold, read, write and delete and every `cannot` with a chain; `verify` prints the verdicts; `--smt2 DIR` writes the queries. Each subject is one formula over batsat (pure Rust, MIT), unrolled over 2n rounds. Checked by `prototype/permissions/oracle.py`, written before the implementation: `diffs 0` on 4,000 models over four seeds; z3 gives the CLI's answers to all 14,194 queries of the samples and 200 random models. No existing model changed but for two lists of names that gain `runsAs` and `cannot`. Left open: the Terraform import reads no IAM yet (next), and `compromise` does not yet combine stolen credentials with network takeovers ([Implemented](./permissions.md#implemented))
- [x] P45: the design is in [iam-import.md](./iam-import.md); the user took every recommended Decision. Done: `import terraform` writes a `PermissionSet` per IAM role, IAM user and service account, an identity per outside principal (another account, an identity provider, a person, an account with no resource), and `runsAs` on instances, functions and services, by an action table of AWS actions and GCP permissions. One table of 14 whole AWS managed policies replaces S3b's. `drift` compares `allow`, `deny`, `trusts` and `runsAs` only for a model with a `cannot`. Checked by `prototype/terraform/patterns/p45-checks/`, written before the implementation: both clouds equal to the expected sets and verdicts. The eight states with IAM changed, each diff reviewed; `compromise` on them gains set blocks and no verdict changes. Left open: compute that runs as a role but is not modeled (ECS, EKS IRSA), unread conditions and boundaries (notes), and joining an identity with the external component of S3b or S3c ([Implemented](./iam-import.md#implemented))
- [x] P46: from the [permission audit](./audit-permissions-2026-12.md#decisions-taken-2026-12-20), the permissions the import dropped silently. Done: `rds-db:connect` is matched against the instance's database users (`dbuser:<resource id>/<user>`, Aurora's cluster id), an Allow on some user and a Deny only on every user; `aws_iam_policy_attachment` attaches to its roles, users and groups; `principal://` and `principalSet://` members are identities, one per member; one note per set names the services with no row and the GCP roles that hold no permission of the table, and a managed policy that gives nothing says so; a project named by number is read through `google_project`; the `_iam_policy` types of Cloud Run v2, functions and instances are read; the warnings `VacuousSubject` and `HeldFromStart`, with no verdict changed. Checked by tests written first (15, failing on `bd08371`) and the audit probes: `aws-40`, `aws-70`, `gcp-23` and `gcp-34` agree with the real verdict, `aws-41` and `gcp-07` unchanged; `p45-checks` equal; `oracle.py` `diffs 0`. Eight states gain notes and nothing else; of 5,280 runs on the models, five differ, all `core/c1.infra` by the two warnings. Left open: the meaning of `grant`, scope and folder IAM (P47); S3 and the other stores not modeled, so `aws-94` stays `met` with a note; S3c's senders do not read project numbers or federated members ([Implemented](./iam-import.md#implemented-in-p46))
- [x] P47: the design is in [grant-scope.md](./grant-scope.md); the user took every Decision as the memo lists it ((c) for 2, (b) for 12, (a) for the rest). Done: `grant` adds `any("*")` within the target's scope and lifts nothing; the deed `revoke` lifts a set's own deny, a `Policy` or a `Guardrail`; `Account` with `partOf` and `account` scope every pattern; a same-account trust is enough on its own; `anyone` and created sets (`createdBy`); `grant` on an account. The import writes a `Policy` per document that keeps a deny, the `Account` declarations, folder and organization IAM, created principals, `IdentityAnyone`, joins the outside identities with S3b's and S3c's external components, requires `actAs` for GCP takeovers, reads `iam:PassedToService`, and gives nothing for `getOpenIdToken`. Checked by `prototype/permissions/p47/`, written before the implementation: `oracle.py` `diffs 0` for both the P44 and the new syntax on 1,000 models at seeds 4242 and 7 (and `P47_NO_RULE` `diffs 0` against the binary before); `checks.py` 32 flips, 31 controls, 7 agreements, failures 0; `run_p45.sh` and `run_core.sh` as expected. The audit probes go from 11 optimistic, 10 pessimistic, 55 agreeing to 7, 8, 63 (`t_aws.py`), and from 12, 6, 32 to 6, 2, 42 (`t_gcp.py`); `t_aws2.py` from 1, 3, 2 to 1, 0, 5 with `aws-91` corrected to `unmet` (Decision 13). Thirteen imported states changed, each class reviewed; the old `prototype/permissions/oracle.py` is retired into `P47_NO_RULE`. Left open: the guardrail import (SCPs, boundaries, GCP deny policies), the components of a state with no IAM carry no `account`, and the cross-account filter of resource policies ignores the other principal's denies ([Implemented](./grant-scope.md#implemented))
- [x] P53: the design is in [guardrail-import.md](./guardrail-import.md), with its checks in `prototype/permissions/guardrails/`; the user took every recommended Decision and asked that identity-policy denies follow Decision 16. Numbered after P52, the highest stage in use, and run before P48 to P52 at the user's request (2026-12-21). Done: `import terraform` reads a permissions boundary as a `Guardrail` with an `allow` ceiling (one forced at creation makes its own created set); an organization's structure as `Account`s, each SCP and RCP attachment as one guardrail per member account and principal-condition group, SCP ceilings where every SCP of a level is listed, and `managedFrom` from the management account and the delegation policy; each readable GCP deny rule as a guardrail over its parent, lifted by the organization's deny administrators. A deny, of a guardrail or of an identity policy, denies a deed only when it covers every action that gives it. `--guardrails STATE...` reads those from other states with their IAM, read by the same rules, and `drift` compares guardrails by address and label for a model with a `cannot`. Checked: `checks.py` 19 flips, 22 controls and the drift check, failures 0; `--today` failures 0 on `751bdd0`; `--selfcheck` 19 wrong-import checks, failures 0 on both binaries; P47's `oracle.py` `diffs 0` on (A) and (B) at seed 4242, `checks.py`, `run_p45.sh`, `run_core.sh` and `p45-checks` unchanged; the audit's `t_aws.py` from 62, 8, 6 to 63 agreeing, 7 pessimistic, 6 optimistic (`aws-67` now agrees), `t_aws2.py` and `t_gcp.py` unchanged. Of 38 imported states, five changed, all by Decision 16 on identity denies (one note and a `deny` that loses `write` on a queue), and every tracked generated file already matches. Changed in the implementation: three wrong files redeclared too little and now encode the whole rejected option, and `--guardrails` reads the extra states' IAM (both by the coordinator's ruling). An AWS principal now creates roles and users only in its own account (a fix to P47, which reached the created sets of every account the state names). Left open: the IAM of resources the extra states hold is not read ([Implemented](./guardrail-import.md#implemented))
- [x] P48: implemented as designed in [managed-templates.md](./managed-templates.md) ([Implemented](./managed-templates.md#implemented)); the user took every recommended Decision on 2026-12-21. The crate reads 1,671 AWS managed policies and a projection of 2,444 GCP roles as generated tables, with dates on the generated file's first line; the action table is retagged and checked against a pinned service reference; 13 AWS actions and 6 GCP permissions are new rows, with Google's two default-grant agents. Checks: `templates/checks.py` failures 0 (and `--today` 0 on `07e1764`, `--selfcheck` 0 on both), `o6.py` problems 0, `quotes.py` all found, guardrails, P47 (oracle diffs 0), P45 checks as expected; audit probes 67, 7, 4 (`t_aws.py`) and 45, 2, 3 (`t_gcp.py`), as predicted. The memo's pgsecure pinned row was corrected (the APIs agent holds nothing there, per Decision 12).
- [x] P49: design done, every recommended Decision taken (2026-12-22): [sat-performance.md](./sat-performance.md). The permission checks stay on batsat (the user's decision of 2026-12-20). Measured on `95a23c2`: building the formula, not solving it, takes 75 to 100% of the time in every shape but one; the rounds run to their bound because the fixpoint test compares literals; host work repeats `n²` lookups per round. Chains are read from one model, and 11% of the oracle's models print another chain under a randomized solver, so the `cannot` formulas keep their clause stream (Decision 1 (a)). Prototypes, all byte-identical on 6,292 models: host work removed (`verify` on a chain of 400 sets from 237 s to 2.6 s), rounds stopped by a SAT check and goals read from models for the set blocks (`compromise` on `audit-sparse` 100 from 75.8 s to 1.3 s). The language server runs no `cannot` check (Decision 6). Checks in `prototype/permissions/perf/`: `baseline.tsv`, `perturb.py`, `targets.py`. Implemented as taken ([Implemented](./sat-performance.md#implemented)): every subject drops the host work; a `cannot` keeps its formula and chain; a set block stops its rounds by one solve per round and answers its goals together; `<Set>.smt2` holds those queries and one per goal; the language server runs every `cannot` under its deadline. 0 of 12,584 `compromise` and `verify` rows differ, every `--smt2` difference is in a set file, z3 agrees on 16,728 queries, `perturb.py` finds 0 changed answers, and every budget of `targets.py` is met. Left open: `compromise` on chains of 400 sets (about 110 s under every option)
- [x] `lambda:AddPermission` (2026-12-22): found in the P50 design and fixed ahead of it. It gives `read`, `write` and `delete` on the function, as `sqs:AddPermission` does on a queue, so a caller who may only add a permission is read as able to take the function and its role over. A `Deny` on the function covers a deed only when it also names `lambda:AddPermission` (P53, Decision 16). `lambda:PutResourcePolicy` alone still gives nothing: on a function it also requires `AddPermission` and `RemovePermission` ([iam-import.md](./iam-import.md)).
- [x] P50: design done, every recommended Decision taken (2026-12-22): [data-policies.md](./data-policies.md), with 15 Decisions and a split into P50a to P50e. **P50a and P50b are implemented** ([Implemented](./data-policies.md#implemented-p50a-and-p50b)): stores as components, their policies, public access and lists, `grant` and `shareable`, and Cloud Storage. **P50c is implemented** ([Implemented](./data-policies.md#implemented-p50c)): `admits` from key policies and KMS grants, and `encryptedWith`. **P50d is implemented** ([Implemented](./data-policies.md#implemented-p50d)): `unlocks`, the copy a restore makes, and the Data API. **P50e is implemented** ([Implemented](./data-policies.md#implemented-p50e)): Google Secret Manager and Cloud KMS, customer keys on Google components, and the Cloud SQL logins, service account keys and HMAC keys a secret holds. Stores are plain components; `grant`, `shareable`, `admits`, `encryptedWith` and `unlocks` are new on a component. The design changes earlier Decisions on resource-policy denies, the queue and topic policy rows, `aws_lambda_permission`, and the restore and Data API rows. Checks are in `prototype/permissions/datastores/`. It also found that `lambda:AddPermission` and `lambda:PutResourcePolicy` give nothing today although they let a caller take a function over.
- [x] P51: the design is in [compute-roles.md](./compute-roles.md), with its checks in `prototype/permissions/compute/`; the user took every recommended Decision on 2026-12-24. Seven sub-stages, P51a to P51g. P51a is done: the new rows on EC2 instances, a note on each resource that names a role, and one on the actions a set holds. P51b is done: ECS services and task definitions, Auto Scaling groups, CodeBuild projects, CloudFormation stacks, Glue jobs, Batch job definitions and Step Functions machines are components with `runsAs` and the rows that put code into them ([Implemented (P51b)](./compute-roles.md#implemented-p51b)). P51c is done: managed instance groups, Cloud Run jobs and Composer environments are components too, and what names no account runs as the Compute Engine default service account, which is read as an Editor of its project ([Implemented (P51c)](./compute-roles.md#implemented-p51c)). P51d is done: EKS clusters and node groups, and GKE clusters and node pools, are components that run as the roles or accounts of their nodes and as the identities of their pods, and whoever administers a cluster writes it ([Implemented (P51d)](./compute-roles.md#implemented-p51d)). P51e is done: whoever gets into the compute reads each secret that is injected into it and holds each login that is there in plain text, and so does whoever may describe it for the second ([Implemented (P51e)](./compute-roles.md#implemented-p51e)). P51f is done: that compute has its networks and firewalls, sends messages, and is compared by `drift` ([Implemented (P51f)](./compute-roles.md#implemented-p51f)). P51g is done: compute has a `codeFrom`, the buckets and the repositories of images that its code comes from, and whoever writes one of them writes the compute; repositories of ECR and Artifact Registry are components ([Implemented (P51g)](./compute-roles.md#implemented-p51g)). The speed of Decision 9, which comes before P51b, is implemented ([sat-performance.md](./sat-performance.md#implemented-p51)), with [Decision 8](./sat-performance.md#decision-8-the-formula-of-a-check-whose-rounds-do-not-end) there for the two largest rows. Whether Compute Engine asks for `actAs` on a group is not tested, and a note says so (Decision 12).
- [x] P51h (2026-12-26): two false `met`s without a note that P51 left. Whoever empties and deletes a bucket that holds code writes it, since anyone may take its name, and a bucket has in its `codeFrom` what DataSync and Storage Transfer Service copy into it ([Implemented (P51h)](./compute-roles.md#implemented-p51h)).
- [x] P52a (2026-12-26): a pattern as the subject of a `cannot` with `.except`, `both(...)`, `.besides`, the list of who reaches the target, and `compromise --who` ([Implemented (P52a)](./permission-questions.md#implemented-p52a)). No verdict, output or `--smt2` file of an existing model changes. Two rules of the memo were wrong and are [corrected](./permission-questions.md#two-corrections-of-this-memo): a component that runs as a created set is a subject, and `unmet` of `can` (P52c) is asked for every possible account.
- [x] P52b (2026-12-28): the marks `.uncertain()`, `uncertain(X)` and `marked: true` in the language. `import terraform` marks each right that a state does not prove and each denial that may hold, and writes `UnreadGuardrails` and its like for what no state shows. `drift` compares the marks ([Implemented (P52b)](./permission-questions.md#implemented-p52b), [iam-import.md](./iam-import.md#marks-p52b)). No verdict, output or `--smt2` file of an existing model changes. `can`, which reads the marks, is P52c.
- [x] P52c (2026-12-28): the check `can(X, "deed", T)`, which is `met` only when every place and target works whatever the import did not know, and otherwise says what it rests on; `noUnseenDenials` on an `Account`, the short way to say that no denial is missing that no state shows ([Implemented (P52c)](./permission-questions.md#implemented-p52c)). `sqs:PurgeQueue` no longer proves `delete`. Seven rules of the memo would have given a false `met` and are [corrected](./permission-questions.md#corrections-of-this-memo-by-p52c). The claim does not settle a guardrail or a policy of which the state holds [a trace](./permission-questions.md#a-trace-in-the-state). A generated file gains `unseenIn` and has to be imported again for `import --check`.
- [x] The policies of functions and build projects (2026-12-28), ahead of P52d: `aws_lambda_resource_policy` and `aws_codebuild_resource_policy` were not read, so `cannot` was `met` for whom they alone let in ([data-policies.md, Decision 8](./data-policies.md#decision-8-a-functions-resource-policy)). `codebuild:PutResourcePolicy` is `read` of the project, as its caller may share it. Open: a `Deny` in them protects nothing yet.
- [x] P52d (2026-12-28): `can(...).during(Scenario)` and `requires` on a `PermissionSet`: whether an access works in the outage it is for ([Implemented (P52d)](./permission-questions.md#implemented-p52d)). It departs from the letter of Decision 5 in two places, which the user confirmed on 2026-12-28: a target that is down, and what the import wrote without `requires`.
- [x] P52e (2026-12-28): `resistsCompromise(T, n).withPermissions()` and `cannot(X, "deed", T).withFootholds(n)`: what a credential reaches together with a foothold ([Implemented (P52e)](./permission-questions.md#implemented-p52e)). One closure over the rules of both checks, searched by sets of holes. It departs from Decisions 9 and 10 in [eight places](./permission-questions.md#departures-from-decisions-9-and-10), each of which would give a false `met`, for the user to confirm. No verdict, output or `--smt2` file of a model without the methods changes.
- [x] P52: the design is in [permission-questions.md](./permission-questions.md), with its checks in `prototype/permissions/language/`. The user took every recommended Decision (eleven) on 2026-12-26. Stages: P52a (patterns, `.except`, `both`, `.besides`; done, above), P52b (marks for what the import does not prove; done, above), P52c (`can`; done, above), P52d (`.during`; done, above), P52e (the join with `resistsCompromise`; done, above).
- [x] P54a (2026-12-29): calls in the language and in both compromise checks: a channel may deliver to a relay and a relay may forward to a channel, `sendersUnread`, and `not decided` where a `met` rests on nobody calling an imported function, until `noUnseenCallers` ([Implemented (P54a)](./callers.md#implemented-p54a)). The user confirmed its departures from the memo on 2026-12-29.
- [x] P54b (2026-12-29): `import terraform` writes who may call an AWS Lambda function, by a URL, a permission or a right, as a channel, and `sendersUnread` where the state shows a caller in part ([Implemented (P54b)](./callers.md#implemented-p54b)). The user confirmed its departures from the memo on 2026-12-29.
- [x] P54c (2026-12-29): `import terraform` writes who may call through Amazon API Gateway: a channel for each kind of authorization of an API, which delivers to functions, queues, topics, VPC links and load balancers, and a trace where something is not read ([Implemented (P54c)](./callers.md#implemented-p54c)). The user confirmed its departures from the specification on 2026-12-30.
- [x] P54d (2026-12-30): `import terraform` writes who may call a Cloud Run service or function, reads the publishers of Pub/Sub topics as strictly, and reads serverless endpoint groups behind a load balancer ([Implemented (P54d)](./callers.md#implemented-p54d)). The user confirmed its departures and the [changed verdicts](./callers.md#changed-verdicts-of-p54d) on 2026-12-30. The second reading, `prototype/callers/gcp.py`, finds no wrong `met` on 40000 random states.
- [x] P54: the design is in [callers.md](./callers.md), with `prototype/callers/probe.py`. The user took every recommended Decision (eight) on 2026-12-29. Stages: P54a (language and checks), P54b (AWS functions), P54c (API Gateway and load balancers), P54d (Google Cloud).
- [x] P55 (2026-12-30): what requires a flow requires its end ([network.md](./network.md#what-requires-a-flow)); the warning `QuorumUnstated` and the fields `interchangeable` and `acks` on a role ([replicas.md](./replicas.md#language-additions)). The user took all three as recommended on 2026-12-30. Verdicts of the tracked models: one wrong `met` of the Loki experiment is `unmet`, and in 14 Cortex models the SLO of `Alerting` is `not decided`, since its end `PagerDuty` has no figure. The far ends of the samples in `samples/network` now have `estimate: 100`, which keeps their figures. The user confirmed on 2026-12-30 what was added to the plan: the end counts for `requires` of a permission set too; a node of one shard stands for the whole shards role; `FlowEndNotCounted`; no `QuorumUnstated` for a role with `switchover`; `drift` counts the end of a flow as an edge of a role; the Cloudflare import writes `interchangeable`; and the samples' `estimate: 100`.
- [x] P56 (2026-12-30): what requires a flow requires its start as well as its destination ([network.md](./network.md#what-requires-a-flow)). A prototype counted an external start too: 13 Cortex models lost the SLO of `Ingest` for want of a figure of `Prometheus`, a sender and so a user. The user took the form that leaves external starts out. Of the 178 tracked models that load, one verdict moves with it, in `samples/network/shop-network.infra`, whose servers now have `estimate: 100`. The user confirmed on 2026-12-30 what was added: the start counts for `requires` of a permission set too, a `scope: "global"` start counts, a start that needs the dependant gives `FlowEndNotCounted`, and the sample's figures.
- [x] P57 (2026-12-31): `flushes` on a backup says whether the role's data moves into it or is copied, and the warning `FlushUnstated` asks on a ring ([replicas.md](./replicas.md#data-loss)). The user took the field as recommended on 2026-12-31, over reading every backup of a ring as a flush, which would give `unmet` for a snapshot of etcd too. One verdict of the tracked models moves, `meetsRpo(Ingest, LoseBucket)` of `samples/replicas/ring-rpo.infra`, from `met` to `unmet`. The checks of P41 run with the tests (`crates/infracle-cli/tests/terraform_tgw_checks.rs`); P55 had changed their cut sets unnoticed. The user confirmed on 2026-12-31 what was added: no other backup bounds the loss of a flush target, a replicated bucket included; `flushes: true` counts on a role without `replicas` too, which gets no warning; `flushes` is of the component, not of each role it backs up; and on a component that backs up nothing it is `UnusedBackupClause`.
- [x] P58 (2026-12-31): `import terraform` gives a backend service whose endpoint group names no service (`url_mask`, or a name that is null) each service that it may be of, and needs them all ([callers.md](./callers.md#load-balancers-in-front-of-a-service)). `check` rejected such a model before. The user took this form on 2026-12-31 over one of them (a wrong `met`) and over shards (an even share that the state does not give). No tracked state has such a group, so no import changes. Google's pages on URL masks, read on 2026-12-31 after the stage, agree with what it rests on; they also show a wrong `met` for named groups of two regions, which P59 fixes. The user confirmed on 2026-12-31 what was added: with another group or instances beside such a group every member is needed; the load balancer forwards where one candidate is open to anyone, so a private one behind it may read as reached; Identity-Aware Proxy leaves a trace on every candidate; and one candidate alone is the member with `needs: 1`, without a note.
- [x] P59 (2026-12-31): `import terraform` writes `needs: 1` on a backend service before serverless groups of several regions only where the state shows outlier detection or Cloud Run service health, and otherwise needs each region ([callers.md](./callers.md#load-balancers-in-front-of-a-service)). Outlier detection counts for as many regions as its `max_ejection_percent` covers. Checked against a reading of the rule by an agent that did not see the code: 8000 random states without a dangerous difference, in about 50 of which the load balancer leaves a region; the tests find each of 22 planted mistakes. It wrote `needs: 1` always, so a check that stops the service of one region was `met`. The user took this form on 2026-12-31, and confirmed the same day what was added to it: the share of outlier detection, and none that is not given; no failover with Identity-Aware Proxy on; no service health with traffic to a named revision, a tag, a mask, a function or a backend that the state does not have; with several containers the probe on the one with `ports`; and a cross-region internal load balancer as one that can leave a region. No tracked state has such a backend service.
- [x] P60 (2026-12-31): the warning `QuorumUnstated` asks of a plain role with `needs` of 2 or more that serves without two or more of its members, where it asked up to half of them ([replicas.md](./replicas.md#language-additions)). A ring of 3 replicas and quorum 2 written as `needs: 4` of 6, or `needs: 3` of 5, had a wrong `met` without a warning. No verdict changes. Measured on the 1370 tracked models and the imports of 36 states: 12 warnings, 11 before; none of them has a group of workers such as 4 of 6, which gets one now. `import terraform` writes `interchangeable: true` by the same condition for a Cloudflare pool, and for the regions behind a Google Cloud backend service, which P59 had left with the warning. The user took this form on 2026-12-31, and confirmed the same day what was added to it: the warning names `mode: "consensus"` only where `needs` is exactly a majority.
- [x] P61 (2026-12-31): the import of a subnet whose network is a data source or in another state, and of a backend service that sends to the Internet, passes `check`, and a load balancer requires the buckets behind it ([terraform.md](./terraform.md#what-a-state-only-names)). Found by importing a public configuration of two regions. The user confirmed on 2026-12-31: a part with a public address in such a network is read as on the Internet (since P62 for an attacker only, `uncertain(Internet)`); the names `Outside…`, also for the peer of a peering that a subnet names; `drift` does not see a subnet that moves between such networks; a load balancer stops with its bucket, whatever Cloud CDN keeps; several endpoints of a group are one component
- [x] P62 (2026-12-31): one reading of an AWS subnet whose route table, internet gateway or self is in another state, for `aws_instance`, `aws_lb`, RDS, Aurora and the compute of P51 ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). They were read as reached by nobody, a false `met`. What is not known is written `attaches: [uncertain(Internet)]`, a mark of the language that an attacker uses and no flow does ([network.md](./network.md#attachments-that-may-be-missing)). The user chose the mark on 2026-12-31. The user confirmed on the same day: that an external IP on Google Cloud has the mark too, that a public address of an `aws_instance` narrows nothing and is no drift, that a flow of an ECS service over the assumed `Internet` is `Unreachable`, and that a file generated before the mark is drift
- [x] P63 (2026-12-31): a load balancer whose subnets are in another state may be on each network of its VPC, so an attacker gets through it to what is behind it ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). It was on none, a false `met`. No flow is judged otherwise. The user confirmed on the same day: without a known VPC, it may be on each one of the account and the Region; an internal load balancer has the same marks, but for `Internet`; a file generated before this is no drift
- [x] P64 (2026-12-31): an EC2 instance whose subnet is in another state may be on each network of its VPC, so an attacker who takes it over goes on from there ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). It was on the Internet alone, a false `met`. No flow is judged otherwise. The user confirmed on the same day, as for P63: without a known VPC, it may be on each one of the account and the Region; a file generated before this is no drift
- [x] P65 (2026-12-31): a flow uses no network that the import only assumes ([compute-roles.md](./compute-roles.md#how-an-unknown-network-is-read)). A scenario that stopped the NAT of an ECS service whose subnet is in another state was met. No verdict about an attacker changes. The user confirmed on the same day: a flow of a part whose subnet is not known is an error until an `override` writes it; the marks are on the compute of Google Cloud, Batch and EKS too; a file generated before this is drift; so is an `override` that leaves out a network that all hosts of a task share
- [x] P66 (2026-12-31): a public database whose subnets are in another state may be on each network of its VPC, so an attacker there gets to it ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). It was on the Internet alone, a false `met`. The user confirmed on the same day: what changes is the way to the database, which nobody takes over; a database without a public address and a cache keep no `attaches` there, and a check of one is `not decided`; a file generated before this is no drift, and has to be imported again
- [x] P67 (2026-12-31): a NAT gateway whose subnet is in another state is on that subnet, declared by its id, and an attacker behind it goes on to the Internet ([terraform.md](./terraform.md#what-a-state-only-names)). The import did not pass `check`. The user confirmed on the same day: a flow out through such a gateway is `Unreachable` until an `override` writes `Internet`; its zone has to be written too, which `drift` reported until P69; a gateway with neither a subnet nor a VPC stays an error
- [x] P68 (2026-12-31): an attacker on a subnet whose default route is in another state gets out by the gateways of its VPC ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). The route is written `uncertain(...)` ([network.md](./network.md#routes-that-may-be-missing)), a mark that the language did not take in `routes`. The verdict was a false `met`. The user confirmed on the same day: more checks are a false `unmet` until an `override` writes the route; a gateway that the state does not hold appears in the model and in the diagrams; a default route to a transit gateway, a network interface or a VPN gateway in another state is still read as no way out; an editor completes nothing inside `routes`, as before; a file generated before this is no drift, and has to be imported again
- [x] P69 (2026-12-31): a model may write the zone of a NAT gateway, a standby or a cache node that the state does not hold ([terraform.md](./terraform.md#a-zone-that-the-state-does-not-hold)). `drift` reported it, so the model that sees the loss of the zone failed the check. No import and no verdict changes. The user confirmed on the same day: a standby or a cache node has to write the subnets of its zone too, where the state holds them; the `label` of the zone has to be its real name; a role with one more member written by hand takes no such zone; a load balancer whose subnets are in another state takes none
- [x] P70 (2026-12-31): the nodes of an ElastiCache group without shards are in the zones that the provider reads back ([terraform.md](./terraform.md#t5-managed-data-stores)). They were in the region where the configuration asked for no zones, so a group with both nodes in one zone survived the loss of it, a false `met`. The user confirmed on 2027-01-01: the zones that were asked for count only for a node that the provider leaves out; a file generated before this is drift where the state names the zones; without automatic failover the first node is read as the primary, with a `// note:`
- [x] P71 (2027-01-01): an ElastiCache group without automatic failover is in the zone of each of its nodes ([terraform.md](./terraform.md#t5-managed-data-stores)). The first node was read as the primary, so after a promotion the loss of the real zone was a false `met`. `drift` takes the one zone of whoever knows it. The user confirmed on the same day: the loss of a zone without the primary is a false `unmet`, and the figures count it; a flow to the node is `NotAttached` until an `override` writes the zone and the subnet of the primary; a file generated before this is drift; a node whose zone the state does not hold may be the primary unseen
- [x] P72 (2027-01-01): the standby of a Multi-AZ RDS is in each zone of its subnet group but the primary's, where the state does not settle which ([terraform.md](./terraform.md#decisions)). It was in the region, or in the one zone that was there when the state held only a part of the group, so the loss of its real zone with the primary's was a false `met`. The user confirmed on the same day: the loss of the zone of the primary with a zone that the standby is not in is a false `unmet`, and the figures count it; an attacker reaches the standby from each subnet that it may be in; a flow to the standby is `NotAttached` until an `override` writes its zone and subnet, where the state holds a part of the group; a file generated before this is drift where the group has three zones or more
- [x] P73 (2027-01-01): an attacker on a subnet whose default route goes to a Transit Gateway, a network interface or a VPN gateway that the state does not hold goes on by it ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)), to the Internet and to each VPC that the state shows on that Transit Gateway. The verdict was a false `met`. The hop is `uncertain(...)`, so no flow uses it. The user confirmed on the same day: more checks are a false `unmet`, because the tables of the gateway are not known; an `override` that writes the route without the mark lets a flow through to each VPC that the gateway is on; a part with a public address in such a subnet is read as not reached from the Internet; the interface of a NAT instance is not tied to the instance; once the state holds the target, the verdict may be a false `met` again; a file generated before this is no drift, and has to be imported again
- [x] P74 (2027-01-01): an attacker goes on by a route such as `10.0.0.0/8` to a Transit Gateway that the state does not hold, to each VPC or subnet of the state on that gateway that the route is the longest prefix for ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). The verdict was a false `met`. No flow uses the hop, as in P73. The user decided on the same day that a VPC that nothing in the state shows on the gateway stays out, and is listed as not seen: to count it turned twice as many checks into a false `unmet`. The user also confirmed: a few more checks are a false `unmet`; a flow over a peering is `Unreachable` for a subnet that a longer prefix sends to the gateway; once the state holds the gateway, the verdict may be a false `met` again; a file generated before this is no drift, and has to be imported again
- [x] P75 (2027-01-01): a target that the state holds closes the way of an attacker only where the state shows that it does, and the targets that were not read, such as a firewall endpoint, have a hop too ([terraform.md](./terraform.md#routes-that-the-state-does-not-settle)). Both verdicts were a false `met`. A Transit Gateway in the component form takes a route by longest prefix, for flows too. A part with a public address behind a firewall endpoint may be on the Internet. The user decided on the same day that the table of a Transit Gateway in the state is taken to show every route, and that routes held only by another state are listed as not seen: to read each table as not known would make every setup that separates VPCs by a Transit Gateway a false `unmet`. The user also confirmed: with only the default route table, a flow goes by a broader route such as `10.0.0.0/8`, and a file generated before this is drift there; any other file is no drift, also one that says `drop`, and has to be imported again; a part behind a firewall endpoint may be a false `unmet`; so may a way out to the Internet, until an `override` settles it; the generated file of a large setup grows (360 subnets: from 100 KB to 440–830 KB)
- [x] P76 (2027-01-01): a part of Cloud SQL, ElastiCache or Memorystore whose zone the state does not name is in each zone it may be in ([terraform.md](./terraform.md#a-part-whose-zone-the-state-does-not-hold)). It was in the region, so `survives`, `meetsRto` and `meetsRpo` of the loss of its zone were a false `met`. Where the vendor keeps the parts apart and no zone is known, the last part stays in the region, so the loss of one zone leaves it. The user decided on the same day that the loss of two zones stays a false `met` there, where no zone is known: to put every part in every zone would make the loss of any one zone a false `unmet` for each such store. The user also confirmed: a file generated before this is drift where a part has no zone; the loss of a zone that the part is not in is a false `unmet`, and the figures count it; that the nodes of a Multi-AZ cache are apart rests on a sentence of the AWS guide, and `drift` refuses the one unknown node in the zone of all the others; a cache node is on the subnets it may be on as `uncertain(...)`; the standby of an RDS may be in more zones, as zones are now read from every attribute; a zone that the state does not name is not seen
- [x] P77 (2027-01-02): the primary of a Memorystore instance is in `current_location_id` ([terraform.md](./terraform.md#the-primary-after-a-failover)). `location_id` stays as it was at a failover, so `meetsRto` and `meetsRpo` of the zone that the primary had moved to were a false `met`. The state does not show a failover of Cloud SQL, and a note says so. The user decided on the same day that this false `met` stays with a note until the language can say that either part may be the primary. The user also confirmed: `drift` does not compare which member is the primary, so a file from before a failover stands until it is imported again; with read replicas the loss of two zones may be a false `unmet`; each generated file with a Cloud SQL of two zones has one more note; a failover of ElastiCache is still not seen
- [x] P78 (2027-01-02): a part in one of several zones ([unknown-placement.md](./unknown-placement.md)). Stage 1 (2027-01-02) is done: `in: oneOf(...)`, `apart`, and the checks on failures over every placement. The user confirmed what it added to the design. Stage 2 (2027-01-02) is done: `avail`, `cuts`, `impact` and `cost` give the range over the placements. The user confirmed what it added too. Stage 3 (2027-01-02) is done: the import writes them in place of the approximations of P71, P72, P76 and P77, and `drift` takes what an `override` settles. The user confirmed what it changed: each file with a Cloud SQL `REGIONAL` has to be imported again, its checks that depend on the primary are `not decided` until an `override`, and a store of which only the region is known has no verdict on a figure
- [x] P79 (2027-01-02): peerings and NAT gateways by longest prefix ([terraform.md](./terraform.md#peerings-and-nat-gateways-by-longest-prefix)). A route to a peering counted only where it was the exact CIDR of the peer or of a subnet of it, and a route to a private NAT gateway, or to a public one for another destination than `0.0.0.0/0`, was not written, so an attacker did not get to what is behind: a false `met`. Left: a NAT gateway or a peering of which the state lacks a part, and a route to a VPN gateway for a part of what its static route carries. Google Cloud has none of this: the import does not read `google_compute_network_peering`, nor what a Private NAT leads to. The user confirmed on the same day: the import alone knows a private NAT gateway, so a model written by hand has to write `Internet: drop`; a file generated before this with such a route is drift; `drift` finds an `Internet: drop` that is out of date, and takes an `override` that names a private NAT gateway where the state does not show the table; the three readings of AWS that its documentation does not state; and, where a VPC is missing from the state, a few more flows with a way that they do not have
- [x] P80 (2027-01-02): static routes of a VPN by longest prefix ([terraform.md](./terraform.md#static-routes-of-a-vpn)). A connection counted only where its static route was the very CIDR of the table's route, so a narrower one was a false `met` about an attacker and no way for a flow. Left: routes that a VPN gateway propagates into a table, though those of a static connection are in the state. The user decided on the same day that a shorter static route stands in for a longer one whose connection is down, so the two are redundant. The user also confirmed: a file generated before this with such a route is drift; a wider destination adds `Cidr...` declarations, and a destination that only another VPC's table names adds a key where both are behind one customer gateway; the only connection of a gateway, by BGP, is assumed to carry those too
- [x] P81 (2027-01-02): routes that a VPN gateway propagates ([terraform.md](./terraform.md#routes-that-a-vpn-gateway-propagates)). They were a note alone, so an attacker on such a subnet did not get to on-premises, a false `met`. Left: a propagated `0.0.0.0/0` as a way to the Internet through on-premises. The user confirmed on the same day: a file generated before this with such a route, or with a new key by a NAT gateway, is drift; what BGP may bring is the whole far side, also where the table sends a part of it elsewhere; and the propagated default route stays as it is
- [x] P82 (2027-01-02): peerings of Google Cloud ([terraform.md](./terraform.md#peerings-of-google-cloud)). They were not read, so an attacker in one network did not get to the other, a false `met`. Left: custom routes that two networks exchange, Network Connectivity Center, and a group of machines in a network that the state does not hold, though it holds subnetworks of it. The user confirmed on the same day: a peering that one resource alone shows, and not as `ACTIVE`, is `uncertain(...)`; a file generated before this with a peering is drift; a Cloud SQL instance is read as reached by an attacker of the peer where a connector or machines without a subnetwork are on its network; and custom routes stay a note
- [x] P83 (2027-01-02): machines of Google Cloud on a network or a subnetwork that the state does not hold ([terraform.md](./terraform.md#what-a-state-only-names)). They were on no network, so nobody got to them, nor on from them, a false `met`. Left: Cloud SQL, Memorystore and internal load balancers in such a network. The user confirmed on the same day: a file generated before this with an instance whose subnetwork the state does not hold may be drift; a peering leads to such a machine as `uncertain(...)`, since its range is unknown; and what is left stays for later
- [x] P84 (2027-01-02): Cloud SQL, Memorystore and load balancers of Google Cloud on a network or a subnetwork that the state does not hold ([terraform.md](./terraform.md#what-a-state-only-names)). A store was on no network, and a load balancer did not get to an instance whose subnetwork was missing, a false `met`. Left: Memorystore clusters, AlloyDB and Filestore, which the import does not read
- [x] The deadline of the language server (2026-12-31): two tests of it failed on a busy machine, and most of the time was the product's. `infracle.verify` checked the model again before it looked at the deadline; the warnings of `can(...).during(...)` searched every permission set again for each step of a chain; and the importances did not look at the deadline while they reduced their fractions ([lsp.md](./lsp.md#deadline-and-cancellation)). No verdict and no output changes: the same on the 1370 tracked models, and the same warnings on 970 random ones, of which 600 have a `.during`. Still open: those warnings ask of each pair of permission sets whether one may assume the other, so `check` of a model with a `.during` grows with the square of their number (0.2 s for a chain of 1,500, 0.7 s for 3,000).
- [x] Outages longer than a `soft(X, g)` grace (2026-12-31): measured, and still counted whole, by the user's decision. The part within the grace can be taken off safely only where a `maxRepair` is stated, and that changes no verdict of the tracked models ([delayed.md](./delayed.md#approximations)).

## P6 Profiles and built-in presets

<!-- derived-from ./presets.md -->

- [x] Depends on: the P1 merge
- [x] Change: the `profile` declaration, the `from` field, `import` of the built-in modules `aws` and `gcp`, and `infracle presets`. The design is in [presets.md](./presets.md)
- [x] Verification: expansion equivalence, unchanged reference output, and every preset reads without diagnostics and has a source and a confirmation date

## P7 to P10 Key metrics

<!-- derived-from ./metrics.md -->

These stages make the key design-review metrics verifiable. The scope and approach are in [metrics.md](./metrics.md). They proceed in the order P7, P9, P10, P8, P11.

- [x] P7 Blast radius and importance
- [x] P9 RTO. The design is in [rto.md](./rto.md)
- [x] P10 RPO. The design is in [rpo.md](./rpo.md)
- [x] P8 Outage frequency and length. The design is in [outage.md](./outage.md)
- [x] P11 Logical corruption and retention. The design is in [corruption.md](./corruption.md)

## Grammar cleanup

<!-- derived-from ./grammar.md -->

- [x] Change: move relations from predicates to declaration fields (`in`, `fulfils`, `requires`, `backsUp`, `fails`, `destroys`), and write durations without quotes. The design is in [grammar.md](./grammar.md)
- [x] Verification: the output of `check`, `avail`, `cuts`, `impact`, and `verify` on all samples matches before and after the conversion, apart from line and column numbers. The reference output does not change when regenerated. The conversion is `scripts/migrate-grammar.py`

## TypeScript-like syntax

<!-- derived-from ./ts-syntax.md -->

- [x] Stage 1: change the syntax to `interface` and `const`, and make every profile value a default. Nominal types, `extends`, constraints (literals, unions, type names, required), new diagnostics, and diagnostics for the old form. The design is in [ts-syntax.md](./ts-syntax.md)
- [x] Verification: the output and exit codes of `check`, `avail`, `cuts`, `impact`, and `verify` on all samples match under both bases (`scripts/check-ts-equivalence.sh`). The reference output does not change when regenerated after fixing the prototype. The conversion is `scripts/migrate-ts.py`
- [x] Stage 2: add constraints (`type`, `in: Zone`, `in: Region`, `mode: "failover"`) to the built-in presets. No sample violates them. The list is in [presets.md](./presets.md#constraints-in-presets)

## F Formalization, refactoring, proofs

<!-- derived-from ./design.md#core-semantics-basic-events-and-the-structure-function -->
<!-- constrained-by ../proofs/lean/README.md -->

This stage defines the meaning of the key features mathematically and proves in Lean 4 the grounds on which a check answers "no problem" (`met`). The refactoring makes the Rust computation core the same shape as the Lean definitions. No refactoring changes output by even one byte.

### Approach

- Prove in order of value. Do first the ones where a wrong `met` appears if the property breaks.
- A Lean theorem guarantees only the Lean definitions. At each stage, write the bridge to Rust in one of these ways.
  - Same shape: the Rust procedure corresponds to the Lean definition gate by gate and step by step.
  - Cross-check: a test compares Rust's answer on random models with a specification written in the same terms as the Lean definition (such as brute force).
- A refactoring stage compares with the output baseline taken before the work, using `/usr/bin/cmp`. Do not rely on `diff` results, whose display is unreliable.
- Before merging, check the `file:line` `name` references in `docs/formal.md` with `scripts/doc-refs.py docs/formal.md`. For references that drifted, `--fix` looks the line up again by name.
- The Lean toolchain is not on PATH. Put `~/.elan/toolchains/leanprover--lean4---v4.36.0/bin` at the front of PATH and run `lake build`.

### Stages and dependencies

| Stage | Contents | Depends on | Files touched |
|---|---|---|---|
| F0 | Fix the output baseline | None | `scripts/snap.sh` (new) |
| FB | Fix the bug where the RTO path explanation does not stop (done) | None | `crates/infracle-core/src/recovery.rs`, `crates/infracle-core/tests/` |
| FD | A document of the semantics of the key features | None | `docs/formal.md` (new) |
| F1 | One enumeration of minimal sets | F0 | `crates/infracle-core/src/minimal.rs` (new), `analysis.rs`, `compromise.rs`, `lib.rs` |
| F2 | Proofs of the minimal-set enumeration and of closure monotonicity | F1 | `proofs/lean/Infracle/Minimal.lean` (new), `Reach.lean` (new), `CheckAxioms.lean`, `axioms.txt`, `README.md`, `crates/infracle-core/tests/` |
| F3 | Give the gate for `Failover` its k | F0 | `crates/infracle-core/src/circuit.rs`, `bdd.rs`, `temporal/`, `proofs/lean/Infracle/Circuit.lean` |
| F4 | Proofs of RTO monotonicity and of verdict correctness | F0, FB | `proofs/lean/Infracle/Recovery.lean` (new), `crates/infracle-core/tests/` |
| FO | Count switchovers correctly in outage frequency | FD | `crates/infracle-core/src/analysis.rs`, `docs/outage.md`, `docs/metrics.md`, `prototype/` |
| F5 | Split `resolve.rs` into one file per pass | F0 | `crates/infracle-core/src/resolve.rs` → `resolve/` |

F0, FD, and FB go first, in parallel. FO fixes the bug found in FD and follows FD. F4 waits for FB. F1, F3, F4, and F5 build on F0 and are independent of each other. F1 and F3 both touch the area around `analysis.rs`, so merge F1 first. F2 waits for the F1 merge. FD updates its "proof" column each time F2 and F4 merge.

What this stage leaves out:

- **Moving RTO to evaluation over the circuit (B1).** This is a rebuild, not a behavior-preserving refactoring. A circuit is built per basis and per treatment of soft dependencies, merges identical gates, and folds an SLA node into one event. The RTO computation also has restore, the min-max over paths, and the explanation of causes. Decide after confirming in a prototype. F4 proves over a Lean definition that copies the `solve` table of Rust as it is, so it does not wait for B1.
- **A proof of liveness for temporal properties.** That the transition system of a real model has no cycle has been checked only in a document. Handle it after checking.
- **Monotonicity of RPO.** RPO is not monotone in `destroys`. Breaking a standby removes promotion, and the loss can decrease. FD only writes the definition.
- **The mismatch in the outage-frequency computation.** FD reproduced it, so the FO stage fixes it.

### F0 Fix the output baseline

- [x] Depends on: none
- [x] Files: `scripts/snap.sh`
- [x] Change: put into the repository the baseline-taking script that used to live outside the work. Add the output of the `compromise` command as a target (it is taken only through `verify` now)
- [x] Visible result: `scripts/snap.sh OUT` writes the outputs and exit codes of all samples, all commands, both bases, import, and drift to `OUT`
- [x] Verification: two baselines taken at the same commit match under `cmp`. `lake build` passes (884 files, checked at the commit after `3c7ef21`)

### FD A document of the semantics of the key features

- [x] Depends on: none
- [x] Files: `docs/formal.md`
- [x] Change: for the structure function, availability, cut sets and `tolerates`, the degraded level, `impact`, outage frequency, temporal properties, RTO, RPO, corruption and retention, network paths, and the minimal sets of resistance to compromise, write each in these 4 items
  - A mathematical definition over the model
  - The computation procedure and the properties its correctness depends on
  - The implementation location (`file:line`)
  - Independent checks (prototype, cross-check, property tests, Lean theorems) and what is not yet proven
- [x] Visible result: for each feature, you can read in one place what is proven and what is not
- [x] Verification: compare each definition with the implementation. If a mismatch appears, do not bend the document to fit. Put it in [later issues](#later-issues) as a bug. The dependency declarations and links resolve in dagayn
- [x] Result: 6 mismatches ([mismatches in formal.md](./formal.md#discrepancies)). The one new bug is in how outage frequency is counted, and FO fixes it. The 52 dependency declarations and links resolve. The `file:line` values are from `fcfc5a3`, and the enumeration spots in `compromise.rs` after F1 are stale. Fix them when F2 merges

### FB Fix the bug where the RTO path explanation does not stop

- [x] Depends on: none
- [x] Files: `crates/infracle-core/src/recovery.rs`, `crates/infracle-core/tests/`
- [x] Bug: when a backup's hard dependency reaches the role the component protects, and the times of that role's members are the same, `Solver::path` (recovery.rs:371) keeps looping S → R0 → C2 → B0 → R0 → ... and exhausts memory. The time itself (the answer of `solve`) is correct. `meetsRto` in `verify` never returns. The model that reproduces it is in [check of the premise](#check-of-the-premise)
- [x] Change: the cause was that tracing the path lost the context that `solve` sets under restore, "a member waiting for restore does not come back". The path is now traced in the same context. Also, among members of a k-of-n role that come back at the same time, the one with the shorter chain is chosen (the same rule as node input and failover). The explanation becomes `repair of C4 via R0`
- [x] Visible result: `verify` on the reproducing model returns an answer
- [x] Verification (unit): the reproducing test fails before the fix and passes after. The RTO cross-check tests and the comparison with the prototype pass
- [x] Verification (real): all files match the F0 baseline under `cmp` (no existing sample has this shape)

### F1 One enumeration of minimal sets

- [x] Depends on: F0
- [x] Files: `crates/infracle-core/src/minimal.rs`, `analysis.rs`, `compromise.rs`, `lib.rs`
- [x] Change: `cut_sets` (analysis.rs) and `minimal_sets` (compromise.rs) each hold a procedure that counts by size and skips supersets of found sets. Make it one, `minimal_sets(candidates, k, pred)`. Keep the order: candidates in name order, sets in size order, and when the empty set satisfies the condition, return only that
- [x] Visible result: the code for the same procedure is in one place
- [x] Verification (unit): `cargo test --workspace`, clippy, fmt
- [x] Verification (real): all files match the F0 baseline under `cmp`
- [x] Verification (performance): the measure is the run time of `cuts` and `compromise`. Measure the sample with the most candidates, with the median of 20 runs each. Measure on trunk first. A run 20% or more slower than trunk fails. Result: `cuts` 3.06 ms → 3.03 ms, `compromise` 2.82 ms → 2.85 ms (medians). Startup and model loading dominate, and the samples are too small to measure a difference in enumeration

### F2 Proofs of the minimal-set enumeration and of closure monotonicity

- [x] Depends on: F1
- [x] Files: `proofs/lean/Infracle/Minimal.lean`, `proofs/lean/Infracle/Reach.lean`, `CheckAxioms.lean`, `axioms.txt`, `README.md`, `crates/infracle-core/tests/`
- [x] Change: prove these 3 things
  1. For a finite sequence of candidates C and an upward-closed predicate P, the same procedure as F1 returns exactly the minimal sets of size k or less that satisfy P. Corollary: that no set of size n or less is in the result is equivalent to there being no set of size n or less that satisfies P. This is the ground for `met` in `tolerates` and `resistsCompromise`
  2. Reachability restricted to some vertices is monotone in the set of allowed vertices. The compromise closure is monotone in the set of components allowed to be taken over. This includes relays (`keepsSource`, `passthrough`)
  3. From 2, narrowing the candidates to "the components that appear in the closure when everything is allowed" loses no minimal set
- [x] Bridge: make Rust `minimal_sets` the same shape as the Lean procedure. Also add a property test that compares Rust's result with brute force on random upward-closed predicates
- [x] Verification: `lake build` exits 0. There is no `sorry` or `axiom` declaration. Add the new theorems to `CheckAxioms.lean` and `axioms.txt`. The property test passes. Mathlib is not used
- [x] Check of the premise: before the work, check closure monotonicity and that narrowing the candidates loses no set, on random models (the [check of the premise](#check-of-the-premise) below)
- [x] Result: `Minimal.lean` and `Reach.lean` (about 790 lines). The main theorems are `mem_minimalSets`, `exists_small_iff`, `pred_iff_covered`, `Game.reach_mono`, `Game.minimal_owned_in_closure_all`, and `Game.breaks_restrict`. The correctness of the enumeration holds without assuming monotonicity of the predicate. The only axioms are `propext` and `Quot.sound`. I confirmed by reading the code that the Rust closure reads `allowed` only when it enters `Owned`

### F3 Give the gate for `Failover` its k

- [x] Depends on: F0 (merge after F1)
- [x] Files: `crates/infracle-core/src/circuit.rs`, `bdd.rs`, `temporal/`, `proofs/lean/Infracle/Circuit.lean`
- [x] Change: today's `Gate::Failover` looks up the k of the static reading in a separate table, `needs[role]`. Give the gate its k, and read it as the same as `AtLeast` in a static circuit. Keep the role id for `RoleOverride` and the temporal explorer. Make the Lean `Gate` the same shape, and make it a theorem that the static reading is `atLeast k 0`
- [x] Visible result: the static circuit corresponds to the Lean `Circuit` gate by gate
- [x] Verification (unit): `cargo test --workspace`, `lake build`
- [x] Verification (real): all files match the F0 baseline under `cmp`
- [x] Result: `Gate::Failover { role, k, members, primary }`. Remove `Circuit.needs`, and the BDD reads it in the same arm as `AtLeast`. Lean's `Gate.failover_static` shows that the static structure function and level equal those of `atLeast k 0` (the only axiom is `propext`). The 910 output files match the baseline

### F4 Proofs of RTO monotonicity and of verdict correctness

- [x] Depends on: F0, FB
- [x] Files: `proofs/lean/Infracle/Recovery.lean`, `CheckAxioms.lean`, `axioms.txt`, `README.md`, `crates/infracle-core/tests/`
- [x] Change: define the `solve` table of `recovery.rs` (the same as the table in [rto.md](./rto.md)) as a Lean time evaluation, and prove these
  1. Time is monotone in each event's repair time and each component's restore time. This includes the cut that "a restore waiting for itself is never reached (Never)"
  2. The verdict of `judge` is correct. If the evaluation that sets unbounded inputs to Never is at or below the target, every value is at or below the target (met). If the evaluation that sets them to 0 exceeds the target, every value exceeds it (unmet)
- [x] Bridge: match the rows of the table between Rust `solve` and the Lean definition. Also turn the monotonicity test written in the pre-work check into a standing test on random models. Add to the generator the networks, links, and flows that the pre-work check did not try
- [x] Verification: `lake build` exits 0. There is no `sorry`. Add to `CheckAxioms` and `axioms.txt`. The standing test passes
- [x] Check of the premise: check monotonicity on random models before the work (the [check of the premise](#check-of-the-premise) below)
- [x] Result: `Infracle/Recovery.lean`. The main theorems are `Model.time_mono`, `Model.solve_mono`, `Model.sandwich`, `judge_met_sound`, `judge_unmet_sound`, `judge_waiting_undecided`, `Model.late_mono`, and `Net.time_le_iff_up`. The only axioms are `propext` and `Quot.sound`. The standing test has no counterexample over 210 models (120 of them include flows). I confirmed that the check rejects `needs: 0` with `InvalidClause`

### FO Count switchovers correctly in outage frequency

<!-- derived-from ./formal.md#discrepancies -->

- [x] Depends on: FD
- [x] Files: `crates/infracle-core/src/analysis.rs`, `docs/outage.md`, `docs/metrics.md`, `prototype/`
- [x] Bug: the switchover term counts the frequency of an event as `1 / mtbf` (`rate` at line 446 of analysis.rs at `fcfc5a3`). The structure term uses `1 / (mtbf + mttr)`, on the grounds that an event can fail only while it is up. In a model where primary `P` and standby `S` both have `mtbf: 100h, mttr: 100h`, `avail` prints `switchover 87.60/y`. `P` can fail only 43.8 times a year. The transition where `P` fails while `S` is down is also in the structure term, so it is counted twice. The switchover term of the SLO verdict (`U_sw`) counts the same way. Reproduced on main from `fcfc5a3` onward
- [x] Change: define the switchover count as "the frequency of transitions where the service is running, one event's failure stops the primary, and the service does not stop", and count it with the same transition-frequency idea as the structure term. The prototype decides the fix, by comparing with a time-step simulation
- [x] Visible result: the example model's switchover count becomes 21.9 per year
- [x] Verification: compare with a time-step simulation (or an enumeration of transitions) and with random models. In the comparison with the baseline, confirm that only the switchover rows of `avail`, `verify`, and `impact` for models that have switchovers, and the verdicts that depend on them, change, and list the changed files
- [x] Result: the switchover count is `f_r = Σ_e w_e · Pr[the primary stops at e and the service does not stop]` (`w_e = p_e / mtbf_e`). The example model went from 87.60 per year to 21.90. The prototype matches an enumeration of transitions over all states and 300 models as rationals, and also agrees with simulation. It now also counts switchovers where the primary stops through a set of events (in a model that depends on a 1-of-2, from 1.00 per year to 44.54). 24 output files changed (the `outages:` lines of the 7 samples that have switchovers, and the lines where the switchover term under `--basis sla` becomes `not decided`), and the verdicts and exit codes did not change. A remaining approximation: for a failover role behind a redundant gate, it also counts switchovers that do not affect the service. This approximation overestimates `U_sw`

### F5 Split `resolve.rs` into one file per pass

- [x] Depends on: F0
- [x] Files: `crates/infracle-core/src/resolve.rs` → `crates/infracle-core/src/resolve/`
- [x] Change: split the 2,899 lines into one file per pass, 7 passes (module, type, declaration, field reading, relation, check, property). Make the path computation (`finish_networks`) an independent pass after resolution. Do not change function bodies
- [x] Visible result: one file holds only one pass. The largest is `relations.rs` at 543 lines. I moved the path computation to `routing.rs`, but kept where it is called so that the diagnostic order does not change. `relations.rs` also reads path fields, so it can be split next
- [x] Verification (unit): `cargo test --workspace`, clippy, fmt
- [x] Verification (real): all files match the F0 baseline under `cmp`. Diagnostic lines and columns also match

### Check of the premise

Before writing the plan, I checked on the real thing the premises that had stayed guesses.

| Premise | How it was checked | Result |
|---|---|---|
| `lake build` passes locally | Build main (`3c7ef21`) | It passes. No `sorry`. The toolchain is not on PATH |
| The procedure that counts minimal sets is in two places | Read `cut_sets` in `analysis.rs` and `minimal_sets` in `compromise.rs` | It is |
| The static k of `Failover` comes from a separate table | Read `Gate` and `eval` in `circuit.rs` | It does (`needs[role]`) |
| RTO is monotone in its inputs | On 400 random models and 3 hand-written models with circular restore, raise each input and compare (872,463 times). Also check the `judge` sandwich on 73,600 samples | It holds. 0 counterexamples. Models with networks, links, and flows were not tried |
| The compromise closure is monotone in the allowed components | On 1,200 random models (including relays, `keepsSource`, `passthrough`, and chains of relays), try 72,000 containing pairs and 168,675 single-component additions. Compare minimal sets with brute force 2,408 times | It holds. 0 counterexamples. Only 41 minimal sets of 2 or more members appeared |

During the RTO check, I found a bug where no answer is returned (FB). `verify` on the next model does not finish after 10 seconds on main (`3c7ef21`). If you remove `requires: [R0]` from `B0`, it returns `met` at once.

```text
const Reg: Region = { label: "r" }
const Z: Zone = { label: "z", in: Reg }
const C2: Component = { label: "c", type: "vm", maxRepair: 20s, in: Z, fulfils: [R0, R3] }
const C3: Component = { label: "c", type: "vm", in: Z, fulfils: [primary(R3)] }
const C4: Component = { label: "c", type: "vm", maxRepair: 1h, in: Z, fulfils: [R0] }
const B0: Component = { label: "b", type: "s3", maxRestore: 0s, backupInterval: 3h, retention: 7h, requires: [R0], in: Z, backsUp: R3 }
const R0: Role = { label: "r", needs: 1 }
const R3: Role = { label: "r", needs: 1, mode: "failover", switchover: 1m, replication: "none" }
const S: Service = { label: "s", requires: [R0], rto: 2h }
const Corrupt: Scenario = { label: "c", maxDetection: 0s, corrupts: [R3], fails: [C2, C4] }
meetsRto(S, Corrupt)
```

## Later issues

Issues found in the P1 and P3 implementations. They stay here until a stage is assigned.

- The reachable graph of the P3 transition system has no cycle, so the loop in a counterexample is always empty. The checks of fair components and of the self-check loop work only on synthetic systems. When you add an action that makes a cycle, such as repair again or fail again, check it on real models.
