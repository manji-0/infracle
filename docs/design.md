# infracle design: a DSL that checks availability and fault tolerance of infrastructure

infracle is a DSL and toolchain. You write infrastructure as typed nodes, and it checks expected service availability, failure scenarios, and fault tolerance. Its syntax and its stance on verification follow [rdra-ish](../../rdra-ish-dsl/README.md). This document defines the v1 design. The [prototype](../prototype/infracle_proto.py) is disposable and exists only to reproduce the figures here.

## Purpose and scope

infracle answers four questions:

1. What is the expected availability of the service? Does it meet the SLO?
2. Which failure combinations stop the service? Which are single points of failure (SPOFs)?
3. Does the service keep running under a named failure scenario (such as a full outage of one zone)? Does it run degraded?
4. Does it tolerate any n failures?

This document defines the checks that treat failure combinations statically. [temporal.md](./temporal.md) defines timing properties such as failover order and split-brain. [degraded.md](./degraded.md) defines capacity degradation. Everything else is under [out of scope](#out-of-scope).

## Core semantics: basic events and the structure function

Every check reads one semantics.

- A **basic event** is a unit that fails independently. A component's own failure and the failure of a fault domain (region, zone, provider, rack, and so on) are each one basic event.
- The **structure function** is a monotone Boolean function. It takes a set of failed basic events and returns whether each node is up.

A node is up under these conditions:

| Node | Up when |
|---|---|
| `domain` | It has not failed, and every parent domain listed in `in` is up |
| `component` | It has not failed, every domain listed in `in` is up, and every role it `requires` is up |
| `role` | At least `needs` of the components that list it in `fulfils` are up, and every role it `requires` is up. A ring that replicates data is counted as in [replicas.md](./replicas.md) |
| `service` | Every role it `requires` is up |

Expected availability is the probability that the structure function is true, computed exactly from the up-probabilities of the basic events. The design does not multiply availability along edges. That product counts a shared dependency twice and treats redundancy within one zone as independent. For two VMs in the same zone in [shared-zone](../samples/shared-zone/shared-zone.infra), the product gives 99.99978% and judges that the SLO of 99.99% is met. The exact value is 99.94990%, which does not meet the SLO (measured with the prototype).

Fault domains are basic events so that the independence assumption holds. A model with no zone-failure event treats the failures of two VMs in one zone as independent, and the figures lose their meaning.

## Language

Declarations take the TypeScript-like form `const <Id>: <Type> = { <field>: <value>, ... }`. Types are told apart by name (nominal types). The reasons for the design are in [ts-syntax.md](./ts-syntax.md). The earlier `<kind> <Id> "Label" [clause value]...` form remains in [grammar.md](./grammar.md) as history. You write relations as declaration fields (`in`, `fulfils`, `requires`, and so on). You write assertions as checks `name(A, B)` and chained methods `.name(...)`. You write properties in `holds` of `const <Id>: Property`. `module` follows the rdra-ish rules. `import` has the form `import { A, B } from "aws"`.

As in rdra-ish, a node type enters the language only when some output reads it. The root node types in v1 are these five. There is also `Property`, which is not a node.

| Type | What it is | Read by |
|---|---|---|
| `Domain` | Fault domain. The hierarchy (`Region`, `Zone`, and so on) is set by the type | Structure function, `tolerates(...).over("level")`, diagram |
| `Component` | Placed infrastructure element. Has a `type` (lb, vm, rdbms, and so on) | Structure function, cut sets, diagram |
| `Role` | The role a group of components fills. `needs` expresses k-of-n redundancy | Structure function, failover term, diagram |
| `Service` | Function visible to users. Has `slo` and `window` | SLO verdict, all assertions |
| `Scenario` | Named set of failures | `survives` |

[metrics.md](./metrics.md) lists which design-review metrics this language can verify. `interface` is a declaration that is not a node. It names a type for field values, and several nodes refer to it through the type annotation of `const`. The AWS and GCP SLAs ship as `interface` declarations in the built-in modules, defined in [presets.md](./presets.md).

Roles are nodes so that the redundancy verdict sits on the role. The role "order DB" is filled when either the primary or the standby is up. You write that verdict as `needs: 1`, and the checker reads it.

### Fields

| Field | Applies to | Meaning |
|---|---|---|
| `level` | `Domain` | Name of the domain's hierarchy level. Set by the type. `tolerates(...).over("level")` reads it |
| `type` | `Component` | Kind. Diagrams and lists read it. Computation does not |
| `scope` | `Component` | `"global"` or `"external"`. Shows that leaving the component out of every domain is intended, and suppresses `UnplacedComponent` |
| `sla` | `Component`, `Role` | Availability (%) the vendor promises by contract. Attach it to the unit the contract covers |
| `estimate` | `Domain`, `Component` | Estimated up-probability (%) used in computation |
| `mtbf`, `mttr` | `Domain`, `Component` | Mean time between failures and mean time to repair. Without `estimate`, the up-probability is `mtbf / (mtbf + mttr)`. The failover term derives the switchover frequency from the failure rate while up, `1 / mtbf` |
| `needs` | `Role` | Number k of members needed to be up |
| `mode`, `switchover` | `Role` | With `mode: "failover"`, each failure of the primary causes an outage of `switchover` |
| `maxRepair` | `Domain`, `Component` | Upper bound on the time from failure to being up again. Separate from `mttr`. `meetsRto` and dependencies with a grace ([delayed.md](./delayed.md)) read it |
| `slo`, `window` | `Service` | Target availability and measurement period |
| `rto` | `Service` | Recovery time objective. `meetsRto` compares against it |

### Relation fields and checks

You write a relation as a field of the declaration that is its subject. The value is one name or a list of names such as `[A, B]`.

| Field | Applies to | Meaning |
|---|---|---|
| `in` | `Domain`, `Component` | Contained in, or placed in, the listed domains. If you list several, all must be up |
| `fulfils` | `Component` | Member of the listed roles. Wrapping a name in `primary(...)` marks the active side of a failover |
| `requires` | `Component`, `Role`, `Service` | Not up unless the listed roles are up. Wrapping a name in `soft(...)` makes a dependency that causes only degraded operation. `soft(X, 1h)` is a dependency that stops the dependant if X is down longer than 1h ([delayed.md](./delayed.md)) |
| `fails` | `Scenario` | The listed basic events fail in the scenario |

You write assertions in the form of checks.

| Check | Signature | Meaning |
|---|---|---|
| `survives` | `(Service, Scenario)` | Assertion that the service is up under the scenario |
| `tolerates` | `(Service, n)` | Assertion that the service is up under any failure of n or fewer basic events. `.over("level")` limits the count to domains of that level |
| `meetsRto` | `(Service, Scenario)` | Assertion that, after the scenario's events break at time 0, the service is back within `rto` |

When `requires` is on a component, you can write a dependency confined to a zone. In [checkout-fixed](../samples/checkout/checkout-fixed.infra), `App1` uses only the NAT in 1a, and `App2` uses only the NAT in 1c. When `requires` is on a role, the dependency is common to every member.

### Example

An excerpt of [checkout](../samples/checkout/checkout.infra).

```text
const Az1: Zone = { label: "ap-northeast-1a", mtbf: 8760h, mttr: 4h, in: Tokyo }

const Db1: Component = { label: "RDS primary (1a)", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az1,
  fulfils: primary(Database) }
const Db2: Component = { label: "RDS standby (1c)", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az2,
  fulfils: Database }

const Database: Role = { label: "注文 DB", needs: 1, mode: "failover", switchover: 60s, sla: 99.95 }
const AppTier: Role = { label: "注文 API", needs: 1, requires: [Database, soft(Session)] }

const Checkout: Service = { label: "注文確定", slo: 99.9, window: 30d, requires: [Database] }

const LoseAz1: Scenario = { label: "1a 全断", fails: [Az1] }
survives(Checkout, LoseAz1)
tolerates(Checkout, 1).over("zone")
```

## SLA, SLO, and estimates

<!-- constrained-by #core-semantics-basic-events-and-the-structure-function -->

The three figures are different things. If you mix them, the verdict loses its meaning.

- `sla` is the vendor's contractual lower bound. It is a condition for refunds, not the real up-probability.
- `slo` is the target you set for a service. Only `service` has it.
- `estimate` and `mtbf`/`mttr` are inputs to the computation.

Attach `sla` to the unit the contract covers. The RDS Multi-AZ SLA covers the primary and standby together, so it goes on the role `Database`, not on `Db1` and `Db2`. Attached to each member, it counts the same zone failure twice.

You choose the computation basis with `--basis`.

- `--basis estimate` (default) uses `estimate` and `mtbf`/`mttr`.
- `--basis sla` rests on contracts alone. Each component and role that has `sla` becomes one basic event. Its placement and members count as covered by the contract, so they leave the structure function. The targets of `requires` do not leave, including those the members of a role require: the role is up when its own event is up and `needs` of its members have their `requires` up. The result combines contractual lower bounds independently, so it cannot see a zone shared across contracts. For the same reason, under this basis a `survives` that fails a folded event and a `tolerates(...)` that fails a folded domain are `not decided` (`VacuousUnderSla`). Folded events are the placement domains and members that an `sla` node in the service's circuit covers, and the members' placement domains. What the members require is not folded. If an event stays in the circuit by another path, its effect on the node the contract covers is still invisible, so it counts as folded. These are not warnings because an output that reads as `met` would leave readers believing an unchecked configuration was checked.

The result always states the basis used. If a basic event in a service's support lacks a figure the basis needs, the availability of that service is `not decided`. It is never treated as 1.0.

## Checks

<!-- constrained-by #core-semantics-basic-events-and-the-structure-function -->

### check: static checks

It loads the model and reports the following as errors or warnings.

- `RequiresCycle` (error): a cycle in `requires`. The structure function is undefined.
- `RoleUnderfilled` (error): a role whose `needs` exceeds its member count.
- `PrimaryMissing` (error): a role with `mode: "failover"` that has no member marked `primary`.
- `UnplacedComponent` (warning): a component that is in no domain and has no `scope`. It hides shared fault domains.
- `OrphanComponent` (warning): a component that belongs to no role. No output reads it.
- `VacuousScenario` (warning): a scenario that hits nothing in any service's support.

### avail: expected availability and SLO verdict

For each service it reports:

- The number of basic events in the support of the structure function.
- The exact availability.
- The failover term. For each role with `mode: "failover"`, it finds the frequency of transitions in which one event's failure stops the primary but not the service, and the service is down while the role switches. It multiplies that frequency by `switchover` and adds the sum to the unavailability. It does not add the outage of transitions that stop the service, because the exact availability already counts them. This term is a first-order approximation and ignores failures during a switchover. The result says so. The formula is in [formal.md](./formal.md#availability-and-slo-verdict).
- If any collected event lacks `mtbf`, the SLO verdict is `not decided` and `FailoverRateMissing` is reported. It does not decide from a partial sum.
- The probability that the service is up including soft dependencies (the probability of not being degraded).
- The SLO verdict. It compares the unavailability `(1 - availability) + failover term` with `1 - slo`. The comparison uses rationals, not floating point. It shows the expected downtime over the period and the error budget in minutes.

### cuts: minimal cut sets

It lists the minimal sets of basic events that stop the service, in ascending size, up to `--max-cut` (default 3). A cut set of size 1 is a SPOF.

### survives and tolerates

`survives(S, Sc)` fails the scenario's basic events and decides whether S is up. The result is `up`, `degraded` (hard dependencies are up, and either a soft dependency is down or a role with `degradedBelow` has lost its margin), or `down`. If `down`, the assertion is unmet. With `.fullyUp()`, anything other than `up` is unmet.

`tolerates(S, n)` is met when no cut set of size n or smaller exists. When unmet, it reports the smallest cut set as the counterexample, with the declaration positions of its basic events. With `.fullyUp()`, it also counts failures that make the service `degraded` (a soft dependency, the margin of `degradedBelow`).

### meetsRto

`meetsRto(S, Sc)` finds the time from when the scenario's events break together at time 0 until the service is back. It uses each event's `maxRepair` and the failover `switchover`, and compares the result with `rto`. An event without `maxRepair` can cause `not decided`. [rto.md](./rto.md) defines the computation and the verdict. The structure it reads is the one for the `estimate` basis.

## Output guarantees

It inherits the [stance on verification](../../rdra-ish-dsl/docs/vision.md#verification-is-bounded-fails-closed-and-points-at-the-model) of rdra-ish unchanged.

- A `bounds:` line opens the result. It gives the computation method, the cut-set limit, the basis, and the BDD node limit.
- A computation that hits a limit returns `not decided`. An input with no figure is also `not decided`. Neither counts as success.
- Each assertion becomes a named verdict. Counterexamples point at source positions.
- A sample states its expected verdicts on the leading `// expect` lines, and CI compares against them.

## Implementation layout

<!-- constrained-by #checks -->

It is a Rust workspace, split the same way as rdra-ish.

| Crate | Role |
|---|---|
| `infracle-syntax` | Lexer, parser, AST, formatter |
| `infracle-core` | Name resolution, static checks, structure-function construction, BDD, probability computation, cut sets |
| `infracle-emit` | Mermaid diagrams, Markdown and CSV tables |
| `infracle-cli` | `check`, `avail`, `cuts`, `verify` (all assertions), `diagram` |

The rdra-ish crates cannot be reused as they are. The lexer in `rdra-ish-syntax` holds kinds as fixed tokens (`Token` in `crates/rdra-ish-syntax/src/token.rs`). infracle borrows the shape of the syntax, the format of diagnostics, and the resolution rules for `module`/`import`.

The exact computation converts the structure function to a BDD. On a BDD, the up-probability takes time proportional to the node count, and the minimal cut sets can also be read off the BDD. The prototype enumerates every assignment over the support. That is only to check the 12-event example.

## Out of scope

<!-- constrained-by #core-semantics-basic-events-and-the-structure-function -->

- **Duration.** In the transition system of [temporal.md](./temporal.md), detection delay and RTO appear only as ordering. Only the failover term in this document handles outage length. A check that compares recovery time with a target is implemented: `meetsRto` in [rto.md](./rto.md) handles it.
- **Quorum and cascading failure.** Neither the static checks nor the transition system yet cover how a majority-based role fails, or cascading failure from load shifting.
- **Load-dependent `needs`.** You cannot write a condition such as "two instances needed only at peak".
- **Correlated failures other than domains.** A bug in the same AMI, or a simultaneous failure from the same configuration change, can only be expressed by declaring a shared `domain`.
- **Planned downtime.** Maintenance windows do not enter the computation.

## What the prototype confirmed

<!-- derived-from #core-semantics-basic-events-and-the-structure-function -->
<!-- derived-from #checks -->

Reproduce with `python3 -I prototype/infracle_proto.py <file> [--basis sla]`. The `sla`, `mtbf`, `mttr`, and `estimate` values in the samples are for illustration, not vendor-published figures.

| Sample | Basis | Exact availability | Edge product | With switchover | SLO verdict (expected downtime / budget, 30 days) |
|---|---|---|---|---|---|
| checkout | estimate | 99.88363% | 99.87884% | 99.88272% | 99.9% unmet (50.7 min / 43.2 min) |
| checkout-fixed | estimate | 99.93911% | 99.93878% | 99.93809% | 99.9% met (26.7 min / 43.2 min) |
| checkout | sla | 99.87755% | 99.82761% | 99.87755% | 99.9% unmet (52.9 min / 43.2 min) |
| checkout-fixed | sla | 99.88744% | 99.83749% | 99.88744% | 99.9% unmet (48.6 min / 43.2 min) |
| shared-zone | estimate | 99.94990% | 99.99978% | 99.94990% | 99.99% unmet (21.6 min / 4.3 min) |

The prototype prints 99.88280% with switchover for `checkout` on the estimate basis: it reads only the declared primary's failures. Since P35 a role without `failback` stays on whoever took over, and the two database members differ ([failback.md](./failback.md)).

Assertion verdicts (basis estimate):

| Sample | Assertion | Verdict |
|---|---|---|
| checkout | `tolerates(Checkout, 1).over("zone")` | unmet. Counterexample `{Az1}` |
| checkout | `survives(Checkout, LoseAz1)` | unmet. down |
| checkout | `survives(Checkout, LoseCache)` | met. degraded |
| checkout-fixed | `tolerates(Checkout, 1).over("zone")` | met |
| checkout | `meetsRto(Checkout, LoseAz1)` | not decided. `RepairUnbounded: Az1`, mean 4h |
| checkout | `meetsRto(Checkout, LoseApps)` | unmet. 2h, set by the repair of App1 |
| checkout | `meetsRto(Checkout, LoseCache)` | met. 0s |
| checkout-fixed | `survives(Checkout, LoseAz1)` | met. degraded |
| checkout-fixed | `meetsRto(Checkout, LoseAz1)` | met. Within 60s, set by the Database switchover |
| checkout-fixed | `meetsRto(Checkout, LoseCache)` | met. 0s |
| shared-zone | `tolerates(Api, 1)` | unmet. Counterexample `{Az1}` |

The SPOFs of checkout are `Az1`, `NatA`, `Dns`, `Lb`, `PayGw`, and `Tokyo`. `Az1` and `NatA` come from the NAT existing only in 1a. checkout-fixed adds a NAT in 1c and makes each app depend on the NAT in its own zone, which removes these two. The remaining four are managed services and the region, written as single components.

checkout-fixed meets the SLO on estimates and does not meet it on contracts alone. To promise the SLO on contractual lower bounds, the configuration needs one more level of redundancy. The two bases are separate to show this difference.

Three controls were checked:

1. Removing `estimate` from `PayGw` makes the availability `not decided (no figure for PayGw)`.
2. Removing `mtbf` and `mttr` from the primary `Db1` and giving it `estimate` yields an availability, and the SLO verdict becomes `not decided (FailoverRateMissing)`. Removing `estimate` too gives `not decided (no figure for Db1)` first.
3. A cycle in `requires` reports `RequiresCycle: A -> B -> A` and stops with exit code 1.
