# Checking temporal properties

<!-- constrained-by ./design.md#core-semantics-basic-events-and-the-structure-function -->
<!-- constrained-by ./roadmap.md#common-shape -->

The checks in [design.md](./design.md) treat combinations of failures statically. They answer which sets of failures stop a service, but not what happens after a failure. This document sets the design for treating failure, repair, and failover as a state transition system, and for checking properties over it with a native explorer. The search algorithm is the same as rdra-ish's [native temporal verification](../../rdra-ish-dsl/docs/design/native-temporal-verification.md#liveness-by-fair-components).

The throwaway explorer [temporal_proto.py](../prototype/temporal_proto.py) implements the semantics in this document. The P3 Rust implementation (`crates/infracle-core/src/temporal/`) matches this explorer in verdicts, state counts, and shortest paths.

## Questions static checks cannot answer

- Do two systems come to accept writes (split brain)? There are two causes. In one, a failed old primary is repaired and comes back. In the other, a network partition leaves a primary that the monitor cannot see running.
- After one failure, does the service recover by failover alone, without waiting for repair?
- If the next failure strikes in the middle of a switchover, does the service recover?

## Transition system

<!-- constrained-by #questions-static-checks-cannot-answer -->

### State

A state is a tuple of three parts.

| Variable | Value | Initial value |
|---|---|---|
| `down` | The set of failed basic events. It is the basic events of the static checks plus a partition event `Isolate:m` for each member of a failover role | empty |
| `used` | The number of failures so far, from `0` to the failure budget `F` | `0` |
| Per-role state | For each `mode: "failover"` role: the active member, `serving` or `switching`, and the set `believes` of members that believe they are active | The active member is the one marked `primary`, `serving`, and `believes` is `{primary}` |

While a partition event `Isolate:m` is failed, member `m` keeps running but the monitor cannot see it. A member is "visible" when it is up and its partition event is not failed.

Node availability is evaluated with the same `Circuit` as the static checks. The basis is `estimate` and dependencies are hard only, fixed regardless of `--basis`, because the `sla` basis folds a role that has a contract into one basic event and has no `Gate::Failover`. The only difference is how `Gate::Failover` is read. The static checks make it true when `needs` or more members are up. The explorer makes it true when the role is `serving`, the active member is up, and the `requires` targets are up.

### Actions

| Action | Enabled when | Effect | Weakly fair |
|---|---|---|---|
| `Fail(e)` | `e` is not in `down` and `used < F`. If `.over("level")` is given, `e` is a domain of that level. If `.over("partition")`, `e` is a partition event. An event no property can see never fails: that of a component nothing requires and the property does not name, and of a domain that holds nothing else | Add `e` to `down` and increase `used` by 1 | no |
| `Repair(e)` | `e` is failed | Remove `e` from `down` | no |
| `Detect(r)` | `r` is `serving` and the active member is not visible | Set `r` to `switching` | yes |
| `Resume(r)` | `r` is `switching` and the active member is visible | Set `r` back to `serving` | yes |
| `Promote(r, m)` | `r` is `switching`, `m` is not the active member, and `m` is visible | Make `m` the active member and set `r` to `serving`. Add `m` to `believes`. If `fencing: true`, set `believes` to `{m}` | yes |
| `StepDown(r, m)` | `m` is in `believes`, is not the active member, and is visible | Remove `m` from `believes` | yes |

`Repair` is not weakly fair. `Fail` is bounded, so making `Repair` weakly fair would mean every node is eventually repaired and returns, even with no redundancy. Then `recovers` would hold in most models, and it could not ask whether failover alone restores service. Fairness is used only for liveness verdicts, so the reachable states for safety do not change. `.without(repair)` does not exist in the language.

`Fail` is bounded by the failure budget. So there is no behavior with endless failures, and liveness properties have meaning. The failure budget is set per property with `.faults(n)` and globally with `--faults`. The default is 1.

Split brain has two paths.

- The partition path. `Isolate:m` makes the active member invisible, and `Detect` and `Promote` occur. The old primary keeps running and stays in `believes`.
- The repair path. `Resume` and `Promote` can both be enabled in the same `switching` state. If `Promote` happens first after the old primary is repaired, both end up in `believes`.

`fencing: true` states that the old primary can be reliably stopped at promotion, even during a partition. Examples are stopping it through a cloud API and blocking writes on the storage side. If the fencing command travels over the same partitioned network, do not write `fencing: true`.

## Additions to the language

<!-- constrained-by #transition-system -->

A `mode: "failover"` role gets the clause `fencing: true` or `fencing: false`. The default is `false`. `fencing` on a role that is not `mode: "failover"` is `InvalidClause`. The level name `"partition"` is reserved for `.over("partition")` and cannot be used as an `interface` `level`. The `needs` of a `mode: "failover"` role must be 1, and a violation is the `FailoverNeedsOne` error.

A property is declared as a `const` of type `Property`, and its form is written in `holds`.

```text
const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ", holds: singleActive(Database) }

const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }
```

| Form | Meaning | Kind |
|---|---|---|
| `singleActive(Role)` | In every reachable state, at most one up member is in `believes`. Members made invisible by a partition also count | safety |
| `always(expr)` | `expr` is true in every reachable state | safety |
| `recovers(Node)` | From a state in which `Node` is down, a state in which `Node` is up is always reached without repair. Same as `leads_to(down(Node), up(Node))` with `Repair` not weakly fair | liveness |

`expr` is written with `up(Node)`, `down(Node)`, `not`, `and`, and `or`.

| Chain method | Meaning |
|---|---|
| `.faults(n)` | Set the failure budget `F` to `n` |
| `.over("level")` | Limit `Fail` to domains of that level. `.over("partition")` limits it to partition events |

## Search

<!-- constrained-by #transition-system -->
<!-- constrained-by #additions-to-the-language -->

The explorer builds the graph of reachable states from the initial state, breadth first. It builds the graph per property, because the failure budget and `.over` change the states.

- For safety, it looks for a reachable state that breaks the condition. The counterexample is the shortest path, found by following breadth-first parents.
- Liveness is decided by the same procedure as rdra-ish. Take the subgraph `N` of states where the goal is false, and compute its strongly connected components. Two kinds of fair terminal count. One is a state in which no weakly fair action is enabled. The other is a component in which, for every weakly fair action, either an edge of that action lies inside the component or a state where that action is disabled lies inside it. Search backward within `N` from the fair terminals. If a state reached this way has a true trigger, that is a counterexample.
- A liveness counterexample path is printed as a prefix, a bridge, and a loop. Before printing, it is replayed with `moves` to check that it breaks the formula and that the loop is fair. A counterexample that fails this check is treated as a tool bug and never becomes a verdict.
- For a graph that reaches the state limit `--state-cap`, the explorer gives a verdict if a counterexample exists, and `not decided` if not. It cuts the search when a new state would exceed the limit by one, so a graph that ends with exactly the limit's count is complete. For liveness on a cut graph, a state whose actions were not all recorded counts neither as a fair terminal nor as part of a fair component. So a counterexample that is found is genuine.

The reachable graph of this transition system has no cycles. `Fail` increases the number of failures used, and `Repair` reduces `down`. While neither occurs, `down` does not change, so a role cannot return to `Detect` after `Detect`, `Promote`, or `Resume`. A role that depends on another failover role does not return to the same state either, because only the role below it in the dependency moves forward. So no fair component appears, the loop of a liveness counterexample is always empty, and a counterexample ends in a stop. The procedure for strongly connected components and fair components is implemented for transition systems that do have cycles, and tested on synthesized systems.

## How correctness is checked

<!-- constrained-by #search -->

- A counterexample checks itself. Only a wrong `met` needs checking. That the self-check rejects wrong counterexamples is tested with a loop that drops a fair witness and with a stop where a fair action stays enabled.
- Six of the samples in `samples/failover/` that the prototype can read are compared with [temporal_proto.py](../prototype/temporal_proto.py) in verdict, state count, and shortest path, at failure budgets 1 and 2 (`crates/infracle-cli/tests/oracle.rs`). `always` is not in the prototype, so this test does not cover it.
- A comparison with the static checks is made. In a model where every failover role can promote any running member, `recovers(S).over("L").faults(n)` gives the same verdict as `tolerates(S, n).over("L")`. This match is checked on 400 seeded random models, for n of 1 and 2 (`crates/infracle-core/tests/cross_check.rs`).

## Prototype results

<!-- derived-from #search -->

`python3 -I prototype/temporal_proto.py samples/failover/<file>.infra` reproduces them. `infracle verify` prints the same verdicts and state counts. The samples are in `samples/failover/`.

| Sample | Property | States | Verdict |
|---|---|---|---|
| failover | `singleActive(Database)` | 17 | unmet. `Fail(Isolate:Db1)`, `Detect(Database)`, `Promote(Database,Db2)` |
| failover | `recovers(Orders).faults(1)` | 17 | met |
| failover-fenced | `singleActive(Database)` | 16 | met |
| failover-fenced | `recovers(Orders).faults(1)` | 16 | met |
| failover-partition-unfenced | `singleActive(Database).over("partition")` | 9 | unmet. `Fail(Isolate:Db1)`, `Detect(Database)`, `Promote(Database,Db2)` |
| failover-partition-unfenced | `singleActive(Database).over("zone")` | 9 | unmet. `Fail(Az1)`, `Detect(Database)`, `Repair(Az1)`, `Promote(Database,Db2)` |
| failover-partition | `singleActive(Database).over("partition")` | 8 | met |
| failover-partition | `singleActive(Database).over("zone")` | 8 | met |
| failover-checkout | `recovers(Checkout).over("zone").faults(1)` | 8 | unmet. After `Fail(Az1)`, `NatA` does not come back even after failover |
| failover-checkout-fixed | `recovers(Checkout).over("zone").faults(1)` | 8 | met |

The `recovers` verdicts of failover-checkout and failover-checkout-fixed match the verdict of the static `tolerates(Checkout, 1).over("zone")`. Without `.over("zone")`, failover-checkout-fixed is also unmet, through `Fail(Dns)`. `Dns` is a single point of failure, so this is the correct verdict.

failover-partition-unfenced gives counterexamples for both the partition path and the repair path. With `fencing: true`, `Promote` removes the old primary from `believes`, so both paths disappear.

## Out of scope

- Partial partitions. A partition event has only one kind: "the monitor cannot see the member". Partitions such as being visible to only some clients, or only replication being cut, cannot be expressed yet.
- Durations. Detection delay and RTO appear in the transition system only as ordering. Outage duration is handled by the failover term of the static checks.
- Strong fairness. As in rdra-ish, only weak fairness is handled.
- State reduction by symmetry.
