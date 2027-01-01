# Placements that the state does not settle (P78)

<!-- derived-from ./terraform.md#a-part-whose-zone-the-state-does-not-hold -->
<!-- derived-from ./terraform.md#the-primary-after-a-failover -->

Status: design, with a prototype. Nothing is implemented. The user took the recommended option of each of the six [Decisions](#decisions) on 2027-01-02.

This document proposes a way to write "this part is in one of these zones, and not in that of the other", and says what a check answers when it depends on which zone that is.

## The problem

`in: [ZoneA, ZoneB]` says that both zones must be up. It is the only way to name two zones, so the import writes a part whose zone it does not know as if it were in every zone it may be in, or as if it were in the region. Both are approximations, and each is wrong somewhere.

| What the state leaves open | What the import writes | What is wrong |
|---|---|---|
| The zones of a pair that the vendor keeps apart (P76) | The primary in each zone, the standby in the region | The loss of two zones is a false `met` |
| Which part of a Cloud SQL instance is the primary after a failover (P77) | The zones that were asked for, and a note | `meetsRto` of the loss of the other zone is a false `met` |
| The zone of one part (P71, P72, P76) | The part in each zone | The loss of a zone that it is not in is a false `unmet` |
| A zone that the state does not name | Nothing | The loss of that zone is a false `met` |

## The proposal

**In the language:**

```text
const Orders: CloudSqlEnterpriseHa = { needs: 1, switchover: 60s, replication: "sync", apart: "zone" }
const OrdersPrimary: Component = { type: "rdbms", in: oneOf(ZoneA, ZoneB), fulfils: [primary(Orders)] }
const OrdersStandby: Component = { type: "rdbms", in: oneOf(ZoneA, ZoneB), fulfils: [Orders] }
```

- **`in: oneOf(A, B, ...)`** on a component: it is in exactly one of them, and the model does not say which.
- **A region in `oneOf`** stands for any zone in it: each `Zone` that the model declares there, or one that the model does not declare. `in: oneOf(Tokyo)` says that only the region is known.
- **`apart: "zone"`** on a role: no one domain of that level holds all its members. For a pair, the two are in different zones. It is what AWS and Google document, and no more: with three members, two may share a zone.

Nothing is needed for "either may be the primary". The two parts of a Cloud SQL instance are alike but for their zones, so a primary in A or B and a standby in the other are the two ways it can be.

**In a check:** a **placement** is one choice for every `oneOf` that satisfies every `apart`. A check is `met` when it is met in every placement, `unmet` when it is unmet in every one, and else `not decided`:

```text
survives(App, LoseZoneB): met
meetsRto(App, LoseZoneB): not decided  (depends on where OrdersPrimary is: unmet with it in ZoneB)
```

The loss of one zone leaves one of the two parts in every placement, so `survives` is `met`. Whether it takes the primary is open.

`can` treats what a state does not prove the same way ([permission-questions.md](./permission-questions.md#decision-2-how-an-assumption-reaches-the-verdict)).

## Measured

[`prototype/placement/cases.py`](../prototype/placement/cases.py) writes a model for each placement, runs the present binary on each and puts the verdicts together. Its 300 random stores are of eight kinds: Cloud SQL, Memorystore and ElastiCache, with and without a standby, and with shards. Fourteen have more than 300 placements and are left out. The truth is the placement that each state was made from, and in half of the Cloud SQL and ElastiCache stores the primary has moved since. Each store is asked about the loss of each of three zones and of each pair. Every objective is shorter than the failover, so every loss of a primary counts.

**States that hold each zone with a chance of 35%:**

| Verdict | Against the truth | Now | `oneOf` the zones that the state names | `oneOf` any zone of the region (2a, 3a) | And any node the primary (4a) |
|---|---|---|---|---|---|
| `survives` | False `met` | 99 | 73 | 0 | 0 |
| | False `unmet` | 401 | 52 | 0 | 0 |
| | `not decided` | 0 | 782 | 1,153 | 1,153 |
| | Right | 1,216 | 809 | 563 | 563 |
| `meetsRto` | False `met` | 94 | 102 | 7 | 0 |
| | False `unmet` | 510 | 50 | 6 | 0 |
| | `not decided` | 0 | 985 | 1,380 | 1,471 |
| | Right | 1,112 | 579 | 323 | 245 |
| `meetsRpo` | False `met` | 26 | 37 | 7 | 0 |
| | False `unmet` | 101 | 13 | 6 | 0 |
| | `not decided` | 0 | 167 | 252 | 343 |
| | Right | 317 | 227 | 179 | 101 |

**States that hold every zone** (129 stores of two parts or more). `survives` does not change, and all 774 verdicts are right. What changes is what depends on which part is the primary:

| Verdict | Against the truth | Now | With 3a | With 3a and 4a |
|---|---|---|---|---|
| `meetsRto` | False, either way | 60 | 36 | 0 |
| | `not decided` | 0 | 156 | 321 |
| | Right | 714 | 582 | 453 |
| `meetsRpo` | False, either way | 36 | 36 | 0 |
| | `not decided` | 0 | 0 | 165 |
| | Right | 450 | 450 | 321 |

- **No verdict is false when every doubt is written.** That holds by construction as long as the true placement is one of those allowed, so it rests on what the vendors document.
- **The price is that fewer checks are decided.** With most zones missing, more than half of the verdicts that are right now become `not decided`. The state does not support them: another placement that it allows gives the other answer.

## Cost

The placements of a model multiply: a pair with neither zone known in three zones has 6, three pairs have 216, and ten have 6^10. A cache of three shards with three nodes each had 262,144. One `verify` of ten pairs takes 0.01 s, so a few thousand placements can be tried one by one, and ten pairs cannot.

- **Checks on one failure set** (`survives`, `tolerates`, `meetsRto`, `meetsRpo`) do not seem to need the product. The worst and the best placement of each role, found for a service that needs that role alone, give the worst and the best of the model. [`prototype/placement/apart.py`](../prototype/placement/apart.py) compares this with all placements on 2,000 random models of two or three failover roles that share zones, behind another role and `soft` edges, with lost parts and repair times. The three checks agree on all of them (78,177 placements). The worst has to be taken by how long the role is down, and not only by whether it is: a first try that did not differed on one model, with a `soft(X, 1m)`. Each shard is a role of its own, so a sharded cache is tried shard by shard. This is a measurement and no proof. Stage 1 repeats it in an oracle for the other modes. Parts that share a role, or that something else requires, are tried together up to a limit, and past it the check is `not decided`.
- **Figures** (`avail`, `cuts`, `impact`, `cost`) do not split like that, because stores in one zone fail together. A decision diagram that takes the worst branch at each choice gives a lower bound, and the best branch an upper one. How tight they are is not measured.

## The other readers of `in`

Each placement is a model with one place for each part, and every rule reads it as it reads any other. What follows from that:

| Reader | With a `oneOf` |
|---|---|
| `slaAcross`, `--basis sla` | The role folds into its `sla` where the condition holds in every placement. `apart: "zone"` makes it hold. `slaAcross` itself does not say that the parts are apart: it is the condition of a contract, and a model may break it |
| `spreadOver` | Each placement puts the member in one zone. A region in the `oneOf` is `SpreadUnplaced` |
| Temporal properties, `can(...).during(S)` | `not decided` in stage 1, where a part with a `oneOf` matters |
| `resistsCompromise`, `cannot` | No change: they do not read `in` |
| The placement diagram | The part is drawn once, in the region, with its zones in the label |
| `in: [X, oneOf(...)]` | `InvalidClause`: `oneOf` stands alone |
| Written zones that break `apart` | An error at the role |

## Decisions

Taken on 2027-01-02, each as recommended: 1a, 2a, 3a, 4b, 5a, 6a.

### Decision 1: the verdict where placements disagree

- **(a) Recommended: `not decided`,** with the parts it rests on and one placement that fails. The exit code is 2 and not 1, so a CI job that stops on any code but 0 still stops.
- (b) `unmet`, as P71, P72 and P76 read one part now. No new verdict to explain, but each false `unmet` stays, and `apart` alone is gained.

### Decision 2: a zone that the state does not name

- **(a) Recommended: the import writes the region into `oneOf`** where the state does not hold every subnet of the group, and for every Google store. It is the column without a false verdict.
- (b) Only the zones that the state names. Of 1,716 checks, 371 to 395 more are decided. About 250 of these are right, and the rest are false `met` or false `unmet`.

### Decision 3: the primary of Cloud SQL

- **(a) Recommended: both parts `oneOf` the two zones, also where `location_preference` names both.** This changes verdicts of complete states. A service whose `rto` is at least the `switchover` sees no change. With a shorter `rto`, the loss of the primary's zone is `unmet` now and that of the other zone `met`, and both become `not decided`, until an `override` of `in` settles it. A model that asks only about the other zone goes from exit code 0 to 2. No check of the tracked samples changes.
- (b) Only where a zone is missing. The false `met` of P77 stays, with its note.

### Decision 4: the primary of ElastiCache

The state gives the zone of each node, and takes the first for the primary, because the API does not say reliably which it is.

- (a) As Decision 3, each node `oneOf` the zones of the group's nodes. `meetsRpo` changes too, as the copies lag. One check of the tracked samples does (`meetsRpo(Orders, LoseA)` of `terraform-aurora-redis`), and it is `not decided` already, for want of a `maxLag`. The node would no longer be on a known subnet, so each flow to a cache would be `NotAttached`.
- **(b) Recommended: as now, with the limit in the docs,** until a subnet can be tied to its zone (Decision 6, b). A flow to a cache is what most models check.

### Decision 5: figures in the first version

- **(a) Recommended: a range,** `availability: 99.90% to 99.95%`, from the two bounds. A check that compares a figure uses the bound that is safe for it. A zone that the model does not declare has no figure, so that placement is left out of the range, and the output says so. Until stage 2 a service that needs a part with a `oneOf` has no figure.
- (b) The figure of the worst case alone.

### Decision 6: the subnets of a part

A cache node in zone A is on the subnets of zone A. The import writes each subnet as `uncertain(...)`, so an attacker gets to the node and no flow does.

- **(a) Recommended: no change now.** An attacker is read as reaching each subnet, which is safe, and an `override` opens the flow.
- (b) Tie the subnet to the zone in the same placement, so that a flow is checked in each. It needs a way to write the tie.

## Stages

1. **The language, and the checks on one failure set,** with an oracle that tries every placement. Written by hand only: the import does not change, so no verdict of an existing model does.
2. **The figures,** by the same oracle on small models.
3. **The import** writes `oneOf` and `apart` in place of what P71, P72 and P76 write. `drift` takes a zone that is one of them. Each file with such a part is drift, and has to be imported again.

The import comes last because a model with a `oneOf` would lose its figures until stage 2.

## Not covered

- **A NAT gateway whose subnet is in another state** is in the region, and no zone loss reaches it. `oneOf` of the region would fit it. Several gateways are usually in different zones, which the state does not say and no vendor promises, so each check over them would be `not decided`.
- **`apart` between parts of different roles.**
- **How likely each placement is.** No figure weighs them.
