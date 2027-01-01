# Placements that the state does not settle (P78)

<!-- derived-from ./terraform.md#a-part-whose-zone-the-state-does-not-hold -->
<!-- derived-from ./terraform.md#the-primary-after-a-failover -->

Status: the three [stages](#stages) are implemented: the language, the checks on failures, the [figures](#figures), and the [import](#the-import). The user took the recommended option of each of the six [Decisions](#decisions) on 2027-01-02.

The user confirmed on the same day what stage 1 added to the design:

- Where the placements agree on the verdict and differ in a time or a loss, the worst value is shown for `met`, and the best for `unmet`.
- A zone that the model does not declare can fail too, so `tolerates(App, 1).over("zone")` is `unmet` for a service on one part in `oneOf(Tokyo)`.
- Over 4,096 placements the answer is `not decided` (`TooManyPlacements`). A check that splits by role seldom gets there. `tolerates(App, 1)` without `.over`, and `--basis sla`, do not split.
- Of a role with `spreadOver`, only the placements that are spread over as many zones as its copies can be in count.
- `can(...).during(S)` takes the place of each part as not known, without regard to `apart`, so it may be `not decided` where the placements would settle it.
- A diagram does not mark a single point of failure for a service that needs a part with a `oneOf`, and says so.

The user confirmed on the same day what stage 2 added to the design:

- A zone that the model does not declare has no figures, so it is left out of the range, and the output says so. Then `slo` and `maxOutages` are `not decided` (`ZoneNotDeclared`), and `avail` and `cost` exit with 2 even without an `slo`. `oneOf(Tokyo)` always does this. A list of zones does not.
- `slo` and `maxOutages` are decided for each placement, and are `met` or `unmet` only where all the placements agree.
- `cuts` lists the sets that stop the service in every placement apart from those that stop it in some. It names no zone that is not declared.
- Each column of `impact` is a range, and the rows are in the order of the highest importance.
- The total of `cost` adds all the services in the same placement, and then takes the range, so it can be narrower than the sum of the ranges.
- Over 4,096 placements the answer is `not decided` (`TooManyPlacements`). The total of `cost` counts the services that share a store together.

This document describes a way to write "this part is in one of these zones, and not in that of the other", and says what a check answers when it depends on which zone that is.

## The problem

`in: [ZoneA, ZoneB]` says that both zones must be up. It was the only way to name two zones, so until stage 3 the import wrote a part whose zone it does not know as if it were in every zone it may be in, or as if it were in the region. Both are approximations, and each is wrong somewhere.

| What the state leaves open | What the import wrote | What was wrong |
|---|---|---|
| The zones of a pair that the vendor keeps apart (P76) | The primary in each zone, the standby in the region | The loss of two zones is a false `met` |
| Which part of a Cloud SQL instance is the primary after a failover (P77) | The zones that were asked for, and a note | `meetsRto` of the loss of the other zone is a false `met` |
| The zone of one part (P71, P72, P76) | The part in each zone | The loss of a zone that it is not in is a false `unmet` |
| A zone that the state does not name | Nothing | The loss of that zone is a false `met` |

## The language

```text
const Orders: CloudSqlEnterpriseHa = { needs: 1, switchover: 60s, replication: "sync", apart: "zone" }
const OrdersPrimary: Component = { type: "rdbms", in: oneOf(ZoneA, ZoneB), fulfils: [primary(Orders)] }
const OrdersStandby: Component = { type: "rdbms", in: oneOf(ZoneA, ZoneB), fulfils: [Orders] }
```

- **`in: oneOf(A, B, ...)`** on a component: it is in exactly one of them, and the model does not say which.
- **A region in `oneOf`** stands for any zone in it: each `Zone` that the model declares there, or one that the model does not declare. `in: oneOf(Tokyo)` says that only the region is known.
- **`apart: "zone"`** on a role: no one domain of that level holds all its members. For a pair, the two are in different zones. It is what AWS and Google document, and no more: with three members, two may share a zone.

Nothing is needed for "either may be the primary". The two parts of a Cloud SQL instance are alike but for their zones, so a primary in A or B and a standby in the other are the two ways it can be.

What `check` refuses: `oneOf` beside another name or on anything but a component (`InvalidClause`); an `apart` that no placement satisfies, or whose level no domain has (`ApartBroken`); a region in the `oneOf` of a member of a role with `spreadOver` (`SpreadUnplaced`). A type that asks for a zone (`RdsSingleAz`) takes a region in `oneOf`, and one that asks for a region (`DynamoDb`) does not.

## The checks

A **placement** is one choice for every `oneOf` that satisfies every `apart`. A check is `met` when it is met in every placement, `unmet` when it is unmet in every one, and else `not decided`:

```text
survives(App, LoseZoneB): met
meetsRto(App, LoseZoneB): not decided (PlacementsDisagree: depends on where OrdersPrimary and OrdersStandby are; unmet with OrdersPrimary in ZoneB and OrdersStandby in ZoneA)
```

The loss of one zone leaves one of the two parts in every placement, so `survives` is `met`. Whether it takes the primary is open.

- **Where the placements agree and a time or a loss differs,** the report shows the worst of them for `met` and the best for `unmet`, and says so: `(in the worst placement)`. Where only what sets the figure differs, it says `(in one of the placements)`. The path of a recovery leaves out the zone that such a part is in.
- **A placement that is itself `not decided`,** for want of a `maxRepair` say, leaves the check `not decided`.
- **`tolerates(...).over("zone")`** counts a zone that the model does not declare too, so one part `in: oneOf(Tokyo)` does not tolerate the loss of a zone, whatever zones are declared. Where each placement has a counterexample of its own, the check is `unmet in every placement`, with one of them.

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

The placements of a model multiply: a pair with neither zone known in three zones has 6, three pairs have 216, and ten have 6^10. [`placements.rs`](../crates/infracle-core/src/placements.rs) tries far fewer, without a change of any verdict:

- **Places that the scenario does not tell apart are one.** Only which of the domains that a scenario names a part is in counts.
- **Stores are judged one by one.** Where the rest of the model sees some parts through one role alone, `survives`, `meetsRto` and `meetsRpo` only need that role's worst and its best: each of them gets no better for a service when a role it needs does worse. The worst is by how long the role is down, and not only by whether it is.
- **`tolerates(...).over(L)`** asks the same of each set of `n` domains.

Parts are tried together, up to 4,096 placements, where this does not hold: parts that two roles share or that something else names, a store below another store, a role with `mode: "shards"`, a scenario with `after`, a `soft(X, 1h)` on the way for `survives` and `tolerates`, `tolerates` without `.over`, and everything under `--basis sla`. Past the limit the check is `not decided` (`TooManyPlacements`). That also goes for a `tolerates(...).over(L)` that some placement fails and no one set of domains fails in all of them.

`verify` of 40 pairs in one service, with five checks, takes 0.3 s.

[`prototype/placement/oracle.py`](../prototype/placement/oracle.py) writes out every placement of random models, asks the binary about each, and compares the fold with the one answer. Its models have failover, plain, ring, consensus and shards roles, `apart` and `spreadOver`, parts in two roles, backups, stores below stores, graces, scenarios with `after`, `destroys` and `corrupts`, and both bases. No verdict, outage length or loss differed on 2,445 models with 55,351 placements. Flows are not among them: the tests have two by hand.

The [figures](#figures) do not split like that, because stores in one zone fail together.

## Figures

`avail`, `cuts`, `impact` and `cost` read a service in every placement, and show the lowest and the highest value:

```text
  ranges over:             every place of OrdersPrimary and OrdersStandby
  availability (exact):    99.99376% to 99.99428%
  switchover term:         0.00081% to 0.00108%
  slo 99.9% / 30d: met  (expected downtime 2.8 to 3.2 min, budget 43.2 min)
```

Both ends are exact: each is the figure of some placement. Two figures may have their ends in different placements, so the ends of two lines do not add up to those of a third. Where both ends read the same, one value is shown.

- **A verdict (`slo`, `maxOutages`)** is given in each placement, and is `met` or `unmet` when they all agree. Otherwise it is `not decided` (`PlacementsDisagree`), as for any check.
- **A zone that the model does not declare has no figure.** Such a placement is left out of the range, and the line `ranges over` says so. A verdict on the figure is then `not decided` (`ZoneNotDeclared`), since it says nothing about that placement, and the exit code is 2. To settle it, write the zones in the `oneOf` in place of the region.
- **Cut sets** are of two kinds. `minimal cut sets` are those that stop the service in every placement. `more, by where P is` are those that stop it in some. For one part in `oneOf(ZoneA, ZoneB)`, `{ZoneA, ZoneB}` is of the first kind, and `{ZoneA}` and `{ZoneB}` are of the second. No set names a zone that the model does not declare.
- **`impact`** gives the range of each column. An event that does not matter in a placement is worth 0 there. The rows are in the order of the highest importance. In the blast radius a service may be `down in the worst placement, up in the best`.
- **`cost`** sums the services in each placement and takes the range of the sum. Two services that need the same store, or stores kept apart from each other, can have a total with a smaller range than the sum of theirs.

Placements are tried one by one, up to 4,096 for each service, or for the services that share a store in the total of `cost`. Past that the figure is `not decided` (`TooManyPlacements`). A pair apart in two zones has 2 placements and a pair apart in three zones has 6, so 12 pairs of the first kind are within the limit, and 4 of the second. A pair of which only the region is known has 13 in three declared zones, since each part may also be in one that is not declared: 3 such pairs are within the limit. The time grows with the number of placements, on one machine:

| One service on | Placements | `verify` | `avail` |
|---|---|---|---|
| 5 pairs in two zones | 32 | 0.2 s | |
| 8 pairs in two zones | 256 | 1.6 s | 1.0 s |
| 4 pairs in three zones | 1,296 | 4.2 s | 2.3 s |
| 3 pairs somewhere in a region of three zones | 2,197 | 0.8 s | 0.4 s |
| 11 pairs in two zones | 2,048 | | 11 s |

[`prototype/placement/figures.py`](../prototype/placement/figures.py) gives the models of `oracle.py` figures, prices, a second service and a flow through a hop, writes out every placement, and compares each line of `verify` and `cost`. No line differed on 1,530 models with 24,935 placements, under both bases. What a range leaves out, and what a verdict is then, is written in that script as it is written here, so it does not test those rules themselves.

## The other readers of `in`

Each placement is a model with one place for each part, and every rule reads it as it reads any other. What follows from that:

| Reader | With a `oneOf` |
|---|---|
| `slaAcross`, `--basis sla` | The role folds into its `sla` where the condition holds in every placement. `apart: "zone"` makes it hold. `slaAcross` itself does not say that the parts are apart: it is the condition of a contract, and a model may break it |
| `spreadOver` | Each placement puts the member in one zone, and the members are in enough zones to hold the copies. A region in the `oneOf` is `SpreadUnplaced` |
| Temporal properties | `not decided` (`PlacementOpen`) where what the property names needs a part with a `oneOf` |
| `can(...).during(S)` | Where the part is counts as not known, if the scenario stops some of its places and not the others. Each part by itself, so `apart` decides nothing here |
| Figures, `cuts`, `impact`, `cost` | A range over the placements ([Figures](#figures)) |
| `resistsCompromise`, `cannot` | No change: they do not read `in` |
| The diagrams | The part is drawn once, in the domain that holds all its places, with its zones in the label. The single points of failure that are marked hold in every placement, and the diagram says which services may have more |
| `drift` | Takes a `oneOf` that the state gives too, and one of an `override` whose places the state all allows ([The import](#the-import)) |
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

- **(a) Recommended: a range,** `availability: 99.90% to 99.95%`, from the two bounds. A check that compares a figure uses the bound that is safe for it. A zone that the model does not declare has no figure, so that placement is left out of the range, and the output says so.
- (b) The figure of the worst case alone.

### Decision 6: the subnets of a part

A cache node in zone A is on the subnets of zone A. The import writes each subnet as `uncertain(...)`, so an attacker gets to the node and no flow does.

- **(a) Recommended: no change now.** An attacker is read as reaching each subnet, which is safe, and an `override` opens the flow.
- (b) Tie the subnet to the zone in the same placement, so that a flow is checked in each. It needs a way to write the tie.

## Stages

1. **The language, and the checks on failures,** with an oracle that tries every placement. Done. Written by hand only: the import does not change, so no verdict of an existing model does.
2. **The figures,** with an oracle of the same kind. Done.
3. **The import** writes `oneOf` and `apart` in place of what P71, P72 and P76 wrote. `drift` takes a zone that is one of them. Each file with such a part is drift, and has to be imported again. Done.

The import comes last because a model with a `oneOf` would have lost its figures until stage 2.

## The import

What it writes is in [terraform.md](./terraform.md#a-part-whose-zone-the-state-does-not-hold). What came out otherwise than the [table of the design](#measured) says, or was left open there, and the user confirmed on 2027-01-02:

- **A Cloud SQL instance with one zone named** is `oneOf` the region for both parts. That one of the two is in the named zone cannot be written, so the loss of two other zones is `not decided`. The table counts it as decided.
- **`drift` reads the parts of a role together:** an `override` that puts all of them in one zone, or none in the zone that the state names for one of the two, is a difference. It takes a zone only from an `override`, and not from a generated file, as an earlier import wrote zones that it did not know.
- **A zone that only a URL or another resource names is no longer declared** for the sake of a store: `oneOf(<region>)` holds it. An `override` that names it has to declare it.
- **A diagram marks the single points of failure that hold in every placement,** which changes what stage 1 added. With none marked, each model with a Cloud SQL `REGIONAL` would have lost its marks.
- **A single cache node without a zone** stays a `Component` with `type: "cache"`. `ElastiCacheSingleAz` takes a `oneOf` too, and would give the node that SLA.
- **A store of which only the region is known has no verdict on a figure** (`ZoneNotDeclared`), by Decision 2. That is each Cloud SQL `REGIONAL` without a `location_preference`. An `override` with the zones of the region in the `oneOf` settles it.

On 4,900 random stores no verdict of `survives` is false, and those of `meetsRto` and `meetsRpo` that are false are of the primary of a cache ([Decision 4](#decision-4-the-primary-of-elasticache)).

None of the tracked states lacks the zone of a store. Seven have a Cloud SQL `REGIONAL`, one each. No verdict and no exit code of the tracked models changed, and the `cuts` of four of them are now in two lists.

## Not covered

- **A NAT gateway whose subnet is in another state** is in the region, and no zone loss reaches it. `oneOf` of the region would fit it. Several gateways are usually in different zones, which the state does not say and no vendor promises, so each check over them would be `not decided`.
- **`apart` between parts of different roles.**
- **How likely each placement is.** No figure weighs them.
