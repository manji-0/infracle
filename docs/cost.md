# Cost (P26)

<!-- constrained-by ./outage.md#total -->
<!-- constrained-by ./variants.md#semantics -->
<!-- derived-from ./metrics.md#metrics-and-status -->

This document defines `infracle cost`. It adds the monthly price of the parts to the expected monthly cost of downtime, and compares the totals of several models.

## The question

Redundancy costs money every month and saves money only when something fails. A second zone doubles the app servers but removes most of the downtime. Whether that pays depends on what an hour of downtime costs the business. `avail` tells you how much downtime each design has, but not whether removing it is worth its price. `cost` puts both in one unit and compares variants side by side.

## Language additions

| Field | On | Value | Meaning |
|---|---|---|---|
| `monthlyCost` | `Component`, `Link`, `Network` | number, 0 or more | What the part costs per month |
| `downtimeCost` | `Service` | number, 0 or more | What one hour of the service being down costs |

- Both are plain numbers. A model uses one currency, and `cost` never converts. Compare only models priced in the same currency.
- Decimals are allowed (`0.5`). A string, a duration, or a boolean is `InvalidClause`. A negative number is a lexical error, `Syntax`, as for `maxOutages` ([metrics.md](./metrics.md)).
- A user `interface` can set a default, such as `monthlyCost = 120` on `interface AppVm extends Component`. Every declaration of that type then gets the price unless it writes its own. The built-in presets carry no prices, because a price depends on size, region, and contract.
- No other command reads these fields.

```text
const App1: Component = { label: "app (1a)", type: "vm", estimate: 99.5, in: Az1,
  fulfils: AppTier, monthlyCost: 140 }
const Checkout: Service = { label: "checkout", slo: 99.9, requires: [AppTier],
  downtimeCost: 2000 }
```

## Computation

A month is 730 hours, one twelfth of the 8760-hour year in [outage.md](./outage.md#total).

| Quantity | Formula |
|---|---|
| Infrastructure | `Σ monthlyCost` over every `Component`, `Link`, and priced `Network` in the model. A right to call counts only with a price ([missing figures](#missing-figures)) |
| Downtime of service `S` | `U(S) × 730 × downtimeCost(S)` |
| Total | Infrastructure `+ Σ_S` downtime of `S` |

- `U(S)` is the unavailability on the `slo` line of `avail`: `(1 - availability) + failover term`, on the chosen `--basis`. A service without `slo` uses the same value.
- A part shared by two services counts once, because infrastructure is summed over the model, not per service.
- A role with `replicas` does not add members. Its members are declared components, and each is priced once.
- Every value is an exact rational. The output rounds it to 2 decimal places.

Under `--basis estimate`, the downtime figure is an expected cost. Under `--basis sla`, it is the cost if every part runs exactly at its contract floor. It is not an expectation, and it can be far above the expected cost.

## Missing figures

A missing price is never read as 0. Write `monthlyCost: 0` for a part that costs nothing.

| Missing | Result |
|---|---|
| `monthlyCost` on a `Component` or `Link` | Infrastructure is `not decided (CostMissing: A, B)`, with the parts named |
| `monthlyCost` on a channel of `type: "call"` | Nothing. The import writes one for the right to call a function ([callers.md](./callers.md#what-is-written)), and nobody is billed for a right. A function URL (`type: "url"`) is a resource of the state and wants a price, like a queue |
| `monthlyCost` on a `Network` | Nothing. A network without a price is not counted. Most providers do not bill a VPC or a subnet. A billed gateway is written as a component |
| `downtimeCost` on a `Service` | That service's downtime is `not decided (CostMissing: S)` |
| Availability or the failover term of `S` | That service's downtime is `not decided` with the same reason as `avail` |

The total is `not decided` when infrastructure or any service's downtime is. Its reason lists every missing name in the model, parts first and then services.

## Output

```text
infracle cost <path>... [--basis estimate|sla] [--bdd-nodes N]
```

Each `<path>` is a model, as for the other commands: a file or a `MODEL` directory. Variants written with `extends` ([variants.md](./variants.md)) are the usual input.

```text
bounds: exact availability by ROBDD (node cap 500000); basis estimate; failover term first order; a month is 730 h

model samples/cost/shop.infra
  infrastructure:      1365.00 per month
    Db1                 400.00
    Db2                 400.00
    App1                140.00
    App2                140.00
    Cache               120.00
    Dns                  50.00
    NatA                 45.00
    NatB                 45.00
    Lb                   25.00
    PayGw                 0.00
  downtime Checkout:    903.83 per month  (unavailability 0.06191%, 2000.00 per hour)
  downtime Storefront:   23.14 per month  (unavailability 0.01057%, 300.00 per hour)
  total:               2291.97 per month

model samples/cost/shop-single-az.infra
samples/cost/shop.infra:28:20: warning[NotFailover]: `primary` has no effect: role `Database` has no `mode: "failover"` and no `switchover`
  infrastructure:       780.00 per month
    Db1                 400.00
    App1                140.00
    Cache               120.00
    Dns                  50.00
    NatA                 45.00
    Lb                   25.00
    PayGw                 0.00
  downtime Checkout:   3941.50 per month  (unavailability 0.26997%, 2000.00 per hour)
  downtime Storefront:   23.14 per month  (unavailability 0.01057%, 300.00 per hour)
  total:               4744.64 per month

compare                            infrastructure  downtime    total
samples/cost/shop.infra                   1365.00    926.97  2291.97
samples/cost/shop-single-az.infra          780.00   3964.64  4744.64
```

- The first line is the `bounds:` line, printed once.
- Each model starts with `model <path>`, with the path as given. Its diagnostics follow, in the same form as `check`. A model with an error prints its diagnostics and nothing else, and its row in `compare` reads `error`.
- The parts are listed by price, highest first, then by name. Networks without a price are left out.
- Where a service needs a component with `in: oneOf(...)`, its downtime and the total are ranges, as `6.08 to 31.91`. The total is summed in each placement, so its range may be smaller than the sum of the ranges ([unknown-placement.md](./unknown-placement.md#figures)).
- The `compare` table appears only with two or more paths. Its rows follow the order of the paths.
- Exit code: 1 if any model has an error, else 2 if any figure is `not decided`, else 0. `cost` has no verdict.

## Limits

- **No cost per incident.** Some outages cost a fixed amount each time (a support call, a refund). The outage count from [outage.md](./outage.md) could carry one, but it needs `mtbf` and `mttr` on every event, which most models lack.
- **No cost of lost data.** `meetsRpo` computes the loss of a scenario, but scenarios have no frequency, so there is no expected loss per month.
- **Usage is not modeled.** Transfer, requests, and storage that grow with traffic are written as the expected monthly figure on the part that bills them.
- **Generated models.** A price goes on a generated component with a field override, `override InstanceAppA { monthlyCost: 140 }`, in the file that extends `generated.infra` ([variants.md](./variants.md#overriding-fields-b3)). The declaration is not copied, so it still follows the state. `samples/terraform-flow/priced.infra` prices every part of that sample this way. A part with no price is `CostMissing`, so a resource added by regeneration shows up there until it has one. One billed resource can become two components, such as the primary and standby of a Multi-AZ `aws_db_instance`. Put the whole price on one and `monthlyCost: 0` on the other.

## Verification

- Hand-computed values. One VM with `estimate: 99.9`, `monthlyCost: 100`, and a service with `downtimeCost: 1000` gives downtime `0.001 × 730 × 1000 = 730.00` and a total of `830.00`. Two such VMs in two zones whose `estimate` is 99.9, with `needs: 1`, give `U = (1 - 0.999²)² = 0.000003996001`, downtime `2.92`, and a total of `202.92`.
- The downtime uses the same `U` as the `slo` line. A test reads both from one model and checks `downtime = U × 730 × downtimeCost` as rationals.
- Each missing-figure row of the table above has a test, including a model with no prices at all.
- A generated model priced entirely by field overrides (`samples/terraform-flow/priced.infra`) has a decided total, and the same model without them is `not decided`.
- `samples/cost/` holds a two-zone shop and a single-zone variant. The single-zone variant costs less per month and loses more to downtime.
