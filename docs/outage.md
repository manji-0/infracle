# Outage frequency and length (P8)

<!-- derived-from ./metrics.md#p8-outage-frequency-and-length -->
<!-- constrained-by ./design.md#core-semantics-basic-events-and-the-structure-function -->

This document defines a check that computes how many times a year a service stops and how many minutes each outage lasts on average.

## The question

Two designs can have the same 99.95% availability. One stops once a year for 4 hours. The other stops 50 times a year for 5 minutes each. The first outage uses up a whole month's SLO allowance. In the second, users see failures often. Availability cannot tell them apart, so this check gives frequency and length.

## Computation

### Outages from structure

The failure frequency of event `e` (count per unit time) is `w_e = 1 / (mtbf_e + mttr_e)`. An event can fail only while it is up, so it is not `1 / mtbf`.

When events fail independently and the structure function is monotone, the frequency at which the service stops is exactly:

```text
F = Σ_e I(e) × w_e
```

`I(e)` is the P7 Birnbaum importance. The service stops the moment `e` fails exactly when the other events are in a state that depends on `e`, and `I(e)` is the probability of that. An event with `mttr: 0s` is repaired the moment it fails: it stops the service for no time, so it is left out of `F` (audit P3). Until P34 it counted, and `maxOutages` read outages of length 0. The mean outage time is `D = (1 - A) / F`. `A` is the availability computed with the same probabilities.

### Outages from switchover

At each failover, the service stops for `switchover`. A switchover is a transition where the service is up, one event's failure stops the primary, and the service does not stop once the standby serves. It costs `switchover` only when the service stops while the role switches: when another branch carries the service meanwhile, as a second site does, it costs nothing (audit P1). Its frequency is counted the same way as structural outages, and is exactly:

```text
F_sw = Σ_r Σ_e w_e × Pr[ some serving member of r up with e up and down with e down
                           ∧ S up with e down ∧ S down with e down and r switching ]
```

`r` is a role that switches and that the service goes through: a failover role, whose serving member is its primary, or a role with `switchover` and no `mode`, whose serving members are those marked `primary` or every member ([transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role)). `e` is an event of a serving member's machine. One transition that stops two serving members of one role counts once for it. The probability is over events other than `e`. Besides events that stop the primary alone, events that stop it together with the failure of other events are counted. The switchover time term is `U_sw = Σ_r F_sw,r × switchover_r`. Failures during a switchover are ignored, so this is the only first-order approximation. A role with `switchover: 0s` adds no outage to `F_sw`.

Structural outages count transitions where the service stops, and switchovers count transitions where it does not, so no transition is counted twice. If one transition stops the primaries of two roles, it is counted per role.

### Total

| Quantity | Formula |
|---|---|
| Outage count (per year) | `F + F_sw` |
| Mean outage time | `((1 - A) + U_sw) / (F + F_sw)` |
| Outage time per year | `(1 - A) + U_sw`, multiplied by one year |

`U_sw` is the switchover time term. Here, as for `A`, the up probability of each event is computed as `mtbf / (mtbf + mttr)`. The `switchover term` of `avail` uses probabilities on the same basis as availability, so if some event has `estimate`, it differs from this `U_sw`.

## Probability basis

- Frequency is computed from `mtbf` and `mttr`. If an event on the service's machines lacks either, the frequency is `not decided` (`RateMissing`).
- To stay consistent with frequency, `A` is also computed from each event's `mtbf / (mtbf + mttr)`. Even for an event with `estimate`, `estimate` is not used. When this `A` differs from the value of `avail`, both are printed to show the difference.
- `--basis sla` has no failure rate, so it gives no frequency. The output is `not decided (NoRatesUnderSla)`.

## Target

A `Service` can have the field `maxOutages` (count per year, a number). With it, `avail` and `verify` give a verdict next to the SLO.

| Condition | Verdict |
|---|---|
| `F + F_sw <= maxOutages` | met |
| `F + F_sw > maxOutages` | unmet |
| Frequency is `not decided` | `not decided` |

The output has this form.

```text
  outages:                 2.31 per year, mean 11.4 min  (structure 1.95/y x 12.9 min; switchover 0.36/y x 1 min)
  outage objective 4/y:    met
```

## Verification

- Brute-force check: in the prototype, for every combination `x` of failures, sum the frequency of transitions where the service is up and the failure of event `e` stops it.

  ```text
  F = Σ_{x where S is up} P(x) × Σ_{e up in x whose failure stops S} (1 / mtbf_e)
  ```

  This is an independent computation with a different form from `Σ_e I(e) × w_e`. The samples confirm they match as rational numbers. Switchover works the same way: sum the transitions where, in `x`, `e` and the primary are up, and the failure of `e` stops the primary but not the service, then compare with `F_sw`.
- The product of frequency and mean time equals the unavailability `(1 - A) + U_sw`.
- As `mttr` approaches 0, the mean outage time approaches 0 and the frequency approaches `Σ I(e) / mtbf_e`.

## What the prototype confirmed

I computed the two formulas as rational numbers on a model of `samples/checkout/checkout-fixed.infra` where components with only `estimate` get `mtbf: 4000h, mttr: 30m`.

| Quantity | Value |
|---|---|
| Brute-force transition frequency and `Σ_e I(e) × w_e` | Match as rational numbers |
| Availability `A` from `mtbf` and `mttr` | 99.95761% |
| Structural outage count | 6.83 per year |
| Mean outage time per outage | 32.6 minutes |

Outages from switchover are not included. This prototype is a throwaway scratch. At implementation time, I add the same computation to `prototype/infracle_proto.py` and use it for matching.

I decided how to count switchover by building `prototype/outage_proto.py` in FO.

| What was checked | Result |
|---|---|
| Closed formula against transition enumeration on 300 random models | Match as rational numbers. In all 205 models with switchover, the value differs from the pre-FO `Σ 1 / mtbf` |
| Model where the primary and standby have `mtbf: 100h, mttr: 100h` | 21.90 per year. Pre-FO: 87.60. Simulation: 22.22 |
| Model where the primary depends on a 1-of-2 role | 44.54 per year. Pre-FO: 1.00. Simulation: 44.70 |
| Simulation of 3 random models | Closed formula 13.00, 12.10 and 84.38, against simulation 13.14, 12.37 and 85.01 |

The simulation advances the chain for 2 million hours and counts transitions. It does not assume a product-form stationary distribution, so it is a check independent of the closed formula.

## What the implementation confirmed

The implementation is `Analysis::outage_figures` in `crates/infracle-core/src/analysis.rs`. Interpretation choices are in [metrics.md](./metrics.md#points-interpreted-in-p8).

- Tests reproduce the prototype's numbers. With `mtbf: 4000h, mttr: 30m` added to the `estimate`-only components of `checkout-fixed`, structural outages are 6.8262 per year, the mean is 32.6 minutes, and `A` is 99.95761%. The test is `crates/infracle-core/tests/outage.rs`.
- The brute-force transition frequency matches `Σ_e I(e) × w_e` as rational numbers, in both `prototype/infracle_proto.py` and the Rust tests. On 300 random models, the switchover frequency `F_sw` and `U_sw` also match brute force, and the product of frequency and mean also matches `(1 - A) + U_sw`.
- `samples/checkout/checkout-outage.infra` is a sample that adds `maxOutages` to the same completed components. `Checkout` has 12.19 outages per year (structure 6.83, switchover 5.37) and meets `maxOutages: 15`. `Storefront` has 4.58 per year and exceeds `maxOutages: 2`. Before FO, it was 12.21 per year (switchover 5.38).
- The `1 min` in the output example above is `1.0 min` in the implementation. Mean minutes are given to one decimal place.
