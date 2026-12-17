# Twin classes of users: each figure once per kind of shard (P38)

<!-- constrained-by ./shares.md#which-reader-reads-which-user -->
<!-- derived-from ./cluster-mode.md#implemented -->

Status: implemented in P38. It changes no figure.

## The problem

The figures that are a mean over users (docs/shares.md, Decision 1) are computed once per class of users. With `quorum`, each class's circuit holds every shard, so the switchover count of every shard runs once per class: `n` classes times `n` shards, each on a diagram that grows with `n`. On the models of [`prototype/cluster-mode/scale.py`](../prototype/cluster-mode/scale.py), `verify` takes 18 s with 60 shards and 100 s with 90.

At 60 shards, a profile puts 86% of the time in the switchover rows: 45% in the rows read with the probability up (the switchover term) and 41% in the rows read with the outage probability (`outages`). Since P38 `avail` (and so `verify`) reads the two figures from one build of their diagrams on the estimate basis; `impact` and `cost`, which read only the first, build only for it. A deadline that stops that build leaves both figures not decided, where the switchover term could be decided before; the language server's runs read the availability first, as before. The other per-class readers (exact availability, `fully up`, the importances) take the rest.

Most shards are alike. The import writes one failover role per shard, its nodes of the same type in the zones of `node_group_configuration`, so a group of 60 shards over three zones has a few kinds of shard, not 60. Two classes whose shards are alike in every respect but their names see the same figures.

## Twins

Two classes are **twins** when a renaming `σ` maps one class's circuit onto the other's.

- **What `σ` swaps.** For each shards role where the classes choose different members, `σ` swaps those two members: a component member with the other component, and a member role with the other role and its components, pair by pair in model order. Every other node and event maps to itself.
- **What must agree.** Every root of the circuit is checked, not only the services. The gates must be the same under `σ`, with the members of `And` and `AtLeast` as sets and the members of a failover gate in order. Every swapped event has the same figures (`mtbf`, `mttr`, `availability` and the rest of its figures), and every swapped role the same fields. Under `--basis sla` the circuit on the estimate basis is checked as well.

The check is a test, not an assumption. A shard that requires a sidecar of its own, a different `mtbf`, or a route through one shard's subnet fails it. A class that has no twin is computed as now.

The classes are put in orbits in model order. Each class is first read with every name a swap can rename erased (every member of a shards role, and every member of a member role): twins read alike that way. It is then checked against the representative of each orbit so far that reads alike, and either joins the first one it is a twin of, with its `σ`, or starts a new one.

## What each reader reads

Each per-class reader reads only the representatives.

- **A mean of one figure** (exact availability, `fully up`, the switchover term, the outage figures): the representative's figure times the share of the users its orbit's classes hold together. Since P40 a class weighs its share ([shares.md](./shares.md#unequal-shares-p40)); without `share` every class weighs the same, and the orbit's weight is its size over the number of classes. Twins compare no weight: two classes whose members differ only in weight stay twins.
- **A mean per event** (`impact` importances and their shares of the switchover term): a class in an orbit has the representative's row of `σ(e)` as its row of `e`. The mean of `e` sums those rows over the classes, each weighted by its share, so each event's mean is the same sum as before. An event whose row is `not decided` for some class is still `not decided`.
- **The worst user** (`cuts`, `survives`, `meetsRto`, `meetsRpo`) and the share of users a failure set stops read every class as now. They evaluate the circuit for given failures and build no probability, and given failures are not symmetric.

Every figure is an exact rational, and a sum does not depend on its order, so the output is the same, byte for byte, with two exceptions:

- **Errors.** A `not decided` reason names the events of the class that gave it. The representative of an orbit is its first class, so the first class whose figure is not decided is always a representative, and its own reason is printed as before. When some importance row is `not decided`, every class is read as before.
- **The node cap.** Twins number their events differently, so their diagrams can differ in size. Near the cap, a twin that would have passed it no longer computes, and its representative's figure stands for it.

## Cost

The check costs one pass over each class's circuits with the names erased, and one per representative it is compared with, each linear in the circuit. A group of `n` alike shards over `z` zones has about `z` orbits, so the switchover count runs `z × n` times rather than `n × n`.

When no class has a twin, nothing is saved and the check is the cost. Without the erased reading, every class was compared with every orbit: two shards roles of 64 components, each in a zone of its own, took 497 s against 5.4 s before. With it, they take 6.6 s; 60 shards with a different `mtbf` each take 18.6 s against 22.3 s before (both figures in one pass).

## Measured

`verify` on the models of `scale.py`, with `quorum`, median of five runs:

| Shards | Before P38 | Both figures in one pass | Twins too |
|---|---|---|---|
| 10 | 0.07 s | | 0.03 s |
| 20 | 0.52 s | | 0.13 s |
| 30 | 1.84 s | | 0.36 s |
| 45 | 7.5 s | 6.7 s | 1.1 s |
| 60 | 21.3 s | 18.1 s | 2.6 s |
| 90 | 100 s | | 8.7 s |

Each group there has three kinds of shard, so three orbits. The worst-user readers still read every class, and the 90 class circuits take 239 MB at most.

## Verification

- All 1,056 models, the three oracles (cluster mode 200 of 200, shards 60 of 60, ordered failures 200 of 200), and `scale.py` at 30 to 90 shards against the binary before P38: byte-identical output.
- `a_figure_a_sidecar_or_a_zone_keeps_two_shards_apart`: each kind of difference above (a figure, a sidecar, a zone, a primary and replica swapped between zones) splits the orbit.
- `twin_classes_read_the_figures_of_every_class`: on 40 random shards roles, 28 of them with twins, `avail` and `impact` read through orbits print what they print with every class its own orbit. Since P40 some members carry a `share`, and 25 of the 40 have an orbit whose classes differ in weight; the orbits' mean availability is checked against each class's own figure weighted by its share, since an orbit weighted by its size would pass the comparison with every class its own orbit.
- Each of these mutations fails a test: no figure compared, a mean not weighted by the orbit's size (since P40, its total weight), an importance row not renamed, and the role of a failover gate not renamed.
