# ElastiCache cluster mode as shards (P37)

<!-- derived-from ./shares.md#language -->
<!-- constrained-by ./terraform.md#t5-managed-data-stores -->

Status: implemented in P37. The user took every recommended Decision. [Implemented](#implemented) lists what the design did not say.

## The problem

`import terraform` leaves an ElastiCache replication group with cluster mode enabled (`num_node_groups` 2 or more) as a `// not modeled` line ([terraform.md](./terraform.md#t5-managed-data-stores)). One role that needs one node would overstate a group whose keys are split over its shards. P36 added `mode: "shards"` ([shares.md](./shares.md#language)): each member serves its own share of the users. A cluster-mode group is that shape. Each shard holds its own hash slots and fails over on its own.

Today the language cannot write it. A member of a shards role is a component, and a shard has no failure of its own: it is a failover pair of nodes. A component standing in for the shard is a basic event. With `estimate: 100` it still shows as a cut (`{S1} (33.3% of users)`), and the outage count is `RateMissing` (checked on a three-shard model in the session's scratch).

## What AWS documents

Sources were read for this memo. Each line quotes its page.

- **A shard with no primary stops its own slots only, by default.** The parameter `cluster-require-full-coverage` is "Default: no", "Modifiable: yes". With `yes`, nodes "stop accepting queries if they detect there is at least one hash slot uncovered" ([ElastiCache parameters](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/ParameterGroups.Engine.html)). Open-source Redis and Valkey default to `yes` ([Valkey cluster tutorial](https://valkey.io/topics/cluster-tutorial/)).
- **Losing the quorum of primaries stops everything, by default.** `cluster-allow-reads-when-down`, "Default: no": "When set to the default of no, the replication group rejects all commands" when "a node is not able to reach a quorum of primaries". AWS recommends `yes` "if you are using a cluster with fewer than three node groups" (same page).
- **A shard fails over on its own.** In cluster mode "Automatic failover is always required and cannot be disabled". ElastiCache "promotes the replica with the least replication lag", and writes resume in "typically just a few seconds". Replication is asynchronous, so "a small amount of data might be lost" ([Multi-AZ](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/AutoFailover.html)). No figure is given.
- **Not documented:** whether ElastiCache's managed failover needs the cluster's own vote. In open-source Redis Cluster, a replica wins an election only with "ACKs from the majority of masters" ([cluster spec](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/)). AWS describes per-shard failures and whole-cluster failures, but not several shards failing together.
- **Slots are even by default, and can be uneven.** `NodeGroupConfiguration.Slots` sets a range per shard at creation ([API](https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_NodeGroupConfiguration.html)). A key with a large item is not migrated on rebalance, which "can result in unbalanced shards" ([scaling](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/scaling-redis-cluster-mode-enabled.html)).
- **One request reaches one shard.** Multi-key commands are allowed "only if all the keys involved are in the same hash slot" ([troubleshooting](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/wwe-troubleshooting.html)).
- **The state has every node's zone.** The provider's Read sets `node_group_configuration` from the API for every group with node groups, whether or not the configuration wrote it: `node_group_id`, `slots`, `primary_availability_zone`, `replica_availability_zones` (terraform-provider-aws `replication_group.go`, `flattenNodeGroupConfigurations`). The zones are the members' preferred zones, and the primary is the first member by position. The block exists from provider 6.20.0. `preferred_cache_cluster_azs` is never read back. `parameter_group_name` is read from the first member.

## Language

**Decision 1: what a shard is.** Recommended: a role can be a member of a shards role, with `fulfils` on the role.

```ts
const Cache: Role = { label: "cache", mode: "shards", quorum: "majority" }
const Shard1: Role = { label: "shard 0001", mode: "failover", needs: 1, replication: "async", fulfils: Cache }
const Node1a: Component = { label: "node", type: "cache", in: Za, fulfils: primary(Shard1) }
```

- `fulfils` on a `Role` may name only a shards role (`InvalidClause` otherwise). A shards role may have members that are components, roles, or both.
- A class of users chooses one member of each shards role, as in P36. A chosen role stands in for the shards role. Every other reading of [shares.md](./shares.md#which-reader-reads-which-user) is unchanged: the mean over users for the figures, and the worst user for the checks.
- The code that reads shards roles is small: the classes (`user_classes`), the shards gate in `model.rs`, the resolver's shards checks, and the placement diagram. The readers of the worst user (`meetsRto`, `meetsRpo`, the levels) need a role as a member. Each already reads a role through a component's `requires`.
- The other options:
  - A component that cannot fail, such as `estimate: 100` read as a constant, so that it is in no cut and has no outage count. This changes the meaning of an existing value, and P29 already warns on a perfect `sla` as a likely mistake.
  - No language change: cluster mode stays `// not modeled`.

**Decision 2: the quorum of primaries.** Recommended: `quorum: "majority"` on a shards role. A user is served only while their shard is up and more than half of the shards are up. The import writes it, because the default `cluster-allow-reads-when-down: no` rejects every command without a quorum. The gate is inside the role the resource is named after, so a service that requires `Cache` gets it without naming anything else.

Which gate the quorum is, is an inference: AWS does not document it. Three readings, computed by enumeration ([`prototype/cluster-mode/quorum.py`](../prototype/cluster-mode/quorum.py); zones `mtbf: 8760h, mttr: 4h`, nodes `mtbf: 2000h, mttr: 1h`, one replica per shard, the region left out):

| Group | No gate | Majority of shards up (recommended) | Majority of primaries up, else no promotion |
|---|---|---|---|
| 2 shards, primaries in zones a and b | 0.5 min/y | 0.9 min/y | 1,005 min/y |
| 3 shards, every primary in zone a | 0.5 min/y | 0.5 min/y | 241 min/y |
| 3 shards, primaries spread | 0.5 min/y | 0.5 min/y | 1.7 min/y |

- **No gate** ignores a documented rule.
- **Majority of shards up** reads ElastiCache's per-shard failover as documented ("Writes can resume within seconds"), and the quorum rule as stated. With two shards, losing both nodes of one shard stops everyone.
- **Majority of primaries** reads open-source Redis Cluster's election. With two shards, a single primary failure blocks the other shard's vote, so no failover ever happens. AWS's advice for "fewer than three node groups" points this way, but AWS also documents automatic failover in cluster mode without that condition. If this reading is taken, it needs its own value, `quorum: "primaries"`, and a failover gate that depends on the other shards. That is a larger change than the recommended reading.

**Decision 3: `cluster-require-full-coverage`.** Recommended:

| `parameter_group_name` | Read as |
|---|---|
| a `default.*` group | `no`: shards |
| a custom group in the state, without the parameter or with `no` | shards |
| a custom group in the state with `yes` | `// not modeled`, with the reason: every shard is needed, which is a plain role of the shard roles, and P37 does not add that form |
| a custom group not in the state | shards, with a `// note:` that `yes` would make every shard needed |

**Decision 4: shares.** (Superseded by P40: uneven slots write `share`, [shares.md](./shares.md#unequal-shares-p40).) Recommended: equal shares only, as in P36. A group whose `slots` are uneven gets a `// note:` naming the ranges. The share is a share of the slots, which is a share of the requests only when keys and traffic are spread evenly. The note says so.

## What the import writes

From `node_group_configuration`, for a group named `Cache`:

- `Cache`: `mode: "shards"`, `quorum: "majority"`, `type` and preset choice as today.
- `Cache.Shard0001` and so on, named by `node_group_id`: `mode: "failover"`, `needs: 1`, `replication: "async"`, `fulfils: Cache`, or `fulfils: share(Cache, <slots>)` when the shards' slots differ by more than one (P40). No `switchover` and no `maxLag`, as for cluster mode disabled: `check` stops with `SwitchoverMissing`, and `meetsRpo` is `not decided`. A shard with no replica (`replicas_per_node_group: 0`) is a plain role of its one node with `replication: "none"`.
- `Cache.Shard0001.Node1`, and so on: `type: "cache"`, `in` the zone from `primary_availability_zone` or `replica_availability_zones`, `attaches` the subnet of that zone. The first is `primary(...)`. Without `node_group_configuration` (provider before 6.20.0), the zone is unknown and the node is `in: oneOf(...)` of the zones it may be in, with a note ([terraform.md](./terraform.md#a-part-whose-zone-the-state-does-not-hold)).
- **The `switchover` override.** One bound must be written on every shard role. The note lists one `override` line per shard, as the cluster-mode-disabled note gives one. A way to write it once (a default on the shards role read by its role members) is left out: it would be a second kind of inheritance in the language.
- `drift` compares the zones of each shard ([Implemented](#implemented)).

## What changes

- **Superseded:** [shares.md](./shares.md#what-does-not-read-it) says "`import terraform` does not generate shards roles". After P37 it generates one for ElastiCache cluster mode. The "Not covered" line on cluster mode in [terraform.md](./terraform.md#t5-managed-data-stores) goes.
- Existing models: none writes `fulfils` on a role or `quorum`. The Terraform fixtures have no cluster-mode group (`aws-ecs-aurora-redis` has `num_node_groups: 0`). The all-model comparison must show zero differences.
- Lean: the structure of one user does not change. The quorum is a k-of-n gate over the shard roles; `formal.md` gets a line.

## Implemented

- A role that writes `fulfils` is also a hard entry of the shards role's `requires`: every user at once needs every member, so the readers of the worst user (`cuts`, `tolerates`, `survives`, `meetsRto`, `meetsRpo`) read the member roles with no change of their own. One class's circuit drops those entries and reads the chosen member. A shards role whose members are all roles counts no unit of its own in `meetsRto`.
- The readers that ask which components stand for a role read a shards role's member roles' components too (`Model::flat_members`): a compromise target or sender, a route hop through the role, the network diagram, and the model side of `drift`. For every other role it is the same list as `members`.
- The architecture view draws a dependency on a shards role to each member role's primaries.
- `drift` compares the zones of each shard, as `member zones` on the group: one entry per set of zones, with the number of shards that have it (`[ap-northeast-1a, ap-northeast-1c] ×3`). The shards of the state and of the model are not matched by name, since a model's shard role has no address. A shard whose nodes come to share a zone, and a shard added or removed, are reported; a replica added in a zone its shard already uses is not. `quorum` is not compared. Since P40 each shard's share is, against its slots ([shares.md](./shares.md#implemented)).
- **Cost.** Each class of users has its own analysis, and with `quorum` each class's circuit holds every shard, so the exact switchover count of each failover shard runs once per class. On the models of [`prototype/cluster-mode/scale.py`](../prototype/cluster-mode/scale.py), `verify` takes 0.03 s with 10 shards, 0.13 s with 20, 0.36 s with 30, 1.1 s with 45, 2.6 s with 60 and 8.7 s with 90: classes whose shards are alike but for their names are read once ([twin-classes.md](./twin-classes.md)). The service's diagram is the only one a shard's count hands to the next, so once the table holds half the node cap the nodes it does not reach are dropped between shards (`Bdd::keep`): the cap bounds the nodes held at once, not every node built. Before that, 60 shards reached the cap; before the probabilities were read in integers and a switching role's service was read from the service's diagram, 20 shards took 21 s and 30 reached the cap. Without `quorum`, 30 shards take 0.01 s for `avail`.
- The even split AWS makes leaves the first shard one slot more (5,462, 5,461 and 5,461 of 16,384 over three shards), so the import writes `share` only past a difference of one.
- [`prototype/cluster-mode/oracle.py`](../prototype/cluster-mode/oracle.py) generates shards roles of two to four members, each a failover pair, a single node or now and then a component, in two or three zones, with and without `quorum`. It compares `infracle verify`'s mean availability, `everyone served`, the cuts with their shares and a `survives` with brute force over every failure set and every class, and the switchover term, `avail. with switchover` and the outages with the mean over classes expanded without the shards role (the quorum as a plain role of one never-failing component per majority subset): 200 of 200 agree, 175 of them with a switchover term. Each of these mutations fails it: no quorum gate, a quorum of half rather than more than half, the member roles kept in one class's circuit, and a quorum that counts only component members.
- The all-model comparison against the design commit: no figure changes; one error message lists the two new fields of `Role`.

## Acceptance

- A state with two and three shards, `node_group_configuration` written and absent, one shard with no replica, uneven slots, and each row of Decision 3.
- The figures of the table in Decision 2 for the recommended reading, from `infracle avail` on generated models. They must match `quorum.py`.
- A model with a shards role of roles agrees with brute force over the classes, extending `prototype/shards/oracle.py`.
