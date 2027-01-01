# infracle language reference

<!-- constrained-by ./design.md#core-semantics-basic-events-and-the-structure-function -->
<!-- constrained-by ./network.md#additions-to-the-language -->

This document defines the syntax of `.infra` files and the meaning the checker gives each element. The reasons for the design are in [design.md](./design.md). Command usage is in [cli-reference.md](./cli-reference.md).

## File

A `.infra` file is a sequence of `module`, `import`, `interface`, and `const` declarations and check calls. Whitespace and newlines have no meaning. `//` starts a comment that runs to the end of the line.

- An identifier is ASCII letters, digits, and `_`, and starts with a letter or `_`. There is one namespace. Two declarations cannot share a name, even with different types. `interface` names live in the same namespace.
- A string is enclosed in `"` and cannot contain a newline. It can contain Japanese. `\"` stands for `"` and `\\` for `\`. Any other `\` is a literal character. `\"` does not close a string, so a string that ends in `\` must end with `\\`. An unclosed string is `Syntax`.
- A number is a decimal such as `99.95`. Signs and exponents are not allowed.
- A duration is one word: a number followed directly by a unit (`s`, `m`, `h`, `d`) with no space, such as `45m`. It takes no quotes.
- A boolean is `true` or `false`.

A file can also be a variant of another model ([`extends`](#extends-override-delete)). A file can have at most one `module a.b`. `import { A, B } from "aws"` imports types from a built-in module. `import { A } from "./lib/x.infra"` imports types from a user library. See [`import`](#import-and-built-in-modules). To load a multi-file model, pass a directory. Of the `.infra` files in the directory, those without `export interface` are joined into one model in path order. To refer to a `const` in another file, put the files in the same directory. A file with `export interface` is a [library](#library). It is not a member of the model and is read only when imported.

## Types and declarations

<!-- derived-from ./ts-syntax.md#rules -->

A declaration has the form `const <Id>: <Type> = { <field>: <value>, ... }`. The type annotation is required. Separate fields with `,`. A trailing `,` is allowed. A declaration can span several lines. Writing the same field twice is `InvalidClause`. Relations are written in the subject declaration's [relation fields](#relation-fields).

Types are distinguished by name (nominal typing). Types with the same shape but different names are different types. Every type ends in one of the built-in roots.

| Type | What it is | Fields |
|---|---|---|
| `Domain` | A fault domain. Becomes a basic event. Has no level | `label`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `description`, `in` |
| `Region`, `Zone` | Built-in types that extend `Domain`. They fix the level to `"region"` and `"zone"` | Same as `Domain` |
| `Component` | A placed infrastructure element. Becomes a basic event | `label`, `type`, `scope`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `backupInterval`, `maxRestore`, `retention`, `flushes`, `monthlyCost`, `description`, `in`, `fulfils`, `requires`, `backsUp`, `attaches`, `guardedBy`, `forwardsTo`, `keepsSource`, `passthrough`, `deliversTo`, `senders`, `sendersAll`, `sendersUnread`, `noUnseenCallers`, `compromisable`, `runsAs`, `account`, `shareable`, `admits`, `encryptedWith`, `unlocks`, `codeFrom`, `address`, `marked`, `terraform` |
| `Role` | A role that a group of components fulfills | `label`, `needs`, `degradedBelow`, `replicas`, `spreadOver`, `apart`, `acks`, `interchangeable`, `mode`, `quorum`, `switchover`, `sla`, `fencing`, `replication`, `maxLag`, `description`, `fulfils`, `requires`, `terraform` |
| `Service` | A function visible to users | `label`, `slo`, `window`, `rto`, `rpo`, `maxOutages`, `downtimeCost`, `description`, `requires` |
| `Scenario` | A named set of failures | `label`, `maxDetection`, `description`, `fails`, `destroys`, `corrupts` |
| `Property` | A property. Not a node | `label`, `holds` |
| `Network` | A segment where packets travel by a routing table (a VPC, a subnet, the internet, an on-premises LAN). Becomes a basic event only when it has one of `sla`, `estimate`, `mtbf`, `mttr` | `label`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `monthlyCost`, `description`, `in`, `partOf`, `routes`, `cidr`, `terraform` |
| `Link` | A link joining two networks (a leased line, a VPN, peering). Becomes a basic event, unless it is `partOf` a network | `label`, `type`, `sla`, `estimate`, `mtbf`, `mttr`, `maxRepair`, `monthlyCost`, `description`, `in`, `between`, `entersAt`, `partOf`, `terraform` |
| `Flow` | A flow from endpoint to endpoint (a pipe). Not a basic event. Becomes a gate in the circuit | `label`, `description`, `from`, `to` |
| `Firewall` | Rules that accept flows to a part. Not a basic event, and not in the structure function. See [compromise resistance](#compromise-resistance) | `label`, `description`, `allows`, `allowsAll`, `terraform` |
| `PermissionSet` | A set of permissions a credential carries (an IAM role, a service account). Not a basic event, and not in the structure function. See [permission sets](#permission-sets) | `label`, `description`, `allow`, `deny`, `trusts`, `account`, `policies`, `anyone`, `createdBy`, `requires`, `marked`, `terraform` |
| `Account` | A unit of IAM scope: an AWS account, OU or organization; a GCP project, folder or organization. Not a node. See [permission sets](#permission-sets) | `label`, `description`, `partOf`, `noUnseenDenials`, `noUnseenCallers`, `terraform` |
| `Policy` | A document attached to one permission set, which `revoke` removes whole. Not a node | `label`, `description`, `allow`, `deny`, `account`, `marked`, `terraform` |
| `Guardrail` | A deny, with an optional ceiling `allow`, that binds sets from outside them (an SCP, a permissions boundary, a GCP deny policy). Not a node | `label`, `description`, `deny`, `allow`, `bounds`, `over`, `account`, `managedFrom`, `unseenIn`, `marked`, `terraform` |

For levels other than `Zone` and `Region`, create a type, as in `interface Rack extends Domain { level: "rack" }`. A missing type name is `UnknownReference`. A field the type does not allow is `UnknownClause`. The 16 names above (including `Region` and `Zone`) are built-in type names. Using one as the name of a declaration or `interface` is `NameOverlap`.

Write a property as `const <Id>: Property`; see [Properties](#properties). A property's Id is in the same namespace.

`Network`, `Link`, and `Flow` are the types for networks and flows. The meaning of their fields and how paths are chosen are in [Networks and flows](#networks-and-flows). They are also root types, so an `interface` can extend them.

### Fields

| Field | Value type | Meaning | Default |
|---|---|---|---|
| `label` | string | Display name. Required. Missing is `MissingField` | none |
| `level` | string | Domain level name. A declaration cannot write it. The type decides it: `Region` is `"region"`, `Zone` is `"zone"`. Read by `tolerates(...).over("level")` and a property's `.over("level")`. `"partition"` is reserved for partitions and cannot be used | by type |
| `type` | string | Kind of component. No computation reads it | none |
| `scope` | `"global"` or `"external"` | Shows that not placing the component in a domain is intended. Suppresses `UnplacedComponent` | none |
| `sla` | percentage | Vendor-contract availability. Input to `--basis sla` | none |
| `estimate` | percentage | Estimated up probability. Input to `--basis estimate` | none |
| `mtbf` | duration | Mean time between failures. Greater than 0 | none |
| `mttr` | duration | Mean time to repair. 0 or more. Used to compute availability | none |
| `maxRepair` | duration | Upper bound on the time from failure to being up again. 0 or more. Read by `meetsRto` and by a dependency with a grace, `soft(X, g)` ([delayed.md](./delayed.md)). Do not write it for an event that cannot promise its own repair (a cloud zone, a managed service). A `maxRepair` below the `mttr` of the same event is the warning `MaxRepairBelowMttr`, compared after the type's defaults and any `override` apply | none |
| `needs` | integer, 1 or more | Number of members needed to be up. Must be 1 for a role with `mode: "failover"`, and a majority of the members (`members / 2 + 1`, rounded down) for `mode: "consensus"`. For a role with `replicas`, the number of copies of one datum that must be up | 1 |
| `degradedBelow` | integer, 1 or more | If fewer members than this number are up, the role is `degraded` even if `needs` is met. Can also be written on a `mode: "failover"` role. For a role with `replicas`, the role is `degraded` unless every datum has this many copies up. It must be at least `needs` (`DegradedBelowUnderNeeds`). If it exceeds the member count (`replicas` for a role with `replicas`), the role never becomes `up` (`DegradedBelowUnreachable`). The verdict does not change. The level of `survives` and the `fully up` of `avail` change. The computation is in [degraded.md](./degraded.md#additions-to-the-language). Under `--basis sla`, a role with `sla` folds into one event, so this field is not read (`DegradedBelowUnderSla`) | `needs` |
| `replicas` | integer, 1 or more | Replicate each datum of the role (a stream, a series, a row) to this many members. When written, `needs` and `degradedBelow` count copies. A `needs` above `replicas`, or a role with fewer placement units than `replicas`, is `RoleUnderfilled`. It cannot be combined with `mode: "failover"` (`InvalidClause`). `replication` can only be `"sync"`. The up condition is in [replicas.md](./replicas.md#up-condition). Data loss is in [replicas.md](./replicas.md#data-loss) | none |
| `spreadOver` | domain level name (`"zone"`) | Place the copies from `replicas` in separate domains of this level. Each member must lie in exactly one domain of that level (`SpreadUnplaced`). On a role without `replicas`, it is `InvalidClause` | none |
| `acks` | integer, 1 to `needs` | On a role with `replicas` and `replication: "sync"` only (`InvalidClause` elsewhere, and above `needs`): how many copies acknowledge a write. `meetsRpo` counts a write as lost when that many units lost their data ([replicas.md](./replicas.md#data-loss)) | `needs` |
| `apart` | domain level name (`"zone"`) | No one domain of this level holds every member. It limits where members with `in: oneOf(...)` may be, and with three members two may share a domain. `ApartBroken` when no placement satisfies it, also when every member has a written place, and when no domain has the level. On a role with `mode: "shards"` it is `InvalidClause` ([unknown-placement.md](./unknown-placement.md#the-language)) | none |
| `interchangeable` | `true` or `false` | Any `needs` of the members will do. It changes no verdict and settles the warning `QuorumUnstated`. With `replicas` or `mode` it is `InvalidClause` ([replicas.md](./replicas.md#language-additions)) | `false` |
| `slaAcross` | domain level name (`"zone"`) | The `sla` holds only for members spread over domains of this level, and only while one of them answers: the condition fails when the role has no members, when one domain of the level holds every member (a member in no domain of the level does not count against it), or when it needs more than one member (with `replicas`, more than one unit). Otherwise `check` warns `SlaConditionUnmet` and under `--basis sla` the role does not fold: its members count with their own figures. The multi-zone role presets set it ([presets.md](./presets.md#conditions-of-a-role-sla)). Nothing reads it under `--basis estimate`. On a role without `sla` it is `InvalidClause` | none |
| `mode` | `"failover"`, `"consensus"`, `"shards"` | Redundancy mode of the role. With `failover`, a member marked `primary` and `switchover` are required. With `consensus`, the members vote and commit a write on a majority (etcd, ZooKeeper): `needs` must be that majority and `replication` must be `"sync"`, and `replicas` cannot be written (`InvalidClause`). What it changes is in [consensus.md](./consensus.md). With `shards`, each member serves its own share of the users and only that share (a cell or a shard), equal unless a member writes `fulfils: share(R, w)`: availability, `fully up`, the outages, the switchover term, `impact` and `cost` are means over users, and `cuts`, `tolerates`, `survives`, `meetsRto` and `meetsRpo` read the worst user. `needs`, `degradedBelow`, `switchover`, `failback`, `replication`, `maxLag`, `replicas`, `spreadOver`, `sla`, `slaAcross`, `apart` and `primary(...)` are `InvalidClause` on it ([shares.md](./shares.md)) | none |
| `switchover` | duration | Upper bound on the time from losing a member that serves to the load being served again: on a failover role, from detecting a primary outage to the standby accepting writes. `avail`'s failover term uses it as the length of the outage that the loss causes when the service stops while the role switches; a switchover another branch rides out costs nothing. The recovery time of `meetsRto` also uses it. On a role without `mode` and with two members or more, the members marked `primary` (as many as `needs`) serve and the others are spares, or every member serves when none is marked: a pod rescheduled, a DNS shift ([transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role)). With every member serving, the outage counts for every user, though only the lost member's share stops: for a role whose members each serve their own users, write `mode: "shards"` ([shares.md](./shares.md)). On a role with one member it is the warning `NotFailover`. On a role with `replicas` or `mode: "consensus"` it is `InvalidClause` | none |
| `failback` | duration | On a role with spares and a `switchover` whose members marked `primary` number `needs` (`mode: "failover"`, or `needs` members marked `primary` and more members than that): the primaries take over again once repaired, and the service is down this long. Each move off the primaries is then followed by one failback, including a move during an outage that also stopped the service, and however many primaries the event stopped; a move that leaves the role short of spares costs none. `0s` is a failback that costs nothing, which reads only the primaries' failures. Without `failback`, the members that took over keep serving, and the switchovers of each set of `needs` members count by the time it serves; past 256 such sets the switchover term is not decided (`ServingSetsPastCap`) ([failback.md](./failback.md)). On any other role, such as one where every member serves, it is `InvalidClause` | none |
| `quorum` | `"majority"` | On a `mode: "shards"` role only (`InvalidClause` elsewhere): a user is served only while more than half of the members are up, as Redis Cluster and ElastiCache reject every command without a quorum of primaries ([cluster-mode.md](./cluster-mode.md#language)). Every user at once needs every member, so `cuts`, `meetsRto` and `meetsRpo` are unchanged; the means and the share each cut stops read it | none |
| `withoutStandby` | `"async"`, `"block"` | On a `mode: "failover"` role with `replication: "sync"` only (`InvalidClause` elsewhere): what writes do while no other member is up. `"async"`, the default, keeps taking them, so a standby down when the primary is lost missed the writes since it stopped (`meetsRpo`). `"block"` makes them wait: the role needs `needs + 1` members up, loses nothing, and its availability is lower ([ordered-failures.md](./ordered-failures.md)) | `"async"` |
| `fencing` | `true` or `false` | Whether promotion reliably stops an old primary that a partition hides. Only on a `mode: "failover"` role. Write `true` only when the stop command does not cross the partitioned network | `false` |
| `replication` | `"sync"`, `"async"`, `"none"` | That the role holds data, and the replication mode between members. Only on a `mode: "failover"` role, a `mode: "consensus"` role, a single-member role, or a `replicas` role. A single member allows only `"none"`. A `replicas` role and a consensus role allow only `"sync"`. A violation is `InvalidClause`. `meetsRpo` reads it. With `"none"` on a failover role, only the primary holds the data, so no check promotes a standby while the primary keeps its copy. Once that copy is lost, a standby can take the restore and is promoted `switchover` after it, so `switchover` is still read | none |
| `maxLag` | duration | Upper bound on the lag of `replication: "async"` replication. 0 or more. `async` without `maxLag` is valid, and `meetsRpo` is `not decided` (`MaxLagMissing`) where a failover to its standby sets the loss ([rpo.md](./rpo.md#verdict)). `maxLag` on a role that is not `async` (including a role without `replication`) is the warning `UnusedMaxLag` | none |
| `backupInterval` | duration | Upper bound on the interval between backups. 0 or more. Required on a component with a `backsUp` field. Missing is `BackupIntervalMissing` | none |
| `maxRestore` | duration | Upper bound on the time from the backup being up until the role's data is restored. 0 or more. Only `meetsRto` reads it. When missing, it counts as an unbounded event | none |
| `retention` | duration | Lower bound on how long backups are kept before deletion. 0 or more. Required on a `backsUp` component of a role that is `corrupts`ed. Missing is `RetentionMissing`. `meetsRpo` and `meetsRto` read it to decide whether the corrupted role's backup is usable. The computation is in [corruption.md](./corruption.md#usable-backups) | none |
| `flushes` | `true` or `false` | On a `backsUp` component. `true`: the role's data moves here, so what moved is here only, and losing this component loses it without bound. `false`: this is a copy. On a backup of a role with `replicas` that does not say, `FlushUnstated`; the verdict is that of a copy ([replicas.md](./replicas.md#data-loss)) | none |
| `maxDetection` | duration | Upper bound on the time from corruption until it is noticed. 0 or more. Required on a scenario with `corrupts`. Missing is `DetectionMissing`. On a scenario without `corrupts`, it is `InvalidClause` | none |
| `slo` | percentage | The service's target availability | none |
| `window` | duration | SLO measurement period. Greater than 0 | `30d` |
| `rto` | duration | Recovery time target. 0 or more. `meetsRto` compares against it | none |
| `rpo` | duration | Data loss target. 0 or more. `meetsRpo` compares against it | none |
| `maxOutages` | number | Upper bound on outages per year. Greater than 0. Decimals allowed (`0.5`). `avail` and `verify` compare it with the outage count `F + F_sw`. The computation is in [outage.md](./outage.md) | none |
| `monthlyCost` | amount | `Component`, `Link`, `Network` only. What the part costs per month. 0 or more. Only `infracle cost` reads it. A missing price is never read as 0 ([cost.md](./cost.md#missing-figures)) | none |
| `downtimeCost` | amount | `Service` only. What one hour of the service being down costs. 0 or more. Only `infracle cost` reads it ([cost.md](./cost.md)) | none |
| `description` | string | Description. No check reads it | none |
| `holds` | property form | `Property` only. Write one property form. Required. See [Properties](#properties) | none |
| `routes` | routing table | `Network` only. The form `{ destination: hop, ... }`. See [Networks and flows](#networks-and-flows) | none |
| `cidr` | string | `Network` only. The CIDR of the destination this network represents (`"192.168.0.0/16"`). Only `infracle drift` reads it, and no computation does. Write it to match a destination network that has no address against the route destinations in state, using it as the route key. The value's format is not checked. [terraform.md](./terraform.md#language-additions-1) | none |
| `address` | string | `Component` only. The hostname or IP address the component represents (`"shop-alb-123.ap-northeast-1.elb.amazonaws.com"`). Only `infracle drift` reads it, and no computation does. Write it to match a Cloudflare origin that is not in state against the origin addresses in state, regardless of `label`. The value's format is not checked. [cloudflare.md](./cloudflare.md#language-additions) | none |
| `compromisable` | `true` or `false` | `Component` only. Whether an attacker who connects can take the part over in a compromise check. When written, it overrides the default from `type`. [Compromise resistance](#compromise-resistance) | `true` if `type` is `"vm"`, `"container"`, or `"function"`, otherwise `false` (including no `type`) |
| `keepsSource` | `true` or `false` | `Component` with `forwardsTo` only. In a compromise check, whether the firewall of the relay's target also admits a source that connected to the relay. [Compromise resistance](#compromise-resistance) | `false` |
| `passthrough` | `true` or `false` | `Component` with `forwardsTo` only. In a compromise check, whether the firewall of the relay's target sees only the source that connected to the relay and not the relay itself. Setting both this and `keepsSource: true` is `InvalidClause`. [Compromise resistance](#compromise-resistance) | `false` |
| `sendersAll` | `true` or `false` | `Component` with `deliversTo` (a channel) only. If `true`, anyone can put messages into the channel. Writing it as `true` together with `senders` is `InvalidClause`. Writing only `false` means no one can. [Compromise resistance](#compromise-resistance) | If neither is written, anyone is assumed able to, with the warning `UnrestrictedChannel` |
| `sendersUnread` | `true` or `false` | `Component` with `deliversTo` (a channel) only. `true` says that somebody else may send whom the model does not name. A check that this would change is `not decided`. Together with `sendersAll: true` it is `InvalidClause`; beside `senders` it is not. Either value alone means that nobody is named. An `override` of `senders`, `sendersAll` or `sendersUnread: false` settles it. [Calls through the provider](#calls-through-the-provider) | `false` |
| `noUnseenCallers` | `true` or `false` | `Component`, `Account`. `true` claims that nobody calls this imported function or service, or any of the account and those that are `partOf` it, but whom the model names. What the component says itself counts before its account. [Calls through the provider](#calls-through-the-provider) | `false` |
| `allowsAll` | `true` or `false` | `Firewall` only. If `true`, it allows every source (`0.0.0.0/0`). Writing it together with `allows` is `InvalidClause` | `false` |
| `terraform` | string | `Network`, `Link`, `Component`, `Role`, `Firewall` only. The address of the Terraform resource this declaration maps to (`aws_subnet.private["a"]`). Only `infracle drift` reads it, and no computation does. Writing the same address on two declarations makes the second `InvalidClause`, except on a `Guardrail`, which may repeat an address any declaration writes: an SCP's guardrails carry its attachment's address, one per account, and a permissions boundary's the role's or the user's, and `drift` tells them apart by `label` ([guardrail-import.md, Decision 15](./guardrail-import.md#decision-15-drift-of-guardrails)). In an `extends` chain, the error goes on the one written in the later file, even when a replaced declaration keeps an earlier place in the order. [terraform.md](./terraform.md) | none |
| `in`, `fulfils`, `requires`, `backsUp`, `attaches`, `guardedBy`, `forwardsTo`, `deliversTo`, `senders`, `allows`, `partOf`, `between`, `entersAt`, `from`, `to`, `fails`, `destroys`, `corrupts` | a name, or a list of names | [Relation fields](#relation-fields) | none |

Value types:

- A percentage is a number such as `99.95`, from 0 to 100. A percentage string converts directly to a rational number without passing through floating point.
- A duration is a number followed directly by a unit, such as `45m`. Units are `s` (seconds), `m` (minutes), `h` (hours), and `d` (days). Decimals such as `1.5h` are allowed. Durations take no quotes. A quoted duration is `InvalidClause`, like any value of the wrong type.
- An amount is a number of 0 or more, such as `120` or `0.5`. It carries no unit: a model uses one currency. A negative number is a lexical error, `Syntax`, and a string or a duration is `InvalidClause`.
- A string is enclosed in quotes, such as `"vm"`. Write the values of `type`, `scope`, `mode`, and `replication` as strings, not words. An unquoted word is `InvalidClause`.
- A boolean is `true` or `false`. `fencing`, `compromisable`, `keepsSource`, `passthrough`, `sendersAll`, `sendersUnread`, `noUnseenCallers`, and `allowsAll` read it.
- A routing table is a list of fields and values of the form `{ destination: hop, ... }`. Only `routes` reads it. Keys are names. Values are a name or a list of names of the form `[A, B]`, each `X` or `uncertain(X)`. In any other field it is `InvalidClause`.

A value of the wrong type is `InvalidClause`. A value that violates an `interface` constraint is `ConstraintViolation`.

### How up probability is decided

Each basic event's up probability is decided per basis. The fields read are those after the type's defaults are laid under the declaration, where `estimate`, `mtbf`, and `mttr` come from the type together or not at all ([`interface`](#interface)).

- On the `estimate` basis, use `estimate` if present. Otherwise, if both `mtbf` and `mttr` are present, use `mtbf / (mtbf + mttr)`. If neither, there is no probability.
- On the `sla` basis, use only `sla`. A `domain` cannot have `sla`, so a `domain` left in the structure function on the `sla` basis has no probability.

A `Network` becomes a basic event only when it has one of `sla`, `estimate`, `mtbf`, `mttr`. `maxRepair` alone does not make it one. A network with no numbers never stops by itself. It stops together with the domains it is placed in and its parent. A `Link` is a basic event whether or not it has numbers. Without numbers it is `not decided`, like a component.

When a basic event with no probability is in the support of an availability, that availability is `not decided`. It is not treated as 1.0.

## `interface`

<!-- derived-from ./presets.md#language-additions -->

An `interface` creates a type. A type is a definition shared by declarations that have the same values and constraints.

```text
interface SmallVm extends Component {
  label = "社内標準の VM"
  type = "vm"
  sla = 99.5
  mtbf = 720h
  mttr = 45m
  source = "社内運用記録 2026 上期"
  asOf = "2026-07-01"
}

interface Rdbms extends Component {
  type: "rdbms"
  in: Zone
  mtbf: Duration
}

const Db1: Rdbms = { label: "DB (1a)", mtbf: 2000h, in: Az1 }
```

- `extends` takes exactly one base: a built-in type or another `interface`. A missing `extends` is `Syntax`. A missing name is `UnknownReference`. A cycle is `ExtendsCycle`.
- A field is written in one of two ways. `name = value` is a default, which a declaration can override. `name: constraint` is a constraint, a condition the declaration's value must satisfy. One field cannot have both. Writing both is `InvalidClause`.
- There are four kinds of constraint.

| Constraint | Example | Meaning |
|---|---|---|
| Literal | `type: "rdbms"` | The value equals this. If the declaration omits it, the field takes this value. Numbers and durations are compared by value: `1d` equals `24h` and `99.900` equals `99.9` (since P34, audit P4) |
| Union | `mode: "failover" \| "quorum"` | The value equals one of them |
| Type name | `in: Zone` | The type of the referenced target of a relation field is that type or a type that extends it. The field is also required: a declaration that leaves it out, whatever its `scope`, is `ConstraintViolation` at its name (P29, A5) |
| Required | `mtbf: Duration` | If the declaration omits it, `MissingField`. The type is `Duration`, `number`, `string`, or `boolean` |

- A declaration value that violates a constraint is `ConstraintViolation`. A wrong referenced type is `TypeMismatch`. One diagnostic appears at the value's position. A violating value is not read, so no follow-up diagnostic appears.
- A child `interface` can override a parent's defaults. It can narrow constraints but cannot loosen them. A default or constraint that violates a parent's constraint is `ConstraintViolation`. A default must also obey its own type's constraints.
- A declaration's value is the type's defaults and literal constraints overlaid with the declaration's own values. For a field in both, the declaration's value wins.
- `estimate`, `mtbf`, and `mttr` are one group. If a declaration writes any field of the group, none of the type's defaults for the group apply: the declaration's own figures are more specific than its type's. A literal constraint on a figure (`mttr: 1h`) is the type's shape, not a default: it still gives the field its value and still rejects another. The fields an `override X { ... }` writes count as written by `X`, so an override of `mtbf` and `mttr` also removes the type's `estimate`. `sla` is not in the group; it is taken from the type as any other field.
  - A declaration that writes only `mtbf` takes neither `estimate` nor `mttr` from its type. It has the figures a declaration without a type would have, and the analyses say `not decided (no figure for X)` and `RateMissing` for it as they do for any event with `mtbf` and no `mttr`.
  - In the other direction, a type that gives `mtbf` and `mttr` gives neither to a declaration that writes `estimate`. That declaration has no failure rate, so its outage count is `RateMissing`.
  - A declaration that writes none of the group takes the type's whole group.
- An error in a value inherited from a type is reported at the type annotation's position, and the message gets `(inherited from `X`)`.
- `label`, `source`, and `asOf` are annotations. `infracle presets` prints them, and declarations do not inherit them. `source` is a string. `asOf` is a date string of the form `"2026-12-03"`. An error is `InvalidClause`.
- A relation field (such as `in`) can hold only a constraint (`in: Zone`). A default is `InvalidClause`.
- A field the type lacks is `UnknownClause`.
- An `interface` that no declaration uses and no `interface` extends gives the warning `UnusedInterface`.
- An `interface` Id is in the same namespace as other declarations. An overlap is `DuplicateDeclaration`. An overlap with a built-in type or an `import`ed type is `NameOverlap`.
- A declaration that could not be created because of a type error does not become a node. References to its name produce no follow-up diagnostic.
- A type is not a node. It is not a basic event, and does not appear in the structure function or in diagnostics such as `OrphanComponent`. It cannot be an argument to a check.

### `import` and built-in modules

`import { Ec2Instance, RdsMultiAz } from "aws"` imports types from the built-in module `aws` by name. The form `aws.Ec2Instance` does not exist.

- The built-in modules are `aws`, `gcp`, and `cloudflare`. Any other name is `UnknownModule`, positioned at the module string.
- A type name the module lacks is `UnknownReference`. A declaration that uses a name that could not be imported produces no follow-up diagnostic.
- An imported name that overlaps another type, a declaration, or another `import` is `NameOverlap`.
- Whether an `import` exists is counted across the whole model. If any one file in the directory imports, all files can refer to it.
- A type name that is not imported is `UnknownReference`.
- A model with no `import` does not read built-in modules.
- A built-in module can contain only `module` and `export interface`. The path in diagnostics is `<builtin>/<module>.infra`.
- [`infracle presets`](./cli-reference.md#presets) lists the built-in types. The policy for values is in [presets.md](./presets.md).

### Library

<!-- derived-from ./import.md#libraries-and-model-members -->

A `from` string that starts with `./` or `../` names a user file. As in `import { AppVm } from "./lib/app.infra"`, the path is relative to the directory of the file that writes the `import` and includes the `.infra` extension. Any other string is a built-in module name. The design is in [import.md](./import.md).

- The path is joined as a string and `.` and `..` are folded. A `..` after a symbolic link goes back to the directory that holds the link. The path shown in diagnostics is built from the given path by the same rule. An absolute path (a string starting with `/`) is `UnknownModule`.
- Reading follows symbolic links, and whether two paths are the same file is decided by the real path after following links. Reaching the same file by a different path means the same library. An `import` or `extends` that returns to the same file through a link is `ImportCycle`.
- A file with at least one `export interface` and nothing but `module`, `import`, and `export interface` is a **library**. The file's content alone decides this, regardless of whether anything imports it. A file that also holds a `const`, an `interface` without `export`, a check call, an `override`, a `delete`, or an `extends` is a member of the model whatever it exports: its declarations and checks are read, and its `export interface` is one of the model's own interfaces. Importing such a file is `UnknownModule` (not a library).
- When you pass a directory, the `.infra` files under it that are not libraries are the model's members. Libraries are not members. They are read only when imported. A library that nothing imports reports only syntax errors. A file without `export` (such as `types.infra`) is a member as before and can be referenced without `import`. Importing such a file is `UnknownModule`.
- You can import only the names the library declares with `export interface`. A name that does not exist is `UnknownReference`. An `import` inside a library takes effect only inside that library and does not pass to the importer (no re-export).
- A type's identity is the pair of the library's normalized path and the name. Importing the same library by two routes reads it once and gives the same type. Importing the same name from different libraries (or a built-in module) into one model is `NameOverlap`.
- An `import` that leads back to itself is `ImportCycle`, positioned at the `import` string that closes the cycle. A missing file, an unreadable file, and a file that is not a library are all `UnknownModule`, and the message tells them apart.
- An `import` takes effect across the whole model, like a built-in module. When you pass a library itself, it resolves that library and prints diagnostics. It has no members, so the analysis is the same as for a model with no service.

### `extends`, `override`, `delete`

<!-- derived-from ./variants.md#syntax -->
<!-- constrained-by ./variants.md#errors -->

`extends "./base.infra"` makes this file a variant of the model at that path. The variant inherits all declarations and checks of the base model, applies its own `override` and `delete` (the clauses), adds its own `const`s and checks, and resolves the whole as one model. The design is in [variants.md](./variants.md).

```text
module shop.checkout_fixed
extends "../checkout/checkout.infra"

override const NatA: Component = { label: "NAT gateway (1a)", type: "nat", in: Az1, fulfils: EgressA }
override App1 { monthlyCost: 140 }
override AppTier { requires: [Database, EgressA, soft(Session)] }
const EgressA: Role = { label: "外向き通信 (1a)", needs: 1 }

delete Egress
delete meetsRto(Checkout, LoseApps)
```

- A file can have one `extends`. Write it after `module` and `import` and before the first declaration. Two of them, or one after a declaration, is a syntax error (`Syntax`). The path rules are the same as for a user-module `import`: start with `./` or `../` and include `.infra`. If the base itself has an `extends`, the chain is followed.
- `override const X: T = { ... }` replaces declaration `X` of the base model. Fields are not merged: the body you write is the whole new body. The type `T` may differ from the base's. The replaced declaration stays at its original position.
- `override X { ... }`, with no `const` and no type, overrides fields of declaration `X` of the base model. Each field written replaces the base field of the same name in place, or is added after the base fields if the base has none. Every other base field stays. A written value replaces the whole value (a list is not appended to, an object is not merged). The type stays the base's. The declaration stays the base declaration, so go to definition from another declaration leads to the base. Use it to add a price or a figure to a generated declaration without copying it ([terraform-flow.md](./terraform-flow.md#layout)).
- `delete X` removes declaration `X` (any `const`, including a `Property`) of the base model. `delete <check>` removes the base model's check call by token match, ignoring whitespace and comments. If two or more identical checks exist, all are removed.
- Every other `const` and check is added after the base model. The base model's `module`, `import`, and `interface` are also inherited.
- A file writes one clause (`override const X`, `override X { ... }` or `delete X`) for a name. In a chain, a field override applies to the declaration as the files before it left it.
- `override` and `delete` are reserved words only at the start of a statement. A field name may be `delete`.
- Both the variant and its base are single-file models. If a member of a directory that has a `MODEL` writes `extends`, that is `InvalidClause`.

| Error | Diagnostic | Position |
|---|---|---|
| The name in `override` (either form) or `delete`, or the check in `delete`, is not in the base model. A file without `extends` has `override` or `delete`. The name refers to an `interface` | `NotInBase` | The target of `override` or `delete` |
| `override` (either form) or `delete` written twice for the same name or check | `InvalidClause` | The second one |
| A field written twice in one `override X { ... }` | `InvalidClause` (as in any body) | The second field |
| `override X` followed by anything but `{` or `const` | `Syntax` | After the name |
| Declared the same name as the base model without `override` (including a `const X` after `delete X`) | `DuplicateDeclaration` | The variant's name |
| A remaining declaration or check still refers to a removed name | `DeletedInUse` (lists the place and name of every referrer) | The `delete` name |
| The base file is missing, unreadable, or a library | `UnknownModule` | The `extends` string |
| Following `extends` leads back to itself | `ImportCycle` | The `extends` string that closes the cycle |

## Relation fields

Write relations in fields of the subject declaration. A value is one name or a list of names of the form `[A, B]`.

| Field | Applies to | Value | Meaning |
|---|---|---|---|
| `in` | `Domain` (including `Region` and `Zone`) | list of domains | Contained in the listed domains. If several are written, all must be up |
| `in` | `Component` | list of domains, or `oneOf(A, B, ...)` alone | The component is placed in the domains. If several are written, all must be up. With `oneOf` it is in exactly one of them, and the model does not say which: a region stands for each zone in it, one that the model does not declare included. A check is then decided only where every placement agrees, and a figure is a range over the placements ([unknown-placement.md](./unknown-placement.md)) |
| `fulfils` | `Component`, `Role` | list of roles. On a component, a name can be wrapped in `primary(...)`. On a role, each must be a role with `mode: "shards"` (`InvalidClause` otherwise). On either, a shards role can be wrapped in `share(R, w)`, `w` a number greater than 0 (`InvalidClause` on any other role) | The component or the role is a member of the role. A role that is a member of a shards role is one share of its users, as a component member is: a shard of an ElastiCache group with cluster mode is a failover role of its nodes ([cluster-mode.md](./cluster-mode.md)). With `share(R, w)` the member serves `w` parts of `R`'s users against the sum over its members, each written without `share` weighing 1 ([shares.md](./shares.md#unequal-shares-p40)) |
| `requires` | `Component`, `Role`, `Service` | list of roles or flows. A name can be wrapped in `soft(...)`. A grace can be added, as in `soft(X, 1h)`. On a component or a role, a name can be wrapped in `start(...)` | The subject is not up unless the listed roles and flows are up. A flow can also be wrapped in `soft(...)`. `start(X)` is needed only for a transition, never while the subject runs: a component down from its own failure (or its domain's) comes back only once `X` is up, and a role with `switchover` takes over only while `X` is up ([transitions.md](./transitions.md#f1-a-dependency-needed-only-to-start)). On a role that does not switch it is `InvalidClause` |
| `requires` | `PermissionSet` | list of roles or flows, no wrapper word | What has to be up to use the set: the identity provider its holder signs in with, the line he sits behind. A flow brings [its ends](./network.md#what-requires-a-flow) with it. `requires: []` says that nothing is needed, which is not the same as leaving the field out. Only `can(...).during(S)` reads it ([permission sets](#permission-sets)) |
| `in` | `Network`, `Link` | list of domains | The domains it is placed in. Same as `in` on `Component` |
| `partOf` | `Network` | one network | The parent network. If the parent stops, this stops. Networks that share a parent reach each other by local routes. A cycle is `PartOfCycle` |
| `partOf` | `Link` | one network | The link is part of this network: a Transit Gateway attachment is part of its gateway ([tgw-route-tables.md](./tgw-route-tables.md#shape)). The link is not a basic event. It fails exactly when the network fails. The network must be one of the link's ends (`InvalidClause`). A link with `partOf` takes no `sla`, `estimate`, `mtbf` or `mttr` (`InvalidClause`). A scenario that fails or destroys it gives `VacuousScenario`: write the network |
| `attaches` | `Component` | list of networks, each `N` or `uncertain(N)` | The component sends and receives on those networks. With `uncertain(N)` it may not be on `N` ([network.md](./network.md#attachments-that-may-be-missing)). Required for a flow endpoint and for a component that is a path hop |
| `guardedBy` | `Component` | list of firewalls | Rules that accept flows to this part. If any one allows, it is allowed. If absent or an empty list, anyone can connect. [Compromise resistance](#compromise-resistance) |
| `forwardsTo` | `Component` | list of roles | This part relays requests it receives to the role's members in its own name (a load balancer, a reverse proxy). Also being a path hop is `InvalidClause`. [Compromise resistance](#compromise-resistance) |
| `deliversTo` | `Component` | list of roles | This part is a channel (a queue, a topic) and delivers messages put into it to the role's members. It does not read the receivers' paths or firewalls. `senders` and `sendersAll` attach to it. Writing it together with `forwardsTo` or `guardedBy` is `InvalidClause`. [Compromise resistance](#compromise-resistance) |
| `senders` | `Component` | list of components or roles | Parts allowed to put messages into the channel. For a role, its members. On a part without `deliversTo`, it is `InvalidClause`. Writing it together with `sendersAll: true` is `InvalidClause`. [Compromise resistance](#compromise-resistance) |
| `allows` | `Firewall` | list of firewalls, components, networks | Sources whose flows it allows. A firewall means the parts it guards. A network means anything in it or its descendants. [Compromise resistance](#compromise-resistance) |
| `between` | `Link` | list of exactly two networks | The two ends of the link. No direction. Required. Not two is `InvalidClause`. Missing is `MissingField` |
| `entersAt` | `Link` | one network, or a list of networks | Where a packet lands when it crosses toward the end a network of the list is part of: a Transit Gateway route table the attachment is associated with ([forwarding.md](./forwarding.md#n4-a-route-table-chosen-by-the-attachment)), or the attachment's subnet in a VPC. Each entry must be part of exactly one end, and not be that end (`InvalidClause`). An empty list is `InvalidClause`. A packet crossing toward an end lands in every entry under that end, as alternatives, as several hops are. Crossing toward an end with no entry under it, it lands in the end. The rule that AWS looks a packet up in the associated table is inferred from its documentation, not stated in one sentence |
| `from`, `to` | `Flow` | one component or network | The start and end of the flow. Both required. Missing is `MissingField` |
| `backsUp` | `Component` | list of roles | The component stores a backup of the role. The component needs `backupInterval` and the role needs `replication`. A role without `replication` is `InvalidClause`. The component is not a role member, so it is not an `OrphanComponent` |
| `fails` | `Scenario` | list of domains, components, networks, links | Basic events that fail in the scenario. A network with no numbers is not a basic event, so it gives the warning `VacuousScenario` and stops nothing. Write the domain it is placed in. `after(X, 4m)` makes the event happen that long after the scenario starts; `meetsRpo` and `meetsRto` read the times, the other checks read every event at once ([ordered-failures.md](./ordered-failures.md)). An event named at two times is `InvalidClause` |
| `destroys` | `Scenario` | list of domains, components, networks, links | Basic events whose data is lost in the scenario. Includes stopping, so it stops the same events as `fails`. For a domain, the data of every component placed there through `in` is lost. Takes `after(X, 4m)` as `fails` does |
| `corrupts` | `Scenario` | list of roles | In the scenario, the role's data is logically corrupted. It can be restored only from a backup. The role needs `replication`, otherwise `InvalidClause`. The scenario needs `maxDetection`. The computation is in [corruption.md](./corruption.md) |

```text
const Db1: Component = { label: "RDS primary (1a)", type: "rdbms", in: Az1,
  fulfils: primary(Database) }
const AppTier: Role = { label: "注文 API", requires: [Database, soft(Session)] }
const Checkout: Service = { label: "注文確定", requires: [Resolve, Ingress, AppTier, Database, Payment] }
const LoseAz1: Scenario = { label: "1a 全断", fails: [Az1] }
```

- A name can be wrapped in a function-style word. `fulfils: primary(Database)` makes the component the active member of `Database`. `requires: [Database, soft(Session)]` makes the subject degrade, not stop, when the dependency stops. `requires: [start(Secrets)]` on a component makes it wait for `Secrets` only when it starts again after a failure. The only wrapper words are `primary` in `fulfils`, and `soft` and `start` in `requires` (`start` not on a service, and neither on a permission set, whose list names what has to be up). Any other word is `InvalidClause`.
- `soft(X, 1h)` degrades the subject when `X` stops, and stops the subject if `X` stays down longer than 1h. The down time is decided by each event's `maxRepair`, and an event without `maxRepair` is assumed never to return. The grace is one duration greater than 0. Any other form, and a grace on `primary`, is `InvalidClause`. The meaning and how each check reads it are in [delayed.md](./delayed.md). `requires` can hold a flow (`Flow`) as well as roles. It can also be wrapped in `soft(...)`.
- Only relation fields can hold a list `[A, B]`. A list in a value field is `InvalidClause`. A string or number in a relation field is also `InvalidClause`.
- Writing the same field twice is `InvalidClause`. Merge them into one list. Writing the same name twice in one list is `InvalidClause` at the second name's position. Forgetting the `,` between fields is `Syntax`.
- Names in a list can be forward references or references to another file, like any other declaration. A missing name is `UnknownReference`. A wrong node kind is `WrongKind`. Both are reported at that name's position in the list. When a constraint names a type (`in: Zone`), a wrong referenced type is `TypeMismatch`, also reported at that name's position.
- A field the type does not allow is `UnknownClause`.
- Role member order is the declaration order of the components that write `fulfils`. The order of `backsUp` components is the same. Across several files, it is file path order, then declaration order within the file.
- A `mode: "failover"` role needs exactly one member marked `primary`. The rules for `PrimaryMissing` and `PrimaryAmbiguous` are as before. A role with `switchover` and no `mode` may mark as many members `primary` as it `needs`, or none ([transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role)); another count is `PrimaryCountNotNeeds`. `primary(R)` naming a role with neither `mode: "failover"` nor `switchover` is the warning `NotFailover` at the name `R`, and the member is read as a plain member. It is a warning, not an error, so that an `intent.infra` written for a generated store role still resolves after the state drops the role to one node and the generator drops its `mode`.

## Networks and flows

<!-- constrained-by ./network.md#additions-to-the-language -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->

`Network`, `Link`, and `Flow` say where communication reaches. A flow's availability is the OR, over paths found from the routing tables, of each path's up condition. The reasons and computation are in [network.md](./network.md).

```text
const Vpc: Network = { label: "shop VPC", in: Tokyo }
const PrivateA: Network = { label: "private (1a)", in: Az1, partOf: Vpc,
  routes: { default: NatA, OnPrem: [Dx1, Dx2] } }
const Dx1: Link = { label: "専用線 1", mtbf: 4380h, mttr: 4h, in: TY2, between: [PrivateA, OnPrem] }
const NatA: Component = { label: "NAT (1a)", mtbf: 4000h, mttr: 30m, in: Az1, attaches: [PublicA] }
const PayA: Flow = { label: "app (1a) → 決済", from: App1, to: PayGw }
const App1: Component = { label: "app (1a)", in: Az1, attaches: [PrivateA], requires: [PayA] }
```

- A hop with `type: "nat"` puts its own address on what goes through it: a firewall further on sees the NAT, not the sender ([forwarding.md](./forwarding.md#g1-a-nat-rewrites-the-source)). Only `compromise` reads it.
- A packet that crossed a link with `type: "vpn"` or `"directconnect"` is not sent through a hop with `type: "nat"` until it has crossed some other hop ([edge-to-edge.md](./edge-to-edge.md#rule)). A role hop then moves it only through its members that are not NATs. If the role has a NAT member, a path through it needs the role and `k` of those other members, `k` the role's quorum, and `infracle paths` names them after the role, `Egress[ProxyB]` ([P43](./edge-to-edge.md#a-role-of-a-nat-and-other-members-p43)).
- A packet that crossed a link with `type: "peering"` is delivered in the network it arrived in, or by its local route, and takes no other hop ([forwarding.md](./forwarding.md#n7-a-peering-does-not-forward)). Any other `type` on a link is a label.
- The keys of the routing table `routes` are a destination network's name or `default`. A value is one hop, a list of hops of the form `[A, B]`, or `drop`. A hop is a component, a link, or a role. Reaching the destination through any one hop is enough. A role hop carries the packet through whichever member serves, so the path reads the role's up condition and its `switchover` (a firewall pair, [transitions.md](./transitions.md#e3-a-role-as-a-hop)); every member must be on the same networks (`RoleHopUnattached`). A list `[FwA, FwB]` reads the two as alternatives with no switchover. With `uncertain(X)` the table may not send through `X` ([network.md](./network.md#routes-that-may-be-missing)).
- `drop` drops what is bound for the key: a Transit Gateway blackhole route, or a route to a blackhole ([tgw-route-tables.md](./tgw-route-tables.md#shape), item 6). It does not fall to a broader key or to `default`. A flow whose every path ends in a `drop` is `Unreachable`, and the message says `it is dropped at <network>`. `drop` mixed with hops in one value is `InvalidClause`. `drop` is a reserved word: a declaration named `drop` is `InvalidClause`. An empty list `[]` is still `InvalidClause`, not a drop.
- Paths are chosen as in [network.md](./network.md#how-routes-are-chosen). Among entries whose key is an ancestor of the destination network or the network itself, and local routes through a common ancestor, the one deepest in the `partOf` tree is chosen. `default` has depth 0.
- If a flow endpoint is a component, the networks in its `attaches` are the start and end. If it is a network, the network itself is. The endpoint component's own up state is not part of the flow, but what requires the flow requires what is at its `to` and its `from` as well: the roles that the component fulfils, or the component when it fulfils none. An external component at the `from` is a user and is left out ([network.md](./network.md#what-requires-a-flow)).
- A path is a simple path that visits each network at most once. It is computed once per flow when the model loads. A flow can have at most 1024 paths.
- A component that is a path hop, and a component that is a flow endpoint, are not `OrphanComponent` even if they are not role members.
- `infracle paths` prints each flow's paths. See [`paths`](./cli-reference.md#paths).

## Compromise resistance

<!-- constrained-by ./compromise.md#language-additions -->
<!-- constrained-by ./compromise.md#connection-conditions -->
<!-- constrained-by ./compromise.md#additions-to-the-language-and-s1 -->
<!-- constrained-by ./compromise.md#additions-to-the-language-and-s1-s2b -->
<!-- constrained-by ./compromise.md#s3-language-additions -->

`Firewall`, `guardedBy`, `forwardsTo`, `keepsSource`, `passthrough`, `deliversTo`, `senders`, `sendersAll`, `sendersUnread`, `noUnseenCallers`, `compromisable`, and the check `resistsCompromise` say how many parts an attacker must take over to reach a target. The reasons and computation are in [compromise.md](./compromise.md).

```text
const AlbSg: Firewall = { label: "alb", allowsAll: true }
const AppSg: Firewall = { label: "app", allows: [AlbSg] }
const Alb: Component = { label: "ALB", type: "lb", in: Tokyo, attaches: [PublicA, PublicC],
  guardedBy: [AlbSg], forwardsTo: [AppRole] }
const AppA: Component = { label: "app (1a)", type: "vm", in: Az1, attaches: [PrivateA],
  guardedBy: [AppSg], fulfils: [AppRole] }
resistsCompromise(Orders, 1)
resistsCompromise(Orders, 1).from(CorpLan)
```

- From a foothold (the attacker's origin network, a taken-over part, a relay passed through), a part can be reached when the foothold's network reaches one of the part's `attaches` by a [path](#networks-and-flows), and the part has no `guardedBy` or one of its firewalls allows the foothold. Failures are not considered.
- A firewall allows a source when `allowsAll: true`, or when `allows` contains the source itself, a firewall that guards the source (writing itself covers parts guarded by itself), or the network the source attaches to (for an origin, that network) or an ancestor of it. A firewall with neither `allows` nor `allowsAll` allows nothing.
- A takeover-capable part (compute: `type` is `"vm"`, `"container"`, or `"function"`; if `compromisable` is written, that applies) can be taken over in one compromise once it can be reached. Other parts are not taken over. They are only targets and relays. A relay (`forwardsTo`) can send requests to the `forwardsTo` members in its own name without being taken over.
- Behind a relay with `keepsSource: true` (a Network Load Balancer that keeps the client IP), the firewall allows a connection if it allows either the relay itself or a source that connected to the relay (and, if that source is another relay that keeps the source, the source it carried). `keepsSource` on a part without `forwardsTo` is `InvalidClause`, whether the value is `true` or `false`.
- A relay with `passthrough: true` (a GCP pass-through Network Load Balancer) carries the source like `keepsSource`, but the relay itself does not become a source. The firewall behind it allows a connection only if it allows a source that connected to the relay (or a source that source carried). `passthrough` on a part without `forwardsTo` is `InvalidClause`, whether the value is `true` or `false`. Writing both `keepsSource: true` and `passthrough: true` is also `InvalidClause` ([compromise.md](./compromise.md#additions-to-the-language-and-s1-s2b)).
- A channel (a part with `deliversTo`) is entered by permission, not by connecting. From the origin, a message can go in only when `sendersAll: true` (or neither `senders` nor `sendersAll` is written). From a taken-over part, in addition, when the part is named in `senders` or is a member of a role in `senders`. A relay puts messages into the channels that its `forwardsTo` leads to, and into no other. It also calls a function or service that the import wrote and that it forwards to, past the firewall of that function. A message that goes in reaches all members of `deliversTo`. If the channel is itself a takeover-capable part (a function that sends on), one compromise takes it over. If a receiver is a takeover-capable part, one compromise takes it over. If it is a channel, the message is delivered onward. If it is a relay, the attacker is at that relay. Any other part is only a target. Receivers' paths and firewalls are not read. A target channel is reached if a message can be put in. A channel is not a target of a connection, and is not subject to `Unguarded` or `Untyped`. [compromise.md](./compromise.md#s3-language-additions)
- A part with `guardedBy` or `forwardsTo`, a channel, a part named in `senders`, a part that is the target of `resistsCompromise`, and a part named in a firewall's `allows` are not `OrphanComponent` even if they are not role members.
- A check whose target (every member, for a role) has no `attaches` is `not decided` (`the target attaches to no network`). Otherwise, a check whose origin reaches no part by a path (firewalls are not looked at) is `not decided` (`the origin reaches no component`).
- A check that would be `met` only because nobody uses a way in that the model leaves open is `not decided`, and names it ([below](#calls-through-the-provider)).
- `infracle compromise` prints the minimal compromise set and verdict for each check. See [`compromise`](./cli-reference.md#compromise).
- `resistsCompromise` reads no permission: a server that may write the code of a job in the private network is a way in that a `met` does not rule out. `.withPermissions()` reads both ([below](#a-compromise-with-permissions)).

### Calls through the provider

<!-- constrained-by ./callers.md#implemented-p54a -->

A function URL, an API gateway or a load balancer calls a function. A call is a message and no connection: the function's security group does not stop it. Write the way in as a channel (P54).

<!-- constrained-by ./callers.md#implemented-p54b -->
<!-- constrained-by ./callers.md#implemented-p54c -->

`import terraform` writes these channels for AWS Lambda (P54b): `<Function>Calls` for the permissions and the rights to invoke, and one for each function URL. Since P54c an Amazon API Gateway is a channel for each kind of authorization of its routes, and its VPC link a relay ([callers.md](./callers.md#implemented-p54c)). Since P54d a Cloud Run service and a Cloud Run function have one channel of calls, `<Service>Calls` ([callers.md](./callers.md#implemented-p54d)). Where the state shows a trace of a caller, an API that is not in the state among them, the channel has `sendersUnread: true` and a note names the trace. The same goes for the SQS queues, SNS topics and Pub/Sub topics that it writes ([callers.md](./callers.md#senders-of-queues-and-topics)).

```text
const Fns: Role = { label: "the function", needs: 1 }
const Fn: Component = { label: "fn", type: "function", attaches: [Private], guardedBy: [Shut], fulfils: [Fns] }
// An API that anybody may call.
const Api: Component = { label: "api", type: "gateway", scope: "global", sendersAll: true, deliversTo: [Fns] }
// A load balancer that calls the function: a channel of its own, which only `forwardsTo` names.
const Target: Role = { label: "target group", needs: 1 }
const Call: Component = { label: "call", type: "call", scope: "global", senders: [], deliversTo: [Fns], fulfils: [Target] }
const Alb: Component = { label: "alb", type: "lb", attaches: [Public], guardedBy: [AlbSg], forwardsTo: [Target] }
```

- **An API that leads into a VPC** is a channel that delivers to a relay: `deliversTo` names the role of the VPC link, and the link has `attaches`, `guardedBy` and `forwardsTo`.
- **What the model leaves open** makes a check `not decided` where it would be `met` only because nobody uses it:
  - `the senders of Api are not all read`: `sendersUnread: true`.
  - `Fn may have callers that the model does not name`: a function or service that the import wrote, in a VPC or not, as the target or on the way to it. That is AWS Lambda, Cloud Run services and Cloud Run functions, by the address in `terraform` or else by the type. It is no other compute, and no function that somebody wrote by hand.
  - `Link attaches to no network`: a relay that a message gets to and that has no `attaches`.
- Each part that is named is needed. If one of them is settled, ask again, as there may be another way.
- **To settle it**, look the callers up and write them, or claim that there are none: `override Fn { noUnseenCallers: true }`, or on its `Account` for all of them. The claim does not settle `sendersUnread`, nor to whom a function without `attaches` connects.

### A compromise with permissions

<!-- constrained-by ./permission-questions.md#decision-9-which-check-owns-the-join -->
<!-- constrained-by ./permission-questions.md#decision-10-how-the-two-halves-are-joined -->
<!-- constrained-by ./permission-questions.md#departures-from-decisions-9-and-10 -->
<!-- constrained-by #permission-sets -->

Two checks join the network with the [permission sets](#permission-sets) (P52e). They have one attacker, and differ in what it starts with and what it wants.

```text
resistsCompromise(Orders, 1).withPermissions()
cannot(Support, "delete", Backups).from(Internet).withFootholds(1)
```

| | Starts with | `unmet` when, with at most n holes |
|---|---|---|
| `resistsCompromise(T, n).from(N).withPermissions()` | A place on `N` (`Internet` when omitted), and no credential | It connects to `T`, gets a message into it, or reads, writes or deletes it |
| `cannot(X, "deed", T).from(N).withFootholds(n)` | A place on `N` (every network when omitted), and `X`: the set, or the component with its code | It does the deed, as in `cannot` |

- **What it can do** is all that the two plain checks know, together:
  - What it connects to, or gets a message into, it may exploit. Each hole counts against `n`.
  - Code on a component holds its `runsAs` and its `unlocks`, connects and sends messages from it, and reads, changes and destroys the component and what is under a key it keeps.
  - `write` on compute, or on what holds its code (`codeFrom`), puts code there without a hole. It does not count against `n`, and the output names the component. `write` on a channel sends into it, beside `senders`.
  - `pass` starts compute that runs as the set, on every network and behind every firewall.
- **Requests come from the places it has.** A statement with `.from(M)` needs one of these on `M`: its origin; a component whose code is its own; or a network that a hop of the route tables puts their packets into, such as the public subnet of a NAT, up to `Internet`. A network counts with its parts. A plain `cannot` without `.from` sends from everywhere, so it can be `unmet` where the one with footholds and a `.from` is `met`.
- **It never gets safer.** What is `unmet` without the method is `unmet` with `.withPermissions()`, and with `.withFootholds(0)` for the same `.from`. More holes, more rights and more networks never turn `unmet` into `met`.
- **`not decided`** has three reasons, beside each other when more than one matters:
  - What the model leaves open of [who calls](#calls-through-the-provider). Nobody connects to a function or service of an import, and a relay that forwards to it calls it, so without `attaches` this is what is asked of it.
  - `X attaches to no network`. Compute, a relay or a target without `attaches` may be anywhere, and the check would be `unmet` for some place. Write `attaches`, or `compromisable: false` for compute that nobody can connect to. Not for a store (`s3`, `dynamodb`, `secret`, `key`, `gcs`, `registry`), which its permissions alone open. Nor for what a channel delivers to, when somebody wrote it by hand without a `guardedBy` or a `forwardsTo` and no relay forwards to it: then the messages are all that leads there.
  - `the origin reaches no component`, as in the plain check. With `.withFootholds(0)` it is not asked.
- **A pattern as the subject** asks about each set, and about each component of which it matches every set, also where that is one: a component has a place, which its set has not.
- `.except`, `.besides`, `both` and `"hold"` mean the same as without the method. All deeds of a `both` are done with one choice of holes.

## Permission sets

<!-- constrained-by ./permissions.md#language -->

`PermissionSet`, `runsAs` and the check `cannot` say what an attacker who steals a credential comes to hold and do. The check `can` says whether whoever is meant to do something is given the right. The reasons and the computation are in [permissions.md](./permissions.md).

```text
const Deployer: PermissionSet = { label: "deploy role",
  allow: [write("App*"), pass(Admin).from(CorpLan)], trusts: [App, Ci] }
const App: PermissionSet = { label: "app role",
  allow: [read(Orders), write(Jobs), assume(Deployer)], deny: [delete("*")] }
const AppA: Component = { label: "app (1a)", type: "vm", in: Az1, fulfils: [AppRole], runsAs: [App] }
cannot(App, "delete", OrdersA)
cannot(Ci, "hold", Admin).from(Internet)
cannot("*", "delete", OrdersA).except(Admin, "Break*")
cannot("*", both(write(Repo), write(Prod)))
cannot(Ops, "hold", "*").besides(Viewer)
```

- A statement in `allow` or `deny` is `action(target, ...)` with an action of `read`, `write`, `delete` (on components), `assume`, `pass` (on permission sets), `grant` (on permission sets, accounts, and components with `shareable: true`), `revoke` (on permission sets, `Policy` and `Guardrail`) or `any` (all of them). A target is a component, a role (each member), a permission set, or a quoted pattern with `*` and `?`, matched case-sensitively against the names of the kinds the action applies to.
- `.from(N, ...)` and `.notFrom(N, ...)` after a statement make it apply only to requests sent from (or not from) `N` or a network that is part of it. Several conditions must all hold. Without `.from` on the check, the attacker may send from every network of the model or from one the model does not declare (`elsewhere`).
- A request is permitted when some document of the set (its own `allow`, a granted `any("*")`, a `Policy` in `policies`) allows it and does not deny it, every deny that covers it is lifted (the set's own `deny` by `revoke(S)`, a `Policy` by `revoke(P)`), every `Guardrail` that `bounds` the set lets it through or is revoked, and a pattern stays inside the set's `account` (`partOf` nests accounts). A pattern matches a `Guardrail` only when the guardrail has an `account` in the holder's scope, or a `managedFrom` account within it (a holder with no account matches both); `managedFrom: [A, ...]` names the accounts that administer the guardrail, such as an organization's management account and its delegated administrators ([guardrail-import.md, Decision 4](./guardrail-import.md#decision-4-who-may-lift-an-organization-guardrail)). A name always covers. Each set is evaluated alone ([grant-scope.md](./grant-scope.md#adds-and-removes)).
- The attacker starts holding the subject (a set, or every set in a component's `runsAs`) and every set with `anyone: true`, and repeats until nothing changes: `T` is held when `T`'s `trusts` names the caller or its account in the same account; or the caller may `assume` `T` and `T` has no `trusts` (same account) or names the caller or its account (another account); `pass` on `T` holds `T` regardless of `trusts`; `grant` on a set `T` gives `T` `any("*")` in `T`'s account and lifts nothing, and `grant` on an account gives the caller `any("*")` within it; `revoke` lifts one layer; `write` on a component that can be taken over holds every set in its `runsAs`. A set with `createdBy` is matched by no pattern and bound by no deny of its creators.
- `PolicyAccount` (error): a `Policy` and its set both have an `account`, and they differ. A `Policy` with no account lives in its set's account. A `Policy` named by two sets is `InvalidClause`.
- `cannot(X, "action", target)` is met when no chain reaches it: `"read"`, `"write"`, `"delete"` or `"any"` on a component, a role (any member) or a pattern of component names; `"hold"` on a permission set or a pattern of set names; a pattern leaves out the sets held from the start. `X` is a permission set or a component. `.from(N)` limits the attacker to `N` and the networks part of it. Writing it twice is `InvalidClause`. It is never `not decided`, but with [`.withFootholds(n)`](#a-compromise-with-permissions).
- **A pattern as `X`** (P52a, [permission-questions.md](./permission-questions.md#decision-6-a-pattern-as-the-subject-and-who-can-reach-x)) asks about each subject on its own. The subjects are the permission sets it matches, and each component whose `runsAs` names two sets or more, or a set with `createdBy`, and all of whose sets it matches. A set with `createdBy` is no subject on its own, since it does not exist yet. A set with `anyone: true` is one. The check is met when no subject reaches the target.
- **`.except(S, "Break*", ...)`** takes subjects out of a pattern: the sets it names or matches, and every component that runs as one of them. It takes out no way: a subject that comes to hold an excepted set is still a finding. So `cannot("*", "delete", OrdersA).except(Admin)` fails when the CI role can assume `Admin`.
- **`both(write(Repo), write(Prod), ...)`** stands for the action and the target. It takes two deeds or more, each `read(X)`, `write(X)`, `delete(X)`, `any(X)` or `hold(S)` with one name or pattern. The check is unmet when one subject reaches each of them, by any escalation. The deeds may be done from different networks.
- **`.besides(S, ...)`** takes the named sets out of the target of a `"hold"` with a pattern, in a `both` out of each such target. What those sets lead to still counts.
- A component with `shareable: true` has a policy of its own, which says who reaches it: a bucket, a queue, a function. `grant` on it rewrites that policy. From then on the attacker does `read`, `write` and `delete` on it through each set it holds in the component's `account`, whatever those sets are denied, and as a principal of its own outside. Guardrails on those sets, or on every principal, still bind. `any` covers `grant` on such a component only. On a component without the field, `grant` gives nothing and is `NotShareable` ([data-policies.md, Decision 5](./data-policies.md#decision-5-rewriting-the-policy-is-grant-on-the-component)).
- `admits: [read(S), any(A)]` on a component says whom its own policy lets in, as a KMS key policy does. An entry is `action(X, ...)` with `read`, `write`, `delete`, `grant` or `any`, where `X` is a permission set or an account, and it takes `.from` and `.notFrom`. An entry that names a set is enough for a set of the component's own `account`. An entry that names an account lets its sets in only when their own statements allow the action as well. A set of another account always needs both its own allow and an entry. A deny or a guardrail still holds. A component without the field asks nothing of its caller; `admits: []` lets nobody in. `admits` takes no pattern. A `grant` of a set, or a statement on a pattern, passes through `admits` like any other allow. On a component that is also `shareable`, whoever may `grant` on it rewrites the policy, and then `admits` stops nobody ([data-policies.md, Decision 6](./data-policies.md#decision-6-a-kms-keys-own-policy)).
- `encryptedWith: [K]` says that the component's data is lost with the key `K`: whoever may `delete` `K` deletes the data, through a chain of keys as well. `encryptedWith: [caller(K)]` says in addition that the reader itself needs `read(K)`: one and the same set must be allowed to read both. With several `caller(K)`, one of the keys is enough, which errs toward reachable: the data may be under any of them. A key without `caller` beside them means that the data may be under that key alone, so no key is asked for. If some set may use `K` only through another principal (a KMS grant to a principal it chooses), one identity must hold both rights, so give that principal's set `read` of the data too, or the check can be `met` wrongly. `import terraform` does this ([data-policies.md, Decision 7](./data-policies.md#decision-7-data-under-a-key)).
- `unlocks: [S]` says that the component holds a credential, as a secret does: whoever does `read` on it comes to hold each set `S`, whatever the `trusts` of `S` say. Under `encryptedWith: [caller(K)]`, one and the same set must be allowed to read the component and the key. The set of a database login has `allow: [read(Db), write(Db)]` and `trusts: []`, and lives in an account of its own, so that no pattern of an administrator matches it. `unlocks: []` holds nothing: in an `override` it says that a secret the import could not read holds no login ([data-policies.md, Decision 9](./data-policies.md#decision-9-what-a-secret-unlocks)).
- `codeFrom: [C]` says that the component runs what `C` holds: a bucket with its scripts, a repository of images. Whoever reaches a `write` on `C` reaches it on this component, through a chain of such components as well, and so holds what it `runsAs`. Nothing else follows: a `read` or a `delete` of `C` is none of this component. The write is one of `C`, with the policy, the `account` and the guardrails of `C`. So a `deny` of `write` on the component itself does not stop it, and one on `C` does. A cycle is allowed, because two components may build each other. An entry may be any component, and it needs no `runsAs`. `codeFrom: []` in an `override` says that the code is not taken from there ([compute-roles.md, Decision 7](./compute-roles.md#decision-7-code-that-is-pulled)).
- **A mark says that something is only assumed** (P52b, [permission-questions.md](./permission-questions.md#decision-2-how-an-assumption-reaches-the-verdict)). `import terraform` writes marks, and a model may write them by hand. `can` reads them: a check that depends on one is `not decided`. `cannot`, `compromise` and `diagram` take the widest world.

  | Where | Form | Meaning | Every check but `can` |
  |---|---|---|---|
  | `allow`, a guardrail's `allow`, `admits` | `delete(Db).uncertain()` | The right may be missing | It is there |
  | `deny` | `delete(Db).uncertain()` | The denial may hold | It is not there |
  | `trusts`, `runsAs`, `unlocks`, `codeFrom` | `uncertain(X)` | The name may be missing | It is there |
  | `attaches` | `uncertain(N)` | The component may not be on `N` | An attacker uses it, and a flow does not ([network.md](./network.md#attachments-that-may-be-missing)) |
  | `routes` | `{ default: uncertain(X) }` | The table may not send through `X` | An attacker goes through it, and a flow does not ([network.md](./network.md#routes-that-may-be-missing)) |
  | `encryptedWith` | `uncertain(caller(K))` | The reader may need the key `K` | As `[K]` |

  - `.uncertain()` marks the whole statement and comes last, after `.from` and `.notFrom`. A mark in any other place is `InvalidClause`.
  - `marked: true` on a `Component`, `PermissionSet`, `Policy` or `Guardrail` says that every mark its fields need is written. The import writes it on every declaration it generates. A hand-written declaration does not need it.
  - `override X { deny: [] }` settles the marks of `X`'s `deny`, as a claim of the model. Other fields keep theirs.
  - `noUnseenDenials: true` on an `Account` claims that no denial is missing that the state does not show, for the account and every account that is `partOf` it. It is the same as `override X { deny: [] }` for each guardrail `X` whose `unseenIn` names such accounts only: the `UnreadGuardrails` and `UnreadPolicies` of an import. A `deny` that an `override` writes itself stays. `unseenIn: [A, ...]` says where the denials would lie that a guardrail stands for, and is written by the import. With it, every statement of the guardrail's `deny` has to be marked, or it is `InvalidClause` ([permission-questions.md, Decision 12](./permission-questions.md#decision-12-the-short-way-to-say-that-no-denial-is-missing)).
  - A guardrail without `terraform` whose `deny` holds nothing but marks stands for what no state shows. It is a target of nothing: `revoke("*")`, `"*"` as a subject and the diagram go on as if it were not there, also after an `override` has settled it.
- **`can(X, "action", target)`** (P52c, [permission-questions.md](./permission-questions.md#decision-1-what-can-claims)) asks whether `X`, a permission set or a component, may do the deed by the rights it is given. The action is `"read"`, `"write"`, `"delete"` or `"hold"`. It is not the opposite of `cannot`, since both read what is unknown against the claim they make:

  ```ts
  can(Operator, "delete", Db).from(Office)
  ```

  | | `cannot` | `can` |
  |---|---|---|
  | `.from(N)` | Some network in `N` is enough for the attacker | It has to work from **every** one: `N` and each network that is part of it |
  | No `.from` | Some network, or `elsewhere` | Every network, and `elsewhere` |
  | A role or a pattern as the target | Some member | Every member. A target that names nothing is `not decided` |
  | The steps | Every escalation | `assume`, and reading a secret that `unlocks` a login. Not `grant`, `revoke`, `pass` or a takeover |
  | One chain | Each request from its own place | All from one place |
  | `encryptedWith` with several `caller(K)`, or one beside a plain key | One key, or none, is enough | Every key that the data may be under |
  | What is marked | It is there | It has to hold either way |

  - **`met`** says: whatever the marks and the unknown accounts turn out to be, the rights lead there. It does not say that the call succeeds. Quotas, deletion protection and passwords are not read.
  - **`unmet`** says: they do not, whatever the marks turn out to be. It may still be reached by an escalation, and the output then says so.
  - **`not decided`** lists what it rests on: settling all of it makes the check `met`, and none of it can be left out.
  - **An account that is missing.** A declaration with `terraform` or `marked: true` that has no `account` may lie in any account, and only what holds in each of them counts. Of a component to which an `override` gives its `account`, `can` does not know whether the owner lets in a set of another account, so it rests on that. A hand-written declaration without `account` lies in none, as for `cannot`.
  - **A login needs a way to its database.** The routes have to lead there from each place, and a hand-written firewall in its `guardedBy` has to admit the place. An imported firewall proves nothing here, nor does a way through an imported network, link or hop, since the import reads neither ports nor network ACLs. A database that attaches to no network has no such condition, unless it is generated.
  - **An unmarked generated declaration** (`terraform` without `marked: true`) on any component, set, `Policy` or `Guardrail` of the model turns every `met` into `not decided`. A file from before the marks has to be imported again. On a hand-written declaration that names its `terraform` address, write `marked: true` once every doubt about its fields is marked.
  - **`.during(S)`** (P52d, [permission-questions.md](./permission-questions.md#implemented-p52d)) asks the same while the scenario `S` lasts. What is needed on the way has to be up as well. Up is what `survives` reads: the [up conditions](#up-conditions) with the events of `S` stopped, on the estimate basis whatever `--basis` says, and what is `degraded` counts as up.

    ```ts
    const Operator: PermissionSet = { label: "operator", allow: [delete(Db)], requires: [Idp] }
    can(Operator, "delete", Db).from(Office).during(LoseIdp)
    ```

    | What is down | `can(...).during(S)` |
    |---|---|
    | What a set `requires`, of any set on the way, the first and the one of a secret included | The set cannot be used. A longer way over other sets counts |
    | The component that is the subject, or every network it attaches to | `unmet` |
    | A secret that is read on the way | The way is closed |
    | A key in `encryptedWith` of what is read or written, or a key of that key | It cannot be read or written, whoever has to hold the key. A `delete` needs no key |
    | Every route of a login to a network of its database | The login does not get there. Where the database has several networks and one is still reached, `not decided` |
    | The target, for a login | `unmet`: there is nothing to log in to |
    | The target, for `"read"` or `"write"` by the provider's API | `not decided`: the model does not say whether the data can be reached |
    | The target, for `"delete"` | Nothing. A stopped thing can be deleted. For `"hold"` the target is a set, whose `requires` have to be up |
    | A network of `.from(N)`, or the zone it is in | `unmet` |
    | A network, without `.from` | It is asked about as if it stood: nobody sits there, and a failure does not make the check easier |

    - **A set without `requires`** is read as usable whatever is down, with the warning `RequiresMissing`. One that the import wrote (`terraform` or `marked: true`) is `not decided`, since no state shows how its holder signs in. An `override` with `requires` settles it.
    - **A component of the import** that has to be up may need more than its state shows. The check rests on what it `requires`, until an `override` writes the field, `[]` for nothing.
    - **A network without a figure, or a link that is `partOf` a network,** has no event that a scenario could stop (`VacuousScenario`). A check that needs one which `S` names is `not decided`.
    - No denial goes away in an outage.
    - Read generously, and said in `bounds:`: what is `degraded` serves, a standby serves at once, before `switchover` has passed, and `soft(X, g)` counts on a `maxRepair` within `g`.
    - `cannot` and `resistsCompromise` read neither `requires` nor a scenario. An attacker is not stopped by an outage.
  - `can` takes no pattern as `X`, no `"any"` and no `both`: write a check for each. `.from` and `.during` are its methods.
- A component with `runsAs` is not `OrphanComponent`, nor is a data store (`type` of `s3`, `dynamodb`, `secret`, `key`, `gcs` or `registry`) with no figure that has an `account`, `admits`, `encryptedWith`, `unlocks` or `terraform`, or that a statement, a `cannot`, a `can`, an `encryptedWith` or a `codeFrom` names. Nor is a component with no figure whose `terraform` address is of the compute that the import writes for these checks ([compute-roles.md](./compute-roles.md#implemented-p51b)).
- `import terraform` writes these declarations from the IAM of a state: a set per IAM role, IAM user and service account (with `terraform`), a `Policy` per attachment of a document that holds a deny, an `Identity…` set per principal outside the state (no `terraform`, `trusts: []`), `anyone` sets, created sets, the `Account` declarations with `account` on sets and components, `shareable` on the components with a policy of their own, `admits` on a KMS key, `encryptedWith` on a store with a customer key, `unlocks` on a secret with the login it holds, a set `Opened…` for whom the policy of a project, folder or organization is opened to where a Google deny policy names who may set it, a `Guardrail` per `Deny` of such a policy and per public access block, and `runsAs` on the instances, functions, services and external senders. `drift` compares them only for a model with `cannot` or `can` ([iam-import.md](./iam-import.md)).
- `infracle compromise` prints what each set comes to hold, read, write and delete, and each `cannot` and `can` verdict with its reason; `verify` prints the verdicts. See [`compromise`](./cli-reference.md#compromise).

## Checks

A check is a function call of the form `name(A, B)`. A chain method `.method(...)` can follow. Only assertions are checks. Arguments are declared identifiers. A wrong argument count is `BadArity`. An undeclared name is `UnknownReference`. A name of the wrong node kind is `WrongKind`.

| Check | Signature | Meaning |
|---|---|---|
| `survives` | `(Service or Flow, Scenario)` | Assertion that the service or flow is up under the scenario |
| `tolerates` | `(Service or Flow, n)` | Assertion that the service or flow is up under the failure of any n or fewer basic events |
| `meetsRto` | `(Service, Scenario)` | Assertion that, after the scenario's events all break at time 0, the service is back within `rto`. `InvalidClause` if the service has no `rto` |
| `meetsRpo` | `(Service, Scenario)` | Assertion that the time span of data lost in the scenario is within `rpo`. `InvalidClause` if the service has no `rpo`. If no role with `replication` is reachable through hard dependencies of the service, it is `not decided` (`NoDataRole`). The computation is in [rpo.md](./rpo.md) |
| `resistsCompromise` | `(Component or Role, n)` | Assertion that an attacker cannot connect to the target even after taking over n or fewer parts. For a role, reaching any one member counts. `n` is an integer, 0 or more. `compromise` and `verify` decide it. The computation is in [compromise.md](./compromise.md#computation) |
| `cannot` | `(PermissionSet or Component or pattern, "action", target)`, or `both(...)` in place of the last two | Assertion that an attacker holding the set (or the component's `runsAs`) cannot, by any escalation, do the action to the target. A pattern asks about each set on its own. See [permission sets](#permission-sets) |
| `can` | `(PermissionSet or Component, "read", "write", "delete" or "hold", target)` | Assertion that the subject may do the action to every target, from every place, by the rights it is given. `met`, `unmet`, or `not decided` with what it rests on. See [permission sets](#permission-sets) |

A predicate name that does not exist is `UnknownPredicate`, and the message lists the available checks. Writing the old relation predicates `within`, `placed`, `fulfils`, `requires`, `fails`, `destroys`, `corrupts`, and `backsUp` in predicate form gets the same error. Write relations in declaration fields.

### Chain methods

| Method | Applies to | Meaning |
|---|---|---|
| `.over("level")` | `tolerates` | Count only failures of domains that have `level` |
| `.fullyUp()` | `survives`, `tolerates` | Require the level to be `up`, not just up. Takes no argument. Writing it twice is `InvalidClause`. See [Checks that require `up`](#checks-that-require-up) |
| `.from(N)` | `cannot` | The networks the attacker sends from: `N` or any network that is part of it. If omitted, every network and `elsewhere`. Writing it twice is `InvalidClause` |
| `.from(N)` | `can` | The networks the subject has to be able to send from: `N` and **every** network that is part of it. If omitted, every network and `elsewhere`. Writing it twice is `InvalidClause` |
| `.during(S)` | `can` | The scenario that lasts while the subject acts. One per check: writing it twice is `InvalidClause`. See [permission sets](#permission-sets) |
| `.except(S, ...)` | `cannot` with a pattern as the subject | Permission sets, by name or pattern, that are no subjects. Writing it on a check with one subject, twice, or with nothing in it is `InvalidClause` |
| `.besides(S, ...)` | `cannot` with a `"hold"` of a pattern | Permission sets, by name, that the pattern does not ask about. Writing it on any other check, twice, or with nothing in it is `InvalidClause` |
| `.withFootholds(n)` | `cannot` | The attacker may also exploit up to n components, and has a place in the network ([A compromise with permissions](#a-compromise-with-permissions)). n is a whole number, 0 or more; anything else is `WrongKind`. Writing it twice is `InvalidClause` |
| `.withPermissions()` | `resistsCompromise` | The attacker also uses the permission sets of what it takes over ([A compromise with permissions](#a-compromise-with-permissions)). Writing it twice is `InvalidClause` |
| `.from(N)` | `resistsCompromise` | The network the attacker is in: `N` or any network that is part of it. If omitted, the network named `Internet`. If there is none, `NoAttackerOrigin`. Writing it twice is `InvalidClause` |

A method a check does not have is `UnknownMethod`. This includes `.fullyUp()` on `meetsRto`, `meetsRpo`, or `resistsCompromise`. Passing an argument, as in `.fullyUp(x)`, is `BadArity`. The `level` in `.over("level")` is a string. If no domain has that level, it is `UnknownReference`. An unquoted word is `InvalidClause`.

## Up conditions

<!-- constrained-by ./corruption.md#what-other-checks-read -->

The structure function decides each node's up state from the set of failed basic events.

| Node | Up when |
|---|---|
| `domain` | It has not failed and all `in` parents are up |
| `component` | It has not failed, all `in` domains are up, and all hard-dependency roles it `requires` are up |
| `role` | At least `needs` members are up and all hard-dependency roles it `requires` are up. A role with `replicas: R` is up when the number of stopped units (members, or, with `spreadOver`, the group of members in each domain of that level) is at most `R - needs` |
| `service` | All hard-dependency roles and flows it `requires` are up |
| `network` | Its own basic event (if any) has not failed, all `in` domains are up, and the `partOf` parent is up |
| `link` | It has not failed and all `in` domains are up |
| `flow` | Any one path is up. A path is up when every network it passes through, the common ancestor passed through by a local route, and every hop are up. The endpoint components are not included |

When a component's or role's `requires` includes a flow, all hard-dependency flows must be up, and [the ends of each](./network.md#what-requires-a-flow) too. A flow's up state is a gate in the circuit. It does not multiply the per-path availabilities. It counts paths that share a basic event once. The computation is in [network.md](./network.md#when-a-path-is-up).

On the `sla` basis, components, networks, links, and roles that have `sla` become one basic event each. A role whose configuration falls outside its `slaAcross` condition (`SlaConditionUnmet`) does not fold. For a component, network, or link, its `in` placement drops out of the structure function. For a role, its members and their placement drop out. A network's `partOf` parent does not drop out. The targets of `requires` do not drop out, including those of a folded role's members: the role is up when its own event is up and `needs` of its members have their `requires` up (units of a role with `replicas` as on the `estimate` basis). The value combines contract lower bounds independently, so it cannot see a zone shared across contracts. Members of a folded role are not in the circuit, so that role's `degradedBelow` is not read (`DegradedBelowUnderSla`). When a `.fullyUp()` check reads that role, the verdict is `not decided`.

On the `sla` basis, when this folding hides an event that an assertion fails, the verdict is `not decided`, with the reason `VacuousUnderSla`. A hidden event is a placement domain covered by an `sla` node in the service's circuit, or a member of a covered role and that member's placement domains. The `requires` targets of a member are not hidden: they stay in the circuit. Even if an event stays in the circuit by another route, its effect on a node a contract covers is invisible, so it counts as hidden.

- `survives(S, Sc)` is affected when any event `Sc` fails is hidden.
- `tolerates(S, n).over("level")` is affected when any domain that has `level` is hidden.
- `tolerates(S, n)` without `.over` is affected when any event is hidden.
- An event that is in the service's support on neither basis does not count as hidden. A scenario that fails such an event is subject to `VacuousScenario`.
- A check with `.fullyUp()` counts hidden events in the `Mode::Full` circuit, which also reads soft edges. An event covered by a node reachable only through soft edges is also hidden. Even if `tolerates` without `.fullyUp()` is decided, the same check with `.fullyUp()` can become `not decided`.
- When hidden events exist and the remaining circuit shows `unmet`, the verdict is also `not decided`.
- This does not occur on the `estimate` basis or in property checks.

The message has the form `VacuousUnderSla: Az1 absorbed by App1, NatA`. It lists the hidden event and the nodes that cover it, in name order.

The result of `survives` has three values.

| Result | Condition | Assertion |
|---|---|---|
| `up` | The structure function is true when soft dependencies count as hard and each role must have `degradedBelow` members | met |
| `degraded` | The structure function is true with hard dependencies only and each role needing `needs` members, and it is not `up`. A soft dependency is down, or a `degradedBelow` role has fewer than `degradedBelow` members up | met |
| `down` | The structure function is false with hard dependencies only and `needs` members | unmet |

In a model without `degradedBelow`, the only difference between `up` and `degraded` is soft dependencies. Writing `degradedBelow` does not flip met and unmet for a check without `.fullyUp()`. To require `up`, add `.fullyUp()`, described in the next section.

When a scenario has `corrupts`, every member of the corrupted role is judged as stopped at time 0, the moment the corruption is noticed, in addition to the `fails` events. A `replication: "none"` standby also stops, because it has no data to offer instead. `meetsRto` also makes every member wait until restore, so the two checks do not disagree. Corruption looks like normal operation until noticed, but once it is noticed and writes stop, those members cannot be used. Details are in [corruption.md](./corruption.md#what-other-checks-read).

`tolerates(S, n)` is met when there is no minimal cut set of size n or smaller. With `.over("level")`, only domains that have `level` fail and other basic events stay up. n is searched up to n regardless of `--max-cut`.

### Checks that require `up`

<!-- derived-from ./degraded.md#assertions-that-require-up -->

`survives` and `tolerates` are met whenever the service is up, and `degraded` also counts as met. To make a check fail on lost redundancy, add the chain method `.fullyUp()`.

```text
survives(Api, LoseAz2).fullyUp()
tolerates(Api, 1).fullyUp()
tolerates(Api, 1).over("zone").fullyUp()
```

- `survives(S, Sc).fullyUp()` is met only when the level is `up`. `degraded` and `down` are unmet, and the verdict is followed by `[degraded]` or `[down]`.
- `tolerates(S, n).fullyUp()` is met when no minimal cut set of size n or smaller exists in the `Mode::Full` reading. `Mode::Full` also reads soft dependencies and requires `degradedBelow` members for roles that have it. A failure of a soft dependency, and a failure that makes a role lose its margin, both form cut sets. When unmet, it prints the minimal cut set in the same form as `tolerates` without `.fullyUp()`. For a model that is not `up` even with nothing failed (a role whose `degradedBelow` exceeds its member count), the counterexample is the empty cut set `{}`.
- It can combine with `.over("level")` in either order. Output writes `.over(...)` first, then `.fullyUp()`.
- With `--basis sla`, when the circuit the check reads has a role that folded into `sla` and cannot read `degradedBelow`, the verdict is `not decided`, with the reason in the form `DegradedBelowUnderSla: Database folded by its sla`. If that role's `degradedBelow` equals `needs`, it has no margin to lose, so it does not apply. When a hidden event exists, the reason `VacuousUnderSla` comes first.

## Recovery time

<!-- constrained-by ./rto.md#computing-the-recovery-time -->
<!-- constrained-by ./corruption.md#computing-the-recovery-time -->

`meetsRto(S, Sc)` compares `rto` with the time `T` from when the scenario's events all break at time 0 until the service is back. The computation and the grounds for the verdict are in [rto.md](./rto.md).

Each node's `T` is decided by following its dependencies. An event that has not failed has `T` 0. A failed event has `T` equal to `maxRepair`.

| Node | `T` |
|---|---|
| `domain` | The maximum of itself and its `in` parents |
| `component` | The maximum of itself, its `in` domains, and its hard-dependency roles |
| `role` (k-of-n) | The maximum of the k-th smallest member `T` and the `T` of its hard-dependency roles |
| `role` (`mode: "failover"`) | The maximum of `min(T(primary), min(T(standby) + switchover))` and the `T` of its hard-dependency roles |
| `service` | The maximum of the `T` of its hard-dependency roles and flows |
| `network` | The maximum of itself (when it has a basic event), its `in` domains, and its `partOf` parent |
| `link` | The maximum of itself and its `in` domains |
| `flow` | The minimum of the per-path `T`. A path's `T` is the maximum of the `T` of its elements (networks passed, the common ancestor of a local route, hops) |

- Soft dependencies are not counted. If the subject keeps running degraded, it counts as back. For a dependency with a grace, `soft(X, g)`, `T(X)` counts only when `T(X) > g` ([delayed.md](./delayed.md#checks)).
- When `destroys` loses every data-holding member of a role with `replication`, each of that role's members has `T` equal to the smallest `max(T, T(B)) + maxRestore(B)` over backups `B` that were not lost: the restore onto the member starts once both it and `B` are up. If there is no backup, it never comes back. If any data-holding member remains, nothing changes. Details are in [rto.md](./rto.md#recovery-after-data-is-lost).
- A member of a role the scenario `corrupts` also gets `max(T, restore time)`, even when data-holding members remain, because corruption spreads to every member through replication. The minimum of restore times takes only usable backups. A usable backup is one not lost by `destroys` that satisfies `retention >= backupInterval + maxDetection`. Time 0 is when the corruption is noticed, so the time to notice is not part of the recovery time. If there is no usable backup, it never comes back. Details are in [corruption.md](./corruption.md#computing-the-recovery-time).
- The structure is the `estimate` basis's. It does not depend on `--basis`, and `VacuousUnderSla` does not occur.
- Numbers are rationals of the duration type and are not rounded.

An event without `maxRepair` and a restore-source backup without `maxRestore` are counted two ways.

- `T_bound`: assume it never comes back.
- `T_free`: assume it comes back at time 0.

| Condition | Verdict |
|---|---|
| `T_bound <= rto` | met |
| `T_free > rto` | unmet |
| Otherwise | `not decided`. The reason is `RepairUnbounded`, and the verdict lists the events whose repair it is waiting on, in name order |

An event the verdict waits on is one for which, under a good choice of how to split the other events without `maxRepair` into returning and not returning, moving just that event from the not-returning side to the returning side changes `T > rto` into `T <= rto`. At most 12 splits are tried. If there are more, it lists every failed event without `maxRepair` and every backup without `maxRestore`.

## Properties

<!-- constrained-by ./temporal.md#transition-system -->
<!-- constrained-by ./temporal.md#additions-to-the-language -->

A property is a question about the order of failures, repairs, and failovers. Write it as `const <Id>: Property = { label: "...", holds: <form> }`. `holds` is required. Missing is `MissingField`. A form and its chain can span several lines.

```text
const NoSplitBrain: Property = { label: "注文 DB の書き込み先は常に 1 つ", holds: singleActive(Database) }

const CheckoutSelfHeals: Property = { label: "1 ゾーンの障害は修理なしで戻る",
  holds: recovers(Checkout).over("zone").faults(1) }

const ZonesStand: Property = { label: "1 回の障害で両方のゾーンは落ちない", holds: always(up(Az1) or up(Az2)) }
```

| Form | Arguments | Meaning | Kind |
|---|---|---|---|
| `singleActive(Role)` | A `mode: "failover"` role | In every reachable state, at most one member is up and believes it is the active one. Members hidden by a partition count too | safety |
| `always(expr)` | A condition | `expr` is true in every reachable state | safety |
| `recovers(Node)` | A domain, component, role, service, network, link, or flow | From a state where `Node` is down, with no repair, a state where `Node` is up is always reached | liveness |

Write `expr` with `up(Node)`, `down(Node)`, `not`, `and`, `or`, and parentheses. `not` binds tightest, then `and`, then `or`. The `Node` in `up(Node)` and `down(Node)` is any of a domain, component, role, service, network, link, or flow.

| Chain method | Applies to | Meaning | Default |
|---|---|---|---|
| `.faults(n)` | all | Limit the number of failures to n or fewer | The value of `--faults` |
| `.over("level")` | all | Limit failures to domains that have `level`. `.over("partition")` limits them to the events `Isolate:m` that hide a member from the monitor | All basic events and partition events |

Writing the same method twice is `InvalidClause`. A method the form lacks is `UnknownMethod`, and so is `.without(repair)`. A name that is not a form is `UnknownPredicate`.

`recovers` asks whether recovery happens by failover alone. Repair is not assumed fair. The number of failures is bounded, so if repair were fair, every node would eventually be repaired and come back. Then `recovers` would hold in most models and could not tell whether redundancy exists. Behaviors where repair never happens are also counterexamples. If no domain declares the level in `.over("level")`, it is `UnknownReference`. A `singleActive` argument that is a role without `mode: "failover"` is `WrongKind`.

Property checks read the `estimate` basis's structure regardless of `--basis`, and do not count soft dependencies. The `sla` basis folds a role with a contract into one basic event, so it cannot hold failover state. Missing numbers do not affect a property's verdict. The definition of the verdict is in [temporal.md](./temporal.md).

## Diagnostics

<!-- constrained-by ./cloudflare.md#warning-for-a-100-sla -->

A diagnostic has the form `path:line:col: severity[Code]: message`. If there is even one error, `avail`, `cuts`, and `verify` compute no numbers and stop with exit code 1.

| Code | Severity | Condition |
|---|---|---|
| `Syntax` | error | Lexical or syntax error. Includes a missing `,` between fields and an `interface` without `extends`. Parsing resumes at the next declaration and reports later errors too |
| `OldForm` | error | Old form. A line that starts with an old declaration word (`domain`, `component`, `role`, `service`, `scenario`, `profile`, `property`), `import aws`, a `from` field, an old check name (such as `meets_rto`), a snake_case field name (such as `max_repair`), or an unquoted level name `.over(zone)`. The message shows the new form. One per error |
| `UnknownKind` | error | A built-in module has an item other than `module` and `export interface` |
| `UnknownClause` | error | A field the type does not allow |
| `InvalidClause` | error | A routing table key that is the network itself or its ancestor (local routes cannot be overridden); a `between` without exactly two names; an `entersAt` entry that is not part of exactly one end, or an empty `entersAt` list; a `partOf` on a link that is not one of its ends; a link with `partOf` and a figure; a route value that mixes `drop` with hops; a declaration named `drop`; the same name twice in a `between` list or a routing table; a malformed routing table; a `partOf` with two or more; a network named `default`; the same `terraform` address on a second declaration; a field value of the wrong type; an `asOf` that is not a date; a field with both a default and a constraint; a default on a relation field; a `level` written in a declaration; an `interface` that uses `export` outside a built-in module; a duplicate `override` or `delete`; an `extends` in a member of a directory with a `MODEL`; a duplicate field; `fencing` on a role that is not `mode: "failover"`; the level name `partition`; `meetsRto` on a service without `rto`; `meetsRpo` on a service without `rpo`; `replication` on a role that is neither `mode: "failover"` nor single-member; a `replication` other than `none` on a single-member role; `maxLag` on a role without `replication: "async"`; `backsUp` or `corrupts` on a role without `replication`; `maxDetection` on a scenario without `corrupts`; a duplicate in a relation field's list; a quoted duration; an unquoted word for a string; a firewall with both `allowsAll: true` and `allows`; a part with `forwardsTo` that is a path hop (positioned at that hop); a `resistsCompromise` with `.from` twice; an entry of `admits` that names nobody or a pattern; a component whose `encryptedWith` names itself, or leads back to it; a component whose `codeFrom` names itself; `keepsSource` or `passthrough` on a part without `forwardsTo`; a part with both `keepsSource: true` and `passthrough: true` |
| `UnknownPredicate` | error | No such check or property form. Includes relation predicates that became fields (`within`, `placed`, `fulfils`, and so on). The message lists the available names |
| `UnknownMethod` | error | A chain method the check lacks |
| `UnknownReference` | error | An undeclared name (including names in a relation field's list), a type annotation or `extends` with no such type name, an `.over("level")` with no domain at that level, an `import` name the module lacks |
| `UnknownModule` | error | An `import` names a module that is not built in, or a library path is absolute, unreadable, or not a library. Positioned at the module string. Also emitted when the `extends` base file is missing, unreadable, a library, or not a path, positioned at the `extends` string |
| `ImportCycle` | error | A library `import` leads back to itself. Positioned at the `import` string that closes the cycle. Also emitted when `extends` leads back to itself, positioned at the `extends` string that closes the cycle |
| `NotInBase` | error | `override` or `delete` names something the base model lacks (a name or a check). An `override` or `delete` in a file without `extends`. Positioned at the target of `override` or `delete` |
| `DeletedInUse` | error | A remaining declaration or check still refers to a name removed by `delete`. Lists the place and name of every referrer. Positioned at the `delete` name. One per name |
| `NameOverlap` | error | A declaration or `interface` name equals a built-in type name, or an `import`ed name overlaps another type, declaration, or `import` |
| `ConstraintViolation` | error | A declaration value violates an `interface` constraint, a declaration leaves out a relation field its type constrains to a type (`in: Zone`), an `interface` default violates a constraint, or a child `interface` loosens a parent's constraint. An error in a value inherited from a type appears at the type annotation's position |
| `TypeMismatch` | error | The type of the target of a relation field is neither the constraint's type (such as `in: Zone`) nor a type that extends it |
| `MissingField` | error | A field the type requires is missing (`label`, `holds`, `mtbf: Duration`, a link's `between`, a flow's `from` and `to`, and so on) |
| `ExtendsCycle` | error | `interface`s form a cycle through `extends`. Prints the path as `A -> B -> A`. Positioned at the first `interface` of the cycle |
| `WrongKind` | error | The node kind an argument or a relation field's list name points to is wrong. Includes: a routing table key that is not a network; a hop that is neither a component nor a link; a `guardedBy` entry that is not a firewall; a `forwardsTo` entry that is not a role; an `allows` entry that is not a firewall, part, or network; a `deliversTo` entry that is not a role; a `senders` entry that is neither a part nor a role; a `resistsCompromise` `n` or a `.withFootholds` that is not an integer; a `runsAs`, `trusts` or `unlocks` entry that is not a permission set; an `admits` entry that names neither a permission set nor an account; an `encryptedWith` or `codeFrom` entry that is not a component; a statement target the action does not apply to; a `cannot` subject that is neither a permission set nor a component, or a target not of the kind its action takes |
| `NoAttackerOrigin` | error | A `resistsCompromise` omits `.from` and no network is named `Internet`. Positioned at the check |
| `BadArity` | error | Wrong argument count |
| `DuplicateDeclaration` | error | The same name declared twice. Includes an `interface` and a `const` with the same name, and across files. When a base model's name is declared without `override`, the message points to writing `override const` |
| `RequiresCycle` | error | A dependency cycle through `requires`, members, and `in`. Prints the path as `A -> B -> A` |
| `WithinCycle` | error | A cycle through domain `in` only |
| `Unreachable` | error | A flow has no path. The message lists the networks where routing ran out and the destination, in name order. A network whose entry for the destination is `drop` is listed as `dropped at` |
| `NotAttached` | error | A flow endpoint or a path-hop component has no `attaches`, or none without `uncertain(...)`. Once per component |
| `LinkNotAttached` | error | A link hop in a routing table is attached to neither that network nor its ancestors. Positioned at that name in the routing table |
| `RoleHopUnattached` | error | A role hop in a routing table has a member on other networks than the rest, or members on no network. Positioned at that name in the routing table ([transitions.md](./transitions.md#e3-a-role-as-a-hop)) |
| `PartOfCycle` | error | `partOf` forms a cycle. Prints the path as `A -> B -> A`. Positioned at the first network of the declaration |
| `PathLimit` | error | One flow has more than 1024 paths. The message gives a lower bound on the count (`at least 1025 paths`). The same code is also used when the path search exceeds 2^20 steps, and the message gives the step limit |
| `RoleUnderfilled` | error | A role whose `needs` exceeds its member count. For a role with `replicas`, `needs` exceeds `replicas`, or the placement units are fewer than `replicas` |
| `SpreadUnplaced` | error | A member of a role with `spreadOver` is not in exactly one domain of that level, or its `oneOf` has a place that is not, such as a region. Positioned at the member's declaration |
| `ApartBroken` | error | A role with `apart` whose members are in one domain of that level in every placement, or whose level no domain has. Positioned at the role ([unknown-placement.md](./unknown-placement.md#the-language)) |
| `QuorumUnstated` | warning | A role without `replicas`, `mode`, `switchover` or `interchangeable` whose `needs` is at least 2 and that serves without two or more of its members: right for workers, stronger than reality for a store that keeps copies ([replicas.md](./replicas.md#language-additions)) |
| `FlushUnstated` | warning | A component that `backsUp` a role with `replicas` and has no `flushes`: the loss of a flush target loses data, the loss of a snapshot does not. One per component ([replicas.md](./replicas.md#data-loss)) |
| `FlowEndNotCounted` | warning | A component or role requires a flow with an end that needs that component or role itself, so only the flow is counted ([network.md](./network.md#what-requires-a-flow)). Positioned at the name in `requires` |
| `PrimaryMissing` | error | A `mode: "failover"` role with no member marked `primary` |
| `PrimaryAmbiguous` | error | A role with two or more members marked `primary` |
| `SwitchoverMissing` | error | A `mode: "failover"` role without `switchover` |
| `FailoverNeedsOne` | error | A `mode: "failover"` role whose `needs` is not 1. The message says how to write several serving members and spares: `switchover` without `mode`, with that many members marked `primary` |
| `PrimaryCountNotNeeds` | error | A role with `switchover` and no `mode` marks some members `primary`, but not as many as it `needs` ([transitions.md](./transitions.md#e1-and-e2-switchover-on-a-k-of-n-role)) |
| `BackupIntervalMissing` | error | A component with a `backsUp` field has no `backupInterval`. Once per field |
| `DetectionMissing` | error | A scenario with a `corrupts` field and no `maxDetection` |
| `RetentionMissing` | error | A component that `backsUp` a `corrupts`ed role has no `retention`. One per component |
| `DegradedBelowUnderNeeds` | error | A role whose `degradedBelow` is below `needs`. Positioned at the `degradedBelow` name |
| `UnplacedComponent` | warning | A component placed in no domain and with no `scope` |
| `OrphanComponent` | warning | A component that belongs to no role, does not `backsUp`, is neither a path hop nor a flow endpoint, has none of `guardedBy`, `forwardsTo`, `deliversTo`, `runsAs`, is not a target of `resistsCompromise`, is not named in a firewall's `allows` or a channel's `senders`, and is not a data store or imported compute of the [permission sets](#permission-sets) |
| `VacuousClaim` | warning | `noUnseenDenials` of an account settles nothing: no guardrail has `unseenIn` with it or an account below it. A file that was generated before `unseenIn` has to be imported again. Or `noUnseenCallers` of a component that is no imported function or service, or of an account with none in it that leaves it to the account |
| `RequiresMissing` | warning | A permission set on the way of a `can(...).during(S)` has no `requires`, so it is read as usable whatever is down. One per set, positioned at the set. Not for a set that the import wrote: the verdict rests on it |
| `UnmatchedPattern` | warning | A pattern in a permission set's statement, or a pattern of `cannot` (the subject, one in `.except`, or the target) or of `can` (the target), matches no declaration of the kinds it is matched against. A subject and an exception match a set with `createdBy` only when a component runs as it. A `cannot` is met when its subject or its target matches nothing, and a `can` with such a target is `not decided`. One per pattern ([permissions.md](./permissions.md#diagnostics)) |
| `VacuousSubject` | warning | `cannot` on a component that runs as no permission set (without `.withFootholds`, where its place in the network is something to start from), or on a pattern of which `.except` leaves no subject: it is `met` with nothing to escalate from ([permissions.md](./permissions.md#diagnostics)) |
| `HeldFromStart` | warning | `cannot(X, "hold", target)` whose target names a set the attacker, or with a pattern one of the subjects, holds from the start: it is `unmet` whatever the sets allow. `.except` of that set may be what is missing. A pattern does not warn: it leaves those sets out ([permissions.md](./permissions.md#diagnostics)) |
| `NotShareable` | warning | A `grant` names a component without `shareable: true`. It has no policy to rewrite, so the statement gives nothing there. The same for a `grant` in the `admits` of such a component ([data-policies.md](./data-policies.md#decision-5-rewriting-the-policy-is-grant-on-the-component)) |
| `AdmitsNoAccount` | warning | An entry of `admits` names an account, and a set whose own statements allow the action has no `account`: a set with none is in no account, so the entry does not admit it ([data-policies.md](./data-policies.md#decision-6-a-kms-keys-own-policy)) |
| `KeyNotRequired` | warning | An `encryptedWith` holds `caller(K)` beside a key without `caller`. The data may be under the other key alone, so `cannot` asks no reader for `K` ([data-policies.md](./data-policies.md#decision-7-data-under-a-key)) |
| `PolicyAccount` | error | A `Policy` and a set it is attached to both carry an `account`, and they differ ([grant-scope.md](./grant-scope.md#scope)) |
| `UnusedBackupClause` | warning | A component with any of `backupInterval`, `maxRestore`, `retention`, `flushes` that no role `backsUp`. No check reads those fields |
| `UnusedMaxLag` | warning | A `maxLag` on a role without `replication: "async"`. No check reads it ([rpo.md](./rpo.md)) |
| `MaxRepairBelowMttr` | warning | A `maxRepair` below the `mttr` of the same event, after the type's defaults and any `override` apply. A repair that always ends within `maxRepair` cannot take longer on average, so one of the two figures is wrong. Positioned at `maxRepair`, or at the type annotation when the type supplies it |
| `NoHardRequirement` | warning | A service whose `requires` has no hard entry: no `requires`, an empty list, or only `soft(...)` entries, with or without a grace. With no grace the service is never down, so its availability is 100% and it meets every check. With a grace only an outage that outlasts it stops the service, and when every outage ends within it (`maxRepair`), the service is 100% as well. Positioned at the service's name. Not evaluated when errors exist |
| `NotFailover` | warning | A `switchover` on a role without `mode: "failover"` and with one member, positioned at the role: no other member takes over. Or a `primary(R)` that names a role with neither `mode: "failover"` nor `switchover`, positioned at `R`. Nothing reads either. `fencing` on a role without `mode: "failover"` stays `InvalidClause`. Until P33 every `switchover` without `mode: "failover"` was this warning |
| `DegradedBelowUnreachable` | warning | A role whose `degradedBelow` exceeds the member count (`replicas` for a role with `replicas`). The role never becomes `up`. Positioned at the `degradedBelow` name |
| `DegradedBelowUnderSla` | warning | When `avail`, `impact`, or `verify` run with `--basis sla`, a role with `sla` has a `degradedBelow` above `needs` and the service's circuit reads that role. The contract covers the members, so the level reading cannot see lost margin. One per role, in name order. Not emitted by `check`, `cuts`, or `--basis estimate`. Like `UnusedBackupClause`, it says that no check reads a field you wrote |
| `VacuousScenario` | warning | A scenario with no basic event that affects any service or flow. When a network with no numbers is written in `fails` or `destroys`, it is also emitted at that network's name. A link with `partOf` written there is no event either, and gives the warning at the scenario. It is given at a `can(...).during(S)` too, when `S` stops nothing that the check reads, that a permission set requires, or that is a secret or a key: the check then answers as without `.during`. Not where the check rests on what the import could not know that a part needs, since the scenario may stop that. A scenario that `can` alone names is judged there and nowhere else |
| `UnusedInterface` | warning | An `interface` that is the type of no declaration and the parent of no `interface` |
| `Unguarded` | warning | An attacker can connect to a takeover-capable part without `guardedBy`, from the origin of some `resistsCompromise` or in a `cannot` with footholds, when anything may be taken over, with what the permissions add where the check reads them. One per part. Emitted only by `check`, `compromise`, and `verify`. [compromise.md](./compromise.md#diagnostics) |
| `Untyped` | warning | An attacker can connect to a part with neither `type` nor `compromisable`, under the same condition as `Unguarded`. One per part. It says the part was assumed not takeover-capable because it has no type. This avoids overclaiming safety on an omission. Writing `type` or `compromisable` removes it. Emitted by `check`, `compromise`, and `verify` |
| `ConnectsToFunction` | warning | Only in a model with `resistsCompromise` or a `cannot` with footholds. A relay forwards to a function that somebody wrote by hand, and to no channel that delivers to it. One that the import wrote is called. The check reads a connection, which a firewall stops, and no call. Write the call as a [channel](#calls-through-the-provider) |
| `UnrestrictedChannel` | warning | A part with `deliversTo` and none of `senders`, `sendersAll` and `sendersUnread`. It says anyone is assumed able to put messages in. One per channel. Emitted by `check`, `compromise`, and `verify` ([compromise.md](./compromise.md#s3-diagnostics)) |
| `NeverConnects` | warning | Only in a model with `resistsCompromise` or a `cannot` with footholds. The component that is the subject of such a `cannot` counts as one that can be taken over, a NAT as one that connects, and a rule that names a firewall still admits compute that a `pass` starts. A firewall's `allows` names a component that can neither be taken over nor relays (no `forwardsTo`), or a firewall whose every guarded component is such; or a channel's `senders` names a component, or a role whose every member, cannot be taken over and is no relay that forwards to the channel. The entry admits no attacker, so what it guards or feeds reads as out of reach. A firewall allowing itself is skipped. At the firewall or the channel, one per entry. Write `forwardsTo` on the relay, `compromisable: true`, or `sendersAll: true` when any caller's request becomes a message (P29, A6) |
| `SlaConditionUnmet` | warning | A role with `sla` and `slaAcross` needs more than one member (unit), has no members, or has every member placed in one domain of the level (a member in no domain of the level counts for neither). Positioned at the role. Under `--basis sla` the role does not fold into its contract, so its members count with their own figures ([presets.md](./presets.md#conditions-of-a-role-sla)) |
| `OrderNotRead` | warning | A scenario with `after` stops a member of a role with `replicas` or `mode: "consensus"`, which read every event as happening at the start ([ordered-failures.md](./ordered-failures.md)) |
| `Unattached` | warning | Only in a model with `resistsCompromise` or a `cannot` with footholds. A store that is the target of a check with permissions alone gets none. A component with `guardedBy` or `forwardsTo`, a member of a role some `forwardsTo` names, or a check's target attaches no network, so nothing connects to it or through it. A channel and a member of a role a channel delivers to are reached by a message and are skipped, but for a relay. So is an imported function or service without `guardedBy`. At the component. Write `attaches` (P29, A6) |
| `PermissionsNotRead` | warning | A `resistsCompromise` without `.withPermissions()`, in a model where a component that can be taken over has `runsAs`. The check does not read what the sets let an attacker do, so a `met` says nothing of it. Not when a check with `.withPermissions()` asks about the same target and origin with the same `n` or a larger one. One per check, positioned at it. Emitted by `check`, `compromise`, and `verify` ([permission-questions.md](./permission-questions.md#decision-9-which-check-owns-the-join)) |
| `PerfectSla` | warning | When `avail`, `impact`, or `verify` run with `--basis sla`, an event the check's target depends on has `sla` 100. One per event. Not emitted by `check`, `cuts`, or `--basis estimate`. What dependence means is in [cloudflare.md](./cloudflare.md#warning-for-a-100-sla) |

`DriftMissing`, `DriftMismatch`, `DriftKind`, and `DriftUnmodeled` are emitted only by `infracle drift`, not by `check` or `verify`. Their meaning is in [terraform.md](./terraform.md#drift-check).

`VacuousScenario` is decided on the structure that includes soft dependencies, regardless of basis. As in `survives`, every member of a `corrupts` role counts as a stopped event. It is not evaluated when errors exist.

## `// expect` header

A sample writes its expected verdicts on its first line.

```text
// expect: slo Checkout met; outages Checkout met; tolerates(Checkout, 1).over("zone") met; survives(Checkout, LoseAz1) met
```

Separate entries with `; `. Each entry is `<check> <verdict>`. A check is one of: `slo <Service>`, `outages <Service>` (the verdict for `maxOutages`), `survives(S, Sc)`, `tolerates(S, n)` (with `.over("level")` and `.fullyUp()` also allowed), `meetsRto(S, Sc)`, `meetsRpo(S, Sc)`, `resistsCompromise(T, n) from N` (`N` is the origin network, and `Internet` for a check that omits `.from`; `with permissions` follows for `.withPermissions()`), or `property <Id>`. A verdict is `met`, `unmet`, or `notdecided`. Checking runs `infracle verify` on the default basis. `crates/infracle-cli/tests/samples.rs` checks every sample.
