---
name: infracle-model
description: Write an infracle model (.infra) of a system and check it with the infracle CLI — availability against an SLO, single points of failure, which zone or component outages a service survives, recovery time and data loss (RTO/RPO), failover safety, network paths, and how many parts an attacker must take over — or generate the model from a Terraform state and compare the two; also writes a report with a Mermaid architecture diagram (request flow left to right, single points of failure marked where they sit), the placement and network views, and the verdicts. Use whenever the user wants to know whether a design meets its SLO, what breaks when a zone or a component fails, where the single points of failure are, whether failover can split-brain, wants an architecture diagram or availability report of a system, or wants to turn a Terraform state or an architecture description into an infracle model, even if they don't say "infracle" or ".infra".
---

# Write and verify an infracle model

infracle is a CLI that takes a system's configuration written as a `.infra` model and computes availability and fault tolerance exactly. The numbers are exact values from BDDs, not simulation. A verdict is one of `met`, `unmet` and `not decided`.

The skill's flow is: **gather the configuration, write the model, pass `check`, get verdicts with `verify`, explain the results and compare fixes as variants, produce the report and diagram.**

## Where the command is

Inside the repository, use the built `target/release/infracle`. If it is missing or stale, run `cargo build --release` at the root. Below, it is written as `infracle`.

## 1. Gather the configuration

The model needs the items below. Ask the user for anything missing, or put in a provisional value and say it is provisional. If you put in a number the user did not give (such as a region's failure frequency), check with `verify` whether changing it changes a verdict, and say so in the answer.

- **Fault domains:** regions, zones, racks. Components in the same zone stop together. Not missing a common cause is the point of this tool.
- **Components (`Component`):** VMs, DBs, LBs, NATs and so on. Which domain each sits in (`in`), and which role it fulfils (`fulfils`).
- **Roles (`Role`):** the role a set of components plays. The number needed (`needs`). Whether it is a failover role (`mode: "failover"`). Whether it is a ring that replicates data to several members and can read and write when some of them are reachable (the Loki and Cortex ingesters, Cassandra).
- **Services (`Service`):** a function users see. Targets (`slo`, `rto`, `rpo`, `maxOutages`) and the roles it depends on (`requires`).
- **Numbers:** `mtbf` and `mttr` on components and domains (recommended), or `estimate`, or the vendor contract's `sla`.
- **Questions:** turn questions such as "does it work if one zone goes down?" and "which single machine is a single point of failure?" into checks (see the table below).

## 2. Write the model

A starter is in `assets/starter.infra`. It has two zones, a web tier, a failover DB, one service, a scenario and a property. `check` gives `ok`, and `verify` gives every verdict. Only `tolerates(Shop, 1)` is deliberately unmet, to show the single points of failure (`Lb` and `Tokyo`). The quick way is to copy it and fix the names and numbers. The starter's numbers only show where values go, and have no basis. Replace them with the user's numbers, and treat any you cannot replace as assumptions.

These writing rules are the easy ones to get wrong.

- A declaration is `const <Id>: <Type> = { field: value, ... }`. The type annotation and `label` are required.
- Durations are written with a unit and no quotes, such as `45m`, `720h`, `30d`. Percentages are `99.95`.
- Values of `type`, `scope`, `mode` and `replication` are strings (`"vm"`, `"failover"`).
- Write relations on the subject's field (`fulfils: primary(Database)`, `requires: [Database, soft(Cache)]`).
- Forward references to names are allowed.
- Write a replica ring with `replicas`. "Writable if 2 of 3 replicas accept" is `replicas: 3, needs: 2`. If it puts one replica per zone, add `spreadOver: "zone"`. `needs: 2` without `replicas` means "2 of the members", so it reports up even if you lose two machines in different zones. `check` warns `QuorumUnstated` when `needs` is 2 or more and the role serves without two of its members; if any of them can do the work (stateless workers), write `interchangeable: true` (`docs/replicas.md`). When a write is acknowledged by fewer copies than a read needs (Cassandra, write `ONE`, read `QUORUM`), write `needs` for the larger and `acks` for the write. To see loss of data not yet flushed, add `replication: "sync"`, and write `backsUp`, `backupInterval` (the flush interval) and `flushes: true` on the flush target (S3 and so on). A backup that is only a copy, such as a snapshot, is `flushes: false`; `check` warns `FlushUnstated` when a ring's backup has neither.
- When it is not known which zone a component is in, write `in: oneOf(ZoneA, ZoneB)`, or `in: oneOf(Tokyo)` when only the region is known. Never write `in: [ZoneA, ZoneB]` for that: it says that both zones must be up. If the vendor promises that the members of a role are in different zones, add `apart: "zone"` to the role. A check is then `met` or `unmet` only when every placement agrees, and a figure (`avail`, `impact`, `cost`) is a range over the placements. A zone that the model does not declare has no figure, so with `oneOf(Tokyo)` the verdict of an `slo` is `not decided (ZoneNotDeclared)`: list the zones instead when they are known (`docs/unknown-placement.md`).
- Write a dependency that takes effect some time after a stop as `soft(X, 1h)` (the freshness of the compactor's index, or flushing to object storage until the disk fills). If `X` stops, the dependant is degraded. If it stays down longer than 1h, the dependant stops. The length of an outage is decided by the event's `maxRepair`. An event without `maxRepair` (a zone, a managed service) counts as a long outage. Written as `soft(X)`, it stays degraded forever. Written as hard, even a restart of a few minutes counts as an outage (`docs/delayed.md`).
- `switchover` is not only for `mode: "failover"`. Any role with two or more members can carry it (an active-active pair behind DNS, a k-of-n pool whose clients reconnect). Members written `fulfils: primary(R)` serve, as many as `needs`; the rest are spares that take over after `switchover`. With no `primary`, every member serves, and a member that stops costs `switchover` too (`docs/transitions.md`).
- When failures happen at different times, wrap the later ones in a scenario as `after(X, 4m)` (`fails: [Db2], destroys: [after(Db1, 4m)]`): `meetsRpo` then counts the writes a standby missed while it was down, and `meetsRto` measures each outage from the event that began it. A sync failover role whose writes wait for a standby (PostgreSQL with a synchronous standby, Patroni strict mode) is `withoutStandby: "block"`; the default `"async"` keeps writing alone (`docs/ordered-failures.md`).
- Write cells or shards, where each member serves only its own users, as a role with `mode: "shards"` and no `needs`. Availability and the SLO verdict are then the mean over users, `everyone served` is every user at once, and a cell is a single point of failure for its users (`{C1}  (25% of users)`). Cells of different sizes write `fulfils: share(Cells, 3)`: three parts of the users against a member of weight 1. `needs: 1` instead reads the service as up while any cell serves, and `needs: 4` as down when any cell stops (`docs/shares.md`).
- A shard that fails over by itself, as in Redis Cluster or ElastiCache with cluster mode, is a role (`mode: "failover"` over its nodes) that writes `fulfils: Cache` toward the shards role. Add `quorum: "majority"` when the store refuses every request without a majority of shards, as ElastiCache does by default; with two shards, losing one then stops everyone (`docs/cluster-mode.md`). `import terraform` writes this shape for a group with `num_node_groups` 2 or more.
- A failover role without `failback` stays on whichever member took over, and a role with `needs` members marked `primary` and spares keeps whichever spares took slots (Kubernetes does not move a pod back); write `failback: 30s` only if the primaries take over again once repaired (keepalived-style preemption), with that failback's length. Cloud SQL documents no failback (`docs/failback.md`).
- A NAT on the way (`type: "nat"`) is what a firewall further on sees as the source: allowlist the NAT, not the subnet behind it. A link with `type: "peering"` delivers only inside the peer, never onward. A link with `type: "vpn"` or `"directconnect"` that ends at a VPC's subnet (a virtual private gateway) does not leave through that VPC's NAT; one that ends at a transit gateway does, since the attachment is another hop (`docs/edge-to-edge.md`). A Transit Gateway with several route tables is written as one network per table, `partOf` the gateway, and each attachment link names its table with `entersAt` (`docs/forwarding.md`). An attachment written `partOf: <gateway>` with no numbers is no event of its own: it fails with the gateway, as AWS publishes no figure for an attachment. `entersAt` may list the table and the attachment's subnet. A route value `drop` is a blackhole: it never falls to `default` (`docs/tgw-route-tables.md`).
- A hop in a network's `routes` can be a role (`routes: { default: FwPair }`, a firewall pair) when every member is on the same networks. The path then reads the role's up condition and its `switchover`. A list `[FwA, FwB]` instead reads the two as alternatives with no switchover.
- Write a dependency needed only to start as `start(X)` (a KMS key to unseal, an image registry to pull from). On a component, a stopped component waits for `X` before it comes back; while it runs, `X` may be down. On a role, a spare needs `X` to take over. It goes in `requires` next to the other entries, and `start(X)` on a role that does not switch is an error.

The full set of types, fields and relations is in `docs/language-reference.md`. If you are unsure while writing, read that section. The types of defaults for AWS, GCP and Cloudflare can be seen with `infracle presets`.

### Choosing checks

| User's question | What to write |
|---|---|
| Does it meet the SLO? | Write `slo` (and `window`) on the service. No check call is needed |
| How many times a year does it stop? | `maxOutages` on the service |
| Does the second zone pay for itself? | `monthlyCost` on the parts, `downtimeCost` on the services, and `infracle cost A.infra B.infra` (`docs/cost.md`) |
| Does it work in this scenario? | `Scenario` and `survives(Service, Scenario)` |
| Does it tolerate any n failures? | `tolerates(Service, n)`. To count only zones, `.over("zone")` |
| Does it work without degrading? | Add `.fullyUp()` |
| Does it recover within the RTO? | `rto` on the service, `maxRepair` on components, `meetsRto(Service, Scenario)` |
| Is the data lost within the RPO? | `rpo` on the service, `replication` on roles, `meetsRpo(Service, Scenario)` |
| Can failover leave two write targets? | `singleActive(Role)` in a `Property` |
| Does it recover without repair? | `recovers(Service)` in a `Property` |
| Where does traffic go? | `Network`, `Flow`, the route table `routes`. `infracle paths` |
| How many machines must be taken over to reach it? | `Firewall`, `guardedBy`, `resistsCompromise(Target, n)` |
| The same, when the machines also carry roles and credentials? | `resistsCompromise(Target, n).withPermissions()`. The plain check reads no permission, so a `met` leaves out a server that may rewrite the job inside |
| What does a stolen credential reach together with n exploited machines? | `cannot(Role, "delete", Target).from(Internet).withFootholds(n)`. `not decided (X attaches to no network)`: write `attaches`, or `compromisable: false` if nobody can connect to it |
| Who may call a function or an API? | A channel: `sendersAll: true` or `senders: [...]`, with `deliversTo` the role of the function. Not `forwardsTo` or `attaches`, which a firewall stops and a call passes. For a load balancer that calls it, let `forwardsTo` name a role that a channel with `senders: []` fulfils |
| What can a stolen role or credential come to do? | `PermissionSet`, `runsAs`, `cannot(Role, "delete", Target)`, or `cannot("*", ...).except(Admin)` for everybody else |
| Does the break-glass or operator role have the right it needs? | `can(Role, "delete", Target)`, with `.from(Network)` for where the person sits |
| Does that access work while the identity provider, a zone or a line is down? | `can(Role, "delete", Target).during(Scenario)`, with `requires: [IdentityProvider]` on each permission set on the way |

`can` is not the opposite of `cannot`. `cannot` counts every escalation and reads what is unknown as reachable. `can` counts only the rights that are given (a role that is assumed, a secret that is read), needs them to work from every network asked about and on every target, and is `met` only when nothing unknown could change that. Without `.from` it asks about every network and `elsewhere`.

With `.during(Scenario)`, write on every permission set of the way what its holder needs to use it: `requires: [Idp]` for a role that is entered by single sign-on, `requires: []` for one that needs nothing. Ask the user; a state does not show it. Do not write `requires: []` to silence `RequiresMissing` or to get a `met`. On an imported set or component, write it in an `override`.

Design and examples are in `docs/language-reference.md#permission-sets` for permissions, `docs/network.md` for networks, `docs/compromise.md` for compromise, `docs/rto.md` for RTO, `docs/rpo.md` and `docs/corruption.md` for RPO and corruption, and `docs/temporal.md` for properties.

### Several files and variants

- To make a directory one model, put a file named `MODEL` in it (its content is only a description). Passing a directory without it is an error.
- To compare fixes, make a variant without rewriting the base. Write `extends "./base.infra"` and write only the differences with `override const X: T = {...}` (replaces a declaration whole), `override X { field: value }` (changes only those fields) and `delete X` (`docs/variants.md`). Putting the `verify` of the base and the variant side by side shows each fix's effect in numbers.

## 3. Pass `check`

```sh
infracle check model.infra
```

Fix until `ok` appears at the end. A diagnostic has the form `path:line:col: severity[Code]: message`. If there are errors, other commands do not compute. Common ones:

- `UnknownReference`: a misspelled name, or an undeclared one.
- `InvalidClause`: a wrong value type (a duration in quotes, a string without quotes), or the same field twice.
- `UnknownClause`: a field the type does not have.
- `OrphanComponent`: a component that belongs to no role.
- `MissingField`: a required field such as `label` is missing.

The list of codes and their conditions is in "Diagnostics" in `docs/language-reference.md`.

## 4. Get verdicts with `verify`

```sh
infracle verify model.infra            # --basis estimate by default
infracle verify --basis sla model.infra
```

`verify` prints `avail`, `cuts` and `impact`, and the verdicts of all checks and properties. To see only part, use `avail` (availability and SLO), `cuts` (minimal cut sets) and `impact` (impact and importance per event).

The exit code is 0 if all are met, 1 if any is unmet or there is an error, and 2 if none is unmet but some are not decided.

### Reading the output

- `availability (exact)`: exact availability computed from the structure.
- `switchover term` and `avail. with switchover`: the value with the time stopped by failover switchover subtracted. The SLO verdict uses this.
- `slo ...: met/unmet`: the result of comparing expected downtime (`expected downtime`) with the period's budget (`budget`).
- `minimal cut sets`: the smallest sets of events whose simultaneous failure stops the service. A set of size 1 (`{Lb}`) is a single point of failure.
- `importance (Birnbaum)`: the order of which event, if improved, raises availability the most.
- `blast radius`: when one event stops, the services that stop and the services that degrade.
- An `unmet` check carries a counterexample (`counterexample {Az1}`) and the declaration's location.

### Handling `not decided`

`not decided` does not mean "satisfied". The reason is a missing number or a computation limit, written in parentheses, or for a `can` the lines below it. Do not report it as met.

- `FailoverRateMissing`, `RateMissing`: to get frequency, domains and components need `mtbf` and `mttr`. With only `estimate`, availability is available, but outage count and the failover term are not.
- `no figure for ...`: no number is available on that basis. `--basis sla` reads only `sla`, so components and domains without `sla` have no number.
- A `can` that is `not decided` lists `rests on ...`: each line is something to look up. On an imported model, `UnreadGuardrails` and `UnreadPolicies` are what no state shows: service control policies, deny policies above a project, the policies of functions, repositories and tables. If the user knows that none of these denies anything, write `override <Account> { noUnseenDenials: true }`. Only the user can know this. Do not write it to get a `met`, and say in the report that the verdict takes it for granted (the output has a line `takes ... as denying nothing`). For organization states that the user has, `--guardrails` reads the real policies instead. The other lines (`UnreadAttachmentsOf...`, a marked right, a route) are not settled by it.
- `Fn may have callers that the model does not name`: a function URL, an API or a permission may lie outside the state. Look the callers up and write each as a channel. Only if the user knows that there are none, write `override Fn { noUnseenCallers: true }`, or on the `Account` for all its functions, and say in the report that the verdict takes it for granted. `the senders of Q are not all read` (`sendersUnread`) is not settled by it. The import of an AWS state writes it on `<Function>Calls` where the state shows a trace of a caller, such as an API that is not in the state, a bucket notification or a role that somebody outside takes, and on a queue or a topic where it shows such a trace of a sender. The `// note:` on the function, the queue or the topic names each trace. An API Gateway of the state is a channel per kind of authorization, `<Api>Open`, `<Api>Iam` and `<Api>Token`. `<Api>Token` is unread since whoever has a token may call: name who gets one in `senders`, with `sendersUnread: false`. `<Api>Iam` is unread while a stage may still run an older deployment: `sendersUnread: false` once it is deployed. A Cloud Run service and a function of Google Cloud have `<Service>Calls` too, and a Pub/Sub topic is read as strictly. There the usual trace is a service account with a broad role as which no part of the state runs, as that of a CI: ask who uses it. A load balancer without `forwardsTo` to a private service is right, since IAM asks behind it as well. Look them up, then override `senders`, `sendersAll` or `sendersUnread: false`.
- When a limit (`--bdd-nodes`, `--state-cap`) is hit, you can raise the limit and rerun.

## 5. Explain the results and fix

Tell the user in this order:

1. The list of verdicts (what is met, unmet, not decided).
2. The reason for each unmet. Explain it with the concrete components of the counterexample or cut set ("if `Az1` goes down, both DB machines stop, because both are in the same zone").
3. Fixes. Write each fix as a variant, run `verify`, and show the effect in numbers.
4. Numbers you assumed. If a verdict depends on an assumed number, say so.

Quote numbers straight from the tool's output. Do not write availability from mental arithmetic or guesses.

## 6. Produce the report and diagram

When the user asks for a diagram or report, or when you hand the result to someone, use `scripts/report.sh`.

```sh
.claude/skills/infracle-model/scripts/report.sh <model> <output-dir> [verify flags]
```

These files are created in the output directory.

- `report.md`: the list of verdicts, the diagram (architecture view), the placement view and network view for checking (only for models with a network), the paths of flows (only for models with flows), and the full `verify` output. The diagram is a Mermaid fence, so GitHub and VS Code show it as a diagram as is.
- `architecture.mmd`, `placement.mmd`, `network.mmd`: files with only the diagrams.
- `verify.txt`, `check.txt`, `paths.txt`: the commands' output as is.

Replace the `<!-- summary: ... -->` line at the top of `report.md` with an explanation for readers. The content is what you told the user in step 5 (a summary of verdicts, reasons for unmet, fixes, assumptions). Quote tables and numbers from `verify.txt`.

When you compared fixes, run the script on the base and on each fix, with separate output directories (`report/base`, `report/fix-a`).

- **Reading the diagram:** the first diagram in `report.md` is the output of `infracle diagram --view architecture`, and can be used as is for reviews and documents.
  - **Order:** left to right, in the order of the request's path. Components that can stop sit inside boxes for domains (regions, zones).
  - **Roles:** a role with two or more members is folded into one rounded node labeled with the number needed, such as `2 of 3` or `2 of 3 replicas, one per zone`. Which zone each member is in is not drawn, so look at the placement view. Only failover roles are not folded: the primary and standby are drawn in the zones where they sit. If a folded member is a single point of failure, the node says `SPOF: IngA0`.
  - **Lines:** drawn from the dependant to the dependency (to the node, for a folded role). A line to a failover role goes to the primary. A dependency on a flow becomes a line through its path (NAT, gateway, internet). A solid line that is reachable through other solid lines is omitted.
  - **Dotted lines:** dotted lines are replicas (`replica`), backups (`backup`) and soft dependencies (`soft`).
  - **Single points of failure:** a red fill and the text `SPOF` mark something that alone stops the service (the comment on line 1 at the top). An orange dashed line and the text `SPOF of PayA` mark something that stops only a flow that something depends on (line 2). Like a per-zone NAT, other paths support the service. The red one is what to fix.
  - **Diagrams for checking:** the placement view draws only what is in which domain. A component's box says `fulfils AppTier`, the role it belongs to, and has no lines. The network view draws links, paths and flows. Use them to check that the model is as intended.
  - **Rules:** the rules for building them are in `docs/diagram.md`.
- **When the LB and app sit side by side in the diagram:** the service depends directly on every role, as in `requires: [Ingress, AppTier, Database]`. The diagram draws declarations as written, so suggest to the user that they rewrite the model in path order (`Ingress requires: [AppTier]`, `AppTier requires: [Database]`). All hard dependencies are ANDs, so the verdicts and numbers of `verify` do not change. Only the path shown in the explanation of `meetsRto` changes. After rewriting, rerun `verify` to confirm.
- **When asked to polish:** the layout of the diagram (node positions, spacing) is left to Mermaid. Even when tidying the look, keep the components, lines and single point of failure marks as in `architecture.mmd`. Do not add components or drop lines to change dependencies just to make the diagram look better.
- **When an image is needed:** turning a Mermaid diagram into SVG or PNG needs `@mermaid-js/mermaid-cli`. `npx -y @mermaid-js/mermaid-cli -i architecture.mmd -o architecture.svg` can make it, but it downloads a package and a browser. Use it only when the user asks for an image, and first ask whether downloading is allowed.
- If the model has errors, the script writes nothing and exits with code 1. Pass `check` first.

## Starting from a Terraform state

```sh
mkdir -p model
terraform show -json | infracle import terraform - -o model/generated.infra
```

- What is generated is a skeleton. The state has no numbers, services, flows or scenarios, so write them by hand in `model/intent.infra`. Line 1 is `extends "./generated.infra"`. Do not place a `MODEL` file, and pass `model/intent.infra` to commands. An example is in `samples/terraform-flow/`, and the whole flow is in `docs/terraform-flow.md`.
- Do not edit `generated.infra` directly. To add or change fields of a generated declaration, such as numbers or `monthlyCost`, write `override X { estimate: 99.9, monthlyCost: 140 }` in `intent.infra`: the other fields still follow the state. Use `override const X: T = { ... }` only to change the type or drop a field. Do not use `delete X` on a generated declaration. `drift` keeps reporting the removed resource as `DriftUnmodeled`, and CI fails.
- For a load balancer that has a forwarding target (`forwardsTo`) (`aws_lb`, a GCP forwarding rule), the generator writes an entry role `<name>Entry`, and the load balancer gets a `requires` on the target. For a load balancer whose target cannot be read from the state, it writes neither. Make the service depend on the entry role in addition to the flow to that load balancer (`requires: [UserIn, LbAlbEntry]`). A service that requires only the flow gets the same verdict, since what requires a flow requires both its ends too ("What requires a flow" in `docs/network.md`): the roles that an end fulfils, or the end itself, but not a `from` with `scope: "external"`, which is a user. So give an external end, such as a payment provider, an `estimate`. When you replace the load balancer with `override const`, copy the generated `requires` and `fulfils` too ("Entry and forwarding targets" in `docs/terraform.md`); `override X { ... }` keeps every field it does not write.
- An Aurora cluster, an ElastiCache replication group (cluster mode disabled) and a Memorystore for Redis instance each become one role named from the resource (`RdsClusterMain`, `ElasticacheReplicationGroupMain`, `RedisInstanceCache`), whatever their configuration. Make what needs the data store require that role, not one of its members, so a state that loses a replica changes the verdict and the names stay. An ElastiCache failover role has no `switchover`, because AWS documents none, and `check` stops with `SwitchoverMissing` until `intent.infra` writes one: `override ElasticacheReplicationGroupMain { switchover: 30s }`, with a bound the user stands behind. The asynchronous ones have no `maxLag`, so `meetsRpo` is `not decided` (`MaxLagMissing`) where a failover to a replica sets the loss; ask the user for a lag bound before writing one. Example: `samples/terraform-aurora-redis/`.
- `attaches: [..., uncertain(Internet)]` says that the routes of a subnet are in another state. An attacker is read as let in there, and a flow is not. If a flow is `Unreachable` for that reason, look the routes up, and write `override X { attaches: [SubnetA, Internet] }`, or the list without `Internet`. A load balancer, an EC2 instance, a task or a job whose subnet is in another state has the mark on each network of its VPC: write its real subnets.
- `routes: { default: [uncertain(NatA), ...] }` on a subnet says that its default route is in another state. It is read the same way. Look the route up, and write `override SubnetA { routes: { default: NatA } }`, or `routes: {}` where there is none.
- When the state changes, rewrite `generated.infra` with the same command. The hand edits are in `intent.infra`, so they remain. Then run `infracle check model/intent.infra` and `infracle drift model/intent.infra -` (state on standard input). If an `override` has gone stale (a replaced body, or a field it pins such as `in`), `drift` reports it at the name after that `override`. An `override X { ... }` that writes only numbers such as `estimate` or `monthlyCost` pins nothing and takes no report.
- Pass the state on standard input, not written to disk, because it contains secrets.
- `-o` writes only when generation succeeds. Do not use `> generated.infra`, because a failure leaves the file empty.
- CI checks three things: `import terraform <state> -o model/generated.infra --check` (exit 1 if regenerating would change it), `drift` and `verify`.
- The `// note:` and `// not modeled:` lines at the end are what was not mapped. Tell the user.
- The supported resources are in `docs/terraform.md` (AWS, GCP) and `docs/cloudflare.md`.

## Other commands

- `infracle paths <model>`: the path of each flow.
- `infracle compromise <model>`: the minimal compromise set.
- `infracle diagram [--view placement|network|architecture] <model>`: only the Mermaid diagram, on standard output. Single points of failure are marked.
- The full set of flags and output forms is in `docs/cli-reference.md`.
