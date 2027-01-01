# Diagram

<!-- constrained-by ./language-reference.md#types-and-declarations -->
<!-- constrained-by ./network.md#how-routes-are-chosen -->

This document defines `infracle diagram`, the command that renders a model as a Mermaid diagram. It covers the diagram half of P5 in the [roadmap](./roadmap.md#p5-diagram-and-lsp). It does not cover the language server.

## Questions

- Can you confirm at a glance that the placement, redundancy, and network shape written in the model match the intent?
- Can you see where each single point of failure (a minimal cut set of size 1) sits in the diagram?

A text model is exact when you read it declaration by declaration. But "what is gathered in zone 1a?" and "are there two dedicated links at the same location?" need the whole model assembled in your head. The diagram shows that. It also overlays the check result (the single points of failure) to show what to fix.

Each diagram answers one question. One diagram for every question fails when something is one thing logically but scattered physically, such as a replica ring: the edges multiply by the member count and become unreadable. In the Loki and Cortex experiments, the architecture view reached 147 and 265 edges ([prototype/distributed/README.md](../prototype/distributed/README.md)).

| Diagram | Question it answers | What it draws |
|---|---|---|
| Placement | What sits in which fault domain? | Domains and what is placed in them. Roles appear as text, with no edges |
| Network | Which networks and links does traffic cross to arrive? | Networks, links, paths, flows |
| Architecture | What does a request pass through, in what order? Where are the single points of failure? What shape is the redundancy (2 of 3, one per zone)? | Each role folded into one node, joined by dependency edges |

## Commands

| Command | Output |
|---|---|
| `infracle diagram MODEL` | The placement view (same as `--view placement`) |
| `infracle diagram --view placement MODEL` | Fault domains and what is placed in them, with the roles they fulfil as text |
| `infracle diagram --view network MODEL` | Networks, what attaches to them, links, paths, flows |
| `infracle diagram --view architecture MODEL` | Fault domains and the things in them that can stop, joined in the order a request travels. Single points of failure are marked where they sit |

- The output is a Mermaid `flowchart` on standard output. It has no Markdown code fence.
- If the model has errors, the command writes the same diagnostics as `check` to standard error, prints no diagram, and exits with code 1. If there are only warnings, it prints the diagram and exits with code 0.
- `--basis` is not accepted. The single points of failure the diagram reads depend on structure alone, not on numbers ([Single points of failure](#single-points-of-failure)).

## Shared drawing rules

- **A node ID is the declaration name.** This lets you match the diagram against the output of `cuts` and `paths`. A name that Mermaid cannot read as an ID gets the prefix `n_`. These names are `end`, `graph`, `subgraph`, `style`, `class`, `classDef`, `click`, `linkStyle`, `default`, `direction`, and any that differ only in case.
- **A node shows two lines: the name and the `label`.** For example `App1["App1<br/>app (1a)"]`. In a `label`, `"` becomes `#quot;`, and `<` and `>` become `#lt;` and `#gt;`.
- **Put spaces around arrows.** This stops an ID that starts with `o` or `x` from being read as part of an arrow (`--o`, `--x`).
- **Order follows declaration order.** With several files, the order is file name, then declaration order within the file. The same model always gives the same text. The snapshot tests rely on this.

The shape depends on the kind.

| Kind | Shape | Example |
|---|---|---|
| Component | Rectangle | `Db1["Db1<br/>db primary"]` |
| Role (folded in the architecture view) | Rounded (stadium) | `AppTier(["AppTier<br/>注文 API<br/>1 of 2"])` |
| Service | Double-lined rectangle (subroutine) | `Orders[["Orders<br/>orders"]]` |
| Flow (placement view) | Flag (asymmetric) | `PayA>"PayA<br/>app (1a) → 決済"]` |
| Network (placement view) | Hexagon | `PrivateA{{"PrivateA<br/>private (1a)"}}` |
| Link (placement view) | Parallelogram | `Dx1[/"Dx1<br/>専用線 1 (TY2)"/]` |
| Domain, network (network view) | `subgraph` | |

The third line of a role shows the `mode` (if any), `needs`, and the member count. `failover, 1 of 2` is a failover that needs 1 of its 2 members. A `replicas` role ([replicas.md](./replicas.md)) reads `2 of 3 replicas` (2 of 3 replicas needed). If `spreadOver` is set, the tier follows, as in `, one per zone`.

## Placement view

Fault domains become nested `subgraph`s, and what is placed in each domain is drawn inside it. The view shows what sits in which domain. It draws no dependency edges; the architecture view draws those.

- **Domains:** Nest them by the `in` parent-child relation (zones inside a region, for example). A domain with several parents is drawn inside its first parent, with a dotted line `-.-` to each other parent.
- **Placed things:** Draw a component, network, or link that has `in` inside the `subgraph` of its domain. If `in` lists two or more domains, drop any that is an ancestor of another listed domain, and draw the thing inside the first of the remaining (innermost) domains. `in: [Tokyo, Az1]` draws inside `Az1`. This shows the domain with the narrowest blast radius. Draw a dotted line `-.-` to each other remaining domain.
- **Unplaced things:** A component without `in` (including those with `scope` of `external` or `global`) is drawn outside every `subgraph`.
- **Not drawn:** Roles, services, and flows. None of them has a location.
- **Networks without numbers:** Draw them. They do not fail on their own, but they fail with the domain they sit in, so they are part of what gathers in a zone.
- **Roles fulfilled:** Write the roles a component `fulfils` on the last line of its node, as `fulfils ` followed by the role names in role declaration order, separated by `, `. A primary gets ` (primary)` after its name: `Db1["Db1<br/>db primary<br/>fulfils Database (primary)"]`.
- **Edges:** Only the dotted lines `-.-` for domains with several parents and for things placed in two or more domains.
- **Stack vertically:** Take the things drawn directly under the same `subgraph` (excluding `subgraph`s), in drawing order, and stack them in columns of 6. Join each vertically adjacent pair with an undrawn edge `~~~`. Unplaced things stack the same way. Without edges, Mermaid lays out the contents of one `subgraph` in a single row. A Cortex model with 18 components in one zone became too wide to read.

The placement view does not draw `attaches`, `partOf`, `routes`, or `between`. The network view does.

### Example (placement view)

The placement view of [samples/failover/failover.infra](../samples/failover/failover.infra) looks like this.

```text
flowchart TB
  %% infracle diagram --view placement
  %% single points of failure: none
  subgraph Az1["Az1<br/>zone a"]
    Db1["Db1<br/>db primary<br/>fulfils Database (primary)"]
  end
  subgraph Az2["Az2<br/>zone c"]
    Db2["Db2<br/>db standby<br/>fulfils Database"]
  end
  classDef spof stroke:#c00,stroke-width:3px
```

## Network view

Networks become nested `subgraph`s by `partOf`, and the components attached to them are drawn inside. Links, paths, and flows are edges.

- **Networks:** Nest them by the `partOf` parent-child relation. Domains are not drawn.
- **Components:** With one `attaches`, draw the component inside that network. With two or more, draw it inside the deepest network that is a common ancestor of them (outside every `subgraph` if there is none), and draw `---` to each attached network. A component without `attaches` is drawn only when a path hop or a flow endpoint uses it.
- **Links:** Join the two end networks with `<-->`. The label is the link name followed by the names of its `in` domains, as in `Dx1 (TY2)`. This makes a shared location visible in the label.
- **Paths:** Network `-.->` hop component. The label is the key: `default` or the destination network name. Several paths from the same network to the same hop merge into one edge, with the keys joined by `, `. A path whose hop is a link is not drawn, because the link's edge already leaves that network (or its ancestor). Use `paths` to see which destination goes through which link.
- **Flows:** Source `==>` destination. The label is the flow name. If an endpoint is a network, its `subgraph` is the endpoint.
- Roles and services are not drawn.

### Example (network view)

The network view of [samples/network/shop-network.infra](../samples/network/shop-network.infra) looks like this (some path and flow edges are omitted).

```text
flowchart LR
  %% infracle diagram --view network
  %% single points of failure: Az1 (LedgerA, PayA), Az2 (PayB), Igw (PayA, PayB, UserIn), Internet (PayA, PayB, UserIn), NatA (PayA), NatB (PayB), TY2 (LedgerA), Tokyo (LedgerA, PayA, PayB, UserIn)
  subgraph Internet["Internet<br/>インターネット"]
    PayGw["PayGw<br/>payment gateway"]
  end
  subgraph Vpc["Vpc<br/>shop VPC"]
    subgraph PublicA["PublicA<br/>public (1a)"]
      NatA["NatA<br/>NAT (1a)"]
    end
    subgraph PublicB["PublicB<br/>public (1c)"]
      NatB["NatB<br/>NAT (1c)"]
    end
    subgraph PrivateA["PrivateA<br/>private (1a)"]
      App1["App1<br/>app (1a)"]
    end
    subgraph PrivateB["PrivateB<br/>private (1c)"]
      App2["App2<br/>app (1c)"]
    end
    Lb["Lb<br/>ALB"]
  end
  subgraph OnPrem["OnPrem<br/>社内 LAN"]
    Ledger["Ledger<br/>台帳 (社内)"]
  end
  Igw["Igw<br/>internet gateway"]
  Igw --- Vpc
  Igw --- Internet
  Lb --- PublicA
  Lb --- PublicB
  PrivateA <-->|"Dx1 (TY2)"| OnPrem
  PrivateA <-->|"Dx2 (TY2)"| OnPrem
  Internet -.->|"PublicA, PublicB"| Igw
  PrivateA -.->|default| NatA
  App1 ==>|PayA| PayGw
  App1 ==>|LedgerA| Ledger
  classDef spof stroke:#c00,stroke-width:3px
  class Igw,NatA,NatB spof
  style Internet stroke:#c00,stroke-width:3px
```

- `Lb` attaches to `PublicA` and `PublicB`, so it is drawn inside their common ancestor `Vpc` with two `---` edges. `Igw` attaches to `Vpc` and `Internet`, which have no common ancestor, so it is outside every `subgraph`.
- The `PrivateA` path `OnPrem: [Dx1, Dx2]` is not drawn. The two link edges are drawn, and the `(TY2)` in their labels shows they share a location.

## Architecture view

<!-- constrained-by #single-points-of-failure -->

This is the diagram for reviews and documents. The placement and network views draw the declarations as written, for checking. They include role boxes and subnets without numbers, so it is hard to read where a request goes and where it stops. The architecture view follows the conventions of AWS and Google Cloud architecture diagrams:

- It runs left to right in the order a request travels (`flowchart LR`).
- Fault domains are boxes, with the things that can stop placed inside.
- A single point of failure is marked where it sits, with fill and text. You do not need to look at a list at the edge of the diagram.

### What to draw

- **Domains:** The same nested `subgraph`s as the placement view, with the same dotted lines for several parents. A domain that contains nothing drawn is omitted. A zone that holds only members folded into a role is one example. An empty domain is still drawn in two cases: it appears in the single-point-of-failure list (strong or weak), or something drawn is joined to it by a dotted line `-.-` (a thing with two or more `in`). An empty domain that is a weak single point of failure has nothing drawn inside, so `SPOF of PayA` goes under its name.
- **Things that can stop:** Components, links, and networks with numbers go inside domains by the same rules as the placement view, with the same shapes. Members folded into a role are not drawn.
- **Roles:** A role with two or more members, that is not a failover, and none of whose members belongs to another role, folds its members into one rounded node.
  - The node lines are the name, the `label`, and the needed count (`2 of 3`, `2 of 3 replicas, one per zone`). The count is written as for a role in the [shared drawing rules](#shared-drawing-rules).
  - Place the node inside the innermost domain that all members share. A ring with one member per zone goes inside the region. If there are two or more innermost domains (a domain with several parents), draw inside the first and draw a dotted line `-.-` to the others, as for placed things. With no shared domain, draw outside every `subgraph`.
  - Do not fold a failover role or a role with one member. For a failover role, whether a zone outage triggers a switch depends on the zone of the primary.
  - Do not fold a role if a member also belongs to another role. After folding, it would be unclear which node an edge to that member should go to. The same applies to a role that has the same parts as a failover role.
- **Services:** Outside every `subgraph`, filled dark.
- **Not drawn:** Flows have no box and fold into edges (next section). Networks without numbers are not drawn either. They do not stop on their own, only with the domain they sit in, and that domain is drawn.

### Edges

All edges point from the dependent to what it depends on, the same direction as the request.

| Relation | Edge |
|---|---|
| `requires` (hard) on a folded role `R` | dependent `-->` node of `R` |
| `requires` (hard) on an unfolded role `R` | dependent `-->` member of `R`. For a failover role, only to the primary |
| `requires` (soft) on a role | `-.->|soft|` to the same target as hard. With a grace, `-.->|"soft 60m"|` |
| `requires` on a flow `F` | dependent `-->` the edges that follow the paths of `F` (explained below) |
| Failover role | primary `-.->|replica|` other members |
| `backsUp` | the other end of the role's edge (node, primary, or member) `-.->|backup|` the component holding the backup |
| A flow that nothing `requires` | the edges that follow its paths |

- **Edges whose end is a folded member:** A member's own `requires`, a path hop, and a backup edge use the role node as the end in place of the member. So the edges leaving a node are the union of the dependencies of its members. An edge from a node to itself is not drawn.
- **When the role is the dependent:** A folded role draws from its node. An unfolded role draws from every member. A standby also draws, because it depends on the same things once promoted.
- **Edges that follow a flow's paths:** For each path in `paths`, join the start and then what it passes through in order, up to the end. What it passes through is the hops (components or links) and the networks with numbers. If an endpoint network has no number, that end is not drawn. If the dependent is the flow's start itself, begin from the start. When there are several paths, identical edges merge into one.
- **A flow that nothing `requires`:** The flow itself is what the model wants to protect. A model with flows but no services, such as `samples/terraform`, is an example. Draw the edges that follow the paths, with no dependent.
- **No duplicates:** Edges between the same two ends with the same kind and label become one.
- **Drop solid edges reachable another way:** For each solid edge `-->`, in declaration order, drop it if following other solid edges still reaches the same target. After each drop, recheck reachability against the remaining edges. What reaches what does not change. For example, if a service depends on both an LB and the server behind it, only the edge from the service to the LB remains. Dotted edges are not dropped.

### Two strengths of single point of failure

Single points of failure split in two by what they stop. Both are drawn from the union of the single points of failure of the placement and network views.

- **Strong single point of failure:** An event that stops a service, or stops a flow that no service depends on. A service depends on a flow if you can reach that flow from the service by following `requires` and role members. Fill it red with a thick outline, and write `SPOF` on the last line of the node. For a domain, outline the `subgraph` in thick red and write `SPOF` under its name.
- **Weak single point of failure:** An event that stops only a flow some service depends on, and stops no service. The services that depend on that flow keep running, so the event is on one side of a redundant path, and another path keeps the service up. A NAT gateway in each zone is an example. Fill it orange with a dashed outline, and write the name of the flow it stops, as in `SPOF of PayA`. In a model with no services where only components depend on flows, this explanation does not hold, so treat it as a strong single point of failure. Domains get no mark. A domain stops a flow because it holds an endpoint or a hop of that flow, and the things drawn inside show this.
- **Marks for folded members:** List the folded members that are strong single points of failure on one line, `SPOF: IngA0, IngB0`, in declaration order. Then add one line per weak member, such as `SPOF of PayA: NatA`. Fill the node as a strong node if any member is strong, and as a weak node if all are weak. A role is not an event, so the marks belong to the folded members.
- **Do not rely on color alone:** The weak kind has a dashed outline and a text label. This keeps the two distinct in black-and-white print and for color-blind readers.
- **Comments:** Line 1 is `%% single points of failure: `, as in the other views, and lists the strong ones. Line 2 is `%% single points of failure of required flows only: ` and lists the weak ones. `required flows` means the flows a service depends on. Each lists events, each followed in parentheses by the services and flows it stops, in name order. If there are none, write `none`.

| Target | Style |
|---|---|
| Service | `classDef service fill:#1f2328,stroke:#1f2328,color:#fff` |
| Strong node | `classDef spof fill:#ffe5e5,stroke:#d1242f,stroke-width:3px,color:#000` |
| Weak node | `classDef flowspof fill:#fff1db,stroke:#bc6c00,stroke-width:2px,stroke-dasharray:6 4,color:#000` |
| Strong domain | `style X stroke:#d1242f,stroke-width:3px` |

`color:#000` keeps text readable on a light fill in dark themes. Mermaid's `classDef` separates items with `,`, so the dash value is written `6 4` with a space.

### Example (architecture view)

The output for `samples/metrics/shop-routed.infra`.

```text
flowchart LR
  %% infracle diagram --view architecture
  %% single points of failure: Dns (Checkout), Igw (Checkout, PayA, PayB), Internet (Checkout, PayA, PayB), Lb (Checkout), PayGw (Checkout), Tokyo (Checkout, PayA, PayB)
  %% single points of failure of required flows only: Az1 (PayA), Az2 (PayB), NatA (PayA), NatB (PayB)
  subgraph Tokyo["Tokyo<br/>ap-northeast-1<br/>SPOF"]
    subgraph Az1["Az1<br/>ap-northeast-1a"]
      NatA["NatA<br/>NAT gateway (1a)<br/>SPOF of PayA"]
      Db1["Db1<br/>RDS primary (1a)"]
    end
    subgraph Az2["Az2<br/>ap-northeast-1c"]
      NatB["NatB<br/>NAT gateway (1c)<br/>SPOF of PayB"]
      Db2["Db2<br/>RDS standby (1c)"]
    end
    Lb["Lb<br/>ALB<br/>SPOF"]
    Igw["Igw<br/>internet gateway<br/>SPOF"]
    AppTier(["AppTier<br/>注文 API<br/>1 of 2"])
  end
  subgraph Osaka["Osaka<br/>ap-northeast-3"]
    Snap["Snap<br/>スナップショット (大阪)"]
  end
  Internet{{"Internet<br/>インターネット<br/>SPOF"}}
  Dns["Dns<br/>Route 53<br/>SPOF"]
  PayGw["PayGw<br/>payment gateway<br/>SPOF"]
  Checkout[["Checkout<br/>注文確定"]]
  AppTier --> NatA
  NatA --> Igw
  Igw --> Internet
  Internet --> PayGw
  AppTier --> NatB
  NatB --> Igw
  Lb --> AppTier
  AppTier --> Db1
  Checkout --> Dns
  Checkout --> Lb
  Db1 -.->|replica| Db2
  Db1 -.->|backup| Snap
  classDef service fill:#1f2328,stroke:#1f2328,color:#fff
  classDef spof fill:#ffe5e5,stroke:#d1242f,stroke-width:3px,color:#000
  classDef flowspof fill:#fff1db,stroke:#bc6c00,stroke-width:2px,stroke-dasharray:6 4,color:#000
  class Checkout service
  class Internet,Dns,Lb,Igw,PayGw spof
  class NatA,NatB flowspof
  style Tokyo stroke:#d1242f,stroke-width:3px
```

- The edges follow the request: `Checkout` to `Lb`, `Lb` to `AppTier`, `AppTier` to the database primary `Db1`. `AppTier` is the node that folds the two apps (`App1`, `App2`). `1 of 2` means one of them is enough. Use the placement view to see which zones they are in.
- `Database` is a failover role, so it is not folded. The primary `Db1` and the standby `Db2` are each drawn in their own zone.
- `AppTier` depends on `Payment`, but there is no direct edge from `AppTier` to `PayGw`. It reaches `PayGw` through the paths of the flows `PayA` and `PayB` that the app depends on (`NatA` or `NatB`, `Igw`, `Internet`).
- `NatA` and `NatB` are weak single points of failure. `Az1` and `Az2` are also listed on line 2, but get no mark.

## Single points of failure

The placement and network views mark single points of failure with a thick red outline and list them in the first comment. [Two strengths of single point of failure](#two-strengths-of-single-point-of-failure) describes how the architecture view marks them.

- **Open places:** A component with `in: oneOf(...)` is drawn once, in the domain that holds every place it may be in, with `in one of ZoneA, ZoneB` in its label. The single points of failure that are marked are those that stop a service or a flow wherever the component is. If there may be more, by where it is, a comment of the diagram and a warning on standard error name the service or the flow ([unknown-placement.md](./unknown-placement.md)).
- **Definition:** A basic event in a minimal cut set of size 1, for a service in the placement view or for a flow in the network view. It is the `cuts` computation with the size limit set to 1. Cut sets depend only on the structure function and read no numbers.
- **Comment:** `%% single points of failure: ` is followed by event names in name order. Each name is followed in parentheses by the names of the services or flows that event stops, in name order. If there are none, write `none`. Events that the diagram does not draw (such as domains in the network view) are still listed in the comment.
- **Highlight:** Only for things drawn in the diagram. A node uses `classDef spof` and `class`, a `subgraph` uses `style`, and a link edge uses `linkStyle`. All use `stroke:#c00,stroke-width:3px`. The `classDef spof` line is written even when there are no single points of failure.
- An outage during a failover switch (the failover term) is not counted as a single point of failure. It is not in the cut sets.

## Checks

- **Snapshots:** For every model in `samples/`, the output of the three views is pinned in files and compared in tests. To change the output, review the diff in the commit that updates the files.
- **Rendering:** Tests do not check that the snapshots render in Mermaid. Rendering needs a browser or Node Mermaid, which this development environment lacks. Instead, tests pin the IDs, label escaping, and arrow syntax to the rules above, one test per rule. A person checks rendering in an environment that displays Mermaid, such as Markdown on GitHub.
- **Single points of failure:** A test over all samples checks that the list matches the size-1 cut sets of `cuts --max-cut 1`. For the architecture view, tests check that the two lists together match the cut sets of services and flows, that each event appears in exactly one line, and that a weak event does not stop a service. They also check that every event in a list is drawn and carries the fixed text (`SPOF` or `SPOF of ...`). For folded members, they check that the name appears on the role node's line.

## Implementation choices

<!-- derived-from #shared-drawing-rules -->

The implementation (`crates/infracle-emit/`) fixes one reading wherever this document's wording could be read several ways. Where another reading is possible, the text says so.

**Drawing order and edge order**

- Order is file, then position within the file, across kinds. Domain `subgraph`s, placed things, and unplaced things mix in declaration order. The same holds inside a `subgraph`. In the network view example, child networks come before components because the networks are declared first.
- In the placement view, the edge order is dotted `-.-`, then vertical-stack `~~~` (in the order the `subgraph`s close). In the network view it is `---`, links, paths (in network declaration order), then flows (in declaration order). This matches the example.
- Highlight lines come in the order `classDef`, `class`, `style`, `linkStyle`. `class` and `style` follow declaration order. A `linkStyle` number is the 0-based position of the edge in the diagram.
- When an ID with the `n_` prefix collides with another declaration's name (for example when both `end` and `n_end` are declared), the behavior is undecided. The diagram is printed with the collision.

**Edge labels**

- A label made only of alphanumerics and `_` is written as is (`primary`, `soft`, `default`, `PayA`). Any other label is wrapped in `"` (`"Dx1 (TY2)"`, `"PublicA, PublicB"`). This matches the examples.
- If a link has two or more `in` domains, the label lists the domain names joined by `, ` (`Dx1 (TY2, Osaka)`). With no `in`, the label is the name alone.
- The keys that merge paths to the same hop appear in the order the paths were written.

**Placement**

- In the placement view, a network or link without `in` is drawn outside every `subgraph`, like the other unplaced things. This document does not list them among unplaced things, but it does not say they are not drawn either.
- In the network view, a component without `attaches` that a path hop or flow endpoint uses is drawn outside every `subgraph`.
- The "common ancestor" for two or more `attaches` includes the attached networks themselves. A component attached to `Vpc` and to `PublicA` inside it is drawn inside `Vpc`, with `---` to both `Vpc` and `PublicA`. Mermaid may fail to draw an edge to the `subgraph` that encloses the node, so revisit this if a model of that form appears.
- A dotted line for a domain with several parents goes from the child to the second and later parents. A dotted line for a placed thing goes from the thing to the other domains.
- The third line of a role node is `needs` and the member count (`1 of 2`), or `2 of 3 replicas` if there is `replicas`, plus `, one per zone` if there is `spreadOver`. A failover role is never a node, so `mode` is not written.

**Single points of failure**

- Basic events include those with numbers and those without. The computation is the structure under `--basis estimate`. A role that becomes a basic event under `--basis sla` is not included.
- An empty cut set, for a service or flow that is always down, is not counted as a single point of failure.

**Output**

- Diagnostics go to standard error, for errors and for warnings alike. Standard output holds only the diagram.
- If the cut sets exceed the BDD node limit, no diagram is printed and the exit code is 2 ([CLI reference](./cli-reference.md#diagram)).
- `&` and `#` are not escaped. A `label` with `#` followed by `;` may be read by Mermaid as a character code.

## Out of scope

- Layout tuning (node position, spacing). Mermaid handles it.
- Applying a scenario (`--scenario`, coloring what stops). It could be added with the same mechanism as the single-point-of-failure highlight if needed.
- The language server. It is designed separately, as the rest of P5.
- SVG or PNG output. A tool that renders Mermaid handles it.
