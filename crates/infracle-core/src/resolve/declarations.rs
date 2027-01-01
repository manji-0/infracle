use super::permissions::UNCERTAIN;
use super::{field_names, old_name, Fields, Resolver, OLD_FIELDS, PARTITION};
use crate::diag::Code;
use crate::ids::*;
use crate::model::*;
use crate::types::{describe, has_kind, satisfies, show, Root, TypeEntry, BUILTIN_SPAN};
use infracle_syntax::{Const, Ident, Span, TypeExpr, Value, ValueKind};
use std::collections::{HashMap, HashSet};

/// The `type`s of the components that run code, which an attacker can take over by default
/// (docs/compromise.md, Component roles).
const COMPUTE_TYPES: [&str; 3] = ["vm", "container", "function"];

/// The figures a declaration takes from its type all together or not at all
/// (docs/language-reference.md).
const FIGURE_GROUP: [&str; 3] = ["estimate", "mtbf", "mttr"];

/// Whether a `Guardrail` stands for guardrails that no state shows (docs/permission-questions.md,
/// Decision 2): it names no resource, nothing in it is known to hold, and a mark says so, its own
/// `marked: true` or that of a deny. `override UnreadGuardrails { deny: [] }` settles its marks and
/// leaves it one: there is still no guardrail there to lift.
fn is_unread(c: &Const) -> bool {
    let field = |name: &str| c.fields.iter().find(|(id, _)| id.name == name);
    if field("terraform").is_some() || field("allow").is_some() {
        return false;
    }
    let is_marked = |v: &Value| match &v.kind {
        ValueKind::Call(p) => p.chain.iter().any(|m| m.name.name == UNCERTAIN),
        _ => false,
    };
    let denies: &[Value] = match field("deny").map(|(_, v)| v) {
        None => &[],
        Some(v) => match &v.kind {
            ValueKind::List(vs) => vs,
            _ => std::slice::from_ref(v),
        },
    };
    let marked = field("marked").is_some_and(|(_, v)| v.kind == ValueKind::Bool(true));
    denies.iter().all(is_marked) && (marked || !denies.is_empty())
}

impl Resolver {
    /// The defaults of a type, and the literals its constraints fix, as a declaration's base.
    pub(super) fn lay_type_values(&self, entry: &TypeEntry, fields: &mut Fields) {
        for d in &entry.defaults {
            fields.put(
                &d.name,
                d.name_span,
                d.value.clone(),
                Some(d.origin.clone()),
            );
        }
        for c in &entry.constraints {
            if let TypeExpr::Literal(v) = &c.ty {
                fields.put(&c.name, c.name_span, v.clone(), Some(c.origin.clone()));
            }
        }
    }

    /// The fields of a declaration: its type's defaults and literals, with the written fields
    /// over them. Checks each written field against the type's field table and constraints.
    fn effective(&mut self, c: &Const, entry: &TypeEntry) -> Fields {
        let root = entry.root;
        let mut fields = Fields::default();
        self.lay_type_values(entry, &mut fields);
        let mut seen = HashSet::new();
        // Fields whose written value broke a constraint: one error, and the field is not
        // missing, nor is the value read again by the checks of the kind.
        let mut rejected = HashSet::new();
        for (id, value) in &c.fields {
            let name = id.name.as_str();
            if name == "from" && root.field("from").is_none() {
                self.err(
                    Code::OldForm,
                    id.span,
                    "a type is written as the annotation, as in `const A: Type = { ... }`",
                );
                continue;
            }
            if let Some(new) = old_name(&OLD_FIELDS, name) {
                self.err(
                    Code::OldForm,
                    id.span,
                    format!("`{name}` is now written `{new}`"),
                );
                continue;
            }
            let Some(spec) = root.field(name) else {
                self.err(
                    Code::UnknownClause,
                    id.span,
                    format!(
                        "field `{name}` is not valid on `{}`; expected one of {}",
                        entry.name,
                        field_names(root)
                    ),
                );
                continue;
            };
            if !seen.insert(name) {
                self.err(
                    Code::InvalidClause,
                    id.span,
                    format!("field `{name}` is given twice"),
                );
                continue;
            }
            if spec.interface_only {
                self.err(
                    Code::InvalidClause,
                    id.span,
                    format!("`{name}` comes from the type; declare it as `Zone`, `Region` or a type that extends Domain"),
                );
                continue;
            }
            if spec.shape.is_read_with_relations() {
                continue;
            }
            if let Some(k) = entry.constraint(name) {
                let broken = match &k.ty {
                    TypeExpr::Kind(kind, _) => (!has_kind(value, *kind)).then(|| {
                        format!(
                            "`{name}` must be a {}, found `{}`",
                            kind.word(),
                            show(value)
                        )
                    }),
                    ty => (!satisfies(ty, value)).then(|| {
                        format!(
                            "`{name}` must be {} (required by `{}`), found `{}`",
                            describe(ty),
                            self.registry.types[&k.origin].name,
                            show(value)
                        )
                    }),
                };
                if let Some(message) = broken {
                    self.err(Code::ConstraintViolation, value.span, message);
                    rejected.insert(name);
                    continue;
                }
            }
            fields.put(name, id.span, value.clone(), None);
        }
        // `estimate`, `mtbf` and `mttr` are one group: a declaration that writes any of them
        // (itself or through an `override`) takes none of the group's defaults from its type,
        // whose figures are less specific than its own. A literal constraint (`mttr: 1h`) is
        // the type's shape, not a default, so it stays and is still enforced. `sla` is not in
        // the group.
        if FIGURE_GROUP
            .iter()
            .any(|f| fields.get(f).is_some_and(|s| s.origin.is_none()))
        {
            let fixed = |name: &str| {
                entry
                    .constraint(name)
                    .is_some_and(|k| matches!(k.ty, TypeExpr::Literal(_)))
            };
            fields.map.retain(|name, slot| {
                slot.origin.is_none() || !FIGURE_GROUP.contains(&name.as_str()) || fixed(name)
            });
        }
        for k in &entry.constraints {
            if let TypeExpr::Kind(kind, _) = &k.ty {
                if fields.get(&k.name).is_none() && !rejected.contains(k.name.as_str()) {
                    self.err(
                        Code::MissingField,
                        c.id.span,
                        format!(
                            "`{}` needs `{}`, a {} (required by `{}`)",
                            c.id.name,
                            k.name,
                            kind.word(),
                            self.registry.types[&k.origin].name
                        ),
                    );
                }
            }
        }
        fields
    }

    /// Notes the networks a `Link` names in `partOf` before any declaration is built: the
    /// `terraform` address of a declaration reads them.
    pub(super) fn find_link_parents(&mut self, consts: &[&Const]) {
        for c in consts {
            let is_link = self
                .registry
                .key(&c.ty.name)
                .and_then(|k| self.registry.types.get(k))
                .is_some_and(|e| e.root == Root::Link);
            if !is_link {
                continue;
            }
            for (id, v) in &c.fields {
                if let (true, ValueKind::Name(n)) = (id.name == "partOf", &v.kind) {
                    self.link_parents.insert(n.clone());
                }
            }
        }
    }

    /// Builds the node of a declaration whose type is known, or says why it cannot.
    pub(super) fn build_const(&mut self, c: &Const) {
        let name = c.id.name.clone();
        let Some(key) = self.registry.key(&c.ty.name).map(String::from) else {
            if !self.failed_imports.contains(&c.ty.name) {
                self.err(
                    Code::UnknownReference,
                    c.ty.span,
                    format!("no type is named `{}`", c.ty.name),
                );
            }
            self.poisoned.insert(name);
            return;
        };
        self.refer_type(&c.ty, &key);
        let entry = self.registry.types[&key].clone();
        if !entry.usable {
            self.poisoned.insert(name);
            return;
        }
        self.use_type(&key);
        let before = self.diags.len();
        let fields = self.effective(c, &entry);
        // A relation is read, and so found missing, with the relations.
        for spec in entry.root.fields() {
            if spec.required
                && !spec.shape.is_read_with_relations()
                && fields.get(spec.name).is_none()
            {
                self.err(Code::MissingField, c.id.span, spec.missing(&name));
            }
        }
        let label = match fields.get("label").map(|s| &s.value.kind) {
            Some(ValueKind::Str(s)) => s.clone(),
            Some(_) => {
                let at = fields.get("label").unwrap().value.span;
                self.err(Code::InvalidClause, at, "`label` takes a quoted string");
                name.clone()
            }
            None => name.clone(),
        };
        self.model.types.insert(name.clone(), key.clone());
        if entry.root == Root::Property {
            self.properties.insert(c.id.span);
            self.relocate(before, &fields, &c.ty);
            return;
        }
        // `partOf` is read with the relations, later; the `terraform` address reads it now.
        self.part_of_written = c.fields.iter().find_map(|(id, v)| match &v.kind {
            ValueKind::Name(n) if id.name == "partOf" => Some(n.clone()),
            _ => None,
        });
        self.unread_written = is_unread(c);
        let node = self.build(entry.root, &name, label, c.id.span, &fields);
        self.part_of_written = None;
        self.unread_written = false;
        self.record_types(node, &key);
        self.relocate(before, &fields, &c.ty);
        self.model.names.insert(name, node);
    }

    /// The type of a declaration and the types it extends, for the `terraform` address it
    /// writes: `drift` asks whether a type is among them.
    fn record_types(&mut self, node: Node, key: &str) {
        let mut names = Vec::new();
        let mut at = Some(key);
        while let Some(k) = at {
            let Some(entry) = self.registry.types.get(k) else {
                break;
            };
            names.push(entry.name.clone());
            at = entry.parent.as_deref();
        }
        let slot = match node {
            Node::Network(n) => &mut self.model.networks[n.index()].terraform,
            Node::Link(l) => &mut self.model.links[l.index()].terraform,
            Node::Component(c) => &mut self.model.components[c.index()].terraform,
            Node::Role(r) => &mut self.model.roles[r.index()].terraform,
            Node::Firewall(f) => &mut self.model.firewalls[f.index()].terraform,
            Node::PermissionSet(p) => &mut self.model.permission_sets[p.index()].terraform,
            Node::Account(a) => &mut self.model.accounts[a.index()].terraform,
            Node::Policy(p) => &mut self.model.policies[p.index()].terraform,
            Node::Guardrail(g) => &mut self.model.guardrails[g.index()].terraform,
            _ => return,
        };
        if let Some(t) = slot {
            t.types = names;
        }
    }

    /// An error in a value the type supplied is shown at the annotation that brought it in.
    fn relocate(&mut self, before: usize, fields: &Fields, ty: &Ident) {
        let from: HashMap<Span, String> = fields
            .map
            .values()
            .filter_map(|s| s.origin.clone().map(|o| (s, o)))
            .flat_map(|(s, o)| [(s.name_span, o.clone()), (s.value.span, o)])
            .filter(|(span, _)| *span != BUILTIN_SPAN)
            .collect();
        for diag in &mut self.diags[before..] {
            if let Some(origin) = from.get(&diag.span) {
                let origin = &self.registry.types[origin].name;
                diag.span = ty.span;
                diag.message
                    .push_str(&format!(" (inherited from `{origin}`)"));
            }
        }
    }

    /// Whether an `override` of the declaration whose name is at `span` writes one of `fields` after the last word on
    /// `than`: a later file of the chain, or the first where the base alone writes `than`.
    pub(super) fn is_later(&self, span: Span, fields: &[&str], than: &str) -> bool {
        let clauses = self.model.field_overrides.get(&span).map(|o| &o.clauses);
        let clauses = clauses.into_iter().flatten().rev();
        for clause in clauses {
            if clause.fields.iter().any(|f| f == than) {
                return false;
            }
            if clause.fields.iter().any(|f| fields.contains(&f.as_str())) {
                return true;
            }
        }
        false
    }

    /// The guardrail of a node, one that is read or one that stands for those no state shows.
    pub(super) fn guardrail_mut(&mut self, node: Node) -> Option<&mut Guardrail> {
        match node {
            Node::Guardrail(g) => Some(&mut self.model.guardrails[g.index()]),
            Node::UnreadGuardrail(g) => Some(&mut self.model.unread_guardrails[g.index()]),
            _ => None,
        }
    }

    /// Reads a declaration's fields into the model.
    pub(super) fn build(
        &mut self,
        root: Root,
        name: &str,
        label: String,
        span: Span,
        c: &Fields,
    ) -> Node {
        let name = name.to_string();
        if name == DROP {
            self.err(
                Code::InvalidClause,
                span,
                "`drop` is the route value that drops a packet; a declaration cannot be named so",
            );
        }
        match root {
            Root::Domain => {
                let level = self.word(c, "level", None);
                if let (Some(l), Some(slot)) = (&level, c.get("level")) {
                    if l == PARTITION {
                        self.err(
                            Code::InvalidClause,
                            slot.value.span,
                            "`partition` is reserved for network partitions in `.over(\"partition\")`",
                        );
                    }
                }
                let domain = Domain {
                    name: name.clone(),
                    label,
                    span,
                    level,
                    figures: self.figures(c, false),
                    parents: Vec::new(),
                };
                self.model.domains.push(domain);
                Node::Domain(DomainId(self.model.domains.len() as u32 - 1))
            }
            Root::Component => {
                let scope = self
                    .word(c, "scope", Some(&["global", "external"]))
                    .map(|s| {
                        if s == "global" {
                            Scope::Global
                        } else {
                            Scope::External
                        }
                    });
                let ty = self.word(c, "type", None);
                let written = self.flag(c, "compromisable");
                let untyped = ty.is_none() && written.is_none();
                let compromisable = written
                    .unwrap_or_else(|| ty.as_deref().is_some_and(|t| COMPUTE_TYPES.contains(&t)));
                let component = Component {
                    account: None,
                    name: name.clone(),
                    label,
                    span,
                    ty,
                    scope,
                    figures: self.figures(c, true),
                    placed: Vec::new(),
                    one_of: None,
                    requires: Vec::new(),
                    requires_nothing: false,
                    attaches: Attaches::default(),
                    backup_interval_hours: self.hours(c, "backupInterval", false),
                    max_restore_hours: self.hours(c, "maxRestore", false),
                    retention_hours: self.hours(c, "retention", false),
                    flushes: self.flag(c, "flushes"),
                    monthly_cost: self.amount(c, "monthlyCost"),
                    address: self.word(c, "address", None),
                    terraform: self.terraform(c, &name),
                    guarded_by: Vec::new(),
                    forwards_to: Vec::new(),
                    keeps_source: self.flag(c, "keepsSource") == Some(true),
                    passthrough: self.flag(c, "passthrough") == Some(true),
                    delivers_to: Vec::new(),
                    // `sendersAll: false` alone is written: nobody sends. So is `sendersUnread`, which says that the
                    // state names nobody.
                    senders: match self.flag(c, "sendersAll") {
                        Some(true) => Senders::All,
                        Some(false) => Senders::Named(Vec::new()),
                        None if c.get("sendersUnread").is_some() => Senders::Named(Vec::new()),
                        None => Senders::Unwritten,
                    },
                    senders_unread: self.flag(c, "sendersUnread") == Some(true)
                        && !self.is_later(span, &["senders", "sendersAll"], "sendersUnread"),
                    no_unseen_callers: self.flag(c, "noUnseenCallers"),
                    compromisable,
                    untyped,
                    runs_as: Vec::new(),
                    uncertain: UncertainNames::default(),
                    marked: self.flag(c, "marked") == Some(true),
                    shareable: self.flag(c, "shareable") == Some(true),
                    admits: None,
                    encrypted_with: Vec::new(),
                    code_from: Vec::new(),
                    unlocks: Vec::new(),
                };
                self.model.components.push(component);
                let id = ComponentId(self.model.components.len() as u32 - 1);
                for field in ["keepsSource", "passthrough"] {
                    if let Some(slot) = c.get(field) {
                        self.keeps_source.push((id, field, slot.name_span));
                    }
                }
                Node::Component(id)
            }
            Root::Role => {
                let needs = self.needs(c);
                let mode = self.word(c, "mode", Some(&["failover", "consensus", "shards"]));
                let failover = mode.as_deref() == Some("failover");
                let consensus = mode.as_deref() == Some("consensus");
                let shards = mode.as_deref() == Some("shards");
                // Each member serves its own users and no other member takes them over
                // (docs/shares.md): nothing counts members, moves a share, or folds it.
                if shards {
                    let fields = [
                        "needs",
                        "degradedBelow",
                        "switchover",
                        "failback",
                        "replication",
                        "maxLag",
                        "replicas",
                        "spreadOver",
                        "acks",
                        "interchangeable",
                        "sla",
                        "slaAcross",
                        "apart",
                    ];
                    for field in fields {
                        if let Some(slot) = c.get(field) {
                            self.err(
                                Code::InvalidClause,
                                slot.name_span,
                                format!(
                                    "`{field}` does not apply to role `{name}`: with `mode: \"shards\"` each member serves its own share of the users, and no other member takes it over"
                                ),
                            );
                        }
                    }
                }
                let fencing = self.flag(c, "fencing");
                if let (Some(_), Some(slot)) = (fencing, c.get("fencing")) {
                    if !failover {
                        self.err(
                            Code::InvalidClause,
                            slot.name_span,
                            "`fencing` applies to a role with mode \"failover\"",
                        );
                    }
                }
                // On a role without `mode` it is the takeover after a serving member is lost
                // (docs/transitions.md). A ring re-routes per datum and a consensus store
                // elects a leader: neither is this takeover.
                let switchover_hours = match c.get("switchover") {
                    Some(slot) if consensus || c.get("replicas").is_some() => {
                        self.err(
                            Code::InvalidClause,
                            slot.name_span,
                            format!(
                                "`switchover` does not apply to role `{name}`: a role with `replicas` or `mode: \"consensus\"` has no takeover to time"
                            ),
                        );
                        None
                    }
                    _ => self.hours(c, "switchover", false),
                };
                let replication = self.replication(c);
                if let Some(slot) = c.get("maxLag") {
                    let applies = match &replication {
                        Some(r) => matches!(r.mode, Replication::Async { .. }),
                        // An async role with a bad `maxLag` already has its error.
                        None => c.get("replication").is_some(),
                    };
                    // A warning, not an error: a generated store that lost its replicas has
                    // no async replication, and the intent written for it still resolves.
                    if !applies {
                        self.err(
                            Code::UnusedMaxLag,
                            slot.name_span,
                            format!(
                                "`maxLag` has no effect: role `{name}` has no `replication: \"async\"`"
                            ),
                        );
                    }
                }
                // Only a sync failover role waits for a standby: an async one never did.
                let without_standby = self.word(c, "withoutStandby", Some(&["async", "block"]));
                if let Some(slot) = c.get("withoutStandby") {
                    let sync = replication
                        .as_ref()
                        .is_some_and(|r| r.mode == Replication::Sync);
                    if !(failover && sync) {
                        self.err(
                            Code::InvalidClause,
                            slot.name_span,
                            format!(
                                "`withoutStandby` applies to a role with `mode: \"failover\"` and `replication: \"sync\"`, not to role `{name}`"
                            ),
                        );
                    }
                }
                let sla = self.percent(c, "sla");
                let sla_across = self.word(c, "slaAcross", None);
                if let (None, Some(slot)) = (&sla, c.get("slaAcross")) {
                    self.err(
                        Code::InvalidClause,
                        slot.name_span,
                        "`slaAcross` applies to a role with `sla`",
                    );
                }
                let majority = self.word(c, "quorum", Some(&["majority"])).is_some();
                if let (true, Some(slot)) = (!shards, c.get("quorum")) {
                    self.err(
                        Code::InvalidClause,
                        slot.name_span,
                        format!("`quorum` applies to a role with `mode: \"shards\"`; role `{name}` has none"),
                    );
                }
                let role = Role {
                    name: name.clone(),
                    label,
                    span,
                    needs,
                    degraded_below: self.degraded_below(c),
                    replicas: self.replicas(c, needs),
                    failover,
                    consensus,
                    interchangeable: self.interchangeable(c),
                    shards,
                    shard_roles: Vec::new(),
                    shares: HashMap::new(),
                    majority: shards && majority,
                    switchover_hours,
                    failback_hours: self.hours(c, "failback", false),
                    sla,
                    sla_across,
                    apart: self.word(c, "apart", None),
                    fencing: fencing == Some(true),
                    blocks_without_standby: failover && without_standby.as_deref() == Some("block"),
                    members: Vec::new(),
                    primaries: Vec::new(),
                    requires: Vec::new(),
                    replication,
                    backups: Vec::new(),
                    terraform: self.terraform(c, &name),
                };
                self.model.roles.push(role);
                Node::Role(RoleId(self.model.roles.len() as u32 - 1))
            }
            Root::Service => {
                let service = Service {
                    name: name.clone(),
                    label,
                    span,
                    slo: self.percent(c, "slo"),
                    window_hours: self.hours(c, "window", true),
                    rto_hours: self.hours(c, "rto", false),
                    rpo_hours: self.hours(c, "rpo", false),
                    max_outages: self.positive(c, "maxOutages"),
                    downtime_cost: self.amount(c, "downtimeCost"),
                    requires: Vec::new(),
                };
                self.model.services.push(service);
                Node::Service(ServiceId(self.model.services.len() as u32 - 1))
            }
            Root::Scenario => {
                let scenario = Scenario {
                    name: name.clone(),
                    label,
                    span,
                    fails: Vec::new(),
                    destroys: Vec::new(),
                    corrupts: Vec::new(),
                    max_detection: self.hours(c, "maxDetection", false),
                    at: Vec::new(),
                    eventless: Vec::new(),
                };
                self.model.scenarios.push(scenario);
                Node::Scenario(ScenarioId(self.model.scenarios.len() as u32 - 1))
            }
            Root::Network => {
                if name == "default" {
                    self.err(
                        Code::InvalidClause,
                        span,
                        "`default` is the route key for every destination; a network cannot be named so",
                    );
                }
                let network = Network {
                    name: name.clone(),
                    label,
                    span,
                    figures: self.figures(c, true),
                    placed: Vec::new(),
                    part_of: None,
                    routes: Vec::new(),
                    cidr: self.word(c, "cidr", None),
                    monthly_cost: self.amount(c, "monthlyCost"),
                    terraform: self.terraform(c, &name),
                };
                self.model.networks.push(network);
                Node::Network(NetworkId(self.model.networks.len() as u32 - 1))
            }
            Root::Link => {
                let link = Link {
                    name: name.clone(),
                    label,
                    span,
                    ty: self.word(c, "type", None),
                    figures: self.figures(c, true),
                    monthly_cost: self.amount(c, "monthlyCost"),
                    placed: Vec::new(),
                    between: None,
                    enters_at: Vec::new(),
                    part_of: None,
                    terraform: self.terraform(c, &name),
                };
                self.model.links.push(link);
                Node::Link(LinkId(self.model.links.len() as u32 - 1))
            }
            Root::Flow => {
                let flow = Flow {
                    name: name.clone(),
                    label,
                    span,
                    from: None,
                    to: None,
                    paths: Vec::new(),
                };
                self.model.flows.push(flow);
                Node::Flow(FlowId(self.model.flows.len() as u32 - 1))
            }
            Root::Firewall => {
                let firewall = Firewall {
                    name: name.clone(),
                    label,
                    span,
                    allows_all: self.flag(c, "allowsAll") == Some(true),
                    allows: Vec::new(),
                    terraform: self.terraform(c, &name),
                };
                self.model.firewalls.push(firewall);
                Node::Firewall(FirewallId(self.model.firewalls.len() as u32 - 1))
            }
            Root::PermissionSet => {
                let set = PermissionSet {
                    name: name.clone(),
                    label,
                    span,
                    allow: Vec::new(),
                    deny: Vec::new(),
                    maybe_deny: Vec::new(),
                    trusts: None,
                    trust_accounts: Vec::new(),
                    uncertain_trusts: Vec::new(),
                    uncertain_trust_accounts: Vec::new(),
                    account: None,
                    policies: Vec::new(),
                    anyone: self.flag(c, "anyone") == Some(true),
                    created_by: Vec::new(),
                    requires: None,
                    marked: self.flag(c, "marked") == Some(true),
                    terraform: self.terraform(c, &name),
                };
                self.model.permission_sets.push(set);
                Node::PermissionSet(PermissionSetId(self.model.permission_sets.len() as u32 - 1))
            }
            Root::Account => {
                let account = Account {
                    name: name.clone(),
                    label,
                    span,
                    part_of: None,
                    no_unseen_denials: self.flag(c, "noUnseenDenials") == Some(true),
                    no_unseen_callers: self.flag(c, "noUnseenCallers") == Some(true),
                    terraform: self.terraform(c, &name),
                };
                self.model.accounts.push(account);
                Node::Account(AccountId(self.model.accounts.len() as u32 - 1))
            }
            Root::Policy => {
                let policy = Policy {
                    name: name.clone(),
                    label,
                    span,
                    allow: Vec::new(),
                    deny: Vec::new(),
                    maybe_deny: Vec::new(),
                    account: None,
                    marked: self.flag(c, "marked") == Some(true),
                    terraform: self.terraform(c, &name),
                };
                self.model.policies.push(policy);
                Node::Policy(PolicyId(self.model.policies.len() as u32 - 1))
            }
            Root::Guardrail => {
                let guardrail = Guardrail {
                    name: name.clone(),
                    label,
                    span,
                    deny: Vec::new(),
                    maybe_deny: Vec::new(),
                    ceiling: None,
                    bounds: Vec::new(),
                    over: None,
                    account: None,
                    managed_from: Vec::new(),
                    unseen_in: Vec::new(),
                    taken: Vec::new(),
                    marked: self.flag(c, "marked") == Some(true),
                    terraform: self.terraform_shared(c),
                };
                if self.unread_written {
                    self.model.unread_guardrails.push(guardrail);
                    let last = self.model.unread_guardrails.len() as u32 - 1;
                    return Node::UnreadGuardrail(UnreadGuardrailId(last));
                }
                self.model.guardrails.push(guardrail);
                Node::Guardrail(GuardrailId(self.model.guardrails.len() as u32 - 1))
            }
            Root::Property => unreachable!("a property is not a node"),
        }
    }
}
