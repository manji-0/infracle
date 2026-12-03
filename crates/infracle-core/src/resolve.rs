//! Name resolution: syntax trees to a typed [`Model`], with a diagnostic for every name,
//! clause, predicate or reference that does not fit.

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::model::*;
use crate::num::{parse_decimal, parse_hours, parse_percent, Ratio};
use crate::presets::{self, Module};
use infracle_syntax::{
    self as syntax, Arg, Call, Clause, Decl, Expr, ExprKind, Ident, Item, ListItem, Predicate,
    PropertyDecl, Span, Value,
};
use num_traits::{Signed, Zero};
use std::collections::{HashMap, HashSet};

/// Parses and resolves a set of `(path, text)` sources into one model. `import` loads the
/// built-in modules of [`presets::MODULES`].
pub fn load(sources: Vec<(String, String)>) -> (Model, Vec<Diagnostic>) {
    load_with(sources, presets::MODULES)
}

/// [`load`] with the built-in modules `import` may name given by the caller.
pub fn load_with(sources: Vec<(String, String)>, modules: &[Module]) -> (Model, Vec<Diagnostic>) {
    let mut model = Model::default();
    let mut diags = Vec::new();
    let mut files = Vec::new();
    for (path, text) in sources {
        let id = model.sources.add(path, text);
        let (file, errors) = syntax::parse(id, model.sources.text(id));
        diags.extend(
            errors
                .into_iter()
                .map(|e| Diagnostic::new(Code::Syntax, e.span, e.message)),
        );
        files.push(file);
    }
    let mut r = Resolver::new(model);
    r.diags = diags;
    let mut builtin: Vec<(String, Decl)> = Vec::new();
    for file in &files {
        for import in &file.imports {
            r.import(import, modules, &mut builtin);
        }
    }
    for file in &files {
        for item in &file.items {
            if let Item::Decl(d) = item {
                if d.kind.name == PROFILE {
                    r.register_profile(d.id.name.clone(), d);
                }
            }
        }
    }
    for (module, d) in &builtin {
        r.register_profile(format!("{module}.{}", d.id.name), d);
    }
    for file in &files {
        for item in &file.items {
            if let Item::Decl(d) = item {
                r.declare(d);
            }
        }
    }
    for (module, d) in &builtin {
        r.declare_profile(d, format!("{module}.{}", d.id.name));
    }
    r.check_unused_profiles();
    for file in &files {
        for item in &file.items {
            if let Item::Decl(d) = item {
                r.relations(d);
            }
        }
    }
    for file in &files {
        for item in &file.items {
            match item {
                Item::Predicate(p) => r.predicate(p),
                Item::Property(p) => r.property(p),
                Item::Decl(_) => {}
            }
        }
    }
    (r.model, r.diags)
}

struct Resolver {
    model: Model,
    diags: Vec<Diagnostic>,
    first_decl: HashMap<String, Span>,
    /// Every profile by key: the bare id for a local one, `module.Id` for a built-in one.
    profiles: HashMap<String, Profile>,
    profile_order: Vec<String>,
    /// The built-in modules some file imports.
    imported: HashSet<String>,
    /// The profiles a `from` clause resolved to.
    used: HashSet<String>,
}

struct Profile {
    decl: Decl,
    /// What `of` names, when it is valid.
    kind: Option<&'static str>,
}

const PROFILE: &str = "profile";
/// The kinds a profile can stand for, and so the kinds that take `from`.
const PROFILE_KINDS: [&str; 3] = ["component", "role", "domain"];
/// Clauses only a profile has. They are never inherited.
const PROFILE_ONLY: [&str; 3] = ["of", "source", "as_of"];

/// The clauses of a declaration kind, or `None` when the kind does not exist.
fn kind_clauses(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "domain" => DOMAIN_CLAUSES,
        "component" => COMPONENT_CLAUSES,
        "role" => ROLE_CLAUSES,
        "service" => SERVICE_CLAUSES,
        "scenario" => SCENARIO_CLAUSES,
        _ => return None,
    })
}

/// The kind a profile's `of` names, or where and why it is wrong.
fn profile_kind(d: &Decl) -> Result<&'static str, (Span, String)> {
    let Some(of) = d.clauses.iter().find(|c| c.name.name == "of") else {
        return Err((
            d.id.span,
            format!(
                "profile `{}` needs `of component`, `of role` or `of domain`",
                d.id.name
            ),
        ));
    };
    match &of.value {
        Value::Ident(k) => PROFILE_KINDS.iter().find(|p| *p == k).copied(),
        _ => None,
    }
    .ok_or((
        of.value_span,
        "`of` takes component, role or domain".to_string(),
    ))
}

/// Whether `text` is a calendar date written `YYYY-MM-DD`.
fn valid_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| {
        text.get(r)
            .filter(|t| t.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|t| t.parse::<u32>().ok())
    };
    let (Some(y), Some(m), Some(d)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => return false,
    };
    (1..=days).contains(&d)
}

const DOMAIN_CLAUSES: &[&str] = &[
    "level",
    "estimate",
    "mtbf",
    "mttr",
    "max_repair",
    "description",
];
const COMPONENT_CLAUSES: &[&str] = &[
    "type",
    "scope",
    "sla",
    "estimate",
    "mtbf",
    "mttr",
    "max_repair",
    "backup_interval",
    "max_restore",
    "retention",
    "description",
];
const ROLE_CLAUSES: &[&str] = &[
    "sla",
    "needs",
    "mode",
    "switchover",
    "fencing",
    "replication",
    "max_lag",
    "description",
];
/// The relation clauses a declaration kind takes. They are not in [`kind_clauses`], so a
/// profile, which defines values and not structure, has none.
fn relation_clauses(kind: &str) -> &'static [&'static str] {
    match kind {
        "domain" => &["in"],
        "component" => &["in", "fulfils", "requires", "backs_up"],
        "role" | "service" => &["requires"],
        "scenario" => &["fails", "destroys", "corrupts"],
        _ => &[],
    }
}

/// The level word that names network partitions in `.over(...)`, so a domain cannot use it.
const PARTITION: &str = "partition";
/// The nodes a property can read the state of.
const FORMS: [&str; 3] = ["single_active", "always", "recovers"];
const STATE_KINDS: &[&str] = &["domain", "component", "role", "service"];
const SERVICE_CLAUSES: &[&str] = &["slo", "window", "rto", "rpo", "max_outages", "description"];
const SCENARIO_CLAUSES: &[&str] = &["max_detection", "description"];

/// The message for a predicate that became a clause, or `None` for any other name.
fn removed_predicate(name: &str) -> Option<String> {
    let replacement = match name {
        "within" => "`in <Domain>` on the domain, as in `domain Az1 \"...\" in Tokyo`",
        "placed" => "`in <Domain>` on the component",
        "fulfils" => "`fulfils <Role>` (or `fulfils <Role> primary`) on the component",
        "requires" => {
            "`requires <Role>` (or `requires <Role> soft`) on the component, role or service"
        }
        "backs_up" => "`backs_up <Role>` on the component",
        "fails" => "`fails <Domain or Component>` on the scenario",
        "destroys" => "`destroys <Domain or Component>` on the scenario",
        "corrupts" => "`corrupts <Role>` on the scenario",
        _ => return None,
    };
    Some(format!(
        "`{name}` is no longer a predicate; write {replacement}"
    ))
}

struct Clauses<'a> {
    map: HashMap<&'a str, &'a Clause>,
}

impl Resolver {
    fn err(&mut self, code: Code, span: Span, message: impl Into<String>) {
        self.diags.push(Diagnostic::new(code, span, message));
    }

    fn new(model: Model) -> Self {
        Resolver {
            model,
            diags: Vec::new(),
            first_decl: HashMap::new(),
            profiles: HashMap::new(),
            profile_order: Vec::new(),
            imported: HashSet::new(),
            used: HashSet::new(),
        }
    }

    /// Loads the built-in module an `import` names, once per model.
    fn import(
        &mut self,
        import: &syntax::Import,
        modules: &[Module],
        builtin: &mut Vec<(String, Decl)>,
    ) {
        let Some(module) = modules.iter().find(|m| m.name == import.path) else {
            let known: Vec<_> = modules.iter().map(|m| m.name).collect();
            self.err(
                Code::UnknownModule,
                import.span,
                format!(
                    "unknown module `{}`; the built-in modules are {}",
                    import.path,
                    known.join(", ")
                ),
            );
            return;
        };
        if !self.imported.insert(module.name.to_string()) {
            return;
        }
        let id = self
            .model
            .sources
            .add(presets::module_path(module.name), module.source.to_string());
        let (file, errors) = syntax::parse(id, self.model.sources.text(id));
        self.diags.extend(
            errors
                .into_iter()
                .map(|e| Diagnostic::new(Code::Syntax, e.span, e.message)),
        );
        for import in &file.imports {
            self.err(
                Code::UnknownKind,
                import.span,
                "a built-in module holds only `module` and `profile`",
            );
        }
        for item in file.items {
            match item {
                Item::Decl(d) if d.kind.name == PROFILE => {
                    builtin.push((module.name.to_string(), d));
                }
                Item::Decl(d) => self.err(
                    Code::UnknownKind,
                    d.kind.span,
                    "a built-in module holds only `module` and `profile`",
                ),
                Item::Predicate(p) => self.err(
                    Code::UnknownKind,
                    p.span,
                    "a built-in module holds only `module` and `profile`",
                ),
                Item::Property(p) => self.err(
                    Code::UnknownKind,
                    p.id.span,
                    "a built-in module holds only `module` and `profile`",
                ),
            }
        }
    }

    /// Makes a profile reachable by `from`. The first of two with one key wins.
    fn register_profile(&mut self, key: String, d: &Decl) {
        if self.profiles.contains_key(&key) {
            return;
        }
        let kind = profile_kind(d).ok();
        self.profile_order.push(key.clone());
        self.profiles.insert(
            key,
            Profile {
                decl: d.clone(),
                kind,
            },
        );
    }

    /// Checks what a profile says on its own: `of`, the clause names, `source` and `as_of`.
    /// The values of the node's clauses are checked where `from` uses them, or in
    /// [`Self::check_unused_profiles`].
    fn declare_profile(&mut self, d: &Decl, key: String) {
        if let Some(&first) = self.first_decl.get(&key) {
            let at = self.model.sources.location(first);
            self.err(
                Code::DuplicateDeclaration,
                d.id.span,
                format!("`{key}` is already declared at {at}"),
            );
            return;
        }
        self.first_decl.insert(key, d.id.span);
        let kind = match profile_kind(d) {
            Ok(k) => k,
            Err((span, message)) => {
                self.err(Code::InvalidClause, span, message);
                return;
            }
        };
        let mut allowed: Vec<&str> = PROFILE_ONLY.to_vec();
        allowed.extend(
            kind_clauses(kind)
                .unwrap_or_default()
                .iter()
                .filter(|c| **c != "description"),
        );
        let clauses = self.collect_clauses(d, &allowed);
        if let Some(c) = clauses.map.get("source") {
            if !matches!(c.value, Value::Str(_)) {
                self.err(
                    Code::InvalidClause,
                    c.value_span,
                    "`source` takes a quoted string",
                );
            }
        }
        if let Some(c) = clauses.map.get("as_of") {
            if !matches!(&c.value, Value::Str(s) if valid_date(s)) {
                self.err(
                    Code::InvalidClause,
                    c.value_span,
                    "`as_of` takes a quoted date such as \"2026-12-03\"",
                );
            }
        }
    }

    /// A profile no `from` uses has its values checked where it is declared.
    fn check_unused_profiles(&mut self) {
        for key in self.profile_order.clone() {
            let profile = &self.profiles[&key];
            let Some(kind) = profile.kind else { continue };
            let decl = profile.decl.clone();
            if self.used.contains(&key) || self.first_decl.get(&key) != Some(&decl.id.span) {
                continue;
            }
            let map = decl
                .clauses
                .iter()
                .filter(|c| !PROFILE_ONLY.contains(&c.name.name.as_str()))
                .map(|c| (c.name.name.as_str(), c))
                .collect();
            let mut scratch = Resolver::new(Model::default());
            scratch.build(
                kind,
                &decl.id.name,
                decl.label.clone(),
                decl.id.span,
                &Clauses { map },
            );
            self.diags.extend(scratch.diags);
        }
    }

    /// The profile a `from` clause names, as its key and the clauses it passes on.
    fn inherit(&mut self, d: &Decl, from: &Clause) -> Option<(String, Vec<Clause>)> {
        let span = from.value_span;
        let key = match &from.value {
            Value::Ident(name) => name.clone(),
            Value::Path(path) => {
                let module = path.rsplit_once('.').map_or("", |(m, _)| m);
                if !self.imported.contains(module) {
                    self.err(
                        Code::UnknownReference,
                        span,
                        format!("module `{module}` is not imported; add `import {module}`"),
                    );
                    return None;
                }
                path.clone()
            }
            _ => {
                self.err(
                    Code::InvalidClause,
                    span,
                    "`from` takes the name of a profile",
                );
                return None;
            }
        };
        let Some(profile) = self.profiles.get(&key) else {
            let what = if matches!(from.value, Value::Path(_)) {
                "the module has no profile"
            } else {
                "no profile is declared"
            };
            self.err(
                Code::UnknownReference,
                span,
                format!("{what} named `{key}`"),
            );
            return None;
        };
        let kind = profile.kind?;
        if kind != d.kind.name {
            self.err(
                Code::WrongKind,
                span,
                format!(
                    "profile `{key}` is `of {kind}`, but `{}` is a {}",
                    d.id.name, d.kind.name
                ),
            );
            return None;
        }
        let clauses = profile
            .decl
            .clauses
            .iter()
            .filter(|c| !PROFILE_ONLY.contains(&c.name.name.as_str()))
            .cloned()
            .collect();
        self.used.insert(key.clone());
        Some((key, clauses))
    }

    fn declare(&mut self, d: &Decl) {
        if d.kind.name == PROFILE {
            self.declare_profile(d, d.id.name.clone());
            return;
        }
        let Some(base) = kind_clauses(&d.kind.name) else {
            self.err(
                Code::UnknownKind,
                d.kind.span,
                format!(
                    "unknown declaration kind `{}`; expected domain, component, role, service, scenario or profile",
                    d.kind.name
                ),
            );
            return;
        };
        let mut allowed = base.to_vec();
        allowed.extend(relation_clauses(&d.kind.name));
        if PROFILE_KINDS.contains(&d.kind.name.as_str()) {
            allowed.push("from");
        }
        let own = self.collect_clauses(d, &allowed);
        let name = d.id.name.clone();
        if let Some(&first) = self.first_decl.get(&name) {
            let at = self.model.sources.location(first);
            self.err(
                Code::DuplicateDeclaration,
                d.id.span,
                format!("`{name}` is already declared at {at}"),
            );
            return;
        }
        self.first_decl.insert(name.clone(), d.id.span);
        let from = own.map.get("from").copied();
        let (key, inherited) = from.and_then(|f| self.inherit(d, f)).unwrap_or_default();
        let mut map = own.map.clone();
        map.remove("from");
        for c in &inherited {
            map.entry(c.name.name.as_str()).or_insert(c);
        }
        let before = self.diags.len();
        let node = self.build(
            &d.kind.name,
            &name,
            d.label.clone(),
            d.id.span,
            &Clauses { map },
        );
        if let Some(from) = from {
            let spans: HashSet<Span> = inherited
                .iter()
                .flat_map(|c| [c.name.span, c.value_span])
                .collect();
            for diag in &mut self.diags[before..] {
                if spans.contains(&diag.span) {
                    diag.span = from.value_span;
                    diag.message.push_str(&format!(" (inherited from `{key}`)"));
                }
            }
        }
        self.model.names.insert(name, node);
    }

    /// Reads a declaration's clauses into the model.
    fn build(
        &mut self,
        kind: &str,
        name: &str,
        label: String,
        span: Span,
        clauses: &Clauses,
    ) -> Node {
        let name = name.to_string();
        match kind {
            "domain" => {
                let level = self.word(clauses, "level", None);
                if let (Some(l), Some(c)) = (&level, clauses.map.get("level")) {
                    if l == PARTITION {
                        self.err(
                            Code::InvalidClause,
                            c.value_span,
                            "`partition` is reserved for network partitions in `.over(partition)`",
                        );
                    }
                }
                let domain = Domain {
                    name: name.clone(),
                    label,
                    span,
                    level,
                    figures: self.figures(clauses, false),
                    parents: Vec::new(),
                };
                self.model.domains.push(domain);
                Node::Domain(DomainId(self.model.domains.len() as u32 - 1))
            }
            "component" => {
                let scope = self
                    .word(clauses, "scope", Some(&["global", "external"]))
                    .map(|s| {
                        if s == "global" {
                            Scope::Global
                        } else {
                            Scope::External
                        }
                    });
                let component = Component {
                    name: name.clone(),
                    label,
                    span,
                    ty: self.word(clauses, "type", None),
                    scope,
                    figures: self.figures(clauses, true),
                    placed: Vec::new(),
                    requires: Vec::new(),
                    backup_interval_hours: self.hours(clauses, "backup_interval", false),
                    max_restore_hours: self.hours(clauses, "max_restore", false),
                    retention_hours: self.hours(clauses, "retention", false),
                };
                self.model.components.push(component);
                Node::Component(ComponentId(self.model.components.len() as u32 - 1))
            }
            "role" => {
                let needs = self.needs(clauses);
                let failover = self.word(clauses, "mode", Some(&["failover"])).is_some();
                let fencing = self.word(clauses, "fencing", Some(&["on", "off"]));
                if let (Some(_), Some(c)) = (&fencing, clauses.map.get("fencing")) {
                    if !failover {
                        self.err(
                            Code::InvalidClause,
                            c.name.span,
                            "`fencing` applies to a role with mode failover",
                        );
                    }
                }
                let replication = self.replication(clauses);
                if let Some(c) = clauses.map.get("max_lag") {
                    let applies = match &replication {
                        Some(r) => matches!(r.mode, Replication::Async { .. }),
                        // An async clause with a bad `max_lag` already has its error.
                        None => clauses.map.contains_key("replication"),
                    };
                    if !applies {
                        self.err(
                            Code::InvalidClause,
                            c.name.span,
                            "`max_lag` applies to a role with `replication async`",
                        );
                    }
                }
                let role = Role {
                    name: name.clone(),
                    label,
                    span,
                    needs,
                    failover,
                    switchover_hours: self.hours(clauses, "switchover", false),
                    sla: self.percent(clauses, "sla"),
                    fencing: fencing.as_deref() == Some("on"),
                    members: Vec::new(),
                    primaries: Vec::new(),
                    requires: Vec::new(),
                    replication,
                    backups: Vec::new(),
                };
                self.model.roles.push(role);
                Node::Role(RoleId(self.model.roles.len() as u32 - 1))
            }
            "service" => {
                let service = Service {
                    name: name.clone(),
                    label,
                    span,
                    slo: self.percent(clauses, "slo"),
                    window_hours: self.hours(clauses, "window", true),
                    rto_hours: self.hours(clauses, "rto", false),
                    rpo_hours: self.hours(clauses, "rpo", false),
                    max_outages: self.positive(clauses, "max_outages"),
                    requires: Vec::new(),
                };
                self.model.services.push(service);
                Node::Service(ServiceId(self.model.services.len() as u32 - 1))
            }
            _ => {
                let scenario = Scenario {
                    name: name.clone(),
                    label,
                    span,
                    fails: Vec::new(),
                    destroys: Vec::new(),
                    corrupts: Vec::new(),
                    max_detection: self.hours(clauses, "max_detection", false),
                };
                self.model.scenarios.push(scenario);
                Node::Scenario(ScenarioId(self.model.scenarios.len() as u32 - 1))
            }
        }
    }

    fn collect_clauses<'a>(&mut self, d: &'a Decl, allowed: &[&str]) -> Clauses<'a> {
        let mut map = HashMap::new();
        for c in &d.clauses {
            let name = c.name.name.as_str();
            if !allowed.contains(&name) {
                self.err(
                    Code::UnknownClause,
                    c.name.span,
                    format!(
                        "clause `{name}` is not valid on `{}`; expected one of {}",
                        d.kind.name,
                        allowed.join(", ")
                    ),
                );
            } else if map.insert(name, c).is_some() {
                self.err(
                    Code::InvalidClause,
                    c.name.span,
                    format!("clause `{name}` is given twice"),
                );
            }
        }
        Clauses { map }
    }

    fn figures(&mut self, c: &Clauses, has_sla: bool) -> Figures {
        let mtbf = self.hours(c, "mtbf", true);
        Figures {
            sla: if has_sla {
                self.percent(c, "sla")
            } else {
                None
            },
            estimate: self.percent(c, "estimate"),
            mtbf_hours: mtbf,
            mttr_hours: self.hours(c, "mttr", false),
            max_repair_hours: self.hours(c, "max_repair", false),
        }
    }

    fn percent(&mut self, c: &Clauses, name: &str) -> Option<Ratio> {
        let clause = c.map.get(name)?;
        let parsed = match &clause.value {
            Value::Num(text) => parse_percent(text),
            _ => None,
        };
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                clause.value_span,
                format!("`{name}` takes a percentage between 0 and 100, such as 99.95"),
            );
        }
        parsed
    }

    /// A number greater than 0, such as 4 or 0.5.
    fn positive(&mut self, c: &Clauses, name: &str) -> Option<Ratio> {
        let clause = c.map.get(name)?;
        let parsed = match &clause.value {
            Value::Num(text) => parse_decimal(text),
            _ => None,
        }
        .filter(|n| !n.is_zero());
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                clause.value_span,
                format!("`{name}` takes a number greater than 0, such as 4 or 0.5"),
            );
        }
        parsed
    }

    fn hours(&mut self, c: &Clauses, name: &str, nonzero: bool) -> Option<Ratio> {
        let clause = c.map.get(name)?;
        let parsed = match &clause.value {
            Value::Dur(text) => parse_hours(text),
            Value::Str(text) if parse_hours(text).is_some() => {
                self.err(
                    Code::InvalidClause,
                    clause.value_span,
                    format!("write the duration without quotes: `{name} {text}`"),
                );
                return None;
            }
            _ => None,
        }
        .filter(|h| !h.is_negative() && (!nonzero || !h.is_zero()));
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                clause.value_span,
                format!("`{name}` takes a duration such as 45m, 60s, 8760h or 30d"),
            );
        }
        parsed
    }

    /// The `replication` clause with its `max_lag`. A mode that is wrong for the role's members
    /// is for `check`, which knows them.
    fn replication(&mut self, c: &Clauses) -> Option<ReplicationClause> {
        let clause = c.map.get("replication")?;
        let word = self.word(c, "replication", Some(&["sync", "async", "none"]))?;
        let mode = match word.as_str() {
            "sync" => Replication::Sync,
            "none" => Replication::None,
            _ => match self.hours(c, "max_lag", false) {
                Some(max_lag) => Replication::Async { max_lag },
                None => {
                    if !c.map.contains_key("max_lag") {
                        self.err(
                            Code::MaxLagMissing,
                            clause.name.span,
                            "`replication async` needs a `max_lag`",
                        );
                    }
                    return None;
                }
            },
        };
        Some(ReplicationClause {
            mode,
            span: clause.name.span,
        })
    }

    fn needs(&mut self, c: &Clauses) -> u32 {
        let Some(clause) = c.map.get("needs") else {
            return 1;
        };
        let n = match &clause.value {
            Value::Num(text) if !text.contains('.') => text.parse::<u32>().ok().filter(|&n| n >= 1),
            _ => None,
        };
        n.unwrap_or_else(|| {
            self.err(
                Code::InvalidClause,
                clause.value_span,
                "`needs` takes a whole number of at least 1",
            );
            1
        })
    }

    fn word(&mut self, c: &Clauses, name: &str, allowed: Option<&[&str]>) -> Option<String> {
        let clause = c.map.get(name)?;
        let word = match &clause.value {
            Value::Ident(s) => Some(s.clone()),
            Value::Str(s) if allowed.is_none() => Some(s.clone()),
            _ => None,
        }
        .filter(|w| allowed.is_none_or(|a| a.contains(&w.as_str())));
        if word.is_none() {
            let hint = allowed.map_or("a word".to_string(), |a| format!("one of {}", a.join(", ")));
            self.err(
                Code::InvalidClause,
                clause.value_span,
                format!("`{name}` takes {hint}"),
            );
        }
        word
    }

    /// Reads the relation clauses of one declaration into the model. Only the declaration
    /// that owns its name does; the clauses are read in the order they are written, and
    /// declarations in the order of the files, so a role's members are in the order of the
    /// components that name it.
    fn relations(&mut self, d: &Decl) {
        let allowed = relation_clauses(&d.kind.name);
        if allowed.is_empty() || self.first_decl.get(&d.id.name) != Some(&d.id.span) {
            return;
        }
        let Some(subject) = self.model.lookup(&d.id.name) else {
            return;
        };
        let mut seen = HashSet::new();
        for clause in &d.clauses {
            let name = clause.name.name.as_str();
            if !allowed.contains(&name) || !seen.insert(name) {
                continue;
            }
            let Value::List(items) = &clause.value else {
                continue;
            };
            self.relation(subject, clause, items);
        }
    }

    /// The nodes a relation clause names, with their items. A name that is not declared, has
    /// the wrong kind, or repeats an earlier item has its own error and is left out.
    fn targets<'a>(
        &mut self,
        clause: &Clause,
        items: &'a [ListItem],
        kinds: &[&str],
    ) -> Vec<(Node, &'a ListItem)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for item in items {
            if !seen.insert(item.name.name.as_str()) {
                self.err(
                    Code::InvalidClause,
                    item.name.span,
                    format!(
                        "`{}` is listed twice in `{}`",
                        item.name.name, clause.name.name
                    ),
                );
            } else if let Some(node) = self.node(&Arg::Ident(item.name.clone()), kinds) {
                out.push((node, item));
            }
        }
        out
    }

    fn relation(&mut self, subject: Node, clause: &Clause, items: &[ListItem]) {
        match (subject, clause.name.name.as_str()) {
            (Node::Domain(d), "in") => {
                for (target, _) in self.targets(clause, items, &["domain"]) {
                    if let Node::Domain(parent) = target {
                        self.model.domains[d.index()].parents.push(parent);
                    }
                }
            }
            (Node::Component(c), "in") => {
                for (target, _) in self.targets(clause, items, &["domain"]) {
                    if let Node::Domain(domain) = target {
                        self.model.components[c.index()].placed.push(domain);
                    }
                }
            }
            (Node::Component(c), "fulfils") => {
                for (target, item) in self.targets(clause, items, &["role"]) {
                    let Node::Role(r) = target else { continue };
                    let role = &mut self.model.roles[r.index()];
                    if !role.members.contains(&c) {
                        role.members.push(c);
                    }
                    if item.word.is_some() && !role.primaries.contains(&c) {
                        role.primaries.push(c);
                    }
                }
            }
            (subject, "requires") => {
                for (target, item) in self.targets(clause, items, &["role"]) {
                    let Node::Role(target) = target else { continue };
                    let dep = Dep {
                        target,
                        soft: item.word.is_some(),
                        span: item.span(),
                    };
                    match subject {
                        Node::Component(c) => self.model.components[c.index()].requires.push(dep),
                        Node::Role(r) => self.model.roles[r.index()].requires.push(dep),
                        Node::Service(s) => self.model.services[s.index()].requires.push(dep),
                        _ => {}
                    }
                }
            }
            (Node::Component(c), "backs_up") => {
                let mut interval_checked = false;
                for (target, item) in self.targets(clause, items, &["role"]) {
                    let Node::Role(r) = target else { continue };
                    if !std::mem::replace(&mut interval_checked, true)
                        && self.model.component(c).backup_interval_hours.is_none()
                    {
                        self.err(
                            Code::BackupIntervalMissing,
                            clause.name.span,
                            format!(
                                "`backs_up` needs component `{}` to have a `backup_interval` clause",
                                self.model.component(c).name
                            ),
                        );
                    }
                    let role = &self.model.roles[r.index()];
                    if role.replication.is_none() {
                        let message = format!(
                            "`backs_up` needs role `{}` to have a `replication` clause",
                            role.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                    }
                    let role = &mut self.model.roles[r.index()];
                    if !role.backups.contains(&c) {
                        role.backups.push(c);
                    }
                }
            }
            (Node::Scenario(s), name @ ("fails" | "destroys")) => {
                for (target, _) in self.targets(clause, items, &["domain", "component"]) {
                    let basic = match target {
                        Node::Domain(d) => Basic::Domain(d),
                        Node::Component(c) => Basic::Component(c),
                        _ => continue,
                    };
                    let scenario = &mut self.model.scenarios[s.index()];
                    // A destroyed event is down too.
                    if !scenario.fails.contains(&basic) {
                        scenario.fails.push(basic);
                    }
                    if name == "destroys" && !scenario.destroys.contains(&basic) {
                        scenario.destroys.push(basic);
                    }
                }
            }
            (Node::Scenario(s), "corrupts") => {
                for (target, item) in self.targets(clause, items, &["role"]) {
                    let Node::Role(r) = target else { continue };
                    let role = self.model.role(r);
                    if role.replication.is_none() {
                        let message = format!(
                            "`corrupts` needs role `{}` to have a `replication` clause",
                            role.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                    }
                    let scenario = &mut self.model.scenarios[s.index()];
                    if !scenario.corrupts.contains(&r) {
                        scenario.corrupts.push(r);
                    }
                }
            }
            _ => {}
        }
    }

    fn predicate(&mut self, p: &Predicate) {
        let call = &p.call;
        let name = call.name.name.as_str();
        if let Some(message) = removed_predicate(name) {
            self.err(Code::UnknownPredicate, call.name.span, message);
            return;
        }
        let (arity, methods): (usize, &[(&str, usize)]) = match name {
            "survives" | "meets_rto" | "meets_rpo" => (2, &[]),
            "tolerates" => (2, &[("over", 1)]),
            _ if FORMS.contains(&name) => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "`{name}` is a property form; write it after `property <Id> \"Label\"`"
                    ),
                );
                return;
            }
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "unknown predicate `{name}`; expected survives, meets_rto, meets_rpo or tolerates"
                    ),
                );
                return;
            }
        };
        if !self.arity(call, arity) {
            return;
        }
        for m in &p.chain {
            match methods.iter().find(|(n, _)| *n == m.name.name) {
                None => self.err(
                    Code::UnknownMethod,
                    m.name.span,
                    format!("`{name}` has no method `.{}`", m.name.name),
                ),
                Some(&(_, n)) => {
                    self.arity(m, n);
                }
            }
        }
        match name {
            "meets_rpo" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &["service"]),
                    self.node(&call.args[1], &["scenario"]),
                ) {
                    if self.model.service(service).rpo_hours.is_none() {
                        self.err(
                            Code::InvalidClause,
                            p.span,
                            format!(
                                "`meets_rpo` needs service `{}` to have an `rpo` clause",
                                self.model.service(service).name
                            ),
                        );
                    } else {
                        self.model.assertions.push(Assertion::MeetsRpo {
                            service,
                            scenario,
                            span: p.span,
                        });
                    }
                }
            }
            "meets_rto" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &["service"]),
                    self.node(&call.args[1], &["scenario"]),
                ) {
                    if self.model.service(service).rto_hours.is_none() {
                        self.err(
                            Code::InvalidClause,
                            p.span,
                            format!(
                                "`meets_rto` needs service `{}` to have an `rto` clause",
                                self.model.service(service).name
                            ),
                        );
                    } else {
                        self.model.assertions.push(Assertion::MeetsRto {
                            service,
                            scenario,
                            span: p.span,
                        });
                    }
                }
            }
            "survives" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &["service"]),
                    self.node(&call.args[1], &["scenario"]),
                ) {
                    self.model.assertions.push(Assertion::Survives {
                        service,
                        scenario,
                        span: p.span,
                    });
                }
            }
            _ => {
                let service = self.node(&call.args[0], &["service"]);
                let n = match &call.args[1] {
                    Arg::Num { text, .. } if !text.contains('.') => text.parse::<u32>().ok(),
                    _ => None,
                };
                if n.is_none() {
                    self.err(
                        Code::WrongKind,
                        call.args[1].span(),
                        "`tolerates` takes a whole number of failures",
                    );
                }
                let over = p
                    .chain
                    .iter()
                    .find(|c| c.name.name == "over" && c.args.len() == 1)
                    .and_then(|c| match &c.args[0] {
                        Arg::Ident(i) => Some(i.clone()),
                        _ => None,
                    });
                if let (Some(Node::Service(service)), Some(n)) = (service, n) {
                    if let Some(level) = &over {
                        if !self
                            .model
                            .domains
                            .iter()
                            .any(|d| d.level.as_deref() == Some(&level.name))
                        {
                            self.err(
                                Code::UnknownReference,
                                level.span,
                                format!("no domain declares level `{}`", level.name),
                            );
                        }
                    }
                    self.model.assertions.push(Assertion::Tolerates {
                        service,
                        n,
                        over: over.map(|l| l.name),
                        span: p.span,
                    });
                }
            }
        }
    }

    fn property(&mut self, p: &PropertyDecl) {
        let name = p.id.name.clone();
        if let Some(&first) = self.first_decl.get(&name) {
            let at = self.model.sources.location(first);
            self.err(
                Code::DuplicateDeclaration,
                p.id.span,
                format!("`{name}` is already declared at {at}"),
            );
            return;
        }
        self.first_decl.insert(name.clone(), p.id.span);
        let call = &p.form.call;
        let form_name = call.name.name.as_str();
        let methods: &[&str] = match form_name {
            "single_active" | "always" => &["faults", "over"],
            "recovers" => &["faults", "over"],
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!("unknown property form `{form_name}`; expected single_active, always or recovers"),
                );
                return;
            }
        };
        let mut ok = self.arity(call, 1);
        let (mut faults, mut over) = (None, None);
        let mut seen: Vec<&str> = Vec::new();
        for m in &p.form.chain {
            let method = m.name.name.as_str();
            if !methods.contains(&method) {
                let expected = methods
                    .iter()
                    .map(|m| format!(".{m}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let hint = if method == "without" && form_name == "recovers" {
                    "; `recovers` already excludes repair, so `.without(repair)` is not needed"
                } else {
                    ""
                };
                self.err(
                    Code::UnknownMethod,
                    m.name.span,
                    format!("`{form_name}` has no method `.{method}`; expected {expected}{hint}"),
                );
                ok = false;
            } else if seen.contains(&method) {
                self.err(
                    Code::InvalidClause,
                    m.name.span,
                    format!("`.{method}` is given twice"),
                );
                ok = false;
            } else if !self.arity(m, 1) {
                ok = false;
            } else {
                seen.push(method);
                let good = match method {
                    "faults" => self.faults_arg(&m.args[0]).map(|n| faults = Some(n)),
                    _ => self.over_arg(&m.args[0]).map(|o| over = Some(o)),
                };
                ok &= good.is_some();
            }
        }
        if !ok || call.args.len() != 1 {
            return;
        }
        let form = match form_name {
            "single_active" => self.failover_role(&call.args[0]).map(Form::SingleActive),
            "always" => match &call.args[0] {
                Arg::Expr(e) => self.cond(e).map(Form::Always),
                other => {
                    self.err(
                        Code::WrongKind,
                        other.span(),
                        "`always` takes a condition such as `up(Node)`",
                    );
                    None
                }
            },
            _ => self.node(&call.args[0], STATE_KINDS).map(Form::Recovers),
        };
        if let Some(form) = form {
            self.model.properties.push(Property {
                name,
                label: p.label.clone(),
                span: p.id.span,
                form_span: p.form.span,
                form,
                faults,
                over,
            });
        }
    }

    fn faults_arg(&mut self, arg: &Arg) -> Option<u32> {
        let n = match arg {
            Arg::Num { text, .. } if !text.contains('.') => text.parse::<u32>().ok(),
            _ => None,
        };
        if n.is_none() {
            self.err(
                Code::WrongKind,
                arg.span(),
                "`.faults` takes a whole number of failures",
            );
        }
        n
    }

    fn over_arg(&mut self, arg: &Arg) -> Option<Over> {
        let Arg::Ident(level) = arg else {
            self.err(
                Code::WrongKind,
                arg.span(),
                "`.over` takes a level name or `partition`",
            );
            return None;
        };
        if level.name == PARTITION {
            return Some(Over::Partition);
        }
        let declared = self
            .model
            .domains
            .iter()
            .any(|d| d.level.as_deref() == Some(&level.name));
        if !declared {
            self.err(
                Code::UnknownReference,
                level.span,
                format!("no domain declares level `{}`", level.name),
            );
            return None;
        }
        Some(Over::Level(level.name.clone()))
    }

    fn failover_role(&mut self, arg: &Arg) -> Option<RoleId> {
        let Some(Node::Role(r)) = self.node(arg, &["role"]) else {
            return None;
        };
        if !self.model.role(r).failover {
            self.err(
                Code::WrongKind,
                arg.span(),
                format!(
                    "role `{}` has no mode failover, so no member can be the active one",
                    self.model.role(r).name
                ),
            );
            return None;
        }
        Some(r)
    }

    fn cond(&mut self, e: &Expr) -> Option<Cond> {
        match &e.kind {
            ExprKind::Up(i) => self.state_node(i).map(Cond::Up),
            ExprKind::Down(i) => self.state_node(i).map(Cond::Down),
            ExprKind::Not(x) => self.cond(x).map(|c| Cond::Not(Box::new(c))),
            ExprKind::And(a, b) | ExprKind::Or(a, b) => {
                let (a, b) = (self.cond(a), self.cond(b));
                let (a, b) = (Box::new(a?), Box::new(b?));
                Some(if matches!(e.kind, ExprKind::And(..)) {
                    Cond::And(a, b)
                } else {
                    Cond::Or(a, b)
                })
            }
        }
    }

    fn state_node(&mut self, id: &Ident) -> Option<Node> {
        self.node(&Arg::Ident(id.clone()), STATE_KINDS)
    }

    fn arity(&mut self, call: &Call, want: usize) -> bool {
        let ok = call.args.len() == want;
        if !ok {
            self.err(
                Code::BadArity,
                call.span,
                format!(
                    "`{}` takes {want} argument(s), found {}",
                    call.name.name,
                    call.args.len()
                ),
            );
        }
        ok
    }

    /// Resolves an argument that must name a declaration of one of the given kinds.
    fn node(&mut self, arg: &Arg, kinds: &[&str]) -> Option<Node> {
        let Arg::Ident(id) = arg else {
            self.err(Code::WrongKind, arg.span(), "expected a name");
            return None;
        };
        let Some(node) = self.model.lookup(&id.name) else {
            self.err(
                Code::UnknownReference,
                id.span,
                format!("`{}` is not declared", id.name),
            );
            return None;
        };
        let kind = match node {
            Node::Domain(_) => "domain",
            Node::Component(_) => "component",
            Node::Role(_) => "role",
            Node::Service(_) => "service",
            Node::Scenario(_) => "scenario",
        };
        if kinds.contains(&kind) {
            Some(node)
        } else {
            self.err(
                Code::WrongKind,
                id.span,
                format!(
                    "`{}` is a {kind}, expected a {}",
                    id.name,
                    kinds.join(" or a ")
                ),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check;
    use crate::diag::has_errors;

    const BASE: &str = r#"
domain Az1 "a" level zone
domain Az2 "b" level zone
component Db1 "db1" type vm  in Az1  fulfils Db primary, Plain
component Db2 "db2" type vm  in Az2  fulfils Db
role Db "db" needs 1 mode failover switchover 60s fencing on
role Plain "plain" needs 1
service S "s"  requires Db
"#;

    /// `code@line` of every error and the model, for a source made of `BASE` and `extra`.
    fn errors(extra: &str) -> (Model, Vec<String>) {
        let (model, mut diags) = load(vec![("t.infra".into(), format!("{BASE}{extra}"))]);
        diags.extend(check(&model));
        let base_lines = BASE.lines().count();
        let out = diags
            .iter()
            .filter(|d| d.severity() == crate::diag::Severity::Error)
            .map(|d| {
                let at = model.sources.location(d.span);
                format!("{}@{}", d.code, at.line.saturating_sub(base_lines))
            })
            .collect();
        (model, out)
    }

    #[test]
    fn the_three_forms_resolve_with_their_chains() {
        let (model, errs) = errors(
            r#"
property A "a"
  single_active(Db)
property B "b"
  always(up(S) and not down(Db1) or up(Az1))
property C "c"
  recovers(S).over(zone).faults(2)
property D "d"
  single_active(Db).over(partition)
"#,
        );
        assert!(errs.is_empty(), "{errs:?}");
        let p = &model.properties;
        assert_eq!(p.len(), 4);
        assert!(matches!(p[0].form, Form::SingleActive(_)));
        assert!(matches!(p[1].form, Form::Always(Cond::Or(..))));
        assert!(matches!(p[2].form, Form::Recovers(Node::Service(_))));
        assert_eq!(p[2].faults, Some(2));
        assert_eq!(p[2].over, Some(Over::Level("zone".into())));
        assert_eq!(p[3].over, Some(Over::Partition));
        assert!(model.role(RoleId(0)).fencing && !model.role(RoleId(1)).fencing);
    }

    #[test]
    fn bad_properties_get_one_error_each() {
        let cases = [
            ("property P \"p\"\n  never(Db)\n", "UnknownPredicate@2"),
            ("property P \"p\"\n  single_active(Plain)\n", "WrongKind@2"),
            ("property P \"p\"\n  single_active(Db1)\n", "WrongKind@2"),
            (
                "property P \"p\"\n  single_active(Nope)\n",
                "UnknownReference@2",
            ),
            ("property P \"p\"\n  single_active(Db, Db)\n", "BadArity@2"),
            (
                "property P \"p\"\n  single_active(Db).without(repair)\n",
                "UnknownMethod@2",
            ),
            (
                "property P \"p\"\n  recovers(S).faults(1).faults(2)\n",
                "InvalidClause@2",
            ),
            (
                "property P \"p\"\n  recovers(S).faults(one)\n",
                "WrongKind@2",
            ),
            (
                "property P \"p\"\n  recovers(S).over(region)\n",
                "UnknownReference@2",
            ),
            (
                "property P \"p\"\n  recovers(S).without(repair)\n",
                "UnknownMethod@2",
            ),
            (
                "property P \"p\"\n  always(up(S) and up(Nope))\n",
                "UnknownReference@2",
            ),
            (
                "property P \"p\"\n  always(up(Scn))\nscenario Scn \"x\"\n",
                "WrongKind@2",
            ),
            (
                "property S \"p\"\n  recovers(S)\n",
                "DuplicateDeclaration@1",
            ),
            ("single_active(Db)\n", "UnknownPredicate@1"),
        ];
        for (extra, want) in cases {
            let (_, errs) = errors(extra);
            assert_eq!(errs, [want], "{extra}");
        }
    }

    #[test]
    fn a_failover_role_needs_one_member() {
        let (_, errs) = errors("role Two \"two\" needs 2 mode failover switchover 1m\ncomponent T1 \"t\" type vm  fulfils Two primary\ncomponent T2 \"t\" type vm  fulfils Two\n");
        assert_eq!(errs, ["FailoverNeedsOne@1"]);
    }

    #[test]
    fn fencing_is_a_failover_clause_with_two_values() {
        let (_, errs) =
            errors("role P2 \"p\" needs 1 fencing on\ncomponent P2c \"p\" type vm  fulfils P2\n");
        assert_eq!(errs, ["InvalidClause@1"]);
        let (_, errs) = errors("role F \"f\" needs 1 mode failover switchover 1m fencing maybe\ncomponent Fc \"f\" type vm  fulfils F primary\n");
        assert_eq!(errs, ["InvalidClause@1"]);
    }

    #[test]
    fn the_old_role_clause_name_is_an_unknown_clause() {
        let (_, errs) =
            errors("role Old \"o\" needs 1 mode failover rto 1m\ncomponent Oc \"o\" type vm  fulfils Old primary\n");
        assert!(
            errs.iter().any(|e| e.starts_with("UnknownClause@")),
            "{errs:?}"
        );
    }

    #[test]
    fn a_quoted_duration_is_one_error_that_shows_the_unquoted_form() {
        let (model, diags) = load(vec![(
            "t.infra".into(),
            "component A \"a\" type vm mtbf \"720h\"\n".into(),
        )]);
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity() == crate::diag::Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{diags:?}");
        assert_eq!(errors[0].code, Code::InvalidClause);
        assert!(
            errors[0].message.contains("mtbf 720h"),
            "{}",
            errors[0].message
        );
        assert_eq!(model.sources.location(errors[0].span).col, 30);
    }

    #[test]
    fn durations_are_written_with_the_unit_attached() {
        let (_, errs) = errors("domain D \"d\" mtbf 1.5h mttr 30s\n");
        assert!(errs.is_empty(), "{errs:?}");
        for bad in ["mtbf 45min", "mtbf 45", "mtbf 45 m", "mtbf 1h30m"] {
            let (_, errs) = errors(&format!("domain D \"d\" {bad}\n"));
            assert!(!errs.is_empty(), "{bad}");
        }
    }

    #[test]
    fn relation_clauses_fill_the_model_in_declaration_order() {
        let (model, errs) = errors(
            r#"domain Reg "r" level region
component Far "f" type vm  in Reg, Az2  fulfils Plain, Db  requires Net soft
component Nw "n" type vm  in Az1  fulfils Net, Needy
component Dm "d" type db  in Az1  fulfils Data
component Nas "n" type s3 backup_interval 1h  in Az1  backs_up Data
role Net "n"
role Data "d" replication none
role Needy "n"  requires Db, Plain soft
service Web "w"  requires Needy
scenario Gone "g"  fails Az1  destroys Far, Db1
"#,
        );
        assert!(errs.is_empty(), "{errs:?}");
        let id = |name: &str| model.lookup(name).unwrap();
        let (Node::Component(far), Node::Component(nas)) = (id("Far"), id("Nas")) else {
            panic!()
        };
        let (Node::Role(db), Node::Role(plain), Node::Role(data), Node::Role(net)) =
            (id("Db"), id("Plain"), id("Data"), id("Net"))
        else {
            panic!()
        };
        assert_eq!(model.component(far).placed.len(), 2);
        // `Db1` is the primary, and `Far` joins `Db` after it and `Db2`.
        let members = |r: RoleId| {
            model
                .role(r)
                .members
                .iter()
                .map(|&c| model.component(c).name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(members(db), ["Db1", "Db2", "Far"]);
        assert_eq!(members(plain), ["Db1", "Far"]);
        assert_eq!(model.role(db).primaries, [ComponentId(0)]);
        assert_eq!(model.role(data).backups, [nas]);
        let dep = &model.component(far).requires[0];
        assert!(dep.soft && dep.target == net);
        let Node::Role(needy) = id("Needy") else {
            panic!()
        };
        let softs: Vec<_> = model.role(needy).requires.iter().map(|d| d.soft).collect();
        assert_eq!(softs, [false, true]);
        let Node::Scenario(gone) = id("Gone") else {
            panic!()
        };
        let scenario = model.scenario(gone);
        assert_eq!(scenario.fails.len(), 3);
        assert_eq!(scenario.destroys.len(), 2);
    }

    #[test]
    fn a_bad_relation_clause_gets_one_error_each() {
        let cases = [
            (
                "a name that is not declared",
                "component X \"x\" type vm  fulfils Nope\n",
                "UnknownReference@1",
            ),
            (
                "a name of the wrong kind",
                "component X \"x\" type vm  in Db\n",
                "WrongKind@1",
            ),
            (
                "a role where a domain or component belongs",
                "scenario Sc \"s\"  fails Plain\n",
                "WrongKind@1",
            ),
            (
                "a name twice in one list",
                "component X \"x\" type vm  in Az1, Az1\n",
                "InvalidClause@1",
            ),
            (
                "an unknown name and a good one",
                "component X \"x\" type vm  in Nope, Az1\n",
                "UnknownReference@1",
            ),
            (
                "a clause twice",
                "component X \"x\" type vm  in Az1  in Az2\n",
                "InvalidClause@1",
            ),
            (
                "a clause the kind does not take",
                "role X \"x\"  in Az1\n",
                "UnknownClause@1",
            ),
            (
                "a domain with a role clause",
                "domain X \"x\"  fulfils Db\n",
                "UnknownClause@1",
            ),
            (
                "a list on a value clause",
                "component X \"x\" type vm sla 99, 98\n",
                "Syntax@1",
            ),
            (
                "a list on a value clause, a word",
                "domain X \"x\" level zone, region\n",
                "Syntax@1",
            ),
            (
                "a clause with no names",
                "component X \"x\" type vm  in\n",
                "Syntax@1",
            ),
            (
                "a trailing comma",
                "component X \"x\" type vm  in Az1,\n",
                "Syntax@1",
            ),
            (
                "backs_up without a backup_interval",
                "component X \"x\" type vm  backs_up Db\n",
                "BackupIntervalMissing@1",
            ),
        ];
        for (what, extra, want) in cases {
            let (_, mut errs) = errors(extra);
            // A role declared here has no members, and `Db` has no replication to back up: errors
            // that are not the one a case is about.
            errs.retain(|e| {
                !e.starts_with("RoleUnderfilled")
                    && (!e.starts_with("InvalidClause") || want.starts_with("InvalidClause"))
            });
            assert_eq!(errs, [want], "{what}");
        }
    }

    #[test]
    fn a_removed_predicate_is_one_error_that_names_its_clause() {
        let cases = [
            ("within(Az1, Az2)", "`in <Domain>` on the domain"),
            ("placed(Db1, Az1)", "`in <Domain>` on the component"),
            ("fulfils(Db1, Plain)", "`fulfils <Role>`"),
            ("fulfils(Db1, Plain).primary()", "`fulfils <Role> primary`"),
            ("requires(S, Plain)", "`requires <Role>`"),
            ("requires(S, Plain).soft()", "`requires <Role> soft`"),
            (
                "fails(Nope, Az1)",
                "`fails <Domain or Component>` on the scenario",
            ),
            (
                "destroys(Nope, Az1)",
                "`destroys <Domain or Component>` on the scenario",
            ),
            ("backs_up(Db1, Db)", "`backs_up <Role>` on the component"),
            ("corrupts(Nope, Db)", "`corrupts <Role>` on the scenario"),
        ];
        for (call, replacement) in cases {
            let (model, diags) = load(vec![("t.infra".into(), format!("{BASE}{call}\n"))]);
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity() == crate::diag::Severity::Error)
                .collect();
            assert_eq!(errors.len(), 1, "{call}: {diags:?}");
            assert_eq!(errors[0].code, Code::UnknownPredicate, "{call}");
            assert!(
                errors[0].message.contains(replacement),
                "{call}: {}",
                errors[0].message
            );
            assert_eq!(model.sources.location(errors[0].span).col, 1);
        }
    }

    #[test]
    fn the_assertions_and_properties_stay_predicates() {
        let (_, errs) = errors("survives(S, Gone)\nscenario Gone \"g\"  fails Az1\ntolerates(S, 1).over(zone)\nproperty P \"p\"\n  recovers(S)\n");
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[test]
    fn partition_is_not_a_level_name() {
        let (_, errs) = errors("domain Net \"n\" level partition\n");
        assert_eq!(errs, ["InvalidClause@1"]);
    }

    #[test]
    fn a_clean_model_has_no_errors() {
        let (model, diags) = load(vec![("t.infra".into(), BASE.into())]);
        assert!(!has_errors(&diags) && !has_errors(&check(&model)));
    }
}
