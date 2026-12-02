//! Name resolution: syntax trees to a typed [`Model`], with a diagnostic for every name,
//! clause, predicate or reference that does not fit.

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::model::*;
use crate::num::{parse_hours, parse_percent, Ratio};
use infracle_syntax::{self as syntax, Arg, Call, Clause, Decl, Item, Predicate, Span, Value};
use num_traits::{Signed, Zero};
use std::collections::HashMap;

/// Parses and resolves a set of `(path, text)` sources into one model.
pub fn load(sources: Vec<(String, String)>) -> (Model, Vec<Diagnostic>) {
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
    let mut r = Resolver {
        model,
        diags,
        first_decl: HashMap::new(),
    };
    for file in &files {
        for item in &file.items {
            if let Item::Decl(d) = item {
                r.declare(d);
            }
        }
    }
    for file in &files {
        for item in &file.items {
            if let Item::Predicate(p) = item {
                r.predicate(p);
            }
        }
    }
    (r.model, r.diags)
}

struct Resolver {
    model: Model,
    diags: Vec<Diagnostic>,
    first_decl: HashMap<String, Span>,
}

const DOMAIN_CLAUSES: &[&str] = &["level", "estimate", "mtbf", "mttr", "description"];
const COMPONENT_CLAUSES: &[&str] = &[
    "type",
    "scope",
    "sla",
    "estimate",
    "mtbf",
    "mttr",
    "description",
];
const ROLE_CLAUSES: &[&str] = &["sla", "needs", "mode", "rto", "description"];
const SERVICE_CLAUSES: &[&str] = &["slo", "window", "description"];
const SCENARIO_CLAUSES: &[&str] = &["description"];

struct Clauses<'a> {
    map: HashMap<&'a str, &'a Clause>,
}

impl Resolver {
    fn err(&mut self, code: Code, span: Span, message: impl Into<String>) {
        self.diags.push(Diagnostic::new(code, span, message));
    }

    fn declare(&mut self, d: &Decl) {
        let allowed = match d.kind.name.as_str() {
            "domain" => DOMAIN_CLAUSES,
            "component" => COMPONENT_CLAUSES,
            "role" => ROLE_CLAUSES,
            "service" => SERVICE_CLAUSES,
            "scenario" => SCENARIO_CLAUSES,
            other => {
                self.err(
                    Code::UnknownKind,
                    d.kind.span,
                    format!(
                        "unknown declaration kind `{other}`; expected domain, component, role, service or scenario"
                    ),
                );
                return;
            }
        };
        let clauses = self.collect_clauses(d, allowed);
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
        let label = d.label.clone();
        let span = d.id.span;
        let node = match d.kind.name.as_str() {
            "domain" => {
                let level = self.word(&clauses, "level", None);
                let domain = Domain {
                    name: name.clone(),
                    label,
                    span,
                    level,
                    figures: self.figures(&clauses, false),
                    parents: Vec::new(),
                };
                self.model.domains.push(domain);
                Node::Domain(DomainId(self.model.domains.len() as u32 - 1))
            }
            "component" => {
                let scope = self
                    .word(&clauses, "scope", Some(&["global", "external"]))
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
                    ty: self.word(&clauses, "type", None),
                    scope,
                    figures: self.figures(&clauses, true),
                    placed: Vec::new(),
                    requires: Vec::new(),
                };
                self.model.components.push(component);
                Node::Component(ComponentId(self.model.components.len() as u32 - 1))
            }
            "role" => {
                let needs = self.needs(&clauses);
                let failover = self.word(&clauses, "mode", Some(&["failover"])).is_some();
                let role = Role {
                    name: name.clone(),
                    label,
                    span,
                    needs,
                    failover,
                    rto_hours: self.hours(&clauses, "rto", false),
                    sla: self.percent(&clauses, "sla"),
                    members: Vec::new(),
                    primaries: Vec::new(),
                    requires: Vec::new(),
                };
                self.model.roles.push(role);
                Node::Role(RoleId(self.model.roles.len() as u32 - 1))
            }
            "service" => {
                let service = Service {
                    name: name.clone(),
                    label,
                    span,
                    slo: self.percent(&clauses, "slo"),
                    window_hours: self.hours(&clauses, "window", true),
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
                };
                self.model.scenarios.push(scenario);
                Node::Scenario(ScenarioId(self.model.scenarios.len() as u32 - 1))
            }
        };
        self.model.names.insert(name, node);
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

    fn hours(&mut self, c: &Clauses, name: &str, nonzero: bool) -> Option<Ratio> {
        let clause = c.map.get(name)?;
        let parsed = match &clause.value {
            Value::Str(text) => parse_hours(text),
            _ => None,
        }
        .filter(|h| !h.is_negative() && (!nonzero || !h.is_zero()));
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                clause.value_span,
                format!("`{name}` takes a duration string such as \"45m\", \"60s\", \"8760h\" or \"30d\""),
            );
        }
        parsed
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

    fn predicate(&mut self, p: &Predicate) {
        let call = &p.call;
        let name = call.name.name.as_str();
        let (arity, methods): (usize, &[(&str, usize)]) = match name {
            "within" | "placed" | "survives" | "fails" => (2, &[]),
            "fulfils" => (2, &[("primary", 0)]),
            "requires" => (2, &[("soft", 0)]),
            "tolerates" => (2, &[("over", 1)]),
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "unknown predicate `{name}`; expected within, placed, fulfils, requires, fails, survives or tolerates"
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
        let has = |m: &str| p.chain.iter().any(|c| c.name.name == m);
        match name {
            "within" => {
                if let (Some(Node::Domain(a)), Some(Node::Domain(b))) = (
                    self.node(&call.args[0], &["domain"]),
                    self.node(&call.args[1], &["domain"]),
                ) {
                    self.model.domains[a.index()].parents.push(b);
                }
            }
            "placed" => {
                if let (Some(Node::Component(c)), Some(Node::Domain(d))) = (
                    self.node(&call.args[0], &["component"]),
                    self.node(&call.args[1], &["domain"]),
                ) {
                    self.model.components[c.index()].placed.push(d);
                }
            }
            "fulfils" => {
                if let (Some(Node::Component(c)), Some(Node::Role(r))) = (
                    self.node(&call.args[0], &["component"]),
                    self.node(&call.args[1], &["role"]),
                ) {
                    let role = &mut self.model.roles[r.index()];
                    if !role.members.contains(&c) {
                        role.members.push(c);
                    }
                    if has("primary") && !role.primaries.contains(&c) {
                        role.primaries.push(c);
                    }
                }
            }
            "requires" => {
                let from = self.node(&call.args[0], &["component", "role", "service"]);
                let to = self.node(&call.args[1], &["role"]);
                if let (Some(from), Some(Node::Role(target))) = (from, to) {
                    let dep = Dep {
                        target,
                        soft: has("soft"),
                        span: p.span,
                    };
                    match from {
                        Node::Component(c) => self.model.components[c.index()].requires.push(dep),
                        Node::Role(r) => self.model.roles[r.index()].requires.push(dep),
                        Node::Service(s) => self.model.services[s.index()].requires.push(dep),
                        _ => {}
                    }
                }
            }
            "fails" => {
                if let (Some(Node::Scenario(s)), Some(target)) = (
                    self.node(&call.args[0], &["scenario"]),
                    self.node(&call.args[1], &["domain", "component"]),
                ) {
                    let basic = match target {
                        Node::Domain(d) => Basic::Domain(d),
                        Node::Component(c) => Basic::Component(c),
                        _ => return,
                    };
                    self.model.scenarios[s.index()].fails.push(basic);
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
