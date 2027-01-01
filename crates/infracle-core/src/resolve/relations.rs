use super::permissions::UNCERTAIN;
use super::Resolver;
use crate::diag::Code;
use crate::ids::*;
use crate::model::*;
use crate::num::{parse_decimal, parse_hours, Ratio};
use crate::types::{Constraint, Root, Shape};
use infracle_syntax::{Arg, Const, Ident, Predicate, Span, Value, ValueKind};
use num_traits::Zero;
use std::collections::HashSet;

/// `in: oneOf(A, B)`.
const ONE_OF: &str = "oneOf";

/// One name in a relation field, with the word that wraps it (`primary(Db)`, `soft(Net)`).
struct RelItem {
    name: Ident,
    word: Option<Ident>,
    /// `uncertain(X)`, `uncertain(caller(K))`: whether it holds is not known.
    uncertain: bool,
    /// The grace of `soft(X, 1h)`, in hours (docs/delayed.md).
    grace: Option<Ratio>,
    /// The time of `after(X, 4m)`, in hours (docs/ordered-failures.md).
    at: Option<Ratio>,
    /// The weight of `share(R, 2)` (docs/shares.md, P40).
    weight: Option<Ratio>,
    span: Span,
}

impl Resolver {
    /// A model's interface that nothing builds on is warned about, and its values are checked
    /// here, since no declaration will.
    /// `keepsSource` or `passthrough` on a component with no `forwardsTo` (docs/compromise.md,
    /// S2a, S2b): it says what a relay passes on, and the component relays nothing. And
    /// `passthrough: true` with `keepsSource: true`: the relay either is a source itself or is
    /// not.
    pub(super) fn check_keeps_source(&mut self) {
        for (c, field, span) in std::mem::take(&mut self.keeps_source) {
            let comp = self.model.component(c);
            if comp.forwards_to.is_empty() {
                let message = format!(
                    "component `{}` has `{field}` and no `forwardsTo`; only a relay keeps the source of what it passes on",
                    comp.name
                );
                self.err(Code::InvalidClause, span, message);
            } else if field == "passthrough" && comp.passthrough && comp.keeps_source {
                let message = format!(
                    "component `{}` has both `keepsSource: true` and `passthrough: true`; a passthrough relay is never a source itself",
                    comp.name
                );
                self.err(Code::InvalidClause, span, message);
            }
        }
    }

    /// The clauses of a channel go together (docs/compromise.md, S3): `senders` and `sendersAll`
    /// need `deliversTo`, `sendersAll: true` leaves nothing for `senders` to say, and a channel
    /// is entered by permission, so a firewall or a relay on it would never be read. Read once
    /// the declaration's own relations are.
    fn check_channel(&mut self, id: ComponentId, c: &Const) {
        let span_of = |name: &str| {
            c.fields
                .iter()
                .find(|(f, _)| f.name == name)
                .map(|(f, _)| f.span)
        };
        let comp = self.model.component(id);
        let name = comp.name.clone();
        let is_channel = span_of("deliversTo").is_some();
        let mut found: Vec<(Span, String)> = Vec::new();
        for field in ["senders", "sendersAll", "sendersUnread"] {
            if let (Some(span), false) = (span_of(field), is_channel) {
                found.push((
                    span,
                    format!("component `{name}` has `{field}` and no `deliversTo`; only a channel has senders"),
                ));
            }
        }
        let everyone = is_channel && comp.senders == Senders::All;
        // Beside `sendersUnread` the import writes the senders it knows. That an `override` lets everyone send is then the
        // later word on both.
        let settled = span_of("sendersUnread").is_some()
            && self.is_later(c.id.span, &["sendersAll"], "senders");
        if let (true, true, Some(span)) = (everyone, comp.senders_unread, span_of("sendersUnread"))
        {
            found.push((
                span,
                format!("component `{name}` has `sendersUnread: true` and `sendersAll: true`; everyone may send, so nobody is left whom the state does not name"),
            ));
        }
        if let (true, Some(span)) = (everyone && !settled, span_of("senders")) {
            found.push((
                span,
                format!("component `{name}` has `senders` and `sendersAll: true`; everyone may send, so `senders` says nothing"),
            ));
        }
        for (field, written) in [
            ("forwardsTo", !comp.forwards_to.is_empty()),
            ("guardedBy", !comp.guarded_by.is_empty()),
        ] {
            if let (true, true, Some(span)) = (is_channel, written, span_of(field)) {
                found.push((
                    span,
                    format!("component `{name}` has `deliversTo` and `{field}`; a channel is entered by permission, not by connection, so `{field}` is never read"),
                ));
            }
        }
        for (span, message) in found {
            self.err(Code::InvalidClause, span, message);
        }
    }

    /// Reads the relation fields of one declaration into the model, in the order they are
    /// written. Only the declaration that owns its name does, and declarations go in the order
    /// of the files, so a role's members are in the order of the components that name it.
    pub(super) fn relations(&mut self, c: &Const) {
        if self.first_decl.get(&c.id.name) != Some(&c.id.span) {
            return;
        }
        let Some(subject) = self.model.lookup(&c.id.name) else {
            return;
        };
        let Some(key) = self.model.types.get(&c.id.name).cloned() else {
            return;
        };
        let entry = self.registry.types[&key].clone();
        let mut seen = HashSet::new();
        for (id, value) in &c.fields {
            let Some(spec) = entry.root.field(&id.name) else {
                continue;
            };
            if spec.shape == Shape::Routes {
                if seen.insert(id.name.as_str()) {
                    self.routes(subject, value);
                }
                continue;
            }
            if spec.shape == Shape::Statements {
                if seen.insert(id.name.as_str()) {
                    self.statements(subject, id, value);
                }
                continue;
            }
            if spec.shape == Shape::Bounds {
                if seen.insert(id.name.as_str()) {
                    self.bounds(subject, value);
                }
                continue;
            }
            let Shape::Relation { to, words } = spec.shape else {
                continue;
            };
            if !seen.insert(id.name.as_str()) {
                continue;
            }
            let items = self.items(id, value, words);
            let constraint = entry.constraint(&id.name).cloned();
            self.relation(subject, id, &items, to, constraint.as_ref(), &entry.name);
        }
        if let Node::Component(id) = subject {
            self.check_channel(id, c);
        }
        // A constraint that names a type (`in: Zone`) also asks for the field: without it the
        // type's placement would be skipped by leaving the field out.
        for constraint in &entry.constraints {
            if let (Some(want), false) =
                (&constraint.named, seen.contains(constraint.name.as_str()))
            {
                let want = self
                    .registry
                    .types
                    .get(want)
                    .map_or(want.as_str(), |t| &t.name);
                self.err(
                    Code::ConstraintViolation,
                    c.id.span,
                    format!(
                        "`{}` is of type `{}`, which constrains `{}` to `{want}`, but `{}` writes no `{}`",
                        c.id.name, entry.name, constraint.name, c.id.name, constraint.name
                    ),
                );
            }
        }
        for spec in entry.root.fields() {
            if spec.required && spec.shape.is_read_with_relations() && !seen.contains(spec.name) {
                self.network_broken = true;
                self.err(Code::MissingField, c.id.span, spec.missing(&c.id.name));
            }
        }
    }

    /// The route table of a network: `{ OnPrem: [Dx1, Dx2], default: NatA }`. A key is a
    /// network or `default`, and each is given once; a hop is a component or a link.
    fn routes(&mut self, subject: Node, value: &Value) {
        let Node::Network(n) = subject else { return };
        let ValueKind::Object(entries) = &value.kind else {
            self.network_broken = true;
            self.err(
                Code::InvalidClause,
                value.span,
                "`routes` takes a route table such as `{ default: NatA, OnPrem: [Dx1, Dx2] }`",
            );
            return;
        };
        let mut routes: Vec<Route> = Vec::new();
        for (key, hops) in entries {
            let route_key = if key.name == "default" {
                Some(RouteKey::Default)
            } else {
                match self.node(&Arg::Ident(key.clone()), &[Root::Network]) {
                    Some(Node::Network(k)) => Some(RouteKey::Network(k)),
                    _ => None,
                }
            };
            let Some(route_key) = route_key else {
                self.network_broken = true;
                continue;
            };
            if routes.iter().any(|r| r.key == route_key) {
                self.network_broken = true;
                self.err(
                    Code::InvalidClause,
                    key.span,
                    format!(
                        "`{}` has a route for `{}` twice",
                        self.model.node_name(subject),
                        key.name
                    ),
                );
                continue;
            }
            if let Some(drop) = self.drop_value(hops) {
                if drop {
                    routes.push(Route {
                        key: route_key,
                        span: key.span,
                        hops: Vec::new(),
                        drop: true,
                    });
                } else {
                    self.network_broken = true;
                }
                continue;
            }
            let hops = self.hops(hops);
            if hops.is_empty() {
                self.network_broken = true;
                continue;
            }
            routes.push(Route {
                key: route_key,
                span: key.span,
                hops,
                drop: false,
            });
        }
        self.model.networks[n.index()].routes = routes;
    }

    /// Whether a route's value is `drop`: `Some(true)` for `drop` alone, `Some(false)` (an error
    /// reported) for `drop` listed with hops, `None` when it does not name `drop`.
    fn drop_value(&mut self, value: &Value) -> Option<bool> {
        let is_drop = |v: &Value| matches!(&v.kind, ValueKind::Name(n) if n == DROP);
        match &value.kind {
            ValueKind::Name(_) if is_drop(value) => Some(true),
            ValueKind::List(vs) if vs.iter().any(is_drop) => {
                if vs.len() == 1 {
                    return Some(true);
                }
                self.err(
                    Code::InvalidClause,
                    value.span,
                    "`drop` drops the packet, so a route that drops lists no hop besides",
                );
                Some(false)
            }
            _ => None,
        }
    }

    /// The hops of one route entry: a name, or a list of names, each a component or a link.
    fn hops(&mut self, value: &Value) -> Vec<RouteHop> {
        let list: Vec<&Value> = match &value.kind {
            ValueKind::List(vs) => vs.iter().collect(),
            _ => vec![value],
        };
        let mut out: Vec<RouteHop> = Vec::new();
        for v in &list {
            let marked = match &v.kind {
                ValueKind::Call(p) if p.chain.is_empty() && p.call.name.name == UNCERTAIN => {
                    match p.call.args.as_slice() {
                        [Arg::Ident(name)] => Some(name.clone()),
                        _ => None,
                    }
                }
                _ => None,
            };
            let uncertain = marked.is_some();
            let ident = match (&v.kind, marked) {
                (_, Some(name)) => name,
                (ValueKind::Name(name), None) => Ident {
                    name: name.clone(),
                    span: v.span,
                },
                _ => {
                    self.network_broken = true;
                    self.err(
                        Code::InvalidClause,
                        v.span,
                        "a route takes a component, a role or a link, each `X` or `uncertain(X)`, or a list of them, as in `OnPrem: [Dx1, Dx2]`",
                    );
                    continue;
                }
            };
            let name = ident.name.clone();
            let hop = match self.node(
                &Arg::Ident(ident),
                &[Root::Component, Root::Link, Root::Role],
            ) {
                Some(Node::Component(c)) => Hop::Component(c),
                Some(Node::Link(l)) => Hop::Link(l),
                Some(Node::Role(r)) => Hop::Role(r),
                _ => {
                    self.network_broken = true;
                    continue;
                }
            };
            if out.iter().any(|h| h.hop == hop) {
                self.network_broken = true;
                self.err(
                    Code::InvalidClause,
                    v.span,
                    format!("`{name}` is listed twice in one route"),
                );
                continue;
            }
            out.push(RouteHop {
                hop,
                uncertain,
                span: v.span,
            });
        }
        if list.is_empty() {
            self.network_broken = true;
            self.err(
                Code::InvalidClause,
                value.span,
                "a route needs at least one hop",
            );
        }
        out
    }

    /// The names in the value of a relation field: one name, or a list of them, each possibly
    /// wrapped in one of the words the field takes.
    fn items(&mut self, field: &Ident, value: &Value, words: &[&str]) -> Vec<RelItem> {
        let mut out = Vec::new();
        let list: Vec<&Value> = match &value.kind {
            ValueKind::List(vs) => vs.iter().collect(),
            _ => vec![value],
        };
        let alone = list.len() == 1;
        for v in list {
            match &v.kind {
                ValueKind::Name(n) => out.push(RelItem {
                    name: Ident {
                        name: n.clone(),
                        span: v.span,
                    },
                    word: None,
                    uncertain: false,
                    grace: None,
                    at: None,
                    weight: None,
                    span: v.span,
                }),
                ValueKind::Call(p)
                    if p.chain.is_empty()
                        && p.call.name.name == UNCERTAIN
                        && words.contains(&UNCERTAIN) =>
                {
                    out.extend(self.uncertain_item(field, p, words));
                }
                ValueKind::Call(p)
                    if p.chain.is_empty()
                        && p.call.name.name == ONE_OF
                        && words.contains(&ONE_OF) =>
                {
                    out.extend(self.one_of_items(field, p, alone));
                }
                ValueKind::Call(p)
                    if p.chain.is_empty()
                        && matches!(p.call.args.first(), Some(Arg::Ident(_)))
                        && words.contains(&p.call.name.name.as_str()) =>
                {
                    let Some(Arg::Ident(target)) = p.call.args.first() else {
                        unreachable!()
                    };
                    let w = p.call.name.name.as_str();
                    let duration = match &p.call.args[1..] {
                        [Arg::Dur { text, .. }] => Some(parse_hours(text)),
                        _ => None,
                    };
                    let number = match &p.call.args[1..] {
                        [Arg::Num { text, .. }] => parse_decimal(text),
                        _ => None,
                    };
                    let (grace, at, weight) = match (w, p.call.args.len(), duration, number) {
                        ("after", 2, Some(Some(t)), _) => (None, Some(t), None),
                        ("soft", 2, Some(Some(g)), _) if !g.is_zero() => (Some(g), None, None),
                        ("share", 2, _, Some(n)) if !n.is_zero() => (None, None, Some(n)),
                        (w, 1, _, _) if w != "after" && w != "share" => (None, None, None),
                        _ => {
                            let message = match w {
                                "soft" => format!("`{w}` takes a name and at most one duration greater than 0, as in `{w}(Name, 1h)`"),
                                "after" => format!("`{w}` takes a name and a duration, as in `{w}(Name, 4m)`"),
                                "share" => format!("`{w}` takes a name and a weight greater than 0, as in `{w}(Name, 2)`"),
                                _ => format!("`{w}` takes one name, as in `{w}(Name)`"),
                            };
                            self.err(Code::InvalidClause, v.span, message);
                            continue;
                        }
                    };
                    out.push(RelItem {
                        name: target.clone(),
                        word: Some(p.call.name.clone()),
                        uncertain: false,
                        grace,
                        at,
                        weight,
                        span: v.span,
                    });
                }
                // Of the fields named so, that of a permission set alone takes no such word.
                ValueKind::Call(p)
                    if field.name == "requires"
                        && words.is_empty()
                        && ["soft", "start"].contains(&p.call.name.name.as_str()) =>
                {
                    let word = &p.call.name.name;
                    self.err(
                        Code::InvalidClause,
                        v.span,
                        format!(
                            "`requires` of a permission set names what has to be up to use the set, so it takes no `{word}(...)`: leave out what may be down"
                        ),
                    );
                }
                _ => {
                    let wrap: String = words
                        .iter()
                        .map(|&w| match w {
                            "share" => " or `share(Name, 2)`".to_string(),
                            ONE_OF => " or `oneOf(A, B)`".to_string(),
                            UNCERTAIN if words.contains(&"caller") => {
                                " or `uncertain(caller(Name))`".to_string()
                            }
                            _ => format!(" or `{w}(Name)`"),
                        })
                        .collect();
                    self.err(
                        Code::InvalidClause,
                        v.span,
                        format!(
                            "`{}` takes a name{wrap}, or a list of them, as in `{0}: [A, B]`",
                            field.name
                        ),
                    );
                }
            }
        }
        out
    }

    /// The names of `oneOf(A, B)`, which says all there is about where the component is: nothing
    /// stands beside it (docs/unknown-placement.md).
    fn one_of_items(&mut self, field: &Ident, p: &Predicate, alone: bool) -> Vec<RelItem> {
        if !alone {
            let message = format!(
                "`oneOf` stands alone in `{}`: it says that the component is in one of these and nowhere else",
                field.name
            );
            self.err(Code::InvalidClause, p.span, message);
            return Vec::new();
        }
        let mut out = Vec::new();
        for arg in &p.call.args {
            let Arg::Ident(name) = arg else {
                out.clear();
                break;
            };
            out.push(RelItem {
                name: name.clone(),
                word: Some(p.call.name.clone()),
                uncertain: false,
                grace: None,
                at: None,
                weight: None,
                span: p.span,
            });
        }
        if out.is_empty() {
            let message = "`oneOf` takes one or more names, as in `oneOf(ZoneA, ZoneB)`";
            self.err(Code::InvalidClause, p.span, message);
        }
        out
    }

    /// Works out the places of each component with `oneOf` once every domain has its parents: a
    /// region stands for each zone in it that the model declares, and for one that it does not.
    pub(super) fn settle_one_of(&mut self) {
        let model = &mut self.model;
        for i in 0..model.components.len() {
            let Some(one_of) = &model.components[i].one_of else {
                continue;
            };
            let mut placed = one_of.written.clone();
            let mut spots = Vec::new();
            for &d in &one_of.written {
                if model.domain(d).level.as_deref() != Some("region") {
                    spots.push(Spot::In(d));
                    continue;
                }
                for z in (0..model.domains.len() as u32).map(DomainId) {
                    let zone = model.domain(z).level.as_deref() == Some("zone");
                    if zone && model.domain_and_above(z).contains(&d) {
                        spots.push(Spot::In(z));
                        placed.push(z);
                    }
                }
                spots.push(Spot::Unnamed(d));
            }
            let mut seen = HashSet::new();
            spots.retain(|s| seen.insert(*s));
            placed.sort();
            placed.dedup();
            let comp = &mut model.components[i];
            comp.placed = placed;
            comp.one_of.as_mut().expect("read above").spots = spots;
        }
    }

    /// `uncertain(X)` in a field that takes the mark, or `uncertain(caller(K))` where what may hold is
    /// the need for the key.
    fn uncertain_item(&mut self, field: &Ident, p: &Predicate, words: &[&str]) -> Option<RelItem> {
        let of_caller = words.contains(&"caller");
        let (name, word) = match p.call.args.as_slice() {
            [Arg::Ident(name)] if !of_caller => (name, None),
            [Arg::Ident(name)] => {
                let message = format!(
                    "`uncertain({0})` says nothing in `{1}`: what may hold is that a reader needs the key itself, written `uncertain(caller({0}))`",
                    name.name, field.name
                );
                self.err(Code::InvalidClause, p.span, message);
                return None;
            }
            [Arg::Call(q)] if of_caller && q.chain.is_empty() && q.call.name.name == "caller" => {
                match q.call.args.as_slice() {
                    [Arg::Ident(name)] => (name, Some(q.call.name.clone())),
                    _ => {
                        let message = "`caller` takes one name, as in `caller(Name)`";
                        self.err(Code::InvalidClause, q.span, message);
                        return None;
                    }
                }
            }
            _ => {
                let form = match of_caller {
                    true => "`uncertain` takes one key, as in `uncertain(caller(Name))`",
                    false => "`uncertain` takes one name, as in `uncertain(Name)`",
                };
                self.err(Code::InvalidClause, p.span, form);
                return None;
            }
        };
        Some(RelItem {
            name: name.clone(),
            word,
            uncertain: true,
            grace: None,
            at: None,
            weight: None,
            span: p.span,
        })
    }

    /// The nodes a relation field names, with their items. A name that is not declared, has
    /// the wrong kind or repeats an earlier item has its own error and is left out. One of the
    /// wrong type has its own error too, but stays: the reference is well formed, and leaving
    /// it out would add a second diagnostic for the same mistake.
    fn targets<'a>(
        &mut self,
        field: &Ident,
        items: &'a [RelItem],
        kinds: &[Root],
        constraint: Option<&Constraint>,
        owner: &str,
    ) -> Vec<(Node, &'a RelItem)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for item in items {
            if !seen.insert(item.name.name.as_str()) {
                self.err(
                    Code::InvalidClause,
                    item.name.span,
                    format!("`{}` is listed twice in `{}`", item.name.name, field.name),
                );
                continue;
            }
            let Some(node) = self.node(&Arg::Ident(item.name.clone()), kinds) else {
                continue;
            };
            if let Some(want) = constraint.and_then(|c| c.named.as_deref()) {
                let have = &self.model.types[&item.name.name];
                let region = match node {
                    Node::Domain(d) => self.model.domain(d).level.as_deref() == Some("region"),
                    _ => false,
                };
                // In `oneOf` a region stands for a zone in it.
                let fits = match &item.word {
                    Some(w) if w.name == ONE_OF && region => want == "Zone",
                    _ => self.registry.is_a(have, want),
                };
                if !fits {
                    let message = format!(
                        "`{}` is a {}, but `{}` of `{owner}` asks for a {}",
                        item.name.name,
                        self.registry.types[have].name,
                        field.name,
                        self.registry.types[want].name
                    );
                    self.err(Code::TypeMismatch, item.name.span, message);
                }
            }
            out.push((node, item));
        }
        out
    }

    fn relation(
        &mut self,
        subject: Node,
        field: &Ident,
        items: &[RelItem],
        kinds: &[Root],
        constraint: Option<&Constraint>,
        owner: &str,
    ) {
        match (subject, field.name.as_str()) {
            (Node::Domain(d), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(parent) = target {
                        self.model.domains[d.index()].parents.push(parent);
                    }
                }
            }
            (Node::Component(c), "in") => {
                let mut written = Vec::new();
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(domain) = target {
                        written.push(domain);
                    }
                }
                let comp = &mut self.model.components[c.index()];
                comp.placed = written.clone();
                // `settle_one_of` finds the places, once each domain has its parents.
                comp.one_of = items.iter().any(|i| i.word.is_some()).then_some(OneOf {
                    written,
                    spots: Vec::new(),
                });
            }
            (Node::Component(c), "fulfils") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    let role = &mut self.model.roles[r.index()];
                    if !role.members.contains(&c) {
                        role.members.push(c);
                    }
                    if let Some(w) = &item.weight {
                        if role.shards {
                            role.shares.insert(Node::Component(c), w.clone());
                        } else {
                            let message = format!(
                                "`share` does not apply to role `{}`: only a member of a role with `mode: \"shards\"` serves a share of the users",
                                role.name
                            );
                            self.err(Code::InvalidClause, item.name.span, message);
                        }
                        continue;
                    }
                    if item.word.is_none() || role.primaries.contains(&c) {
                        continue;
                    }
                    if role.shards {
                        let message = format!(
                            "`primary` does not apply to role `{}`: with `mode: \"shards\"` every member serves its own share",
                            role.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                    } else if role.failover || role.switchover_hours.is_some() {
                        role.primaries.push(c);
                    } else {
                        // Not read: only a role that switches has members that serve.
                        let message = format!(
                            "`primary` has no effect: role `{}` has no `mode: \"failover\"` and no `switchover`",
                            role.name
                        );
                        self.err(Code::NotFailover, item.name.span, message);
                    }
                }
            }
            (Node::Role(sub), "fulfils") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    let role = &mut self.model.roles[r.index()];
                    if !role.shards {
                        let message = format!(
                            "a role can be a member only of a role with `mode: \"shards\"`; role `{}` has none",
                            role.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                        continue;
                    }
                    if let Some(w) = &item.weight {
                        role.shares.insert(Node::Role(sub), w.clone());
                    }
                    if role.shard_roles.contains(&sub) {
                        continue;
                    }
                    // Every user at once needs every member: a hard dependency, which is how
                    // the readers of the worst user see it (docs/cluster-mode.md).
                    role.shard_roles.push(sub);
                    role.requires.push(Dep {
                        target: Target::Role(sub),
                        hold: Hold::Hard,
                        span: item.span,
                        end_of: None,
                    });
                }
            }
            (Node::PermissionSet(p), "requires") => {
                let mut all = Vec::new();
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    match target {
                        Node::Role(r) => all.push(Target::Role(r)),
                        Node::Flow(f) => all.push(Target::Flow(f)),
                        _ => {}
                    }
                }
                self.model.permission_sets[p.index()].requires = Some(all);
            }
            (subject, "requires") => {
                if let (Node::Component(c), []) = (subject, items) {
                    self.model.components[c.index()].requires_nothing = true;
                }
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let target = match target {
                        Node::Role(r) => Target::Role(r),
                        Node::Flow(f) => Target::Flow(f),
                        _ => continue,
                    };
                    let hold = match (&item.word, &item.grace) {
                        (None, _) => Hold::Hard,
                        (Some(w), _) if w.name == "start" => Hold::Start,
                        (Some(_), None) => Hold::Soft,
                        (Some(_), Some(g)) => Hold::SoftFor(g.clone()),
                    };
                    let dep = Dep {
                        target,
                        hold,
                        span: item.span,
                        end_of: None,
                    };
                    match subject {
                        Node::Component(c) => self.model.components[c.index()].requires.push(dep),
                        Node::Role(r) => self.model.roles[r.index()].requires.push(dep),
                        Node::Service(s) => self.model.services[s.index()].requires.push(dep),
                        _ => {}
                    }
                }
            }
            (Node::Component(c), "backsUp") => {
                let mut interval_checked = false;
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    if !std::mem::replace(&mut interval_checked, true)
                        && self.model.component(c).backup_interval_hours.is_none()
                    {
                        self.err(
                            Code::BackupIntervalMissing,
                            field.span,
                            format!(
                                "`backsUp` needs component `{}` to have a `backupInterval` field",
                                self.model.component(c).name
                            ),
                        );
                    }
                    let role = &self.model.roles[r.index()];
                    if role.replication.is_none() {
                        let message = format!(
                            "`backsUp` needs role `{}` to have a `replication` field",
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
            (Node::Network(n), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(domain) = target {
                        self.model.networks[n.index()].placed.push(domain);
                    }
                }
            }
            (Node::Link(l), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(domain) = target {
                        self.model.links[l.index()].placed.push(domain);
                    }
                }
            }
            (Node::Component(c), "attaches") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Network(n) = target {
                        let attaches = &mut self.model.components[c.index()].attaches;
                        attaches.push(n, item.uncertain);
                    }
                }
            }
            (Node::Component(c), "guardedBy") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Firewall(f) = target {
                        self.model.components[c.index()].guarded_by.push(f);
                    }
                }
            }
            (Node::Component(c), "forwardsTo") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Role(r) = target {
                        self.model.components[c.index()].forwards_to.push(r);
                    }
                }
            }
            (Node::Component(c), "deliversTo") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Role(r) = target {
                        self.model.components[c.index()].delivers_to.push(r);
                    }
                }
            }
            (Node::Component(c), "senders") => {
                let named: Vec<Sender> = self
                    .targets(field, items, kinds, constraint, owner)
                    .into_iter()
                    .filter_map(|(target, _)| match target {
                        Node::Component(x) => Some(Sender::Component(x)),
                        Node::Role(r) => Some(Sender::Role(r)),
                        _ => None,
                    })
                    .collect();
                match &mut self.model.components[c.index()].senders {
                    Senders::Named(list) => list.extend(named),
                    senders @ Senders::Unwritten => *senders = Senders::Named(named),
                    // `sendersAll: true` already says everyone; the pair is an `InvalidClause`.
                    Senders::All => {}
                }
            }
            (Node::Component(c), "runsAs") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::PermissionSet(p) = target {
                        let component = &mut self.model.components[c.index()];
                        component.runs_as.push(p);
                        component
                            .uncertain
                            .runs_as
                            .extend(item.uncertain.then_some(p));
                    }
                }
            }
            (Node::Component(c), "unlocks") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::PermissionSet(p) = target {
                        let component = &mut self.model.components[c.index()];
                        component.unlocks.push(p);
                        component
                            .uncertain
                            .unlocks
                            .extend(item.uncertain.then_some(p));
                    }
                }
            }
            (Node::Component(c), "encryptedWith") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Component(key) = target else {
                        continue;
                    };
                    if key == c {
                        let message = format!(
                            "`{}` is encrypted with itself; `encryptedWith` names the key's component",
                            item.name.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                        continue;
                    }
                    self.model.components[c.index()]
                        .encrypted_with
                        .push(KeyUse {
                            key,
                            caller: item.word.is_some() && !item.uncertain,
                            caller_uncertain: item.uncertain,
                            span: item.span,
                        });
                }
            }
            (Node::Component(c), "codeFrom") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Component(source) = target else {
                        continue;
                    };
                    if source == c {
                        let message = format!(
                            "`{}` takes its code from itself; `codeFrom` names the component that holds the code",
                            item.name.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                        continue;
                    }
                    let component = &mut self.model.components[c.index()];
                    component.code_from.push(source);
                    component
                        .uncertain
                        .code_from
                        .extend(item.uncertain.then_some(source));
                }
            }
            (Node::PermissionSet(p), "trusts") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                let set = &mut self.model.permission_sets[p.index()];
                let trusts = set.trusts.insert(Vec::new());
                for (target, item) in targets {
                    match target {
                        Node::PermissionSet(t) => {
                            trusts.push(t);
                            set.uncertain_trusts.extend(item.uncertain.then_some(t));
                        }
                        Node::Account(a) => {
                            set.trust_accounts.push(a);
                            set.uncertain_trust_accounts
                                .extend(item.uncertain.then_some(a));
                        }
                        _ => {}
                    }
                }
            }
            (subject, "account") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() > 1 {
                    self.err(
                        Code::InvalidClause,
                        items[1].span,
                        "`account` takes one account",
                    );
                }
                let Some((Node::Account(a), _)) = targets.first() else {
                    return;
                };
                let a = Some(*a);
                match subject {
                    Node::Component(c) => self.model.components[c.index()].account = a,
                    Node::PermissionSet(s) => self.model.permission_sets[s.index()].account = a,
                    Node::Policy(x) => self.model.policies[x.index()].account = a,
                    _ => {
                        if let Some(guardrail) = self.guardrail_mut(subject) {
                            guardrail.account = a;
                        }
                    }
                }
            }
            (Node::Account(a), "partOf") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() > 1 {
                    self.err(
                        Code::InvalidClause,
                        items[1].span,
                        "`partOf` takes one account",
                    );
                } else if let Some((Node::Account(parent), _)) = targets.first() {
                    self.model.accounts[a.index()].part_of = Some(*parent);
                }
            }
            (Node::PermissionSet(p), "policies") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Policy(x) = target {
                        self.model.permission_sets[p.index()].policies.push(x);
                    }
                }
            }
            (Node::PermissionSet(p), "createdBy") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::PermissionSet(c) = target else {
                        continue;
                    };
                    if c == p {
                        let message = format!(
                            "`{}` cannot be created by itself: `createdBy` names the sets that create it",
                            self.model.permission_set(p).name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                        continue;
                    }
                    self.model.permission_sets[p.index()].created_by.push(c);
                }
            }
            (Node::Guardrail(_) | Node::UnreadGuardrail(_), "over") => {
                let over = self
                    .targets(field, items, kinds, constraint, owner)
                    .into_iter()
                    .filter_map(|(target, _)| match target {
                        Node::Account(a) => Some(a),
                        _ => None,
                    })
                    .collect();
                if let Some(guardrail) = self.guardrail_mut(subject) {
                    guardrail.over = Some(over);
                }
            }
            (Node::Guardrail(_) | Node::UnreadGuardrail(_), "managedFrom") => {
                let from = self
                    .targets(field, items, kinds, constraint, owner)
                    .into_iter()
                    .filter_map(|(target, _)| match target {
                        Node::Account(a) => Some(a),
                        _ => None,
                    })
                    .collect();
                if let Some(guardrail) = self.guardrail_mut(subject) {
                    guardrail.managed_from = from;
                }
            }
            (Node::Guardrail(_) | Node::UnreadGuardrail(_), "unseenIn") => {
                let accounts = self
                    .targets(field, items, kinds, constraint, owner)
                    .into_iter()
                    .filter_map(|(target, _)| match target {
                        Node::Account(a) => Some(a),
                        _ => None,
                    })
                    .collect();
                // An `override` that names a denial makes a guardrail of what stood for unseen ones.
                let span = self.model.node_span(subject);
                if matches!(subject, Node::Guardrail(_)) && !self.model.is_overridden(span, "deny")
                {
                    let message = "`unseenIn` is for what stands for guardrails that no state shows: each `deny` marked `.uncertain()`, no `allow` and no `terraform`";
                    self.err(Code::InvalidClause, field.span, message);
                } else if let Some(guardrail) = self.guardrail_mut(subject) {
                    guardrail.unseen_in = accounts;
                }
            }
            (Node::Firewall(f), "allows") => {
                if self.model.firewall(f).allows_all {
                    let message = format!(
                        "firewall `{}` has `allowsAll: true`, which admits every source; it takes no `allows` besides",
                        self.model.firewall(f).name
                    );
                    self.err(Code::InvalidClause, field.span, message);
                }
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    let source = match target {
                        Node::Component(c) => Source::Component(c),
                        Node::Firewall(g) => Source::Firewall(g),
                        Node::Network(n) => Source::Network(n),
                        _ => continue,
                    };
                    self.model.firewalls[f.index()].allows.push(source);
                }
            }
            (Node::Network(n), "partOf") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() != 1 || targets.len() != 1 {
                    self.network_broken = true;
                }
                if items.len() > 1 {
                    self.err(
                        Code::InvalidClause,
                        items[1].span,
                        "`partOf` takes one network",
                    );
                } else if let Some((Node::Network(parent), _)) = targets.first() {
                    self.model.networks[n.index()].part_of = Some(*parent);
                }
            }
            (Node::Link(l), "between") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                let ends: Vec<NetworkId> = targets
                    .iter()
                    .filter_map(|(t, _)| match t {
                        Node::Network(n) => Some(*n),
                        _ => None,
                    })
                    .collect();
                if items.len() != 2 {
                    self.err(
                        Code::InvalidClause,
                        field.span,
                        "`between` takes the two networks the link joins",
                    );
                }
                match ends[..] {
                    [a, b] if items.len() == 2 => {
                        self.model.links[l.index()].between = Some((a, b));
                    }
                    _ => self.network_broken = true,
                }
            }
            (Node::Link(l), "entersAt") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.is_empty() {
                    self.network_broken = true;
                    self.err(
                        Code::InvalidClause,
                        field.span,
                        "`entersAt` takes a network part of one end, or a list of them",
                    );
                }
                if targets.len() != items.len() {
                    self.network_broken = true;
                }
                for (target, item) in targets {
                    if let Node::Network(t) = target {
                        self.model.links[l.index()].enters_at.push((t, item.span));
                    }
                }
            }
            (Node::Link(l), "partOf") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() != 1 || targets.len() != 1 {
                    self.network_broken = true;
                }
                if items.len() > 1 {
                    self.err(
                        Code::InvalidClause,
                        items[1].span,
                        "`partOf` takes one network",
                    );
                } else if let Some((Node::Network(parent), item)) = targets.first() {
                    self.model.links[l.index()].part_of = Some((*parent, item.span));
                }
            }
            (Node::Flow(f), name @ ("from" | "to")) => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() != 1 {
                    self.err(
                        Code::InvalidClause,
                        field.span,
                        format!("`{name}` takes one component or network"),
                    );
                }
                let end = match targets.first() {
                    Some((Node::Component(c), _)) if items.len() == 1 => {
                        Some(Endpoint::Component(*c))
                    }
                    Some((Node::Network(n), _)) if items.len() == 1 => Some(Endpoint::Network(*n)),
                    _ => None,
                };
                if end.is_none() {
                    self.network_broken = true;
                }
                let flow = &mut self.model.flows[f.index()];
                if name == "from" {
                    flow.from = end;
                } else {
                    flow.to = end;
                }
            }
            (Node::Scenario(s), name @ ("fails" | "destroys")) => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let basic = match target {
                        Node::Domain(d) => Basic::Domain(d),
                        Node::Component(c) => Basic::Component(c),
                        Node::Network(n) if self.model.network(n).has_event() => Basic::Network(n),
                        Node::Network(n) => {
                            // Without a figure a network has no event of its own to fail.
                            let message = format!(
                                "network `{}` has no `sla`, `estimate`, `mtbf` or `mttr`, so it has no event of its own and `{name}` cannot stop it; name the domain it is in",
                                self.model.network(n).name
                            );
                            self.err(Code::VacuousScenario, item.name.span, message);
                            let named = &mut self.model.scenarios[s.index()].eventless;
                            if !named.contains(&Basic::Network(n)) {
                                named.push(Basic::Network(n));
                            }
                            continue;
                        }
                        Node::Link(l) => Basic::Link(l),
                        _ => continue,
                    };
                    let scenario = &mut self.model.scenarios[s.index()];
                    // One event happens at one time, wherever the scenario names it.
                    let at = item.at.clone().unwrap_or_else(Ratio::zero);
                    if scenario.fails.contains(&basic) && scenario.time_of(basic) != at {
                        let message = format!(
                            "`{}` happens once in a scenario: name it at one time, in `destroys` alone if its data is lost",
                            item.name.name
                        );
                        self.err(Code::InvalidClause, item.span, message);
                        continue;
                    }
                    let scenario = &mut self.model.scenarios[s.index()];
                    if !at.is_zero() && !scenario.at.iter().any(|(e, _)| *e == basic) {
                        scenario.at.push((basic, at));
                    }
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
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    let role = self.model.role(r);
                    if role.replication.is_none() {
                        let message = format!(
                            "`corrupts` needs role `{}` to have a `replication` field",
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
}
