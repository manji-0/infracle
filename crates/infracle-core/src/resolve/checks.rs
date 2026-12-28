use super::{old_name, Resolver, OLD_CHECKS};
use crate::diag::Code;
use crate::model::*;
use crate::network::INTERNET;
use crate::types::Root;
use infracle_syntax::{Arg, Call, Predicate, Span};

/// The chain method of `survives` and `tolerates` that asks for the level `up`.
const FULLY_UP: &str = "fullyUp";

/// The chain method of `resistsCompromise` that reads the permissions of what is taken over.
const WITH_PERMISSIONS: &str = "withPermissions";

/// The chain method of `cannot` that gives the attacker components to take over.
pub(super) const WITH_FOOTHOLDS: &str = "withFootholds";

/// The forms of a property.
const FORMS: [&str; 3] = ["singleActive", "always", "recovers"];

/// A whole number.
pub(super) fn whole(arg: &Arg) -> Option<u32> {
    match arg {
        Arg::Num { text, .. } if !text.contains('.') => text.parse().ok(),
        _ => None,
    }
}

impl Resolver {
    pub(super) fn predicate(&mut self, p: &Predicate) {
        let call = &p.call;
        let name = call.name.name.as_str();
        if let Some(new) = old_name(&OLD_CHECKS, name) {
            self.err(
                Code::OldForm,
                call.name.span,
                format!("`{name}` is now written `{new}`"),
            );
            return;
        }
        // `both(...)` stands for the action and the target of a `cannot`.
        let calls = matches!(call.args.get(1), Some(Arg::Call(_)));
        let (arity, methods): (usize, &[(&str, Option<usize>)]) = match name {
            "meetsRto" | "meetsRpo" => (2, &[]),
            "survives" => (2, &[(FULLY_UP, Some(0))]),
            "tolerates" => (2, &[("over", Some(1)), (FULLY_UP, Some(0))]),
            "resistsCompromise" => (2, &[("from", Some(1)), (WITH_PERMISSIONS, Some(0))]),
            "cannot" => (
                if calls { 2 } else { 3 },
                &[
                    ("from", Some(1)),
                    ("except", None),
                    ("besides", None),
                    (WITH_FOOTHOLDS, Some(1)),
                ],
            ),
            // One with a deed for its arguments is told so by the check itself.
            "can" if calls && call.args.len() < 3 => {
                self.err(
                    Code::InvalidClause,
                    call.args[1].span(),
                    "`can` asks about one deed; write one check for each, as in `can(BreakGlass, \"delete\", Orders)`",
                );
                return;
            }
            "can" => (3, &[("from", Some(1)), ("during", Some(1))]),
            _ if FORMS.contains(&name) => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "`{name}` is a property form; write it as `holds: {name}(...)` of a `Property`"
                    ),
                );
                return;
            }
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "unknown check `{name}`; expected survives, meetsRto, meetsRpo, tolerates, resistsCompromise, cannot or can"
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
                    format!(
                        "`{name}` has no method `.{}`{}",
                        m.name.name,
                        match name {
                            "can" => super::can::why_not(&m.name.name),
                            "cannot" if m.name.name == WITH_PERMISSIONS => {
                                ". It reads the permissions already; `.withFootholds(n)` lets the attacker take over `n` components as well"
                            }
                            "resistsCompromise" if m.name.name == WITH_FOOTHOLDS => {
                                ". Its second argument is the number of components; `.withPermissions()` adds what their permissions let the attacker do"
                            }
                            _ => "",
                        }
                    ),
                ),
                // A list, which the check reads itself.
                Some(&(_, None)) => {}
                Some(&(_, Some(n))) => {
                    self.arity(m, n);
                }
            }
        }
        let fully_up = match name {
            "survives" | "tolerates" => {
                let Some(fully_up) = self.fully_up(p) else {
                    return;
                };
                fully_up
            }
            _ => false,
        };
        match name {
            "meetsRpo" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &[Root::Service]),
                    self.node(&call.args[1], &[Root::Scenario]),
                ) {
                    if self.model.service(service).rpo_hours.is_none() {
                        self.err(
                            Code::InvalidClause,
                            p.span,
                            format!(
                                "`meetsRpo` needs service `{}` to have an `rpo` field",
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
            "meetsRto" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &[Root::Service]),
                    self.node(&call.args[1], &[Root::Scenario]),
                ) {
                    if self.model.service(service).rto_hours.is_none() {
                        self.err(
                            Code::InvalidClause,
                            p.span,
                            format!(
                                "`meetsRto` needs service `{}` to have an `rto` field",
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
            "resistsCompromise" => self.resists_compromise(p),
            "cannot" => self.cannot(p),
            "can" => self.can(p),
            "survives" => {
                if let (Some(subject), Some(Node::Scenario(scenario))) = (
                    self.subject(&call.args[0]),
                    self.node(&call.args[1], &[Root::Scenario]),
                ) {
                    self.model.assertions.push(Assertion::Survives {
                        subject,
                        scenario,
                        fully_up,
                        span: p.span,
                    });
                }
            }
            _ => {
                let subject = self.subject(&call.args[0]);
                let n = whole(&call.args[1]);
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
                    .and_then(|c| self.level_arg(&c.args[0]));
                if let (Some(subject), Some(n)) = (subject, n) {
                    if let Some((level, span)) = &over {
                        if !self.has_level(level) {
                            self.err(
                                Code::UnknownReference,
                                *span,
                                format!("no domain declares level `{level}`"),
                            );
                        }
                    }
                    self.model.assertions.push(Assertion::Tolerates {
                        subject,
                        n,
                        over: over.map(|(level, _)| level),
                        fully_up,
                        span: p.span,
                    });
                }
            }
        }
    }

    /// Whether the check carries `.fullyUp()`; `None` when it is given twice, as `.from` may
    /// not be.
    fn fully_up(&mut self, p: &Predicate) -> Option<bool> {
        let mut given = p.chain.iter().filter(|c| c.name.name == FULLY_UP);
        let first = given.next().is_some();
        match given.next() {
            Some(second) => {
                self.err(
                    Code::InvalidClause,
                    second.name.span,
                    "`.fullyUp` is given twice",
                );
                None
            }
            None => Some(first),
        }
    }

    /// `resistsCompromise(T, n).from(N)` (docs/compromise.md): `T` a component or a role, `n` a
    /// whole number, `N` a network, `Internet` when `.from` is left out.
    fn resists_compromise(&mut self, p: &Predicate) {
        let call = &p.call;
        let target = match self.node(&call.args[0], &[Root::Component, Root::Role]) {
            Some(Node::Component(c)) => Some(Asset::Component(c)),
            Some(Node::Role(r)) => Some(Asset::Role(r)),
            _ => None,
        };
        let n = whole(&call.args[1]);
        if n.is_none() {
            self.err(
                Code::WrongKind,
                call.args[1].span(),
                "`resistsCompromise` takes a whole number of compromised components",
            );
        }
        let mut permissions = p.chain.iter().filter(|c| c.name.name == WITH_PERMISSIONS);
        let with = permissions.next();
        if let Some(second) = permissions.next() {
            self.err(
                Code::InvalidClause,
                second.name.span,
                format!("`.{WITH_PERMISSIONS}` is given twice"),
            );
            return;
        }
        let froms: Vec<&Call> = p.chain.iter().filter(|c| c.name.name == "from").collect();
        if let Some(second) = froms.get(1) {
            self.err(
                Code::InvalidClause,
                second.name.span,
                "`.from` is given twice",
            );
            return;
        }
        let origin = match froms.first() {
            Some(from) if from.args.len() == 1 => {
                match self.node(&from.args[0], &[Root::Network]) {
                    Some(Node::Network(net)) => Some(net),
                    _ => return,
                }
            }
            Some(_) => return,
            None => match self.model.lookup(INTERNET) {
                Some(Node::Network(net)) => Some(net),
                _ => {
                    self.err(
                        Code::NoAttackerOrigin,
                        p.span,
                        format!(
                            "`resistsCompromise` without `.from` puts the attacker on the network `{INTERNET}`, and no network is named so; declare it or write `.from(Network)`"
                        ),
                    );
                    None
                }
            },
        };
        if let (Some(target), Some(n), Some(origin)) = (target, n, origin) {
            self.model.compromise.push(CompromiseCheck {
                target,
                n,
                origin,
                permissions: with.is_some(),
                span: p.span,
            });
        }
    }

    /// Whether some domain has this level, which its type decides.
    pub(super) fn has_level(&self, level: &str) -> bool {
        self.model
            .domains
            .iter()
            .any(|d| d.level.as_deref() == Some(level))
    }

    /// The level a `.over("...")` names, with where it is written. A bare word is the earlier
    /// form.
    pub(super) fn level_arg(&mut self, arg: &Arg) -> Option<(String, Span)> {
        match arg {
            Arg::Str { text, span } => Some((text.clone(), *span)),
            Arg::Ident(i) => {
                self.err(
                    Code::OldForm,
                    i.span,
                    format!("a level is a string; write `.over(\"{}\")`", i.name),
                );
                None
            }
            other => {
                self.err(
                    Code::WrongKind,
                    other.span(),
                    "`.over` takes a level name in quotes, such as `.over(\"zone\")`",
                );
                None
            }
        }
    }

    /// The first argument of `survives` and `tolerates`: a service or a flow.
    fn subject(&mut self, arg: &Arg) -> Option<Subject> {
        match self.node(arg, &[Root::Service, Root::Flow])? {
            Node::Service(s) => Some(Subject::Service(s)),
            Node::Flow(f) => Some(Subject::Flow(f)),
            _ => None,
        }
    }
}
