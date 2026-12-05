use super::{old_name, Resolver, OLD_CHECKS, PARTITION};
use crate::diag::Code;
use crate::ids::*;
use crate::model::*;
use crate::types::Root;
use infracle_syntax::{Arg, Const, Expr, ExprKind, Ident, ValueKind};

const STATE_KINDS: &[Root] = &[
    Root::Domain,
    Root::Component,
    Root::Role,
    Root::Service,
    Root::Network,
    Root::Link,
    Root::Flow,
];

impl Resolver {
    /// A declaration of type `Property`: its `label` and the form in `holds`.
    pub(super) fn property(&mut self, c: &Const) {
        let name = c.id.name.clone();
        let label = c
            .fields
            .iter()
            .find_map(|(n, v)| match (&n.name[..], &v.kind) {
                ("label", ValueKind::Str(s)) => Some(s.clone()),
                _ => None,
            });
        let holds = c.fields.iter().find(|(n, _)| n.name == "holds");
        let Some((_, form)) = holds else {
            self.err(
                Code::MissingField,
                c.id.span,
                format!("`{name}` needs a `holds` form such as `holds: singleActive(Role)`"),
            );
            return;
        };
        let ValueKind::Call(form) = &form.kind else {
            self.err(
                Code::InvalidClause,
                form.span,
                "`holds` takes a form such as `singleActive(Role)`",
            );
            return;
        };
        let call = &form.call;
        let form_name = call.name.name.as_str();
        if let Some(new) = old_name(&OLD_CHECKS, form_name) {
            self.err(
                Code::OldForm,
                call.name.span,
                format!("`{form_name}` is now written `{new}`"),
            );
            return;
        }
        let methods: &[&str] = match form_name {
            "singleActive" | "always" | "recovers" => &["faults", "over"],
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!("unknown property form `{form_name}`; expected singleActive, always or recovers"),
                );
                return;
            }
        };
        let mut ok = self.arity(call, 1);
        let (mut faults, mut over) = (None, None);
        let mut seen: Vec<&str> = Vec::new();
        for m in &form.chain {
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
        let parsed = match form_name {
            "singleActive" => self.failover_role(&call.args[0]).map(Form::SingleActive),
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
        if let Some(form_value) = parsed {
            self.model.properties.push(Property {
                name,
                label: label.unwrap_or_else(|| c.id.name.clone()),
                span: c.id.span,
                form_span: form.span,
                form: form_value,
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
        let (level, span) = self.level_arg(arg)?;
        if level == PARTITION {
            return Some(Over::Partition);
        }
        if !self.has_level(&level) {
            self.err(
                Code::UnknownReference,
                span,
                format!("no domain declares level `{level}`"),
            );
            return None;
        }
        Some(Over::Level(level))
    }

    fn failover_role(&mut self, arg: &Arg) -> Option<RoleId> {
        let Some(Node::Role(r)) = self.node(arg, &[Root::Role]) else {
            return None;
        };
        if !self.model.role(r).failover {
            self.err(
                Code::WrongKind,
                arg.span(),
                format!(
                    "role `{}` has no mode \"failover\", so no member can be the active one",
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
}
