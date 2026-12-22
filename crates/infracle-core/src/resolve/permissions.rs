//! The permission sets of docs/permissions.md: the statements of `allow` and `deny`, and the
//! check `cannot`.

use super::Resolver;
use crate::diag::Code;
use crate::ids::*;
use crate::model::*;
use crate::types::Root;
use infracle_syntax::{Arg, Call, Ident, Predicate, Value, ValueKind};

/// What a statement is, for the messages that say how to write one.
const STATEMENT: &str = "a statement is `read(X)`, `write(X)`, `delete(X)`, `assume(S)`, `pass(S)`, `grant(S)`, `revoke(S)` or `any(X)`, optionally followed by `.from(N)` or `.notFrom(N)`";

/// What an entry of `admits` is, for the same messages.
const ADMITTANCE: &str = "an entry of `admits` is `read(X)`, `write(X)`, `delete(X)`, `grant(X)` or `any(X)`, where X is a permission set or an account, optionally followed by `.from(N)` or `.notFrom(N)`";

/// Where a statement is written, which says what it may name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// `allow` or `deny`: what the action is done to.
    Document,
    /// `admits` of a component: who may do the action to it (docs/data-policies.md, Decision 6).
    Admits,
}

impl Place {
    fn help(self) -> &'static str {
        match self {
            Place::Document => STATEMENT,
            Place::Admits => ADMITTANCE,
        }
    }
}

impl Resolver {
    /// The statements of a permission set's `allow` or `deny`: one, or a list of them.
    pub(super) fn statements(&mut self, subject: Node, field: &Ident, value: &Value) {
        if !matches!(
            subject,
            Node::PermissionSet(_) | Node::Policy(_) | Node::Guardrail(_) | Node::Component(_)
        ) {
            return;
        }
        let place = match subject {
            Node::Component(_) => Place::Admits,
            _ => Place::Document,
        };
        let items: Vec<&Value> = match &value.kind {
            ValueKind::List(vs) => vs.iter().collect(),
            _ => vec![value],
        };
        let mut out = Vec::new();
        for v in items {
            let ValueKind::Call(pred) = &v.kind else {
                self.err(
                    Code::InvalidClause,
                    v.span,
                    format!("`{}` takes statements; {}", field.name, place.help()),
                );
                continue;
            };
            if let Some(statement) = self.statement(pred, place) {
                out.push(statement);
            }
        }
        let allow = field.name == "allow";
        match subject {
            Node::Component(c) => self.model.components[c.index()].admits = Some(out),
            Node::PermissionSet(p) => {
                let set = &mut self.model.permission_sets[p.index()];
                if allow {
                    set.allow = out
                } else {
                    set.deny = out
                }
            }
            Node::Policy(p) => {
                let policy = &mut self.model.policies[p.index()];
                if allow {
                    policy.allow = out
                } else {
                    policy.deny = out
                }
            }
            Node::Guardrail(g) => {
                let guardrail = &mut self.model.guardrails[g.index()];
                if allow {
                    guardrail.ceiling = Some(out)
                } else {
                    guardrail.deny = out
                }
            }
            _ => {}
        }
    }

    /// The rules on accounts, documents and keys that need every declaration read
    /// (docs/grant-scope.md, Output and diagnostics): a `Policy` is attached to one set, in that
    /// set's account (`PolicyAccount`), and accounts are not `partOf` each other in a cycle.
    pub(super) fn check_layers(&mut self) {
        let mut owner: Vec<Option<PermissionSetId>> = vec![None; self.model.policies.len()];
        for i in 0..self.model.permission_sets.len() {
            let s = PermissionSetId(i as u32);
            for x in self.model.permission_sets[i].policies.clone() {
                let set = self.model.permission_set(s);
                let policy = self.model.policy(x);
                if let Some(first) = owner[x.index()] {
                    if first != s {
                        let message = format!(
                            "`{}` is attached to `{}` and to `{}`; a `Policy` is one attachment, so write one per set",
                            policy.name,
                            self.model.permission_set(first).name,
                            set.name
                        );
                        self.err(Code::InvalidClause, set.span, message);
                    }
                    continue;
                }
                owner[x.index()] = Some(s);
                if let (Some(pa), Some(sa)) = (policy.account, set.account) {
                    if pa != sa {
                        let message = format!(
                            "`{}` lives in `{}`, and the set `{}` it is attached to lives in `{}`; a policy is attached only to sets of its own account",
                            policy.name,
                            self.model.account(pa).name,
                            set.name,
                            self.model.account(sa).name
                        );
                        self.err(Code::PolicyAccount, policy.span, message);
                    }
                }
            }
        }
        // Each data component is reported once, at the key that leads back to it.
        for i in 0..self.model.components.len() {
            let start = ComponentId(i as u32);
            for used in self.model.component(start).encrypted_with.clone() {
                if self.model.keys_of(used.key).contains(&start) {
                    let message = format!(
                        "`{}` is encrypted with `{}`, which is encrypted with `{0}` through a cycle",
                        self.model.component(start).name,
                        self.model.component(used.key).name
                    );
                    self.err(Code::InvalidClause, used.span, message);
                }
            }
        }
        for i in 0..self.model.accounts.len() {
            let start = AccountId(i as u32);
            let mut at = self.model.account(start).part_of;
            let mut hops = 0;
            while let Some(a) = at {
                if a == start {
                    let message = format!(
                        "account `{}` is `partOf` itself through a cycle",
                        self.model.account(start).name
                    );
                    self.err(Code::InvalidClause, self.model.account(start).span, message);
                    break;
                }
                hops += 1;
                if hops > self.model.accounts.len() {
                    break;
                }
                at = self.model.account(a).part_of;
            }
        }
    }

    /// A guardrail's `bounds`: the permission sets it binds, by name, by account or by pattern.
    pub(super) fn bounds(&mut self, subject: Node, value: &Value) {
        let Node::Guardrail(g) = subject else {
            return;
        };
        let items: Vec<&Value> = match &value.kind {
            ValueKind::List(vs) => vs.iter().collect(),
            _ => vec![value],
        };
        let mut out = Vec::new();
        for v in items {
            match &v.kind {
                ValueKind::Str(text) => out.push(Grantee::Pattern(text.clone(), v.span)),
                ValueKind::Name(n) => {
                    let ident = Ident {
                        name: n.clone(),
                        span: v.span,
                    };
                    match self.node(&Arg::Ident(ident), &[Root::PermissionSet, Root::Account]) {
                        Some(Node::PermissionSet(s)) => out.push(Grantee::Set(s)),
                        Some(Node::Account(a)) => out.push(Grantee::Account(a)),
                        _ => {}
                    }
                }
                _ => self.err(
                    Code::InvalidClause,
                    v.span,
                    "`bounds` takes permission sets, accounts and patterns such as `\"Ci*\"`, as in `bounds: [Org, \"Ci*\"]`",
                ),
            }
        }
        self.model.guardrails[g.index()].bounds = out;
    }

    fn statement(&mut self, pred: &Predicate, place: Place) -> Option<Statement> {
        let call = &pred.call;
        let action = Action::parse(&call.name.name)
            .filter(|a| place == Place::Document || a.on_components());
        let Some(action) = action else {
            self.err(
                Code::InvalidClause,
                call.name.span,
                match (place, Action::parse(&call.name.name)) {
                    (Place::Admits, Some(_)) => format!(
                        "`{}` is not done to a component; {ADMITTANCE}",
                        call.name.name
                    ),
                    _ => format!("`{}` is no action; {}", call.name.name, place.help()),
                },
            );
            return None;
        };
        if call.args.is_empty() {
            let message = match place {
                Place::Document => format!(
                    "`{}` names what it is done to, as in `{0}(Name)` or `{0}(\"Prefix*\")`",
                    action.word()
                ),
                Place::Admits => format!(
                    "`{}` names whom it admits, as in `{0}(App)`",
                    action.word()
                ),
            };
            self.err(Code::InvalidClause, call.span, message);
            return None;
        }
        let mut kinds = Vec::new();
        if place == Place::Admits {
            kinds.extend([Root::PermissionSet, Root::Account]);
        } else {
            if action.on_components() {
                kinds.extend([Root::Component, Root::Role]);
            }
            if action.on_sets() {
                kinds.push(Root::PermissionSet);
            }
            if action.on_layers() {
                kinds.extend([Root::Policy, Root::Guardrail]);
            }
            if action.on_accounts() {
                kinds.push(Root::Account);
            }
        }
        let mut ok = true;
        let mut targets = Vec::new();
        for arg in &call.args {
            match arg {
                Arg::Str { text, span } if place == Place::Admits => {
                    self.err(
                        Code::InvalidClause,
                        *span,
                        format!(
                            "`admits` takes no pattern (\"{text}\"): name each permission set, or \
                             the account they are in"
                        ),
                    );
                    ok = false;
                }
                Arg::Str { text, span } => targets.push(Grantee::Pattern(text.clone(), *span)),
                Arg::Ident(_) => match self.node(arg, &kinds) {
                    Some(Node::Component(c)) => targets.push(Grantee::Component(c)),
                    Some(Node::Role(r)) => targets.push(Grantee::Role(r)),
                    Some(Node::PermissionSet(s)) => targets.push(Grantee::Set(s)),
                    Some(Node::Account(a)) => targets.push(Grantee::Account(a)),
                    Some(Node::Policy(x)) => targets.push(Grantee::Policy(x)),
                    Some(Node::Guardrail(x)) => targets.push(Grantee::Guardrail(x)),
                    _ => ok = false,
                },
                _ if place == Place::Admits => {
                    let message = format!("`{}` takes names; {ADMITTANCE}", action.word());
                    self.err(Code::InvalidClause, arg.span(), message);
                    ok = false;
                }
                _ => {
                    self.err(
                        Code::InvalidClause,
                        arg.span(),
                        format!(
                            "`{}` takes names and patterns such as `\"Prefix*\"`",
                            action.word()
                        ),
                    );
                    ok = false;
                }
            }
        }
        let mut conditions = Vec::new();
        for method in &pred.chain {
            match self.condition(method) {
                Some(c) => conditions.push(c),
                None => ok = false,
            }
        }
        ok.then_some(Statement {
            action,
            targets,
            conditions,
            span: pred.span,
        })
    }

    /// `.from(N, ...)` or `.notFrom(N, ...)`.
    fn condition(&mut self, method: &Call) -> Option<Condition> {
        let word = method.name.name.as_str();
        if word != "from" && word != "notFrom" {
            self.err(
                Code::InvalidClause,
                method.name.span,
                format!(
                    "`.{word}` is no condition; a statement takes `.from(N)` and `.notFrom(N)`"
                ),
            );
            return None;
        }
        if method.args.is_empty() {
            self.err(
                Code::InvalidClause,
                method.span,
                format!("`.{word}` names at least one network"),
            );
            return None;
        }
        let mut nets = Vec::new();
        let mut ok = true;
        for arg in &method.args {
            match self.node(arg, &[Root::Network]) {
                Some(Node::Network(n)) => nets.push(n),
                _ => ok = false,
            }
        }
        ok.then_some(match word {
            "from" => Condition::From(nets),
            _ => Condition::NotFrom(nets),
        })
    }

    /// `cannot(X, "action", target).from(N)` (docs/permissions.md).
    pub(super) fn cannot(&mut self, p: &Predicate) {
        let call = &p.call;
        let subject = match self.node(&call.args[0], &[Root::PermissionSet, Root::Component]) {
            Some(Node::PermissionSet(s)) => Some(Holder::Set(s)),
            Some(Node::Component(c)) => Some(Holder::Component(c)),
            _ => None,
        };
        let deed = match &call.args[1] {
            Arg::Str { text, span } => {
                let deed = Deed::parse(text);
                if deed.is_none() {
                    self.err(
                        Code::InvalidClause,
                        *span,
                        format!("`cannot` asks about \"read\", \"write\", \"delete\", \"any\" or \"hold\", not \"{text}\""),
                    );
                }
                deed
            }
            other => {
                self.err(
                    Code::InvalidClause,
                    other.span(),
                    "`cannot` takes the action in quotes, as in `cannot(App, \"delete\", Orders)`",
                );
                None
            }
        };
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
                    Some(Node::Network(net)) => Some(Some(net)),
                    _ => None,
                }
            }
            Some(_) => None,
            None => Some(None),
        };
        let Some(deed) = deed else { return };
        let kinds: &[Root] = match deed {
            Deed::Hold => &[Root::PermissionSet],
            _ => &[Root::Component, Root::Role],
        };
        let target_arg = &call.args[2];
        let target = match target_arg {
            Arg::Str { text, span } => {
                Some((Grantee::Pattern(text.clone(), *span), format!("\"{text}\"")))
            }
            _ => match self.node(target_arg, kinds) {
                Some(Node::Component(c)) => {
                    Some((Grantee::Component(c), self.model.component(c).name.clone()))
                }
                Some(Node::Role(r)) => Some((Grantee::Role(r), self.model.role(r).name.clone())),
                Some(Node::PermissionSet(s)) => {
                    Some((Grantee::Set(s), self.model.permission_set(s).name.clone()))
                }
                _ => None,
            },
        };
        if let (Some(subject), Some((target, target_text)), Some(origin)) =
            (subject, target, origin)
        {
            self.model.cannot.push(CannotCheck {
                subject,
                deed,
                target,
                target_text,
                origin,
                span: p.span,
            });
        }
    }
}
