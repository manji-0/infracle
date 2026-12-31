//! The permission sets of docs/permissions.md: the statements of `allow` and `deny`, and the
//! check `cannot`.

use super::checks::{whole, WITH_FOOTHOLDS};
use super::Resolver;
use crate::diag::Code;
use crate::ids::*;
use crate::model::*;
use crate::types::Root;
use infracle_syntax::{Arg, Call, Ident, Predicate, Span, Value, ValueKind};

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

/// The mark of a statement and of a name whose being there is not known.
pub(super) const UNCERTAIN: &str = "uncertain";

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
            Node::PermissionSet(_)
                | Node::Policy(_)
                | Node::Guardrail(_)
                | Node::UnreadGuardrail(_)
                | Node::Component(_)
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
        // A deny that may hold keeps nobody from anything, so it is kept apart.
        let split = |all: Vec<Statement>| all.into_iter().partition(|st| !st.uncertain);
        match subject {
            Node::Component(c) => self.model.components[c.index()].admits = Some(out),
            Node::PermissionSet(p) => {
                let set = &mut self.model.permission_sets[p.index()];
                if allow {
                    set.allow = out
                } else {
                    (set.deny, set.maybe_deny) = split(out)
                }
            }
            Node::Policy(p) => {
                let policy = &mut self.model.policies[p.index()];
                if allow {
                    policy.allow = out
                } else {
                    (policy.deny, policy.maybe_deny) = split(out)
                }
            }
            _ => {
                let Some(guardrail) = self.guardrail_mut(subject) else {
                    return;
                };
                if allow {
                    guardrail.ceiling = Some(out)
                } else {
                    (guardrail.deny, guardrail.maybe_deny) = split(out)
                }
            }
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
        if self.guardrail_mut(subject).is_none() {
            return;
        }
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
        if let Some(guardrail) = self.guardrail_mut(subject) {
            guardrail.bounds = out;
        }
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
                Place::Admits => {
                    format!("`{}` names whom it admits, as in `{0}(App)`", action.word())
                }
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
                    Some(Node::UnreadGuardrail(x)) => {
                        let message = format!(
                            "`{}` stands for guardrails that no state shows, so nothing can be done to it",
                            self.model.unread_guardrail(x).name
                        );
                        self.err(Code::WrongKind, arg.span(), message);
                        ok = false;
                    }
                    _ => ok = false,
                },
                Arg::Call(p) if p.call.name.name == UNCERTAIN => {
                    self.err(
                        Code::InvalidClause,
                        p.span,
                        "`uncertain(...)` marks a name of `trusts`, `runsAs`, `unlocks`, `codeFrom`, `attaches`, `routes` or `caller(K)`; a statement is marked whole, as in `read(X).uncertain()`",
                    );
                    ok = false;
                }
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
        let mut uncertain = false;
        for method in &pred.chain {
            if method.name.name == UNCERTAIN {
                let message = match (method.args.is_empty(), uncertain) {
                    (false, _) => "`.uncertain()` takes nothing",
                    (true, true) => "`.uncertain()` is given twice",
                    (true, false) => {
                        uncertain = true;
                        continue;
                    }
                };
                self.err(Code::InvalidClause, method.span, message);
                ok = false;
                continue;
            }
            match self.condition(method) {
                Some(c) => conditions.push(c),
                None => ok = false,
            }
        }
        ok.then_some(Statement {
            action,
            targets,
            conditions,
            uncertain,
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
                    "`.{word}` is no condition; a statement takes `.from(N)`, `.notFrom(N)` and `.uncertain()`"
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

    /// Leaves out each denial that stands for ones no state shows, where every account they would lie in says that
    /// there are none (docs/permission-questions.md, Decision 12). A `deny` that an `override` writes is a later word.
    pub(super) fn settle_unseen(&mut self) {
        let model = &self.model;
        let settled = |g: &Guardrail| {
            let mut accounts = g.unseen_in.iter();
            !g.unseen_in.is_empty()
                && !model.is_overridden(g.span, "deny")
                && accounts.all(|&a| model.no_unseen_denials(a).is_some())
        };
        let settled: Vec<bool> = model.unread_guardrails.iter().map(settled).collect();
        let all = self.model.unread_guardrails.iter_mut().zip(settled);
        for (g, _) in all.filter(|(_, settled)| *settled) {
            g.taken = std::mem::take(&mut g.maybe_deny);
        }
    }

    /// `cannot(X, "action", target).from(N)` (docs/permissions.md), and the forms of
    /// docs/permission-questions.md: a pattern as `X` with `.except(S, ...)`, `both(...)` in place
    /// of the action and the target, and `.besides(S, ...)`.
    pub(super) fn cannot(&mut self, p: &Predicate) {
        let call = &p.call;
        let subject = match &call.args[0] {
            Arg::Str { text, span } => Some(Attackers::Each {
                pattern: pattern(text, *span),
                except: Vec::new(),
            }),
            arg => match self.node(arg, &[Root::PermissionSet, Root::Component]) {
                Some(Node::PermissionSet(s)) => Some(Attackers::One(Holder::Set(s))),
                Some(Node::Component(c)) => Some(Attackers::One(Holder::Component(c))),
                _ => None,
            },
        };
        let asked = match &call.args[1] {
            Arg::Str { text, span } => {
                let deed = Word::parse(text);
                if deed.is_none() {
                    self.err(
                        Code::InvalidClause,
                        *span,
                        format!("`cannot` asks about \"read\", \"write\", \"delete\", \"any\" or \"hold\", not \"{text}\""),
                    );
                }
                deed.map(Asked::One)
            }
            Arg::Call(q) => Some(Asked::Both(q)),
            other => {
                self.err(
                    Code::InvalidClause,
                    other.span(),
                    "`cannot` takes the action in quotes, as in `cannot(App, \"delete\", Orders)`",
                );
                None
            }
        };
        for name in ["from", "except", "besides", WITH_FOOTHOLDS] {
            let mut given = p.chain.iter().filter(|c| c.name.name == name);
            if let Some(second) = given.nth(1) {
                self.err(
                    Code::InvalidClause,
                    second.name.span,
                    format!("`.{name}` is given twice"),
                );
                return;
            }
        }
        let method = |name: &str| p.chain.iter().find(|c| c.name.name == name);
        let origin = match method("from") {
            Some(from) if from.args.len() == 1 => {
                match self.node(&from.args[0], &[Root::Network]) {
                    Some(Node::Network(net)) => Some(Some(net)),
                    _ => None,
                }
            }
            Some(_) => None,
            None => Some(None),
        };
        let footholds = match method(WITH_FOOTHOLDS) {
            Some(m) if m.args.len() == 1 => {
                let n = whole(&m.args[0]);
                if n.is_none() {
                    self.err(
                        Code::WrongKind,
                        m.args[0].span(),
                        format!(
                            "`.{WITH_FOOTHOLDS}` takes a whole number of compromised components"
                        ),
                    );
                }
                n.map(Some)
            }
            Some(_) => None,
            None => Some(None),
        };
        let goal = match asked {
            None => return,
            Some(Asked::One(word)) => self.aim(word, &call.args[2]).map(Goal::One),
            Some(Asked::Both(q)) => self.both(q),
        };
        let subject = match method("except") {
            Some(m) => self.except(subject, m),
            None => subject,
        };
        let goal = match method("besides") {
            Some(m) => self.besides(goal, m),
            None => goal,
        };
        if let (Some(subject), Some(goal), Some(origin), Some(footholds)) =
            (subject, goal, origin, footholds)
        {
            self.model.cannot.push(CannotCheck {
                subject,
                goal,
                origin,
                footholds,
                span: p.span,
            });
        }
    }

    /// What `word` is done to in a `cannot`: `arg`, a name or a pattern of the kinds it takes.
    fn aim(&mut self, word: Word, arg: &Arg) -> Option<Aim> {
        match (word, arg) {
            (Word::Hold, Arg::Str { text, span }) => Some(Aim::HoldAny {
                pattern: pattern(text, *span),
                besides: Vec::new(),
            }),
            (Word::Hold, _) => match self.node(arg, &[Root::PermissionSet]) {
                Some(Node::PermissionSet(s)) => Some(Aim::Hold(s)),
                _ => None,
            },
            (Word::Deed(deed), Arg::Str { text, span }) => {
                Some(Aim::Do(deed, Data::Pattern(pattern(text, *span))))
            }
            (Word::Deed(deed), _) => match self.node(arg, &[Root::Component, Root::Role]) {
                Some(Node::Component(c)) => Some(Aim::Do(deed, Data::Component(c))),
                Some(Node::Role(r)) => Some(Aim::Do(deed, Data::Role(r))),
                _ => None,
            },
        }
    }

    /// `both(write(Repo), hold(Admin), ...)`, two deeds or more.
    fn both(&mut self, p: &Predicate) -> Option<Goal> {
        let call = &p.call;
        if call.name.name != "both" {
            let one = Word::parse(&call.name.name).is_some();
            let message = if one {
                format!(
                    "one deed is written `cannot(App, \"{}\", Orders)`; {BOTH}",
                    call.name.name
                )
            } else {
                format!("`{}` is no form of a `cannot`; {BOTH}", call.name.name)
            };
            self.err(Code::InvalidClause, call.name.span, message);
            return None;
        }
        let mut ok = self.no_method(p, "`both`");
        let mut aims = Vec::new();
        for arg in &call.args {
            let aim = match arg {
                Arg::Call(q) => self.deed_of_both(q),
                other => {
                    self.err(Code::InvalidClause, other.span(), BOTH);
                    None
                }
            };
            ok &= aim.is_some();
            aims.extend(aim);
        }
        if call.args.len() < 2 {
            self.err(
                Code::InvalidClause,
                p.span,
                format!("{BOTH}; ask about one with `cannot(App, \"delete\", Orders)`"),
            );
            return None;
        }
        let mut aims = aims.into_iter();
        match (ok, aims.next(), aims.next()) {
            (true, Some(first), Some(second)) => Some(Goal::Both {
                first,
                second,
                more: aims.collect(),
            }),
            _ => None,
        }
    }

    /// `write(Repo)` in `both(...)`.
    fn deed_of_both(&mut self, p: &Predicate) -> Option<Aim> {
        let call = &p.call;
        let Some(word) = Word::parse(&call.name.name) else {
            self.err(
                Code::InvalidClause,
                call.name.span,
                format!("`{}` is no deed; {BOTH}", call.name.name),
            );
            return None;
        };
        let bare = self.no_method(p, "a deed of `both`");
        if !self.arity(call, 1) {
            return None;
        }
        self.aim(word, &call.args[0]).filter(|_| bare)
    }

    /// Whether `p`, a part of a `cannot`, has no method of its own.
    fn no_method(&mut self, p: &Predicate, what: &str) -> bool {
        for m in &p.chain {
            self.err(
                Code::InvalidClause,
                m.name.span,
                format!(
                    "{what} takes no method; write `.{}` after the whole check",
                    m.name.name
                ),
            );
        }
        p.chain.is_empty()
    }

    /// `.except(S, "Break*")`: the subjects of a pattern that are left out.
    fn except(&mut self, subject: Option<Attackers>, m: &Call) -> Option<Attackers> {
        let mut ok = self.names_some(m, "permission set or pattern");
        let mut except = Vec::new();
        for arg in &m.args {
            except.extend(match arg {
                Arg::Str { text, span } => Some(SetRef::Pattern(pattern(text, *span))),
                _ => match self.node(arg, &[Root::PermissionSet]) {
                    Some(Node::PermissionSet(s)) => Some(SetRef::Set(s)),
                    _ => {
                        ok = false;
                        None
                    }
                },
            });
        }
        match subject? {
            Attackers::Each { pattern, .. } => ok.then_some(Attackers::Each { pattern, except }),
            Attackers::One(_) => {
                self.err(
                    Code::InvalidClause,
                    m.name.span,
                    "`.except` takes subjects out of a pattern, as in `cannot(\"*\", \"delete\", Orders).except(Admin)`; this check has one subject",
                );
                None
            }
        }
    }

    /// `.besides(S, ...)`: the sets a `"hold"` with a pattern does not ask about.
    fn besides(&mut self, goal: Option<Goal>, m: &Call) -> Option<Goal> {
        let mut ok = self.names_some(m, "permission set");
        let mut sets = Vec::new();
        for arg in &m.args {
            match self.node(arg, &[Root::PermissionSet]) {
                Some(Node::PermissionSet(s)) => sets.push(s),
                _ => ok = false,
            }
        }
        let mut goal = goal?;
        let mut narrowed = false;
        for aim in goal.aims_mut() {
            if let Aim::HoldAny { besides, .. } = aim {
                *besides = sets.clone();
                narrowed = true;
            }
        }
        if !narrowed {
            self.err(
                Code::InvalidClause,
                m.name.span,
                "`.besides` takes sets out of a \"hold\" with a pattern, as in `cannot(Ops, \"hold\", \"*\").besides(Viewer)`; this check has none",
            );
            return None;
        }
        ok.then_some(goal)
    }

    /// Whether the method names something.
    fn names_some(&mut self, m: &Call, what: &str) -> bool {
        if m.args.is_empty() {
            self.err(
                Code::InvalidClause,
                m.span,
                format!("`.{}` names at least one {what}", m.name.name),
            );
        }
        !m.args.is_empty()
    }
}

/// How `both` is written, for the messages.
const BOTH: &str = "`both` takes two deeds or more, each `read(X)`, `write(X)`, `delete(X)`, `any(X)` or `hold(S)`, as in `cannot(Ci, both(write(Repo), write(Prod)))`";

/// The second argument of a `cannot`.
enum Asked<'a> {
    One(Word),
    Both(&'a Predicate),
}

/// The word of a deed in a `cannot`.
#[derive(Clone, Copy)]
enum Word {
    Deed(Deed),
    Hold,
}

impl Word {
    fn parse(text: &str) -> Option<Word> {
        if text == HOLD {
            return Some(Word::Hold);
        }
        Deed::parse(text).map(Word::Deed)
    }
}

pub(super) fn pattern(text: &str, span: Span) -> NamePattern {
    NamePattern {
        text: text.to_string(),
        span,
    }
}
