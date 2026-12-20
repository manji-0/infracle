//! The damage of a stolen credential (docs/permissions.md): what an attacker who holds a
//! permission set, or a component that runs as some, comes to hold and do.
//!
//! Each subject is one formula ([`formula`]): `h[k][s]` (the attacker holds `s` after `k`
//! rounds) and `g[k][s]` (`s` is granted after `k` rounds) for `k = 0..2n`, a one-hot choice of
//! the attacker's position for each request a condition covers, and the goals asked of it under
//! assumptions. Rounds keep a cycle of escalations from holding itself up, and `2n` rounds reach
//! the fixpoint, since each adds a held or a granted set or the closure is fixed.

pub mod formula;

use crate::ids::*;
use crate::model::*;
use crate::terraform::iam::glob;
use formula::{Batsat, Formula, Lit};
use std::collections::{BTreeSet, HashMap};

/// Where the attacker sends a request from: a network of the model, or one it does not declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Network(NetworkId),
    Elsewhere,
}

/// What a request is done to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Object {
    Component(ComponentId),
    Set(PermissionSetId),
}

/// The block `compromise` prints for one permission set, read from anywhere.
#[derive(Clone, Debug)]
pub struct SetBlock {
    pub set: PermissionSetId,
    /// In name order, the set itself among them.
    pub holds: Vec<PermissionSetId>,
    /// The components it reads, writes and deletes, in name order.
    pub read: Vec<ComponentId>,
    pub write: Vec<ComponentId>,
    pub delete: Vec<ComponentId>,
}

/// The verdict of one `cannot`, with the chain of an unmet one.
#[derive(Clone, Debug)]
pub struct CannotReport {
    pub check: usize,
    pub met: bool,
    pub chain: Vec<String>,
}

/// Everything the permission checks print, and the SMT-LIB text of each subject when asked.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub blocks: Vec<SetBlock>,
    pub checks: Vec<CannotReport>,
    /// `(file name, text)`: `<Set>.smt2` for a block, `cannot-<i>.smt2` for a check.
    pub smt: Vec<(String, String)>,
}

/// The set blocks (when `blocks`) and every `cannot` verdict of `model`.
pub fn analyse(model: &Model, blocks: bool, smt: bool) -> Report {
    let mut report = Report::default();
    let sets = names_order(model.permission_sets.iter().map(|s| s.name.as_str()));
    let comps = names_order(model.components.iter().map(|c| c.name.as_str()));
    if blocks {
        for i in 0..model.permission_sets.len() {
            let s = PermissionSetId(i as u32);
            let mut b = Build::new(model, Holder::Set(s), None, smt);
            let mut holds = Vec::new();
            for &t in &sets {
                let t = PermissionSetId(t as u32);
                let goal = b.h[b.top()][t.index()];
                let note = format!("hold {}", model.permission_set(t).name);
                if b.f.query(goal, &note) {
                    holds.push(t);
                }
            }
            let mut damage: [Vec<ComponentId>; 3] = Default::default();
            for (i, a) in Action::DATA.into_iter().enumerate() {
                for &c in &comps {
                    let c = ComponentId(c as u32);
                    let goal = b.goal(a, c);
                    let note = format!("{} {}", a.word(), model.component(c).name);
                    if b.f.query(goal, &note) {
                        damage[i].push(c);
                    }
                }
            }
            let [read, write, delete] = damage;
            report.blocks.push(SetBlock {
                set: s,
                holds,
                read,
                write,
                delete,
            });
            if let Some(text) = b.f.smt() {
                report.smt.push((
                    format!("{}.smt2", model.permission_set(s).name),
                    text.to_string(),
                ));
            }
        }
    }
    for (i, check) in model.cannot.iter().enumerate() {
        let mut b = Build::new(model, check.subject, check.origin, smt);
        let (met, chain) = b.cannot(check);
        report.checks.push(CannotReport {
            check: i,
            met,
            chain,
        });
        if let Some(text) = b.f.smt() {
            report
                .smt
                .push((format!("cannot-{}.smt2", i + 1), text.to_string()));
        }
    }
    report
}

/// The indices of `names`, in name order.
fn names_order<'a>(names: impl Iterator<Item = &'a str>) -> Vec<usize> {
    let mut v: Vec<(&str, usize)> = names.enumerate().map(|(i, n)| (n, i)).collect();
    v.sort();
    v.into_iter().map(|(_, i)| i).collect()
}

/// One request's parts: the covering allows with their conditions (`base`), the covering denies
/// (`denied`), and the position chosen for it when a condition covers it.
#[derive(Clone)]
struct Request {
    base: Lit,
    denied: Lit,
    context: Option<Vec<(Position, Lit)>>,
}

/// The formula of one subject.
struct Build<'m> {
    m: &'m Model,
    f: Formula<Batsat>,
    positions: Vec<Position>,
    start: Vec<bool>,
    /// Whether some statement may grant to the set; otherwise it is never granted.
    grantable: Vec<bool>,
    requests: HashMap<(usize, Action, Object), Request>,
    perms: HashMap<(usize, usize, Action, Object), Lit>,
    /// `h[k][s]` and `g[k][s]`, one row per round built.
    h: Vec<Vec<Lit>>,
    g: Vec<Vec<Lit>>,
    sets: Vec<usize>,
    comps: Vec<usize>,
}

impl<'m> Build<'m> {
    fn new(m: &'m Model, subject: Holder, origin: Option<NetworkId>, smt: bool) -> Self {
        let n = m.permission_sets.len();
        let positions = match origin {
            Some(o) => (0..m.networks.len() as u32)
                .map(NetworkId)
                .filter(|&x| inside(m, x, o))
                .map(Position::Network)
                .collect(),
            None => (0..m.networks.len() as u32)
                .map(|x| Position::Network(NetworkId(x)))
                .chain([Position::Elsewhere])
                .collect(),
        };
        let mut start = vec![false; n];
        match subject {
            Holder::Set(s) => start[s.index()] = true,
            Holder::Component(c) => {
                for s in &m.component(c).runs_as {
                    start[s.index()] = true;
                }
            }
        }
        let mut b = Build {
            m,
            f: Formula::new(Batsat::default(), smt),
            positions,
            start,
            grantable: vec![false; n],
            requests: HashMap::new(),
            perms: HashMap::new(),
            h: Vec::new(),
            g: Vec::new(),
            sets: names_order(m.permission_sets.iter().map(|s| s.name.as_str())),
            comps: names_order(m.components.iter().map(|c| c.name.as_str())),
        };
        for t in 0..n {
            let obj = Object::Set(PermissionSetId(t as u32));
            b.grantable[t] = m
                .permission_sets
                .iter()
                .flat_map(|s| &s.allow)
                .any(|st| st.action.covers(Action::Grant) && b.covers_object(st, obj));
        }
        // A granted set may do anything, granting included: once any set can be granted,
        // every set can.
        if b.grantable.contains(&true) {
            b.grantable.fill(true);
        }
        b.rounds();
        b
    }

    fn top(&self) -> usize {
        self.h.len() - 1
    }

    /// Whether the statement names `obj` (by name, through a role, or by a pattern over the
    /// kinds its action is done to).
    fn covers_object(&self, st: &Statement, obj: Object) -> bool {
        st.targets.iter().any(|t| match (t, obj) {
            (Grantee::Component(c), Object::Component(x)) => *c == x,
            (Grantee::Role(r), Object::Component(x)) => self.m.flat_members(*r).contains(&x),
            (Grantee::Set(s), Object::Set(x)) => *s == x,
            (Grantee::Pattern(p, _), Object::Component(x)) => {
                st.action.on_components() && glob(p, &self.m.component(x).name, true)
            }
            (Grantee::Pattern(p, _), Object::Set(x)) => {
                st.action.on_sets() && glob(p, &self.m.permission_set(x).name, true)
            }
            _ => false,
        })
    }

    fn covers(&self, st: &Statement, a: Action, obj: Object) -> bool {
        st.action.covers(a) && self.covers_object(st, obj)
    }

    fn object_name(&self, obj: Object) -> &str {
        match obj {
            Object::Component(c) => &self.m.component(c).name,
            Object::Set(s) => &self.m.permission_set(s).name,
        }
    }

    fn position_name(&self, p: Position) -> &str {
        match p {
            Position::Network(n) => &self.m.network(n).name,
            Position::Elsewhere => "elsewhere",
        }
    }

    fn request(&mut self, s: usize, a: Action, obj: Object) -> Request {
        if let Some(r) = self.requests.get(&(s, a, obj)) {
            return r.clone();
        }
        let set = &self.m.permission_sets[s];
        let allows: Vec<&Statement> = set
            .allow
            .iter()
            .filter(|st| self.covers(st, a, obj))
            .collect();
        let denies: Vec<&Statement> = set
            .deny
            .iter()
            .filter(|st| self.covers(st, a, obj))
            .collect();
        let none = self.f.falsity();
        let r = if allows.is_empty() && !self.grantable[s] {
            Request {
                base: none,
                denied: none,
                context: None,
            }
        } else {
            let conditional = allows
                .iter()
                .chain(&denies)
                .any(|st| !st.conditions.is_empty());
            let context = conditional.then(|| {
                let lits: Vec<(Position, Lit)> = self
                    .positions
                    .clone()
                    .into_iter()
                    .map(|p| {
                        let note = format!(
                            "{} {} {} from {}",
                            set.name,
                            a.word(),
                            self.object_name(obj),
                            self.position_name(p)
                        );
                        (p, self.f.input(&note))
                    })
                    .collect();
                let only: Vec<Lit> = lits.iter().map(|&(_, l)| l).collect();
                self.f.exactly_one(&only);
                lits
            });
            let base: Vec<Lit> = allows
                .iter()
                .map(|st| self.condition(st, context.as_deref()))
                .collect();
            let denied: Vec<Lit> = denies
                .iter()
                .map(|st| self.condition(st, context.as_deref()))
                .collect();
            Request {
                base: self.f.or(base),
                denied: self.f.or(denied),
                context,
            }
        };
        self.requests.insert((s, a, obj), r.clone());
        r
    }

    /// The statement's conditions, all true at the request's position.
    fn condition(&mut self, st: &Statement, context: Option<&[(Position, Lit)]>) -> Lit {
        let Some(context) = context else {
            return self.f.truth();
        };
        let mut all = Vec::new();
        for c in &st.conditions {
            let (nets, negated) = match c {
                Condition::From(n) => (n, false),
                Condition::NotFrom(n) => (n, true),
            };
            let at: Vec<Lit> = context
                .iter()
                .filter(|(p, _)| match p {
                    Position::Network(x) => nets.iter().any(|&n| inside(self.m, *x, n)),
                    Position::Elsewhere => false,
                })
                .map(|&(_, l)| l)
                .collect();
            let any = self.f.or(at);
            all.push(if negated { self.f.not(any) } else { any });
        }
        self.f.and(all)
    }

    /// `s` may do `a` to `obj` after `k` rounds.
    fn perm(&mut self, k: usize, s: usize, a: Action, obj: Object) -> Lit {
        let key = (k, s, a, obj);
        if let Some(&l) = self.perms.get(&key) {
            return l;
        }
        let r = self.request(s, a, obj);
        // A granted set may do anything, and its own denies no longer hold: whoever may attach
        // a policy may detach one too (docs/permissions.md, Decision 4).
        let granted = self.g[k][s];
        let own = self.f.and(vec![r.base, -r.denied]);
        let l = self.f.or(vec![own, granted]);
        self.perms.insert(key, l);
        l
    }

    fn trusted(&self, t: usize, s: usize) -> bool {
        match &self.m.permission_sets[t].trusts {
            None => true,
            Some(list) => list.contains(&PermissionSetId(s as u32)),
        }
    }

    /// The components a write takes over, holding `t`.
    fn compute_running(&self, t: usize) -> Vec<ComponentId> {
        self.comps
            .iter()
            .map(|&c| ComponentId(c as u32))
            .filter(|&c| {
                let comp = self.m.component(c);
                comp.compromisable && comp.runs_as.contains(&PermissionSetId(t as u32))
            })
            .collect()
    }

    /// The escalation from `s` to `t` in round `k`.
    fn escalation(&mut self, k: usize, s: usize, t: usize) -> Lit {
        let ts = Object::Set(PermissionSetId(t as u32));
        let mut ways = Vec::new();
        let assume = self.perm(k, s, Action::Assume, ts);
        if self.trusted(t, s) {
            ways.push(assume);
        }
        ways.push(self.perm(k, s, Action::Pass, ts));
        for c in self.compute_running(t) {
            ways.push(self.perm(k, s, Action::Write, Object::Component(c)));
        }
        self.f.or(ways)
    }

    fn rounds(&mut self) {
        let n = self.m.permission_sets.len();
        let (t, f) = (self.f.truth(), self.f.falsity());
        self.h
            .push(self.start.iter().map(|&b| if b { t } else { f }).collect());
        self.g.push(vec![f; n]);
        for k in 0..2 * n {
            let mut h = Vec::with_capacity(n);
            let mut g = Vec::with_capacity(n);
            for tt in 0..n {
                let mut ways = vec![self.h[k][tt]];
                let mut grants = vec![self.g[k][tt]];
                for s in 0..n {
                    let held = self.h[k][s];
                    let esc = self.escalation(k, s, tt);
                    ways.push(self.f.and(vec![held, esc]));
                    let grant =
                        self.perm(k, s, Action::Grant, Object::Set(PermissionSetId(tt as u32)));
                    grants.push(self.f.and(vec![held, grant]));
                }
                h.push(self.f.or(ways));
                g.push(if self.grantable[tt] {
                    self.f.or(grants)
                } else {
                    f
                });
            }
            let fixed = h == self.h[k] && g == self.g[k];
            self.h.push(h);
            self.g.push(g);
            if fixed {
                // Each round is a function of the one before: nothing changes from here on.
                break;
            }
        }
    }

    /// Some held set does `a` to `c` at the end.
    fn goal(&mut self, a: Action, c: ComponentId) -> Lit {
        let k = self.top();
        let n = self.m.permission_sets.len();
        let mut any = Vec::new();
        for s in 0..n {
            let p = self.perm(k, s, a, Object::Component(c));
            any.push(self.f.and(vec![self.h[k][s], p]));
        }
        self.f.or(any)
    }

    fn cannot(&mut self, check: &CannotCheck) -> (bool, Vec<String>) {
        let k = self.top();
        let m = self.m;
        let goal = if check.deed == Deed::Hold {
            let targets = self.target_sets(&check.target);
            let lits = targets.iter().map(|&t| self.h[k][t.index()]).collect();
            self.f.or(lits)
        } else {
            let targets = self.target_components(&check.target);
            let mut lits = Vec::new();
            for &a in check.deed.actions() {
                for &c in &targets {
                    lits.push(self.goal(a, c));
                }
            }
            self.f.or(lits)
        };
        let note = format!("cannot {} {}", check.deed.word(), check.target_text);
        if !self.f.query(goal, &note) {
            return (true, Vec::new());
        }
        let mut chain = Chain::default();
        let mut last = None;
        if check.deed == Deed::Hold {
            // The target held in the earliest round (none for the subject itself), then by name.
            let targets = self.target_sets(&check.target);
            let found = targets
                .iter()
                .filter_map(|&t| self.first(&self.h, t.index()).map(|k| (k, t.index())))
                .min_by_key(|&(k, _)| k);
            if let Some((_, t)) = found {
                self.explain_held(t, &mut chain);
            }
        } else {
            // The request done in the earliest round, then by deed, target and set name.
            let targets = self.target_components(&check.target);
            let mut found: Option<(usize, usize, Action, ComponentId)> = None;
            for &a in check.deed.actions() {
                for &c in &targets {
                    for &s in &self.sets {
                        let obj = Object::Component(c);
                        let at =
                            (0..=k).find(|&j| self.f.value(self.h[j][s]) && self.can(j, s, a, obj));
                        if let Some(j) = at {
                            if found.is_none_or(|(best, ..)| j < best) {
                                found = Some((j, s, a, c));
                            }
                        }
                    }
                }
            }
            if let Some((j, s, a, c)) = found {
                let obj = Object::Component(c);
                let line = format!(
                    "{} {} {}{}",
                    m.permission_sets[s].name,
                    a.verb(),
                    m.component(c).name,
                    self.from(s, a, obj)
                );
                self.explain_request(j, s, a, obj, &mut chain);
                last = Some(line);
            }
        }
        let mut lines = Vec::new();
        if let Holder::Component(c) = check.subject {
            if !chain.starts.is_empty() {
                let names: BTreeSet<&str> = chain
                    .starts
                    .iter()
                    .map(|&s| m.permission_sets[s].name.as_str())
                    .collect();
                let names: Vec<&str> = names.into_iter().collect();
                lines.push(format!(
                    "{} runs as {}",
                    m.component(c).name,
                    names.join(", ")
                ));
            }
        }
        for (_, step) in chain.steps {
            lines.extend(step);
        }
        lines.extend(last);
        (false, lines)
    }

    fn target_sets(&self, target: &Grantee) -> Vec<PermissionSetId> {
        match target {
            Grantee::Set(s) => vec![*s],
            Grantee::Pattern(p, _) => self
                .sets
                .iter()
                .map(|&s| PermissionSetId(s as u32))
                .filter(|&s| glob(p, &self.m.permission_set(s).name, true))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn target_components(&self, target: &Grantee) -> Vec<ComponentId> {
        let mut out: Vec<ComponentId> = match target {
            Grantee::Component(c) => vec![*c],
            Grantee::Role(r) => self.m.flat_members(*r),
            Grantee::Pattern(p, _) => (0..self.m.components.len() as u32)
                .map(ComponentId)
                .filter(|&c| glob(p, &self.m.component(c).name, true))
                .collect(),
            Grantee::Set(_) => Vec::new(),
        };
        out.sort_by(|a, b| self.m.component(*a).name.cmp(&self.m.component(*b).name));
        out
    }

    /// ` from N` when a condition covers the request, `N` the position the model chose.
    fn from(&self, s: usize, a: Action, obj: Object) -> String {
        match self
            .requests
            .get(&(s, a, obj))
            .and_then(|r| r.context.as_ref())
        {
            Some(context) => context
                .iter()
                .find(|(_, l)| self.f.value(*l))
                .map(|&(p, _)| format!(" from {}", self.position_name(p)))
                .unwrap_or_default(),
            None => String::new(),
        }
    }

    /// Whether `s` may do the request in round `k`, read from the model: no gate is built after
    /// the solve, so every literal read here was part of it.
    fn can(&self, k: usize, s: usize, a: Action, obj: Object) -> bool {
        let Some(r) = self.requests.get(&(s, a, obj)) else {
            return false;
        };
        (self.f.value(r.base) && !self.f.value(r.denied)) || self.f.value(self.g[k][s])
    }

    fn first(&self, rows: &[Vec<Lit>], s: usize) -> Option<usize> {
        (0..rows.len()).find(|&k| self.f.value(rows[k][s]))
    }

    /// Why `s` may do the request in round `k`: it is held, and granted when only the grant
    /// allows it.
    fn explain_request(&mut self, k: usize, s: usize, a: Action, obj: Object, chain: &mut Chain) {
        self.explain_held(s, chain);
        let r = self.request(s, a, obj);
        let own = self.f.value(r.base) && !self.f.value(r.denied);
        if !own && self.f.value(self.g[k][s]) {
            self.explain_granted(s, chain);
        }
    }

    fn explain_held(&mut self, t: usize, chain: &mut Chain) {
        if !chain.held.insert(t) {
            return;
        }
        let Some(k0) = self.first(&self.h.clone(), t) else {
            return;
        };
        if k0 == 0 {
            chain.starts.insert(t);
            return;
        }
        let k = k0 - 1;
        let m = self.m;
        let tname = &m.permission_sets[t].name;
        let ts = Object::Set(PermissionSetId(t as u32));
        for &s in &self.sets.clone() {
            if !self.f.value(self.h[k][s]) {
                continue;
            }
            let sname = &m.permission_sets[s].name;
            let (a, obj, lines) = if self.trusted(t, s) && self.can(k, s, Action::Assume, ts) {
                let line = format!(
                    "{sname} assumes {tname}{}",
                    self.from(s, Action::Assume, ts)
                );
                (Action::Assume, ts, vec![line])
            } else if self.can(k, s, Action::Pass, ts) {
                let line = format!("{sname} passes {tname}{}", self.from(s, Action::Pass, ts));
                (Action::Pass, ts, vec![line])
            } else {
                let mut found = None;
                for c in self.compute_running(t) {
                    let obj = Object::Component(c);
                    if self.can(k, s, Action::Write, obj) {
                        let comp = m.component(c);
                        let names: BTreeSet<&str> = comp
                            .runs_as
                            .iter()
                            .map(|x| m.permission_set(*x).name.as_str())
                            .collect();
                        let names: Vec<&str> = names.into_iter().collect();
                        let lines = vec![
                            format!(
                                "{sname} writes {}{}",
                                comp.name,
                                self.from(s, Action::Write, obj)
                            ),
                            format!("{} runs as {}", comp.name, names.join(", ")),
                        ];
                        found = Some((Action::Write, obj, lines));
                        break;
                    }
                }
                let Some(found) = found else {
                    continue;
                };
                found
            };
            chain.steps.insert((k, lines));
            self.explain_request(k, s, a, obj, chain);
            return;
        }
    }

    fn explain_granted(&mut self, t: usize, chain: &mut Chain) {
        if !chain.granted.insert(t) {
            return;
        }
        let Some(k1) = self.first(&self.g.clone(), t) else {
            return;
        };
        if k1 == 0 {
            return;
        }
        let k = k1 - 1;
        let ts = Object::Set(PermissionSetId(t as u32));
        for &s in &self.sets.clone() {
            if self.f.value(self.h[k][s]) && self.can(k, s, Action::Grant, ts) {
                let line = format!(
                    "{} grants {}{}",
                    self.m.permission_sets[s].name,
                    self.m.permission_sets[t].name,
                    self.from(s, Action::Grant, ts)
                );
                chain.steps.insert((k, vec![line]));
                self.explain_request(k, s, Action::Grant, ts, chain);
                return;
            }
        }
    }
}

/// The steps of a counterexample, in the round they happen, then by text.
#[derive(Default)]
struct Chain {
    steps: BTreeSet<(usize, Vec<String>)>,
    starts: BTreeSet<usize>,
    held: std::collections::HashSet<usize>,
    granted: std::collections::HashSet<usize>,
}

/// `UnmatchedPattern`: a pattern of a statement, or the target of a `cannot`, that matches no
/// declaration of the kinds it is matched against.
pub fn unmatched(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let any_component = |p: &str| model.components.iter().any(|c| glob(p, &c.name, true));
    let any_set = |p: &str| model.permission_sets.iter().any(|s| glob(p, &s.name, true));
    let mut out = Vec::new();
    let mut warn = |p: &str, span, kinds: &str| {
        out.push(crate::diag::Diagnostic::new(
            crate::diag::Code::UnmatchedPattern,
            span,
            format!("pattern \"{p}\" matches no {kinds}"),
        ));
    };
    for set in &model.permission_sets {
        for st in set.allow.iter().chain(&set.deny) {
            for t in &st.targets {
                let Grantee::Pattern(p, span) = t else {
                    continue;
                };
                let hit = (st.action.on_components() && any_component(p))
                    || (st.action.on_sets() && any_set(p));
                if !hit {
                    let kinds = match (st.action.on_components(), st.action.on_sets()) {
                        (true, true) => "component or permission set",
                        (true, false) => "component",
                        _ => "permission set",
                    };
                    warn(p, *span, kinds);
                }
            }
        }
    }
    for check in &model.cannot {
        let Grantee::Pattern(p, span) = &check.target else {
            continue;
        };
        let (hit, kinds) = if check.deed == Deed::Hold {
            (any_set(p), "permission set")
        } else {
            (any_component(p), "component")
        };
        if !hit {
            warn(p, *span, kinds);
        }
    }
    out
}

/// The `cannot` checks whose verdict the subject decides before any statement is read (P46):
/// `VacuousSubject`, a component that runs as no set, so the check is met with nothing to
/// escalate from; `HeldFromStart`, a `"hold"` whose target names a set the attacker holds from
/// the start (the subject, or a set of a component subject's `runsAs`), so the check is unmet.
/// The verdicts stay as docs/permissions.md gives them; the warning says why.
pub fn subjects(model: &Model) -> Vec<crate::diag::Diagnostic> {
    let mut out = Vec::new();
    for check in &model.cannot {
        let start: Vec<PermissionSetId> = match check.subject {
            Holder::Set(s) => vec![s],
            Holder::Component(c) => model.component(c).runs_as.clone(),
        };
        if let Holder::Component(c) = check.subject {
            if start.is_empty() {
                out.push(crate::diag::Diagnostic::new(
                    crate::diag::Code::VacuousSubject,
                    check.span,
                    format!(
                        "component `{}` runs as no permission set; the check is met with nothing \
                         to escalate from",
                        model.component(c).name
                    ),
                ));
            }
        }
        if check.deed != Deed::Hold {
            continue;
        }
        let held: Vec<&str> = start
            .iter()
            .map(|s| model.permission_sets[s.index()].name.as_str())
            .filter(|name| match &check.target {
                Grantee::Set(t) => model.permission_sets[t.index()].name == *name,
                Grantee::Pattern(p, _) => glob(p, name, true),
                _ => false,
            })
            .collect();
        if !held.is_empty() {
            out.push(crate::diag::Diagnostic::new(
                crate::diag::Code::HeldFromStart,
                check.span,
                format!(
                    "{} {} matches the target {} and is held from the start; the check is unmet \
                     whatever the sets allow",
                    if held.len() == 1 { "set" } else { "sets" },
                    held.iter()
                        .map(|n| format!("`{n}`"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    check.target_text
                ),
            ));
        }
    }
    out
}

/// `x` is `n` or a network that is part of it, at any depth.
fn inside(m: &Model, x: NetworkId, n: NetworkId) -> bool {
    let mut at = Some(x);
    let mut hops = 0;
    while let Some(a) = at {
        if a == n {
            return true;
        }
        hops += 1;
        if hops > m.networks.len() {
            return false;
        }
        at = m.network(a).part_of;
    }
    false
}
