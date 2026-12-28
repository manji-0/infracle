//! A `cannot` whose subject is a pattern, and who reaches a target
//! (docs/permission-questions.md, Decision 6): one formula per subject.
//!
//! Only the chain that is printed needs the formula of [`super::one_cannot`]. What a subject
//! reaches is an answer and no model of the solver, so it is read as a set block reads it
//! (docs/sat-performance.md, Decision 2), and every check that sends from the same place shares
//! the formula of each subject. In `compromise` the set blocks have answered already for the
//! checks that send from anywhere.

use super::table::Table;
use super::{answer_together, one_cannot, start_sets, Build, CannotVerdict, Decided, Reach};
use crate::ids::*;
use crate::model::*;
use crate::stop::{Stop, Stopped};
use crate::terraform::iam::glob;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// One thing a formula is asked: whether the attacker comes to hold a set, or does a data action
/// on a component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Atom {
    Hold(PermissionSetId),
    Do(Action, ComponentId),
}

/// The atoms of a set block, in the order it prints them.
pub(super) fn every_atom(table: &Table) -> Vec<Atom> {
    let sets = table.sets.iter();
    let holds = sets.map(|&t| Atom::Hold(PermissionSetId(t as u32)));
    let deeds = Action::DATA.into_iter().flat_map(|a| {
        let comps = table.comps.iter();
        comps.map(move |&c| Atom::Do(a, ComponentId(c as u32)))
    });
    holds.chain(deeds).collect()
}

impl Build<'_> {
    /// Whether the attacker reaches each of `atoms` at the end.
    pub(super) fn answers(&mut self, atoms: &[Atom]) -> Result<Vec<bool>, Stopped> {
        let top = self.top();
        let goals: Vec<_> = atoms
            .iter()
            .map(|&atom| match atom {
                Atom::Hold(t) => self.h[top][t.index()],
                Atom::Do(a, c) => self.goal(a, c),
            })
            .collect();
        let answers = answer_together(&mut self.f, &goals)?;
        self.f.comment(
            "the answers of the block, each true in the model of a query above or false by an \
             unsatisfiable one",
        );
        for ((&goal, &atom), &answer) in goals.iter().zip(atoms).zip(&answers) {
            let note = match atom {
                Atom::Hold(t) => format!("hold {}", self.m.permission_set(t).name),
                Atom::Do(a, c) => format!("{} {}", a.word(), self.m.component(c).name),
            };
            self.f.record(goal, &note, answer);
        }
        Ok(answers)
    }
}

/// Whether `s` can be a subject of a pattern on its own: a created set does not exist yet, and the
/// sets that create it are subjects themselves.
fn exists(m: &Model, s: PermissionSetId) -> bool {
    m.permission_set(s).created_by.is_empty()
}

/// Whether `pattern` names a set that a subject holds: one that can be a subject, or a created set
/// that a component runs as.
pub(super) fn matches_some(m: &Model, pattern: &str) -> bool {
    let run = m.components.iter().flat_map(|c| &c.runs_as).copied();
    (0..m.permission_sets.len() as u32)
        .map(PermissionSetId)
        .filter(|&s| exists(m, s))
        .chain(run)
        .any(|s| glob(pattern, &m.permission_set(s).name, true))
}

/// The subjects of a pattern, the sets first, each in name order: every set it matches and none of
/// `except` names, and every component for which no such set stands: one that runs as two sets or
/// more, which reach more together than each does alone, or as a created set, which is no subject
/// itself. The pattern matches every set of that component, and `except` names none. With `footholds` no set stands
/// for a component, which has its place, its connections and its messages beside its sets
/// (docs/permission-questions.md, Implemented (P52e)).
pub fn holders(m: &Model, pattern: &str, except: &[SetRef], footholds: bool) -> Vec<Holder> {
    let asked = |s: PermissionSetId| {
        let name = &m.permission_set(s).name;
        let excepted = except.iter().any(|x| match x {
            SetRef::Set(t) => *t == s,
            SetRef::Pattern(p) => glob(&p.text, name, true),
        });
        glob(pattern, name, true) && !excepted
    };
    let sets = (0..m.permission_sets.len() as u32)
        .map(PermissionSetId)
        .filter(|&s| exists(m, s) && asked(s))
        .map(Holder::Set);
    let components = (0..m.components.len() as u32)
        .map(ComponentId)
        .filter(|&c| {
            let runs_as = &m.component(c).runs_as;
            let more = footholds && !runs_as.is_empty();
            let alone = !more && runs_as.len() < 2 && runs_as.iter().all(|&s| exists(m, s));
            !alone && runs_as.iter().all(|&s| asked(s))
        })
        .map(Holder::Component);
    let mut sets: Vec<Holder> = sets.collect();
    let mut components: Vec<Holder> = components.collect();
    sets.sort_by_key(|h| h.name(m));
    components.sort_by_key(|h| h.name(m));
    sets.append(&mut components);
    sets
}

/// The components `data` names, in name order.
pub(super) fn components_of(m: &Model, data: &Data) -> Vec<ComponentId> {
    let mut out: Vec<ComponentId> = match data {
        Data::Component(c) => vec![*c],
        Data::Role(r) => m.flat_members(*r),
        Data::Pattern(p) => (0..m.components.len() as u32)
            .map(ComponentId)
            .filter(|&c| glob(&p.text, &m.component(c).name, true))
            .collect(),
    };
    out.sort_by(|a, b| m.component(*a).name.cmp(&m.component(*b).name));
    out
}

/// The sets a `"hold"` asks about when the attacker starts with `start`: a name, or what the
/// pattern matches without the sets held from the start (docs/grant-scope.md, Decision 14) and
/// those of `.besides`. In name order; none for a deed on data.
pub(super) fn sets_of(
    table: &Table,
    aim: &Aim,
    start: impl Fn(PermissionSetId) -> bool,
) -> Vec<PermissionSetId> {
    match aim {
        Aim::Hold(s) => vec![*s],
        Aim::HoldAny { pattern, besides } => table
            .sets
            .iter()
            .map(|&s| PermissionSetId(s as u32))
            .filter(|s| !start(*s) && !besides.contains(s))
            .filter(|&s| glob(&pattern.text, &table.m.permission_set(s).name, true))
            .collect(),
        Aim::Do(..) => Vec::new(),
    }
}

/// The atoms of which one is enough to reach `aim`, for an attacker who starts with `start`.
fn atoms_of(table: &Table, aim: &Aim, start: impl Fn(PermissionSetId) -> bool) -> Vec<Atom> {
    match aim {
        Aim::Do(deed, data) => {
            let on = components_of(table.m, data);
            let actions = deed.actions().iter();
            actions
                .flat_map(|&a| on.iter().map(move |&c| Atom::Do(a, c)))
                .collect()
        }
        Aim::Hold(_) | Aim::HoldAny { .. } => sets_of(table, aim, start)
            .into_iter()
            .map(Atom::Hold)
            .collect(),
    }
}

/// What the attacker starts with and where it sends from: all that a formula depends on.
type Start = (BTreeSet<PermissionSetId>, Option<NetworkId>);

/// What one start reaches of the atoms wanted from its place.
struct Answered {
    reached: HashSet<Atom>,
    /// The SMT-LIB file its formula is written to.
    file: String,
}

/// The answers of each start, kept for every check that asks for them.
pub(super) struct Known<'t, 'm> {
    table: &'t Table<'m>,
    /// By place, what the formulas from there are asked.
    wanted: HashMap<Option<NetworkId>, Vec<Atom>>,
    answered: HashMap<Start, Rc<Answered>>,
    /// The SMT-LIB files, when asked for.
    smt: Option<Vec<(String, String)>>,
    stop: Stop,
}

impl<'t, 'm> Known<'t, 'm> {
    /// For the checks of the model that have a pattern as their subject.
    pub fn new(table: &'t Table<'m>, smt: bool, stop: &Stop) -> Self {
        let mut wanted: HashMap<Option<NetworkId>, Vec<Atom>> = HashMap::new();
        for check in &table.m.cannot {
            if let (Attackers::Each { .. }, None) = (&check.subject, check.footholds) {
                let atoms = check.goal.aims();
                let atoms = atoms.flat_map(|aim| atoms_of(table, aim, |_| false));
                wanted.entry(check.origin).or_default().extend(atoms);
            }
        }
        Known::wanting(table, wanted, smt, stop)
    }

    fn wanting(
        table: &'t Table<'m>,
        mut wanted: HashMap<Option<NetworkId>, Vec<Atom>>,
        smt: bool,
        stop: &Stop,
    ) -> Self {
        for atoms in wanted.values_mut() {
            let mut seen = HashSet::new();
            atoms.retain(|&atom| seen.insert(atom));
        }
        Known {
            table,
            wanted,
            answered: HashMap::new(),
            smt: smt.then(Vec::new),
            stop: stop.clone(),
        }
    }

    pub fn into_smt(self) -> Vec<(String, String)> {
        self.smt.unwrap_or_default()
    }

    fn start(&self, holder: Holder, origin: Option<NetworkId>) -> Start {
        let sets = start_sets(self.table.m, holder);
        (sets.into_iter().collect(), origin)
    }

    /// Takes over what the block of set `s` says, which reads it from anywhere.
    pub fn learn(&mut self, s: PermissionSetId, reach: &Reach) {
        if !self.wanted.contains_key(&None) {
            return;
        }
        let deeds = [
            (Action::Read, &reach.read),
            (Action::Write, &reach.write),
            (Action::Delete, &reach.delete),
        ];
        let deeds = deeds
            .into_iter()
            .flat_map(|(a, on)| on.iter().map(move |&c| Atom::Do(a, c)));
        let holds = reach.holds.iter().map(|&t| Atom::Hold(t));
        let answered = Answered {
            reached: holds.chain(deeds).collect(),
            file: format!("{}.smt2", self.table.m.permission_set(s).name),
        };
        let start = self.start(Holder::Set(s), None);
        self.answered.insert(start, Rc::new(answered));
    }

    /// What `holder` reaches from `origin`, asked of the solver unless it is known.
    fn answers(
        &mut self,
        holder: Holder,
        origin: Option<NetworkId>,
    ) -> Result<Rc<Answered>, Stopped> {
        let start = self.start(holder, origin);
        if let Some(known) = self.answered.get(&start) {
            return Ok(Rc::clone(known));
        }
        self.stop.check()?;
        let m = self.table.m;
        let mut b = Build::new(
            self.table,
            holder,
            origin,
            self.smt.is_some(),
            &self.stop,
            super::Fixpoint::Function,
        )?;
        let atoms = &self.wanted[&origin];
        let answers = b.answers(atoms)?;
        let reached = atoms.iter().zip(answers).filter(|&(_, x)| x);
        let place = origin.map_or(String::new(), |n| format!("-from-{}", m.network(n).name));
        let answered = Rc::new(Answered {
            reached: reached.map(|(&atom, _)| atom).collect(),
            file: format!("{}{place}.smt2", holder.name(m)),
        });
        if let (Some(files), Some(text)) = (&mut self.smt, b.f.smt()) {
            files.push((answered.file.clone(), text.to_string()));
        }
        self.answered.insert(start, Rc::clone(&answered));
        Ok(answered)
    }

    /// The verdict of `check` for each of `subjects` on its own, and its SMT-LIB text when asked
    /// for: which file answers for each subject, and the formula of the chain.
    pub fn each_cannot(&mut self, subjects: &[Holder], check: &CannotCheck) -> Decided {
        let m = self.table.m;
        let mut by = Vec::new();
        let mut text = String::from(
            "; one subject at a time: what each reaches is in the answers of the file named\n",
        );
        for &holder in subjects {
            let answered = self.answers(holder, check.origin)?;
            let start = start_sets(m, holder);
            let reaches = check.goal.aims().all(|aim| {
                atoms_of(self.table, aim, |s| start.contains(&s))
                    .iter()
                    .any(|atom| answered.reached.contains(atom))
            });
            let word = if reaches { "reaches" } else { "does not reach" };
            text += &format!("; {} {word} the goal: {}\n", holder.name(m), answered.file);
            if reaches {
                by.push(holder);
            }
        }
        let Some(&first) = by.first() else {
            return Ok((CannotVerdict::Met, self.smt.is_some().then_some(text)));
        };
        let smt = self.smt.is_some();
        let (verdict, formula) = one_cannot(self.table, first, check, smt, &self.stop)?;
        let CannotVerdict::Unmet { chain, .. } = verdict else {
            panic!(
                "the two formulas of `{}` disagree on whether it reaches the goal",
                first.name(m)
            );
        };
        let formula = formula.map(|formula| {
            format!(
                "{text}; the formula of {}, whose chain is printed\n{formula}",
                first.name(m)
            )
        });
        Ok((CannotVerdict::Unmet { by, chain }, formula))
    }
}

/// What `compromise --who` asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhoTarget {
    /// Who reads, writes and deletes it.
    Data(Asset),
    /// Who comes to hold it.
    Set(PermissionSetId),
}

/// Who reaches a target from anywhere, each on its own: the subjects of `"*"`.
#[derive(Clone, Debug)]
pub struct Who {
    pub target: WhoTarget,
    /// The word of each deed, and who does it.
    pub reached: Vec<(&'static str, Vec<Holder>)>,
    /// The SMT-LIB text of each formula, when asked: `(file name, text)`.
    pub smt: Vec<(String, String)>,
}

/// Who reaches `target`. The lists are those that `cannot("*", deed, target)` prints.
pub fn who(m: &Model, target: WhoTarget, smt: bool, stop: &Stop) -> Result<Who, Stopped> {
    let table = Table::new(m, super::formula::TRUTH);
    let aims: Vec<(&'static str, Aim)> = match target {
        WhoTarget::Data(asset) => {
            let data = match asset {
                Asset::Component(c) => Data::Component(c),
                Asset::Role(r) => Data::Role(r),
            };
            let deeds = [Deed::Read, Deed::Write, Deed::Delete].into_iter();
            deeds
                .map(|d| (d.word(), Aim::Do(d, data.clone())))
                .collect()
        }
        WhoTarget::Set(s) => vec![(HOLD, Aim::Hold(s))],
    };
    let asked: Vec<(&'static str, Vec<Atom>)> = aims
        .into_iter()
        .map(|(word, aim)| (word, atoms_of(&table, &aim, |_| false)))
        .collect();
    let wanted = asked.iter().flat_map(|(_, atoms)| atoms).copied().collect();
    let mut known = Known::wanting(&table, HashMap::from([(None, wanted)]), smt, stop);
    let mut reached: Vec<(&'static str, Vec<Holder>)> =
        asked.iter().map(|&(word, _)| (word, Vec::new())).collect();
    for holder in holders(m, "*", &[], false) {
        let answered = known.answers(holder, None)?;
        for ((_, atoms), (_, by)) in asked.iter().zip(&mut reached) {
            if atoms.iter().any(|atom| answered.reached.contains(atom)) {
                by.push(holder);
            }
        }
    }
    Ok(Who {
        target,
        reached,
        smt: known.into_smt(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// What is known when the stop comes does not decide a check: neither `met` for the subjects
    /// that are left, nor an `unmet` whose list or chain is not whole.
    #[test]
    fn a_check_that_is_stopped_between_two_subjects_is_not_decided() {
        let text = r#"
            const Db: Component = { label: "d", type: "s3", scope: "global" }
            const A: PermissionSet = { label: "a", trusts: [] }
            const B: PermissionSet = { label: "b", allow: [read(Db)], trusts: [] }
            const C: PermissionSet = { label: "c", trusts: [] }
            cannot("*", "read", Db)
        "#;
        let (model, diags) = crate::load(vec![("m.infra".to_string(), text.to_string())]);
        assert!(!crate::diag::has_errors(&diags), "{diags:?}");
        let table = Table::new(&model, super::super::formula::TRUTH);
        let all = holders(&model, "*", &[], false);
        let check = &model.cannot[0];
        for (subjects, free) in [(1, "met"), (2, "unmet"), (3, "unmet")] {
            let raised = Arc::new(AtomicBool::new(false));
            let mut known = Known::new(&table, false, &Stop::new(None, Arc::clone(&raised)));
            let (verdict, _) = known.each_cannot(&all[..subjects], check).unwrap();
            let word = match verdict {
                CannotVerdict::Met => "met",
                CannotVerdict::Unmet { .. } => "unmet",
                CannotVerdict::NotDecided(_) | CannotVerdict::Stopped => "not decided",
            };
            assert_eq!(word, free);
            raised.store(true, Ordering::Relaxed);
            // `A` and, from the second case on, `B` are known, and `C` or the chain is not.
            assert!(matches!(known.each_cannot(&all, check), Err(Stopped)));
        }
    }
}
