//! Propositional formulas over one SAT solver (docs/permissions.md, Decision 1).
//!
//! [`Sat`] is the whole interface to the solver: variables, clauses, a solve under assumptions,
//! and the value of a variable in the last model. [`Formula`] builds `and` and `or` gates on it
//! by the Tseitin encoding (each gate a variable equivalent to its inputs), folds constants and
//! shares equal gates. It can also write what it built as SMT-LIB 2: every gate as a
//! `define-fun` over the inputs, so another solver reads the formula itself, not the clauses.

use crate::stop::{Stop, Stopped};
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::Write;

/// The literal that is true in every [`Formula`]: its first variable.
pub const TRUTH: Lit = 1;

/// A literal in DIMACS form: variable `v` (from 1) is `v`, its negation `-v`.
pub type Lit = i32;

/// A SAT solver: what [`Formula`] needs of one, and no more.
pub trait Sat {
    /// A fresh variable.
    fn var(&mut self) -> Lit;
    fn clause(&mut self, lits: &[Lit]);
    /// Whether the clauses and the assumptions together are satisfiable, or [`Stopped`] when the
    /// solve was given up before it found out.
    fn solve(&mut self, assumptions: &[Lit]) -> Result<bool, Stopped>;
    /// The value of a literal in the model of the last satisfiable [`Sat::solve`].
    fn value(&self, lit: Lit) -> bool;
}

/// [`Sat`] on `batsat`, a CDCL solver in pure Rust (MIT), with its default options.
#[derive(Default)]
pub struct Batsat {
    solver: batsat::BasicSolver,
    vars: Vec<batsat::Var>,
}

impl Batsat {
    /// A solver that gives up a solve once `stop` holds. batsat polls its `stop` callback before
    /// each decision; the callback reads the flag and the clock on the first poll and every 64th
    /// after it, so a solve stops within 64 decisions of the deadline. [`Stop::never`] installs no
    /// callback, so the solver is batsat's own and finds the same models.
    pub fn new(stop: &Stop) -> Self {
        let mut b = Batsat::default();
        if !stop.is_never() {
            let stop = stop.clone();
            let polls = Cell::new(0u32);
            let stopped = Cell::new(false);
            // Once it says stop it keeps saying so: batsat polls again after a search gives up,
            // and a "go on" there would restart the search.
            b.solver.cb_mut().set_stop(move || {
                let n = polls.get();
                polls.set(n.wrapping_add(1));
                if !stopped.get() && n.is_multiple_of(64) && stop.check().is_err() {
                    stopped.set(true);
                }
                stopped.get()
            });
        }
        b
    }

    fn lit(&self, l: Lit) -> batsat::Lit {
        let v = self.vars[l.unsigned_abs() as usize - 1];
        batsat::Lit::new(v, l > 0)
    }
}

impl Sat for Batsat {
    fn var(&mut self) -> Lit {
        use batsat::SolverInterface;
        let v = self.solver.new_var_default();
        self.vars.push(v);
        self.vars.len() as Lit
    }

    fn clause(&mut self, lits: &[Lit]) {
        use batsat::SolverInterface;
        let mut c: Vec<batsat::Lit> = lits.iter().map(|&l| self.lit(l)).collect();
        self.solver.add_clause_reuse(&mut c);
    }

    fn solve(&mut self, assumptions: &[Lit]) -> Result<bool, Stopped> {
        use batsat::SolverInterface;
        let a: Vec<batsat::Lit> = assumptions.iter().map(|&l| self.lit(l)).collect();
        // No budget is set, so the answer is "unknown" only when the stop callback gave up.
        let answer = self.solver.solve_limited(&a);
        if answer == batsat::lbool::TRUE {
            Ok(true)
        } else if answer == batsat::lbool::FALSE {
            Ok(false)
        } else {
            Err(Stopped)
        }
    }

    fn value(&self, l: Lit) -> bool {
        use batsat::SolverInterface;
        self.solver.value_lit(self.lit(l)) == batsat::lbool::TRUE
    }
}

/// FxHash (rustc's): a fast hash for maps that are only looked up, never iterated, so their
/// order cannot reach an output.
#[derive(Default, Clone, Copy)]
pub struct Fx(u64);

impl Fx {
    fn add(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

impl std::hash::Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for &w in words {
            self.add(u64::from_le_bytes(w));
        }
        for &b in rest {
            self.add(b as u64);
        }
    }
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64)
    }
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64)
    }
    fn write_i32(&mut self, i: i32) {
        self.add(i as u32 as u64)
    }
    fn write_u64(&mut self, i: u64) {
        self.add(i)
    }
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64)
    }
}

/// A map hashed by [`Fx`]: look it up, never iterate it.
pub type FxMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<Fx>>;

/// Gates over a [`Sat`], with constants folded and equal gates shared.
pub struct Formula<S: Sat> {
    sat: S,
    /// The literal that is always true.
    truth: Lit,
    /// The `or` gates, then the `and` gates, by their sorted inputs: those of two inputs, which
    /// are most of what is asked, and those of more.
    pairs: [FxMap<(Lit, Lit), Lit>; 2],
    gates: [FxMap<Vec<Lit>, Lit>; 2],
    /// The SMT-LIB text so far, when it is asked for.
    smt: Option<String>,
    /// How many variables and clauses there are.
    vars: Lit,
    clauses: usize,
    second: Option<Second<S>>,
}

/// A solver beside that of a [`Formula`], with the same clauses. What it is asked adds no variable,
/// no clause and no solve to the first, whose models stay the ones they were.
struct Second<S> {
    sat: S,
    /// Its variable for each of the formula's.
    of: Vec<Lit>,
    /// The clauses it does not have yet, 0 after each.
    waiting: Vec<Lit>,
}

impl<S: Sat> Formula<S> {
    pub fn new(mut sat: S, smt: bool) -> Self {
        let truth = sat.var();
        sat.clause(&[truth]);
        assert_eq!(truth, TRUTH, "the first variable of the solver");
        let smt = smt.then(|| format!("(set-logic QF_UF)\n(define-fun x{truth} () Bool true)\n"));
        Formula {
            sat,
            truth,
            pairs: Default::default(),
            gates: Default::default(),
            smt,
            vars: truth,
            clauses: 1,
            second: None,
        }
    }

    /// Lets [`Formula::some_turns_on`] be asked, of `sat`. Called before anything is built.
    pub fn with_second(mut self, sat: S) -> Self {
        assert_eq!(self.vars, self.truth, "nothing is built yet");
        self.second = Some(Second {
            sat,
            of: Vec::new(),
            waiting: vec![self.truth, 0],
        });
        self
    }

    /// How many clauses the solver was given.
    pub fn clauses(&self) -> usize {
        self.clauses
    }

    fn var(&mut self) -> Lit {
        self.vars = self.sat.var();
        self.vars
    }

    fn clause(&mut self, lits: &[Lit]) {
        self.sat.clause(lits);
        self.clauses += 1;
        if let Some(second) = &mut self.second {
            second.waiting.extend_from_slice(lits);
            second.waiting.push(0);
        }
    }

    /// Whether, for some choice of the inputs, `new` is true and `old` is not, for one of the
    /// `(new, old)`. Asked of the second solver ([`Formula::with_second`]).
    pub fn some_turns_on(&mut self, pairs: &[(Lit, Lit)]) -> Result<bool, Stopped> {
        let second = self.second.as_mut().expect("a second solver");
        while second.of.len() < self.vars as usize {
            let v = second.sat.var();
            second.of.push(v);
        }
        let of = &second.of;
        let to = |l: Lit| of[l.unsigned_abs() as usize - 1] * l.signum();
        for clause in second.waiting.split(|&l| l == 0).filter(|c| !c.is_empty()) {
            let clause: Vec<Lit> = clause.iter().map(|&l| to(l)).collect();
            second.sat.clause(&clause);
        }
        second.waiting.clear();
        // `ask` says that one of the pairs does; no later question assumes it.
        let ask = second.sat.var();
        let mut some = vec![-ask];
        for &(new, old) in pairs {
            let does = second.sat.var();
            second.sat.clause(&[-does, to(new)]);
            second.sat.clause(&[-does, -to(old)]);
            some.push(does);
        }
        second.sat.clause(&some);
        second.sat.solve(&[ask])
    }

    pub fn truth(&self) -> Lit {
        self.truth
    }

    pub fn falsity(&self) -> Lit {
        -self.truth
    }

    pub fn is_const(&self, l: Lit) -> bool {
        l.abs() == self.truth
    }

    /// The SMT-LIB text of everything built and asked so far.
    pub fn smt(&self) -> Option<&str> {
        self.smt.as_deref()
    }

    fn term(l: Lit) -> String {
        if l > 0 {
            format!("x{l}")
        } else {
            format!("(not x{})", -l)
        }
    }

    /// A free variable. `note` says what it stands for in the SMT-LIB text.
    pub fn input(&mut self, note: &str) -> Lit {
        let v = self.var();
        if let Some(smt) = &mut self.smt {
            writeln!(smt, "(declare-const x{v} Bool) ; {note}").unwrap();
        }
        v
    }

    pub fn not(&self, l: Lit) -> Lit {
        -l
    }

    pub fn and(&mut self, xs: Vec<Lit>) -> Lit {
        self.gate(true, xs)
    }

    pub fn or(&mut self, xs: Vec<Lit>) -> Lit {
        self.gate(false, xs)
    }

    /// [`Formula::and`] of two literals.
    pub fn both(&mut self, x: Lit, y: Lit) -> Lit {
        self.pair(true, x, y)
    }

    /// [`Formula::or`] of two literals.
    pub fn either(&mut self, x: Lit, y: Lit) -> Lit {
        self.pair(false, x, y)
    }

    /// At least `k` of `xs`.
    pub fn at_least(&mut self, k: usize, mut xs: Vec<Lit>) -> Lit {
        let given = xs.iter().filter(|&&x| x == self.truth).count();
        let k = k.saturating_sub(given);
        xs.retain(|&x| !self.is_const(x));
        if k == 0 {
            return self.truth;
        }
        if k > xs.len() {
            return -self.truth;
        }
        if k == xs.len() {
            return self.and(xs);
        }
        // `reached[j]`: at least j + 1 of those read so far.
        let mut reached = vec![-self.truth; k];
        for x in xs {
            for j in (0..k).rev() {
                let one_more = match j {
                    0 => x,
                    _ => self.both(reached[j - 1], x),
                };
                reached[j] = self.either(reached[j], one_more);
            }
        }
        reached[k - 1]
    }

    /// The literal that leaves an operation as it is, and the one that decides it.
    fn unit_and_zero(&self, conj: bool) -> (Lit, Lit) {
        if conj {
            (self.truth, -self.truth)
        } else {
            (-self.truth, self.truth)
        }
    }

    /// What [`Formula::gate`] gives for two literals.
    fn pair(&mut self, conj: bool, x: Lit, y: Lit) -> Lit {
        let (unit, zero) = self.unit_and_zero(conj);
        if x == zero || y == zero || x == -y {
            return zero;
        }
        if x == unit || x == y {
            return y;
        }
        if y == unit {
            return x;
        }
        let key = (x.min(y), x.max(y));
        if let Some(&g) = self.pairs[conj as usize].get(&key) {
            return g;
        }
        let g = self.build(conj, &[key.0, key.1]);
        self.pairs[conj as usize].insert(key, g);
        g
    }

    /// `and` when `conj`, else `or`: the unit of the operation is dropped, its zero decides.
    fn gate(&mut self, conj: bool, mut xs: Vec<Lit>) -> Lit {
        let (unit, zero) = self.unit_and_zero(conj);
        xs.retain(|&x| x != unit);
        if xs.contains(&zero) {
            return zero;
        }
        xs.sort_unstable();
        xs.dedup();
        // Sorted, the negated literals come first.
        let (negated, plain) = xs.split_at(xs.partition_point(|&x| x < 0));
        if negated.iter().any(|x| plain.binary_search(&-x).is_ok()) {
            return zero;
        }
        match xs[..] {
            [] => return unit,
            [x] => return x,
            [x, y] => return self.pair(conj, x, y),
            _ => {}
        }
        if let Some(&g) = self.gates[conj as usize].get(xs.as_slice()) {
            return g;
        }
        let g = self.build(conj, &xs);
        self.gates[conj as usize].insert(xs, g);
        g
    }

    /// The variable, the clauses and the text of a new gate over `xs`, sorted.
    fn build(&mut self, conj: bool, xs: &[Lit]) -> Lit {
        let g = self.var();
        // conj: g -> x for each x, and (all x) -> g. disj: x -> g for each x, and g -> (some x).
        let s = if conj { 1 } else { -1 };
        for &x in xs {
            self.clause(&[-s * g, s * x]);
        }
        let mut last: Vec<Lit> = xs.iter().map(|&x| -s * x).collect();
        last.push(s * g);
        self.clause(&last);
        if let Some(smt) = &mut self.smt {
            let args: Vec<String> = xs.iter().map(|&x| Self::term(x)).collect();
            let op = if conj { "and" } else { "or" };
            writeln!(smt, "(define-fun x{g} () Bool ({op} {}))", args.join(" ")).unwrap();
        }
        g
    }

    /// Exactly one of `xs` is true.
    pub fn exactly_one(&mut self, xs: &[Lit]) {
        self.clause(xs);
        for (i, &a) in xs.iter().enumerate() {
            for &b in &xs[i + 1..] {
                self.clause(&[-a, -b]);
            }
        }
        if let Some(smt) = &mut self.smt {
            let args: Vec<String> = xs.iter().map(|&x| Self::term(x)).collect();
            writeln!(smt, "(assert (or {}))", args.join(" ")).unwrap();
            for (i, &a) in xs.iter().enumerate() {
                for &b in &xs[i + 1..] {
                    writeln!(smt, "(assert (not (and x{a} x{b})))").unwrap();
                }
            }
        }
    }

    /// Whether `goal` can be true. `note` says what is asked, in the SMT-LIB text. A stopped
    /// solve writes nothing.
    pub fn query(&mut self, goal: Lit, note: &str) -> Result<bool, Stopped> {
        // A goal that is true needs a solve too: the values of a counterexample come from a
        // model.
        let sat = if goal == self.truth {
            self.sat.solve(&[])?
        } else if goal == -self.truth {
            false
        } else {
            self.sat.solve(&[goal])?
        };
        self.record(goal, note, sat);
        Ok(sat)
    }

    /// Whether `goal` can be true, with no model kept: a constant goal is answered without a
    /// solve. Written as [`Formula::query`] writes.
    pub fn decide(&mut self, goal: Lit, note: &str) -> Result<bool, Stopped> {
        let sat = if self.is_const(goal) {
            goal == self.truth
        } else {
            self.sat.solve(&[goal])?
        };
        self.record(goal, note, sat);
        Ok(sat)
    }

    /// Writes the query of `goal` with the answer the CLI took for it, without a solve: for an
    /// answer read from a model or settled by another query (each such record is a query z3
    /// can check on its own).
    pub fn record(&mut self, goal: Lit, note: &str, sat: bool) {
        if let Some(smt) = &mut self.smt {
            let answer = if sat { "sat" } else { "unsat" };
            writeln!(
                smt,
                "; {note}: {answer}\n(push 1)\n(assert {})\n(check-sat)\n(pop 1)",
                Self::term(goal)
            )
            .unwrap();
        }
    }

    /// A comment line in the SMT-LIB text.
    pub fn comment(&mut self, text: &str) {
        if let Some(smt) = &mut self.smt {
            writeln!(smt, "; {text}").unwrap();
        }
    }

    /// The value of `l` in the model of the last query that was satisfiable.
    pub fn value(&self, l: Lit) -> bool {
        if l == self.truth {
            true
        } else if l == -self.truth {
            false
        } else {
            self.sat.value(l)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_fold_constants_and_share() {
        let mut f = Formula::new(Batsat::default(), false);
        let (t, n) = (f.truth(), f.falsity());
        let a = f.input("a");
        let b = f.input("b");
        assert_eq!(f.and(vec![]), t);
        assert_eq!(f.or(vec![]), n);
        assert_eq!(f.and(vec![a, t]), a);
        assert_eq!(f.and(vec![a, n]), n);
        assert_eq!(f.or(vec![a, -a]), t);
        assert_eq!(f.and(vec![a, -a]), n);
        let g = f.and(vec![a, b]);
        assert_eq!(f.and(vec![b, a, a]), g);
        // Two literals give what a list of them gives, constants and equal ones too.
        for x in [t, n, a, -a, b, -b] {
            for y in [t, n, a, -a, b, -b] {
                let (both, either) = (f.both(x, y), f.either(x, y));
                assert_eq!(f.and(vec![x, y]), both, "{x} {y}");
                assert_eq!(f.or(vec![y, t, x]), t);
                assert_eq!(f.or(vec![y, n, x]), either, "{x} {y}");
                assert_eq!(f.and(vec![y, t, x, x]), both, "{x} {y}");
            }
        }
        assert_eq!(f.query(g, "a and b"), Ok(true));
        assert!(f.value(a) && f.value(b));
        let h = f.and(vec![g, -a]);
        assert_eq!(f.query(h, "a and b and not a"), Ok(false));
    }

    #[test]
    fn at_least_counts() {
        for n in 0..5usize {
            for k in 0..=n + 1 {
                for values in 0u32..1 << n {
                    let mut f = Formula::new(Batsat::new(&Stop::never()), false);
                    let xs: Vec<Lit> = (0..n).map(|_| f.input("x")).collect();
                    let (truth, falsity) = (f.truth(), f.falsity());
                    // A constant of each kind beside them.
                    let all = [&xs[..], &[truth, falsity]].concat();
                    let g = f.at_least(k + 1, all);
                    let set = |(i, &x): (usize, &Lit)| if values >> i & 1 == 1 { x } else { -x };
                    let mut asked: Vec<Lit> = xs.iter().enumerate().map(set).collect();
                    asked.push(g);
                    let asked = f.and(asked);
                    assert_eq!(
                        f.query(asked, "").unwrap(),
                        values.count_ones() as usize >= k,
                        "{n} {k} {values:b}"
                    );
                }
            }
        }
    }

    #[test]
    fn exactly_one_is_one() {
        let mut f = Formula::new(Batsat::default(), true);
        let xs: Vec<Lit> = (0..3).map(|i| f.input(&format!("x{i}"))).collect();
        f.exactly_one(&xs);
        let two = f.and(vec![xs[0], xs[1]]);
        assert_eq!(f.query(two, "two"), Ok(false));
        let none = f.and(xs.iter().map(|&x| -x).collect());
        assert_eq!(f.query(none, "none"), Ok(false));
        assert_eq!(f.query(xs[2], "the third"), Ok(true));
        let text = f.smt().unwrap();
        assert!(text.contains("(check-sat)") && text.contains("; the third: sat"));
    }

    /// `pigeons` pigeons in one hole fewer: unsatisfiable, and CDCL takes exponential time to
    /// find out. The goal is the conjunction of the constraints.
    /// The second solver has every clause, those that came after its last question too, and what it
    /// is asked leaves the first's variables and text as they were.
    #[test]
    fn the_second_solver_answers_beside_the_first() {
        let mut f = Formula::new(Batsat::default(), true).with_second(Batsat::default());
        let (a, b) = (f.input("a"), f.input("b"));
        let both = f.both(a, b);
        assert!(f.some_turns_on(&[(both, both), (a, both)]).unwrap());
        assert!(!f.some_turns_on(&[(both, a), (both, b)]).unwrap());
        assert!(!f.some_turns_on(&[]).unwrap());
        assert!(!f.some_turns_on(&[(a, f.truth())]).unwrap());
        f.exactly_one(&[a, b]);
        assert!(!f.some_turns_on(&[(both, f.falsity())]).unwrap());
        assert!(f.some_turns_on(&[(a, b)]).unwrap());
        let text = f.smt().unwrap().to_string();
        assert!(!text.contains("x5") && f.input("c") == 5, "{text}");
        assert!(f.query(a, "a").unwrap() && f.value(a) && !f.value(b));
    }

    fn pigeonhole(f: &mut Formula<Batsat>, pigeons: usize) -> Lit {
        let holes = pigeons - 1;
        let p: Vec<Vec<Lit>> = (0..pigeons)
            .map(|i| (0..holes).map(|j| f.input(&format!("p{i}h{j}"))).collect())
            .collect();
        let mut all: Vec<Lit> = p.iter().map(|row| f.or(row.clone())).collect();
        for j in 0..holes {
            let hole: Vec<Lit> = p.iter().map(|row| row[j]).collect();
            for a in 0..pigeons {
                for b in a + 1..pigeons {
                    let both = f.and(vec![hole[a], hole[b]]);
                    all.push(-both);
                }
            }
        }
        f.and(all)
    }

    #[test]
    fn a_solve_gives_up_at_the_deadline_and_says_so() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let start = Instant::now();
        let stop = Stop::new(
            Some(start + Duration::from_millis(100)),
            Arc::new(AtomicBool::new(false)),
        );
        let mut f = Formula::new(Batsat::new(&stop), true);
        let goal = pigeonhole(&mut f, 13);
        assert_eq!(f.query(goal, "pigeons"), Err(Stopped));
        let took = start.elapsed();
        assert!(took < Duration::from_secs(5), "{took:?}");
        // A stopped query writes no answer.
        assert!(!f.smt().unwrap().contains("; pigeons:"));
    }

    #[test]
    fn a_raised_flag_stops_even_an_easy_solve_and_never_stops_none() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        let raised = Stop::new(None, Arc::new(AtomicBool::new(true)));
        let mut f = Formula::new(Batsat::new(&raised), false);
        let a = f.input("a");
        assert_eq!(f.query(a, "a"), Err(Stopped));
        // A constant goal needs no solve; a true one does, for its model.
        assert_eq!(f.query(f.falsity(), "false"), Ok(false));
        assert_eq!(f.query(f.truth(), "true"), Err(Stopped));
        let mut free = Formula::new(Batsat::new(&Stop::never()), false);
        let a = free.input("a");
        assert_eq!(free.query(a, "a"), Ok(true));
    }
}
