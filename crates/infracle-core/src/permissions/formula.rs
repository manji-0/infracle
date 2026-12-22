//! Propositional formulas over one SAT solver (docs/permissions.md, Decision 1).
//!
//! [`Sat`] is the whole interface to the solver: variables, clauses, a solve under assumptions,
//! and the value of a variable in the last model. [`Formula`] builds `and` and `or` gates on it
//! by the Tseitin encoding (each gate a variable equivalent to its inputs), folds constants and
//! shares equal gates. It can also write what it built as SMT-LIB 2: every gate as a
//! `define-fun` over the inputs, so another solver reads the formula itself, not the clauses.

use std::collections::HashMap;
use std::fmt::Write;

/// A literal in DIMACS form: variable `v` (from 1) is `v`, its negation `-v`.
pub type Lit = i32;

/// A SAT solver: what [`Formula`] needs of one, and no more.
pub trait Sat {
    /// A fresh variable.
    fn var(&mut self) -> Lit;
    fn clause(&mut self, lits: &[Lit]);
    /// Whether the clauses and the assumptions together are satisfiable.
    fn solve(&mut self, assumptions: &[Lit]) -> bool;
    /// The value of a literal in the model of the last satisfiable [`Sat::solve`].
    fn value(&self, lit: Lit) -> bool;
}

/// [`Sat`] on `batsat`, a CDCL solver in pure Rust (MIT).
#[derive(Default)]
pub struct Batsat {
    solver: batsat::BasicSolver,
    vars: Vec<batsat::Var>,
}

impl Batsat {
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

    fn solve(&mut self, assumptions: &[Lit]) -> bool {
        use batsat::SolverInterface;
        let a: Vec<batsat::Lit> = assumptions.iter().map(|&l| self.lit(l)).collect();
        // No budget is set, so the answer is never "unknown".
        self.solver.solve_limited(&a) == batsat::lbool::TRUE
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
    /// The `or` gates, then the `and` gates, by their sorted inputs.
    gates: [FxMap<Vec<Lit>, Lit>; 2],
    /// The SMT-LIB text so far, when it is asked for.
    smt: Option<String>,
}

impl<S: Sat> Formula<S> {
    pub fn new(mut sat: S, smt: bool) -> Self {
        let truth = sat.var();
        sat.clause(&[truth]);
        let smt = smt.then(|| format!("(set-logic QF_UF)\n(define-fun x{truth} () Bool true)\n"));
        Formula {
            sat,
            truth,
            gates: Default::default(),
            smt,
        }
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
        let v = self.sat.var();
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

    /// `and` when `conj`, else `or`: the unit of the operation is dropped, its zero decides.
    fn gate(&mut self, conj: bool, mut xs: Vec<Lit>) -> Lit {
        let (unit, zero) = if conj {
            (self.truth, -self.truth)
        } else {
            (-self.truth, self.truth)
        };
        xs.retain(|&x| x != unit);
        if xs.contains(&zero) {
            return zero;
        }
        xs.sort_unstable();
        xs.dedup();
        if xs.iter().any(|x| xs.contains(&-x)) {
            return zero;
        }
        match xs.len() {
            0 => return unit,
            1 => return xs[0],
            _ => {}
        }
        if let Some(&g) = self.gates[conj as usize].get(xs.as_slice()) {
            return g;
        }
        let g = self.sat.var();
        // conj: g -> x for each x, and (all x) -> g. disj: x -> g for each x, and g -> (some x).
        let s = if conj { 1 } else { -1 };
        for &x in &xs {
            self.sat.clause(&[-s * g, s * x]);
        }
        let mut last: Vec<Lit> = xs.iter().map(|&x| -s * x).collect();
        last.push(s * g);
        self.sat.clause(&last);
        if let Some(smt) = &mut self.smt {
            let args: Vec<String> = xs.iter().map(|&x| Self::term(x)).collect();
            let op = if conj { "and" } else { "or" };
            writeln!(smt, "(define-fun x{g} () Bool ({op} {}))", args.join(" ")).unwrap();
        }
        self.gates[conj as usize].insert(xs, g);
        g
    }

    /// Exactly one of `xs` is true.
    pub fn exactly_one(&mut self, xs: &[Lit]) {
        self.sat.clause(xs);
        for (i, &a) in xs.iter().enumerate() {
            for &b in &xs[i + 1..] {
                self.sat.clause(&[-a, -b]);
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

    /// Whether `goal` can be true. `note` says what is asked, in the SMT-LIB text.
    pub fn query(&mut self, goal: Lit, note: &str) -> bool {
        // A goal that is true needs a solve too: the values of a counterexample come from a
        // model.
        let sat = if goal == self.truth {
            self.sat.solve(&[])
        } else if goal == -self.truth {
            false
        } else {
            self.sat.solve(&[goal])
        };
        if let Some(smt) = &mut self.smt {
            let answer = if sat { "sat" } else { "unsat" };
            writeln!(
                smt,
                "; {note}: {answer}\n(push 1)\n(assert {})\n(check-sat)\n(pop 1)",
                Self::term(goal)
            )
            .unwrap();
        }
        sat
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
        assert!(f.query(g, "a and b"));
        assert!(f.value(a) && f.value(b));
        let h = f.and(vec![g, -a]);
        assert!(!f.query(h, "a and b and not a"));
    }

    #[test]
    fn exactly_one_is_one() {
        let mut f = Formula::new(Batsat::default(), true);
        let xs: Vec<Lit> = (0..3).map(|i| f.input(&format!("x{i}"))).collect();
        f.exactly_one(&xs);
        let two = f.and(vec![xs[0], xs[1]]);
        assert!(!f.query(two, "two"));
        let none = f.and(xs.iter().map(|&x| -x).collect());
        assert!(!f.query(none, "none"));
        assert!(f.query(xs[2], "the third"));
        let text = f.smt().unwrap();
        assert!(text.contains("(check-sat)") && text.contains("; the third: sat"));
    }
}
