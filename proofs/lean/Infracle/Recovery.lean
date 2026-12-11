/-!
# Recovery times (docs/rto.md, docs/formal.md "RTO")

The recovery time `T` of every node, as `Solver::solve` in `crates/infracle-core/src/recovery.rs`
computes it, row by row:

| node | `T` |
|---|---|
| domain | max of its own repair and its parents |
| component | max of `base` (its own repair, its domains, its hard requires) and, for every lost role it belongs to, the restore onto it |
| role (k-of-n) | max of the k-th smallest member and its hard requires; `Never` with fewer than k members |
| role (failover) | max of `min(T(primary), min over standbys (T(s) + switchover))` and its hard requires, over the members that hold the data |
| service | max of its hard requires; 0 with none |
| network, link | max of its own repair (if it has an event), its domains and its `partOf` parent |
| flow | min over paths of the max over the path's elements; `Never` with no path |

The restore of a lost role `r` onto a member is `min over usable backups b (max(base, T(b)) +
restore(b))`: it starts once both the member and the backup are up (P32, audit D3). `T(b)` is
worked out with `r` active. While `r` is active, a restore of `r` that is reached again is
`Never` (the Rust `active` set). Which members a failover role may promote (those that hold the
data: audit D1, D2) is fixed by the scenario, so it is part of the structure, not an input. The structure without restores is acyclic and is written as a list of gates in
topological order (`Net`), as in `Infracle/Circuit.lean`. Restores are the one way back up the
order; they are an environment `Fin k → List (Time × Time)`, each usable backup's up time and
restore time, that `Model.solve` builds by recursion on the number of roles not yet active.

Times are natural numbers or `never` (`Time`). The Rust uses exact non-negative rationals; see
`proofs/lean/README.md` for why `Nat` is enough.

Main results:

* `Model.time_mono`: `T` is monotone in every repair and restore input.
* `Example`: the restore onto a member waits for the member (audit D3), and a failover role
  promotes only members that hold the data (audit D1, D2).
* `Model.sandwich`, `judge_met_sound`, `judge_unmet_sound`, `judge_waiting_undecided`: `judge`'s
  two runs bound every admissible assignment, so `Met` and `Unmet` are sound.
* `Model.late_mono`: `judge`'s `Waiting` pivot reads a function monotone in the never-set.
* `Model.solve_fuel`: the recursion's fuel never runs out before every role is active, so its
  out-of-fuel case is never the answer.
-/

namespace Infracle.Recovery

/-! ## Time -/

/-- A time in whole units, or never. The Rust `Time`. -/
inductive Time where
  | fin (t : Nat)
  | never
  deriving DecidableEq, Repr

namespace Time

/-- `never` is the top; `fin` is ordered as `Nat`. -/
protected def le : Time → Time → Prop
  | _, never => True
  | never, fin _ => False
  | fin a, fin b => a ≤ b

instance : LE Time := ⟨Time.le⟩

instance decLe : (a b : Time) → Decidable (a ≤ b)
  | fin _, never => isTrue trivial
  | never, never => isTrue trivial
  | never, fin _ => isFalse id
  | fin a, fin b => inferInstanceAs (Decidable (a ≤ b))

@[simp] theorem le_never (a : Time) : a ≤ never := by cases a <;> exact trivial
@[simp] theorem at_le_at {a b : Nat} : fin a ≤ fin b ↔ a ≤ b := Iff.rfl
@[simp] theorem not_never_le_at (a : Nat) : ¬ never ≤ fin a := id

theorem zero_le (a : Time) : fin 0 ≤ a := by
  cases a <;> simp

theorem le_refl (a : Time) : a ≤ a := by
  cases a <;> simp

theorem le_trans {a b c : Time} : a ≤ b → b ≤ c → a ≤ c := by
  cases a <;> cases b <;> cases c <;> simp <;> omega

theorem le_total (a b : Time) : a ≤ b ∨ b ≤ a := by
  cases a <;> cases b <;> simp <;> omega

/-- The later of two times (`largest` keeps the larger). -/
protected def max (a b : Time) : Time := if a ≤ b then b else a

/-- The earlier of two times. -/
protected def min (a b : Time) : Time := if a ≤ b then a else b

/-- `Time + Time`, `never` absorbing: the Rust `plus` and the restore sum in `restoration`. -/
protected def add : Time → Time → Time
  | fin a, fin b => fin (a + b)
  | _, _ => never

theorem max_le_iff {a b c : Time} : a.max b ≤ c ↔ a ≤ c ∧ b ≤ c := by
  unfold Time.max
  split
  · exact ⟨fun h => ⟨le_trans ‹_› h, h⟩, fun h => h.2⟩
  · rename_i h
    exact ⟨fun hc => ⟨hc, le_trans ((le_total a b).resolve_left h) hc⟩, fun hc => hc.1⟩

theorem le_max_left (a b : Time) : a ≤ a.max b := (max_le_iff.1 (le_refl _)).1
theorem le_max_right (a b : Time) : b ≤ a.max b := (max_le_iff.1 (le_refl _)).2

theorem max_mono {a b c d : Time} (h₁ : a ≤ c) (h₂ : b ≤ d) : a.max b ≤ c.max d :=
  max_le_iff.2 ⟨le_trans h₁ (le_max_left _ _), le_trans h₂ (le_max_right _ _)⟩

theorem le_min_iff {a b c : Time} : c ≤ a.min b ↔ c ≤ a ∧ c ≤ b := by
  unfold Time.min
  split
  · exact ⟨fun h => ⟨h, le_trans h ‹_›⟩, fun h => h.1⟩
  · rename_i h
    exact ⟨fun hc => ⟨le_trans hc ((le_total a b).resolve_left h), hc⟩, fun hc => hc.2⟩

theorem min_le_left (a b : Time) : a.min b ≤ a := (le_min_iff.1 (le_refl _)).1
theorem min_le_right (a b : Time) : a.min b ≤ b := (le_min_iff.1 (le_refl _)).2

theorem min_mono {a b c d : Time} (h₁ : a ≤ c) (h₂ : b ≤ d) : a.min b ≤ c.min d :=
  le_min_iff.2 ⟨le_trans (min_le_left _ _) h₁, le_trans (min_le_right _ _) h₂⟩

theorem add_mono {a b c d : Time} : a ≤ c → b ≤ d → a.add b ≤ c.add d := by
  cases a <;> cases b <;> cases c <;> cases d <;> simp [Time.add] <;> omega

end Time

open Time

/-! ## Lists of times -/

/-- The latest of a list, 0 for none: `largest`, which starts from 0. -/
def maxList : List Time → Time
  | [] => fin 0
  | a :: l => a.max (maxList l)

/-- The earliest of a list, `never` for none: `flow` and `restoration`, which start from
`Never`, and `failover`'s standbys. -/
def minList : List Time → Time
  | [] => never
  | a :: l => a.min (minList l)

/-- Two lists of the same length, the first pointwise no later. -/
inductive LeList : List Time → List Time → Prop
  | nil : LeList [] []
  | cons {a b : Time} {as bs : List Time} : a ≤ b → LeList as bs → LeList (a :: as) (b :: bs)

theorem LeList.append {as bs cs ds : List Time} (h₁ : LeList as bs) (h₂ : LeList cs ds) :
    LeList (as ++ cs) (bs ++ ds) := by
  induction h₁ with
  | nil => exact h₂
  | cons h _ ih => exact .cons h ih

theorem LeList.map {α : Type} {f g : α → Time} (h : ∀ a, f a ≤ g a) :
    ∀ l : List α, LeList (l.map f) (l.map g)
  | [] => .nil
  | a :: l => .cons (h a) (LeList.map h l)

theorem maxList_mono {as bs : List Time} (h : LeList as bs) : maxList as ≤ maxList bs := by
  induction h with
  | nil => exact le_refl _
  | cons h _ ih => exact max_mono h ih

theorem minList_mono {as bs : List Time} (h : LeList as bs) : minList as ≤ minList bs := by
  induction h with
  | nil => exact le_refl _
  | cons h _ ih => exact min_mono h ih

/-- The restore options of a role: for each usable backup, when it is up and how long its
restore takes (`backups_up` and `Restore::time`). -/
abbrev Opts := List (Time × Time)

/-- Two option lists of the same length, the first pointwise no later in both parts. -/
inductive LeOpts : Opts → Opts → Prop
  | nil : LeOpts [] []
  | cons {a b : Time × Time} {o o' : Opts} : a.1 ≤ b.1 ∧ a.2 ≤ b.2 → LeOpts o o' →
      LeOpts (a :: o) (b :: o')

theorem LeOpts.refl : ∀ o : Opts, LeOpts o o
  | [] => .nil
  | _ :: o => .cons ⟨le_refl _, le_refl _⟩ (LeOpts.refl o)

/-- `restore_onto`: the earliest end of a restore onto a member up at `base`. Each starts once
both the member and the backup are up; `never` with no option. -/
def onto (base : Time) (o : Opts) : Time :=
  minList (o.map fun b => (base.max b.1).add b.2)

theorem onto_mono {base base' : Time} {o o' : Opts} (hb : base ≤ base') (ho : LeOpts o o') :
    onto base o ≤ onto base' o' := by
  unfold onto
  apply minList_mono
  induction ho with
  | nil => exact .nil
  | cons h _ ih => exact .cons (add_mono (max_mono hb h.1) h.2) ih

/-- The `k`-element sublists of a list, in order. -/
def choose {α : Type} : Nat → List α → List (List α)
  | 0, _ => [[]]
  | _ + 1, [] => []
  | k + 1, a :: l => (choose k l).map (a :: ·) ++ choose (k + 1) l

theorem choose_map {α β : Type} (f : α → β) :
    ∀ (k : Nat) (l : List α), choose k (l.map f) = (choose k l).map (·.map f)
  | 0, _ => by simp [choose]
  | _ + 1, [] => rfl
  | k + 1, a :: l => by
    simp only [List.map_cons, choose, List.map_append, List.map_map, choose_map f k l,
      choose_map f (k + 1) l]
    rfl

/-- The `k`-th smallest of a list: the earliest time by which some `k` of them are all back,
i.e. the least, over `k`-element sublists, of their latest. `never` when the list has fewer
than `k` elements, as the Rust `nth(needs - 1).unwrap_or(Never)` after sorting. -/
def kth (k : Nat) (xs : List Time) : Time := minList ((choose k xs).map maxList)

theorem kth_map_mono {α : Type} (k : Nat) (l : List α) {f g : α → Time}
    (h : ∀ a, f a ≤ g a) : kth k (l.map f) ≤ kth k (l.map g) := by
  unfold kth
  rw [choose_map, choose_map, List.map_map, List.map_map]
  exact minList_mono (LeList.map (fun s => maxList_mono (LeList.map h s)) _)

/-! ## The structure -/

/-- How a role picks among its members (`Node::Role` in `solve`). -/
inductive Pick (n : Nat) where
  /-- `needs k` over `members`: the `k`-th smallest member. -/
  | kOfN (k : Nat) (members : List (Fin n))
  /-- `mode: "failover"`: the primary, or a standby `switchover` after it is up (`failover`).
  Only members that hold the data are listed (`can_serve`): `none` for a primary that came back
  empty, and no standby for `replication: "none"` while the primary kept its copy. -/
  | failover (primary : Option (Fin n)) (standbys : List (Fin n)) (switchover : Nat)

/-- A node after `n` earlier nodes, in a model with `k` roles. `E` is the type of basic events.
Each constructor is one row of `solve`; `inputs` lists the nodes the row takes the max over. -/
inductive Gate (E : Type) (k n : Nat) where
  /-- `Node::Domain`: own repair, parent domains. -/
  | domain (e : E) (parents : List (Fin n))
  /-- `Node::Component`: own repair, placement and hard `requires`, and the restores of the lost
  roles it is a member of. -/
  | component (e : E) (inputs : List (Fin n)) (lost : List (Fin k))
  /-- `Node::Role`: the member pick, and hard `requires`. -/
  | role (pick : Pick n) (hard : List (Fin n))
  /-- `Node::Service`: hard `requires`. -/
  | service (hard : List (Fin n))
  /-- `Node::Network`: own repair when it has an event, placement and `partOf`. -/
  | network (e : Option E) (inputs : List (Fin n))
  /-- `Node::Link`: own repair and placement. -/
  | link (e : E) (placed : List (Fin n))
  /-- `Node::Flow`: each path is a list of elements. -/
  | flow (paths : List (List (Fin n)))
  /-- `Node::Scenario` and `Node::Firewall`: always 0. -/
  | zero

/-- A model of `n` nodes in topological order, with `k` roles. -/
inductive Net (E : Type) (k : Nat) : Nat → Type where
  | empty : Net E k 0
  | push {n : Nat} (c : Net E k n) (g : Gate E k n) : Net E k (n + 1)

def Pick.time {n : Nat} (σ : Fin n → Time) : Pick n → Time
  | .kOfN k members => kth k (members.map σ)
  | .failover p standbys sw =>
    ((p.map σ).getD never).min (minList (standbys.map fun s => (σ s).add (fin sw)))

/-- One row of `solve`: the time of a node given the repair inputs `ρ`, the restore options `R`
of the roles, and the times `σ` of the earlier nodes. -/
def Gate.time {E : Type} {k n : Nat} (ρ : E → Time) (R : Fin k → Opts) (σ : Fin n → Time) :
    Gate E k n → Time
  | .domain e parents => maxList (ρ e :: parents.map σ)
  | .component e inputs lost =>
    let base := maxList (ρ e :: inputs.map σ)
    maxList (base :: lost.map fun r => onto base (R r))
  | .role pick hard => maxList (pick.time σ :: hard.map σ)
  | .service hard => maxList (hard.map σ)
  | .network e inputs => maxList (e.toList.map ρ ++ inputs.map σ)
  | .link e placed => maxList (ρ e :: placed.map σ)
  | .flow paths => minList (paths.map fun p => maxList (p.map σ))
  | .zero => fin 0

/-- The time of every node, given the repairs and the restore times of the roles. -/
def Net.eval {E : Type} {k : Nat} (ρ : E → Time) (R : Fin k → Opts) :
    ∀ {n : Nat}, Net E k n → Fin n → Time
  | _, .empty => fun i => i.elim0
  | _, @Net.push _ _ n c g => fun i =>
      if h : i.val < n then eval ρ R c ⟨i.val, h⟩ else g.time ρ R (eval ρ R c)

theorem Pick.time_mono {n : Nat} {σ σ' : Fin n → Time} (h : ∀ j, σ j ≤ σ' j) :
    ∀ p : Pick n, p.time σ ≤ p.time σ'
  | .kOfN k members => kth_map_mono k members h
  | .failover p standbys _ =>
    min_mono (by cases p <;> simp [h, le_refl])
      (minList_mono (LeList.map (fun s => add_mono (h s) (le_refl _)) standbys))

theorem Gate.time_mono {E : Type} {k n : Nat} {ρ ρ' : E → Time} {R R' : Fin k → Opts}
    {σ σ' : Fin n → Time} (hρ : ∀ e, ρ e ≤ ρ' e) (hR : ∀ r, LeOpts (R r) (R' r))
    (hσ : ∀ j, σ j ≤ σ' j) : ∀ g : Gate E k n, g.time ρ R σ ≤ g.time ρ' R' σ'
  | .domain e parents => maxList_mono (.cons (hρ e) (LeList.map hσ parents))
  | .component e inputs lost => by
    have hb := maxList_mono (.cons (hρ e) (LeList.map hσ inputs))
    exact maxList_mono (.cons hb (LeList.map (fun r => onto_mono hb (hR r)) lost))
  | .role pick hard => maxList_mono (.cons (pick.time_mono hσ) (LeList.map hσ hard))
  | .service hard => maxList_mono (LeList.map hσ hard)
  | .network e inputs => maxList_mono ((LeList.map hρ e.toList).append (LeList.map hσ inputs))
  | .link e placed => maxList_mono (.cons (hρ e) (LeList.map hσ placed))
  | .flow paths =>
    minList_mono (LeList.map (fun p => maxList_mono (LeList.map hσ p)) paths)
  | .zero => le_refl _

/-- Later repairs and later restores never make a node earlier, for a fixed structure. -/
theorem Net.eval_mono {E : Type} {k : Nat} {ρ ρ' : E → Time} {R R' : Fin k → Opts}
    (hρ : ∀ e, ρ e ≤ ρ' e) (hR : ∀ r, LeOpts (R r) (R' r)) :
    ∀ {n : Nat} (c : Net E k n) (i : Fin n), c.eval ρ R i ≤ c.eval ρ' R' i
  | _, .empty, i => i.elim0
  | _, @Net.push _ _ n c g, i => by
    simp only [Net.eval]
    split
    · exact eval_mono hρ hR c _
    · exact g.time_mono hρ hR (eval_mono hρ hR c)

/-! ## Restores and the active set -/

/-- A model: the structure, and the usable backups of each role (`loss::usable_backups`). Only
the backups of lost roles are read, since only a lost role appears in a component's `lost`. -/
structure Model (E : Type) (k N : Nat) where
  net : Net E k N
  backups : Fin k → List (Fin N)

/-- The inputs: when each basic event is repaired (0 for one that did not fail), and how long a
restore from the backup fin each node takes once it is up (`Restore::time`). -/
structure Inputs (E : Type) (N : Nat) where
  repair : E → Time
  restore : Fin N → Time

/-- Pointwise order on inputs. -/
instance {E : Type} {N : Nat} : LE (Inputs E N) :=
  ⟨fun x y => (∀ e, x.repair e ≤ y.repair e) ∧ ∀ b, x.restore b ≤ y.restore b⟩

/-- `A` with role `r` made active. -/
def activate {k : Nat} (A : Fin k → Bool) (r : Fin k) : Fin k → Bool :=
  fun s => A s || decide (s = r)

namespace Model

variable {E : Type} {k N : Nat}

/-- `restoration`: the restore options of `r`, given `T`, the times of the nodes for each
active set. None when `r` is active already: a restore that waits on itself is `never`.
Otherwise each usable backup with the time it is up, worked out with `r` active, and its
restore time. -/
def restoration (M : Model E k N) (x : Inputs E N) (T : (Fin k → Bool) → Fin N → Time)
    (A : Fin k → Bool) (r : Fin k) : Opts :=
  if A r then []
  else (M.backups r).map fun b => (T (activate A r) b, x.restore b)

/-- `solve` with the active set `A` and `fuel` levels of restore left. With no fuel every
restore is `never`; `solve_fuel` shows that enough fuel makes this case unreachable. -/
def solve (M : Model E k N) (x : Inputs E N) : Nat → (Fin k → Bool) → Fin N → Time
  | 0, _ => M.net.eval x.repair fun _ => []
  | f + 1, A => M.net.eval x.repair (M.restoration x (M.solve x f) A)

/-- The recovery time of every node: no role active, one level of fuel per role. -/
def time (M : Model E k N) (x : Inputs E N) : Fin N → Time :=
  M.solve x k fun _ => false

/-- Monotonicity at every fuel and active set. The cut ("a restore that waits on itself is
`never`") depends on the active set only, never on a time, so it cannot break monotonicity. -/
theorem solve_mono (M : Model E k N) {x y : Inputs E N} (h : x ≤ y) :
    ∀ (f : Nat) (A : Fin k → Bool) (i : Fin N), M.solve x f A i ≤ M.solve y f A i
  | 0, _, i => Net.eval_mono h.1 (fun _ => .nil) _ i
  | f + 1, A, i => by
    refine Net.eval_mono h.1 (fun r => ?_) _ i
    unfold restoration
    split
    · exact .nil
    · induction M.backups r with
      | nil => exact .nil
      | cons b _ ih => exact .cons ⟨solve_mono M h f _ b, h.2 b⟩ ih

/-- **Monotonicity.** Raising any repair input or restore input never makes any node earlier. -/
theorem time_mono (M : Model E k N) {x y : Inputs E N} (h : x ≤ y) (i : Fin N) :
    M.time x i ≤ M.time y i :=
  M.solve_mono h k _ i

/-! ## The fuel suffices -/

/-- The number of roles not active. -/
def unset (A : Fin k → Bool) : Nat := (List.finRange k).countP fun r => !A r

theorem countP_lt {α : Type} {p q : α → Bool} (hq : ∀ a, q a = true → p a = true) {r : α}
    (hp : p r = true) (hr : q r = false) : ∀ {l : List α}, r ∈ l → l.countP q < l.countP p
  | a :: l, hm => by
    rw [List.countP_cons, List.countP_cons]
    have hle : l.countP q ≤ l.countP p := List.countP_mono_left fun x _ => hq x
    cases List.mem_cons.1 hm with
    | inl h => subst h; simp [hp, hr]; omega
    | inr h =>
      have := countP_lt hq hp hr h
      by_cases hqa : q a = true
      · simp [hqa, hq a hqa]; omega
      · simp [hqa]; split <;> omega

theorem unset_activate {A : Fin k → Bool} {r : Fin k} (h : A r = false) :
    unset (activate A r) < unset A :=
  countP_lt (fun s => by simp [activate]; intro h₁ _; exact h₁) (by simp [h])
    (by simp [activate]) (List.mem_finRange r)

theorem active_of_unset_zero {A : Fin k → Bool} (h : unset A = 0) (r : Fin k) : A r = true := by
  cases hA : A r
  · have := countP_lt (p := fun s => !A s) (q := fun _ => false) (fun _ h => by cases h)
      (by simp [hA]) rfl (List.mem_finRange r)
    have h0 : ∀ l : List (Fin k), l.countP (fun _ => false) = 0 := by
      intro l
      induction l with
      | nil => rfl
      | cons a l ih => rw [List.countP_cons]; simp [ih]
    have h0 := h0 (List.finRange k)
    unfold unset at h
    omega
  · rfl

/-- **The fuel suffices.** With at least as much fuel as roles not active, the amount of fuel
does not matter. So `time`, with fuel `k`, never returns the out-of-fuel `never`: every `never`
it returns comes from a node that is never back, a role with no usable backup, or a restore
that waits on itself. -/
theorem solve_fuel (M : Model E k N) (x : Inputs E N) :
    ∀ (f g : Nat) (A : Fin k → Bool), unset A ≤ f → unset A ≤ g → M.solve x f A = M.solve x g A
  | 0, 0, _, _, _ => rfl
  | 0, g + 1, A, hf, _ => by
    simp only [solve]
    congr 1
    funext r
    simp [restoration, active_of_unset_zero (Nat.le_zero.1 hf) r]
  | f + 1, 0, A, _, hg => by
    simp only [solve]
    congr 1
    funext r
    simp [restoration, active_of_unset_zero (Nat.le_zero.1 hg) r]
  | f + 1, g + 1, A, hf, hg => by
    simp only [solve]
    congr 1
    funext r
    unfold restoration
    split
    · rfl
    · rename_i h
      have hlt := unset_activate (Bool.eq_false_iff.2 h)
      rw [solve_fuel M x f g (activate A r) (by omega) (by omega)]

theorem unset_le (A : Fin k → Bool) : unset A ≤ k := by
  unfold unset
  exact Nat.le_trans List.countP_le_length (by simp)

/-- `time` is `solve` with any fuel of at least the number of roles. -/
theorem time_eq_solve (M : Model E k N) (x : Inputs E N) {f : Nat} (hf : k ≤ f) :
    M.time x = M.solve x f fun _ => false :=
  M.solve_fuel x k f _ (unset_le _) (Nat.le_trans (unset_le _) hf)

/-! ## `judge` -/

/-- What the model says about each input: `some v` is bounded at `v` (`maxRepair` of a failed
event, 0 for an event that did not fail, `maxRestore` of a backup); `none` is unbounded. -/
structure Spec (E : Type) (N : Nat) where
  repair : E → Option Time
  restore : Fin N → Option Time

/-- Every unbounded input at `v`: `T_bound` with `v = never`, `T_free` with `v = 0`. -/
def Spec.fill (s : Spec E N) (v : Time) : Inputs E N :=
  ⟨fun e => (s.repair e).getD v, fun b => (s.restore b).getD v⟩

/-- An assignment the spec admits: each bounded input at its bound, each unbounded one
anywhere. A backup that also failed with no `maxRepair` may take one value for both, as in
`judge`, or two. -/
def Spec.Admits (s : Spec E N) (x : Inputs E N) : Prop :=
  (∀ e v, s.repair e = some v → x.repair e = v) ∧ ∀ b v, s.restore b = some v → x.restore b = v

theorem Spec.admits_fill (s : Spec E N) (v : Time) : s.Admits (s.fill v) :=
  ⟨fun e v h => by simp [fill, h], fun b v h => by simp [fill, h]⟩

theorem Spec.fill_zero_le {s : Spec E N} {x : Inputs E N} (h : s.Admits x) :
    s.fill (fin 0) ≤ x := by
  refine ⟨fun e => ?_, fun b => ?_⟩
  · cases hs : s.repair e with
    | none => simpa [fill, hs] using zero_le (x.repair e)
    | some v => simp [fill, hs, h.1 e v hs, le_refl]
  · cases hs : s.restore b with
    | none => simpa [fill, hs] using zero_le (x.restore b)
    | some v => simp [fill, hs, h.2 b v hs, le_refl]

theorem Spec.le_fill_never {s : Spec E N} {x : Inputs E N} (h : s.Admits x) :
    x ≤ s.fill never := by
  refine ⟨fun e => ?_, fun b => ?_⟩
  · cases hs : s.repair e with
    | none => simp [fill, hs]
    | some v => simp [fill, hs, h.1 e v hs, le_refl]
  · cases hs : s.restore b with
    | none => simp [fill, hs]
    | some v => simp [fill, hs, h.2 b v hs, le_refl]

/-- **The sandwich.** Every admitted assignment lies between `T_free` and `T_bound`. -/
theorem sandwich (M : Model E k N) {s : Spec E N} {x : Inputs E N} (h : s.Admits x)
    (i : Fin N) :
    M.time (s.fill (fin 0)) i ≤ M.time x i ∧ M.time x i ≤ M.time (s.fill never) i :=
  ⟨M.time_mono (Spec.fill_zero_le h) i, M.time_mono (Spec.le_fill_never h) i⟩

/-- How node `i` compares with the objective `obj` (`Judgement` without its payload). -/
inductive Verdict where
  | met
  | unmet
  | waiting
  deriving DecidableEq, Repr

/-- `judge`: `Met` when `T_bound ≤ obj`, else `Unmet` when `T_free > obj`, else `Waiting`. -/
def judge (M : Model E k N) (s : Spec E N) (i : Fin N) (obj : Nat) : Verdict :=
  if M.time (s.fill never) i ≤ fin obj then .met
  else if M.time (s.fill (fin 0)) i ≤ fin obj then .waiting
  else .unmet

/-- **`Met` is sound.** Every assignment no later than `T_bound`'s inputs is within the
objective: in particular every admitted one, and every one where a bounded event is repaired
before its `maxRepair`. -/
theorem judge_met_sound (M : Model E k N) {s : Spec E N} {i : Fin N} {obj : Nat}
    (hj : M.judge s i obj = .met) {x : Inputs E N} (hx : x ≤ s.fill never) :
    M.time x i ≤ fin obj := by
  unfold judge at hj
  split at hj
  · exact le_trans (M.time_mono hx i) ‹_›
  · split at hj <;> cases hj

/-- **`Unmet` is sound.** Every assignment no earlier than `T_free`'s inputs misses the
objective: in particular every admitted one. -/
theorem judge_unmet_sound (M : Model E k N) {s : Spec E N} {i : Fin N} {obj : Nat}
    (hj : M.judge s i obj = .unmet) {x : Inputs E N} (hx : s.fill (fin 0) ≤ x) :
    ¬ M.time x i ≤ fin obj := by
  unfold judge at hj
  split at hj
  · cases hj
  · split at hj
    · cases hj
    · exact fun h => ‹¬ _› (le_trans (M.time_mono hx i) h)

/-- **`Waiting` is exact.** When `judge` waits, some admitted assignment meets the objective and
another misses it, so neither `Met` nor `Unmet` would be sound. -/
theorem judge_waiting_undecided (M : Model E k N) {s : Spec E N} {i : Fin N} {obj : Nat}
    (hj : M.judge s i obj = .waiting) :
    (∃ x, s.Admits x ∧ M.time x i ≤ fin obj) ∧ (∃ x, s.Admits x ∧ ¬ M.time x i ≤ fin obj) := by
  unfold judge at hj
  split at hj
  · cases hj
  · split at hj
    · exact ⟨⟨_, s.admits_fill _, ‹_›⟩, ⟨_, s.admits_fill _, ‹_›⟩⟩
    · cases hj

/-- The inputs of `judge`'s `late(never)`: the unbounded repairs in `Se` and the unbounded
restores in `Sb` are `never`, the other unbounded ones 0. `judge` keys both by one set of
basic events, so a backup's repair and restore are in or out together. -/
def Spec.pivot (s : Spec E N) (Se : E → Bool) (Sb : Fin N → Bool) : Inputs E N :=
  ⟨fun e => (s.repair e).getD (if Se e then never else fin 0),
   fun b => (s.restore b).getD (if Sb b then never else fin 0)⟩

theorem Spec.pivot_mono (s : Spec E N) {Se Se' : E → Bool} {Sb Sb' : Fin N → Bool}
    (he : ∀ e, Se e = true → Se' e = true) (hb : ∀ b, Sb b = true → Sb' b = true) :
    s.pivot Se Sb ≤ s.pivot Se' Sb' := by
  have step : ∀ (o : Option Time) (p q : Bool), (p = true → q = true) →
      o.getD (if p then never else fin 0) ≤ o.getD (if q then never else fin 0) := by
    intro o p q hpq
    cases o with
    | some v => exact le_refl v
    | none =>
      cases p <;> cases q <;> simp at hpq ⊢ <;> exact le_refl _
  exact ⟨fun e => step _ _ _ (he e), fun b => step _ _ _ (hb b)⟩

/-- **The pivot reads a monotone function.** For never-sets `A ⊆ A'`, `T(A) ≤ T(A')`, so
`late(A)` implies `late(A')`. `judge`'s `Waiting` lists an unbounded event when some never-set
`S` of the others has `late(S ∪ {e})` and not `late(S)`; with `late` monotone that is exactly
an event the verdict can depend on. The pivot names events only; it decides no verdict. -/
theorem late_mono (M : Model E k N) (s : Spec E N) {Se Se' : E → Bool} {Sb Sb' : Fin N → Bool}
    (he : ∀ e, Se e = true → Se' e = true) (hb : ∀ b, Sb b = true → Sb' b = true)
    (i : Fin N) : M.time (s.pivot Se Sb) i ≤ M.time (s.pivot Se' Sb') i :=
  M.time_mono (s.pivot_mono he hb) i

end Model

/-! ## The recovery time is when the structure function turns true

Without failover roles and restores, a node is back by `t` exactly when the structure function
holds with "event `e` is up at `t` iff it is repaired by `t`". Each row reads as a gate of
`Mode.core` in `Infracle/Structure.lean`: an `and` of its inputs, `atLeast k` for a k-of-n role,
and for a flow the `or` over paths of the `and` along each. A failover role is left out: its
standbys count from `t - switchover`, which is not a condition at the single time `t`. So is a
member of a lost role: the restore onto it starts when it is up (audit D3), not at a fixed
time. -/

theorem maxList_le_iff {l : List Time} {x : Time} : maxList l ≤ x ↔ ∀ a ∈ l, a ≤ x := by
  induction l with
  | nil => simp [maxList, zero_le]
  | cons a l ih => simp [maxList, max_le_iff, ih]

theorem minList_le_fin_iff {l : List Time} {t : Nat} :
    minList l ≤ fin t ↔ ∃ a ∈ l, a ≤ fin t := by
  induction l with
  | nil => simp [minList]
  | cons a l ih =>
    simp only [minList, List.mem_cons, exists_eq_or_imp, ← ih]
    constructor
    · intro h
      cases le_total a (minList l) with
      | inl hl => left; unfold Time.min at h; simp_all
      | inr hr =>
        right
        unfold Time.min at h
        split at h
        · exact le_trans hr h
        · exact h
    · intro h
      cases h with
      | inl h => exact le_trans (min_le_left _ _) h
      | inr h => exact le_trans (min_le_right _ _) h

theorem minList_map_le_fin_iff {α : Type} {l : List α} {f : α → Time} {t : Nat} :
    minList (l.map f) ≤ fin t ↔ ∃ a ∈ l, f a ≤ fin t := by
  rw [minList_le_fin_iff]
  constructor
  · rintro ⟨_, hm, h⟩
    obtain ⟨a, ha, rfl⟩ := List.mem_map.1 hm
    exact ⟨a, ha, h⟩
  · rintro ⟨a, ha, h⟩
    exact ⟨_, List.mem_map.2 ⟨a, ha, rfl⟩, h⟩

/-- Some `k`-element sublist satisfies `p` throughout iff at least `k` elements do. -/
theorem exists_choose_iff {α : Type} (p : α → Bool) :
    ∀ (k : Nat) (l : List α), (∃ s ∈ choose k l, ∀ a ∈ s, p a = true) ↔ k ≤ l.countP p
  | 0, l => by simp [choose]
  | _ + 1, [] => by simp [choose]
  | k + 1, a :: l => by
    have h₁ := exists_choose_iff p k l
    have h₂ := exists_choose_iff p (k + 1) l
    simp only [choose, List.mem_append, List.mem_map, List.countP_cons] at h₁ h₂ ⊢
    constructor
    · rintro ⟨s, hs | hs, hall⟩
      · obtain ⟨s', hs', rfl⟩ := hs
        have hpa := hall a (List.mem_cons_self ..)
        have := h₁.1 ⟨s', hs', fun b hb => hall b (List.mem_cons_of_mem _ hb)⟩
        simp [hpa]; omega
      · have := h₂.1 ⟨s, hs, hall⟩
        split <;> omega
    · intro h
      by_cases hpa : p a = true
      · simp [hpa] at h
        obtain ⟨s', hs', hall⟩ := h₁.2 (by omega)
        refine ⟨a :: s', Or.inl ⟨s', hs', rfl⟩, ?_⟩
        intro b hb
        cases List.mem_cons.1 hb with
        | inl e => subst e; exact hpa
        | inr hb => exact hall b hb
      · simp [hpa] at h
        obtain ⟨s, hs, hall⟩ := h₂.2 h
        exact ⟨s, Or.inr hs, hall⟩

/-- The `k`-th smallest is by `t` iff at least `k` of the times are by `t`. -/
theorem kth_le_fin_iff (k : Nat) (l : List Time) (t : Nat) :
    kth k l ≤ fin t ↔ k ≤ l.countP fun a => decide (a ≤ fin t) := by
  unfold kth
  rw [minList_map_le_fin_iff, ← exists_choose_iff]
  simp [maxList_le_iff]

/-- A gate that is neither a failover role nor a member of a lost role. -/
def Gate.Plain {E : Type} {k n : Nat} : Gate E k n → Prop
  | .role (.failover ..) _ => False
  | .component _ _ lost => lost = []
  | _ => True

/-- Every gate of the net satisfies `P`. -/
def Net.All {E : Type} {k : Nat} (P : ∀ {m : Nat}, Gate E k m → Prop) :
    ∀ {n : Nat}, Net E k n → Prop
  | _, .empty => True
  | _, .push c g => Net.All P c ∧ P g

/-- One gate of the structure function at time `t`: is the node up, given which earlier nodes
are (`τ`)? An event is up when it is repaired by `t`. -/
def Gate.up {E : Type} {k n : Nat} (ρ : E → Time) (t : Nat) (τ : Fin n → Bool) :
    Gate E k n → Bool
  | .domain e parents => decide (ρ e ≤ fin t) && parents.all τ
  | .component e inputs _ => decide (ρ e ≤ fin t) && inputs.all τ
  | .role (.kOfN k members) hard => decide (k ≤ members.countP τ) && hard.all τ
  | .role (.failover ..) _ => false
  | .service hard => hard.all τ
  | .network e inputs => e.toList.all (fun e => decide (ρ e ≤ fin t)) && inputs.all τ
  | .link e placed => decide (ρ e ≤ fin t) && placed.all τ
  | .flow paths => paths.any fun p => p.all τ
  | .zero => true

/-- The structure function at time `t`, gate by gate. -/
def Net.up {E : Type} {k : Nat} (ρ : E → Time) (t : Nat) :
    ∀ {n : Nat}, Net E k n → Fin n → Bool
  | _, .empty => fun i => i.elim0
  | _, @Net.push _ _ n c g => fun i =>
      if h : i.val < n then up ρ t c ⟨i.val, h⟩ else g.up ρ t (up ρ t c)

theorem Gate.time_le_iff_up {E : Type} {k n : Nat} (ρ : E → Time) (R : Fin k → Opts) (t : Nat)
    {σ : Fin n → Time} {τ : Fin n → Bool} (hστ : ∀ j, σ j ≤ fin t ↔ τ j = true) :
    ∀ g : Gate E k n, g.Plain → (g.time ρ R σ ≤ fin t ↔ g.up ρ t τ = true)
  | .domain e parents, _ => by simp [Gate.time, Gate.up, maxList_le_iff, hστ]
  | .component e inputs lost, hl => by
    cases (hl : lost = [])
    simp [Gate.time, Gate.up, maxList_le_iff, hστ, or_imp, forall_and]
  | .role (.kOfN k members) hard, _ => by
    have hc : (members.map σ).countP (fun a => decide (a ≤ fin t)) = members.countP τ := by
      rw [List.countP_map]
      congr 1
      funext j
      simp [hστ]
    simp [Gate.time, Gate.up, Pick.time, maxList_le_iff, hστ, kth_le_fin_iff, hc]
  | .service hard, _ => by simp [Gate.time, Gate.up, maxList_le_iff, hστ]
  | .network e inputs, _ => by
    cases e <;> simp [Gate.time, Gate.up, maxList_le_iff, hστ]
  | .link e placed, _ => by simp [Gate.time, Gate.up, maxList_le_iff, hστ]
  | .flow paths, _ => by
    simp [Gate.time, Gate.up, minList_map_le_fin_iff, maxList_le_iff, hστ]
  | .zero, _ => by simp [Gate.time, Gate.up]

/-- **The recovery time is the first time the structure function holds.** In a net without
failover roles and restores, node `i` is back by `t` iff it is up at `t` when each event is up
from its repair on. So `T(i)` is the least such `t` (or `never` when there is none). -/
theorem Net.time_le_iff_up {E : Type} {k : Nat} (ρ : E → Time) (R : Fin k → Opts) (t : Nat) :
    ∀ {n : Nat} (c : Net E k n), c.All Gate.Plain →
      ∀ i, c.eval ρ R i ≤ fin t ↔ c.up ρ t i = true
  | _, .empty, _, i => i.elim0
  | _, @Net.push _ _ n c g, ⟨hc, hg⟩, i => by
    simp only [Net.eval, Net.up]
    split
    · exact time_le_iff_up ρ R t c hc _
    · exact g.time_le_iff_up ρ R t (time_le_iff_up ρ R t c hc) hg

/-! ## Examples

Small models checked by `decide`, against a slip the theorems cannot see (a flipped `min`, a
cut in the wrong place). The first is the probe's hand model 0: a role whose backup requires
the role itself. -/

namespace Example

/-- Nodes: 0 `B1`, 1 `C0`, 2 `C1`, 3 `R0` (failover, primary `C0`, standby `C1`, switchover 1),
4 `B0`, 5 `S` (requires `R0`). `R0` lost its data; its usable backups are `B0` and `B1`. With
`cyclic`, `B0` requires `R0`. Events: 0 `C0`, 1 `C1`, 2 `B0`, 3 `B1`. -/
def selfWait (cyclic : Bool) : Model (Fin 4) 1 6 where
  net := Net.empty
    |>.push (.component 3 [] [])
    |>.push (.component 0 [] [0])
    |>.push (.component 1 [] [0])
    |>.push (.role (.failover (some 1) [2] 1) [])
    |>.push (.component 2 (if cyclic then [3] else []) [])
    |>.push (.service [3])
  backups := fun _ => [4, 0]

/-- `C0` back at 1, `C1` at 2, `B0` never failed, `B1` at 3; every restore takes 4. -/
def inputs : Inputs (Fin 4) 6 :=
  ⟨fun e => [Time.fin 1, .fin 2, .fin 0, .fin 3].getD e.val .never, fun _ => .fin 4⟩

/-- `B0` waits on `R0`, whose restore is the one being worked out, so `B0` is cut to `never`
and the restore comes from `B1`: 3 + 4 = 7. -/
example : (selfWait true).time inputs 5 = .fin 7 := by decide +kernel

/-- Without the cycle `B0` is up at 0, but the restore onto `C0` waits for `C0` at 1: 1 + 4 = 5,
not 4 (audit D3). The failover keeps the primary. -/
example : (selfWait false).time inputs 5 = .fin 5 := by decide +kernel

/-- Nodes: 0 `C0`, 1 `C1`, 2 `R` (failover, standby `C1`, switchover 1), 3 `S`. `primary` is the
primary when it holds the data, and `standbys` the standbys that do. Events: 0 `C0`, 1 `C1`. -/
def promote (primary : Option (Fin 2)) (standbys : List (Fin 2)) : Model (Fin 2) 0 4 where
  net := Net.empty
    |>.push (.component 0 [] [])
    |>.push (.component 1 [] [])
    |>.push (.role (.failover (primary.map (Fin.castLE (by omega))) (standbys.map
      (Fin.castLE (by omega))) 1) [])
    |>.push (.service [2])
  backups := fun r => r.elim0

/-- `C0` back at 9, `C1` up throughout. -/
def primaryDown : Inputs (Fin 2) 4 := ⟨fun e => [Time.fin 9, .fin 0].getD e.val .never, fun _ => .fin 0⟩

/-- A standby that holds the data takes over after the switchover. -/
example : (promote (some 0) [1]).time primaryDown 3 = .fin 1 := by decide +kernel

/-- With `replication: "none"` the standby holds no copy, so the role waits for the primary
(audit D1). -/
example : (promote (some 0) []).time primaryDown 3 = .fin 9 := by decide +kernel

/-- A primary that came back empty while the standby kept its copy serves nothing (audit D2). -/
example : (promote none [1]).time ⟨fun _ => .fin 9, fun _ => .fin 0⟩ 3 = .fin 10 := by
  decide +kernel

/-- A consensus role of three voters `C0`, `C1`, `C2` needing 2, and its backup `B`
(docs/consensus.md). Nodes: 0 `B`, 1 `C0`, 2 `C1`, 3 `C2`, 4 the role, 5 `S`. With `lostRole`,
fewer than a majority kept their data: every member is restored from `B`, and the role is the
2nd of them. Otherwise a member back empty (`C0`) does not vote: the role is the 2nd of the
other two. No new gate is needed. Events: 0 `B`, 1 `C0`, 2 `C1`, 3 `C2`. -/
def consensus (lostRole : Bool) : Model (Fin 4) 1 6 where
  net := Net.empty
    |>.push (.component 0 [] [])
    |>.push (.component 1 [] (if lostRole then [0] else []))
    |>.push (.component 2 [] (if lostRole then [0] else []))
    |>.push (.component 3 [] (if lostRole then [0] else []))
    |>.push (.role (.kOfN 2 (if lostRole then [1, 2, 3] else [2, 3])) [])
    |>.push (.service [4])
  backups := fun _ => [0]

/-- `C0` back at 1, `C1` at 2, `C2` at 6, `B` up; a restore takes 10. -/
def votes : Inputs (Fin 4) 6 :=
  ⟨fun e => [Time.fin 0, .fin 1, .fin 2, .fin 6].getD e.val .never, fun _ => .fin 10⟩

/-- The majority kept its data: `C1` and `C2`, so 6, though `C0` is back at 1. -/
example : (consensus false).time votes 5 = .fin 6 := by decide +kernel

/-- The majority lost it: restores end at 11, 12 and 16, and the 2nd is 12. -/
example : (consensus true).time votes 5 = .fin 12 := by decide +kernel

/-- The k-th smallest: the 2nd of {5, 1, never, 3} is 3, the 4th is never, a 5th is never. -/
example : kth 2 [.fin 5, .fin 1, .never, .fin 3] = .fin 3 := by decide
example : kth 4 [.fin 5, .fin 1, .never, .fin 3] = .never := by decide
example : kth 5 [.fin 5, .fin 1, .never, .fin 3] = .never := by decide

end Example

end Infracle.Recovery
