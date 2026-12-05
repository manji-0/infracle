import Infracle.Minimal

/-!
# Minimal sets read off a decision tree

A decision tree is a BDD without sharing: a leaf `true` or `false`, or a node that tests one
event and goes to `lo` when the event is up and to `hi` when it has failed. `Tree.eval` reads a
tree under a failure assignment, and `Tree.pred t S` reads it with the events of `S` failed, in
the form `Minimal.minimalSets` takes.

`minsol t k` is the minimal-solutions recursion (Rauzy) with a size budget. At a node testing
`e`, it keeps the sets of the up branch, then adds `e` to each set of the failed branch (budget
`k - 1`) that contains no set of the first family. With budget `0` it returns `[[]]` exactly
when the tree already holds with nothing failed.

The main theorem `mem_minsol` says the result is the family F2 specifies: the minimal sets of
at most `k` indices (`Minimal.IsMinimal`), so the same sets `Minimal.minimalSets` returns
(`mem_minsol_iff_mem_minimalSets`). It needs the tree to be read-once (`Tree.Ordered`: no event
tested twice on a path) and its events to be indices below `n`. It does not need the tree's
function to be monotone. Monotonicity is what makes the result describe the function
(`pred_iff_covered`), as in F2.

Memoization by (node, budget) and node sharing are outside this proof.
-/

namespace Infracle

namespace CutTree

open scoped List
open Minimal

/-! ## Sorted index sets -/

/-- Insert `e` into an increasing list at its place. -/
def ins (e : Nat) : List Nat → List Nat
  | [] => [e]
  | a :: s => if e < a then e :: a :: s else a :: ins e s

theorem mem_ins {e x : Nat} {s : List Nat} : x ∈ ins e s ↔ x = e ∨ x ∈ s := by
  induction s with
  | nil => simp [ins]
  | cons a s ih =>
    simp only [ins]
    split
    · simp
    · simp only [List.mem_cons, ih]
      constructor
      · rintro (h | h | h)
        · exact Or.inr (Or.inl h)
        · exact Or.inl h
        · exact Or.inr (Or.inr h)
      · rintro (h | h | h)
        · exact Or.inr (Or.inl h)
        · exact Or.inl h
        · exact Or.inr (Or.inr h)

theorem pairwise_ins {e : Nat} {s : List Nat} (hs : s.Pairwise (· < ·)) (he : e ∉ s) :
    (ins e s).Pairwise (· < ·) := by
  induction s with
  | nil => exact List.pairwise_singleton _ _
  | cons a s ih =>
    rw [List.pairwise_cons] at hs
    have hea : e ≠ a := fun h => he (h ▸ List.mem_cons_self ..)
    have hes : e ∉ s := fun h => he (List.mem_cons_of_mem _ h)
    simp only [ins]
    split
    · rename_i hlt
      refine List.pairwise_cons.2 ⟨fun y hy => ?_, List.pairwise_cons.2 hs⟩
      rcases List.mem_cons.1 hy with rfl | hy
      · exact hlt
      · exact Nat.lt_trans hlt (hs.1 y hy)
    · rename_i hlt
      refine List.pairwise_cons.2 ⟨fun y hy => ?_, ih hs.2 hes⟩
      rcases mem_ins.1 hy with rfl | hy
      · omega
      · exact hs.1 y hy

theorem length_ins {e : Nat} {s : List Nat} : (ins e s).length = s.length + 1 := by
  induction s with
  | nil => rfl
  | cons a s ih =>
    simp only [ins]
    split
    · rfl
    · simp [ih]

/-- Two increasing lists with the same elements are equal. -/
theorem eq_of_mem_iff {l₁ l₂ : List Nat} (h₁ : l₁.Pairwise (· < ·)) (h₂ : l₂.Pairwise (· < ·))
    (h : ∀ x, x ∈ l₁ ↔ x ∈ l₂) : l₁ = l₂ := by
  have s₁ := sublist_of_subset h₁ h₂ (fun x hx => (h x).1 hx)
  have s₂ := sublist_of_subset h₂ h₁ (fun x hx => (h x).2 hx)
  exact s₁.eq_of_length (Nat.le_antisymm s₁.length_le s₂.length_le)

/-- `S` without `x`. -/
def drop (x : Nat) (S : List Nat) : List Nat := S.filter fun y => decide (y ≠ x)

/-- Excluded middle for membership, through `contains`. Deciding `x ∈ S` with the `LawfulBEq Nat`
instance would reach `Classical.choice`. -/
theorem mem_or_not_mem (x : Nat) (S : List Nat) : x ∈ S ∨ x ∉ S := by
  cases h : S.contains x
  · exact Or.inr fun hx => absurd (contains_iff_mem.2 hx) (by rw [h]; decide)
  · exact Or.inl (contains_iff_mem.1 h)

theorem mem_drop {x y : Nat} {S : List Nat} : y ∈ drop x S ↔ y ∈ S ∧ y ≠ x := by
  simp only [drop, List.mem_filter, decide_eq_true_iff]

theorem drop_sublist (x : Nat) (S : List Nat) : drop x S <+ S := List.filter_sublist

theorem length_drop_lt {x : Nat} {S : List Nat} (h : x ∈ S) : (drop x S).length < S.length :=
  List.length_filter_lt_length_iff_exists.2 ⟨x, h, by simp⟩

/-! ## Decision trees -/

/-- A decision tree over events `0, 1, …`: a BDD without sharing. `node e lo hi` reads `lo`
when `e` is up and `hi` when `e` has failed. -/
inductive Tree where
  | leaf (b : Bool)
  | node (e : Nat) (lo hi : Tree)

namespace Tree

/-- The tree's value when `F` says which events have failed (`F e = true`). -/
def eval : Tree → (Nat → Bool) → Bool
  | leaf b, _ => b
  | node e lo hi, F => bif F e then hi.eval F else lo.eval F

/-- The tree's value with the events of `S` failed. -/
def pred (t : Tree) (S : List Nat) : Bool := t.eval fun i => S.contains i

/-- The events the tree tests. -/
def events : Tree → List Nat
  | leaf _ => []
  | node e lo hi => e :: (lo.events ++ hi.events)

/-- Read-once: no event is tested twice on a path. -/
def Ordered : Tree → Prop
  | leaf _ => True
  | node e lo hi => e ∉ lo.events ∧ e ∉ hi.events ∧ lo.Ordered ∧ hi.Ordered

/-- Every event the tree tests is an index below `n`. -/
def Bounded (n : Nat) (t : Tree) : Prop := ∀ e ∈ t.events, e < n

/-- Failing more events never brings the tree back from `true` to `false`. -/
def Monotone (t : Tree) : Prop :=
  ∀ F G : Nat → Bool, (∀ e, F e = true → G e = true) → t.eval F = true → t.eval G = true

theorem eval_congr {t : Tree} {F G : Nat → Bool} (h : ∀ e ∈ t.events, F e = G e) :
    t.eval F = t.eval G := by
  induction t with
  | leaf b => rfl
  | node e lo hi ihl ihh =>
    simp only [eval]
    rw [h e (List.mem_cons_self ..),
      ihl fun x hx => h x (List.mem_cons_of_mem _ (List.mem_append_left _ hx)),
      ihh fun x hx => h x (List.mem_cons_of_mem _ (List.mem_append_right _ hx))]

theorem contains_eq {S T : List Nat} {x : Nat} (h : x ∈ S ↔ x ∈ T) :
    S.contains x = T.contains x := by
  cases hS : S.contains x <;> cases hT : T.contains x
  · rfl
  · exact absurd (contains_iff_mem.2 (h.2 (contains_iff_mem.1 hT))) (by rw [hS]; decide)
  · exact absurd (contains_iff_mem.2 (h.1 (contains_iff_mem.1 hS))) (by rw [hT]; decide)
  · rfl

/-- `pred` reads only membership of the tree's events. -/
theorem pred_congr {t : Tree} {S T : List Nat} (h : ∀ x ∈ t.events, x ∈ S ↔ x ∈ T) :
    t.pred S = t.pred T :=
  eval_congr fun x hx => contains_eq (h x hx)

theorem pred_node_of_mem {e : Nat} {lo hi : Tree} {S : List Nat} (h : e ∈ S) :
    (node e lo hi).pred S = hi.pred S := by
  simp only [pred, eval]
  rw [contains_iff_mem.2 h]
  rfl

theorem pred_node_of_not_mem {e : Nat} {lo hi : Tree} {S : List Nat} (h : e ∉ S) :
    (node e lo hi).pred S = lo.pred S := by
  simp only [pred, eval]
  have : S.contains e = false := by
    cases hc : S.contains e
    · rfl
    · exact absurd (contains_iff_mem.1 hc) h
  rw [this]
  rfl

theorem eval_node_of_false {e : Nat} {lo hi : Tree} {F : Nat → Bool} (h : F e = false) :
    (node e lo hi).eval F = lo.eval F := by
  simp only [eval, h]
  rfl

/-- On a read-once node, the up branch of a monotone tree is monotone: it is the tree with `e`
held up. -/
theorem monotone_lo {e : Nat} {lo hi : Tree} (hm : (node e lo hi).Monotone)
    (he : e ∉ lo.events) : lo.Monotone := by
  intro F G hFG hF
  have off : ∀ H : Nat → Bool, lo.eval (fun x => decide (x ≠ e) && H x) = lo.eval H :=
    fun H => eval_congr fun x hx => by
      have : x ≠ e := fun h => he (h ▸ hx)
      show (decide (x ≠ e) && H x) = H x
      rw [decide_eq_true this, Bool.true_and]
  have atE : ∀ H : Nat → Bool, (decide (e ≠ e) && H e) = false := fun H => by
    rw [decide_eq_false (fun h : e ≠ e => h rfl), Bool.false_and]
  have hsub : ∀ x, (decide (x ≠ e) && F x) = true → (decide (x ≠ e) && G x) = true :=
    fun x hx => by
      rw [Bool.and_eq_true] at hx ⊢
      exact ⟨hx.1, hFG x hx.2⟩
  have := hm _ _ hsub (by rw [eval_node_of_false (atE F), off]; exact hF)
  rw [eval_node_of_false (atE G), off] at this
  exact this

end Tree

open Tree

/-! ## The recursion -/

/-- The minimal sets of at most `k` failed events that make the tree `true`. At a node testing
`e`: the sets of the up branch, then `e` added to each set of the failed branch (budget
`k - 1`) that contains no set of the first. -/
def minsol : Tree → Nat → List (List Nat)
  | .leaf b, _ => if b then [[]] else []
  | t@(.node _ _ _), 0 => if t.pred [] then [[]] else []
  | .node e lo hi, k + 1 =>
    let A := minsol lo (k + 1)
    A ++ ((minsol hi k).filter fun s => !covered A s).map (ins e)

/-! ## Correctness -/

/-- A minimal set holds only events the tree tests. -/
theorem not_mem_of_isMinimal {n : Nat} {t : Tree} {S : List Nat}
    (hS : IsMinimal n t.pred S) {x : Nat} (hxt : x ∉ t.events) : x ∉ S := by
  intro hx
  have hp : t.pred (drop x S) = t.pred S := pred_congr fun y hy => by
    rw [mem_drop]
    exact ⟨And.left, fun h => ⟨h, fun e => hxt (e ▸ hy)⟩⟩
  have hd := hS.2.2 (drop x S) (drop_sublist x S) (hp.trans hS.2.1)
  have : x ∈ drop x S := by rw [hd]; exact hx
  exact (mem_drop.1 this).2 rfl

theorem isMinimal_nil {n : Nat} {p : List Nat → Bool} (h : p [] = true) : IsMinimal n p [] :=
  ⟨List.nil_sublist _, h, fun _ hT _ => List.sublist_nil.1 hT⟩

theorem eq_nil_of_isMinimal {n : Nat} {p : List Nat → Bool} {S : List Nat}
    (hS : IsMinimal n p S) (h : p [] = true) : S = [] :=
  (hS.2.2 [] (List.nil_sublist _) h).symm

theorem isMinimal_iff_of_eq {n : Nat} {p q : List Nat → Bool}
    (h : ∀ S, S <+ List.range n → p S = q S) {S : List Nat} :
    IsMinimal n p S ↔ IsMinimal n q S := by
  constructor
  · intro ⟨hS, hp, hm⟩
    exact ⟨hS, (h S hS) ▸ hp, fun T hT hq => hm T hT ((h T (hT.trans hS)).trans hq)⟩
  · intro ⟨hS, hq, hm⟩
    exact ⟨hS, (h S hS).symm ▸ hq, fun T hT hp => hm T hT ((h T (hT.trans hS)).symm.trans hp)⟩

theorem mem_minsol_leaf {n k : Nat} {b : Bool} {S : List Nat} :
    S ∈ minsol (.leaf b) k ↔ IsMinimal n (Tree.leaf b).pred S ∧ S.length ≤ k := by
  cases b
  · show S ∈ ([] : List (List Nat)) ↔ _
    exact ⟨fun h => (nomatch h), fun h => (nomatch h.1.2.1)⟩
  · show S ∈ [[]] ↔ _
    rw [List.mem_singleton]
    constructor
    · rintro rfl
      exact ⟨isMinimal_nil rfl, Nat.zero_le _⟩
    · intro h
      exact eq_nil_of_isMinimal h.1 rfl

theorem mem_minsol_zero {n : Nat} {e : Nat} {lo hi : Tree} {S : List Nat} :
    S ∈ minsol (.node e lo hi) 0 ↔ IsMinimal n (Tree.node e lo hi).pred S ∧ S.length ≤ 0 := by
  simp only [minsol]
  split
  · rename_i hp
    rw [List.mem_singleton]
    constructor
    · rintro rfl
      exact ⟨isMinimal_nil hp, Nat.le_refl _⟩
    · intro h
      exact List.length_eq_zero_iff.1 (Nat.le_zero.1 h.2)
  · rename_i hp
    constructor
    · intro h
      exact nomatch h
    · intro ⟨hm, hl⟩
      have : S = [] := List.length_eq_zero_iff.1 (Nat.le_zero.1 hl)
      subst this
      exact absurd hm.2.1 hp

/-- **Exactness.** On a read-once tree whose events are indices below `n`, the recursion returns
exactly the minimal sets of at most `k` indices, as F2 specifies them. No hypothesis on the
tree's function: it need not be monotone. -/
theorem mem_minsol {n : Nat} {t : Tree} (ho : t.Ordered) (hb : t.Bounded n) {k : Nat}
    {S : List Nat} : S ∈ minsol t k ↔ IsMinimal n t.pred S ∧ S.length ≤ k := by
  induction t generalizing k S with
  | leaf b => exact mem_minsol_leaf
  | node e lo hi ihl ihh =>
    cases k with
    | zero => exact mem_minsol_zero
    | succ k =>
      obtain ⟨hel, heh, hol, hoh⟩ := ho
      have hbl : lo.Bounded n := fun x hx =>
        hb x (List.mem_cons_of_mem _ (List.mem_append_left _ hx))
      have hbh : hi.Bounded n := fun x hx =>
        hb x (List.mem_cons_of_mem _ (List.mem_append_right _ hx))
      have hen : e < n := hb e (List.mem_cons_self ..)
      have ihl' := @ihl hol hbl
      have ihh' := @ihh hoh hbh
      -- `t.pred` off `e` is `lo.pred`, on `e` is `hi.pred`; neither branch reads `e`.
      have plo : ∀ {T}, e ∉ T → (Tree.node e lo hi).pred T = lo.pred T := fun h => by
        exact pred_node_of_not_mem h
      have phi : ∀ {T}, e ∈ T → (Tree.node e lo hi).pred T = hi.pred T := fun h => by
        exact pred_node_of_mem h
      have hi_drop : ∀ T, hi.pred (drop e T) = hi.pred T := fun T => pred_congr fun y hy => by
        rw [mem_drop]
        exact ⟨And.left, fun h => ⟨h, fun h' => heh (h' ▸ hy)⟩⟩
      have hi_ins : ∀ T, hi.pred (ins e T) = hi.pred T := fun T => pred_congr fun y hy => by
        rw [mem_ins]
        exact ⟨fun h => h.elim (fun h' => absurd (h' ▸ hy) heh) id, Or.inr⟩
      have nodup : ∀ {T : List Nat}, T <+ List.range n → T.Pairwise (· < ·) := fun h =>
        (sublist_range_iff.1 h).1
      show S ∈ minsol lo (k + 1) ++
          ((minsol hi k).filter fun s => !covered (minsol lo (k + 1)) s).map (ins e) ↔ _
      rw [List.mem_append, List.mem_map]
      constructor
      · rintro (hA | ⟨s, hs, rfl⟩)
        · -- A set of the up branch.
          obtain ⟨⟨hSr, hp, hm⟩, hl⟩ := ihl'.1 hA
          have heS : e ∉ S := not_mem_of_isMinimal ⟨hSr, hp, hm⟩ hel
          refine ⟨⟨hSr, (plo heS).trans hp, fun T hT hpT => ?_⟩, hl⟩
          have heT : e ∉ T := fun h => heS (hT.subset h)
          exact hm T hT ((plo heT).symm.trans hpT)
        · -- `e` added to a set of the failed branch that contains no set of the first.
          rw [List.mem_filter, Bool.not_eq_true'] at hs
          obtain ⟨hs, hcov⟩ := hs
          obtain ⟨⟨hsr, hp, hm⟩, hl⟩ := ihh'.1 hs
          have hes : e ∉ s := not_mem_of_isMinimal ⟨hsr, hp, hm⟩ heh
          have hsorted := pairwise_ins (nodup hsr) hes
          have hSr : ins e s <+ List.range n := sublist_range_iff.2 ⟨hsorted, fun x hx => by
            rcases mem_ins.1 hx with rfl | hx
            · exact hen
            · exact (sublist_range_iff.1 hsr).2 x hx⟩
          have heS : e ∈ ins e s := mem_ins.2 (Or.inl rfl)
          refine ⟨⟨hSr, (phi heS).trans ((hi_ins s).trans hp), fun T hT hpT => ?_⟩,
            by rw [length_ins]; omega⟩
          have hTr := hT.trans hSr
          rcases mem_or_not_mem e T with heT | heT
          · -- `T` without `e` is a subset of `s` that makes `hi` true, so it is `s`.
            have hd : drop e T <+ s := sublist_of_subset_range ((drop_sublist e T).trans hTr)
              hsr fun x hx => by
                obtain ⟨hxT, hxe⟩ := mem_drop.1 hx
                exact (mem_ins.1 (hT.subset hxT)).resolve_left hxe
            have hdp : hi.pred (drop e T) = true :=
              (hi_drop T).trans ((phi heT).symm.trans hpT)
            have hds := hm _ hd hdp
            apply eq_of_mem_iff (nodup hTr) hsorted
            intro x
            rw [mem_ins, ← hds, mem_drop]
            by_cases hxe : x = e
            · subst hxe
              exact ⟨fun _ => Or.inl rfl, fun _ => heT⟩
            · exact ⟨fun h => Or.inr ⟨h, hxe⟩, fun h => (h.resolve_left hxe).1⟩
          · -- `T` avoids `e`, so `lo` holds on a subset of `s`: `s` would be covered.
            have hTs : T <+ s := sublist_of_subset_range hTr hsr fun x hx =>
              (mem_ins.1 (hT.subset hx)).resolve_left fun h => heT (h ▸ hx)
            have hlo : lo.pred T = true := (plo heT).symm.trans hpT
            obtain ⟨f, hf, hfT⟩ := covered_minimalSets hTr
              (Nat.le_trans hTs.length_le (Nat.le_trans hl (Nat.le_succ k))) hlo
            have hfA : f ∈ minsol lo (k + 1) := ihl'.2 (mem_minimalSets.1 hf)
            have : covered (minsol lo (k + 1)) s = true :=
              covered_iff.2 ⟨f, hfA, (hfT.trans hTs).subset⟩
            rw [this] at hcov
            exact absurd hcov (by decide)
      · rintro ⟨⟨hSr, hp, hm⟩, hl⟩
        rcases mem_or_not_mem e S with heS | heS
        · -- `S` without `e` is minimal for `hi`, and contains no set of the up branch.
          right
          have hdr : drop e S <+ List.range n := (drop_sublist e S).trans hSr
          have hdp : hi.pred (drop e S) = true := (hi_drop S).trans ((phi heS).symm.trans hp)
          have hdm : IsMinimal n hi.pred (drop e S) := by
            refine ⟨hdr, hdp, fun T hT hpT => ?_⟩
            have heT : e ∉ T := fun h => (mem_drop.1 (hT.subset h)).2 rfl
            have hTsorted := pairwise_ins (nodup (hT.trans hdr)) heT
            have hiS : ins e T <+ S := sublist_of_subset hTsorted (nodup hSr) fun x hx => by
              rcases mem_ins.1 hx with rfl | hx
              · exact heS
              · exact (mem_drop.1 (hT.subset hx)).1
            have := hm _ hiS ((phi (mem_ins.2 (Or.inl rfl))).trans ((hi_ins T).trans hpT))
            apply eq_of_mem_iff (nodup (hT.trans hdr)) (nodup hdr)
            intro x
            rw [mem_drop, ← this, mem_ins]
            constructor
            · intro hx
              exact ⟨Or.inr hx, fun h => heT (h ▸ hx)⟩
            · intro ⟨h, hxe⟩
              exact h.resolve_left hxe
          refine ⟨drop e S, ?_, ?_⟩
          · rw [List.mem_filter]
            refine ⟨ihh'.2 ⟨hdm, ?_⟩, ?_⟩
            · have := length_drop_lt heS
              omega
            · cases hc : covered (minsol lo (k + 1)) (drop e S)
              · rfl
              · obtain ⟨f, hf, hfd⟩ := covered_iff.1 hc
                obtain ⟨⟨hfr, hfp, _⟩, _⟩ := ihl'.1 hf
                have hef : e ∉ f := fun h => (mem_drop.1 (hfd h)).2 rfl
                have hfS : f <+ S := sublist_of_subset_range hfr hSr fun x hx =>
                  (mem_drop.1 (hfd hx)).1
                have := hm f hfS ((plo hef).trans hfp)
                exact absurd (this ▸ heS) hef
          · apply eq_of_mem_iff (pairwise_ins (nodup hdr) fun h => (mem_drop.1 h).2 rfl)
              (nodup hSr)
            intro x
            rw [mem_ins, mem_drop]
            by_cases hxe : x = e
            · subst hxe
              exact ⟨fun _ => heS, fun _ => Or.inl rfl⟩
            · exact ⟨fun h => (h.resolve_left hxe).1, fun h => Or.inr ⟨h, hxe⟩⟩
        · -- `S` avoids `e`: it is minimal for `lo`.
          left
          refine ihl'.2 ⟨⟨hSr, (plo heS).symm.trans hp, fun T hT hpT => ?_⟩, hl⟩
          have heT : e ∉ T := fun h => heS (hT.subset h)
          exact hm T hT ((plo heT).trans hpT)

/-- **The F2 family.** The recursion returns the same sets as `Minimal.minimalSets` on the
tree's predicate. -/
theorem mem_minsol_iff_mem_minimalSets {n k : Nat} {t : Tree} (ho : t.Ordered)
    (hb : t.Bounded n) {S : List Nat} : S ∈ minsol t k ↔ S ∈ minimalSets n k t.pred :=
  (mem_minsol ho hb).trans mem_minimalSets.symm

/-- The same, for any `pred` the tree represents on index sets below `n`: the BDD built for a
stop predicate yields the family the enumerator returns for that predicate. -/
theorem mem_minsol_iff_of_represents {n k : Nat} {t : Tree} {pred : List Nat → Bool}
    (ho : t.Ordered) (hb : t.Bounded n) (hrep : ∀ S, S <+ List.range n → t.pred S = pred S)
    {S : List Nat} : S ∈ minsol t k ↔ S ∈ minimalSets n k pred := by
  rw [mem_minsol ho hb, isMinimal_iff_of_eq hrep, mem_minimalSets]

/-- **The verdict.** For `m ≤ k`, the result has a set of at most `m` events exactly when some
index set of at most `m` elements makes the tree true. `tolerates` is `met` when there is
none. No monotonicity. -/
theorem exists_small_iff {n k m : Nat} {t : Tree} (ho : t.Ordered) (hb : t.Bounded n)
    (hm : m ≤ k) :
    (∃ S ∈ minsol t k, S.length ≤ m) ↔
      ∃ S, S <+ List.range n ∧ S.length ≤ m ∧ t.pred S = true := by
  rw [← Minimal.exists_small_iff hm]
  exact ⟨fun ⟨S, hS, hl⟩ => ⟨S, (mem_minsol_iff_mem_minimalSets ho hb).1 hS, hl⟩,
    fun ⟨S, hS, hl⟩ => ⟨S, (mem_minsol_iff_mem_minimalSets ho hb).2 hS, hl⟩⟩

/-- A monotone tree's predicate is upward closed on index sets. -/
theorem upClosed_of_monotone {n : Nat} {t : Tree} (hm : t.Monotone) : UpClosed n t.pred :=
  fun _ _ _ hST hp => hm _ _ (fun _ he =>
    contains_iff_mem.2 (hST.subset (contains_iff_mem.1 he))) hp

/-- **Where monotonicity enters.** On a monotone tree, the result describes the function: an
index set of at most `k` elements makes the tree true exactly when it contains a set of the
result. -/
theorem pred_iff_covered {n k : Nat} {t : Tree} (ho : t.Ordered) (hb : t.Bounded n)
    (hm : t.Monotone) {T : List Nat} (hT : T <+ List.range n) (hk : T.length ≤ k) :
    t.pred T = true ↔ ∃ f ∈ minsol t k, f <+ T := by
  rw [Minimal.pred_iff_covered (upClosed_of_monotone hm) hT hk]
  exact ⟨fun ⟨f, hf, h⟩ => ⟨f, (mem_minsol_iff_mem_minimalSets ho hb).2 hf, h⟩,
    fun ⟨f, hf, h⟩ => ⟨f, (mem_minsol_iff_mem_minimalSets ho hb).1 hf, h⟩⟩

/-- On a monotone tree, "`s` contains a set of the result" is "the tree holds on `s`". Applied to
the up branch (`Tree.monotone_lo`), the recursion may test `lo` on `s` in place of `covered`. -/
theorem covered_minsol_iff {n k : Nat} {t : Tree} (ho : t.Ordered) (hb : t.Bounded n)
    (hm : t.Monotone) {s : List Nat} (hs : s <+ List.range n) (hk : s.length ≤ k) :
    covered (minsol t k) s = true ↔ t.pred s = true := by
  rw [pred_iff_covered ho hb hm hs hk, covered_iff]
  constructor
  · intro ⟨f, hf, hfs⟩
    exact ⟨f, hf, sublist_of_subset_range ((mem_minsol ho hb).1 hf).1.1 hs hfs⟩
  · intro ⟨f, hf, hfs⟩
    exact ⟨f, hf, hfs.subset⟩

/-! ## Examples -/

/-- `1 ∨ (0 ∧ 2)`, the predicate of the `Minimal` example: the same family. -/
example : minsol (.node 0 (.node 1 (.leaf false) (.leaf true))
    (.node 1 (.node 2 (.leaf false) (.leaf true)) (.leaf true))) 3 = [[1], [0, 2]] := by decide

/-- Budget `1` drops `[0, 2]`, as `minimalSets 3 1` does. -/
example : minsol (.node 0 (.node 1 (.leaf false) (.leaf true))
    (.node 1 (.node 2 (.leaf false) (.leaf true)) (.leaf true))) 1 = [[1]] := by decide

/-- Without monotonicity the result is still exact, but it no longer describes the function:
the tree "stops while event `0` is up" has the single minimal set `[]`, yet failing `0` does
not stop it. -/
example : minsol (.node 0 (.leaf true) (.leaf false)) 1 = [[]] ∧
    (Tree.node 0 (.leaf true) (.leaf false)).pred [0] = false := by decide

/-- Read-once is necessary: testing `0` twice on a path, the tree is constantly `false`, yet
the recursion returns `[[0]]`. -/
example : minsol (.node 0 (.leaf false) (.node 0 (.leaf true) (.leaf false))) 1 = [[0]] ∧
    (Tree.node 0 (.leaf false) (.node 0 (.leaf true) (.leaf false))).pred [0] = false := by
  decide

end CutTree

end Infracle
