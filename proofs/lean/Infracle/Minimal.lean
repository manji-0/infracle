/-!
# Listing minimal sets by increasing size

`minimalSets n k pred` is the procedure of `crates/infracle-core/src/minimal.rs`
(`minimal_sets(n, k, pred)`), step for step. For each size from `0` to `min k n`, it walks the
combinations of the indices `0, …, n - 1` of that size in lexicographic order. It skips a
combination that contains a set already found, and keeps it when `pred` holds.

A set of indices is an increasing list below `n`, which is what the Rust code hands to `pred`.
Increasing lists below `n` are exactly the sublists of `List.range n` (`sublist_range_iff`), so
the proofs use `S <+ List.range n` for "an index set" and `T <+ S` for "a subset of `S`".

The main theorem `mem_minimalSets` says the result holds exactly the minimal sets of at most `k`
indices: `pred` holds for them and for none of their proper subsets. It needs no hypothesis on
`pred`. Upward closure is what makes the minimal sets describe `pred` itself
(`pred_iff_covered`): then `pred` holds for a set of at most `k` indices exactly when it contains
a set of the result.
-/

namespace Infracle

namespace Minimal

open scoped List

/-! ## Combinations -/

/-- The sublists of `l` with `k` elements: those that take the head first, then those that
skip it. On `List.range n` this is lexicographic order. -/
def subs {α : Type} : List α → Nat → List (List α)
  | _, 0 => [[]]
  | [], _ + 1 => []
  | a :: l, k + 1 => (subs l k).map (a :: ·) ++ subs l (k + 1)

/-- The combinations of `size` indices out of `0, …, n - 1`, in lexicographic order. -/
def combos (n size : Nat) : List (List Nat) := subs (List.range n) size

theorem mem_subs {α : Type} {l : List α} {k : Nat} {S : List α} :
    S ∈ subs l k ↔ S <+ l ∧ S.length = k := by
  induction l generalizing k S with
  | nil =>
    cases k with
    | zero =>
      simp only [subs, List.mem_singleton, List.sublist_nil]
      constructor
      · rintro rfl
        exact ⟨rfl, rfl⟩
      · exact And.left
    | succ k =>
      simp only [subs, List.sublist_nil]
      constructor
      · intro h
        exact absurd h List.not_mem_nil
      · rintro ⟨rfl, hl⟩
        exact Nat.noConfusion hl
  | cons a l ih =>
    cases k with
    | zero =>
      simp only [subs, List.mem_singleton, List.length_eq_zero_iff]
      constructor
      · rintro rfl
        exact ⟨List.nil_sublist _, rfl⟩
      · exact And.right
    | succ k =>
      simp only [subs, List.mem_append, List.mem_map]
      constructor
      · rintro (⟨T, hT, rfl⟩ | h)
        · rw [ih] at hT
          exact ⟨hT.1.cons_cons a, by rw [List.length_cons, hT.2]⟩
        · rw [ih] at h
          exact ⟨h.1.cons a, h.2⟩
      · rintro ⟨h, hl⟩
        rcases List.sublist_cons_iff.1 h with h | ⟨r, rfl, hr⟩
        · exact Or.inr (ih.2 ⟨h, hl⟩)
        · exact Or.inl ⟨r, ih.2 ⟨hr, Nat.succ.inj hl⟩, rfl⟩

/-- An increasing list contained in another increasing list is a sublist of it. -/
theorem sublist_of_subset {l₁ l₂ : List Nat} (h₁ : l₁.Pairwise (· < ·))
    (h₂ : l₂.Pairwise (· < ·)) (h : l₁ ⊆ l₂) : l₁ <+ l₂ := by
  induction l₂ generalizing l₁ with
  | nil =>
    cases l₁ with
    | nil => exact List.nil_sublist _
    | cons a t => exact absurd (h (List.mem_cons.2 (Or.inl rfl))) (List.not_mem_nil)
  | cons b l₂ ih =>
    cases l₁ with
    | nil => exact List.nil_sublist _
    | cons a t =>
      rw [List.pairwise_cons] at h₁ h₂
      have ha : a ∈ b :: l₂ := h (List.mem_cons.2 (Or.inl rfl))
      by_cases hab : a = b
      · subst hab
        apply List.Sublist.cons_cons
        apply ih h₁.2 h₂.2
        intro x hx
        rcases List.mem_cons.1 (h (List.mem_cons_of_mem _ hx)) with rfl | hx'
        · exact absurd (h₁.1 _ hx) (Nat.lt_irrefl _)
        · exact hx'
      · have ha' : a ∈ l₂ := by
          rcases List.mem_cons.1 ha with h | h
          · exact absurd h hab
          · exact h
        have hba : b < a := h₂.1 a ha'
        apply List.Sublist.cons
        apply ih (List.pairwise_cons.2 h₁) h₂.2
        intro x hx
        rcases List.mem_cons.1 (h hx) with rfl | hx'
        · rcases List.mem_cons.1 hx with rfl | hxt
          · exact absurd hba (Nat.lt_irrefl _)
          · exact absurd (Nat.lt_trans hba (h₁.1 _ hxt)) (Nat.lt_irrefl _)
        · exact hx'

/-- `List.range n` is increasing. Core's `List.pairwise_lt_range` uses `Classical.choice`. -/
theorem pairwise_range (n : Nat) : (List.range n).Pairwise (· < ·) := by
  induction n with
  | zero => exact List.Pairwise.nil
  | succ n ih =>
    rw [List.range_succ, List.pairwise_append]
    refine ⟨ih, List.pairwise_singleton _ _, fun a ha b hb => ?_⟩
    rw [List.mem_singleton] at hb
    subst hb
    exact List.mem_range.1 ha

/-- The bridge to the list form: the index sets are the increasing lists below `n`. -/
theorem sublist_range_iff {S : List Nat} {n : Nat} :
    S <+ List.range n ↔ S.Pairwise (· < ·) ∧ ∀ x ∈ S, x < n := by
  constructor
  · intro h
    exact ⟨List.Pairwise.sublist h (pairwise_range n),
      fun x hx => List.mem_range.1 (h.subset hx)⟩
  · intro ⟨hS, hn⟩
    exact sublist_of_subset hS (pairwise_range n) (fun x hx => List.mem_range.2 (hn x hx))

/-- `combos n size` lists exactly the index sets of `size` elements. -/
theorem mem_combos {n size : Nat} {S : List Nat} :
    S ∈ combos n size ↔ S <+ List.range n ∧ S.length = size :=
  mem_subs

/-- Two index sets with one inside the other, as sets, are sublists. -/
theorem sublist_of_subset_range {n : Nat} {S T : List Nat} (hS : S <+ List.range n)
    (hT : T <+ List.range n) (h : S ⊆ T) : S <+ T :=
  sublist_of_subset (sublist_range_iff.1 hS).1 (sublist_range_iff.1 hT).1 h

/-! ## The procedure -/

/-- The set `c` contains one of `found`. The Rust code's `covered`. -/
def covered (found : List (List Nat)) (c : List Nat) : Bool :=
  found.any fun f => f.all fun i => c.contains i

/-- Walk the combinations `cs` of one size: keep each that is not covered and satisfies
`pred`. -/
def scan (pred : List Nat → Bool) : List (List Nat) → List (List Nat) → List (List Nat)
  | found, [] => found
  | found, c :: cs => scan pred (if !covered found c && pred c then found ++ [c] else found) cs

/-- The minimal sets of at most `k` of the indices `0, …, n - 1` for which `pred` holds, by
increasing size. The Rust `minimal_sets(n, k, pred)`. -/
def minimalSets (n k : Nat) (pred : List Nat → Bool) : List (List Nat) :=
  (List.range (min k n + 1)).foldl (fun found size => scan pred found (combos n size)) []

/-- `S` is a minimal set: an index set for which `pred` holds and for none of its proper
subsets. -/
def IsMinimal (n : Nat) (pred : List Nat → Bool) (S : List Nat) : Prop :=
  S <+ List.range n ∧ pred S = true ∧ ∀ T, T <+ S → pred T = true → T = S

/-- `pred` is upward closed on index sets: it holds for every superset of a set it holds for. -/
def UpClosed (n : Nat) (pred : List Nat → Bool) : Prop :=
  ∀ S T, T <+ List.range n → S <+ T → pred S = true → pred T = true

/-- `List.contains` on `Nat` is membership. Core's `List.contains_iff_mem` reaches `Classical.choice`
through the `LawfulBEq Nat` instance it finds. -/
theorem contains_iff_mem {c : List Nat} {i : Nat} : c.contains i = true ↔ i ∈ c := by
  induction c with
  | nil => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | cons b c ih =>
    show (match i == b with | true => true | false => c.contains i) = true ↔ i ∈ b :: c
    cases h : i == b with
    | true =>
      have : i = b := Nat.eq_of_beq_eq_true h
      subst this
      exact ⟨fun _ => List.mem_cons_self .., fun _ => rfl⟩
    | false =>
      rw [List.mem_cons, ← ih]
      exact ⟨Or.inr, fun h' => h'.elim (fun e => absurd h (by rw [e]; show ¬ (Nat.beq b b = false); rw [Nat.beq_refl]; decide)) id⟩

theorem covered_iff {found : List (List Nat)} {c : List Nat} :
    covered found c = true ↔ ∃ f ∈ found, f ⊆ c := by
  constructor
  · intro h
    obtain ⟨f, hf, hall⟩ := List.any_eq_true.1 h
    exact ⟨f, hf, fun i hi => contains_iff_mem.1 (List.all_eq_true.1 hall i hi)⟩
  · intro ⟨f, hf, hfc⟩
    exact List.any_eq_true.2 ⟨f, hf, List.all_eq_true.2 fun i hi => contains_iff_mem.2 (hfc hi)⟩

theorem mem_scan_of_mem {pred : List Nat → Bool} {cs found : List (List Nat)} {f : List Nat}
    (h : f ∈ found) : f ∈ scan pred found cs := by
  induction cs generalizing found with
  | nil => exact h
  | cons c cs ih =>
    apply ih
    split
    · exact List.mem_append_left _ h
    · exact h

theorem covered_scan_of_covered {pred : List Nat → Bool} {cs found : List (List Nat)}
    {c : List Nat} (h : covered found c = true) : covered (scan pred found cs) c = true := by
  obtain ⟨f, hf, hfc⟩ := covered_iff.1 h
  exact covered_iff.2 ⟨f, mem_scan_of_mem hf, hfc⟩

/-- A set the scan keeps was already found, or is a combination it walked that satisfies
`pred` and contains no set found before the scan. -/
theorem mem_scan {pred : List Nat → Bool} {cs found : List (List Nat)} {x : List Nat}
    (h : x ∈ scan pred found cs) :
    x ∈ found ∨ (x ∈ cs ∧ pred x = true ∧ covered found x = false) := by
  induction cs generalizing found with
  | nil => exact Or.inl h
  | cons c cs ih =>
    simp only [scan] at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, Bool.not_eq_true'] at hc
      rcases ih h with h | ⟨hx, hp, hcov⟩
      · rcases List.mem_append.1 h with h | h
        · exact Or.inl h
        · simp only [List.mem_singleton] at h
          subst h
          exact Or.inr ⟨List.mem_cons_self .., hc.2, hc.1⟩
      · refine Or.inr ⟨List.mem_cons_of_mem _ hx, hp, ?_⟩
        cases hf : covered found x
        · rfl
        · have := covered_iff.1 hf
          obtain ⟨f, hf, hfx⟩ := this
          have : covered (found ++ [c]) x = true :=
            covered_iff.2 ⟨f, List.mem_append_left _ hf, hfx⟩
          rw [this] at hcov
          exact absurd hcov (by decide)
    · rcases ih h with h | ⟨hx, hp, hcov⟩
      · exact Or.inl h
      · exact Or.inr ⟨List.mem_cons_of_mem _ hx, hp, hcov⟩

/-- Every combination the scan walks that satisfies `pred` ends up covered. -/
theorem covered_scan {pred : List Nat → Bool} {cs found : List (List Nat)} {c : List Nat}
    (hc : c ∈ cs) (hp : pred c = true) : covered (scan pred found cs) c = true := by
  induction cs generalizing found with
  | nil => simp at hc
  | cons d cs ih =>
    simp only [scan]
    rcases List.mem_cons.1 hc with rfl | hc
    · apply covered_scan_of_covered
      split
      · exact covered_iff.2 ⟨c, List.mem_append_right _ (by simp), List.Subset.refl _⟩
      · rename_i h
        simp only [hp, Bool.and_true, Bool.not_eq_true', Bool.not_eq_false] at h
        exact h
    · exact ih hc

/-- After the sizes below `s`: every set found is minimal and smaller than `s`, and every
index set smaller than `s` that satisfies `pred` contains a set found. -/
def Inv (n : Nat) (pred : List Nat → Bool) (s : Nat) (found : List (List Nat)) : Prop :=
  (∀ f ∈ found, IsMinimal n pred f ∧ f.length < s) ∧
  (∀ T, T <+ List.range n → T.length < s → pred T = true → covered found T = true)

theorem inv_scan {n : Nat} {pred : List Nat → Bool} {s : Nat} {found : List (List Nat)}
    (h : Inv n pred s found) : Inv n pred (s + 1) (scan pred found (combos n s)) := by
  constructor
  · intro f hf
    rcases mem_scan hf with hf | ⟨hfc, hp, hcov⟩
    · exact ⟨(h.1 f hf).1, Nat.lt_succ_of_lt (h.1 f hf).2⟩
    · obtain ⟨hfr, hfl⟩ := mem_combos.1 hfc
      refine ⟨⟨hfr, hp, fun T hT hpT => ?_⟩, by omega⟩
      by_cases hTf : T = f
      · exact hTf
      · have hlt : T.length < s := by
          have := hT.length_le
          have : T.length ≠ f.length := fun he => hTf (hT.eq_of_length he)
          omega
        obtain ⟨g, hg, hgT⟩ := covered_iff.1 (h.2 T (hT.trans hfr) hlt hpT)
        have : covered found f = true := covered_iff.2 ⟨g, hg, fun x hx => hT.subset (hgT hx)⟩
        rw [this] at hcov
        exact absurd hcov (by decide)
  · intro T hT hl hp
    by_cases hls : T.length < s
    · exact covered_scan_of_covered (h.2 T hT hls hp)
    · exact covered_scan (mem_combos.2 ⟨hT, by omega⟩) hp

theorem inv_foldl {n : Nat} {pred : List Nat → Bool} (s : Nat) :
    Inv n pred s ((List.range s).foldl (fun found size => scan pred found (combos n size)) []) := by
  induction s with
  | zero => exact ⟨fun f hf => by simp at hf, fun T _ hl _ => absurd hl (Nat.not_lt_zero _)⟩
  | succ s ih =>
    rw [List.range_succ, List.foldl_append]
    exact inv_scan ih

theorem inv_minimalSets (n k : Nat) (pred : List Nat → Bool) :
    Inv n pred (min k n + 1) (minimalSets n k pred) :=
  inv_foldl _

/-! ## Correctness -/

/-- **Exactness.** The result holds exactly the minimal sets of at most `k` indices. No
hypothesis on `pred`. -/
theorem mem_minimalSets {n k : Nat} {pred : List Nat → Bool} {S : List Nat} :
    S ∈ minimalSets n k pred ↔ IsMinimal n pred S ∧ S.length ≤ k := by
  have inv := inv_minimalSets n k pred
  constructor
  · intro h
    have := inv.1 S h
    exact ⟨this.1, by have := this.2; have := Nat.min_le_left k n; omega⟩
  · intro ⟨hm, hk⟩
    have hn : S.length ≤ n := by simpa using hm.1.length_le
    have hl : S.length < min k n + 1 := by have := Nat.le_min.2 ⟨hk, hn⟩; omega
    obtain ⟨f, hf, hfS⟩ := covered_iff.1 (inv.2 S hm.1 hl hm.2.1)
    have hfm := (inv.1 f hf).1
    have : f = S := hm.2.2 f (sublist_of_subset_range hfm.1 hm.1 hfS) hfm.2.1
    exact this ▸ hf

/-- Every index set of at most `k` elements that satisfies `pred` contains a set of the
result. -/
theorem covered_minimalSets {n k : Nat} {pred : List Nat → Bool} {T : List Nat}
    (hT : T <+ List.range n) (hk : T.length ≤ k) (hp : pred T = true) :
    ∃ f ∈ minimalSets n k pred, f <+ T := by
  have inv := inv_minimalSets n k pred
  have hn : T.length ≤ n := by simpa using hT.length_le
  have hl : T.length < min k n + 1 := by have := Nat.le_min.2 ⟨hk, hn⟩; omega
  obtain ⟨f, hf, hfT⟩ := covered_iff.1 (inv.2 T hT hl hp)
  exact ⟨f, hf, sublist_of_subset_range (inv.1 f hf).1.1 hT hfT⟩

/-- **The verdict.** For `m ≤ k`, the result has a set of at most `m` indices exactly when some
index set of at most `m` elements satisfies `pred`. `tolerates` and `resistsCompromise` are
`met` when there is none. No hypothesis on `pred`. -/
theorem exists_small_iff {n k m : Nat} {pred : List Nat → Bool} (hm : m ≤ k) :
    (∃ S ∈ minimalSets n k pred, S.length ≤ m) ↔
      ∃ S, S <+ List.range n ∧ S.length ≤ m ∧ pred S = true := by
  constructor
  · intro ⟨S, hS, hl⟩
    have := (mem_minimalSets.1 hS).1
    exact ⟨S, this.1, hl, this.2.1⟩
  · intro ⟨S, hS, hl, hp⟩
    obtain ⟨f, hf, hfS⟩ := covered_minimalSets hS (Nat.le_trans hl hm) hp
    exact ⟨f, hf, Nat.le_trans hfS.length_le hl⟩

/-- With `pred` upward closed, the result describes `pred` on index sets of at most `k`
elements: `pred` holds exactly for the sets that contain one of the result. -/
theorem pred_iff_covered {n k : Nat} {pred : List Nat → Bool} (hup : UpClosed n pred)
    {T : List Nat} (hT : T <+ List.range n) (hk : T.length ≤ k) :
    pred T = true ↔ ∃ f ∈ minimalSets n k pred, f <+ T := by
  constructor
  · exact covered_minimalSets hT hk
  · intro ⟨f, hf, hfT⟩
    exact hup f T hT hfT (mem_minimalSets.1 hf).1.2.1

theorem scan_of_nil_mem {pred : List Nat → Bool} {cs found : List (List Nat)}
    (h : [] ∈ found) : scan pred found cs = found := by
  induction cs with
  | nil => rfl
  | cons c cs ih =>
    have : covered found c = true := covered_iff.2 ⟨[], h, List.nil_subset _⟩
    simp only [scan, this, Bool.not_true, Bool.false_and]
    exact ih

/-- The result is `[[]]` exactly when `pred` holds for the empty set. -/
theorem minimalSets_eq_nil_iff {n k : Nat} {pred : List Nat → Bool} :
    minimalSets n k pred = [[]] ↔ pred [] = true := by
  constructor
  · intro h
    have : [] ∈ minimalSets n k pred := by rw [h]; exact List.mem_singleton.2 rfl
    exact (mem_minimalSets.1 this).1.2.1
  · intro hp
    have h0 : scan pred [] (combos n 0) = [[]] := by
      rw [combos, subs.eq_1]
      show scan pred (if (!covered [] [] && pred []) = true then [] ++ [[]] else []) [] = [[]]
      rw [hp]
      rfl
    have rest : ∀ l : List Nat,
        l.foldl (fun found size => scan pred found (combos n size)) [[]] = [[]] := by
      intro l
      induction l with
      | nil => rfl
      | cons a l ih =>
        simp only [List.foldl_cons]
        rw [scan_of_nil_mem (List.mem_singleton.2 rfl)]
        exact ih
    simp only [minimalSets, List.range_succ_eq_map, List.foldl_cons, h0]
    exact rest _

/-! Pin the order: lexicographic within a size, sizes increasing. -/

example : combos 4 2 = [[0, 1], [0, 2], [0, 3], [1, 2], [1, 3], [2, 3]] := by decide

example : minimalSets 3 3 (fun S => S.contains 1 || (S.contains 0 && S.contains 2)) =
    [[1], [0, 2]] := by decide

example : minimalSets 3 1 (fun S => S.contains 1 || (S.contains 0 && S.contains 2)) =
    [[1]] := by decide

end Minimal

end Infracle
