import Infracle.Structure

/-!
# Three-valued levels (properties 2, 3 and 4)

`Circuit.level` evaluates every gate to `down`, `degraded` or `up`.

* An `and` gate takes the meet of its edges. A hard edge passes the level of its target. A soft
  edge passes `softened` of it: `down` becomes `degraded`, so a soft dependency can lower its
  dependant to `degraded` and no further.
* An `atLeast k` gate is `up` when at least `k` members are `up`, `degraded` when at least `k`
  members are at least `degraded`, and `down` otherwise. This is the `k`-th best level among
  the members.
* A basic event is `down` when it failed and `up` otherwise.

Operationally, `degraded` means the service still delivers its core function (every hard
dependency holds) while something soft is lost.
-/

namespace Infracle

namespace Dep

/-- The level an edge hands to its dependant. -/
def level {n : Nat} (ρ : Fin n → Level) (d : Dep n) : Level :=
  if d.soft then (ρ d.target).softened else ρ d.target

end Dep

namespace Gate

/-- How many of the members are at least at level `ℓ`. -/
def count {n : Nat} (ρ : Fin n → Level) (ℓ : Level) (members : List (Fin n)) : Nat :=
  members.countP fun j => decide (ℓ ≤ ρ j)

theorem count_up_le_count_degraded {n : Nat} (ρ : Fin n → Level) (members : List (Fin n)) :
    count ρ .up members ≤ count ρ .degraded members :=
  List.countP_mono_left fun j _ h => by
    simp only [decide_eq_true_eq] at h ⊢
    exact Level.le_trans (by decide) h

/-- One gate of the level function, given the levels `ρ` of the earlier gates. -/
def level {E : Type} {n : Nat} (F : E → Bool) (ρ : Fin n → Level) : Gate E n → Level
  | .event e => if F e then .down else .up
  | .and deps => Level.inf (deps.map (Dep.level ρ))
  | .atLeast k members =>
    if k ≤ count ρ .up members then .up
    else if k ≤ count ρ .degraded members then .degraded
    else .down

/-- Property 3 at one gate: at least `degraded` exactly when the hard-only function holds. -/
theorem degraded_le_level_iff {E : Type} {n : Nat} (F : E → Bool)
    (ρ : Fin n → Level) (σ : Fin n → Bool) (h : ∀ j, Level.degraded ≤ ρ j ↔ σ j = true)
    (g : Gate E n) : Level.degraded ≤ g.level F ρ ↔ g.sf false F σ = true := by
  cases g with
  | event e => cases hF : F e <;> simp [level, sf, hF] <;> decide
  | and deps =>
    simp only [level, sf, Level.le_inf_iff, List.all_eq_true, List.mem_map, Bool.or_eq_true,
      forall_exists_index, and_imp, forall_apply_eq_imp_iff₂]
    refine forall₂_congr fun d _ => ?_
    cases hs : d.soft
    · simp [Dep.level, hs, h]
    · simp [Dep.level, hs, Level.degraded_le_softened]
  | atLeast k members =>
    have hcount : count ρ .degraded members = members.countP σ :=
      List.countP_congr fun j _ => by simpa using h j
    have hmono := count_up_le_count_degraded ρ members
    simp only [level, sf, decide_eq_true_eq, ← hcount]
    split
    · next h1 => exact ⟨fun _ => Nat.le_trans h1 hmono, fun _ => by decide⟩
    · next h1 =>
      split
      · next h2 => exact ⟨fun _ => h2, fun _ => by decide⟩
      · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h2⟩

/-- Property 4 at one gate: exactly `up` when the soft-as-hard function holds. -/
theorem level_eq_up_iff {E : Type} {n : Nat} (F : E → Bool)
    (ρ : Fin n → Level) (σ : Fin n → Bool) (h : ∀ j, ρ j = Level.up ↔ σ j = true)
    (g : Gate E n) : g.level F ρ = Level.up ↔ g.sf true F σ = true := by
  cases g with
  | event e => cases hF : F e <;> simp [level, sf, hF]
  | and deps =>
    simp only [level, sf, Level.eq_up_iff, Level.le_inf_iff, List.all_eq_true, List.mem_map,
      Bool.or_eq_true, forall_exists_index, and_imp, forall_apply_eq_imp_iff₂]
    refine forall₂_congr fun d _ => ?_
    cases hs : d.soft
    · simp [Dep.level, hs, ← Level.eq_up_iff, h]
    · simp [Dep.level, hs, ← Level.eq_up_iff, Level.softened_eq_up_iff, h]
  | atLeast k members =>
    have hcount : count ρ .up members = members.countP σ :=
      List.countP_congr fun j _ => by simpa [Level.eq_up_iff] using h j
    simp only [level, sf, decide_eq_true_eq, ← hcount]
    split
    · next h1 => exact ⟨fun _ => h1, fun _ => rfl⟩
    · next h1 =>
      split
      · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h1⟩
      · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h1⟩

end Gate

namespace Circuit

/-- The level of every gate of a circuit under the failure set `F`. -/
def level {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n) : Fin n → Level :=
  eval (Gate.level F) c

/-- **Property 3.** A gate is at least `degraded` exactly when the hard-only structure function
holds: every hard dependency is up, soft ones ignored. -/
theorem degraded_le_level_iff {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n)
    (i : Fin n) : Level.degraded ≤ c.level F i ↔ c.sf false F i = true :=
  eval_rel (fun l b => Level.degraded ≤ l ↔ b = true) (Gate.level F) (Gate.sf false F)
    (fun _ _ g h => Gate.degraded_le_level_iff F _ _ h g) c i

/-- **Property 4.** A gate is `up` exactly when the structure function that treats soft
dependencies as hard holds. -/
theorem level_eq_up_iff {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n)
    (i : Fin n) : c.level F i = Level.up ↔ c.sf true F i = true :=
  eval_rel (fun l b => l = Level.up ↔ b = true) (Gate.level F) (Gate.sf true F)
    (fun _ _ g h => Gate.level_eq_up_iff F _ _ h g) c i

/-- Soft-as-hard implies hard-only: a soft dependency can only add requirements. -/
theorem sf_soft_le_sf_hard {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n) (i : Fin n) :
    c.sf true F i = true → c.sf false F i = true := by
  intro h
  rw [← degraded_le_level_iff, (level_eq_up_iff F c i).2 h]
  decide

/-- **Property 2.** The level is monotone: if `F ⊆ G`, a gate under `G` is at most as high as
under `F`. It follows from properties 1, 3 and 4, because a level is fixed by two facts, being
at least `degraded` and being `up`, and both are monotone. -/
theorem level_mono {E : Type} {n : Nat} {F G : E → Bool} (hFG : FailSubset F G)
    (c : Circuit E n) (i : Fin n) : c.level G i ≤ c.level F i := by
  rcases Level.cases_three (c.level G i) with h | h | h
  · rw [h]; exact Level.down_le _
  · have h3 := (degraded_le_level_iff G c i).1 (by rw [h]; exact Level.le_refl _)
    have := (degraded_le_level_iff F c i).2 (sf_mono false hFG c i h3)
    rw [h]; exact this
  · have h4 := (level_eq_up_iff G c i).1 h
    have := (level_eq_up_iff F c i).2 (sf_mono true hFG c i h4)
    rw [h, this]; exact Level.le_refl _

/-- The level is exactly what the two binary functions say, as the prototype's `survives`
reports it: `up` if soft-as-hard holds, else `degraded` if hard-only holds, else `down`. -/
theorem level_eq_ite {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n) (i : Fin n) :
    c.level F i = if c.sf true F i = true then .up
      else if c.sf false F i = true then .degraded else .down := by
  have h3 := degraded_le_level_iff F c i
  have h4 := level_eq_up_iff F c i
  rcases Level.cases_three (c.level F i) with h | h | h
  · rw [h] at h3 h4 ⊢
    have a : ¬ c.sf true F i = true := fun x => absurd (h4.2 x) (by decide)
    have b : ¬ c.sf false F i = true := fun x => absurd (h3.2 x) (by decide)
    simp [a, b]
  · rw [h] at h3 h4 ⊢
    have a : ¬ c.sf true F i = true := fun x => absurd (h4.2 x) (by decide)
    have b : c.sf false F i = true := h3.1 (by decide)
    simp [a, b]
  · rw [h] at h3 h4 ⊢
    have a : c.sf true F i = true := h4.1 rfl
    simp [a]

end Circuit

end Infracle
