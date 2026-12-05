import Infracle.Structure

/-!
# Three-valued levels (properties 2, 3 and 4)

`Circuit.level` evaluates every gate to `down`, `degraded` or `up`.

* An `and` gate takes the meet of its edges. A hard edge passes the level of its target. A soft
  edge passes `softened` of it: `down` becomes `degraded`, so a soft dependency can lower its
  dependant to `degraded` and no further.
* An `atLeast k spare` gate is `up` when at least `k + spare` members are `up`, `degraded` when
  at least `k` members are at least `degraded`, and `down` otherwise. With `spare = 0` this is
  the `k`-th best level among the members. With `spare > 0` it adds capacity degradation:
  fewer than `m = k + spare` live members cap the gate at `degraded`.
* A basic event is `down` when it failed and `up` otherwise.

Operationally, `degraded` means the service still delivers its core function (every hard
dependency holds and every role has its `needs` members) while something is lost: a soft
dependency, or the capacity margin of a role. Formally it is `Mode.core` true and `Mode.full`
false (`level_eq_ite`).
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
  | .atLeast k spare members =>
    if k + spare ≤ count ρ .up members then .up
    else if k ≤ count ρ .degraded members then .degraded
    else .down
  | .failover k spare members _ =>
    if k + spare ≤ count ρ .up members then .up
    else if k ≤ count ρ .degraded members then .degraded
    else .down

/-- A failover gate reads as `atLeast k spare` in the level function. -/
theorem level_failover {E : Type} {n : Nat} (F : E → Bool) (ρ : Fin n → Level)
    (k spare : Nat) (members : List (Fin n)) (primary : Nat) :
    level F ρ (.failover k spare members primary : Gate E n) =
      level F ρ (.atLeast k spare members) := rfl

/-- Without a capacity margin, `atLeast k` is the `k`-th best level among its members: it is at
least `ℓ` exactly when at least `k` members are at least `ℓ`, for `ℓ` above `down`. -/
theorem atLeast_level_ge_iff {E : Type} {n : Nat} (F : E → Bool) (ρ : Fin n → Level) (k : Nat)
    (members : List (Fin n)) {ℓ : Level} (hℓ : ℓ ≠ Level.down) :
    ℓ ≤ level F ρ (.atLeast k 0 members : Gate E n) ↔ k ≤ count ρ ℓ members := by
  have hmono := count_up_le_count_degraded ρ members
  cases ℓ with
  | down => exact absurd rfl hℓ
  | degraded =>
    simp only [level, Nat.add_zero]
    split
    · next h1 => exact ⟨fun _ => Nat.le_trans h1 hmono, fun _ => by decide⟩
    · next h1 =>
      split
      · next h2 => exact ⟨fun _ => h2, fun _ => by decide⟩
      · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h2⟩
  | up =>
    simp only [level, Nat.add_zero]
    split
    · next h1 => exact ⟨fun _ => h1, fun _ => by decide⟩
    · next h1 =>
      split <;> exact ⟨fun h => absurd h (by decide), fun h => absurd h h1⟩

/-- The `atLeast` case of property 3. -/
theorem degraded_le_level_iff_atLeast {E : Type} {n : Nat} (F : E → Bool)
    (ρ : Fin n → Level) (σ : Fin n → Bool) (h : ∀ j, Level.degraded ≤ ρ j ↔ σ j = true)
    (k spare : Nat) (members : List (Fin n)) :
    Level.degraded ≤ (Gate.atLeast k spare members : Gate E n).level F ρ ↔
      (Gate.atLeast k spare members : Gate E n).sf Mode.core F σ = true := by
  have hcount : count ρ .degraded members = members.countP σ :=
    List.countP_congr fun j _ => by simpa using h j
  have hmono := count_up_le_count_degraded ρ members
  simp only [level, sf, Mode.core, Mode.need, Bool.false_eq_true, ↓reduceIte,
    decide_eq_true_eq, ← hcount]
  split
  · next h1 =>
    exact ⟨fun _ => Nat.le_trans (Nat.le_trans (Nat.le_add_right k spare) h1) hmono,
      fun _ => by decide⟩
  · next h1 =>
    split
    · next h2 => exact ⟨fun _ => h2, fun _ => by decide⟩
    · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h2⟩

/-- The `atLeast` case of property 4. -/
theorem level_eq_up_iff_atLeast {E : Type} {n : Nat} (F : E → Bool)
    (ρ : Fin n → Level) (σ : Fin n → Bool) (h : ∀ j, ρ j = Level.up ↔ σ j = true)
    (k spare : Nat) (members : List (Fin n)) :
    (Gate.atLeast k spare members : Gate E n).level F ρ = Level.up ↔
      (Gate.atLeast k spare members : Gate E n).sf Mode.full F σ = true := by
  have hcount : count ρ .up members = members.countP σ :=
    List.countP_congr fun j _ => by simpa [Level.eq_up_iff] using h j
  simp only [level, sf, Mode.full, Mode.need, ↓reduceIte, decide_eq_true_eq, ← hcount]
  split
  · next h1 => exact ⟨fun _ => h1, fun _ => rfl⟩
  · next h1 =>
    split
    · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h1⟩
    · next h2 => exact ⟨fun h => absurd h (by decide), fun h => absurd h h1⟩

/-- Property 3 at one gate: at least `degraded` exactly when the core function holds. -/
theorem degraded_le_level_iff {E : Type} {n : Nat} (F : E → Bool)
    (ρ : Fin n → Level) (σ : Fin n → Bool) (h : ∀ j, Level.degraded ≤ ρ j ↔ σ j = true)
    (g : Gate E n) : Level.degraded ≤ g.level F ρ ↔ g.sf Mode.core F σ = true := by
  cases g with
  | event e => cases hF : F e <;> simp [level, sf, hF] <;> decide
  | and deps =>
    simp only [level, sf, Mode.core, Level.le_inf_iff, List.all_eq_true, List.mem_map,
      Bool.or_eq_true, forall_exists_index, and_imp, forall_apply_eq_imp_iff₂]
    refine forall₂_congr fun d _ => ?_
    cases hs : d.soft
    · simp [Dep.level, hs, h]
    · simp [Dep.level, hs, Level.degraded_le_softened]
  | atLeast k spare members => exact degraded_le_level_iff_atLeast F ρ σ h k spare members
  | failover k spare members p =>
    rw [level_failover, sf_failover]
    exact degraded_le_level_iff_atLeast F ρ σ h k spare members

/-- Property 4 at one gate: exactly `up` when the full function holds. -/
theorem level_eq_up_iff {E : Type} {n : Nat} (F : E → Bool)
    (ρ : Fin n → Level) (σ : Fin n → Bool) (h : ∀ j, ρ j = Level.up ↔ σ j = true)
    (g : Gate E n) : g.level F ρ = Level.up ↔ g.sf Mode.full F σ = true := by
  cases g with
  | event e => cases hF : F e <;> simp [level, sf, hF]
  | and deps =>
    simp only [level, sf, Mode.full, Level.eq_up_iff, Level.le_inf_iff, List.all_eq_true,
      List.mem_map, Bool.or_eq_true, forall_exists_index, and_imp, forall_apply_eq_imp_iff₂]
    refine forall₂_congr fun d _ => ?_
    cases hs : d.soft
    · simp [Dep.level, hs, ← Level.eq_up_iff, h]
    · simp [Dep.level, hs, ← Level.eq_up_iff, Level.softened_eq_up_iff, h]
  | atLeast k spare members => exact level_eq_up_iff_atLeast F ρ σ h k spare members
  | failover k spare members p =>
    rw [level_failover, sf_failover]
    exact level_eq_up_iff_atLeast F ρ σ h k spare members

/-- **F3, with capacity.** Statically a failover gate is `atLeast k spare` over its members:
the structure function (in every mode) and the level agree, whatever the primary. This is why
the Rust `Circuit` keeps `k` and `spare` in the gate and no longer in a side table by role.
`docs/degraded.md` reads `needs: k, degradedBelow: m` as `atLeast k (m - k)`. -/
theorem failover_static {E : Type} {n : Nat} (F : E → Bool) (k spare : Nat)
    (members : List (Fin n)) (primary : Nat) :
    (∀ (md : Mode) (σ : Fin n → Bool),
      (Gate.failover k spare members primary : Gate E n).sf md F σ =
        (Gate.atLeast k spare members : Gate E n).sf md F σ) ∧
    (∀ ρ : Fin n → Level,
      (Gate.failover k spare members primary : Gate E n).level F ρ =
        (Gate.atLeast k spare members : Gate E n).level F ρ) :=
  ⟨fun md σ => sf_failover md F σ k spare members primary,
   fun ρ => level_failover F ρ k spare members primary⟩

end Gate

namespace Circuit

/-- The level of every gate of a circuit under the failure set `F`. -/
def level {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n) : Fin n → Level :=
  eval (Gate.level F) c

/-- **Property 3.** A gate is at least `degraded` exactly when the core structure function
holds: every hard dependency is up and every role has its `k` members, soft edges ignored and
capacity margins not required. -/
theorem degraded_le_level_iff {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n)
    (i : Fin n) : Level.degraded ≤ c.level F i ↔ c.sf Mode.core F i = true :=
  eval_rel (fun l b => Level.degraded ≤ l ↔ b = true) (Gate.level F) (Gate.sf Mode.core F)
    (fun _ _ g h => Gate.degraded_le_level_iff F _ _ h g) c i

/-- **Property 4, with capacity.** A gate is `up` exactly when the full structure function
holds: soft dependencies are treated as hard and every `atLeast k spare` gate has at least
`k + spare` members up. Without capacity margins (`spare = 0` everywhere) this is the
soft-as-hard function alone, see `level_eq_up_iff_softHard`. -/
theorem level_eq_up_iff {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n)
    (i : Fin n) : c.level F i = Level.up ↔ c.sf Mode.full F i = true :=
  eval_rel (fun l b => l = Level.up ↔ b = true) (Gate.level F) (Gate.sf Mode.full F)
    (fun _ _ g h => Gate.level_eq_up_iff F _ _ h g) c i

/-- The full function implies the core function: soft edges and spare capacity only add
requirements. -/
theorem sf_full_le_sf_core {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n) (i : Fin n) :
    c.sf Mode.full F i = true → c.sf Mode.core F i = true := by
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
    have := (degraded_le_level_iff F c i).2 (sf_mono Mode.core hFG c i h3)
    rw [h]; exact this
  · have h4 := (level_eq_up_iff G c i).1 h
    have := (level_eq_up_iff F c i).2 (sf_mono Mode.full hFG c i h4)
    rw [h, this]; exact Level.le_refl _

/-- The level is exactly what the two binary functions say, as the prototype's `survives`
reports it: `up` if the full function holds, else `degraded` if the core function holds, else
`down`. -/
theorem level_eq_ite {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n) (i : Fin n) :
    c.level F i = if c.sf Mode.full F i = true then .up
      else if c.sf Mode.core F i = true then .degraded else .down := by
  have h3 := degraded_le_level_iff F c i
  have h4 := level_eq_up_iff F c i
  rcases Level.cases_three (c.level F i) with h | h | h
  · rw [h] at h3 h4 ⊢
    have a : ¬ c.sf Mode.full F i = true := fun x => absurd (h4.2 x) (by decide)
    have b : ¬ c.sf Mode.core F i = true := fun x => absurd (h3.2 x) (by decide)
    simp [a, b]
  · rw [h] at h3 h4 ⊢
    have a : ¬ c.sf Mode.full F i = true := fun x => absurd (h4.2 x) (by decide)
    have b : c.sf Mode.core F i = true := h3.1 (by decide)
    simp [a, b]
  · rw [h] at h3 h4 ⊢
    have a : c.sf Mode.full F i = true := h4.1 rfl
    simp [a]

/-- Without capacity margins the full function is the soft-as-hard function. -/
theorem sf_full_eq_sf_softHard {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n)
    (hc : c.NoSpare) : c.sf Mode.full F = c.sf Mode.softHard F :=
  eval_congr (Gate.sf Mode.full F) (Gate.sf Mode.softHard F) Gate.NoSpare
    (fun σ g hg => by
      cases g with
      | event e => rfl
      | and deps => rfl
      | atLeast k spare members =>
        have : spare = 0 := hg
        subst this
        simp [Gate.sf, Mode.need, Mode.full, Mode.softHard]
      | failover k spare members p =>
        have : spare = 0 := hg
        subst this
        simp [Gate.sf, Mode.need, Mode.full, Mode.softHard])
    c hc

/-- **Property 4, without capacity** (the statement before `degraded_below` is added): on a
circuit with no capacity margin, a gate is `up` exactly when the structure function that treats
soft dependencies as hard holds. -/
theorem level_eq_up_iff_softHard {E : Type} {n : Nat} (F : E → Bool) (c : Circuit E n)
    (hc : c.NoSpare) (i : Fin n) : c.level F i = Level.up ↔ c.sf Mode.softHard F i = true := by
  rw [level_eq_up_iff, sf_full_eq_sf_softHard F c hc]

end Circuit

end Infracle
