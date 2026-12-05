import Infracle.Circuit

/-!
# The binary structure function and its monotonicity (property 1)

`Circuit.sf` is the structure function of `docs/design.md`: given the set of failed basic
events, is each gate up? A failure set is a predicate `F : E → Bool` (`F e = true` means `e`
failed), ordered by inclusion.

A `Mode` picks how the two optional parts of the model are read.

* Soft edges are ignored (`core`, the prototype's `up(..., with_soft=False)`) or count as hard
  (the prototype's `with_soft=True`).
* A role `atLeast k spare` needs `k` members (`core`) or `k + spare` (full capacity).

`Mode.core` is the function that says "the service still works"; `Mode.full` says "nothing is
lost": soft edges as hard and every role at full capacity.
-/

namespace Infracle

/-- `F ⊆ G`: every event that failed in `F` has failed in `G`. -/
def FailSubset {E : Type} (F G : E → Bool) : Prop := ∀ e, F e = true → G e = true

theorem FailSubset.refl {E : Type} (F : E → Bool) : FailSubset F F := fun _ h => h

theorem FailSubset.trans {E : Type} {F G H : E → Bool}
    (h₁ : FailSubset F G) (h₂ : FailSubset G H) : FailSubset F H :=
  fun e h => h₂ e (h₁ e h)

/-- How the structure function reads soft edges and capacity. -/
structure Mode where
  /-- Soft edges count as hard. When `false` they are ignored. -/
  softIsHard : Bool
  /-- An `atLeast k spare` gate needs `k + spare` members. When `false` it needs `k`. -/
  needSpare : Bool

namespace Mode

/-- Soft edges ignored, `k` members needed: the service still delivers its core function. -/
def core : Mode := ⟨false, false⟩

/-- Soft edges as hard, `k` members needed. Equals `full` on circuits with no spare. -/
def softHard : Mode := ⟨true, false⟩

/-- Soft edges as hard, `k + spare` members needed: nothing is lost. -/
def full : Mode := ⟨true, true⟩

/-- The number of members an `atLeast k spare` gate needs. -/
def need (md : Mode) (k spare : Nat) : Nat := if md.needSpare then k + spare else k

end Mode

namespace Gate

/-- One gate of the structure function, given the values `σ` of the earlier gates. -/
def sf {E : Type} {n : Nat} (md : Mode) (F : E → Bool) (σ : Fin n → Bool) :
    Gate E n → Bool
  | .event e => !F e
  | .and deps => deps.all fun d => (d.soft && !md.softIsHard) || σ d.target
  | .atLeast k spare members => decide (md.need k spare ≤ members.countP σ)
  | .failover k spare members _ => decide (md.need k spare ≤ members.countP σ)

/-- A failover gate reads as `atLeast k spare` in the structure function, in every mode. -/
theorem sf_failover {E : Type} {n : Nat} (md : Mode) (F : E → Bool) (σ : Fin n → Bool)
    (k spare : Nat) (members : List (Fin n)) (primary : Nat) :
    (Gate.failover k spare members primary : Gate E n).sf md F σ =
      (Gate.atLeast k spare members : Gate E n).sf md F σ := rfl

/-- More failures never turn a stopped gate back on, gate by gate. -/
theorem sf_mono {E : Type} {n : Nat} (md : Mode) {F G : E → Bool}
    (hFG : FailSubset F G) (σG σF : Fin n → Bool) (hσ : ∀ j, σG j = true → σF j = true)
    (g : Gate E n) : g.sf md G σG = true → g.sf md F σF = true := by
  cases g with
  | event e =>
    simp only [sf, Bool.not_eq_true']
    intro h
    cases hF : F e
    · rfl
    · simp [hFG e hF] at h
  | and deps =>
    simp only [sf, List.all_eq_true]
    intro h d hd
    have := h d hd
    simp only [Bool.or_eq_true] at this ⊢
    exact this.imp_right (hσ _)
  | atLeast k spare members =>
    simp only [sf, decide_eq_true_eq]
    intro h
    exact Nat.le_trans h (List.countP_mono_left fun j _ hj => hσ j hj)
  | failover k spare members _ =>
    simp only [sf, decide_eq_true_eq]
    intro h
    exact Nat.le_trans h (List.countP_mono_left fun j _ hj => hσ j hj)

end Gate

namespace Circuit

/-- The structure function of a circuit: is gate `i` up under the failure set `F`? -/
def sf {E : Type} {n : Nat} (md : Mode) (F : E → Bool) (c : Circuit E n) : Fin n → Bool :=
  eval (Gate.sf md F) c

/-- **Property 1.** More failures never bring a gate back up: if `F ⊆ G` and gate `i` is up
under `G`, it is up under `F`. Holds in every `Mode`. -/
theorem sf_mono {E : Type} {n : Nat} (md : Mode) {F G : E → Bool}
    (hFG : FailSubset F G) (c : Circuit E n) (i : Fin n) :
    c.sf md G i = true → c.sf md F i = true :=
  eval_rel (fun a b => a = true → b = true) (Gate.sf md G) (Gate.sf md F)
    (fun _ _ g hρσ => Gate.sf_mono md hFG _ _ hρσ g) c i

/-- The failure set `F` stops gate `i`. -/
def Stops {E : Type} {n : Nat} (md : Mode) (c : Circuit E n) (i : Fin n)
    (F : E → Bool) : Prop :=
  c.sf md F i = false

/-- The sets that stop a gate are closed upward: a superset of a stopping set stops the gate.
Minimal-cut-set enumeration by increasing size relies on this. A candidate that contains a cut
already found stops the gate, so it is not minimal and can be skipped. -/
theorem stops_upward_closed {E : Type} {n : Nat} (md : Mode) {F G : E → Bool}
    (hFG : FailSubset F G) (c : Circuit E n) (i : Fin n) :
    Stops md c i F → Stops md c i G := by
  intro h
  unfold Stops at *
  cases hG : c.sf md G i
  · rfl
  · have := sf_mono md hFG c i hG
    simp [h] at this

end Circuit

end Infracle
