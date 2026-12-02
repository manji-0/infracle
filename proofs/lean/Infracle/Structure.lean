import Infracle.Circuit

/-!
# The binary structure function and its monotonicity (property 1)

`Circuit.sf` is the structure function of `docs/design.md`: given the set of failed basic
events, is each gate up? A failure set is a predicate `F : E → Bool` (`F e = true` means `e`
failed), ordered by inclusion.

`withSoft` picks how soft edges are read. `false` ignores them (the hard-only function, the
prototype's `up(..., with_soft=False)`). `true` treats them as hard (`with_soft=True`).
-/

namespace Infracle

/-- `F ⊆ G`: every event that failed in `F` has failed in `G`. -/
def FailSubset {E : Type} (F G : E → Bool) : Prop := ∀ e, F e = true → G e = true

theorem FailSubset.refl {E : Type} (F : E → Bool) : FailSubset F F := fun _ h => h

theorem FailSubset.trans {E : Type} {F G H : E → Bool}
    (h₁ : FailSubset F G) (h₂ : FailSubset G H) : FailSubset F H :=
  fun e h => h₂ e (h₁ e h)

namespace Gate

/-- One gate of the structure function, given the values `σ` of the earlier gates. -/
def sf {E : Type} {n : Nat} (withSoft : Bool) (F : E → Bool) (σ : Fin n → Bool) :
    Gate E n → Bool
  | .event e => !F e
  | .and deps => deps.all fun d => (d.soft && !withSoft) || σ d.target
  | .atLeast k members => decide (k ≤ members.countP σ)

/-- More failures never turn a stopped gate back on, gate by gate. -/
theorem sf_mono {E : Type} {n : Nat} (withSoft : Bool) {F G : E → Bool}
    (hFG : FailSubset F G) (σG σF : Fin n → Bool) (hσ : ∀ j, σG j = true → σF j = true)
    (g : Gate E n) : g.sf withSoft G σG = true → g.sf withSoft F σF = true := by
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
  | atLeast k members =>
    simp only [sf, decide_eq_true_eq]
    intro h
    exact Nat.le_trans h (List.countP_mono_left fun j _ hj => hσ j hj)

end Gate

namespace Circuit

/-- The structure function of a circuit: is gate `i` up under the failure set `F`? -/
def sf {E : Type} {n : Nat} (withSoft : Bool) (F : E → Bool) (c : Circuit E n) : Fin n → Bool :=
  eval (Gate.sf withSoft F) c

/-- **Property 1.** More failures never bring a gate back up: if `F ⊆ G` and gate `i` is up
under `G`, it is up under `F`. Holds for both readings of soft edges. -/
theorem sf_mono {E : Type} {n : Nat} (withSoft : Bool) {F G : E → Bool}
    (hFG : FailSubset F G) (c : Circuit E n) (i : Fin n) :
    c.sf withSoft G i = true → c.sf withSoft F i = true :=
  eval_rel (fun a b => a = true → b = true) (Gate.sf withSoft G) (Gate.sf withSoft F)
    (fun _ _ g hρσ => Gate.sf_mono withSoft hFG _ _ hρσ g) c i

/-- The failure set `F` stops gate `i`. -/
def Stops {E : Type} {n : Nat} (withSoft : Bool) (c : Circuit E n) (i : Fin n)
    (F : E → Bool) : Prop :=
  c.sf withSoft F i = false

/-- The sets that stop a gate are closed upward: a superset of a stopping set stops the gate.
Minimal-cut-set enumeration by increasing size relies on this. It discards a candidate that
contains a cut already found, because that candidate stops the gate and is not minimal; and it
may stop growing a set once it stops the gate. -/
theorem stops_upward_closed {E : Type} {n : Nat} (withSoft : Bool) {F G : E → Bool}
    (hFG : FailSubset F G) (c : Circuit E n) (i : Fin n) :
    Stops withSoft c i F → Stops withSoft c i G := by
  intro h
  unfold Stops at *
  cases hG : c.sf withSoft G i
  · rfl
  · have := sf_mono withSoft hFG c i hG
    simp [h] at this

end Circuit

end Infracle
