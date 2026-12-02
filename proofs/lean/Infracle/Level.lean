/-!
# Three availability levels

`down < degraded < up`. A service is `up` when nothing is lost, `degraded` when it still
delivers its core function but has lost something (a soft dependency, or the capacity margin of
a role), and `down` otherwise. `Infracle/Degraded.lean` makes this precise.
-/

namespace Infracle

inductive Level where
  | down
  | degraded
  | up
  deriving DecidableEq, Repr

namespace Level

def rank : Level → Nat
  | down => 0
  | degraded => 1
  | up => 2

instance : LE Level := ⟨fun a b => a.rank ≤ b.rank⟩
instance : LT Level := ⟨fun a b => a.rank < b.rank⟩

instance (a b : Level) : Decidable (a ≤ b) := inferInstanceAs (Decidable (a.rank ≤ b.rank))
instance (a b : Level) : Decidable (a < b) := inferInstanceAs (Decidable (a.rank < b.rank))

theorem le_def {a b : Level} : a ≤ b ↔ a.rank ≤ b.rank := Iff.rfl

theorem le_refl (a : Level) : a ≤ a := Nat.le_refl _
theorem le_trans {a b c : Level} (h₁ : a ≤ b) (h₂ : b ≤ c) : a ≤ c := Nat.le_trans h₁ h₂
theorem le_total (a b : Level) : a ≤ b ∨ b ≤ a := by
  cases a <;> cases b <;> decide
theorem le_antisymm {a b : Level} (h₁ : a ≤ b) (h₂ : b ≤ a) : a = b := by
  revert h₁ h₂; cases a <;> cases b <;> decide

theorem down_le (a : Level) : down ≤ a := by cases a <;> decide
theorem le_up (a : Level) : a ≤ up := by cases a <;> decide

/-- Every level is one of the three. -/
theorem cases_three (a : Level) : a = down ∨ a = degraded ∨ a = up := by
  cases a <;> simp

theorem eq_up_iff {a : Level} : a = up ↔ up ≤ a := by
  cases a <;> decide

theorem eq_down_iff {a : Level} : a = down ↔ a ≤ down := by
  cases a <;> decide

/-- The meet: the worse of two levels. -/
def min (a b : Level) : Level := if a ≤ b then a else b

theorem le_min_iff {a b c : Level} : c ≤ min a b ↔ c ≤ a ∧ c ≤ b := by
  cases a <;> cases b <;> cases c <;> decide

/-- Soft damage: a soft dependency that is not up pulls its dependant to degraded, and no lower.
This is the one place a soft edge differs from a hard one. -/
def softened : Level → Level
  | down => degraded
  | degraded => degraded
  | up => up

theorem degraded_le_softened (a : Level) : degraded ≤ softened a := by
  cases a <;> decide

theorem softened_eq_up_iff {a : Level} : softened a = up ↔ a = up := by
  cases a <;> decide

theorem softened_mono {a b : Level} (h : a ≤ b) : softened a ≤ softened b := by
  revert h; cases a <;> cases b <;> decide

/-- The meet of a list of levels, `up` for the empty list. -/
def inf : List Level → Level
  | [] => up
  | l :: ls => min l (inf ls)

theorem le_inf_iff {c : Level} : ∀ {ls : List Level}, c ≤ inf ls ↔ ∀ l ∈ ls, c ≤ l
  | [] => by simp [inf, le_up]
  | l :: ls => by
    rw [inf, le_min_iff, le_inf_iff]
    simp

end Level

end Infracle
