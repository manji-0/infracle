import Infracle.Level

/-!
# Gate circuits

A circuit is a list of gates in topological order. The gate at position `n` can refer only to
the `n` gates before it (`Fin n`), so a cycle cannot be written and a gate can be shared by
many parents, as in the Rust `Circuit`. A node of the model (domain, component, role, service)
is one gate; the structural-function table of `docs/design.md` is read off the gates below
(see `proofs/lean/README.md`).
-/

namespace Infracle

/-- An edge of an `and` gate. A soft edge (`requires(...).soft()`) can only degrade. -/
structure Dep (n : Nat) where
  target : Fin n
  soft : Bool

/-- A gate that sits after `n` earlier gates. `E` is the type of basic events. -/
inductive Gate (E : Type) (n : Nat) where
  /-- The basic event `e` has not failed. -/
  | event (e : E)
  /-- All hard dependencies are up. Soft ones do not stop it. -/
  | and (deps : List (Dep n))
  /-- At least `k` of the members are up (a role with `needs k`). -/
  | atLeast (k : Nat) (members : List (Fin n))

/-- A circuit of `n` gates, built from the first gate to the last. -/
inductive Circuit (E : Type) : Nat → Type where
  | empty : Circuit E 0
  | push {n : Nat} (c : Circuit E n) (g : Gate E n) : Circuit E (n + 1)

namespace Circuit

/-- Evaluate every gate once, in order. `step` reads one gate given the values of the earlier
gates; the structure function and the level are two choices of `step`. -/
def eval {E α : Type} (step : ∀ {m : Nat}, (Fin m → α) → Gate E m → α) :
    ∀ {n : Nat}, Circuit E n → Fin n → α
  | _, .empty => fun i => i.elim0
  | _, @Circuit.push _ n c g => fun i =>
      if h : i.val < n then eval step c ⟨i.val, h⟩ else step (eval step c) g

/-- Two evaluations of the same circuit stay related when each gate preserves the relation.
One induction here serves every property proved about the circuit. -/
theorem eval_rel {E α β : Type} (R : α → β → Prop)
    (sa : ∀ {m : Nat}, (Fin m → α) → Gate E m → α)
    (sb : ∀ {m : Nat}, (Fin m → β) → Gate E m → β)
    (h : ∀ {m : Nat} (ρ : Fin m → α) (σ : Fin m → β) (g : Gate E m),
      (∀ j, R (ρ j) (σ j)) → R (sa ρ g) (sb σ g)) :
    ∀ {n : Nat} (c : Circuit E n) (i : Fin n), R (eval sa c i) (eval sb c i)
  | _, .empty, i => i.elim0
  | _, @Circuit.push _ n c g, i => by
      simp only [eval]
      split
      · exact eval_rel R sa sb h c _
      · exact h _ _ g (eval_rel R sa sb h c)

end Circuit

end Infracle
