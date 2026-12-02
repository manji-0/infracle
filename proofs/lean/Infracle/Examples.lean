import Infracle.Degraded

/-!
# Worked examples

Small circuits whose levels are checked by `decide`. They guard the definitions against a
slip the theorems cannot see (a flipped comparison, an off-by-one in a threshold), and they
repeat the verdicts of the prototype's `survives`.
-/

namespace Infracle.Example

/-- Basic events: the zone `z`, two VMs in it, one VM in another zone, and a cache. -/
inductive Ev where
  | zone | vm1 | vm2 | vm3 | cache
  deriving DecidableEq

open Ev

/-- Gates, in order.

* 0 `zone`, 1 `vm1`, 2 `vm2`, 3 `vm3`, 4 `cache`: basic events.
* 5 `A`: `vm1` placed in `zone`. 6 `B`: `vm2` placed in `zone`. `vm3` is placed nowhere.
* 7 `Web`: a role needing 1 of {A, B}. 8 `Web3`: a role needing 1 of {A, B, vm3}.
* 9 `Svc`: requires `Web` (hard) and `cache` (soft).
* 10 `Svc3`: requires `Web3` (hard) and `cache` (soft). -/
def circuit : Circuit Ev 11 :=
  .push (.push (.push (.push (.push (.push (.push (.push (.push (.push (.push .empty
    (.event zone)) (.event vm1)) (.event vm2)) (.event vm3)) (.event cache))
    (.and [⟨0, false⟩, ⟨1, false⟩]))
    (.and [⟨0, false⟩, ⟨2, false⟩]))
    (.atLeast 1 [5, 6]))
    (.atLeast 1 [5, 6, 3]))
    (.and [⟨7, false⟩, ⟨4, true⟩]))
    (.and [⟨8, false⟩, ⟨4, true⟩])

def failing (xs : List Ev) : Ev → Bool := fun e => decide (e ∈ xs)

/-- Gate indices, named. -/
def svc : Fin 11 := 9
def svc3 : Fin 11 := 10

section
open Level
-- Nothing failed: up.
example : circuit.level (failing []) svc = up := by decide
-- One of two VMs lost: the role still holds.
example : circuit.level (failing [vm1]) svc = up := by decide
-- Both VMs lost: down.
example : circuit.level (failing [vm1, vm2]) svc = down := by decide
-- The soft cache lost: degraded, as `survives(Checkout, LoseCache)`.
example : circuit.level (failing [cache]) svc = degraded := by decide
-- The cache and one VM lost: still degraded.
example : circuit.level (failing [vm1, cache]) svc = degraded := by decide
-- The cache and both VMs lost: a soft loss never hides a hard one.
example : circuit.level (failing [vm1, vm2, cache]) svc = down := by decide
-- Losing the shared zone takes both VMs at once: the redundancy was not independent.
example : circuit.level (failing [zone]) svc = down := by decide
-- A third VM in another zone survives the zone loss.
example : circuit.level (failing [zone]) svc3 = up := by decide
example : circuit.level (failing [zone, cache]) svc3 = degraded := by decide
example : circuit.level (failing [zone, vm3]) svc3 = down := by decide
end

end Infracle.Example
