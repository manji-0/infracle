import Infracle.Degraded

/-!
# Worked examples

Small circuits whose levels are checked by `decide`. They guard the definitions against a
slip the theorems cannot see (a flipped comparison, an off-by-one in a threshold), and they
repeat the verdicts of the prototype's `survives`.
-/

namespace Infracle.Example

/-- Basic events: a zone, three VMs (two are placed in the zone, one is not), and a cache. -/
inductive Ev where
  | zone | vm1 | vm2 | vm3 | cache
  deriving DecidableEq

open Ev

/-- Gates, in order.

* 0 `zone`, 1 `vm1`, 2 `vm2`, 3 `vm3`, 4 `cache`: basic events.
* 5 `A`: `vm1` placed in `zone`. 6 `B`: `vm2` placed in `zone`. `vm3` is placed nowhere.
* 7 `Web`: a role needing 1 of {A, B}. 8 `Web3`: a role needing 1 of {A, B, vm3}.
* 9 `Svc`: requires `Web` (hard) and `cache` (soft).
* 10 `Svc3`: requires `Web3` (hard) and `cache` (soft).
* 11 `Cap`: a role needing 1 of {A, B}, `degraded_below 2` (so `spare = 1`).
* 12 `SvcCap`: requires `Cap`.
* 13 `A'`: `vm1` placed in `zone`, with a soft dependency on `cache`.
* 14 `Both`: a role needing 2 of {A', B}, no spare.
* 15 `SvcBoth`: requires `Both`. -/
def circuit : Circuit Ev 16 :=
  .push (.push (.push (.push (.push (.push (.push (.push (.push (.push (.push (.push (.push
   (.push (.push (.push .empty
    (.event zone)) (.event vm1)) (.event vm2)) (.event vm3)) (.event cache))
    (.and [⟨0, false⟩, ⟨1, false⟩]))
    (.and [⟨0, false⟩, ⟨2, false⟩]))
    (.atLeast 1 0 [5, 6]))
    (.atLeast 1 0 [5, 6, 3]))
    (.and [⟨7, false⟩, ⟨4, true⟩]))
    (.and [⟨8, false⟩, ⟨4, true⟩]))
    (.atLeast 1 1 [5, 6]))
    (.and [⟨11, false⟩]))
    (.and [⟨0, false⟩, ⟨1, false⟩, ⟨4, true⟩]))
    (.atLeast 2 0 [13, 6]))
    (.and [⟨14, false⟩])

def failing (xs : List Ev) : Ev → Bool := fun e => decide (e ∈ xs)

/-- Gate indices, named. -/
def svc : Fin 16 := 9
def svc3 : Fin 16 := 10
def svcCap : Fin 16 := 12
def svcBoth : Fin 16 := 15

section
open Level
-- Nothing failed: up.
example : circuit.level (failing []) svc = up := by decide +kernel
-- One of two VMs lost: the role still holds.
example : circuit.level (failing [vm1]) svc = up := by decide +kernel
-- Both VMs lost: down.
example : circuit.level (failing [vm1, vm2]) svc = down := by decide +kernel
-- The soft cache lost: degraded, as `survives(Checkout, LoseCache)`.
example : circuit.level (failing [cache]) svc = degraded := by decide +kernel
-- The cache and one VM lost: still degraded.
example : circuit.level (failing [vm1, cache]) svc = degraded := by decide +kernel
-- The cache and both VMs lost: a soft loss never hides a hard one.
example : circuit.level (failing [vm1, vm2, cache]) svc = down := by decide +kernel
-- Losing the shared zone takes both VMs at once: the redundancy was not independent.
example : circuit.level (failing [zone]) svc = down := by decide +kernel
-- A third VM placed outside the zone survives the zone loss.
example : circuit.level (failing [zone]) svc3 = up := by decide +kernel
example : circuit.level (failing [zone, cache]) svc3 = degraded := by decide +kernel
example : circuit.level (failing [zone, vm3]) svc3 = down := by decide +kernel
-- Capacity: needs 1, degraded below 2. One VM lost leaves the role degraded, both lost down.
example : circuit.level (failing []) svcCap = up := by decide +kernel
example : circuit.level (failing [vm1]) svcCap = degraded := by decide +kernel
example : circuit.level (failing [vm1, vm2]) svcCap = down := by decide +kernel
example : circuit.level (failing [zone]) svcCap = down := by decide +kernel
-- A member that lost a soft dependency counts toward `needs` but not toward full capacity.
example : circuit.level (failing []) svcBoth = up := by decide +kernel
example : circuit.level (failing [cache]) svcBoth = degraded := by decide +kernel
example : circuit.level (failing [vm2]) svcBoth = down := by decide +kernel
example : circuit.level (failing [vm2, cache]) svcBoth = down := by decide +kernel
end

end Infracle.Example
