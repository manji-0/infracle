import Lean
import Infracle

/-!
Each main theorem may depend only on Lean's three standard axioms (`propext`,
`Classical.choice`, `Quot.sound`). `#check_axioms` fails the build when one depends on
anything else, and prints the axioms it does use. `lake env lean CheckAxioms.lean` prints the
same list as `#print axioms`; its output is recorded in `axioms.txt`.
-/

open Lean Elab Command

elab "#check_axioms " ids:ident* : command => do
  let allowed : List Name := [``propext, ``Classical.choice, ``Quot.sound]
  for id in ids do
    let name ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let used ← liftCoreM <| collectAxioms name
    let extra := used.filter (!allowed.contains ·)
    unless extra.isEmpty do
      throwErrorAt id "{name} depends on {extra}"
    logInfoAt id m!"{name} depends on axioms: {used.toList}"

#check_axioms Infracle.Circuit.eval_rel
#check_axioms Infracle.Circuit.sf_mono
#check_axioms Infracle.Circuit.stops_upward_closed
#check_axioms Infracle.Gate.atLeast_level_ge_iff
#check_axioms Infracle.Circuit.degraded_le_level_iff
#check_axioms Infracle.Circuit.level_eq_up_iff
#check_axioms Infracle.Circuit.level_mono
#check_axioms Infracle.Circuit.level_eq_ite
#check_axioms Infracle.Circuit.sf_full_le_sf_core
#check_axioms Infracle.Circuit.sf_full_eq_sf_softHard
#check_axioms Infracle.Circuit.level_eq_up_iff_softHard
