import Lean
import Infracle

/-!
Each main theorem may depend only on Lean's three standard axioms (`propext`,
`Classical.choice`, `Quot.sound`). `#check_axioms` fails the build when one depends on
anything else, then runs `#print axioms` on it. `lake env lean CheckAxioms.lean` prints the
result; its output is recorded in `axioms.txt`.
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
    elabCommand (← `(command| #print axioms $id))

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
#check_axioms Infracle.Recovery.Net.eval_mono
#check_axioms Infracle.Recovery.Model.solve_mono
#check_axioms Infracle.Recovery.Model.time_mono
#check_axioms Infracle.Recovery.Model.solve_fuel
#check_axioms Infracle.Recovery.Model.time_eq_solve
#check_axioms Infracle.Recovery.Model.sandwich
#check_axioms Infracle.Recovery.Model.judge_met_sound
#check_axioms Infracle.Recovery.Model.judge_unmet_sound
#check_axioms Infracle.Recovery.Model.judge_waiting_undecided
#check_axioms Infracle.Recovery.Model.late_mono
#check_axioms Infracle.Recovery.kth_le_fin_iff
#check_axioms Infracle.Recovery.Net.time_le_iff_up
