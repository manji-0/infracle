import Lean.Data.Json
import Infracle

/-!
# `level-oracle`: the Lean definitions as an executable

Reads a JSON array of cases on stdin. Each case is a circuit (`gates`, in topological order)
and a set of failed basic events (`failed`). For each case it prints, in one JSON array, the
`Circuit.level` of every gate and the `Circuit.sf` of every gate under `Mode.core`. The answers
come from the definitions in `Infracle/`, not from a copy, so the Rust `Circuit::level` and
structure function can be checked against them. Rust's `Mode::Full` is `level = up`: the Lean
`Mode.full` reads a failover role as `atLeast` and is no longer it (audit H1)
(`docs/degraded.md`, "一致の確かめ方").

Input case (extra fields are ignored):

```json
{"gates": [{"kind": "event", "event": "a"},
           {"kind": "and", "deps": [{"target": 0, "soft": false}]},
           {"kind": "atLeast", "k": 1, "spare": 0, "members": [0]},
           {"kind": "failover", "k": 1, "spare": 1, "members": [0, 1], "primary": 0}],
 "failed": ["a"]}
```

Output element: `{"levels": ["down" | "degraded" | "up", ...], "sf_core": [bool, ...]}`, one
entry per gate. A reference to a gate that is not strictly
earlier is rejected, with a message on stderr and exit code 1. Nothing is coerced.
-/

open Infracle

/-- Basic events are named by strings. -/
abbrev Ev := String

/-- A circuit of some size, as read at run time. -/
abbrev AnyCircuit := (n : Nat) × Circuit Ev n

def levelName : Level → String
  | .down => "down"
  | .degraded => "degraded"
  | .up => "up"

/-- A reference to an earlier gate, or an error. -/
def refFin (n : Nat) (j : Nat) : Except String (Fin n) :=
  if h : j < n then pure ⟨j, h⟩
  else throw s!"reference to gate {j}, which is not before gate {n}"

def parseDep (n : Nat) (d : Lean.Json) : Except String (Dep n) := do
  let target ← refFin n (← (← d.getObjVal? "target").getNat?)
  let soft ← (← d.getObjVal? "soft").getBool?
  pure ⟨target, soft⟩

def parseMembers (n : Nat) (j : Lean.Json) : Except String (List (Fin n)) := do
  (← j.getArr?).toList.mapM fun m => do refFin n (← m.getNat?)

/-- Read the gate that sits after `n` earlier gates. -/
def parseGate (n : Nat) (j : Lean.Json) : Except String (Gate Ev n) := do
  match ← (← j.getObjVal? "kind").getStr? with
  | "event" => pure (.event (← (← j.getObjVal? "event").getStr?))
  | "and" =>
    pure (.and (← (← (← j.getObjVal? "deps").getArr?).toList.mapM (parseDep n)))
  | "atLeast" =>
    pure (.atLeast (← (← j.getObjVal? "k").getNat?) (← (← j.getObjVal? "spare").getNat?)
      (← parseMembers n (← j.getObjVal? "members")))
  | "failover" =>
    pure (.failover (← (← j.getObjVal? "k").getNat?) (← (← j.getObjVal? "spare").getNat?)
      (← parseMembers n (← j.getObjVal? "members"))
      (← (← j.getObjVal? "primary").getNat?))
  | other => throw s!"unknown gate kind {other}"

def buildCircuit (gates : List Lean.Json) : Except String AnyCircuit :=
  gates.foldlM (init := ⟨0, .empty⟩) fun ⟨n, c⟩ j => do
    let g ← (parseGate n j).mapError (s!"gate {n}: " ++ ·)
    pure ⟨n + 1, .push c g⟩

def answer (c : AnyCircuit) (failed : List String) : Lean.Json :=
  let F : Ev → Bool := fun e => failed.contains e
  let ids := List.finRange c.1
  let bools (md : Mode) :=
    Lean.Json.arr (ids.map fun i => Lean.Json.bool (c.2.sf md F i)).toArray
  Lean.Json.mkObj
    [("levels", Lean.Json.arr (ids.map fun i => Lean.Json.str (levelName (c.2.level F i))).toArray),
     ("sf_core", bools Mode.core)]

def runCase (j : Lean.Json) : Except String Lean.Json := do
  let c ← buildCircuit (← (← j.getObjVal? "gates").getArr?).toList
  let failed ← (← (← j.getObjVal? "failed").getArr?).toList.mapM Lean.Json.getStr?
  pure (answer c failed)

def readAll (h : IO.FS.Stream) : IO String := do
  let mut out := ""
  repeat
    let line ← h.getLine
    if line.isEmpty then break
    out := out ++ line
  pure out

def main : IO UInt32 := do
  let text ← readAll (← IO.getStdin)
  let run : Except String Lean.Json := do
    let cases ← (← Lean.Json.parse text).getArr?
    let answers ← cases.toList.zipIdx.mapM fun (j, i) =>
      (runCase j).mapError (s!"case {i}: " ++ ·)
    pure (Lean.Json.arr answers.toArray)
  match run with
  | .ok out => IO.println out.compress; pure 0
  | .error e => IO.eprintln s!"level-oracle: {e}"; pure 1
