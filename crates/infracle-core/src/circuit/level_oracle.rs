//! `Circuit::level` and `Circuit::eval` against the answers of the Lean definitions. The file
//! `proofs/lean/oracle/level.json` holds circuits with the levels and the core structure
//! function that `Circuit.level` and `Circuit.sf` of `proofs/lean` give for them
//! (proofs/lean/README.md, "Cross-checking with Rust"). `Mode::Full` is `level = up`: Lean's
//! `Mode.full` reads a failover role as `atLeast`, and no longer is it (audit H1).

use super::*;
use serde_json::Value;
use std::path::Path;

fn load() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proofs/lean/oracle/level.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("level.json is JSON")
}

fn int(v: &Value) -> u32 {
    v.as_u64().expect("a whole number") as u32
}

fn gate_id(v: &Value) -> GateId {
    GateId(int(v))
}

/// The circuit of a case, and the events by name. A Lean gate names an event by a string, and
/// the circuit numbers the events in the order they first appear.
fn circuit_of(case: &Value) -> (Circuit, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    let mut gates = Vec::new();
    for g in case["gates"].as_array().expect("gates") {
        let list = |key: &str| -> Vec<GateId> {
            g[key].as_array().expect(key).iter().map(gate_id).collect()
        };
        gates.push(match g["kind"].as_str().expect("kind") {
            "event" => {
                let name = g["event"].as_str().expect("event").to_string();
                let at = names.iter().position(|n| *n == name).unwrap_or_else(|| {
                    names.push(name);
                    names.len() - 1
                });
                Gate::Event(EventId(at as u32))
            }
            "and" => Gate::And(
                g["deps"]
                    .as_array()
                    .expect("deps")
                    .iter()
                    .map(|d| Edge {
                        gate: gate_id(&d["target"]),
                        soft: d["soft"].as_bool().expect("soft"),
                    })
                    .collect(),
            ),
            "atLeast" => Gate::AtLeast {
                k: int(&g["k"]),
                spare: int(&g["spare"]),
                of: list("members"),
            },
            "failover" => Gate::Failover {
                role: RoleId(0),
                k: int(&g["k"]),
                spare: int(&g["spare"]),
                members: list("members"),
                serving: vec![int(&g["primary"]) as usize],
                untimed: false,
            },
            other => panic!("unknown gate kind {other}"),
        });
    }
    let n_events = names.len();
    (Circuit::from_gates(gates, n_events), names)
}

fn level_named(name: &str) -> Level {
    match name {
        "down" => Level::Down,
        "degraded" => Level::Degraded,
        "up" => Level::Up,
        other => panic!("unknown level {other}"),
    }
}

/// How many cases and gates the file holds that a stale or empty file would lack.
#[derive(Default)]
struct Seen {
    at_least_spare: usize,
    failover_spare: usize,
    soft_edge: usize,
    root: [usize; 3],
    core_differs_from_full: usize,
    held_by_primary: usize,
}

#[test]
fn level_and_both_readings_match_the_lean_answers_on_every_gate() {
    let file = load();
    assert_eq!(file["schema"], "infracle-level-oracle/2");
    let cases = file["cases"].as_array().expect("cases");
    let mut seen = Seen::default();
    for (n, case) in cases.iter().enumerate() {
        let (circuit, names) = circuit_of(case);
        let failed: Vec<&str> = case["failed"]
            .as_array()
            .expect("failed")
            .iter()
            .map(|f| f.as_str().expect("an event name"))
            .collect();
        let down = |e: EventId| failed.contains(&names[e.index()].as_str());
        let answers = |key: &str| case[key].as_array().expect(key);
        let (levels, core) = (answers("levels"), answers("sf_core"));
        let gates = case["gates"].as_array().expect("gates");
        assert!(
            levels.len() == gates.len() && core.len() == gates.len(),
            "case {n}: one answer per gate"
        );
        for (i, gate) in gates.iter().enumerate() {
            let id = GateId(i as u32);
            let ctx = format!("case {n} gate {i} ({}) failed {failed:?}", gate["kind"]);
            assert_eq!(
                circuit.level(id, &down),
                level_named(levels[i].as_str().expect("level")),
                "level, {ctx}"
            );
            let level = level_named(levels[i].as_str().expect("level"));
            let (want_core, want_full) = (core[i].as_bool().expect("sf_core"), level == Level::Up);
            assert_eq!(
                circuit.eval(id, Mode::Core, &down, None),
                want_core,
                "Core, {ctx}"
            );
            assert_eq!(
                circuit.eval(id, Mode::Full, &down, None),
                want_full,
                "Full, {ctx}"
            );
            seen.core_differs_from_full += (want_core != want_full) as usize;
            let spare = gate["spare"].as_u64().unwrap_or(0) > 0;
            match gate["kind"].as_str().expect("kind") {
                "atLeast" => seen.at_least_spare += spare as usize,
                "failover" => {
                    seen.failover_spare += spare as usize;
                    // Degraded with enough members up: its primary serves degraded (audit H1).
                    let members: Vec<usize> = gate["members"]
                        .as_array()
                        .expect("members")
                        .iter()
                        .map(|m| int(m) as usize)
                        .collect();
                    let up = members.iter().filter(|&&m| levels[m] == "up").count();
                    seen.held_by_primary += usize::from(
                        levels[i] == "degraded"
                            && up as u64
                                >= gate["k"].as_u64().unwrap() + gate["spare"].as_u64().unwrap(),
                    );
                }
                "and" => {
                    seen.soft_edge += gate["deps"]
                        .as_array()
                        .expect("deps")
                        .iter()
                        .any(|d| d["soft"] == true) as usize
                }
                _ => {}
            }
        }
        let root = levels.last().and_then(Value::as_str).expect("a root");
        seen.root[level_named(root) as usize] += 1;
    }
    assert!(cases.len() >= 300, "{} cases", cases.len());
    // The file must exercise what the Rust level reads; an emptied or stale file passes none.
    for (what, count) in [
        ("atLeast with spare > 0", seen.at_least_spare),
        ("failover with spare > 0", seen.failover_spare),
        ("and with a soft edge", seen.soft_edge),
        ("root down", seen.root[Level::Down as usize]),
        ("root degraded", seen.root[Level::Degraded as usize]),
        ("root up", seen.root[Level::Up as usize]),
        (
            "gate where Core and Full differ",
            seen.core_differs_from_full,
        ),
    ] {
        assert!(count >= 20, "only {count} of {what}");
    }
    assert!(
        seen.held_by_primary >= 5,
        "only {} failover gates held degraded by their primary",
        seen.held_by_primary
    );
}
