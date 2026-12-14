//! Random circuits for property tests, built gate by gate, never through a model.

use super::*;

/// splitmix64: a seeded stream, so a failing circuit replays from its seed.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn between(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next() % (hi - lo + 1) as u64) as usize
    }

    /// Between `lo` and `hi` distinct values from `0..bound`, in a drawn order.
    pub(crate) fn distinct(&mut self, lo: usize, hi: usize, bound: usize) -> Vec<usize> {
        let n = self.between(lo, hi);
        let mut pool: Vec<usize> = (0..bound).collect();
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(pool.remove(self.between(0, pool.len() - 1)));
        }
        out
    }
}

/// A random circuit built gate by gate, never through a model: events first, then gates
/// over earlier ones. `AtLeast` takes `spare` 0 and above, `Failover` is `spare` 0 as in Lean.
pub(crate) fn random_circuit(seed: u64) -> (Circuit, usize) {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5eed);
    let n_events = rng.between(2, 5);
    let mut gates: Vec<Gate> = (0..n_events as u32)
        .map(|e| Gate::Event(EventId(e)))
        .collect();
    for _ in 0..rng.between(3, 8) {
        let below = gates.len();
        let gate = match rng.between(0, 3) {
            0 => {
                let mut edges: Vec<Edge> = rng
                    .distinct(1, below.min(3), below)
                    .into_iter()
                    .map(|g| Edge {
                        gate: GateId(g as u32),
                        soft: rng.between(0, 2) == 0,
                    })
                    .collect();
                edges.sort_by_key(|e| e.gate);
                Gate::And(edges)
            }
            1 | 2 => {
                let of: Vec<GateId> = rng
                    .distinct(1, below.min(4), below)
                    .into_iter()
                    .map(|g| GateId(g as u32))
                    .collect();
                Gate::AtLeast {
                    k: rng.between(0, of.len()) as u32,
                    spare: rng.between(0, 2) as u32,
                    of,
                }
            }
            _ => {
                let members: Vec<GateId> = rng
                    .distinct(2, below.min(4), below)
                    .into_iter()
                    .map(|g| GateId(g as u32))
                    .collect();
                // A primary with a soft edge, when there is one, so that it can serve
                // degraded while a standby is up (audit H1).
                let soft = |g: &GateId| matches!(&gates[g.index()], Gate::And(edges) if edges.iter().any(|e| e.soft));
                let primary = members
                    .iter()
                    .position(soft)
                    .unwrap_or_else(|| rng.between(0, members.len() - 1));
                // Sometimes several serving members, or every member (docs/transitions.md).
                let serving = match rng.between(0, 2) {
                    0 => vec![primary],
                    1 => (0..members.len()).collect(),
                    _ => (0..members.len())
                        .filter(|&i| i == primary || rng.between(0, 1) == 0)
                        .collect(),
                };
                Gate::Failover {
                    role: RoleId(0),
                    k: rng.between(1, members.len()) as u32,
                    spare: rng.between(0, 2) as u32,
                    serving,
                    members,
                    untimed: rng.between(0, 1) == 0,
                }
            }
        };
        gates.push(gate);
    }
    let circuit = Circuit::from_gates(gates, n_events);
    (circuit, n_events)
}

/// Every gate of the circuit, in gate order.
pub(crate) fn gate_ids(c: &Circuit) -> impl Iterator<Item = GateId> {
    (0..c.gates.len() as u32).map(GateId)
}
