//! Temporal properties: `property` declarations decided by exhaustive search of the
//! failure, repair and failover transition system of docs/temporal.md.
//!
//! [`machine`] is the generic part: the explored graph and the searches on it. [`system`]
//! is the infrastructure transition system. [`selfcheck`] replays every counterexample
//! before it is reported.

mod live;
mod machine;
mod selfcheck;
mod system;

use crate::check::Checked;
use crate::circuit::{Basis, Circuit, Mode};
use crate::ids::*;
use crate::model::{Cond, Form, Model, Node};
use crate::stop::Stop;
use machine::{explore, Graph, Machine};
use std::collections::HashSet;
use system::System;

/// The limits that make a property finish, for properties that do not set their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The failure budget of a property without `.faults(n)`.
    pub faults: u32,
    /// The most states one property's search keeps.
    pub state_cap: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            faults: 1,
            state_cap: 1_000_000,
        }
    }
}

/// A counterexample as the actions it takes, named as in docs/temporal.md.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trace {
    /// A shortest path to a state that breaks a safety property.
    Path { steps: Vec<String>, end: String },
    /// A fair behavior that never reaches the goal: the actions up to a state outside the
    /// goal, the actions that keep it outside until a fair end, and the actions that repeat
    /// there forever. No cycle means the behavior stops, with no fair action enabled.
    Lasso {
        prefix: Vec<String>,
        bridge: Vec<String>,
        cycle: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropertyVerdict {
    Met,
    Unmet(Trace),
    /// The search reached the state cap without finding a counterexample.
    NotDecided {
        state_cap: usize,
    },
    /// The nodes it reads depend on components whose `oneOf` leaves open where they are.
    PlacementOpen(Vec<ComponentId>),
    /// The search was given up (`Stop`) without finding a counterexample.
    Stopped,
    /// A counterexample failed its self-check. The search is wrong, not the model.
    ToolBug(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyReport {
    /// Index into `Model::properties`.
    pub property: usize,
    /// States the search kept.
    pub states: usize,
    pub verdict: PropertyVerdict,
}

pub struct Temporal<'m> {
    model: &'m Model,
    circuit: Circuit,
    stop: Stop,
}

impl<'m> Temporal<'m> {
    /// Properties read the structure over the estimate basis in `Mode::Core`, hard
    /// dependencies only, whatever basis the numeric checks use: a `sla` contract folds a role into one event
    /// and takes its failover away.
    pub fn new(checked: &Checked<'m>) -> Self {
        Temporal {
            model: checked.model,
            circuit: Circuit::build(checked, Basis::Estimate),
            stop: Stop::never(),
        }
    }

    /// The same checker, giving up a search when `stop` says so.
    pub fn stopping(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    pub fn verify(&self, index: usize, config: Config) -> PropertyReport {
        let prop = &self.model.properties[index];
        let mut open: Vec<ComponentId> = read_by(&prop.form)
            .into_iter()
            .flat_map(|n| crate::placements::open_below(self.model, n))
            .collect();
        open.sort();
        open.dedup();
        if !open.is_empty() {
            return PropertyReport {
                property: index,
                states: 0,
                verdict: PropertyVerdict::PlacementOpen(open),
            };
        }
        let sys = System::new(
            self.model,
            &self.circuit,
            prop.faults.unwrap_or(config.faults),
            prop.over.as_ref(),
            &unread(self.model, &self.circuit, &prop.form),
        );
        let graph = explore(&sys, config.state_cap, &self.stop);
        let verdict = match &prop.form {
            Form::SingleActive(role) => {
                safety(&sys, &graph, config, |s| sys.live_believers(s, *role) > 1)
            }
            Form::Always(cond) => safety(&sys, &graph, config, |s| !sys.holds(s, cond)),
            Form::Recovers(node) => liveness(&sys, &graph, config, |s| sys.is_up(s, *node)),
        };
        PropertyReport {
            property: index,
            states: graph.len(),
            verdict,
        }
    }
}

/// The nodes the property of `form` names.
fn read_by(form: &Form) -> Vec<Node> {
    fn named(c: &Cond, out: &mut Vec<Node>) {
        match c {
            Cond::Up(n) | Cond::Down(n) => out.push(*n),
            Cond::Not(x) => named(x, out),
            Cond::And(a, b) | Cond::Or(a, b) => {
                named(a, out);
                named(b, out);
            }
        }
    }
    let mut nodes = Vec::new();
    match form {
        Form::SingleActive(role) => nodes.push(Node::Role(*role)),
        Form::Always(cond) => named(cond, &mut nodes),
        Form::Recovers(node) => nodes.push(*node),
    }
    nodes
}

/// The events the property of `form` cannot see: those of a component that no other gate reads
/// and the property does not name, and of a domain that holds nothing but such components. Their
/// failure changes no answer and only multiplies the states, as a data store that nothing
/// requires does (docs/data-policies.md, Decision 1).
fn unread(model: &Model, circuit: &Circuit, form: &Form) -> HashSet<EventId> {
    let nodes = read_by(form);
    let mut read: HashSet<EventId> = HashSet::new();
    for (&node, &gate) in circuit.roots() {
        if !matches!(node, Node::Component(_) | Node::Domain(_)) || nodes.contains(&node) {
            read.extend(circuit.support(gate, Mode::Full));
        }
    }
    let components = (0..model.components.len() as u32).map(|i| Basic::Component(ComponentId(i)));
    let domains = (0..model.domains.len() as u32).map(|i| Basic::Domain(DomainId(i)));
    components
        .chain(domains)
        .filter_map(|b| circuit.event_of(b))
        .filter(|e| !read.contains(e))
        .collect()
}

fn labels(sys: &System, path: &[system::Action]) -> Vec<String> {
    path.iter().map(|&a| sys.label(a)).collect()
}

/// A safety property fails where some reachable state is `bad`. A capped search that found
/// none has not seen every state.
fn safety(
    sys: &System,
    graph: &Graph<System>,
    config: Config,
    bad: impl Fn(&<System as Machine>::State) -> bool,
) -> PropertyVerdict {
    let Some(at) = graph.first_violation(&bad) else {
        return if graph.stopped {
            PropertyVerdict::Stopped
        } else if graph.capped {
            PropertyVerdict::NotDecided {
                state_cap: config.state_cap,
            }
        } else {
            PropertyVerdict::Met
        };
    };
    let path = graph.path_to(at);
    match selfcheck::check_path(sys, &path, &bad) {
        Ok(()) => PropertyVerdict::Unmet(Trace::Path {
            steps: labels(sys, &path),
            end: sys.describe(graph.state(at)),
        }),
        Err(why) => PropertyVerdict::ToolBug(why),
    }
}

/// A liveness property fails when a fair behavior can stay outside the goal forever. A
/// capped search that found no such behavior has not seen every state.
fn liveness(
    sys: &System,
    graph: &Graph<System>,
    config: Config,
    goal: impl Fn(&<System as Machine>::State) -> bool,
) -> PropertyVerdict {
    let Some(lasso) = live::find_lasso(graph, &goal) else {
        return if graph.stopped {
            PropertyVerdict::Stopped
        } else if graph.capped {
            PropertyVerdict::NotDecided {
                state_cap: config.state_cap,
            }
        } else {
            PropertyVerdict::Met
        };
    };
    match selfcheck::check_lasso(sys, &lasso, &goal) {
        Ok(()) => PropertyVerdict::Unmet(Trace::Lasso {
            prefix: labels(sys, &lasso.prefix),
            bridge: labels(sys, &lasso.bridge),
            cycle: labels(sys, &lasso.cycle),
        }),
        Err(why) => PropertyVerdict::ToolBug(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::load;

    /// A primary and a standby in two zones. `{fencing}` and the properties are filled in.
    fn failover(fencing: &str, properties: &str) -> String {
        format!(
            r#"
const Az1: Zone = {{ label: "zone a" }}
const Az2: Zone = {{ label: "zone c" }}
const Db1: Component = {{ label: "primary", type: "rdbms", in: Az1, fulfils: primary(Database) }}
const Db2: Component = {{ label: "standby", type: "rdbms", in: Az2, fulfils: Database }}
const Database: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s,
  fencing: {fencing} }}
const Orders: Service = {{ label: "orders", requires: [Database] }}
{properties}"#
        )
    }

    fn verify(text: &str, config: Config) -> Vec<PropertyReport> {
        let (model, diags) = load(vec![("t.infra".into(), text.into())]);
        let checked = Checked::new(&model, diags).unwrap_or_else(|d| panic!("{d:?}"));
        let temporal = Temporal::new(&checked);
        (0..model.properties.len())
            .map(|i| temporal.verify(i, config))
            .collect()
    }

    fn path(r: &PropertyReport) -> Vec<&str> {
        match &r.verdict {
            PropertyVerdict::Unmet(Trace::Path { steps, .. }) => {
                steps.iter().map(String::as_str).collect()
            }
            other => panic!("expected a counterexample path, got {other:?}"),
        }
    }

    #[test]
    fn without_fencing_a_partition_gives_two_writers() {
        let r = &verify(
            &failover(
                "false",
                "const P: Property = { label: \"p\", holds: singleActive(Database) }\n",
            ),
            Config::default(),
        )[0];
        assert_eq!(r.states, 17);
        assert_eq!(
            path(r),
            [
                "Fail(Isolate:Db1)",
                "Detect(Database)",
                "Promote(Database,Db2)"
            ]
        );
        let PropertyVerdict::Unmet(Trace::Path { end, .. }) = &r.verdict else {
            panic!()
        };
        assert_eq!(
            end,
            "down {Isolate:Db1}; Database active Db2 (serving), believed by Db1, Db2"
        );
    }

    #[test]
    fn a_crash_and_repair_also_gives_two_writers() {
        let text = failover(
            "false",
            "const P: Property = { label: \"p\", holds: singleActive(Database).over(\"zone\") }\nconst Q: Property = { label: \"q\", holds: singleActive(Database).over(\"partition\") }\n",
        );
        let r = verify(&text, Config::default());
        assert_eq!(r[0].states, 9);
        assert_eq!(
            path(&r[0]),
            [
                "Fail(Az1)",
                "Detect(Database)",
                "Repair(Az1)",
                "Promote(Database,Db2)"
            ]
        );
        assert_eq!(r[1].states, 9);
        assert_eq!(
            path(&r[1]),
            [
                "Fail(Isolate:Db1)",
                "Detect(Database)",
                "Promote(Database,Db2)"
            ]
        );
    }

    #[test]
    fn fencing_removes_both_routes_to_two_writers() {
        let text = failover(
            "true",
            "const P: Property = { label: \"p\", holds: singleActive(Database) }\nconst Q: Property = { label: \"q\", holds: singleActive(Database).over(\"partition\") }\nconst R: Property = { label: \"r\", holds: singleActive(Database).over(\"zone\") }\n",
        );
        let r = verify(&text, Config::default());
        assert_eq!(
            r.iter().map(|r| (r.states, &r.verdict)).collect::<Vec<_>>(),
            [
                (16, &PropertyVerdict::Met),
                (8, &PropertyVerdict::Met),
                (8, &PropertyVerdict::Met)
            ]
        );
    }

    #[test]
    fn always_is_checked_in_every_reachable_state() {
        let text = failover(
            "true",
            "const A: Property = { label: \"a\", holds: always(up(Orders)) }\nconst B: Property = { label: \"b\", holds: always(up(Az1) or up(Az2)) }\nconst C: Property = { label: \"c\", holds: always(not (down(Az1) and down(Az2))).faults(2) }\n",
        );
        let r = verify(&text, Config::default());
        assert_eq!(path(&r[0]), ["Fail(Az1)"]);
        assert_eq!(r[1].verdict, PropertyVerdict::Met);
        assert_eq!(path(&r[2]), ["Fail(Az1)", "Fail(Az2)"]);
    }

    #[test]
    fn a_state_cap_decides_only_what_a_counterexample_settles() {
        let text = failover(
            "false",
            "const P: Property = { label: \"p\", holds: singleActive(Database).over(\"zone\") }\nconst Q: Property = { label: \"q\", holds: always(up(Az1) or up(Az2)).over(\"zone\") }\n",
        );
        let capped = Config {
            state_cap: 4,
            ..Config::default()
        };
        let r = verify(&text, capped);
        assert_eq!(r[0].verdict, PropertyVerdict::NotDecided { state_cap: 4 });
        assert_eq!(r[0].states, 4);
        assert_eq!(r[1].verdict, PropertyVerdict::NotDecided { state_cap: 4 });
        let exact = Config {
            state_cap: 9,
            ..Config::default()
        };
        let r = verify(&text, exact);
        assert_eq!((r[1].states, &r[1].verdict), (9, &PropertyVerdict::Met));
        assert!(matches!(r[0].verdict, PropertyVerdict::Unmet(_)));
        let tight = Config {
            state_cap: 8,
            ..Config::default()
        };
        let r = verify(&text, tight);
        assert!(
            matches!(r[0].verdict, PropertyVerdict::Unmet(_)),
            "{:?}",
            r[0]
        );
        assert_eq!(r[1].verdict, PropertyVerdict::NotDecided { state_cap: 8 });
    }

    #[test]
    fn a_property_budget_overrides_the_default() {
        let text = failover(
            "true",
            "const A: Property = { label: \"a\", holds: always(not down(Az2)).faults(0) }\nconst B: Property = { label: \"b\", holds: always(not down(Az2)) }\n",
        );
        let r = verify(&text, Config::default());
        assert_eq!(r[0].verdict, PropertyVerdict::Met);
        assert_eq!(path(&r[1]), ["Fail(Az2)"]);
        let zero = Config {
            faults: 0,
            ..Config::default()
        };
        assert_eq!(verify(&text, zero)[1].verdict, PropertyVerdict::Met);
    }

    /// One database with no standby: a zone failure takes `Orders` down for good unless the
    /// zone is repaired.
    fn lone_database(properties: &str) -> String {
        format!(
            r#"
const Az1: Zone = {{ label: "zone a" }}
const Db1: Component = {{ label: "primary", type: "rdbms", in: Az1, fulfils: primary(Database) }}
const Database: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s }}
const Orders: Service = {{ label: "orders", requires: [Database] }}
{properties}"#
        )
    }

    fn strs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }

    fn lasso(r: &PropertyReport) -> (Vec<&str>, Vec<&str>, Vec<&str>) {
        let PropertyVerdict::Unmet(Trace::Lasso {
            prefix,
            bridge,
            cycle,
        }) = &r.verdict
        else {
            panic!("expected a lasso, got {r:?}");
        };
        (strs(prefix), strs(bridge), strs(cycle))
    }

    #[test]
    fn failover_alone_recovers_a_replicated_database() {
        for (fencing, states) in [("false", 17), ("true", 16)] {
            let text = failover(
                fencing,
                "const P: Property = { label: \"p\", holds: recovers(Orders).faults(1) }\n",
            );
            let r = &verify(&text, Config::default())[0];
            assert_eq!((r.states, &r.verdict), (states, &PropertyVerdict::Met));
        }
    }

    #[test]
    fn a_lone_database_does_not_recover_by_failover_alone() {
        let text = lone_database("const P: Property = { label: \"p\", holds: recovers(Orders) }\n");
        let r = &verify(&text, Config::default())[0];
        assert_eq!(
            lasso(r),
            (vec!["Fail(Az1)"], vec!["Detect(Database)"], vec![])
        );
    }

    #[test]
    fn a_lasso_cut_short_fails_the_self_check() {
        let text = lone_database("const P: Property = { label: \"p\", holds: recovers(Orders) }\n");
        let (model, diags) = load(vec![("t.infra".into(), text)]);
        let checked = Checked::new(&model, diags).unwrap();
        let temporal = Temporal::new(&checked);
        let sys = System::new(&model, &temporal.circuit, 1, None, &HashSet::new());
        let Form::Recovers(node) = model.properties[0].form else {
            panic!()
        };
        let goal = |s: &system::State| sys.is_up(s, node);
        let graph = explore(&sys, 100, &Stop::never());
        let mut found = live::find_lasso(&graph, &goal).unwrap();
        assert_eq!(selfcheck::check_lasso(&sys, &found, &goal), Ok(()));
        found.bridge.clear();
        let err = selfcheck::check_lasso(&sys, &found, &goal).unwrap_err();
        assert!(
            err.contains("Detect(Database)") && err.contains("weakly fair and enabled"),
            "{err}"
        );
    }
}
