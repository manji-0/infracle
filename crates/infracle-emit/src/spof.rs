//! The single points of failure a diagram marks: the size-1 minimal cut sets of `cuts`.

use crate::View;
use infracle_core::{Analysis, Basis, Bounds, Checked, NotDecided};
use std::collections::{BTreeMap, BTreeSet};

/// Each basic event that alone stops a service (placement) or a flow (network), with what it
/// stops. Both are in name order, which is the order `cuts` lists them in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Spofs(BTreeMap<String, BTreeSet<String>>);

impl Spofs {
    /// The size-1 cut sets, from the same computation as `infracle cuts --max-cut 1`. The
    /// structure function does not read figures, so the basis does not matter.
    pub fn of(checked: &Checked, view: View) -> Result<Self, NotDecided> {
        let bounds = Bounds {
            max_cut: 1,
            ..Bounds::default()
        };
        let analysis = Analysis::new(checked, Basis::Estimate, bounds);
        let model = checked.model;
        let mut found = Spofs::default();
        let mut add = |cuts: Vec<Vec<infracle_core::ids::Basic>>, subject: &str| {
            for cut in cuts.into_iter().filter(|c| c.len() == 1) {
                found
                    .0
                    .entry(model.basic_name(cut[0]).to_string())
                    .or_default()
                    .insert(subject.to_string());
            }
        };
        match view {
            View::Placement => {
                for s in model.service_ids() {
                    add(analysis.cuts(s)?, &model.service(s).name);
                }
            }
            View::Network => {
                for f in model.flow_ids() {
                    add(analysis.flow_cuts(f)?, &model.flow(f).name);
                }
            }
        }
        Ok(found)
    }

    pub fn contains(&self, event: &str) -> bool {
        self.0.contains_key(event)
    }

    /// Event and what it stops, by event name, each list by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, impl Iterator<Item = &str>)> {
        self.0
            .iter()
            .map(|(e, stops)| (e.as_str(), stops.iter().map(String::as_str)))
    }
}
