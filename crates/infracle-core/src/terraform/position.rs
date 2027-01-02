//! Where the compute that runs as a role is in the networks, and what guards it (docs/compute-roles.md,
//! Implemented (P51f)). [`compute_aws`](super::compute_aws) and [`compute_gcp`](super::compute_gcp) find it for the
//! whole state; the component writes its `attaches` and the readers of the firewalls its `guardedBy`.
//!
//! A component without `attaches` is reached by nobody and gets nowhere, and one without `guardedBy` is no source
//! that a firewall lets in by its own. Either hides a way in, so [`Position`] has no form for a network or a
//! guard that the state does not say: such a component is read as in each network that it may be in, and behind a
//! guard that admits every connection.

use super::build::Pass;
use super::gcp_peering;
use super::gcp_security::Machine;
use super::skeleton::{Field, Identity, Kind, Proof, Stand, Target, Ty};
use super::state::{Address, Attrs, Resource};
use std::collections::BTreeSet;
use std::rc::Rc;

#[derive(Clone)]
pub(super) enum Position<'a> {
    /// It runs in no network of the user's, and nothing connects to it.
    Nowhere,
    At(At<'a>),
}

/// The networks something is in and its guards. The flag beside each tells whether the state proves it; the rest
/// is read toward reachable, and a model may leave it out.
#[derive(Clone, Default)]
pub(super) struct At<'a> {
    pub networks: Vec<(&'a Address, bool)>,
    /// Those that the state only names, by their ids.
    pub outside: Vec<(String, bool)>,
    pub internet: Option<bool>,
    pub guards: Vec<(Guard<'a>, bool)>,
    /// It may be in a network that the state does not hold, whose addresses a rule may let in.
    pub adrift: bool,
    /// It may be in a network of which the state holds nothing, beside whatever else may be there.
    pub unseen: bool,
    /// It may carry a group or a tag that the state does not say, which a rule may let in.
    pub unsaid: bool,
    pub notes: Vec<String>,
}

/// What lets connections in to something. Each admits by itself.
#[derive(Clone)]
pub(super) enum Guard<'a> {
    /// A security group, by its id.
    Group(&'a str),
    /// The firewall rules of Google Cloud that apply to such a machine.
    Rules(Rc<Machine<'a>>),
    /// The tags and the account of what nothing connects to, for the rules that let it in elsewhere.
    Source(Rc<Machine<'a>>),
    Stand(Stand),
    Own(Door<'a>),
}

/// A guard that is an attribute of the component itself, by whom it admits.
#[derive(Clone, PartialEq)]
pub(super) struct Door<'a> {
    pub name: &'static str,
    pub from: Vec<From<'a>>,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum From<'a> {
    Cidr(&'a str),
    Group(&'a str),
    Network(&'a Address),
}

impl From<'_> {
    fn text(&self) -> &str {
        match self {
            From::Cidr(t) | From::Group(t) => t,
            From::Network(a) => a.as_str(),
        }
    }
}

impl Door<'_> {
    /// The label of its firewall on `of`, by which `drift` compares it: it says whom it admits.
    pub(super) fn identity(&self, of: &Address) -> Identity {
        let mut from: Vec<&str> = self.from.iter().map(From::text).collect();
        from.sort_unstable();
        from.dedup();
        Identity::Door(format!("{of} ({} from {})", self.name, from.join(", ")))
    }
}

impl<'a> At<'a> {
    /// Outside every network of the user's: it gets to the Internet, and nobody connects to it.
    pub(super) fn outside() -> Self {
        At {
            internet: Some(true),
            guards: vec![(Guard::Stand(Stand::Shut), true)],
            ..At::default()
        }
    }

    pub(super) fn on(&mut self, network: &'a Address, sure: bool) {
        match self.networks.iter_mut().find(|(n, _)| *n == network) {
            Some((_, proved)) => *proved |= sure,
            None => self.networks.push((network, sure)),
        }
    }

    pub(super) fn on_outside(&mut self, id: String, sure: bool) {
        match self.outside.iter_mut().find(|(n, _)| *n == id) {
            Some((_, proved)) => *proved |= sure,
            None => self.outside.push((id, sure)),
        }
    }

    pub(super) fn on_internet(&mut self, sure: bool) {
        self.internet = Some(sure || self.internet == Some(true));
    }

    pub(super) fn behind(&mut self, guard: Guard<'a>, sure: bool) {
        let same = |g: &Guard<'a>| match (g, &guard) {
            (Guard::Group(a), Guard::Group(b)) => a == b,
            (Guard::Stand(a), Guard::Stand(b)) => a == b,
            (Guard::Own(a), Guard::Own(b)) => a == b,
            _ => false,
        };
        match self.guards.iter_mut().find(|(g, _)| same(g)) {
            Some((_, proved)) => *proved |= sure,
            None => self.guards.push((guard, sure)),
        }
    }

    /// Behind rules that the state does not hold.
    pub(super) fn open(&mut self) {
        self.behind(Guard::Stand(Stand::Open), false);
    }

    pub(super) fn say(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    /// What runs in either place, or in both.
    pub(super) fn add(&mut self, other: At<'a>) {
        for (network, sure) in other.networks {
            self.on(network, sure);
        }
        for (id, sure) in other.outside {
            self.on_outside(id, sure);
        }
        if let Some(sure) = other.internet {
            self.on_internet(sure);
        }
        for (guard, sure) in other.guards {
            self.behind(guard, sure);
        }
        self.adrift |= other.adrift;
        self.unseen |= other.unseen;
        self.unsaid |= other.unsaid;
        for note in other.notes {
            self.say(note);
        }
    }

    /// The networks that each of `all` is surely on.
    pub(super) fn shared(all: &[At<'a>]) -> Vec<&'a Address> {
        let Some((first, rest)) = all.split_first() else {
            return Vec::new();
        };
        let sure = |at: &At<'a>, n: &Address| at.networks.iter().any(|(x, sure)| *sure && *x == n);
        let networks = first.networks.iter().map(|(n, _)| *n);
        let shared = networks.filter(|n| sure(first, n) && rest.iter().all(|at| sure(at, n)));
        shared.collect()
    }

    /// The same place where it only may be that the thing is there. What it says is said of the other thing.
    pub(super) fn assumed(mut self) -> Self {
        self.networks.iter_mut().for_each(|(_, sure)| *sure = false);
        self.outside.iter_mut().for_each(|(_, sure)| *sure = false);
        self.guards.iter_mut().for_each(|(_, sure)| *sure = false);
        self.internet = self.internet.map(|_| false);
        self.notes.clear();
        self
    }

    /// The networks of the component of `r`.
    pub(super) fn targets(&self, r: &Resource, p: &mut Pass<'_>) -> Vec<Target> {
        let mut targets = Vec::new();
        let mut may_go = BTreeSet::new();
        for (network, sure) in &self.networks {
            targets.push(match sure {
                true => Target::Resource((*network).clone()),
                false => Target::MayBeOn((*network).clone()),
            });
            if !sure {
                may_go.insert((*network).clone());
            }
        }
        for (id, sure) in &self.outside {
            gcp_peering::outside(p, id);
            targets.push(match sure {
                true => Target::Foreign(id.clone()),
                false => Target::MayBeOnForeign(id.clone()),
            });
        }
        p.may_leave_network(&r.address, may_go);
        targets
    }

    pub(super) fn proved_if(self, sure: bool) -> Self {
        if sure {
            self
        } else {
            let notes = self.notes.clone();
            At {
                notes,
                ..self.assumed()
            }
        }
    }
}

impl<'a> Position<'a> {
    pub(super) fn at(&self) -> Option<&At<'a>> {
        match self {
            Position::Nowhere => None,
            Position::At(at) => Some(at),
        }
    }

    /// A position is never without a network; [`Pass::guard_compute`] gives it a guard.
    pub(super) fn new(mut at: At<'a>) -> Self {
        if at.networks.is_empty() && at.outside.is_empty() && at.internet.is_none() {
            at.on_internet(false);
            at.adrift = true;
            at.unseen = true;
            at.open();
        }
        Position::At(at)
    }

    /// The `attaches` of the component of `r`.
    pub(super) fn attaches(&self, r: &Resource, p: &mut Pass<'_>) -> Option<Field> {
        let at = self.at()?;
        let mut targets = at.targets(r, p);
        if let Some(sure) = at.internet {
            targets.push(Target::Internet(Proof::when(sure)));
            p.use_internet();
        }
        if at.internet != Some(false) {
            p.compare_internet(r);
        }
        Some(Field::Attaches(targets))
    }
}

/// A list of ids that an attribute gives.
pub(super) struct Listed<'a> {
    pub ids: Vec<&'a str>,
    pub rest: Rest,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Rest {
    /// The list is whole.
    Nothing,
    /// The state writes a list of none.
    Empty,
    /// The state does not give it, or a part of it. Null is this too: whether a provider writes null for a list of
    /// none is not the same for each.
    Unsaid,
}

impl<'a> Listed<'a> {
    pub(super) fn of(attrs: &'a Attrs, key: &str) -> Self {
        let mut ids = attrs.texts(key);
        ids.retain(|id| !id.is_empty());
        let rest = if attrs.is_partial(key) || !attrs.has(key) {
            Rest::Unsaid
        } else if ids.is_empty() {
            Rest::Empty
        } else {
            Rest::Nothing
        };
        Listed { ids, rest }
    }

    pub(super) fn unsaid() -> Self {
        Listed {
            ids: Vec::new(),
            rest: Rest::Unsaid,
        }
    }

    /// The same where a list of none says nothing.
    pub(super) fn required(mut self) -> Self {
        if self.rest == Rest::Empty {
            self.rest = Rest::Unsaid;
        }
        self
    }
}

/// A nested block that the provider reads from the API: it writes a list of none, and never null, where there is
/// none.
pub(super) enum Block<'a> {
    Given(&'a Attrs),
    None,
    Unsaid,
}

impl<'a> Block<'a> {
    pub(super) fn of(attrs: &'a Attrs, key: &str) -> Self {
        match attrs.blocks(key).first() {
            Some(block) => Block::Given(block),
            None if attrs.has(key) && !attrs.is_partial(key) => Block::None,
            None => Block::Unsaid,
        }
    }
}

/// The note on what a balancer sends to, which is no member of what `serves` names.
pub(super) fn through_a_balancer(serves: &str) -> String {
    format!(
        "it serves {serves}; whoever gets to it through a load balancer is not read as connecting to it, and \
         resistsCompromise sees that path only through a member of that role written by hand"
    )
}

/// Declares the firewalls of [`Stand`] that `used` names, after every other. `unseen` is what may be in a network
/// that the state does not hold.
pub(super) fn declare_stands(p: &mut Pass<'_>, used: &BTreeSet<Stand>, unseen: &[Identity]) {
    for stand in used {
        let (base, fields) = match stand {
            Stand::Open => ("UnknownRules", vec![Field::AllowsAll]),
            Stand::Within => {
                // `Internet` is declared after these.
                let outermost = |d: &&super::skeleton::Decl| {
                    d.ty.kind() == Kind::Network
                        && !d
                            .fields
                            .iter()
                            .any(|f| matches!(f, Field::PartOf(_) | Field::PartOfForeign(_)))
                };
                let networks = p.decls().iter().filter(outermost);
                let mut networks: Vec<Identity> = networks.map(|d| d.identity.clone()).collect();
                networks.extend(unseen.iter().cloned());
                let fields = match networks.is_empty() {
                    true => Vec::new(),
                    false => vec![Field::Allows(networks)],
                };
                ("UnknownRulesWithin", fields)
            }
            Stand::Shut => ("NoConnection", Vec::new()),
        };
        p.declare_security_identity(
            Identity::Stand(*stand),
            base.to_string(),
            Ty::Firewall,
            stand.label().to_string(),
            fields,
        );
    }
}
