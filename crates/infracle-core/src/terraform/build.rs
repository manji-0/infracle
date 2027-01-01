//! One pass over a state: every mapping of the [registry](super::registry) that declares
//! something runs over the resources of its type, and the pass collects what they declare.
//! `import` and `drift` both call [`build`], so they read the state by the same rules.

use super::bucket_names;
use super::channels;
use super::cloudflare::Origins;
use super::code::{self, Code, Codes};
use super::compute_aws::Computes;
use super::compute_aws::Ways;
use super::compute_gcp;
use super::gcp::Gcp;
use super::given;
use super::hybrid::Hybrid;
use super::iam_gcp::holders::{self, Holders};
use super::iam_sets;
use super::images;
use super::position::Door;
use super::pubsub;
use super::registry::{self, Disposition};
use super::secrets::{self, Unlocks};
use super::security;
use super::skeleton::{
    entry_label, Assumed, Decl, DeclName, Field, Fulfil, Hold, Identity, Kind, NotModeled, Place,
    Preset, RouteEntry, RouteKey, Skeleton, Stand, Target, Ty, UnreadZone, Wrap,
};
use super::state::{is_google_limit, Address, Resource, State};
use super::tgw::OnGateway;
use infracle_syntax::escape;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::rc::Rc;

/// A state that lacks something a mapping needs to place a resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    MissingAttr {
        address: Address,
        attr: &'static str,
    },
    /// A Google Cloud zone whose name does not end in `-<letter>`, so its region is not known.
    ZoneName { address: Address, zone: String },
    /// A queue, topic or function whose ARN does not name its region and account.
    Arn { address: Address, arn: String },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::MissingAttr { address, attr } => {
                write!(f, "{address}: the state has no `{attr}`")
            }
            BuildError::ZoneName { address, zone } => write!(
                f,
                "{address}: the zone `{zone}` does not end in `-<letter>`, so its region is not known"
            ),
            BuildError::Arn { address, arn } => write!(
                f,
                "{address}: the ARN `{arn}` does not name a region and an account"
            ),
        }
    }
}

impl std::error::Error for BuildError {}

/// The declarations and notes of a state, by the mappings of the registry.
pub fn build(state: &State) -> Result<Skeleton, BuildError> {
    build_after(state, Previous::default())
}

/// [`build`], with the names of the file `import terraform` wrote before kept for the
/// declarations it has.
pub fn build_after(state: &State, previous: Previous) -> Result<Skeleton, BuildError> {
    let completed = secrets::complete(state);
    let state = completed.as_ref().unwrap_or(state);
    let completed = channels::calls::complete(state);
    let state = completed.as_ref().unwrap_or(state);
    let completed = channels::apis::complete(state);
    let state = completed.as_ref().unwrap_or(state);
    let completed = pubsub::callees::complete(state);
    let state = completed.as_ref().unwrap_or(state);
    let ids = Ids::new(state);
    // The tables read by an earlier import on this thread are not this one's.
    super::iam::take_tables();
    let (hybrid, mut notes) = Hybrid::analyze(&ids);
    let (gcp, gcp_notes) = Gcp::analyze(&ids);
    notes.extend(gcp_notes.first.iter().map(|n| vec![Piece::Text(n.clone())]));
    let compute = Computes::analyze(&ids);
    let compute_gcp = compute_gcp::Computes::analyze(&ids, &gcp);
    let given = OnceCell::new();
    let mut pass = Pass::new(
        &ids,
        &hybrid,
        &gcp,
        &compute,
        &compute_gcp,
        &given,
        notes,
        previous,
    );
    for note in gcp_notes.last {
        pass.note_late(note);
    }
    // The names of the presets of a module are taken when the file may import from it: always
    // those of `aws`, as before Google Cloud; those of `gcp` when the state has its resources.
    if ids.has_prefix("google_") {
        pass.names.reserve("gcp");
    }
    if ids.has_prefix("cloudflare_") {
        pass.names.reserve("cloudflare");
    }
    for mapping in registry::MAPPINGS {
        // The notes of Cloudflare come after those of AWS and Google Cloud, the late ones too.
        pass.after = mapping.tf_type.starts_with("cloudflare_");
        if let Disposition::Declares(rule) = mapping.disposition {
            for resource in ids.of_type(mapping.tf_type) {
                rule(resource, &mut pass)?;
            }
        }
    }
    // The security groups and firewall rules and what they guard, once everything they name is
    // declared.
    security::run(&mut pass);
    // The queues, topics and functions, and who may send to them (S3b), once the instances and
    // the groups they name are declared.
    let late = channels::run(&mut pass)?;
    // The topics, services and functions of Google Cloud, and who may publish (S3c), after
    // S3b: their declarations and notes follow its.
    let calls = pubsub::run(&mut pass)?;
    // The entry of each load balancer and its dependency on what it forwards to, once every
    // `forwardsTo` and `fulfils` is written.
    pass.entries();
    // The channels of the APIs and the VPC links, which name those entries (P54c).
    late.declare(&mut pass);
    // The calls of the services and the functions (P54d), which take the name of nothing else.
    calls.declare(&mut pass)?;
    // The permission sets and the `runsAs` of the components (P45), once everything a statement
    // may name is declared; their notes follow every other.
    iam_sets::run(&mut pass);
    let mut skeleton = pass.finish(state);
    skeleton.tables = super::iam::take_tables();
    Ok(skeleton)
}

/// The label of the Internet's declaration.
const INTERNET_LABEL: &str = "インターネット";

/// The resources of a state found by `id` and by type.
pub struct Ids<'a> {
    all: &'a [Resource],
    by_id: HashMap<&'a str, &'a Resource>,
    by_type: HashMap<&'a str, Vec<&'a Resource>>,
    /// The states with its guardrails are read beside it.
    pub(super) guardrails: bool,
    /// This state or one of those holds a limit of Google Cloud that is not read.
    pub(super) google_limits: bool,
    pub(super) unmarked: bool,
}

/// The resources whose declarations get an entry when they forward somewhere.
const ENTRY_TYPES: [&str; 3] = [
    "aws_lb",
    "google_compute_forwarding_rule",
    "google_compute_global_forwarding_rule",
];

/// The front of a Google Cloud reference that is a URL: `https://www.googleapis.com/compute/v1/`.
const COMPUTE_URL: &str = "https://www.googleapis.com/compute/";

/// A reference as it is compared: a Compute Engine URL without its front, so that it is the
/// relative id of the same resource. Any other text, an AWS id included, is itself.
pub(super) fn path(reference: &str) -> &str {
    reference
        .strip_prefix(COMPUTE_URL)
        .and_then(|rest| rest.split_once('/'))
        .map_or(reference, |(_version, path)| path)
}

impl<'a> Ids<'a> {
    pub(super) fn new(state: &'a State) -> Self {
        let mut ids = Ids {
            all: &state.resources,
            by_id: HashMap::new(),
            by_type: HashMap::new(),
            guardrails: state.guardrails,
            google_limits: state.google_limits || state.resources.iter().any(is_google_limit),
            unmarked: state.unmarked,
        };
        for r in &state.resources {
            // A Google Cloud resource is named by its id or by its `self_link`.
            for key in [r.id(), r.attrs.text("self_link")].into_iter().flatten() {
                ids.by_id.entry(path(key)).or_insert(r);
            }
            ids.by_type.entry(&r.tf_type).or_default().push(r);
        }
        ids
    }

    /// The resources of a type, in the order of the state.
    pub fn of_type(&self, tf_type: &str) -> &[&'a Resource] {
        self.by_type.get(tf_type).map_or(&[], Vec::as_slice)
    }

    /// Every resource of the state, in its order.
    pub(super) fn resources(&self) -> &'a [Resource] {
        self.all
    }

    /// Where the resource `address` is in the state, if it is.
    pub(super) fn position(&self, address: &str) -> Option<usize> {
        self.all.iter().position(|r| r.address.as_str() == address)
    }

    /// The resources of any of the types, in the order of the state.
    pub fn of_types(&self, tf_types: &[&str]) -> Vec<&'a Resource> {
        self.all
            .iter()
            .filter(|r| tf_types.contains(&r.tf_type.as_str()))
            .collect()
    }

    /// The resource an id or a reference names: an `id`, or a Google Cloud URL or relative id
    /// (`self_link` or `id`).
    pub fn by_id(&self, id: &str) -> Option<&'a Resource> {
        self.by_id.get(path(id)).copied()
    }

    /// Whether the state has a resource whose type starts with `prefix`.
    fn has_prefix(&self, prefix: &str) -> bool {
        self.all.iter().any(|r| r.tf_type.starts_with(prefix))
    }
}

/// A piece of a note: its text, or the name of the declaration of a resource. A name is known
/// only when every declaration has been made, so a note that has one is finished last.
#[derive(Clone, Debug)]
pub(super) enum Piece {
    Text(String),
    Name(Address),
}

/// What the mappings write into while they run.
pub struct Pass<'a> {
    pub ids: &'a Ids<'a>,
    pub(super) hybrid: &'a Hybrid<'a>,
    pub(super) gcp: &'a Gcp<'a>,
    pub(super) compute: &'a Computes<'a>,
    pub(super) compute_gcp: &'a compute_gcp::Computes<'a>,
    names: Names,
    decls: Vec<Decl>,
    notes: Vec<Vec<Piece>>,
    /// The notes written after all the others.
    late: Vec<Vec<Piece>>,
    /// Whether the rule that runs writes its notes after all the others.
    after: bool,
    /// The declarations whose attachment to the Internet `drift` compares.
    internet_compared: BTreeSet<Address>,
    /// The name of the declaration of each resource.
    named: HashMap<Address, DeclName>,
    /// The destination CIDRs behind each far side that a route names, in the order found.
    cidr_keys: Vec<(Address, String)>,
    /// The ids of the VPCs outside the state that a peering names.
    foreign: BTreeSet<String>,
    /// The VPCs on each Transit Gateway that the state does not hold, by its id, once asked for.
    pub(super) on_gateways: HashMap<String, Rc<[OnGateway]>>,
    locations: BTreeSet<String>,
    regions: BTreeSet<String>,
    /// The region of each availability zone a resource names.
    zones: BTreeMap<String, String>,
    /// A subnet and the internet gateway its default route goes to: the Internet's table has
    /// one entry for it.
    public: Vec<(Address, Address)>,
    internet: bool,
    /// The resources of a declaring type that a rule declined, listed as not modeled: a DNS
    /// record Cloudflare does not proxy.
    unmodeled: BTreeSet<Address>,
    /// The declarations whose type is chosen among a group of presets and a root type.
    typed: BTreeMap<Address, &'static [Preset]>,
    /// The origins of Cloudflare roles that are no resource of the state, declared last.
    pub(super) origins: Origins,
    /// The firewalls, the implied denies and the external sources of S2a and S2b, declared
    /// after the origins.
    security: Vec<Decl>,
    /// The notes of S2a and S2b, written after every other.
    security_notes: Vec<String>,
    /// The queues, topics, functions and accounts of S3b, then the topics, services, functions
    /// and principals of S3c, declared after the security.
    channels: Vec<Decl>,
    /// The notes of S3b, then those of S3c, written after those of the security.
    channel_notes: Vec<String>,
    /// The notes of the entries of the load balancers, written after those of S3b and S3c.
    entry_notes: Vec<String>,
    /// The permission sets of P45, declared after every other declaration, and their notes,
    /// written after every other note (docs/iam-import.md).
    sets: Vec<Decl>,
    set_notes: Vec<String>,
    /// The components whose `runsAs` the import reads.
    runs_as: BTreeSet<Address>,
    /// What the secrets of the state unlock, and what each component is given.
    given: &'a OnceCell<GivenOf<'a>>,
    /// What the state does not prove of the fields it writes.
    assumed: Assumed,
    /// The declarations whose `guardedBy` `drift` compares, and the load balancers and
    /// forwarding rules whose `forwardsTo`, `keepsSource` and `passthrough` it compares.
    guarded: BTreeSet<Address>,
    relays: BTreeSet<Address>,
    /// The relays whose `requires` the generator writes: its forwarding targets.
    entries: BTreeSet<Address>,
    /// What a relay requires, where it does not forward to all of it: a service asks IAM behind a load balancer too.
    behind: BTreeMap<Address, Vec<Identity>>,
    /// The resources of a type without a mapping that are read all the same.
    read: BTreeSet<Address>,
    holders: OnceCell<Rc<Holders<'a>>>,
    /// The calls of the services that anyone may call but for the ingress.
    opens: BTreeSet<Address>,
}

/// What follows from what compute is given, which only the permission checks ask for.
struct GivenOf<'a> {
    unlocks: Unlocks,
    codes: Codes,
    ways: BTreeMap<&'a Address, Ways>,
    bucket_ways: BTreeMap<&'a Address, Ways>,
}

impl<'a> Pass<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ids: &'a Ids<'a>,
        hybrid: &'a Hybrid<'a>,
        gcp: &'a Gcp<'a>,
        compute: &'a Computes<'a>,
        compute_gcp: &'a compute_gcp::Computes<'a>,
        given: &'a OnceCell<GivenOf<'a>>,
        notes: Vec<Vec<Piece>>,
        previous: Previous,
    ) -> Self {
        Pass {
            ids,
            hybrid,
            gcp,
            compute,
            compute_gcp,
            names: Names::new(previous),
            decls: Vec::new(),
            notes,
            late: Vec::new(),
            after: false,
            internet_compared: BTreeSet::new(),
            named: HashMap::new(),
            cidr_keys: Vec::new(),
            foreign: BTreeSet::new(),
            on_gateways: HashMap::new(),
            locations: BTreeSet::new(),
            regions: BTreeSet::new(),
            zones: BTreeMap::new(),
            public: Vec::new(),
            internet: false,
            unmodeled: BTreeSet::new(),
            typed: BTreeMap::new(),
            origins: Origins::default(),
            security: Vec::new(),
            security_notes: Vec::new(),
            channels: Vec::new(),
            channel_notes: Vec::new(),
            entry_notes: Vec::new(),
            sets: Vec::new(),
            set_notes: Vec::new(),
            runs_as: BTreeSet::new(),
            given,
            assumed: Assumed::default(),
            guarded: BTreeSet::new(),
            relays: BTreeSet::new(),
            entries: BTreeSet::new(),
            behind: BTreeMap::new(),
            read: BTreeSet::new(),
            holders: OnceCell::new(),
            opens: BTreeSet::new(),
        }
    }

    /// The declarations made so far, in the order of the file.
    pub(super) fn decls(&self) -> &[Decl] {
        &self.decls
    }

    /// The kind of the declaration of the resource `address`, once it is declared.
    pub(super) fn decl_kind(&self, address: &Address) -> Option<Kind> {
        self.decls
            .iter()
            .find(|d| d.address() == Some(address))
            .map(|d| d.ty.kind())
    }

    /// The index of the declaration of the resource `address`.
    pub(super) fn index_of(&self, address: &Address) -> Option<usize> {
        self.decls.iter().position(|d| d.address() == Some(address))
    }

    /// The members of the role `role`, by index: a part no resource backs (the primary and the
    /// standby of a Multi-AZ database, a node of a cache) known by the role and its part, and a
    /// resource (an Aurora instance) by its address.
    pub(super) fn members_of(&self, role: &Address) -> Vec<(usize, Identity)> {
        self.decls
            .iter()
            .enumerate()
            .filter(|(_, d)| super::skeleton::part_of_role(d, role))
            .filter_map(|(i, d)| {
                let identity = match &d.identity {
                    Identity::Part(part) => Identity::Member {
                        role: role.clone(),
                        part: part.clone(),
                    },
                    Identity::Resource(a) => Identity::Resource(a.clone()),
                    _ => return None,
                };
                Some((i, identity))
            })
            .collect()
    }

    /// Adds `fields` to the declaration at `i`, before its `fulfils` (docs/compromise.md, S2a,
    /// Order).
    pub(super) fn add_fields(&mut self, i: usize, fields: Vec<Field>) {
        let decl = &mut self.decls[i];
        let at = decl
            .fields
            .iter()
            .position(|f| matches!(f, Field::Fulfils(_)))
            .unwrap_or(decl.fields.len());
        decl.fields.splice(at..at, fields);
    }

    /// Records that `drift` compares the `guardedBy` of the declaration of `address` (of its
    /// parts, for a Multi-AZ database).
    pub(super) fn compare_guard(&mut self, address: &Address) {
        self.guarded.insert(address.clone());
    }

    /// Records that `drift` compares the `forwardsTo`, `keepsSource` and `passthrough` of the load
    /// balancer `r`.
    pub(super) fn compare_relay(&mut self, r: &Resource) {
        self.relays.insert(r.address.clone());
    }

    /// Declares what the resource `r` writes after every other declaration: a firewall.
    pub(super) fn declare_security(&mut self, r: &Resource, ty: Ty, fields: Vec<Field>) {
        let name = self.names.claim(base_name(r), r.address.as_str());
        self.named.insert(r.address.clone(), name.clone());
        self.security.push(Decl {
            name,
            ty,
            label: r.address.to_string(),
            identity: Identity::Resource(r.address.clone()),
            fields,
        });
    }

    /// Declares what no resource backs after every other declaration: an external source, an
    /// implied deny. Returns the name of the declaration.
    pub(super) fn declare_security_identity(
        &mut self,
        identity: Identity,
        base: String,
        ty: Ty,
        label: String,
        fields: Vec<Field>,
    ) -> DeclName {
        let name = self.names.claim(base, &label);
        self.security.push(Decl {
            name: name.clone(),
            ty,
            label,
            identity,
            fields,
        });
        name
    }

    /// Declares what the resource `r` writes after the security: a queue, a topic or a function.
    pub(super) fn declare_channel(&mut self, r: &Resource, ty: Ty, fields: Vec<Field>) -> DeclName {
        let name = self.names.claim(base_name(r), r.address.as_str());
        self.named.insert(r.address.clone(), name.clone());
        self.channels.push(Decl {
            name: name.clone(),
            ty,
            label: r.address.to_string(),
            identity: Identity::Resource(r.address.clone()),
            fields,
        });
        name
    }

    /// Declares what no resource backs after the security: the readers of a channel, another
    /// account. Returns the name of the declaration.
    pub(super) fn declare_channel_identity(
        &mut self,
        identity: Identity,
        base: String,
        ty: Ty,
        label: String,
        fields: Vec<Field>,
    ) -> DeclName {
        let name = self.names.claim(base, &label);
        self.declare_channel_named(identity, name.clone(), ty, label, fields);
        name
    }

    /// Declares what no resource backs after the security, under a name already
    /// [claimed](Self::claim): the external parts of S3c take their names in one order and are
    /// declared in another.
    pub(super) fn declare_channel_named(
        &mut self,
        identity: Identity,
        name: DeclName,
        ty: Ty,
        label: String,
        fields: Vec<Field>,
    ) {
        self.channels.push(Decl {
            name,
            ty,
            label,
            identity,
            fields,
        });
    }

    /// Claims the name of a permission set. It is looked up among the sets of the previous file
    /// only: an identity shares its label with the external component of S3b or S3c.
    pub(super) fn claim_set(&mut self, identity: &Identity, base: String, label: &str) -> DeclName {
        let name = self.names.claim_set(base, label);
        if let Identity::Resource(a) = identity {
            self.named.insert(a.clone(), name.clone());
        }
        name
    }

    /// Declares a permission set whose name is claimed, after every other declaration.
    pub(super) fn push_set(
        &mut self,
        name: DeclName,
        identity: Identity,
        label: String,
        fields: Vec<Field>,
    ) {
        self.sets.push(Decl {
            name,
            ty: Ty::PermissionSet,
            label,
            identity,
            fields,
        });
    }

    /// Declares a declaration of IAM other than a set (an `Account`, a `Policy`), after every
    /// other declaration, in the order pushed among the sets.
    pub(super) fn push_iam(
        &mut self,
        name: DeclName,
        ty: Ty,
        identity: Identity,
        label: String,
        fields: Vec<Field>,
    ) {
        self.sets.push(Decl {
            name,
            ty,
            label,
            identity,
            fields,
        });
    }

    /// Adds `field` last to the declaration whose identity is `identity`, made before the sets:
    /// `runsAs` on an external sender. `account` and `encryptedWith` go on every component of the
    /// resource: the
    /// component itself, or the zone copies of a store declared as a role, never the role. For
    /// [`Identity::Member`] it goes on each part of that name of the role.
    pub(super) fn add_field(&mut self, identity: &Identity, field: Field) {
        let decls = self.decls.iter_mut().chain(self.channels.iter_mut());
        if matches!(
            field,
            Field::Account(_) | Field::EncryptedWith(_) | Field::CodeFrom(_)
        ) {
            let address = identity.terraform().cloned();
            for decl in decls {
                let member = match (identity, &decl.identity) {
                    (Identity::Member { role, part }, Identity::Part(p)) => {
                        p == part && super::skeleton::part_of_role(decl, role)
                    }
                    _ => false,
                };
                let same = &decl.identity == identity
                    || member
                    || (address.is_some() && decl.terraform() == address.as_ref());
                if same && decl.ty.kind() == Kind::Component {
                    decl.fields.push(field.clone());
                }
            }
            return;
        }
        if let Some(decl) = decls.into_iter().find(|d| &d.identity == identity) {
            decl.fields.push(field);
        }
    }

    /// The notes of the permission sets, which follow every other.
    pub(super) fn set_notes(&mut self, notes: Vec<String>) {
        self.set_notes.extend(notes);
    }

    /// Writes `runsAs` on the declaration of the component `address`, last of its fields, and
    /// records that `drift` compares it. `sets` empty writes nothing.
    pub(super) fn add_runs_as(&mut self, address: &Address, sets: Vec<(Identity, Hold)>) {
        self.runs_as.insert(address.clone());
        if sets.is_empty() {
            return;
        }
        if let Some(decl) = self
            .decls
            .iter_mut()
            .chain(self.channels.iter_mut())
            .find(|d| d.address() == Some(address))
        {
            decl.fields.push(Field::RunsAs(sets));
        }
    }

    /// What the secrets of the state unlock, and what each component is given, found once.
    pub(super) fn unlocks(&self) -> &Unlocks {
        &self.given().unlocks
    }

    /// What each component takes its code from (docs/compute-roles.md, Implemented (P51g)).
    pub(super) fn code(&self) -> &[(Address, Code)] {
        &self.given().codes.of
    }

    /// The ways of the rows on each repository of ECR.
    pub(super) fn repository_ways(&self) -> &'a BTreeMap<&'a Address, Ways> {
        &self.given().ways
    }

    /// The ways of deleting each bucket of S3 whose name somebody then takes.
    pub(super) fn bucket_ways(&self) -> &'a BTreeMap<&'a Address, Ways> {
        &self.given().bucket_ways
    }

    /// Whether something takes code from the bucket by its name.
    pub(super) fn is_named_for_code(&self, bucket: &Address) -> bool {
        self.given().codes.named.contains(bucket)
    }

    fn given(&self) -> &'a GivenOf<'a> {
        self.given.get_or_init(|| {
            let mut given = given::all(self.ids, self.compute, self.compute_gcp);
            let codes = code::of_all(self.ids, &mut given);
            GivenOf {
                unlocks: secrets::unlocks(self.ids, given),
                ways: images::ways(self.ids, &codes.used),
                bucket_ways: bucket_names::ways(self.ids, &codes.named),
                codes,
            }
        })
    }

    /// Records that the state does not prove that `part` sends to `channel`: it may send by the sets `by`, and
    /// a model whose `part` runs as none of them may leave it out.
    pub(super) fn may_leave_sender(
        &mut self,
        channel: &Address,
        part: &Address,
        by: BTreeSet<Identity>,
    ) {
        let key = (channel.clone(), part.clone());
        self.assumed.senders.insert(key, by);
    }

    /// Records the networks of a component that the state does not prove.
    pub(super) fn may_leave_network(&mut self, of: &Address, networks: BTreeSet<Address>) {
        if !networks.is_empty() {
            self.assumed.networks.insert(of.clone(), networks);
        }
    }

    /// Writes the `guardedBy` of the compute at `address`, each with whether the state proves it, and records the
    /// [`Stand`]s it uses. It is never without one.
    pub(super) fn guard_compute(
        &mut self,
        address: &Address,
        guards: Vec<(Identity, bool)>,
        stands: &mut BTreeSet<Stand>,
    ) {
        let Some(i) = self.index_of(address) else {
            return;
        };
        let on_internet = |f: &Field| matches!(f, Field::Attaches(t) if t.iter().any(|t| matches!(t, Target::Internet(_))));
        let on_internet = self.decls[i].fields.iter().any(on_internet);
        let mut all: BTreeMap<Identity, bool> = BTreeMap::new();
        for (guard, sure) in guards {
            // What gets to a component that is not on the Internet comes from another network.
            let guard = match guard {
                Identity::Stand(Stand::Within) if !on_internet => Identity::Stand(Stand::Open),
                other => other,
            };
            *all.entry(guard).or_default() |= sure;
        }
        if all.contains_key(&Identity::Stand(Stand::Open)) {
            all.remove(&Identity::Stand(Stand::Within));
        }
        all.remove(&Identity::Stand(Stand::Shut));
        if all.is_empty() {
            all.insert(Identity::Stand(Stand::Shut), true);
        }
        let mut may_go = BTreeSet::new();
        for (guard, sure) in &all {
            if let Identity::Stand(stand) = guard {
                stands.insert(*stand);
            }
            if !sure {
                may_go.insert(guard.clone());
            }
        }
        self.may_leave_guard(address, may_go);
        self.add_fields(i, vec![Field::GuardedBy(all.into_keys().collect())]);
    }

    /// Declares the firewall of a [`Door`] of the compute at `address`.
    pub(super) fn declare_door(&mut self, address: &Address, door: &Door<'_>, fields: Vec<Field>) {
        let of = self.name_of(address).map(|n| n.as_str().to_string());
        let base = format!("{}{}", of.unwrap_or_default(), camel(door.name));
        let identity = door.identity(address);
        let Identity::Door(label) = &identity else {
            return;
        };
        let label = label.clone();
        self.declare_security_identity(identity, base, Ty::Firewall, label, fields);
    }

    /// Records the guards of a component that the state does not prove.
    pub(super) fn may_leave_guard(&mut self, of: &Address, guards: BTreeSet<Identity>) {
        if !guards.is_empty() {
            self.assumed.guards.insert(of.clone(), guards);
        }
    }

    /// The name of the declaration of each resource declared so far.
    pub(super) fn names_of_resources(&self) -> HashMap<Address, DeclName> {
        self.named.clone()
    }

    /// Whether a load balancer declared so far forwards to the target group at `address`.
    pub(super) fn is_forwarded_to(&self, address: &Address) -> bool {
        let mut fields = self.decls.iter().flat_map(|d| &d.fields);
        let role = Identity::Resource(address.clone());
        fields.any(|f| matches!(f, Field::ForwardsTo(roles) if roles.contains(&role)))
    }

    /// Whether the load balancer at `address` has an entry, or gets one ([`Self::entries`]).
    pub(super) fn has_entry(&self, address: &Address) -> bool {
        ENTRY_TYPES.contains(&address.tf_type())
            && self
                .index_of(address)
                .is_some_and(|i| forwards_to(&self.decls[i]).is_some())
            || self.behind.contains_key(address)
    }

    /// Whether the channel at `address` is declared as one that anyone may send to.
    pub(super) fn sends_all(&self, address: &Address) -> bool {
        let of = |d: &&Decl| matches!(&d.identity, Identity::Resource(a) if a == address);
        let channel = self.channels.iter().find(of);
        channel.is_some_and(|d| d.fields.contains(&Field::SendersAll))
    }

    /// Who holds what on the services and the topics of Google Cloud, found once.
    pub(super) fn holders(&self) -> Rc<Holders<'a>> {
        self.holders
            .get_or_init(|| Rc::new(holders::read(self)))
            .clone()
    }

    pub(super) fn opens(&self) -> &BTreeSet<Address> {
        &self.opens
    }

    pub(super) fn set_opens(&mut self, opens: BTreeSet<Address>) {
        self.opens = opens;
    }

    /// Records that the resource, whose type has no mapping, is read, so that it is not listed as not modeled.
    pub(super) fn is_read(&mut self, address: &Address) {
        self.read.insert(address.clone());
    }

    /// Records what the relay at `address` requires, all that its rules name, where it does not forward to each.
    pub(super) fn requires_behind(&mut self, address: &Address, roles: Vec<Identity>) {
        self.behind.insert(address.clone(), roles);
    }

    /// Whether a declaration writes the resource `address` as `terraform`.
    pub(super) fn is_declared(&self, address: &Address) -> bool {
        self.named.contains_key(address)
    }

    /// Whether a declaration made so far has the identity `identity`.
    pub(super) fn has_identity(&self, identity: &Identity) -> bool {
        self.decls
            .iter()
            .chain(&self.security)
            .chain(&self.channels)
            .any(|d| &d.identity == identity)
    }

    /// Each component declaration with the resource whose own attributes say where it lives:
    /// its own (or the one a zone copy is of), keyed by that resource; or, for a part that no
    /// resource of its own backs (the primary of a Multi-AZ database, a node of a cache), the
    /// resource of the role it is a part of, keyed as [`Identity::Member`]. In declaration
    /// order, each key once.
    pub(super) fn component_sources(&self) -> Vec<(Identity, Address)> {
        let mut out: Vec<(Identity, Address)> = Vec::new();
        for d in self.decls.iter().chain(&self.channels) {
            if d.ty.kind() != Kind::Component {
                continue;
            }
            let found = match (&d.identity, d.identity.source()) {
                (_, Some(a)) => Some((Identity::Resource(a.clone()), a.clone())),
                (Identity::Part(part), None) => d.fulfils().iter().find_map(|f| match &f.role {
                    Identity::Resource(r) | Identity::Shard { group: r, .. } => Some((
                        Identity::Member {
                            role: r.clone(),
                            part: part.clone(),
                        },
                        r.clone(),
                    )),
                    _ => None,
                }),
                _ => None,
            };
            if let Some(found) = found {
                if !out.iter().any(|(k, _)| k == &found.0) {
                    out.push(found);
                }
            }
        }
        out
    }

    /// The AWS account ids of the external components of S3b (`Account<ID>`), in the order made.
    pub(super) fn external_accounts(&self) -> Vec<String> {
        self.decls
            .iter()
            .chain(&self.channels)
            .filter_map(|d| match &d.identity {
                Identity::Account(id) => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    /// The notes of S3b and S3c, which follow those of the security.
    pub(super) fn channel_notes(&mut self, notes: Vec<String>) {
        self.channel_notes.extend(notes);
    }

    /// The region `name`, as a resource's ARN names it.
    pub(super) fn region_named(&mut self, name: &str) -> Place {
        self.regions.insert(name.to_string());
        Place::Region(name.to_string())
    }

    /// The notes of the security (S2a, then S2b), which follow every other note.
    pub(super) fn security_notes(&mut self, notes: Vec<String>) {
        self.security_notes.extend(notes);
    }

    /// Writes what the generator left out of the file, and why.
    pub fn note(&mut self, text: impl Into<String>) {
        self.note_pieces(vec![Piece::Text(text.into())]);
    }

    /// A note written after all the others, whichever rule finds it.
    pub(super) fn note_late(&mut self, text: impl Into<String>) {
        self.late.push(vec![Piece::Text(text.into())]);
    }

    /// A note that names declarations.
    pub(super) fn note_pieces(&mut self, pieces: Vec<Piece>) {
        if self.after {
            self.late.push(pieces);
        } else {
            self.notes.push(pieces);
        }
    }

    /// The region a resource is in.
    pub fn region(&mut self, r: &Resource) -> Result<Place, BuildError> {
        let region = require(r, "region")?;
        self.regions.insert(region.to_string());
        Ok(Place::Region(region.to_string()))
    }

    /// For a part of `r` whose zone the state does not hold: its region, when the state names
    /// it, so that the loss of the region reaches the part (audit C6), with a note. `what` names
    /// the part, `why` says why its zone is not known, and `known` what the state says of it besides the region.
    pub(super) fn zone_unknown(
        &mut self,
        r: &Resource,
        what: &str,
        why: &str,
        known: UnreadZone,
    ) -> Vec<Field> {
        let region = r.attrs.text("region");
        self.note(match region {
            Some(region) => format!(
                "{}: {why}, so the {what} is in the region {region}, and no zone loss reaches it",
                r.address
            ),
            None => format!("{}: {why}; the {what} has no `in`", r.address),
        });
        let region = region.map(str::to_string);
        let place = region.as_deref().map(|name| self.region_named(name));
        let unread = Field::ZoneUnread(UnreadZone { region, ..known });
        let place = place.map(|place| Field::In(vec![place]));
        place.into_iter().chain([unread]).collect()
    }

    /// The Direct Connect location `name`.
    pub(super) fn location(&mut self, name: &str) -> Place {
        self.locations.insert(name.to_string());
        Place::Location(name.to_string())
    }

    /// Records that a route names the destination `cidr` behind the far side `far`.
    pub(super) fn use_cidr(&mut self, far: &Address, cidr: &str) {
        let key = (far.clone(), cidr.to_string());
        if !self.cidr_keys.contains(&key) {
            self.cidr_keys.push(key);
        }
    }

    /// The destinations behind the far side `far` that a route names, in the order found.
    pub(super) fn cidrs_behind(&self, far: &Address) -> Vec<String> {
        self.cidr_keys
            .iter()
            .filter(|(f, _)| f == far)
            .map(|(_, c)| c.clone())
            .collect()
    }

    /// Every destination behind a far side that a route names, in the order found.
    pub(super) fn cidr_keys(&self) -> &[(Address, String)] {
        &self.cidr_keys
    }

    /// Whether this is the first time the VPC outside the state `id` is named.
    pub(super) fn first_foreign(&mut self, id: &str) -> bool {
        self.foreign.insert(id.to_string())
    }

    /// The `partOf` of a subnet whose VPC `id` the state does not have. The type of a subnet asks for one, so the
    /// VPC is declared, once, by its id: `base` and the end of the id name it. The state shows nothing of what is in
    /// it, so nothing else is read as being there.
    pub(super) fn part_of_foreign(
        &mut self,
        id: &str,
        base: &str,
        ty: Preset,
        fields: Vec<Field>,
    ) -> Field {
        let id = path(id);
        if self.first_foreign(id) {
            let last = id.rsplit('/').next().unwrap_or(id);
            let last = last.strip_prefix("vpc-").unwrap_or(last);
            self.declare_identity(
                Identity::Foreign(id.to_string()),
                format!("{base}{}", camel(last)),
                Ty::Preset(ty),
                id.to_string(),
                fields,
            );
        }
        Field::PartOfForeign(id.to_string())
    }

    /// The network `id` that the state only names, and that something is on: declared once, by `base` and the end of
    /// the id. Nothing else is read as being there.
    pub(super) fn outside_network(&mut self, id: &str, base: &str) -> Target {
        if self.first_foreign(id) {
            let last = id.strip_prefix("subnet-").or(id.strip_prefix("vpc-"));
            let name = format!("{base}{}", camel(last.unwrap_or(id)));
            let identity = Identity::Foreign(id.to_string());
            self.declare_anon(identity, name, id.to_string(), Vec::new());
        }
        Target::Foreign(id.to_string())
    }

    /// The availability zone `zone`, in the region of `r`.
    pub fn zone(&mut self, r: &Resource, zone: &str) -> Result<Place, BuildError> {
        let region = require(r, "region")?;
        Ok(self.zone_in(region, zone))
    }

    /// The zone `zone` of the region `region`.
    pub(super) fn zone_in(&mut self, region: &str, zone: &str) -> Place {
        self.region_named(region);
        let region = region.to_string();
        self.zones.entry(zone.to_string()).or_insert(region);
        Place::Zone(zone.to_string())
    }

    /// The Google Cloud zone `zone`, in the region its name gives: the name without its last
    /// `-<letter>`. `r` is the resource that names it, for the error.
    pub(super) fn zone_named(&mut self, r: &Resource, zone: &str) -> Result<Place, BuildError> {
        let region = match zone.rsplit_once('-') {
            Some((region, letter))
                if !region.is_empty()
                    && letter.len() == 1
                    && letter.bytes().all(|b| b.is_ascii_lowercase()) =>
            {
                region.to_string()
            }
            _ => {
                return Err(BuildError::ZoneName {
                    address: r.address.clone(),
                    zone: zone.to_string(),
                })
            }
        };
        self.regions.insert(region.clone());
        self.zones.entry(zone.to_string()).or_insert(region);
        Ok(Place::Zone(zone.to_string()))
    }

    /// The resource `owner` names by `id` in `attr`, when it is a resource of the type `expect`.
    /// `None` when the attribute is not set; `None` and a note when the state has no such
    /// resource, or one of another type.
    pub fn resolve(&mut self, owner: &Resource, attr: &str, expect: &str) -> Option<&'a Resource> {
        let id = owner.attrs.text(attr)?;
        self.resolve_id(owner, attr, id, expect)
    }

    pub fn resolve_id(
        &mut self,
        owner: &Resource,
        attr: &str,
        id: &str,
        expect: &str,
    ) -> Option<&'a Resource> {
        self.resolve_any(owner, attr, id, &[expect])
    }

    /// The resource `owner` names by `id` in `attr`, when it is of one of the types `expect`.
    pub(super) fn resolve_any(
        &mut self,
        owner: &Resource,
        attr: &str,
        id: &str,
        expect: &[&str],
    ) -> Option<&'a Resource> {
        match self.ids.by_id(id) {
            Some(found) if expect.contains(&found.tf_type.as_str()) => Some(found),
            Some(found) => {
                self.note(format!(
                    "{}: {attr} {id} is {}, which is not an {}",
                    owner.address,
                    found.address,
                    expect.join(" or ")
                ));
                None
            }
            None => {
                self.note(format!(
                    "{}: {attr} {id} is not in the state",
                    owner.address
                ));
                None
            }
        }
    }

    /// Records that the Internet is a network of the file: an internet gateway attaches to it.
    pub fn use_internet(&mut self) {
        self.internet = true;
    }

    /// Records that `drift` compares whether the declaration of `r` attaches to the Internet.
    pub(super) fn compare_internet(&mut self, r: &Resource) {
        self.internet_compared.insert(r.address.clone());
    }

    /// Records that `subnet` sends its default route to the internet gateway `gateway`.
    pub fn public_subnet(&mut self, subnet: &Address, gateway: &Address) {
        self.public.push((subnet.clone(), gateway.clone()));
    }

    /// Lists `r` as not modeled, though its type has a mapping.
    pub(super) fn not_modeled(&mut self, r: &Resource) {
        self.unmodeled.insert(r.address.clone());
    }

    /// Records that the type of `r` is chosen among `group` and the root type of its kind:
    /// `drift` reads a declaration as of the right type only by that choice.
    pub(super) fn choose_among(&mut self, r: &Resource, group: &'static [Preset]) {
        self.typed.insert(r.address.clone(), group);
    }

    /// The name of the declaration of a resource, once it is declared.
    pub(super) fn name_of(&self, address: &Address) -> Option<&DeclName> {
        self.named.get(address)
    }

    /// Adds `role` to the `fulfils` of the declaration of `member`, once. Whether `member` is
    /// declared is the caller's to know.
    pub(super) fn add_fulfil(&mut self, member: &Address, role: Identity) {
        let Some(decl) = self.decls.iter_mut().find(|d| d.address() == Some(member)) else {
            return;
        };
        let fulfil = Fulfil {
            role,
            wrap: Wrap::Plain,
        };
        match decl.fields.iter_mut().find_map(|f| match f {
            Field::Fulfils(roles) => Some(roles),
            _ => None,
        }) {
            Some(roles) => {
                if !roles.contains(&fulfil) {
                    roles.push(fulfil);
                }
            }
            None => decl.fields.push(Field::Fulfils(vec![fulfil])),
        }
    }

    /// Declares a node no resource writes as `terraform`, known by `identity`: the edge of a
    /// Cloudflare zone, an origin outside the state.
    pub(super) fn declare_identity(
        &mut self,
        identity: Identity,
        base: String,
        ty: Ty,
        label: String,
        fields: Vec<Field>,
    ) -> DeclName {
        let name = self.names.claim(base, &label);
        self.decls.push(Decl {
            name: name.clone(),
            ty,
            label,
            identity,
            fields,
        });
        name
    }

    /// Gives each load balancer and forwarding rule that forwards somewhere `requires` on the
    /// roles it forwards to, and a role of its own, its entry, declared on the line after it
    /// (docs/terraform.md, Entry and forwarding targets). A Cloudflare zone is not one: the roles it forwards to
    /// already require its edge.
    fn entries(&mut self) {
        let relays: BTreeSet<&Address> = self
            .ids
            .of_types(&ENTRY_TYPES)
            .into_iter()
            .map(|r| &r.address)
            .collect();
        self.entries = relays.iter().map(|&a| a.clone()).collect();
        let decls = std::mem::take(&mut self.decls);
        for mut decl in decls {
            let address = match &decl.identity {
                Identity::Resource(a) if relays.contains(a) => a.clone(),
                _ => {
                    self.decls.push(decl);
                    continue;
                }
            };
            let all = self.behind.get(&address).cloned();
            let Some(roles) = all.or_else(|| forwards_to(&decl).map(<[Identity]>::to_vec)) else {
                self.decls.push(decl);
                continue;
            };
            // After the fields of the relay (docs/compromise.md, S2a, Order).
            let at = decl
                .fields
                .iter()
                .rposition(|f| {
                    matches!(
                        f,
                        Field::ForwardsTo(_) | Field::KeepsSource | Field::Passthrough
                    )
                })
                .map_or(decl.fields.len(), |last| last + 1);
            decl.fields.insert(at, Field::Requires(roles.clone()));
            let entry = Fulfil {
                role: Identity::Entry(address.clone()),
                wrap: Wrap::Plain,
            };
            match decl.fields.iter_mut().find_map(|f| match f {
                Field::Fulfils(roles) => Some(roles),
                _ => None,
            }) {
                Some(fulfils) => fulfils.push(entry),
                None => decl.fields.push(Field::Fulfils(vec![entry])),
            }
            if roles.len() > 1 {
                let listed: Vec<&str> = roles
                    .iter()
                    .filter_map(Identity::source)
                    .map(|r| self.named.get(r).map_or(r.as_str(), |n| n.as_str()))
                    .collect();
                // Nobody connects to a bucket through it.
                let is_bucket = |r: &Address| r.tf_type() == super::gcp::BACKEND_BUCKET;
                let does = match roles.iter().filter_map(Identity::source).any(is_bucket) {
                    true => "serves from",
                    false => "forwards to",
                };
                self.entry_notes.push(format!(
                    "{address}: it {does} {}, and which of them a request needs is not in \
                     the state; it requires all of them, so override it to require only those a \
                     service needs",
                    listed.join(", ")
                ));
            }
            let label = entry_label(&address);
            let name = self
                .names
                .claim(format!("{}Entry", decl.name.as_str()), &label);
            self.decls.push(decl);
            self.decls.push(Decl {
                name,
                ty: Ty::Role,
                label,
                identity: Identity::Entry(address),
                fields: vec![Field::Needs(1)],
            });
        }
    }

    /// Claims a name for a declaration labelled `label` that is made later.
    pub(super) fn claim(&mut self, base: String, label: &str) -> DeclName {
        self.names.claim(base, label)
    }

    /// Declares what the resource `r` writes and returns the name of the declaration.
    pub fn declare(&mut self, r: &Resource, ty: Ty, fields: Vec<Field>) -> DeclName {
        let name = self.names.claim(base_name(r), r.address.as_str());
        self.named.insert(r.address.clone(), name.clone());
        self.decls.push(Decl {
            name: name.clone(),
            ty,
            label: r.address.to_string(),
            identity: Identity::Resource(r.address.clone()),
            fields,
        });
        name
    }

    /// Declares something no resource of its own backs: a destination, a VPC outside the state.
    pub(super) fn declare_anon(
        &mut self,
        identity: Identity,
        base: String,
        label: String,
        fields: Vec<Field>,
    ) {
        let name = self.names.claim(base, &label);
        self.decls.push(Decl {
            name,
            ty: Ty::Network,
            label,
            identity,
            fields,
        });
    }

    /// Declares a part of what the resource `r` writes, with no address of its own: the name
    /// is the name of the whole and a suffix.
    pub fn declare_part(
        &mut self,
        whole: &DeclName,
        suffix: &str,
        r: &Resource,
        ty: Ty,
        fields: Vec<Field>,
    ) {
        let label = format!("{} ({})", r.address, suffix.to_lowercase());
        let name = self
            .names
            .claim(format!("{}{suffix}", whole.as_str()), &label);
        self.decls.push(Decl {
            name,
            ty,
            label,
            identity: Identity::Part(suffix.to_lowercase()),
            fields,
        });
    }

    /// Declares the shard `shard` of the cluster-mode cache `r`, a member of the role `whole`
    /// writes, and returns its name (docs/cluster-mode.md).
    pub(super) fn declare_shard(
        &mut self,
        whole: &DeclName,
        shard: &str,
        r: &Resource,
        fields: Vec<Field>,
    ) -> DeclName {
        let label = format!("{} (shard {shard})", r.address);
        let name = self
            .names
            .claim(format!("{}Shard{shard}", whole.as_str()), &label);
        self.decls.push(Decl {
            name: name.clone(),
            ty: Ty::Role,
            label,
            identity: Identity::Shard {
                group: r.address.clone(),
                shard: shard.to_string(),
            },
            fields,
        });
        name
    }

    fn finish(mut self, state: &State) -> Skeleton {
        // The origins outside the state come after every declaration of a resource.
        for origin in std::mem::take(&mut self.origins).into_decls() {
            self.decls.push(origin);
        }
        // Then the firewalls and the external sources.
        self.decls.append(&mut self.security);
        self.decls.append(&mut self.channels);
        self.decls.append(&mut self.sets);
        let mut head = Vec::new();
        for region in &self.regions {
            head.push(Decl {
                name: self.names.claim(camel(region), region),
                ty: Ty::Region,
                label: region.clone(),
                identity: Identity::Place(Place::Region(region.clone())),
                fields: Vec::new(),
            });
        }
        for (zone, region) in &self.zones {
            head.push(Decl {
                name: self.names.claim(camel(zone), zone),
                ty: Ty::Zone,
                label: zone.clone(),
                identity: Identity::Place(Place::Zone(zone.clone())),
                fields: vec![Field::In(vec![Place::Region(region.clone())])],
            });
        }
        for location in &self.locations {
            head.push(Decl {
                name: self
                    .names
                    .claim(camel(&format!("dx location {location}")), location),
                ty: Ty::Domain,
                label: location.clone(),
                identity: Identity::Place(Place::Location(location.clone())),
                fields: Vec::new(),
            });
        }
        if self.internet {
            self.public.sort();
            let entries: Vec<RouteEntry> = self
                .public
                .iter()
                .map(|(subnet, gateway)| RouteEntry {
                    key: RouteKey::Network(subnet.clone()),
                    hops: vec![Identity::Resource(gateway.clone())],
                    drop: false,
                    may_add: Vec::new(),
                    unread: false,
                })
                .collect();
            head.push(Decl {
                name: self.names.claim("Internet".to_string(), INTERNET_LABEL),
                ty: Ty::Network,
                label: INTERNET_LABEL.to_string(),
                identity: Identity::Internet,
                fields: if entries.is_empty() {
                    Vec::new()
                } else {
                    vec![Field::Routes(entries)]
                },
            });
        }
        head.append(&mut self.decls);
        let not_modeled = state
            .resources
            .iter()
            .filter(|r| !r.address.is_made())
            .filter(|r| {
                (registry::mapping_of(&r.tf_type).is_none()
                    && !self.read.contains(&r.address)
                    && !self.compute.folds(&r.address)
                    && !self.compute_gcp.folds(&r.address))
                    || self.unmodeled.contains(&r.address)
            })
            .map(|r| NotModeled {
                address: r.address.clone(),
                tf_type: r.tf_type.clone(),
            })
            .collect();
        let mut notes: Vec<String> = self
            .notes
            .iter()
            .chain(&self.late)
            .map(|pieces| {
                pieces
                    .iter()
                    .map(|p| match p {
                        Piece::Text(t) => t.clone(),
                        Piece::Name(a) => self
                            .named
                            .get(a)
                            .map_or_else(|| a.to_string(), |n| n.as_str().to_string()),
                    })
                    .collect::<String>()
            })
            .chain(self.security_notes)
            .chain(self.channel_notes)
            .chain(self.entry_notes)
            .collect();
        // A note of the sets that S3b or S3c already wrote (a member that is not read) is not
        // written twice.
        let sets: Vec<String> = self
            .set_notes
            .into_iter()
            .filter(|n| !notes.contains(n))
            .collect();
        notes.extend(sets);
        Skeleton {
            marked: !state.unmarked,
            decls: head,
            notes,
            not_modeled,
            internet_compared: self.internet_compared,
            typed: self.typed,
            guarded: self.guarded,
            relays: self.relays,
            entries: self.entries,
            runs_as: self.runs_as,
            assumed: self.assumed,
            tables: Vec::new(),
        }
    }
}

/// The roles a relay forwards to: one that has some gets an entry.
fn forwards_to(decl: &Decl) -> Option<&[Identity]> {
    decl.fields.iter().find_map(|f| match f {
        Field::ForwardsTo(roles) if !roles.is_empty() => Some(&roles[..]),
        _ => None,
    })
}

/// The attribute a mapping cannot do without.
pub fn require<'r>(r: &'r Resource, attr: &'static str) -> Result<&'r str, BuildError> {
    r.attrs.text(attr).ok_or_else(|| BuildError::MissingAttr {
        address: r.address.clone(),
        attr,
    })
}

/// CamelCase from the words of a name: `ap-northeast-1a` is `ApNortheast1a`.
pub(super) fn camel(text: &str) -> String {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let (first, rest) = w.split_at(1);
            format!("{}{rest}", first.to_ascii_uppercase())
        })
        .collect()
}

/// The name a resource's declaration starts from: `aws_subnet.private["a"]` is
/// `SubnetPrivateA`, and a resource in modules has the module names and their keys in front:
/// `module.app["b"].aws_instance.web` is `AppBInstanceWeb`. The type loses the
/// front its provider gives every type: `aws_`, `google_compute_`, else `google_`; Cloudflare's
/// `cloudflare_` becomes `Cf`.
pub(super) fn base_name(r: &Resource) -> String {
    if r.address.is_made() {
        return r.name.clone();
    }
    let mut name: String = r.address.modules().into_iter().map(camel).collect();
    let ty = match r.tf_type.strip_prefix("cloudflare_") {
        Some(rest) => {
            name.push_str("Cf");
            rest
        }
        None => ["aws_", "google_compute_", "google_"]
            .iter()
            .find_map(|front| r.tf_type.strip_prefix(front))
            .unwrap_or(&r.tf_type),
    };
    name.push_str(&camel(ty));
    name.push_str(&camel(&r.name));
    match &r.index {
        Some(super::state::Index::Key(key)) => name.push_str(&camel(key)),
        Some(super::state::Index::Count(n)) => name.push_str(&n.to_string()),
        None => {}
    }
    name
}

/// The names the file uses, so that no two declarations share one and none takes the name of a
/// built-in type or of a preset.
struct Names {
    taken: BTreeSet<String>,
    previous: Previous,
}

impl Names {
    fn new(previous: Previous) -> Self {
        let builtins = [
            "Domain",
            "Region",
            "Zone",
            "Component",
            "Role",
            "Service",
            "Scenario",
            "Property",
            "Network",
            "Link",
            "Flow",
            "Firewall",
            "PermissionSet",
        ];
        let mut names = Names {
            taken: builtins.into_iter().map(String::from).collect(),
            previous,
        };
        names.reserve("aws");
        names
    }

    /// Takes the names of the presets of `module`.
    fn reserve(&mut self, module: &str) {
        self.taken.extend(
            Preset::ALL
                .iter()
                .filter(|p| p.module() == module)
                .map(|p| p.name().to_string()),
        );
    }

    /// [`Self::claim`] for a permission set: the previous name is looked up among the sets.
    fn claim_set(&mut self, base: String, label: &str) -> DeclName {
        let previous = self.previous.set_by_label.get(&escape(label)).cloned();
        self.claim_from(previous, base)
    }

    /// The name of the declaration labelled `label`: the one the previous file gave it, unless
    /// that is taken; else `base`, or `base` with the first number from 2 that makes it new, and
    /// never a name of the previous file. A name an identifier cannot start with gets an
    /// underscore in front.
    fn claim(&mut self, base: String, label: &str) -> DeclName {
        let previous = self.previous.by_label.get(&escape(label)).cloned();
        self.claim_from(previous, base)
    }

    fn claim_from(&mut self, previous: Option<String>, base: String) -> DeclName {
        if let Some(name) = previous {
            if self.taken.insert(name.clone()) {
                return DeclName(name);
            }
        }
        let base = match base.chars().next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => base,
            _ => format!("_{base}"),
        };
        let mut name = base.clone();
        let mut n = 2;
        while self.previous.names.contains(&name) || !self.taken.insert(name.clone()) {
            name = format!("{base}{n}");
            n += 1;
        }
        DeclName(name)
    }
}

/// The names of a file `import terraform` wrote before, so that a declaration keeps its name
/// when the state changes and a name a hand-written `override` uses never passes to another
/// resource (docs/terraform-flow.md).
#[derive(Default)]
pub struct Previous {
    /// The name of each label, as the file writes the label, escaped. A label two declarations
    /// share gives neither its name.
    by_label: BTreeMap<String, String>,
    /// The same for the permission sets, whose labels an external component may share.
    set_by_label: BTreeMap<String, String>,
    /// Every name the file declares, which no new declaration takes.
    names: BTreeSet<String>,
}

impl Previous {
    /// Reads the declarations `render` writes, one a line: `const Name: Type = { label: "...", ...`.
    pub fn read(text: &str) -> Self {
        let mut previous = Previous::default();
        let (mut shared, mut shared_sets) = (BTreeSet::new(), BTreeSet::new());
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("const ") else {
                continue;
            };
            let Some((name, rest)) = rest.split_once(':') else {
                continue;
            };
            previous.names.insert(name.to_string());
            let Some((ty, rest)) = rest.split_once(" = { label: \"") else {
                continue;
            };
            let Some(label) = escaped_text(rest) else {
                continue;
            };
            let (map, shared) = if ty.trim() == "PermissionSet" {
                (&mut previous.set_by_label, &mut shared_sets)
            } else {
                (&mut previous.by_label, &mut shared)
            };
            if map.insert(label.to_string(), name.to_string()).is_some() {
                shared.insert(label.to_string());
            }
        }
        for label in shared {
            previous.by_label.remove(&label);
        }
        for label in shared_sets {
            previous.set_by_label.remove(&label);
        }
        previous
    }
}

/// The text before the first quote no backslash escapes.
fn escaped_text(text: &str) -> Option<&str> {
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return Some(&text[..i]),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_joins_the_words_of_a_name() {
        assert_eq!(camel("ap-northeast-1a"), "ApNortheast1a");
        assert_eq!(camel("private_default"), "PrivateDefault");
        assert_eq!(camel("注文"), "");
    }

    #[test]
    fn a_name_that_is_taken_gets_the_next_number() {
        let mut names = Names::new(Previous::default());
        assert_eq!(names.claim("SubnetA".into(), "SubnetA").as_str(), "SubnetA");
        assert_eq!(
            names.claim("SubnetA".into(), "SubnetA").as_str(),
            "SubnetA2"
        );
        assert_eq!(
            names.claim("SubnetA".into(), "SubnetA").as_str(),
            "SubnetA3"
        );
    }

    #[test]
    fn the_name_of_a_type_is_taken_before_any_declaration() {
        let mut names = Names::new(Previous::default());
        assert_eq!(names.claim("Vpc".into(), "Vpc").as_str(), "Vpc2");
        assert_eq!(
            names.claim("Network".into(), "Network").as_str(),
            "Network2"
        );
    }

    #[test]
    fn a_label_the_previous_file_has_keeps_its_name_and_no_other_takes_one() {
        let previous = Previous::read(
            "// generated by infracle import terraform from s.json\n\
             const AppInstanceWeb: Ec2Instance = { label: \"module.app[\\\"b\\\"].aws_instance.web\", in: Z }\n\
             const Gone: Ec2Instance = { label: \"aws_instance.gone\" }\n",
        );
        let mut names = Names::new(previous);
        let a = "module.app[\"a\"].aws_instance.web";
        let b = "module.app[\"b\"].aws_instance.web";
        assert_eq!(
            names.claim("AppInstanceWeb".into(), a).as_str(),
            "AppInstanceWeb2"
        );
        assert_eq!(
            names.claim("AppInstanceWeb".into(), b).as_str(),
            "AppInstanceWeb"
        );
        assert_eq!(
            names.claim("Gone".into(), "aws_instance.other").as_str(),
            "Gone2"
        );
    }

    #[test]
    fn a_label_two_declarations_of_the_previous_file_share_keeps_no_name() {
        let previous =
            Previous::read("const A: Role = { label: \"x\" }\nconst B: Role = { label: \"x\" }\n");
        let mut names = Names::new(previous);
        assert_eq!(names.claim("C".into(), "x").as_str(), "C");
        assert_eq!(names.claim("A".into(), "y").as_str(), "A2");
    }

    #[test]
    fn a_name_that_cannot_start_an_identifier_gets_an_underscore() {
        let mut names = Names::new(Previous::default());
        assert_eq!(
            names.claim("9netVpcMain".into(), "9netVpcMain").as_str(),
            "_9netVpcMain"
        );
    }
}
