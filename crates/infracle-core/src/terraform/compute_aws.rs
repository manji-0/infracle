//! The compute of AWS that runs as a role and is neither an instance nor a function (docs/compute-roles.md,
//! Decisions 1 to 4, P51b): ECS services and task definitions, Auto Scaling groups, CodeBuild projects,
//! CloudFormation stacks, Glue jobs, Batch job definitions, Step Functions machines and, in [`eks`], EKS
//! clusters and node groups (P51d). What each runs as,
//! and by which ARNs an action reaches it, is found here once for the whole state; the rows themselves are
//! in [`iam_actions`](super::iam_actions).
//!
//! Every reference by a bare name is resolved within the account and the Region of the resource that makes
//! it, and a thing whose own the state does not give is each one it may be. What the state does not say is
//! read toward reachable, with a note.

mod aws_auth;
mod eks;
mod network;
pub(super) use network::may_hold;

pub(super) use eks::{Admitted, Caller};

use super::build::{BuildError, Ids, Pass};
use super::given::{self, Sources};
use super::iam::{self, Match, Principal, Template};
use super::iam_actions::Target;
use super::iam_names::{account_in, account_of, joined, may_share_account, Names};
use super::messaging::Notes;
use super::position::{through_a_balancer, At, Block, Listed, Position};
use super::skeleton::{Field, Ty};
use super::state::{Address, Attrs, Resource};
use network::Start;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const DEFINITION: &str = "aws_ecs_task_definition";
const EXPRESS: &str = "aws_ecs_express_gateway_service";
const GROUP: &str = "aws_autoscaling_group";
const TEMPLATE: &str = "aws_launch_template";
const CONFIGURATION: &str = "aws_launch_configuration";

const TASKS: &str = "ecs-tasks.amazonaws.com";
const EC2: &str = "ec2.amazonaws.com";

/// The resource types that are components here, with what their rows are on.
const KINDS: [(&str, Target); 11] = [
    ("aws_ecs_service", Target::Ecs),
    (EXPRESS, Target::Ecs),
    (DEFINITION, Target::Ecs),
    (GROUP, Target::Group),
    ("aws_codebuild_project", Target::Project),
    ("aws_cloudformation_stack", Target::Stack),
    ("aws_glue_job", Target::GlueJob),
    ("aws_batch_job_definition", Target::BatchJob),
    ("aws_sfn_state_machine", Target::StateMachine),
    ("aws_eks_cluster", Target::Eks),
    ("aws_eks_node_group", Target::Nodegroup),
];

/// One way an action reaches a component: the ARN it is on, a [`Template`] where the state
/// does not give it, and the second action the same caller needs, with its ARN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Way {
    pub on: String,
    pub also: Vec<(&'static str, String)>,
}

/// The resource of an action that has no resource type: only a `"*"` names it.
const EVERY: &str = "*";

/// The ways of each row, by its action and its target. A row with none does not act on the component.
pub(super) type Ways = HashMap<(&'static str, Target), Vec<Way>>;

/// A component of these kinds.
pub(super) struct Compute<'a> {
    pub of: &'a Resource,
    pub target: Target,
    /// Its ARN, or a template of those it may have.
    pub arn: String,
    pub ways: Ways,
    /// What it runs as: its own role, and those of its hosts and of the tasks beside it.
    pub roles: Vec<&'a Resource>,
    /// Those of them that the state names for the component itself. Each other is read toward reachable, and
    /// a model may leave it out.
    pub proved: BTreeSet<&'a Address>,
    /// The providers of identities whose tokens its pods get, as the trusts of the roles name them, and
    /// whether the state gives the issuer of the component itself.
    pub issuers: Vec<String>,
    pub issuers_proved: bool,
    /// The task definitions it names.
    pub definitions: Vec<&'a Resource>,
    pub position: Position<'a>,
}

/// The compute of a state.
pub(super) struct Computes<'a> {
    pub list: Vec<Compute<'a>>,
    /// The task roles an instance that may be an ECS host holds, and the ways a task gets onto it.
    pub instances: HashMap<&'a Address, (Vec<&'a Resource>, Ways)>,
    /// The ways to read the settings of a function that are not on the function itself.
    pub functions: Ways,
    /// The ways to say who calls a function that are not on the function.
    pub calls: Ways,
    /// The ways to call an API and to change it, by its channel.
    pub apis: HashMap<&'a Address, Ways>,
    /// What each is given, and an instance beside what it is given itself.
    pub given: BTreeMap<&'a Address, Sources<'a>>,
    /// The ways a role gets onto the instances of a group through its launch template.
    pub passed: HashMap<&'a Address, Ways>,
    /// The groups that launch some machine which hands out no credentials ([`gets_credentials`]).
    pub cut_off: HashSet<&'a Address>,
    /// The ids of the instances of the state, which are in no group.
    known_instances: HashSet<&'a str>,
    /// The launch templates and configurations a group uses, the task definitions a service names and the
    /// capacity providers whose hosts are components: they are read into those.
    folded: HashSet<&'a Address>,
    /// The roles some component runs as itself, with the service that runs it.
    run_by: HashSet<(&'a Address, &'static str)>,
    /// The sets a cluster lets in, past IAM, once each.
    pub admitted: Vec<Admitted<'a>>,
    /// The issuers of the clusters of the state.
    issuers: HashSet<String>,
    notes: Vec<(&'a Address, String)>,
}

/// Where a thing of AWS is. `None`: the state does not say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place<'a> {
    partition: Option<&'a str>,
    region: Option<&'a str>,
    account: Option<&'a str>,
}

impl<'a> Place<'a> {
    fn of(r: &'a Resource) -> Self {
        let at = own_arn(r).map_or(Place::NOWHERE, Place::in_arn);
        Place {
            region: r.attrs.text("region").or(at.region),
            account: at.account.or_else(|| account_of(r)),
            ..at
        }
    }

    const NOWHERE: Place<'static> = Place {
        partition: None,
        region: None,
        account: None,
    };

    fn in_arn(arn: &'a str) -> Self {
        let part = |n: usize| {
            arn.split(':')
                .nth(n)
                .filter(|p| !p.is_empty() && !p.contains(['*', '?']))
        };
        Place {
            partition: part(1),
            region: part(3),
            account: account_in(Some(arn)),
        }
    }

    /// Two things may be in one account and Region.
    fn near(&self, other: &Place<'_>) -> bool {
        may_share_account(self.account, other.account)
            && may_share_account(self.region, other.region)
    }

    /// The state shows that they are.
    fn same(&self, other: &Place<'_>) -> bool {
        self.near(other)
            && self.account.is_some()
            && other.account.is_some()
            && self.region.is_some()
            && other.region.is_some()
    }

    fn arn(&self, service: &str, rest: &str) -> String {
        let any = |p: Option<&'a str>| p.unwrap_or("?*");
        format!(
            "arn:{}:{service}:{}:{}:{rest}",
            any(self.partition),
            any(self.region),
            any(self.account)
        )
    }
}

/// Whether a resource that something at a place names by its bare name is there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Near {
    No,
    Maybe,
    Yes,
}

/// Whether `r` is in the account and the Region of `by`, where its own name is one.
pub(super) fn name_is_near(by: &Resource, r: &Resource) -> Near {
    let (a, b) = (Place::of(by), Place::of(r));
    match (a.near(&b), a.same(&b)) {
        (false, _) => Near::No,
        (true, false) => Near::Maybe,
        (true, true) => Near::Yes,
    }
}

/// The ARN a resource gives of itself: `arn`, the `id` of a stack, or the `service_arn` of an Express
/// service.
pub(super) fn own_arn(r: &Resource) -> Option<&str> {
    let by_id = || {
        let id = r.id().filter(|i| i.starts_with("arn:"));
        id.filter(|_| KINDS.iter().any(|(t, _)| *t == r.tf_type))
    };
    r.arn().or_else(by_id).or_else(|| {
        (r.tf_type == EXPRESS)
            .then(|| r.attrs.text("service_arn"))
            .flatten()
    })
}

/// The roles something may run as, and what the state leaves open of them.
#[derive(Default)]
struct Roles<'a> {
    found: Vec<&'a Resource>,
    /// Those of them that an attribute of the thing itself settles.
    proved: BTreeSet<&'a Address>,
    notes: Vec<String>,
}

impl<'a> Roles<'a> {
    fn add(&mut self, other: Roles<'a>) {
        self.extend(&other.found);
        self.proved.extend(other.proved);
        self.notes.extend(other.notes);
    }

    /// The same roles where it only may be that they are the ones.
    fn assumed(self) -> Self {
        Roles {
            proved: BTreeSet::new(),
            ..self
        }
    }

    fn proved_if(self, sure: bool) -> Self {
        if sure {
            self
        } else {
            self.assumed()
        }
    }

    /// Adds roles that something beside the thing itself gives it.
    fn extend(&mut self, more: &[&'a Resource]) {
        extend(&mut self.found, more);
    }
}

fn extend<'a>(to: &mut Vec<&'a Resource>, more: &[&'a Resource]) {
    for r in more {
        if !to.iter().any(|x| x.address == r.address) {
            to.push(r);
        }
    }
}

/// The machines the tasks of something run on.
#[derive(Clone, Default)]
struct Hosts<'a> {
    /// Those that are components: groups and instances.
    machines: Vec<&'a Resource>,
    /// The roles of the hosts that are none.
    roles: Vec<&'a Resource>,
    /// Some host is, or may be, no component: what reaches the hosts is then on the tasks themselves.
    bare: bool,
    /// The state does not tie the tasks to their hosts.
    untied: bool,
    /// A host of the caller's own may join them.
    open: bool,
    /// Where the hosts that are no component are.
    place: Option<At<'a>>,
}

impl<'a> Hosts<'a> {
    fn any(&self) -> bool {
        self.bare || !self.machines.is_empty()
    }

    fn add(&mut self, other: Hosts<'a>) {
        extend(&mut self.machines, &other.machines);
        extend(&mut self.roles, &other.roles);
        self.bare |= other.bare;
        self.untied |= other.untied;
        self.open |= other.open;
        if let Some(place) = other.place {
            self.place.get_or_insert_default().add(place);
        }
    }
}

/// An ECS service, or a task definition that none names, with where its tasks run.
struct Tasks<'a> {
    of: &'a Resource,
    at: Place<'a>,
    /// `None`: any cluster.
    cluster: Option<&'a str>,
    own: Roles<'a>,
    hosts: Hosts<'a>,
    /// The task definitions a service names.
    definitions: Vec<&'a Resource>,
    given: Sources<'a>,
    /// Itself, and each task set of it, by the attributes that say where its tasks run, and whether that is surely
    /// of it.
    runs: Vec<(&'a Attrs, Vec<&'a Resource>, bool)>,
}

/// Which version of a launch template a group launches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    Latest,
    Default,
    Fixed,
}

/// A launch template as a group names it.
struct Launch<'a> {
    of: Option<&'a Resource>,
    arn: String,
    at: Place<'a>,
    version: Version,
}

struct Group<'a> {
    of: &'a Resource,
    at: Place<'a>,
    own: Roles<'a>,
    launches: Vec<Launch<'a>>,
    given: Sources<'a>,
    place: At<'a>,
}

struct Reader<'a> {
    ids: &'a Ids<'a>,
    names: Names<'a>,
    /// What starts tasks of ECS by itself, found once.
    starts: OnceCell<Vec<Start<'a>>>,
}

impl<'a> Computes<'a> {
    pub(super) fn analyze(ids: &'a Ids<'a>) -> Self {
        let reader = Reader {
            ids,
            names: Names::new(ids),
            starts: OnceCell::new(),
        };
        let mut out = Computes {
            list: Vec::new(),
            instances: HashMap::new(),
            functions: Ways::new(),
            calls: Ways::new(),
            apis: super::channels::apis::ways(ids),
            given: BTreeMap::new(),
            passed: HashMap::new(),
            cut_off: HashSet::new(),
            known_instances: ids
                .of_type("aws_instance")
                .iter()
                .filter_map(|i| i.id())
                .collect(),
            folded: HashSet::new(),
            run_by: HashSet::new(),
            admitted: Vec::new(),
            issuers: HashSet::new(),
            notes: Vec::new(),
        };
        way(
            &mut out.functions,
            "lambda:ListFunctions",
            Target::Function,
            EVERY.to_string(),
        );
        // A mapping of an account may send its events to any function of it.
        for (action, on) in [
            ("lambda:CreateEventSourceMapping", EVERY),
            (
                "lambda:UpdateEventSourceMapping",
                "arn:?*:lambda:?*:?*:event-source-mapping:?*",
            ),
        ] {
            way(&mut out.calls, action, Target::Calls, on.to_string());
        }
        if KINDS.iter().all(|(t, _)| ids.of_type(t).is_empty()) {
            return out;
        }
        let groups: Vec<Group<'a>> = ids
            .of_type(GROUP)
            .iter()
            .map(|g| reader.group(g, &mut out))
            .collect();
        reader.passes(&groups, &mut out);
        reader.ecs(&groups, &mut out);
        reader.jobs(&mut out);
        reader.eks(&groups, &mut out);
        for c in &out.list {
            let of = &c.of.address;
            if own_arn(c.of).is_none() {
                out.notes.push((
                    of,
                    "the state does not give its ARN; a policy is matched against every ARN it may \
                     have"
                        .to_string(),
                ));
            }
            match &c.position {
                Position::Nowhere => out.notes.push((
                    of,
                    "it runs in no network of yours, and nothing connects to it: resistsCompromise has no verdict on it, \
                     and who may write it is what a cannot asks"
                        .to_string(),
                )),
                Position::At(at) => out.notes.extend(at.notes.iter().map(|n| (of, n.clone()))),
            }
        }
        out
    }

    pub(super) fn get(&self, address: &Address) -> Option<&Compute<'a>> {
        self.list.iter().find(|c| &c.of.address == address)
    }

    /// The import reads what an action does to `r`: it is a component of these kinds, or part of one.
    pub(super) fn reads(&self, r: &Resource) -> bool {
        self.folds(&r.address) || self.get(&r.address).is_some()
    }

    /// `address` is read into a component, and is none itself.
    pub(super) fn folds(&self, address: &Address) -> bool {
        self.folded.contains(address)
    }

    /// Some component runs as `role` by the service `service`.
    pub(super) fn runs(&self, role: &Address, service: &str) -> bool {
        self.run_by.iter().any(|(r, s)| *r == role && *s == service)
    }

    /// Whether a condition of a trust policy on `key` keeps out no pod of the cluster whose provider it names:
    /// who administers the cluster may be any service account, for any audience.
    pub(super) fn any_pod(&self, key: &str) -> bool {
        let issuer = [":sub", ":aud"].iter().find_map(|k| key.strip_suffix(k));
        issuer.is_some_and(|i| self.issuers.contains(&eks::issuer_key(i)))
    }

    fn admit(&mut self, who: &Caller<'a>, by: &'a Address, to: &'a Address) {
        if !self.admitted.iter().any(|a| a.to == to && &a.who == who) {
            let who = who.clone();
            self.admitted.push(Admitted { who, by, to });
        }
    }

    /// Whether an ARN pattern of a policy names an instance of the state by its id.
    pub(super) fn names_instance(&self, pattern: &str) -> bool {
        let id = pattern.rsplit_once(":instance/").map(|(_, id)| id);
        id.is_some_and(|id| self.known_instances.contains(id))
    }

    pub(super) fn note(&self, notes: &mut Notes) {
        for (of, text) in &self.notes {
            notes.gave(of, text);
        }
    }

    fn push(&mut self, c: Compute<'a>, own: &Roles<'a>, service: &'static str) {
        self.run_by
            .extend(own.found.iter().map(|r| (&r.address, service)));
        let notes = own.notes.iter().map(|n| (&c.of.address, n.clone()));
        self.notes.extend(notes);
        self.list.push(c);
    }
}

/// Whether the resources `m` of a statement match some ARN of the template `on`. A `*` at the end of a
/// segment "can expand to match beyond the colon boundaries" (IAM, Resource), and a part that the state
/// does not give holds no colon: `arn:aws:ecs:*:*:service/*` matches no task, whatever its id. The caller
/// chooses the name of a Glue trigger, which may hold one. No page says what the id of a sandbox holds.
pub(super) fn some_of(m: &Match, on: &str) -> bool {
    let Match::Is(patterns) = m else {
        return m.covers_some(&Template(on), true);
    };
    let open = [":trigger/", ":sandbox/"].iter().any(|k| on.contains(k));
    // The path of an API may hold a colon.
    let is_api = [":execute-api:", ":apigateway:"]
        .iter()
        .any(|k| on.contains(k));
    let most = if is_api { 6 } else { usize::MAX };
    let parts: Vec<&str> = on.splitn(most, ':').collect();
    patterns.iter().any(|p| {
        let same = p.matches(':').count() == parts.len() - 1;
        if open && !(same && on.contains(":sandbox/")) {
            return some(p, on);
        }
        aligned(&p.splitn(most, ':').collect::<Vec<_>>(), &parts)
    })
}

fn some(pattern: &str, on: &str) -> bool {
    Match::Is(vec![pattern.to_string()]).covers_some(&Template(on), true)
}

/// Whether the parts of a pattern between its colons match those of a template, a part with a `*` one or
/// more of them.
fn aligned(pattern: &[&str], on: &[&str]) -> bool {
    let Some((first, rest)) = pattern.split_first() else {
        return on.is_empty();
    };
    let most = match first.contains('*') {
        true => on.len().saturating_sub(rest.len()),
        false => 1.min(on.len()),
    };
    // An unknown Region, account or revision has no slash either.
    let fits = |on: &str| !(on == "?*" && first.contains('/')) && some(first, on);
    (1..=most).any(|k| fits(&on[..k].join(":")) && aligned(rest, &on[k..]))
}

/// Adds a way unless it is there.
fn way(ways: &mut Ways, action: &'static str, target: Target, on: String) {
    way_with(ways, action, target, on, Vec::new());
}

pub(super) fn way_with(
    ways: &mut Ways,
    action: &'static str,
    target: Target,
    on: String,
    also: Vec<(&'static str, String)>,
) {
    let w = Way { on, also };
    let list = ways.entry((action, target)).or_default();
    if !list.contains(&w) {
        list.push(w);
    }
}

fn addresses(of: &[&Resource]) -> String {
    let of: Vec<String> = of.iter().map(|r| r.address.to_string()).collect();
    joined(&of, "and")
}

impl<'a> Reader<'a> {
    // ---- names ---------------------------------------------------------------------------------------

    /// The things of a type whose attribute `key` is `name`, as something at `at` means it: those the
    /// state shows there, else each that may be there.
    fn named(&self, ty: &str, key: &str, name: &str, at: &Place<'_>) -> Vec<&'a Resource> {
        let all: Vec<&'a Resource> = self
            .ids
            .of_type(ty)
            .iter()
            .copied()
            .filter(|r| r.attrs.text(key) == Some(name))
            .filter(|r| Place::of(r).near(at))
            .collect();
        let there: Vec<&'a Resource> = all
            .iter()
            .copied()
            .filter(|r| Place::of(r).same(at))
            .collect();
        if there.is_empty() {
            all
        } else {
            there
        }
    }

    /// The role an attribute gives, by its ARN or its name. One the state does not hold is a note.
    fn role(&self, value: &str, account: Option<&str>) -> Roles<'a> {
        let found = if value.starts_with("arn:") {
            self.names.role_by_arn(value)
        } else {
            self.names.roles(value, account)
        };
        let mut notes = Vec::new();
        if found.is_empty() {
            notes.push(format!(
                "it runs as {value}, which is not in the state; what that role may do is not read"
            ));
        }
        self.settled(found, notes)
    }

    /// Roles that an attribute names. Those of one name in several accounts are each only one it may be.
    fn settled(&self, found: Vec<&'a Resource>, mut notes: Vec<String>) -> Roles<'a> {
        let open = self.which(&found);
        let proved = match open {
            None => found.iter().map(|r| &r.address).collect(),
            Some(_) => BTreeSet::new(),
        };
        notes.extend(open);
        Roles {
            found,
            proved,
            notes,
        }
    }

    /// Says of roles of one name in several accounts that each is read.
    fn which(&self, roles: &[&'a Resource]) -> Option<String> {
        let mut accounts = roles.iter().map(|r| account_in(r.arn()));
        let first = accounts.next()?;
        (roles.len() > 1 && (first.is_none() || accounts.any(|a| a != first))).then(|| {
            let of: Vec<String> = roles.iter().map(|r| r.address.to_string()).collect();
            format!(
                "the state does not show whether it runs as {}; it is read as running as each",
                joined(&of, "or")
            )
        })
    }

    /// The roles of `account` whose trust lets `service` in.
    fn trusting(&self, service: &str, account: Option<&str>) -> Vec<&'a Resource> {
        let roles = self.ids.of_type("aws_iam_role").iter().copied();
        roles
            .filter(|r| may_share_account(account, account_in(r.arn())))
            .filter(|r| lets_in(r, service))
            .collect()
    }

    /// Every role of `account` that instances may run as: those of an instance profile, and those EC2 may
    /// take that have no profile in the state, whose profile is then outside it.
    fn of_profiles(&self, account: Option<&str>) -> Vec<&'a Resource> {
        let mut out = Vec::new();
        let mut placed = Vec::new();
        for p in self.ids.of_type("aws_iam_instance_profile") {
            let of = account_in(p.arn());
            extend(&mut placed, &self.names.roles_of_profile(p, of));
            if may_share_account(account, of) {
                extend(&mut out, &self.names.roles_of_profile(p, account));
            }
        }
        for r in self.trusting(EC2, account) {
            if !placed.iter().any(|p| p.address == r.address) {
                extend(&mut out, &[r]);
            }
        }
        out
    }

    /// The roles of `account` that run by `service`, where the state does not give the one: `what` says
    /// what it lacks.
    fn unknown(&self, what: &str, service: &str, account: Option<&str>) -> Roles<'a> {
        let found = self.trusting(service, account);
        let read = if found.is_empty() {
            "no role of the state trusts".to_string()
        } else {
            "it is read as running as each role that trusts".to_string()
        };
        let narrow = if found.is_empty() {
            ""
        } else {
            "; an override of its runsAs narrows it"
        };
        Roles {
            found,
            proved: BTreeSet::new(),
            notes: vec![format!("{what}; {read} {service}{narrow}")],
        }
    }

    /// The role of an instance profile an attribute gives, by its ARN or its name.
    fn profile(&self, value: &str, account: Option<&str>) -> Roles<'a> {
        let (profiles, account) = if value.starts_with("arn:") {
            (
                self.names.profile_by_arn(value),
                account_in(Some(value)).or(account),
            )
        } else {
            (self.names.profiles(value, account), account)
        };
        if profiles.is_empty() {
            return self.unknown(
                &format!("the state does not hold the instance profile {value}, nor its role"),
                EC2,
                account,
            );
        }
        let mut out = Roles::default();
        let sure = |p: &&Resource| account.is_some() && account_in(p.arn()) == account;
        let sure = profiles.iter().any(sure);
        if !sure {
            let what =
                format!("the state does not show the account of the instance profile {value}");
            out.add(self.launched(
                &what,
                &Place {
                    account,
                    ..Place::NOWHERE
                },
            ));
        }
        for p in &profiles {
            let roles = self.names.roles_of_profile(p, account);
            if roles.is_empty() {
                if let Some(name) = p.attrs.text("role") {
                    out.notes.push(format!(
                        "it runs as the role {name} of {}, which is not in the state; what that \
                         role may do is not read",
                        p.address
                    ));
                }
            }
            out.extend(&roles);
            if sure {
                out.proved.extend(roles.iter().map(|r| &r.address));
            }
        }
        if let Some(note) = self.which(&out.found) {
            out.proved.clear();
            out.notes.push(note);
        }
        out
    }

    /// Whether the state shows that one of these is what something at `at` names. One that only may be
    /// leaves room for another that the state does not hold.
    fn is_sure(&self, found: &[&'a Resource], at: &Place<'_>) -> bool {
        found.iter().any(|r| Place::of(r).same(at))
    }

    // ---- Auto Scaling groups ---------------------------------------------------------------------------

    fn group(&self, g: &'a Resource, out: &mut Computes<'a>) -> Group<'a> {
        let at = Place::of(g);
        let mut own = Roles::default();
        let mut launches = Vec::new();
        let mut given = Sources::default();
        let mut nets: Vec<(Listed<'a>, bool)> = Vec::new();
        // Of each launch template or configuration its groups, and whether it surely is the one.
        let unsaid = || (Listed::unsaid(), true);
        let policy = g.attrs.blocks("mixed_instances_policy").into_iter();
        let mixed: Vec<&'a Attrs> = policy.flat_map(|p| p.blocks("launch_template")).collect();
        let overrides = mixed.iter().flat_map(|m| m.blocks("override"));
        let specs = mixed
            .iter()
            .flat_map(|m| m.blocks("launch_template_specification"))
            .chain(overrides.flat_map(|o| o.blocks("launch_template_specification")))
            .map(|s| {
                (
                    s.text("launch_template_id"),
                    s.text("launch_template_name"),
                    s,
                )
            });
        let plain = g.attrs.blocks("launch_template").into_iter();
        let plain = plain.map(|s| (s.text("id"), s.text("name"), s));
        for (id, name, spec) in plain.chain(specs) {
            if id.is_none() && name.is_none() {
                continue;
            }
            let of = match (id, name) {
                (Some(id), _) => {
                    let all = self.ids.of_type(TEMPLATE).iter().copied();
                    all.filter(|t| t.id() == Some(id)).collect()
                }
                (None, Some(name)) => self.named(TEMPLATE, "name", name, &at),
                (None, None) => Vec::new(),
            };
            let called = id.or(name).unwrap_or_default();
            // "Can be version number, `$Latest`, or `$Default`. (Default: `$Default`)" (the AWS provider).
            let asked = spec.text("version").unwrap_or("$Default");
            let version = match asked {
                "$Latest" => Version::Latest,
                "$Default" => Version::Default,
                _ => Version::Fixed,
            };
            let sure = id.is_some() || self.is_sure(&of, &at);
            if id.is_none_or(|_| of.is_empty()) && !self.is_sure(&of, &at) {
                let lack = format!("the state does not show the launch template {called}");
                own.add(self.launched(&lack, &at));
                nets.push(unsaid());
                given.lacks.push(lack);
                let rest = format!("launch-template/{}", id.unwrap_or("?*"));
                launches.push(Launch {
                    of: None,
                    arn: at.arn("ec2", &rest),
                    at,
                    version,
                });
            }
            for t in of {
                out.folded.insert(&t.address);
                if !gets_credentials(t) {
                    out.cut_off.insert(&g.address);
                }
                own.add(self.template_role(t, asked, &at).proved_if(sure));
                match template_held(t, asked) {
                    Ok(()) => {
                        given.add_if(t, sure);
                        nets.push((self.of_template(t), sure));
                    }
                    Err(lack) => {
                        given.lacks.push(lack);
                        nets.push(unsaid());
                    }
                }
                let place = Place::of(t);
                let rest = format!("launch-template/{}", t.id().unwrap_or("?*"));
                launches.push(Launch {
                    of: Some(t),
                    arn: own_arn(t).map_or_else(|| place.arn("ec2", &rest), String::from),
                    at: place,
                    version,
                });
            }
        }
        if let Some(name) = g.attrs.text("launch_configuration") {
            let found = self.named(CONFIGURATION, "name", name, &at);
            if !self.is_sure(&found, &at) {
                let what = format!("the state does not show the launch configuration {name}");
                own.add(self.launched(&what, &at));
                nets.push(unsaid());
                given.lacks.push(what);
            }
            let sure = self.is_sure(&found, &at);
            for c in found {
                out.folded.insert(&c.address);
                given.add_if(c, sure);
                nets.push((Listed::of(&c.attrs, "security_groups"), sure));
                if let Some(p) = c.attrs.text("iam_instance_profile") {
                    if !gets_credentials(c) {
                        out.cut_off.insert(&g.address);
                    }
                    own.add(self.profile(p, at.account).proved_if(sure));
                }
            }
        } else if launches.is_empty() {
            let lack = "the state does not say what it launches";
            own.add(self.launched(lack, &at));
            nets.push(unsaid());
            given.lacks.push(lack.to_string());
        }
        Group {
            place: self.group_place(g, nets, &at),
            of: g,
            at,
            own,
            launches,
            given,
        }
    }

    /// The roles of a group whose instances the state does not describe: any that has an instance profile.
    fn launched(&self, what: &str, at: &Place<'_>) -> Roles<'a> {
        let found = self.of_profiles(at.account);
        let note = if found.is_empty() {
            format!("{what}, so what its instances run as is not read")
        } else {
            format!(
                "{what}; it is read as running as each role that instances of its account may take; an \
                 override of its runsAs narrows it"
            )
        };
        Roles {
            found,
            proved: BTreeSet::new(),
            notes: vec![note],
        }
    }

    /// The role a version of a launch template gives. The state holds the latest version: the provider
    /// reads `LatestVersionNumber`.
    fn template_role(&self, t: &'a Resource, asked: &str, at: &Place<'a>) -> Roles<'a> {
        if let Err(lack) = template_held(t, asked) {
            return self.launched(&lack, at);
        }
        let mut out = Roles::default();
        for p in t.attrs.blocks("iam_instance_profile") {
            if let Some(p) = p.text("arn").or_else(|| p.text("name")) {
                out.add(self.profile(p, Place::of(t).account.or(at.account)));
            }
        }
        out
    }

    /// The roles whoever writes a launch template puts on the instances of a group, without the right to
    /// pass them: "a user who is using the launch template could potentially update it to pass an IAM role
    /// to an instance even if they don't have the iam:PassRole permission" (Auto Scaling, launch template
    /// permissions).
    fn passes(&self, groups: &[Group<'a>], out: &mut Computes<'a>) {
        for g in groups {
            for l in g.launches.iter().filter(|l| l.version != Version::Fixed) {
                let mut reached = Vec::new();
                for role in self.of_profiles(l.at.account) {
                    if !lets_in(role, EC2) {
                        continue;
                    }
                    let ways = out.passed.entry(&role.address).or_default();
                    by_template(ways, Target::Role, l);
                    reached.push(role);
                }
                if reached.is_empty() {
                    continue;
                }
                let template =
                    l.of.map_or("its launch template".to_string(), |t| t.address.to_string());
                out.notes.push((
                    &g.of.address,
                    format!(
                        "it launches the {} version of {template}, so whoever may {} gives its \
                         instances any role that EC2 may take, without iam:PassRole",
                        if l.version == Version::Latest {
                            "latest"
                        } else {
                            "default"
                        },
                        if l.version == Version::Latest {
                            "write a version of it"
                        } else {
                            "write a version of it and make that the default"
                        },
                    ),
                ));
            }
        }
    }

    // ---- ECS -------------------------------------------------------------------------------------------

    /// The task definitions a service names, by ARN, `family:revision` or family, and whether the state
    /// holds the revision.
    fn definitions(&self, value: &'a str, at: &Place<'a>) -> (Vec<&'a Resource>, bool) {
        let mut all = self.ids.of_type(DEFINITION).iter().copied();
        if let Some(d) = all.find(|d| d.arn() == Some(value)) {
            return (vec![d], true);
        }
        let (named, place) = match value.split_once(":task-definition/") {
            Some((_, rest)) => (rest, Place::in_arn(value)),
            None => (value, *at),
        };
        let (family, revision) = match named.split_once(':') {
            Some((f, r)) => (f, Some(r)),
            None => (named, None),
        };
        let family = self.named(DEFINITION, "family", family, &place);
        let Some(revision) = revision else {
            let held = self.is_sure(&family, &place);
            return (family, held);
        };
        let of = |d: &&'a Resource| {
            let r = d.attrs.int("revision");
            r.is_none_or(|r| r.to_string() == revision)
        };
        let exact: Vec<&'a Resource> = family.iter().copied().filter(of).collect();
        if exact.is_empty() {
            (family, false)
        } else {
            let held = self.is_sure(&exact, &place);
            (exact, held)
        }
    }

    fn definition_role(&self, d: &'a Resource) -> Roles<'a> {
        let role = d.attrs.text("task_role_arn");
        role.map(|r| self.role(r, Place::of(d).account))
            .unwrap_or_default()
    }

    /// The hosts of tasks that the state ties to none: every group and instance there whose machines have
    /// a role, and any other.
    fn untied(&self, at: &Place<'a>, groups: &[Group<'a>]) -> Hosts<'a> {
        let mut machines: Vec<&'a Resource> = groups
            .iter()
            // A machine registers with a cluster as the role of its profile.
            .filter(|g| g.at.near(at) && !(g.own.found.is_empty() && g.own.notes.is_empty()))
            .map(|g| g.of)
            .collect();
        for i in self.ids.of_type("aws_instance") {
            if Place::of(i).near(at) && i.attrs.text("iam_instance_profile").is_some() {
                machines.push(i);
            }
        }
        Hosts {
            machines,
            roles: self.of_profiles(at.account),
            bare: true,
            untied: true,
            open: true,
            place: Some(self.unknown_place(
                None,
                at,
                "the state does not show every host its tasks run on",
            )),
        }
    }

    /// The hosts behind a capacity provider.
    fn provider(
        &self,
        name: &str,
        at: &Place<'a>,
        groups: &[Group<'a>],
        out: &mut Computes<'a>,
    ) -> Hosts<'a> {
        let mut hosts = Hosts::default();
        if matches!(name, "FARGATE" | "FARGATE_SPOT") {
            return hosts;
        }
        let found = self.named("aws_ecs_capacity_provider", "name", name, at);
        if !self.is_sure(&found, at) {
            hosts.add(self.untied(at, groups));
        }
        for p in found {
            for managed in p.attrs.blocks("managed_instances_provider") {
                for t in managed.blocks("instance_launch_template") {
                    let profile = t.text("ec2_instance_profile_arn");
                    let own = match profile {
                        Some(arn) => self.profile(arn, at.account),
                        None => self.launched("the state does not give its instance profile", at),
                    };
                    out.notes
                        .extend(own.notes.into_iter().map(|n| (&p.address, n)));
                    extend(&mut hosts.roles, &own.found);
                    let place = match Block::of(t, "network_configuration") {
                        Block::Given(block) => self.configured(block, at),
                        _ => self.unknown_place(
                            None,
                            at,
                            "the state does not give the network of its hosts",
                        ),
                    };
                    hosts.place.get_or_insert_default().add(place);
                }
                hosts.bare = true;
            }
            for g in p.attrs.blocks("auto_scaling_group_provider") {
                let (found, sure) = self.group_of(g, &Place::of(p), groups);
                if !found.is_empty() {
                    out.folded.insert(&p.address);
                }
                extend(&mut hosts.machines, &found);
                hosts.open = true;
                if !sure {
                    hosts.add(self.untied(at, groups));
                }
            }
        }
        if !hosts.any() {
            return self.untied(at, groups);
        }
        hosts
    }

    /// The groups an `auto_scaling_group_provider` block may name, and whether the state shows which: one
    /// whose ARN the state does not give may be of another account or Region.
    fn group_of(
        &self,
        block: &'a Attrs,
        at: &Place<'a>,
        groups: &[Group<'a>],
    ) -> (Vec<&'a Resource>, bool) {
        let Some(arn) = block.text("auto_scaling_group_arn") else {
            let near = groups.iter().filter(|g| g.at.near(at));
            return (near.map(|g| g.of).collect(), false);
        };
        if let Some(g) = groups.iter().find(|g| g.of.arn() == Some(arn)) {
            return (vec![g.of], true);
        }
        let name = arn.split_once("autoScalingGroupName/").map(|x| x.1);
        let mut found = self.named(GROUP, "name", name.unwrap_or_default(), &Place::in_arn(arn));
        found.retain(|g| g.arn().is_none() && Place::of(g).near(at));
        (found, false)
    }

    /// The `aws_ecs_cluster_capacity_providers` that may be of a cluster, and whether its own is surely one:
    /// the resource gives no account, so there have to be as many as there are accounts with a part in it.
    fn providers_of(&self, cluster: &str, at: &Place<'a>) -> (Vec<&'a Resource>, bool) {
        let ty = "aws_ecs_cluster_capacity_providers";
        let found = self.named(ty, "cluster_name", cluster, at);
        let own = self.settles(&found, at);
        (found, own)
    }

    /// Whether resources that give no account, at most one of them in each, surely hold one of the account
    /// of `at`: there have to be as many in the Region as the state shows accounts there.
    fn settles(&self, found: &[&'a Resource], at: &Place<'a>) -> bool {
        let there = found
            .iter()
            .filter(|r| at.region.is_some() && Place::of(r).region == at.region);
        at.account.is_some() && there.count() >= self.accounts_at(at).len()
    }

    /// The accounts the state shows something of in the Region of `at`, its own with them.
    fn accounts_at(&self, at: &Place<'a>) -> BTreeSet<&'a str> {
        let anywhere = Place {
            account: None,
            ..*at
        };
        let mut accounts: BTreeSet<&str> = at.account.into_iter().collect();
        let all = self.ids.resources().iter().map(Place::of);
        accounts.extend(
            all.filter(|p| p.region.is_some() && p.region == at.region)
                .filter_map(|p| p.account),
        );
        for ty in [
            "aws_ecs_cluster",
            "aws_ecs_service",
            "aws_ecs_capacity_provider",
            GROUP,
            DEFINITION,
        ] {
            let there = self.ids.of_type(ty).iter().map(|r| Place::of(r));
            accounts.extend(
                there
                    .filter(|p| p.near(&anywhere))
                    .filter_map(|p| p.account),
            );
        }
        accounts
    }

    /// Where the tasks of a service or a task set run, by its capacity providers or its launch type.
    fn hosts(
        &self,
        from: &'a Attrs,
        cluster: &'a str,
        at: &Place<'a>,
        groups: &[Group<'a>],
        out: &mut Computes<'a>,
    ) -> Hosts<'a> {
        let named = |blocks: Vec<&'a Attrs>| -> Vec<&'a str> {
            let names = blocks.into_iter();
            names
                .map(|s| s.text("capacity_provider").unwrap_or_default())
                .collect()
        };
        let mut hosts = Hosts::default();
        let mut providers = named(from.blocks("capacity_provider_strategy"));
        if providers.is_empty() {
            match from.text("launch_type") {
                Some("FARGATE") => return Hosts::default(),
                Some("EXTERNAL") => return self.external(at),
                kind => {
                    let (of_cluster, own) = self.providers_of(cluster, at);
                    if !own {
                        hosts.add(self.untied(at, groups));
                    }
                    // "Defaults to `EC2`" (the AWS provider), but for a cluster with a default strategy.
                    if let (None, [one]) = (kind, &of_cluster[..]) {
                        providers = named(one.attrs.blocks("default_capacity_provider_strategy"));
                    }
                    if providers.is_empty() {
                        let all = of_cluster
                            .iter()
                            .flat_map(|c| c.attrs.texts("capacity_providers"));
                        providers = all
                            .filter(|p| !matches!(*p, "FARGATE" | "FARGATE_SPOT"))
                            .collect();
                        if providers.is_empty() {
                            return self.untied(at, groups);
                        }
                    }
                }
            }
        }
        for p in providers {
            hosts.add(self.provider(p, at, groups, out));
        }
        hosts
    }

    /// Machines outside AWS, which register with the role of an activation of Systems Manager.
    fn external(&self, at: &Place<'a>) -> Hosts<'a> {
        let mut roles = Vec::new();
        let mut there = false;
        for a in self.ids.of_type("aws_ssm_activation") {
            if let Some(role) = a.attrs.text("iam_role").filter(|_| Place::of(a).near(at)) {
                there |= at.region.is_some() && Place::of(a).region == at.region;
                extend(&mut roles, &self.role(role, at.account).found);
            }
        }
        // An activation gives no account either, and an account may have several.
        let sure = there && at.account.is_some() && self.accounts_at(at).len() == 1;
        let untied = roles.is_empty() || !sure;
        if untied {
            extend(&mut roles, &self.of_profiles(at.account));
        }
        Hosts {
            machines: Vec::new(),
            roles,
            bare: true,
            untied,
            open: true,
            place: Some(self.unknown_place(
                None,
                at,
                "its tasks run on machines outside AWS, whose network the state does not show",
            )),
        }
    }

    fn ecs(&self, groups: &[Group<'a>], out: &mut Computes<'a>) {
        let mut all: Vec<Tasks<'a>> = Vec::new();
        for s in self.ids.of_types(&["aws_ecs_service", EXPRESS]) {
            all.push(self.service(s, groups, out));
        }
        for d in self.ids.of_type(DEFINITION).iter().copied() {
            if out.folded.contains(&d.address) {
                continue;
            }
            let at = Place::of(d);
            let on = d.attrs.texts("requires_compatibilities");
            let hosts = if !on.is_empty() && on.iter().all(|c| *c == "FARGATE") {
                Hosts::default()
            } else if !on.is_empty() && on.iter().all(|c| *c == "EXTERNAL") {
                self.external(&at)
            } else {
                self.untied(&at, groups)
            };
            all.push(Tasks {
                of: d,
                at,
                cluster: None,
                own: self.definition_role(d),
                hosts,
                definitions: Vec::new(),
                given: Sources::of(vec![d]),
                runs: Vec::new(),
            });
        }
        // What a task gets onto, by machine: the groups of the capacity providers too, whether or not a
        // service of the state is there.
        let mut on: BTreeMap<&'a Address, (Vec<&'a Resource>, Ways)> = BTreeMap::new();
        for p in self.ids.of_type("aws_ecs_capacity_provider") {
            let at = Place::of(p);
            for block in p.attrs.blocks("auto_scaling_group_provider") {
                let (mut machines, sure) = self.group_of(block, &at, groups);
                if machines.is_empty() {
                    continue;
                }
                if !sure {
                    extend(&mut machines, &self.untied(&at, groups).machines);
                }
                out.folded.insert(&p.address);
                let name = p.attrs.text("name").unwrap_or_default();
                let listing = self.ids.of_type("aws_ecs_cluster_capacity_providers");
                let listing = listing
                    .iter()
                    .copied()
                    .filter(|c| c.attrs.texts("capacity_providers").contains(&name));
                let mut clusters: BTreeMap<&'a str, Vec<&'a Resource>> = BTreeMap::new();
                for c in listing.filter(|c| Place::of(c).near(&at)) {
                    if let Some(n) = c.attrs.text("cluster_name") {
                        clusters.entry(n).or_default().push(c);
                    }
                }
                // None of them may be of its account: the one that is may then be outside the state.
                let own = clusters.values().any(|c| self.settles(c, &at));
                for m in machines {
                    let (_, ways) = on.entry(&m.address).or_default();
                    if !own {
                        onto_hosts(ways, &at, None);
                    }
                    for c in clusters.keys() {
                        onto_hosts(ways, &at, Some(c));
                    }
                }
            }
        }
        // The resource gives no account, so the cluster may be of each. In one where the state does not hold
        // a provider that it lists, that provider may be of any group.
        for c in self.ids.of_type("aws_ecs_cluster_capacity_providers") {
            let Some(cluster) = c.attrs.text("cluster_name") else {
                continue;
            };
            let mut listed = c.attrs.texts("capacity_providers");
            listed.retain(|p| !matches!(*p, "FARGATE" | "FARGATE_SPOT"));
            for m in self.untied(&Place::of(c), groups).machines {
                let at = Place::of(m);
                let held = |p: &&str| {
                    self.is_sure(
                        &self.named("aws_ecs_capacity_provider", "name", p, &at),
                        &at,
                    )
                };
                if !listed.iter().all(held) {
                    let (_, ways) = on.entry(&m.address).or_default();
                    onto_hosts(ways, &at, Some(cluster));
                }
            }
        }
        // The tasks on each machine, for what they are given.
        let mut tasks_on: BTreeMap<&'a Address, Vec<&'a Address>> = BTreeMap::new();
        for t in all.iter().filter(|t| t.hosts.any()) {
            for m in &t.hosts.machines {
                tasks_on.entry(&m.address).or_default().push(&t.of.address);
                let (roles, ways) = on.entry(&m.address).or_default();
                extend(roles, &t.own.found);
                onto_hosts(ways, &t.at, t.cluster);
            }
        }
        for (i, t) in all.iter().enumerate() {
            let mut roles = t.own.found.clone();
            extend(&mut roles, &t.hosts.roles);
            let position = Position::new(self.place_of(t, groups));
            let mut given = t.given.clone();
            given
                .beside
                .extend(t.hosts.machines.iter().map(|m| &m.address));
            if t.hosts.untied {
                let lack = "the state does not show every host its tasks run on";
                given.lacks_hosts.push(lack.to_string());
            }
            for m in &t.hosts.machines {
                match groups.iter().find(|g| g.of.address == m.address) {
                    Some(g) => extend(&mut roles, &g.own.found),
                    None => extend(&mut roles, &self.names.roles_run_by(m)),
                }
            }
            let beside = |o: &Tasks<'a>| {
                o.hosts.any()
                    && o.at.near(&t.at)
                    && (o.cluster.is_none() || t.cluster.is_none() || o.cluster == t.cluster)
            };
            if t.hosts.any() {
                for (n, o) in all.iter().enumerate() {
                    if n != i && beside(o) {
                        extend(&mut roles, &o.own.found);
                        given.add_beside(&o.of.address);
                    }
                }
                let more: Vec<&'a Resource> = roles
                    .iter()
                    .copied()
                    .filter(|r| !t.own.found.iter().any(|o| o.address == r.address))
                    .collect();
                out.notes
                    .extend(host_notes(t, &more).into_iter().map(|n| (&t.of.address, n)));
            }
            let c = Compute {
                of: t.of,
                target: Target::Ecs,
                arn: service_arn(t),
                ways: self.ecs_ways(t),
                roles,
                proved: t.own.proved.clone(),
                issuers: Vec::new(),
                issuers_proved: false,
                definitions: t.definitions.clone(),
                position,
            };
            let from: Vec<&'a Attrs> = t.runs.iter().map(|(a, _, _)| *a).collect();
            self.serves(t.of, &from, &[], &c.roles, out);
            out.given.insert(&t.of.address, given);
            out.push(c, &t.own, TASKS);
        }
        for g in groups {
            let (tasks, hosted) = on.remove(&g.of.address).unwrap_or_default();
            let mut roles = g.own.found.clone();
            extend(&mut roles, &tasks);
            let c = Compute {
                of: g.of,
                target: Target::Group,
                arn: group_arn(g),
                ways: group_ways(g, hosted),
                roles,
                proved: g.own.proved.clone(),
                issuers: Vec::new(),
                issuers_proved: false,
                definitions: Vec::new(),
                position: Position::new(g.place.clone()),
            };
            if !tasks.is_empty() {
                out.notes.push((
                    &g.of.address,
                    format!(
                        "ECS tasks run, or may run, on its instances, which hold their roles: {}",
                        addresses(&tasks)
                    ),
                ));
            }
            let name: Vec<&str> = g.of.attrs.text("name").into_iter().collect();
            self.serves(g.of, &[&g.of.attrs], &name, &c.roles, out);
            let mut given = g.given.clone();
            given.beside = tasks_on.remove(&g.of.address).unwrap_or_default();
            out.given.insert(&g.of.address, given);
            out.push(c, &g.own, EC2);
        }
        for i in self.ids.of_type("aws_instance") {
            if let Some((tasks, ways)) = on.remove(&i.address) {
                out.notes.push((
                    &i.address,
                    match &tasks[..] {
                        [] => "it may be a host of ECS tasks, as the state does not tie them to one"
                            .to_string(),
                        _ => format!(
                            "it may be a host of ECS tasks, as the state does not tie them to one, and \
                             a host holds their roles: {}",
                            addresses(&tasks)
                        ),
                    },
                ));
                out.instances.insert(&i.address, (tasks, ways));
                if let Some(tasks) = tasks_on.remove(&i.address) {
                    out.given.entry(&i.address).or_default().beside = tasks;
                }
            }
        }
    }

    fn service(&self, s: &'a Resource, groups: &[Group<'a>], out: &mut Computes<'a>) -> Tasks<'a> {
        let at = Place::of(s);
        // "Cluster … Defaults to `default`": by its name or its ARN. The ARN of the service has it too.
        let named = s.attrs.text("cluster");
        let cluster = named
            .map(|c| c.rsplit('/').next().unwrap_or(c))
            .or_else(|| {
                own_arn(s)?
                    .split(":service/")
                    .nth(1)?
                    .split_once('/')
                    .map(|x| x.0)
            })
            .unwrap_or("default");
        let mut own = Roles::default();
        if s.tf_type == EXPRESS {
            if let Some(role) = s.attrs.text("task_role_arn") {
                own.add(self.role(role, at.account));
            }
            return Tasks {
                of: s,
                at,
                cluster: Some(cluster),
                own,
                hosts: Hosts::default(),
                definitions: Vec::new(),
                given: Sources::of(vec![s]),
                runs: Vec::new(),
            };
        }
        // With the deployment controller `EXTERNAL` the task sets say what runs, and where.
        let name = s.attrs.text("name");
        let sets = self.ids.of_type("aws_ecs_task_set").iter().filter(|t| {
            let of = t.attrs.text("service").unwrap_or_default();
            let on = t.attrs.text("cluster").unwrap_or_default();
            (own_arn(s) == Some(of) || of.rsplit('/').next() == name)
                && on.rsplit('/').next() == Some(cluster)
                && Place::of(t).near(&at)
        });
        let sets: Vec<&'a Resource> = sets.copied().collect();
        // One that only may be of the service leaves room for one that the state does not hold.
        let named = |t: &Resource| own_arn(s).is_some() && t.attrs.text("service") == own_arn(s);
        let sure = sets.iter().any(|t| named(t) || Place::of(t).same(&at));
        let mut from: Vec<&'a Attrs> = sets.iter().map(|t| &t.attrs).collect();
        if !sure || s.attrs.text("task_definition").is_some() {
            from.push(&s.attrs);
        }
        let mut hosts = Hosts::default();
        let mut definitions = Vec::new();
        let mut given = Sources::of(vec![s]);
        let mut runs = Vec::new();
        for (n, f) in from.into_iter().enumerate() {
            // The task sets come first.
            let of_it = sets
                .get(n)
                .is_none_or(|t| named(t) || Place::of(t).same(&at));
            hosts.add(self.hosts(f, cluster, &at, groups, out));
            let Some(value) = f.text("task_definition") else {
                runs.push((f, Vec::new(), of_it));
                let lack = "the state does not give its task definition";
                own.add(self.unknown(lack, TASKS, at.account));
                given.lacks.push(lack.to_string());
                continue;
            };
            let (found, held) = self.definitions(value, &at);
            for d in &found {
                own.add(self.definition_role(d).proved_if(held && of_it));
                given.add_if(d, held && of_it);
                // One that only may be the one stays a component of its own too.
                if held {
                    out.folded.insert(&d.address);
                }
            }
            extend(&mut definitions, &found);
            runs.push((f, found, of_it));
            if !held {
                let what = format!("the state does not show its task definition {value}");
                own.add(self.unknown(&what, TASKS, at.account));
                given.lacks.push(what);
            }
        }
        Tasks {
            of: s,
            at,
            cluster: Some(cluster),
            own,
            hosts,
            definitions,
            given,
            runs,
        }
    }

    /// Where the tasks of a service or of a definition run.
    fn place_of(&self, t: &Tasks<'a>, groups: &[Group<'a>]) -> At<'a> {
        if t.of.tf_type == EXPRESS {
            return self.express_place(t.of, &t.at);
        }
        let machines = t.hosts.machines.iter().map(|m| {
            match groups.iter().find(|g| g.of.address == m.address) {
                Some(g) => g.place.clone(),
                None => self.instance_place(m),
            }
        });
        let machines: Vec<At<'a>> = machines.collect();
        // It runs on one of its hosts, so it is surely on what each of them is on.
        let shared = match t.hosts.untied || t.hosts.bare {
            true => Vec::new(),
            false => At::shared(&machines),
        };
        let all = t.hosts.place.iter().cloned().chain(machines);
        let hosts = all.reduce(|mut all, one| {
            all.add(one);
            all
        });
        let hosts = hosts.map(|h| {
            let mut hosts = h.assumed();
            shared.into_iter().for_each(|n| hosts.on(n, true));
            hosts
        });
        if t.of.tf_type == DEFINITION {
            return self.definition_place(&hosts, &t.at);
        }
        let mut out = At::default();
        for (from, definitions, of_it) in &t.runs {
            let one = self.tasks_place(from, definitions, &hosts, &t.at);
            out.add(one.proved_if(*of_it));
        }
        let named = t.runs.iter().map(|(from, ..)| from.text("task_definition"));
        let named: Vec<Option<&str>> = named.collect();
        let starts = self.starts.get_or_init(|| self.starts());
        out.add(self.started_place(starts, &t.definitions, &named, &t.at));
        out
    }

    fn ecs_ways(&self, t: &Tasks<'a>) -> Ways {
        let mut ways = Ways::new();
        let cluster = t.cluster.unwrap_or("?*");
        let own = service_arn(t);
        // "You can't turn on ECS Exec for existing tasks", and `UpdateService` has the switch and starts new
        // ones. Null is not known.
        let off = t.of.attrs.flag("enable_execute_command") == Some(false);
        let also: Vec<_> = off
            .then(|| ("ecs:UpdateService", own.clone()))
            .into_iter()
            .collect();
        let task = t.at.arn("ecs", &format!("task/{cluster}/?*"));
        for action in ["ecs:ExecuteCommand", "ssm:StartSession"] {
            way_with(&mut ways, action, Target::Ecs, task.clone(), also.clone());
        }
        if t.hosts.open {
            let on = t.at.arn("ecs", &format!("cluster/{cluster}"));
            way(&mut ways, "ecs:RegisterContainerInstance", Target::Ecs, on);
        }
        let every = EVERY.to_string();
        way(&mut ways, "ecs:DescribeTaskDefinition", Target::Ecs, every);
        if t.of.tf_type == EXPRESS {
            for action in [
                "ecs:UpdateExpressGatewayService",
                "ecs:DescribeExpressGatewayService",
            ] {
                way(&mut ways, action, Target::Ecs, own.clone());
            }
        }
        if t.of.tf_type != DEFINITION {
            for action in ["ecs:UpdateService", "ecs:DeleteService"] {
                way(&mut ways, action, Target::Ecs, own.clone());
            }
            let name = own.rsplit('/').next().unwrap_or("?*");
            let set = t.at.arn("ecs", &format!("task-set/{cluster}/{name}/?*"));
            for action in ["ecs:UpdateTaskSet", "ecs:DeleteTaskSet"] {
                way(&mut ways, action, Target::Ecs, set.clone());
            }
        }
        // What reaches a host that is no component is on what runs there.
        if t.hosts.bare {
            onto_hosts(&mut ways, &t.at, t.cluster);
        }
        ways
    }

    /// The notes on the balancers that send to something: `from` is where it says so itself, and `groups` are the
    /// names of its Auto Scaling groups. It is no member of a target group (Decision 1), so `resistsCompromise` does
    /// not see what a balancer lets through to it.
    fn serves(
        &self,
        r: &'a Resource,
        from: &[&'a Attrs],
        groups: &[&str],
        roles: &[&'a Resource],
        out: &mut Computes<'a>,
    ) {
        let mut arns: BTreeSet<&str> = BTreeSet::new();
        let mut others: BTreeSet<&str> = BTreeSet::new();
        for a in from {
            arns.extend(a.texts("target_group_arns"));
            others.extend(a.texts("load_balancers"));
            for b in a.blocks("load_balancer") {
                arns.extend(b.text("target_group_arn"));
                others.extend(b.text("elb_name").or(b.text("load_balancer_name")));
                for more in b.blocks("advanced_configuration") {
                    arns.extend(more.text("alternate_target_group_arn"));
                }
            }
            for b in a.blocks("vpc_lattice_configurations") {
                arns.extend(b.text("target_group_arn"));
            }
            for b in a.blocks("traffic_source") {
                arns.extend(b.text("identifier"));
            }
        }
        for ty in [
            "aws_autoscaling_attachment",
            "aws_autoscaling_traffic_source_attachment",
        ] {
            for a in self.ids.of_type(ty) {
                let named = a.attrs.text("autoscaling_group_name");
                if !named.is_some_and(|n| groups.contains(&n)) || !Place::of(a).near(&Place::of(r))
                {
                    continue;
                }
                arns.extend(a.attrs.text("lb_target_group_arn"));
                others.extend(a.attrs.text("elb"));
                let sources = a.attrs.blocks("traffic_source");
                arns.extend(sources.iter().filter_map(|b| b.text("identifier")));
            }
        }
        let known = self.ids.of_type("aws_lb_target_group").iter().copied();
        let known: Vec<&'a Resource> = known
            .filter(|g| g.arn().is_some_and(|a| arns.contains(a)))
            .collect();
        others.extend(
            arns.iter()
                .filter(|a| !known.iter().any(|g| g.arn() == Some(**a))),
        );
        let mut all: Vec<String> = known.iter().map(|g| g.address.to_string()).collect();
        all.extend(others.iter().map(|x| x.to_string()));
        if all.is_empty() {
            return;
        }
        out.notes
            .push((&r.address, through_a_balancer(&joined(&all, "and"))));
        if known.is_empty() || roles.is_empty() {
            return;
        }
        out.notes.push((
            &r.address,
            format!(
                "it serves {}, and it is no member of that role: a member written by hand needs the \
                 runsAs of this one, {}",
                addresses(&known),
                addresses(roles)
            ),
        ));
    }

    // ---- builds, stacks and jobs -----------------------------------------------------------------------

    fn jobs(&self, out: &mut Computes<'a>) {
        for r in self.ids.of_type("aws_codebuild_project") {
            let at = Place::of(r);
            let name = r.attrs.text("name").unwrap_or("?*");
            let arn = own_or(r, at.arn("codebuild", &format!("project/{name}")));
            let mut ways = Ways::new();
            for action in [
                "codebuild:StartBuild",
                "codebuild:StartBuildBatch",
                "codebuild:StartSandbox",
                "codebuild:UpdateProject",
                "codebuild:DeleteProject",
                "codebuild:BatchGetProjects",
                "codebuild:BatchGetBuilds",
                "codebuild:BatchGetBuildBatches",
                "codebuild:BatchGetSandboxes",
                "codebuild:PutResourcePolicy",
            ] {
                way(&mut ways, action, Target::Project, arn.clone());
            }
            for action in [
                "codebuild:StartCommandExecution",
                "codebuild:StartSandboxConnection",
            ] {
                let on = at.arn("codebuild", "sandbox/?*");
                way(&mut ways, action, Target::Project, on);
            }
            self.simple(r, arn, ways, "service_role", "codebuild.amazonaws.com", out);
        }
        for r in self.ids.of_type("aws_cloudformation_stack") {
            let at = Place::of(r);
            let name = r.attrs.text("name").unwrap_or("?*");
            let arn = own_or(r, at.arn("cloudformation", &format!("stack/{name}/?*")));
            let mut ways = Ways::new();
            for action in [
                "cloudformation:UpdateStack",
                "cloudformation:DeleteStack",
                "cloudformation:DescribeStacks",
                "cloudformation:GetTemplate",
                "cloudformation:GetTemplateSummary",
                "cloudformation:DescribeChangeSet",
            ] {
                way(&mut ways, action, Target::Stack, arn.clone());
            }
            way_with(
                &mut ways,
                "cloudformation:ExecuteChangeSet",
                Target::Stack,
                arn.clone(),
                vec![("cloudformation:CreateChangeSet", arn.clone())],
            );
            // "If no role is available, CloudFormation uses a temporary session that is generated from your
            // user credentials": a stack without one runs as its caller.
            let own = r.attrs.text("iam_role_arn");
            let own = own.map(|v| self.role(v, at.account)).unwrap_or_default();
            let c = Compute {
                of: r,
                target: Target::Stack,
                arn,
                ways,
                roles: own.found.clone(),
                proved: own.proved.clone(),
                issuers: Vec::new(),
                issuers_proved: false,
                definitions: Vec::new(),
                position: Position::Nowhere,
            };
            out.given.insert(&r.address, Sources::of(vec![r]));
            out.push(c, &own, "cloudformation.amazonaws.com");
        }
        for r in self.ids.of_type("aws_glue_job") {
            let at = Place::of(r);
            let name = r.attrs.text("name").unwrap_or("?*");
            let arn = own_or(r, at.arn("glue", &format!("job/{name}")));
            let mut ways = Ways::new();
            for action in [
                "glue:StartJobRun",
                "glue:UpdateJob",
                "glue:UpdateJobFromSourceControl",
                "glue:DeleteJob",
                "glue:GetJob",
                "glue:BatchGetJobs",
            ] {
                way(&mut ways, action, Target::GlueJob, arn.clone());
            }
            way(
                &mut ways,
                "glue:GetJobs",
                Target::GlueJob,
                EVERY.to_string(),
            );
            for action in ["glue:CreateTrigger", "glue:UpdateTrigger"] {
                let on = at.arn("glue", "trigger/?*");
                way(&mut ways, action, Target::GlueJob, on);
            }
            self.simple(r, arn, ways, "role_arn", "glue.amazonaws.com", out);
        }
        for r in self.ids.of_type("aws_sfn_state_machine") {
            let at = Place::of(r);
            let name = r.attrs.text("name").unwrap_or("?*");
            let arn = own_or(r, at.arn("states", &format!("stateMachine:{name}")));
            let mut ways = Ways::new();
            for action in [
                "states:UpdateStateMachine",
                "states:DeleteStateMachine",
                "states:DescribeStateMachine",
            ] {
                way(&mut ways, action, Target::StateMachine, arn.clone());
            }
            way(
                &mut ways,
                "states:DescribeStateMachineForExecution",
                Target::StateMachine,
                execution_arn(&arn),
            );
            self.simple(r, arn, ways, "role_arn", "states.amazonaws.com", out);
        }
        self.batch(out);
    }

    /// A component whose role is one attribute it always has.
    fn simple(
        &self,
        r: &'a Resource,
        arn: String,
        ways: Ways,
        key: &str,
        service: &'static str,
        out: &mut Computes<'a>,
    ) {
        let account = Place::of(r).account;
        let own = match r.attrs.text(key) {
            Some(role) => self.role(role, account),
            None => self.unknown("the state does not give its role", service, account),
        };
        let kind = KINDS.iter().find(|(t, _)| *t == r.tf_type);
        let c = Compute {
            of: r,
            target: kind.expect("a type of the table").1,
            arn,
            ways,
            roles: own.found.clone(),
            proved: own.proved.clone(),
            issuers: Vec::new(),
            issuers_proved: false,
            definitions: Vec::new(),
            position: match r.tf_type.as_str() {
                "aws_codebuild_project" => Position::new(self.build_place(r, &Place::of(r))),
                "aws_glue_job" => Position::new(self.glue_place(r, &Place::of(r))),
                _ => Position::Nowhere,
            },
        };
        out.given.insert(&r.address, self.given_to(r));
        out.push(c, &own, service);
    }

    /// What a build, a job or a state machine is given: by itself, and for a Glue job by its connections and by
    /// the triggers that start it.
    fn given_to(&self, r: &'a Resource) -> Sources<'a> {
        let mut out = Sources::of(vec![r]);
        if r.tf_type != "aws_glue_job" {
            return out;
        }
        let at = Place::of(r);
        if !r.attrs.has("connections") && !r.attrs.is_null("connections") {
            let lack = "the state does not say which connections it uses";
            out.lacks.push(lack.to_string());
        }
        for name in r.attrs.texts("connections") {
            let found = self.named("aws_glue_connection", "name", name, &at);
            let sure = self.is_sure(&found, &at);
            if !sure {
                out.lacks
                    .push(format!("the state does not show its connection {name}"));
            }
            for c in found {
                out.add_if(c, sure);
            }
        }
        for t in self.ids.of_type("aws_glue_trigger") {
            let actions = t.attrs.blocks("actions");
            let mut starts = actions.iter().map(|a| a.text("job_name"));
            let is_open = !t.attrs.has("actions");
            let named = is_open || starts.any(|n| n.is_none() || n == r.attrs.text("name"));
            if named && Place::of(t).near(&at) {
                // Of the triggers that name no job, or are not surely there, none is proved.
                let mut starts = actions.iter().filter_map(|a| a.text("job_name"));
                let sure = starts.any(|n| Some(n) == r.attrs.text("name"));
                out.add_if(t, sure && Place::of(t).same(&at));
            }
        }
        out
    }

    fn batch(&self, out: &mut Computes<'a>) {
        let all = self.ids.of_type("aws_batch_job_definition");
        let own: Vec<Roles<'a>> = all.iter().map(|r| self.job_role(r)).collect();
        // "If no value is specified, it defaults to `EC2`" (the AWS provider).
        let on_hosts = |r: &Resource| {
            let on = r.attrs.texts("platform_capabilities");
            !r.attrs.is_set("eks_properties")
                && (on.is_empty() || on.iter().any(|c| *c != "FARGATE"))
        };
        for (i, r) in all.iter().enumerate() {
            let at = Place::of(r);
            let name = r.attrs.text("name").unwrap_or("?*");
            let revision = r.attrs.int("revision");
            let revision = revision.map_or("?*".to_string(), |n| n.to_string());
            let arn = own_or(
                r,
                at.arn("batch", &format!("job-definition/{name}:{revision}")),
            );
            let bare = match arn.rsplit_once(':') {
                Some((front, _)) if front.contains(":job-definition/") => front.to_string(),
                _ => arn.clone(),
            };
            let mut ways = Ways::new();
            // A job is submitted by the name of its definition, with a revision or without.
            for on in [arn.clone(), bare.clone(), format!("{bare}:?*")] {
                way(&mut ways, "batch:SubmitJob", Target::BatchJob, on);
            }
            for action in ["batch:DescribeJobDefinitions", "batch:DescribeJobs"] {
                way(&mut ways, action, Target::BatchJob, EVERY.to_string());
            }
            let revision = arn.clone();
            way(
                &mut ways,
                "batch:DeregisterJobDefinition",
                Target::BatchJob,
                revision,
            );
            let mut roles = own[i].found.clone();
            let mut given = Sources::of(vec![r]);
            if on_hosts(r) {
                let hosts = self.batch_hosts(&at, out);
                extend(&mut roles, &hosts.roles);
                given.hosts = hosts.templates;
                given.lacks_hosts = hosts.lacks;
                // The host of a job is an ECS container instance, whose containers "can potentially access
                // credentials for other tasks on the same container instance".
                for (n, o) in all.iter().enumerate() {
                    if n != i && on_hosts(o) && Place::of(o).near(&at) {
                        extend(&mut roles, &own[n].found);
                        given.add_beside(&o.address);
                    }
                }
                let more: Vec<&'a Resource> = roles
                    .iter()
                    .copied()
                    .filter(|r| !own[i].found.iter().any(|o| o.address == r.address))
                    .collect();
                if !more.is_empty() {
                    let whose = if hosts.tied {
                        "of the compute environments of the state"
                    } else {
                        "that instances of its account may take, as the state shows no compute \
                         environment on EC2 there"
                    };
                    out.notes.push((
                        &r.address,
                        format!(
                            "its jobs may run on EC2, where a container may take the credentials of the \
                             host and of the jobs beside it: it is read as running as {} too, the roles \
                             {whose} and of the other jobs there; a setting that keeps containers from \
                             the metadata service is not read",
                            addresses(&more)
                        ),
                    ));
                }
            }
            if r.attrs.is_set("eks_properties") {
                out.notes.push((
                    &r.address,
                    "its jobs run in an EKS cluster, whose roles are not read".to_string(),
                ));
            }
            if r.attrs.flag("deregister_on_new_revision") == Some(false) {
                out.notes.push((
                    &r.address,
                    "its older revisions stay active, and a job may be submitted as one of them; \
                     their roles are not in the state"
                        .to_string(),
                ));
            }
            let c = Compute {
                of: r,
                target: Target::BatchJob,
                arn,
                ways,
                roles,
                proved: own[i].proved.clone(),
                issuers: Vec::new(),
                issuers_proved: false,
                definitions: Vec::new(),
                position: Position::new(self.batch_place(r, &at)),
            };
            out.given.insert(&r.address, given);
            out.push(c, &own[i], TASKS);
        }
    }

    /// The roles in the properties of a job definition: `jobRoleArn` of a container or of a node, and
    /// `taskRoleArn` of ECS properties.
    fn job_role(&self, r: &'a Resource) -> Roles<'a> {
        let account = Place::of(r).account;
        let mut out = Roles::default();
        let mut read = r.attrs.is_set("eks_properties");
        for key in ["container_properties", "ecs_properties", "node_properties"] {
            let Some(text) = r.attrs.text(key) else {
                continue;
            };
            match serde_json::from_str::<serde_json::Value>(text) {
                Ok(json) => {
                    read = true;
                    let mut found = BTreeSet::new();
                    roles_in(&json, &mut found);
                    for role in &found {
                        out.add(self.role(role, account));
                    }
                }
                Err(_) => {
                    read = false;
                    break;
                }
            }
        }
        if !read {
            out.add(self.unknown("the state does not give what its jobs run", TASKS, account));
        }
        out
    }

    /// The machines of the compute environments of the account and Region. One that only may be there leaves
    /// room for another.
    fn batch_hosts(&self, at: &Place<'a>, out: &mut Computes<'a>) -> BatchHosts<'a> {
        let mut hosts = BatchHosts::default();
        let mut unmanaged = false;
        for e in self.ids.of_type("aws_batch_compute_environment") {
            let place = Place::of(e);
            if !place.near(at) {
                continue;
            }
            for c in e.attrs.blocks("compute_resources") {
                // One on Fargate has none.
                if let Some(p) = c.text("instance_role") {
                    let of = self.profile(p, place.account.or(at.account));
                    out.notes
                        .extend(of.notes.into_iter().map(|n| (&e.address, n)));
                    extend(&mut hosts.roles, &of.found);
                    hosts.tied |= place.same(at);
                }
                if matches!(c.text("type"), Some("FARGATE" | "FARGATE_SPOT")) {
                    continue;
                }
                if !c.has("launch_template") && !c.is_null("launch_template") {
                    let lack = "the state does not say which launch template its hosts start from";
                    hosts.lacks.push(lack.to_string());
                }
                for t in c.blocks("launch_template") {
                    let said = |k: &str| t.text(k).filter(|v| !v.is_empty());
                    let (id, name) = (said("launch_template_id"), said("launch_template_name"));
                    let (found, lacks) = self.templates(id, name, said("version"), &place);
                    extend(&mut hosts.templates, &found);
                    hosts.lacks.extend(lacks);
                }
            }
            // The machines of an unmanaged environment are its owner's.
            unmanaged |= e.attrs.text("type") == Some("UNMANAGED");
        }
        hosts.tied &= !unmanaged;
        if !hosts.tied {
            extend(&mut hosts.roles, &self.of_profiles(at.account));
            let lack = "the state does not show every host its jobs run on";
            hosts.lacks.push(lack.to_string());
        }
        hosts
    }

    /// The launch templates that something at a place names, those of the version it asks for, and what of
    /// that the state does not show.
    fn templates(
        &self,
        id: Option<&str>,
        name: Option<&'a str>,
        version: Option<&str>,
        at: &Place<'a>,
    ) -> (Vec<&'a Resource>, Vec<String>) {
        let mut found: Vec<&'a Resource> = match (id, name) {
            (Some(id), _) => {
                let all = self.ids.of_type(TEMPLATE).iter().copied();
                all.filter(|t| t.id() == Some(id)).collect()
            }
            (None, Some(name)) => self.named(TEMPLATE, "name", name, at),
            (None, None) => Vec::new(),
        };
        let mut lacks = Vec::new();
        if found.is_empty() || (id.is_none() && !self.is_sure(&found, at)) {
            let called = id.or(name).unwrap_or("of its machines");
            lacks.push(format!(
                "the state does not show the launch template {called}"
            ));
        }
        found.retain(|t| {
            let held = template_held(t, version.unwrap_or("$Default"));
            held.map_err(|lack| lacks.push(lack)).is_ok()
        });
        (found, lacks)
    }
}

/// The machines the jobs of Batch run on.
#[derive(Default)]
struct BatchHosts<'a> {
    roles: Vec<&'a Resource>,
    /// The state shows the environments of the account.
    tied: bool,
    /// The launch templates that give them user data, and what of those the state does not show.
    templates: Vec<&'a Resource>,
    lacks: Vec<String>,
}

/// Whether the state holds the version `asked` of a launch template, or what it lacks. It holds the latest one.
fn template_held(t: &Resource, asked: &str) -> Result<(), String> {
    let latest = t.attrs.int("latest_version");
    let held = match asked {
        "$Latest" => true,
        "$Default" => latest.is_some() && t.attrs.int("default_version") == latest,
        n => latest.is_some_and(|l| l.to_string() == n),
    };
    held.then_some(()).ok_or_else(|| {
        format!(
            "it launches the version {asked} of {}, and the state holds the latest one only",
            t.address
        )
    })
}

/// Whether the trust of a role lets a service in, or the state does not give it.
fn lets_in(role: &Resource, service: &str) -> bool {
    let Some(Ok(statements)) = role.attrs.text("assume_role_policy").map(iam::statements) else {
        return true;
    };
    statements
        .iter()
        .filter(|st| st.effect == iam::Effect::Allow)
        .any(|st| match &st.principal {
            Principal::Any => true,
            // `ec2.amazonaws.com.cn` in the partition of China.
            Principal::Object { service: s, .. } => s
                .iter()
                .any(|s| s.strip_suffix(".cn").unwrap_or(s) == service),
            Principal::None => false,
        })
}

/// Whether the state surely lets a machine made of an instance, a launch template or a launch configuration take the
/// credentials of its role, which the metadata service hands out: "If you specify a value of `disabled`, you cannot
/// access your instance metadata" (EC2 API, InstanceMetadataOptionsRequest).
pub(super) fn gets_credentials(machine: &Resource) -> bool {
    let options = machine.attrs.blocks("metadata_options");
    !options
        .iter()
        .any(|o| o.text("http_endpoint") == Some("disabled"))
}

/// The services that give compute of this type its credentials.
pub(super) fn services_of(tf_type: &str) -> &'static [&'static str] {
    match tf_type {
        "aws_instance" | "aws_autoscaling_group" => &[EC2],
        "aws_lambda_function" => &["lambda.amazonaws.com"],
        "aws_codebuild_project" => &["codebuild.amazonaws.com"],
        "aws_cloudformation_stack" => &["cloudformation.amazonaws.com"],
        "aws_glue_job" => &["glue.amazonaws.com"],
        "aws_sfn_state_machine" => &["states.amazonaws.com"],
        t if t.starts_with("aws_ecs_") || t.starts_with("aws_batch_") => {
            &["ecs-tasks.amazonaws.com", EC2]
        }
        t if t.starts_with("aws_eks_") => &[
            EC2,
            "pods.eks.amazonaws.com",
            "eks-fargate-pods.amazonaws.com",
        ],
        _ => &[],
    }
}

/// Whether the trust policy of a role surely lets in the services that give compute of this type its credentials. A
/// condition may keep them out, and so may a Deny. An identity provider in it is that of the pods of a cluster.
pub(super) fn is_taken_by(role: &Resource, tf_type: &str) -> bool {
    let Some(Ok(all)) = role.attrs.text("assume_role_policy").map(iam::statements) else {
        return false;
    };
    let services = services_of(tf_type);
    let lets = |st: &iam::Statement| {
        let Principal::Object {
            service, federated, ..
        } = &st.principal
        else {
            return matches!(st.principal, Principal::Any) && st.condition.is_none();
        };
        let named = service
            .iter()
            .any(|s| services.contains(&s.strip_suffix(".cn").unwrap_or(s)));
        let read = st.condition.iter().flatten().next().is_none();
        (named && read && st.action.covers("sts:AssumeRole", false))
            || (!federated.is_empty() && tf_type.starts_with("aws_eks_"))
    };
    all.iter().all(|st| st.effect == iam::Effect::Allow) && all.iter().any(lets)
}

fn roles_in<'j>(json: &'j serde_json::Value, out: &mut BTreeSet<&'j str>) {
    match json {
        serde_json::Value::Object(o) => {
            for (key, value) in o {
                match value.as_str() {
                    Some(role)
                        if !role.is_empty()
                            && (key.eq_ignore_ascii_case("jobRoleArn")
                                || key.eq_ignore_ascii_case("taskRoleArn")) =>
                    {
                        out.insert(role);
                    }
                    _ => roles_in(value, out),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|i| roles_in(i, out)),
        _ => {}
    }
}

fn own_or(r: &Resource, template: String) -> String {
    own_arn(r).map_or(template, String::from)
}

/// The ARN of a service or of a task definition.
fn service_arn(t: &Tasks<'_>) -> String {
    let rest = if t.of.tf_type == DEFINITION {
        let family = t.of.attrs.text("family").unwrap_or("?*");
        format!("task-definition/{family}:?*")
    } else {
        let name = ["name", "service_name"];
        let name = name.iter().find_map(|k| t.of.attrs.text(k));
        format!(
            "service/{}/{}",
            t.cluster.unwrap_or("?*"),
            name.unwrap_or("?*")
        )
    };
    own_or(t.of, t.at.arn("ecs", &rest))
}

fn group_arn(g: &Group<'_>) -> String {
    let name = g.of.attrs.text("name").unwrap_or("?*");
    let rest = format!("autoScalingGroup:?*:autoScalingGroupName/{name}");
    own_or(g.of, g.at.arn("autoscaling", &rest))
}

/// The two rows of a launch template on `target`: a version of it, or a version that is made the default.
fn by_template(ways: &mut Ways, target: Target, l: &Launch<'_>) {
    const CREATE: &str = "ec2:CreateLaunchTemplateVersion";
    match l.version {
        Version::Latest => way(ways, CREATE, target, l.arn.clone()),
        Version::Default => way_with(
            ways,
            "ec2:ModifyLaunchTemplate",
            target,
            l.arn.clone(),
            vec![(CREATE, l.arn.clone())],
        ),
        Version::Fixed => {}
    }
}

/// The actions that act on the instances of a group, which the state does not hold.
const ON_INSTANCES: [&str; 9] = [
    "ssm:SendCommand",
    "ssm:StartSession",
    "ssm:CreateAssociation",
    "ssm:UpdateAssociation",
    "ssm:CreateAssociationBatch",
    "ec2-instance-connect:SendSSHPublicKey",
    "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
    "ec2:ModifyInstanceAttribute",
    "ec2:CreateReplaceRootVolumeTask",
];

/// The ways onto the machines of something at `at`.
fn on_machines(ways: &mut Ways, on: Target, at: &Place<'_>) {
    for action in ON_INSTANCES {
        way(ways, action, on, at.arn("ec2", "instance/?*"));
    }
    for (action, kinds) in [
        (
            "ssm:RegisterTaskWithMaintenanceWindow",
            &["maintenancewindow"][..],
        ),
        (
            "ssm:UpdateMaintenanceWindowTask",
            &["maintenancewindow", "windowtask"],
        ),
        ("ssm:ResumeSession", &["session"]),
    ] {
        for kind in kinds {
            way(ways, action, on, at.arn("ssm", &format!("{kind}/?*")));
        }
    }
}

/// The ways to read the user data of the machines of something at `at`, on them or in the launch template
/// they come from.
fn read_machines(ways: &mut Ways, on: Target, at: &Place<'_>, template: bool) {
    for action in ["ec2:DescribeInstanceAttribute", "ec2:GetLaunchTemplateData"] {
        way(ways, action, on, at.arn("ec2", "instance/?*"));
    }
    if template {
        let action = "ec2:DescribeLaunchTemplateVersions";
        way(ways, action, on, EVERY.to_string());
    }
}

/// The ARN of an execution of the state machine `arn`.
fn execution_arn(arn: &str) -> String {
    format!("{}:?*", arn.replacen(":stateMachine:", ":execution:", 1))
}

fn group_ways(g: &Group<'_>, mut ways: Ways) -> Ways {
    let on = Target::Group;
    on_machines(&mut ways, on, &g.at);
    // A state that says neither leaves both open.
    let configured = g.of.attrs.text("launch_configuration").is_some();
    read_machines(&mut ways, on, &g.at, !g.launches.is_empty() || !configured);
    if configured || g.launches.is_empty() {
        let action = "autoscaling:DescribeLaunchConfigurations";
        way(&mut ways, action, on, EVERY.to_string());
    }
    for l in &g.launches {
        by_template(&mut ways, on, l);
    }
    let least = g.of.attrs.int("min_size");
    capacity_ways(&mut ways, on, group_arn(g), least);
    ways
}

/// The ways to have no machine in the Auto Scaling group `own`, whose least size is `least`.
fn capacity_ways(ways: &mut Ways, on: Target, own: String, least: Option<i64>) {
    for action in [
        "autoscaling:UpdateAutoScalingGroup",
        "autoscaling:DeleteAutoScalingGroup",
        "autoscaling:PutScheduledUpdateGroupAction",
        "autoscaling:BatchPutScheduledUpdateGroupAction",
    ] {
        way(ways, action, on, own.clone());
    }
    // The capacity it sets stays within the limits of the group.
    if least.is_none_or(|n| n == 0) {
        way(ways, "autoscaling:SetDesiredCapacity", on, own);
    }
}

/// The ways a task of the caller's gets onto the hosts of a cluster (`None`: of any): run as it is, or as
/// what a service, a task set or a daemon runs. A task definition without a role passes none.
fn onto_hosts(ways: &mut Ways, at: &Place<'_>, cluster: Option<&str>) {
    let on = Target::EcsHost;
    let cluster = cluster.unwrap_or("?*");
    let definition = at.arn("ecs", "task-definition/?*:?*");
    for action in ["ecs:RunTask", "ecs:StartTask"] {
        way(ways, action, on, definition.clone());
    }
    let service = at.arn("ecs", &format!("service/{cluster}/?*"));
    let set = at.arn("ecs", &format!("task-set/{cluster}/?*/?*"));
    for (action, arn) in [
        ("ecs:UpdateService", &service),
        ("ecs:CreateService", &service),
        ("ecs:CreateTaskSet", &set),
    ] {
        let also = vec![("ecs:RegisterTaskDefinition", definition.clone())];
        way_with(ways, action, on, arn.clone(), also);
    }
    let daemon = at.arn("ecs", &format!("daemon/{cluster}/?*"));
    for action in ["ecs:CreateDaemon", "ecs:UpdateDaemon"] {
        let definition = at.arn("ecs", "daemon-task-definition/?*:?*");
        let also = vec![("ecs:RegisterDaemonTaskDefinition", definition)];
        way_with(ways, action, on, daemon.clone(), also);
    }
}

/// What is said of tasks on machines of the account.
fn host_notes(t: &Tasks<'_>, more: &[&Resource]) -> Vec<String> {
    let mut out = Vec::new();
    if t.hosts.untied {
        let machines = match &t.hosts.machines[..] {
            [] => String::new(),
            m => format!(", and that they may be on {}", addresses(m)),
        };
        out.push(format!(
            "the state does not tie its tasks to their hosts; it is read that they hold every role that \
             instances of the account may take{machines}; an override of its runsAs narrows it"
        ));
    }
    if !more.is_empty() {
        out.push(format!(
            "its tasks may run on hosts where a container may take the credentials of the host and of \
             the tasks beside it: it is read as running as {} too; a setting that keeps containers \
             from the metadata service is not read",
            addresses(more)
        ));
    }
    out
}

/// The component of one of [`KINDS`] (Decision 1): its type and its Region. What it runs as and its account
/// are written with the permission sets.
pub(super) fn component(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let Some(c) = p.compute.get(&r.address) else {
        return Ok(());
    };
    let (word, compromisable) = match c.target {
        Target::Group => ("vm", false),
        Target::Stack => ("stack", true),
        Target::GlueJob => ("job", true),
        Target::StateMachine => ("workflow", true),
        Target::Eks | Target::Nodegroup => ("kubernetes", true),
        _ => ("container", false),
    };
    let place = match Place::of(r).region {
        Some(region) => Field::In(vec![p.region_named(region)]),
        None => {
            p.note(format!(
                "{}: the state does not name its region, so it is in no region and no region loss \
                 reaches it",
                r.address
            ));
            Field::Scope("global")
        }
    };
    let mut fields = vec![Field::Type(word), place];
    fields.extend(c.position.attaches(r, p));
    if compromisable {
        fields.push(Field::Compromisable(true));
    }
    p.declare(r, Ty::Component, fields);
    Ok(())
}

/// Whether a type is one of [`KINDS`].
pub(super) fn is_kind(tf_type: &str) -> bool {
    KINDS.iter().any(|(t, _)| *t == tf_type)
}
