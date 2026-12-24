//! The compute of AWS that runs as a role and is neither an instance nor a function (docs/compute-roles.md,
//! Decisions 1 to 4, P51b): ECS services and task definitions, Auto Scaling groups, CodeBuild projects,
//! CloudFormation stacks, Glue jobs, Batch job definitions and Step Functions machines. What each runs as,
//! and by which ARNs an action reaches it, is found here once for the whole state; the rows themselves are
//! in [`iam_actions`](super::iam_actions).
//!
//! Every reference by a bare name is resolved within the account and the Region of the resource that makes
//! it, and a thing whose own the state does not give is each one it may be. What the state does not say is
//! read toward reachable, with a note.

use super::build::{BuildError, Ids, Pass};
use super::iam::{self, Match, Principal, Template};
use super::iam_actions::Target;
use super::iam_names::{account_in, account_of, joined, may_share_account, Names};
use super::messaging::Notes;
use super::skeleton::{Field, Ty};
use super::state::{Address, Resource, State};
use std::collections::{HashMap, HashSet};

/// The resource types that are components here, with what their rows are on.
const KINDS: [(&str, Target); 1] = [("aws_sfn_state_machine", Target::StateMachine)];

/// One way an action reaches a component: the ARN it is on, a [`Template`] where the state
/// does not give it, and the second action the same caller needs, with its ARN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Way {
    pub on: String,
    pub also: Option<(&'static str, String)>,
}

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
    /// The task definitions it names.
    pub definitions: Vec<&'a Resource>,
}

/// The compute of a state.
pub(super) struct Computes<'a> {
    pub list: Vec<Compute<'a>>,
    /// The task roles an instance that may be an ECS host holds, and the ways a task gets onto it.
    pub instances: HashMap<&'a Address, (Vec<&'a Resource>, Ways)>,
    /// The ways a role gets onto the instances of a group through its launch template.
    pub passed: HashMap<&'a Address, Ways>,
    /// The ids of the instances of the state, which are in no group.
    known_instances: HashSet<&'a str>,
    /// The launch templates and configurations a group uses, the task definitions a service names and the
    /// capacity providers whose hosts are components: they are read into those.
    folded: HashSet<&'a Address>,
    /// The roles some component runs as itself, with the service that runs it.
    run_by: HashSet<(&'a Address, &'static str)>,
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

/// The ARN a resource gives of itself: `arn`, or the `id` of a stack.
pub(super) fn own_arn(r: &Resource) -> Option<&str> {
    let by_id = || {
        let id = r.id().filter(|i| i.starts_with("arn:"));
        id.filter(|_| KINDS.iter().any(|(t, _)| *t == r.tf_type))
    };
    r.arn().or_else(by_id)
}

/// The roles something may run as, and what the state leaves open of them.
#[derive(Default)]
struct Roles<'a> {
    found: Vec<&'a Resource>,
    notes: Vec<String>,
}

struct Reader<'a> {
    ids: &'a Ids<'a>,
    names: Names<'a>,
}

impl<'a> Computes<'a> {
    pub(super) fn analyze(ids: &'a Ids<'a>) -> Self {
        let reader = Reader {
            ids,
            names: Names::new(ids),
        };
        let mut out = Computes {
            list: Vec::new(),
            instances: HashMap::new(),
            passed: HashMap::new(),
            known_instances: ids
                .of_type("aws_instance")
                .iter()
                .filter_map(|i| i.id())
                .collect(),
            folded: HashSet::new(),
            run_by: HashSet::new(),
            notes: Vec::new(),
        };
        if KINDS.iter().all(|(t, _)| ids.of_type(t).is_empty()) {
            return out;
        }
        reader.jobs(&mut out);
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
            out.notes.push((
                of,
                "its network, and the environment and the secrets it is given, are not read yet"
                    .to_string(),
            ));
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

    /// Whether an ARN pattern of a policy names an instance of the state by its id.
    pub(super) fn names_instance(&self, pattern: &str) -> bool {
        let id = pattern.rsplit_once(":instance/").map(|(_, id)| id);
        id.is_some_and(|id| self.known_instances.contains(id))
    }

    pub(super) fn note(&self, notes: &mut Notes) {
        for (of, text) in &self.notes {
            notes.add(of, text);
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
    let parts: Vec<&str> = on.split(':').collect();
    patterns.iter().any(|p| {
        let same = p.matches(':').count() == parts.len() - 1;
        if open && !(same && on.contains(":sandbox/")) {
            return some(p, on);
        }
        aligned(&p.split(':').collect::<Vec<_>>(), &parts)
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
    way_with(ways, action, target, on, None);
}

fn way_with(
    ways: &mut Ways,
    action: &'static str,
    target: Target,
    on: String,
    also: Option<(&'static str, String)>,
) {
    let w = Way { on, also };
    let list = ways.entry((action, target)).or_default();
    if !list.contains(&w) {
        list.push(w);
    }
}

impl<'a> Reader<'a> {
    // ---- names ---------------------------------------------------------------------------------------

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
        } else if let Some(note) = self.which(&found) {
            notes.push(note);
        }
        Roles { found, notes }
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
            notes: vec![format!("{what}; {read} {service}{narrow}")],
        }
    }

    // ---- builds, stacks and jobs -----------------------------------------------------------------------

    fn jobs(&self, out: &mut Computes<'a>) {
        for r in self.ids.of_type("aws_sfn_state_machine") {
            let at = Place::of(r);
            let name = r.attrs.text("name").unwrap_or("?*");
            let arn = own_or(r, at.arn("states", &format!("stateMachine:{name}")));
            let mut ways = Ways::new();
            for action in ["states:UpdateStateMachine", "states:DeleteStateMachine"] {
                way(&mut ways, action, Target::StateMachine, arn.clone());
            }
            self.simple(r, arn, ways, "role_arn", "states.amazonaws.com", out);
        }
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
            definitions: Vec::new(),
        };
        out.push(c, &own, service);
    }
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

fn own_or(r: &Resource, template: String) -> String {
    own_arn(r).map_or(template, String::from)
}

/// The component of one of [`KINDS`] (Decision 1): its type and its Region. What it runs as and its account
/// are written with the permission sets.
pub(super) fn component(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    let Some(c) = p.compute.get(&r.address) else {
        return Ok(());
    };
    let (word, compromisable) = match c.target {
        Target::StateMachine => ("workflow", true),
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
    if compromisable {
        fields.push(Field::Compromisable(true));
    }
    p.declare(r, Ty::Component, fields);
    Ok(())
}

/// Whether an address is of one of [`KINDS`].
pub fn is_compute(address: &str) -> bool {
    let address = Address::new(address);
    KINDS.iter().any(|(t, _)| *t == address.tf_type())
}

/// Whether the state holds a component whose `runsAs` the import writes and `drift` does not compare.
pub fn runs_unread(state: &State) -> bool {
    let mut all = state.resources.iter();
    all.any(|r| KINDS.iter().any(|(t, _)| *t == r.tf_type))
}
