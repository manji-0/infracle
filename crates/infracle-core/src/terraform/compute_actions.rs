//! A note on each action on compute that a permission set holds and no row of the import reads: what it
//! lets the set do, and to which kind (docs/compute-roles.md, Decision 4 and Implemented (P51a)). Nothing
//! here writes a declaration.

use super::build::Ids;
use super::compute::{listed, placed_roles};
use super::compute_aws::Computes;
use super::iam::{self, Effect, Match, Statement, Template};
use super::iam_actions::{self, Target};
use super::iam_aws;
use super::iam_gcp;
use super::iam_names::{account_in, account_of, may_share_account};
use super::messaging::Notes;
use super::skeleton::Deed;
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// A kind of compute, or of what it starts from, that an action of [`table`] is on.
struct Kind {
    key: &'static str,
    label: &'static str,
    types: &'static [&'static str],
    /// The services that run compute of the kind and that a role's trust names: such a role that no
    /// resource of the state names runs on something outside it.
    services: &'static [&'static str],
}

const fn kind(
    key: &'static str,
    label: &'static str,
    types: &'static [&'static str],
    services: &'static [&'static str],
) -> Kind {
    Kind {
        key,
        label,
        types,
        services,
    }
}

const KINDS: &[Kind] = &[
    kind("instance", "an EC2 instance", &["aws_instance"], &[]),
    kind(
        "asg",
        "an Auto Scaling group",
        &["aws_autoscaling_group"],
        &["ec2.amazonaws.com"],
    ),
    kind(
        "fleet",
        "an EC2 or Spot Fleet",
        &["aws_ec2_fleet", "aws_spot_fleet_request"],
        &[],
    ),
    kind(
        "function",
        "a Lambda function",
        &["aws_lambda_function"],
        &["lambda.amazonaws.com"],
    ),
    kind(
        "ecs",
        "an ECS service or task",
        &[
            "aws_ecs_service",
            "aws_ecs_task_definition",
            "aws_ecs_task_set",
            "aws_ecs_daemon",
            "aws_ecs_express_gateway_service",
        ],
        &["ecs-tasks.amazonaws.com"],
    ),
    // Only with EC2 or external capacity ([`Kind::has`]).
    kind(
        "ecs-host",
        "a host of ECS tasks",
        &[
            "aws_ecs_capacity_provider",
            "aws_ecs_service",
            "aws_ecs_task_definition",
        ],
        &[],
    ),
    kind(
        "codebuild",
        "a CodeBuild project",
        &["aws_codebuild_project"],
        &["codebuild.amazonaws.com"],
    ),
    kind(
        "stack",
        "a CloudFormation stack",
        &["aws_cloudformation_stack"],
        &["cloudformation.amazonaws.com"],
    ),
    kind(
        "glue",
        "a Glue job",
        &["aws_glue_job"],
        &["glue.amazonaws.com"],
    ),
    // The job's role trusts the service of ECS tasks.
    kind(
        "batch",
        "a Batch job",
        &["aws_batch_job_definition"],
        &["ecs-tasks.amazonaws.com"],
    ),
    kind(
        "states",
        "a Step Functions state machine",
        &["aws_sfn_state_machine"],
        &["states.amazonaws.com"],
    ),
    kind(
        "eks",
        "an EKS cluster",
        &["aws_eks_cluster"],
        &["eks.amazonaws.com", "pods.eks.amazonaws.com"],
    ),
    kind(
        "nodegroup",
        "an EKS node group",
        &["aws_eks_node_group"],
        &[],
    ),
    kind("parameter", "an SSM parameter", &["aws_ssm_parameter"], &[]),
    kind(
        "compute-instance",
        "a Compute Engine instance",
        &["google_compute_instance"],
        &[],
    ),
    kind(
        "mig",
        "a managed instance group",
        &[
            "google_compute_instance_group_manager",
            "google_compute_region_instance_group_manager",
        ],
        &[],
    ),
    kind(
        "gke",
        "a GKE cluster",
        &["google_container_cluster", "google_container_node_pool"],
        &[],
    ),
    kind(
        "run",
        "a Cloud Run service",
        &["google_cloud_run_v2_service", "google_cloud_run_service"],
        &[],
    ),
    kind(
        "run-job",
        "a Cloud Run job",
        &["google_cloud_run_v2_job"],
        &[],
    ),
    kind(
        "cloud-function",
        "a Cloud Run function",
        &[
            "google_cloudfunctions2_function",
            "google_cloudfunctions_function",
        ],
        &[],
    ),
    kind(
        "composer",
        "a Composer environment",
        &["google_composer_environment"],
        &[],
    ),
];

impl Kind {
    fn has(&self, r: &Resource) -> bool {
        self.types.contains(&r.tf_type.as_str())
            && !r.is_data()
            && (self.key != "ecs-host" || has_hosts(r))
    }
}

/// Whether an ECS resource may place a task on a machine of the account: "Defaults to `EC2`" for the
/// `launch_type` of a service (the AWS provider), and a task definition says what it is compatible with.
fn has_hosts(r: &Resource) -> bool {
    match r.tf_type.as_str() {
        "aws_ecs_service" => {
            let strategy = r.attrs.blocks("capacity_provider_strategy");
            if strategy.is_empty() {
                return r.attrs.text("launch_type") != Some("FARGATE");
            }
            strategy.iter().any(|s| {
                s.text("capacity_provider")
                    .is_none_or(|p| !matches!(p, "FARGATE" | "FARGATE_SPOT"))
            })
        }
        "aws_ecs_task_definition" => {
            let on = r.attrs.texts("requires_compatibilities");
            on.is_empty() || on.iter().any(|c| *c != "FARGATE")
        }
        _ => true,
    }
}

/// One line of the table: an action on a kind that no row of the import reads.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Act {
    /// Its place in the table, which is the order the notes keep.
    order: usize,
    pub action: &'static str,
    kind: &'static str,
    /// `write`, `delete`, `read`, `assume`, or `gap` where the memo gives no deed.
    deed: &'static str,
    what: &'static str,
    /// Another action without which it does nothing.
    needs: &'static str,
    /// The ARN it acts on, each part it does not say `?*`; `*` when the resource is not checked. Empty
    /// for Google Cloud.
    arn: String,
    /// The import reads it on the resources that are components, so it is noted of the others only, and
    /// of what runs outside the state.
    read: bool,
}

/// Generated by `prototype/permissions/compute/sources.py --table` from the rows and the gaps of
/// docs/compute-roles.md, Decision 4; that script fails when the two differ.
const TABLE: &str = include_str!("compute_actions.tsv");

/// The actions on compute that the import does not read. The rows on an EC2 instance are also ways into
/// the instances of a group, so they are taken from the action table and not written again.
fn table() -> &'static [Act] {
    static ACTS: OnceLock<Vec<Act>> = OnceLock::new();
    ACTS.get_or_init(|| {
        let mut out: Vec<Act> = Vec::new();
        for line in TABLE.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&'static str> = line.split('\t').collect();
            assert_eq!(f.len(), 6, "a line of compute_actions.tsv: {line}");
            out.push(Act {
                order: out.len(),
                action: f[0],
                kind: f[1],
                deed: f[2],
                what: f[3],
                needs: f[4],
                arn: f[5].to_string(),
                read: false,
            });
        }
        let rows = iam_actions::ROWS
            .iter()
            .filter(|r| r.target == Target::Instance && r.deed == Deed::Write);
        for r in rows {
            if out.iter().any(|a| a.action == r.action && a.kind == "asg") {
                continue;
            }
            let what = out
                .iter()
                .find(|a| a.kind == "asg" && a.action == "ssm:SendCommand")
                .expect("the table has it");
            let arn = match r.reading {
                iam_actions::Reading::Copies(types) => {
                    format!("arn:?*:ssm:?*:{{account}}:{}/?*", types[types.len() - 1])
                }
                _ => what.arn.clone(),
            };
            out.push(Act {
                order: out.len(),
                action: r.action,
                kind: "asg",
                deed: what.deed,
                what: what.what,
                needs: "",
                arn,
                read: false,
            });
        }
        out.retain(|a| !is_read(a));
        for a in &mut out {
            a.read = a.deed != "read" && (reading_of(a).is_some() || is_read_of_clusters(a));
        }
        out
    })
}

/// Whether a row of the import reads the action on every resource of the kind: such a line is in the
/// memo's table and has no note any more.
fn is_read(a: &Act) -> bool {
    if a.arn.is_empty() {
        return iam_gcp::reads(a.action, a.kind) && a.kind != "gke";
    }
    reading_of(a).is_some_and(|r| !matches!(r, iam_actions::Reading::Way(_)))
}

/// Whether a row reads the permission on the GKE clusters of the state. It keeps its note for one that the state
/// does not hold.
fn is_read_of_clusters(a: &Act) -> bool {
    a.kind == "gke" && a.arn.is_empty() && iam_gcp::reads(a.action, a.kind)
}

/// How a row of the import reads the action on the kind.
fn reading_of(a: &Act) -> Option<iam_actions::Reading> {
    let mut rows = iam_actions::ROWS.iter();
    rows.find(|r| r.action == a.action && iam_actions::compute_kind(r.target) == Some(a.kind))
        .map(|r| r.reading)
}

/// The permissions of Google Cloud the notes ask of a role.
pub(super) fn permissions() -> Vec<&'static str> {
    let mut out: Vec<&str> = table()
        .iter()
        .filter(|a| a.arn.is_empty())
        .map(|a| a.action)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// How a set holds an action.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Via {
    /// Its policy names the action, whatever else holds it too: it is always listed.
    Named,
    /// By a pattern over every service, or a role that holds most of them: what it holds is counted.
    Wide(String),
    /// By a pattern of its service, or a predefined role: `ecs:*`.
    Pattern(String),
}

/// What a set holds and the import does not read, as it is found: each action with the resources of its
/// kind that it reaches, and for none of them the role that says there may be one outside the state.
#[derive(Default)]
pub(super) struct Held<'a> {
    acts: BTreeMap<&'static Act, Reach<'a>>,
}

struct Reach<'a> {
    via: Via,
    on: BTreeSet<&'a Address>,
    outside: Option<String>,
}

impl<'a> Held<'a> {
    fn add(
        &mut self,
        act: &'static Act,
        via: Via,
        on: impl IntoIterator<Item = &'a Address>,
        outside: Option<String>,
    ) {
        let e = self.acts.entry(act).or_insert_with(|| Reach {
            via: via.clone(),
            on: BTreeSet::new(),
            outside: outside.clone(),
        });
        e.via = e.via.clone().min(via);
        e.on.extend(on);
    }

    /// One note for each service, and one for what the set holds over all services.
    pub(super) fn write(self, set: &str, ids: &Ids<'_>, notes: &mut Notes) {
        if self.acts.is_empty() {
            return;
        }
        let resources = ids.resources().iter().enumerate();
        let places: HashMap<&Address, usize> = resources.map(|(i, r)| (&r.address, i)).collect();
        let (wide, own): (Vec<_>, Vec<_>) = self
            .acts
            .into_iter()
            .partition(|(_, r)| matches!(r.via, Via::Wide(_)));
        if !wide.is_empty() {
            let by: BTreeSet<&str> = wide
                .iter()
                .filter_map(|(_, r)| match &r.via {
                    Via::Wide(by) => Some(by.as_str()),
                    _ => None,
                })
                .collect();
            let actions: BTreeSet<&str> = wide.iter().map(|(a, _)| a.action).collect();
            let kinds: Vec<String> = KINDS
                .iter()
                .filter_map(|k| {
                    let of: Vec<&Reach<'_>> = wide
                        .iter()
                        .filter(|(a, _)| a.kind == k.key)
                        .map(|(_, r)| r)
                        .collect();
                    (!of.is_empty()).then(|| on_text(k, &of, &places))
                })
                .collect();
            let by: Vec<String> = by.into_iter().map(String::from).collect();
            notes.add(
                set,
                format!(
                    "{} also {} {} that {} not read, on {}",
                    listed(&by),
                    if by.len() == 1 { "holds" } else { "hold" },
                    match actions.len() {
                        1 => "1 action".to_string(),
                        n => format!("{n} actions"),
                    },
                    if actions.len() == 1 { "is" } else { "are" },
                    listed(&kinds)
                ),
            );
        }
        let service = |a: &Act| a.action.split([':', '.']).next().unwrap_or_default();
        let mut services: Vec<&str> = own.iter().map(|(a, _)| service(a)).collect();
        services.sort_unstable();
        services.dedup();
        for s in services {
            let mut texts: Vec<String> = Vec::new();
            for k in KINDS {
                let of: Vec<&(&'static Act, Reach<'_>)> = own
                    .iter()
                    .filter(|(a, _)| a.kind == k.key && service(a) == s)
                    .collect();
                if of.is_empty() {
                    continue;
                }
                let reach: Vec<&Reach<'_>> = of.iter().map(|(_, r)| r).collect();
                let mut whats: Vec<&str> = Vec::new();
                for (a, _) in of.iter().copied() {
                    if !whats.contains(&a.what) {
                        whats.push(a.what);
                    }
                }
                let may: Vec<String> = whats
                    .iter()
                    .map(|w| {
                        let acts = of.iter().copied().filter(|(a, _)| a.what == *w);
                        format!("{} may {w}", actions_text(acts))
                    })
                    .collect();
                texts.push(format!(
                    "on {}, {}",
                    on_text(k, &reach, &places),
                    may.join("; ")
                ));
            }
            notes.add(
                set,
                format!("not read of its {s} actions: {}", texts.join("; ")),
            );
        }
    }
}

/// How many actions of a pattern are written before the rest is counted.
const SHOWN: usize = 3;

/// The actions a policy names, all of them, then those it holds by a pattern, the first ones and the
/// number of the rest.
fn actions_text<'x, 'a: 'x>(acts: impl Iterator<Item = &'x (&'static Act, Reach<'a>)>) -> String {
    let text = |a: &Act| match a.needs {
        "" => a.action.to_string(),
        needs => format!("{} (with {needs})", a.action),
    };
    let mut names: Vec<String> = Vec::new();
    let mut by_pattern: Vec<(String, &str)> = Vec::new();
    for (a, r) in acts {
        match &r.via {
            Via::Pattern(p) => by_pattern.push((text(a), p)),
            _ => names.push(text(a)),
        }
    }
    let shown = if by_pattern.len() > SHOWN + 1 {
        SHOWN
    } else {
        by_pattern.len()
    };
    names.extend(by_pattern[..shown].iter().map(|(t, _)| t.clone()));
    let rest = &by_pattern[shown..];
    if !rest.is_empty() {
        let by: BTreeSet<&str> = rest.iter().map(|(_, p)| *p).collect();
        let by: Vec<String> = by.into_iter().map(String::from).collect();
        names.push(format!("{} more by {}", rest.len(), by.join(", ")));
    }
    listed(&names)
}

/// A kind with the resources of it that the actions reach.
fn on_text(k: &Kind, of: &[&Reach<'_>], places: &HashMap<&Address, usize>) -> String {
    let mut on: Vec<&Address> = of.iter().flat_map(|r| r.on.iter().copied()).collect();
    on.sort_by_key(|a| places.get(a));
    on.dedup();
    let text = match on.len() {
        0 => {
            let why = of.iter().find_map(|r| r.outside.clone());
            why.unwrap_or_default()
        }
        n => {
            let mut names: Vec<String> = on.iter().take(SHOWN).map(|a| a.to_string()).collect();
            if n > SHOWN {
                names.push(format!("{} more", n - SHOWN));
            }
            listed(&names)
        }
    };
    format!("{} ({text})", k.label)
}

/// What the state shows of the kinds of AWS, once for all sets: the resources of each, and the roles that
/// trust a service of it and that nothing in the state names.
pub(super) struct Aws<'a> {
    kinds: Vec<(&'static Kind, Vec<&'a Resource>)>,
    compute: &'a Computes<'a>,
    /// `(role, its account, the service)`.
    outside: Vec<(&'a Address, Option<&'a str>, String)>,
}

impl<'a> Aws<'a> {
    /// `trusts`: each role with the services and the identity providers its trust names.
    pub(super) fn new(
        ids: &'a Ids<'a>,
        compute: &'a Computes<'a>,
        trusts: impl Iterator<Item = (&'a Resource, Vec<String>)>,
    ) -> Self {
        let placed = placed_roles(ids);
        Aws {
            compute,
            kinds: KINDS
                .iter()
                .map(|k| (k, ids.resources().iter().filter(|r| k.has(r)).collect()))
                .collect(),
            outside: trusts
                .filter(|(r, _)| !placed.contains(&r.address))
                .flat_map(|(r, services)| {
                    let account = account_in(r.arn());
                    services
                        .into_iter()
                        .map(move |s| (&r.address, account, s))
                        .collect::<Vec<_>>()
                })
                .collect(),
        }
    }

    /// What the statements of a set of `account` hold: its Allows, each with the AWS managed policy it
    /// is of, less its Denies that have no condition, and within its permissions boundary. A condition of
    /// an Allow is not read, nor is a guardrail of the organization, so a note may name an action that one
    /// of them takes away.
    pub(super) fn held(
        &self,
        account: Option<&str>,
        allows: &[(&Statement, Option<&str>)],
        denies: &[&Statement],
        boundary: Option<&[Statement]>,
    ) -> Held<'a> {
        let mut held = Held::default();
        for act in table().iter().filter(|a| !a.arn.is_empty()) {
            let holding: Vec<(&Statement, Via)> = allows
                .iter()
                .filter(|(st, _)| iam_aws::gives(st, act.action))
                .filter_map(|(st, managed)| {
                    let via = via(st, act.action)?;
                    let via = match (via, managed) {
                        (Via::Wide(_), Some(name)) => Via::Wide(name.to_string()),
                        (_, Some(name)) => Via::Pattern(name.to_string()),
                        (via, None) => via,
                    };
                    Some((*st, via))
                })
                .collect();
            if holding.is_empty() {
                continue;
            }
            let (_, resources) = self
                .kinds
                .iter()
                .find(|(k, _)| k.key == act.kind)
                .expect("a test asks for each kind of the table");
            let mut mine: Vec<&'a Resource> = resources
                .iter()
                .filter(|r| may_share_account(account, account_of(r)))
                .copied()
                .collect();
            let outside = mine.is_empty().then(|| self.outside_of(act, account));
            if outside == Some(None) {
                continue;
            }
            if act.read && outside.is_none() {
                mine.retain(|r| !self.compute.reads(r));
                if mine.is_empty() {
                    continue;
                }
            }
            for (st, via) in holding {
                let Some(mut on) = reached(act, account, &mine, st, denies) else {
                    continue;
                };
                if let Some(statements) = boundary {
                    let within: Vec<Option<Vec<&'a Address>>> = statements
                        .iter()
                        .filter(|b| b.effect == Effect::Allow)
                        .filter(|b| b.action.covers(act.action, false))
                        .map(|b| reached(act, account, &mine, b, &[]))
                        .collect();
                    if within.iter().all(Option::is_none) {
                        continue;
                    }
                    let some = !on.is_empty();
                    on.retain(|a| within.iter().flatten().any(|w| w.contains(a)));
                    if some && on.is_empty() {
                        continue;
                    }
                }
                held.add(act, via, on, outside.clone().flatten());
            }
        }
        held
    }

    /// Why there may be one of the kind outside the state, for a set of `account`.
    fn outside_of(&self, act: &Act, account: Option<&str>) -> Option<String> {
        let k = KINDS.iter().find(|k| k.key == act.kind)?;
        let (role, _, service) = self.outside.iter().find(|(_, of, s)| {
            may_share_account(account, *of)
                && (k.services.contains(&s.as_str())
                    || (k.key == "eks" && s.contains(":oidc-provider/oidc.eks.")))
        })?;
        let service = service.rsplit("oidc-provider/").next().unwrap_or(service);
        Some(format!(
            "none in the state, which names {role} nowhere, and its trust names {service}"
        ))
    }
}

/// How a statement's `Action` holds an action.
fn via(st: &Statement, action: &str) -> Option<Via> {
    let patterns = match &st.action {
        Match::Not(_) => {
            return st
                .action
                .covers(action, false)
                .then(|| Via::Wide("a NotAction".to_string()))
        }
        Match::Is(patterns) => patterns,
    };
    patterns
        .iter()
        .filter(|p| iam::glob(p, action, false))
        .map(|p| match p.split_once(':') {
            _ if !p.contains(['*', '?']) => Via::Named,
            Some((service, _)) if !service.contains(['*', '?']) => Via::Pattern(p.clone()),
            _ => Via::Wide(format!("the action {p}")),
        })
        .min()
}

/// The ARN of a resource, by its `arn` or its `id`.
fn own_arn(r: &Resource) -> Option<&str> {
    r.arn().or_else(|| r.id()).filter(|a| a.starts_with("arn:"))
}

/// The resources of the kind that a statement lets an action reach and that no unconditional Deny closes:
/// by its own ARN where the action is on it, else every one, where the statement covers some ARN of the
/// form. `None`: it reaches none.
fn reached<'a>(
    act: &Act,
    account: Option<&str>,
    of_kind: &[&'a Resource],
    st: &Statement,
    denies: &[&Statement],
) -> Option<Vec<&'a Address>> {
    let all = || of_kind.iter().map(|r| &r.address).collect();
    let denied = |on: &dyn Fn(&Match) -> bool| {
        denies
            .iter()
            .any(|d| d.action.covers(act.action, false) && d.resource.as_ref().is_none_or(on))
    };
    if act.arn == "*" {
        let service = act.action.split(':').next().unwrap_or_default();
        let on_service = |p: &String| match p.split(':').nth(2) {
            Some(s) => iam::glob(s, service, false),
            None => p.contains('*'),
        };
        let some = match &st.resource {
            Some(Match::Is(patterns)) => patterns.iter().any(on_service),
            _ => true,
        };
        return (some && !denied(&|m| m.covers("*", true))).then(all);
    }
    let arn = act.arn.replace("{account}", account.unwrap_or("?*"));
    // The ARN of a resource, without the revision where the action may leave it out.
    let own: Vec<(&'a Address, &str, &str)> = of_kind
        .iter()
        .filter_map(|r| {
            let a = own_arn(r)?;
            let bare = a.trim_end_matches(|c: char| c.is_ascii_digit());
            iam::glob(&arn, a, true).then_some((&r.address, a, bare.strip_suffix(':').unwrap_or(a)))
        })
        .collect();
    if !own.is_empty() {
        let nameless = of_kind
            .iter()
            .filter(|r| own_arn(r).is_none())
            .filter(|_| {
                let t = Template(&arn);
                st.resource.as_ref().is_none_or(|m| m.covers_some(&t, true))
                    && !denied(&|m| m.covers_every(&t, true))
            })
            .map(|r| &r.address);
        let on: Vec<&'a Address> = own
            .into_iter()
            .filter(|(_, a, bare)| {
                st.resource
                    .as_ref()
                    .is_none_or(|m| m.covers(a, true) || m.covers(bare, true))
                    && !denied(&|m| m.covers(a, true))
            })
            .map(|(address, _, _)| address)
            .chain(nameless)
            .collect();
        return (!on.is_empty()).then_some(on);
    }
    let t = Template(&arn);
    let some = st.resource.as_ref().is_none_or(|m| m.covers_some(&t, true));
    (some && !denied(&|m| m.covers_every(&t, true))).then(all)
}

/// Adds what a role of Google Cloud that holds `permissions` gives on the resources a grant covers
/// (`covers`: the grant is on the project of the resource, or on the resource). `pool`: the state names a
/// workload identity of a cluster it does not hold.
pub(super) fn add_google<'a>(
    held: &mut Held<'a>,
    ids: &'a Ids<'a>,
    permissions: &[&'static str],
    via: &Via,
    covers: &dyn Fn(&Resource) -> bool,
    pool: Option<&str>,
) {
    for act in table().iter().filter(|a| permissions.contains(&a.action)) {
        let k = KINDS
            .iter()
            .find(|k| k.key == act.kind)
            .expect("a test asks for each kind of the table");
        let of_kind: Vec<&'a Resource> = ids.resources().iter().filter(|r| k.has(r)).collect();
        let mut on: Vec<&'a Address> = of_kind
            .iter()
            .filter(|r| covers(r))
            .map(|r| &r.address)
            .collect();
        let outside = pool
            .filter(|_| k.key == "gke" && on.is_empty())
            .map(|m| format!("none in the state, which names the workload identity {m}"));
        if act.read {
            on.clear();
        }
        if !on.is_empty() || outside.is_some() {
            held.add(act, via.clone(), on, outside);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of a data file of the prototype: the memo's rows and gaps.
    fn lines(text: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
        text.lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| l.split('\t').collect())
    }

    #[test]
    fn every_row_of_the_memo_is_read_or_in_the_table() {
        let aws = lines(include_str!(
            "../../../../prototype/permissions/compute/data/rows.tsv"
        ));
        let gcp = lines(include_str!(
            "../../../../prototype/permissions/compute/data/gcp-rows.tsv"
        ));
        let mut wanted = 0;
        for f in aws.chain(gcp) {
            let (action, deed, kind) = (f[0], f[1], f[2]);
            wanted += 1;
            let noted = table()
                .iter()
                .any(|a| a.action == action && a.deed == deed && a.kind == kind);
            let read = iam_gcp::reads(action, kind)
                || iam_actions::ROWS.iter().any(|r| {
                    r.action == action
                        && r.deed.word() == deed
                        && iam_actions::compute_kind(r.target) == Some(kind)
                });
            // One read on the components only is noted of what is outside the state.
            let both = table()
                .iter()
                .any(|a| a.action == action && a.deed == deed && a.kind == kind && a.read);
            assert!(
                (noted != read && !both) || (noted && read && both),
                "{action} {deed} {kind}: noted {noted}, read {read}"
            );
        }
        assert_eq!(wanted, 68 + 89);
        assert_eq!(table().iter().filter(|a| a.deed == "gap").count(), 94);
        for a in table() {
            assert!(KINDS.iter().any(|k| k.key == a.kind), "{a:?}");
            assert_eq!(a.arn.is_empty(), !a.action.contains(':'), "{a:?}");
        }
    }

    /// The ways into an instance are ways into the instances of a group.
    #[test]
    fn every_write_of_an_instance_is_one_of_a_group() {
        for r in iam_actions::ROWS
            .iter()
            .filter(|r| r.target == Target::Instance && r.deed == Deed::Write)
        {
            assert!(
                table().iter().any(|a| a.kind == "asg"
                    && a.action == r.action
                    && a.deed == "write"
                    && a.read),
                "{}",
                r.action
            );
        }
    }

    #[test]
    fn a_pattern_over_services_is_wide_and_one_of_a_service_is_not() {
        let st = |action: &str| {
            iam::statements(&format!(
                r#"{{"Statement": [{{"Effect": "Allow", "Resource": "*", {action}}}]}}"#
            ))
            .unwrap()
            .remove(0)
        };
        let of = |action: &str| via(&st(action), "ecs:RunTask");
        assert_eq!(of(r#""Action": "ecs:runtask""#), Some(Via::Named));
        assert_eq!(
            of(r#""Action": ["ecs:Run*", "ecs:RunTask"]"#),
            Some(Via::Named)
        );
        assert_eq!(
            of(r#""Action": "ecs:*""#),
            Some(Via::Pattern("ecs:*".into()))
        );
        assert_eq!(of(r#""Action": ["*", "ecs:RunTask"]"#), Some(Via::Named));
        assert_eq!(
            of(r#""Action": ["*", "ecs:*"]"#),
            Some(Via::Wide("the action *".into()))
        );
        assert!(matches!(of(r#""NotAction": "iam:*""#), Some(Via::Wide(_))));
        assert_eq!(of(r#""NotAction": "ecs:*""#), None);
    }
}
