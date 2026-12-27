//! GKE (docs/compute-roles.md, Decisions 3, 5 and 13, P51d): a cluster and each node pool of its own resource
//! are components, which run as the accounts of the nodes and as the identities of the workload pool. Who
//! administers a cluster is in the rows of [`iam_gcp`](super::super::iam_gcp): a permission `container.*` acts
//! through IAM, whatever the RBAC of the cluster says.

use super::super::state::Attrs;
use super::*;

pub(in super::super) const CLUSTER: &str = "google_container_cluster";
pub(in super::super) const NODES: &str = "google_container_node_pool";

/// The end of the name of a workload identity pool, after its project: "Creates a fixed workload identity pool
/// for the cluster's Google Cloud project with the following format: PROJECT_ID.svc.id.goog".
const POOL: &str = ".svc.id.goog";

struct Cluster<'a> {
    of: &'a Resource,
    runs: Vec<Runs<'a>>,
    /// Those that an attribute of its own gives.
    proved: Vec<Runs<'a>>,
    scoped: bool,
    /// "Autopilot blocks SSH access to nodes. GKE handles all operational aspects of the nodes": nobody gets
    /// onto one, where the others are machines of the project.
    autopilot: bool,
}

fn add<'a>(runs: &mut Vec<Runs<'a>>, one: Runs<'a>) {
    if !runs.contains(&one) {
        runs.push(one);
    }
}

/// What the nodes of a configuration run as: "If not specified, the "default" service account is used."
/// `of`: whose project they are in.
pub(super) fn node<'a>(config: &'a Attrs, of: &'a Resource) -> Runs<'a> {
    match config.text("service_account") {
        None if !config.is_null("service_account") && !config.has("service_account") => {
            Runs::Unknown { of, nobody: false }
        }
        given => named(given, of),
    }
}

/// The workload identity pool of a member of a policy, as each of the two forms gives it:
/// `serviceAccount:P.svc.id.goog[NAMESPACE/NAME]`, and `principal://` or `principalSet://` with the pool in
/// its path.
pub(in super::super) fn pool_of(member: &str) -> Option<&str> {
    if member.starts_with("principal://") || member.starts_with("principalSet://") {
        let (_, rest) = member.split_once("/workloadIdentityPools/")?;
        let pool = rest.split('/').next()?;
        return pool.ends_with(POOL).then_some(pool);
    }
    let who = member.strip_prefix("serviceAccount:")?;
    let at = who.find(&format!("{POOL}["))?;
    Some(&who[..at + POOL.len()])
}

/// The project of a workload identity pool.
pub(in super::super) fn project_of_pool(pool: &str) -> &str {
    pool.strip_suffix(POOL).unwrap_or(pool)
}

/// Whether the node pool `n` is of the cluster `c`. It names it by its full name, by its short name within its
/// own project and location, or by the `id` of the resource.
fn is_of<'a>(ids: &Ids<'a>, n: &'a Resource, c: &'a Resource) -> Same {
    let Some(text) = n.attrs.text("cluster").filter(|t| !t.is_empty()) else {
        return Same::Maybe;
    };
    // An `id` that is no more than the name says nothing of the project.
    let is_id = c.id() == Some(text) && c.attrs.text("name") != Some(text);
    if is_id || c.attrs.text("self_link") == Some(text) {
        return Same::Yes;
    }
    gcp_names::same(ids, &gcp_names::names_of(n), &gcp_names::names_of(c))
}

impl<'a> Computes<'a> {
    pub(super) fn gke(&mut self, nets: &Nets<'a, '_>) {
        let ids = nets.ids;
        let of_type = |t: &str| {
            let all = ids.of_types(&[t]).into_iter();
            all.filter(|r| !r.is_data()).collect::<Vec<&'a Resource>>()
        };
        let pools = of_type(NODES);
        let clusters: Vec<Cluster<'a>> = of_type(CLUSTER)
            .into_iter()
            .map(|c| self.cluster(ids, c, &pools))
            .collect();
        let workloads = given::in_clusters(ids);
        for c in &clusters {
            let mut sources = Sources::of(vec![c.of]);
            sources.from.extend(workloads.iter().copied());
            for n in pools.iter().filter(|n| is_of(ids, n, c.of) != Same::No) {
                sources.add_beside(&n.address);
            }
            self.given.insert(&c.of.address, sources);
        }
        for n in &pools {
            self.node_pool(nets, n, &clusters);
        }
        for c in clusters {
            self.settle(ids, c.of);
            let mut place = nets.cluster_place(c.of);
            for n in pools.iter().filter(|n| is_of(ids, n, c.of) != Same::No) {
                place.add(nets.pool_place(n, Some(c.of)).assumed());
            }
            self.placed(c.of, &place);
            self.nodes_behind(ids, c.of);
            self.list.push(Compute {
                of: c.of,
                runs: c.runs,
                proved: c.proved,
                scoped: c.scoped,
                machines: !c.autopilot,
                position: Position::new(place),
            });
        }
    }

    fn cluster(
        &mut self,
        ids: &'a Ids<'a>,
        r: &'a Resource,
        pools: &[&'a Resource],
    ) -> Cluster<'a> {
        let mut c = Cluster {
            of: r,
            runs: Vec::new(),
            proved: Vec::new(),
            scoped: false,
            autopilot: r.attrs.flag("enable_autopilot") == Some(true),
        };
        let unknown = Runs::Unknown {
            of: r,
            nobody: false,
        };
        let own: Vec<(&'a Resource, Same)> = pools
            .iter()
            .map(|n| (*n, is_of(ids, n, r)))
            .filter(|(_, same)| *same != Same::No)
            .collect();
        for (n, _) in &own {
            for one in pool_nodes(n) {
                add(&mut c.runs, one);
            }
        }
        // Each account that an attribute of the cluster itself gives is proved.
        let mut own_attribute = |runs: Runs<'a>, whole: bool| {
            add(&mut c.runs, runs);
            c.scoped |= !whole;
            if !matches!(runs, Runs::Unknown { .. }) {
                add(&mut c.proved, runs);
            }
        };
        for n in r.attrs.blocks("node_pool") {
            let configs = n.blocks("node_config");
            if configs.is_empty() {
                own_attribute(unknown, false);
            }
            for config in configs {
                own_attribute(node(config, r), is_unscoped(config));
            }
        }
        // "For responses, this field will be populated with the node configuration of the first node pool". The
        // one that the resource made and deleted has no nodes.
        let deleted = r.attrs.flag("remove_default_node_pool") == Some(true);
        let others = !own.is_empty() || !r.attrs.blocks("node_pool").is_empty();
        if !(deleted && others) {
            for config in r.attrs.blocks("node_config") {
                own_attribute(node(config, r), is_unscoped(config));
            }
        }
        for auto in r.attrs.blocks("cluster_autoscaling") {
            if auto.flag("enabled") == Some(false) && !c.autopilot {
                continue;
            }
            let defaults = auto.blocks("auto_provisioning_defaults");
            if defaults.is_empty() {
                own_attribute(Runs::Default(r), false);
            }
            for config in defaults {
                own_attribute(node(config, r), is_unscoped(config));
            }
        }
        if !r.attrs.has("cluster_autoscaling") {
            add(&mut c.runs, unknown);
            self.say(
                r,
                "the state does not say whether, or as which account, it makes node pools by itself; it is read as running as each \
                 service account of its project too; an override of its runsAs narrows it",
            );
        }
        if c.autopilot && c.runs.is_empty() {
            add(&mut c.runs, Runs::Default(r));
        }
        // The provider writes the list of every node pool, with those of a resource of their own.
        if !r.attrs.has("node_pool") || c.runs.is_empty() {
            add(&mut c.runs, unknown);
            self.say(
                r,
                "the state does not list its node pools; it is read as running as each service account of its \
                 project too; an override of its runsAs narrows it",
            );
        }
        for one in self.workload_pools(r, c.autopilot) {
            add(&mut c.runs, one);
            if matches!(one, Runs::Pool(Some(_))) {
                add(&mut c.proved, one);
            }
        }
        self.about_cluster(r);
        c
    }

    /// The pool of the cluster's own attribute, which may be of another project. None where the state says
    /// that there is none, and each of the state where it says nothing.
    fn workload_pools(&mut self, r: &'a Resource, autopilot: bool) -> Vec<Runs<'a>> {
        const CONFIG: &str = "workload_identity_config";
        let configs = r.attrs.blocks(CONFIG);
        let named = configs.iter().filter_map(|w| w.text("workload_pool"));
        let named: Vec<Runs<'a>> = named.map(|p| Runs::Pool(Some(p))).collect();
        if !named.is_empty() {
            return named;
        }
        // "Autopilot clusters enable Workload Identity Federation for GKE".
        if r.attrs.has(CONFIG) && configs.is_empty() && !autopilot {
            return Vec::new();
        }
        self.say(
            r,
            "the state does not give its workload identity pool; it is read as in each one that the state \
             names",
        );
        vec![Runs::Pool(None)]
    }

    fn about_cluster(&mut self, r: &'a Resource) {
        self.say(
            r,
            "what its RBAC gives whom, by name, by group or to everybody, and what runs in it, are not in \
             the state; a set that can only connect to it (container.clusters.connect) gets nothing; a node \
             pool that the state does not hold beside those it shows is not read",
        );
        self.say(
            r,
            "a pod of the caller's may be any service account of it, and a container may take the \
             credentials of its node: whoever writes it is read as holding each; a ComputeClass in it may \
             put another account on new nodes, which is not read",
        );
        if r.attrs.flag("enable_legacy_abac") == Some(true) {
            self.say(
                r,
                "its legacy authorization is on, which gives rights beside RBAC and IAM; whom it lets in \
                 is not read",
            );
        }
        if r.attrs.is_set("user_managed_keys_config") {
            self.say(
                r,
                "it signs the tokens of its service accounts with keys of the user's; whoever may use \
                 those is not read as acting as them",
            );
        }
    }

    /// A node pool runs as its cluster does (Decision 5).
    /// GKE makes the instance groups of the nodes; the provider gives their links.
    fn nodes_behind(&mut self, ids: &'a Ids<'a>, r: &'a Resource) {
        let mut own: Vec<&'a str> = Vec::new();
        let mut from = vec![&r.attrs];
        from.extend(r.attrs.blocks("node_pool"));
        for a in from {
            own.extend(a.texts("instance_group_urls"));
            own.extend(a.texts("managed_instance_group_urls"));
        }
        self.behind_balancers(ids, r, &own);
    }

    fn node_pool(&mut self, nets: &Nets<'a, '_>, n: &'a Resource, clusters: &[Cluster<'a>]) {
        let ids = nets.ids;
        let mut runs = pool_nodes(n);
        // The workload identities of its cluster are those of whichever pods run on it.
        let mut proved = runs.clone();
        proved.retain(|r| !matches!(r, Runs::Unknown { .. }));
        let mut configs = n.attrs.blocks("node_config").into_iter();
        let scoped = !configs.all(is_unscoped);
        let found = clusters.iter().map(|c| (c, is_of(ids, n, c.of)));
        let found: Vec<(&Cluster<'a>, Same)> = found.filter(|(_, s)| *s != Same::No).collect();
        let sure = found.iter().find(|(_, s)| *s == Same::Yes).map(|(c, _)| *c);
        let of: Vec<&Cluster<'a>> = match sure {
            Some(c) => vec![c],
            None => found.iter().map(|(c, _)| *c).collect(),
        };
        for one in of.iter().flat_map(|c| &c.runs) {
            add(&mut runs, *one);
        }
        let mut sources = Sources::of(vec![n]);
        for c in &of {
            sources.add_beside(&c.of.address);
        }
        if sure.is_none() {
            sources.from.extend(given::in_clusters(ids));
        }
        self.given.insert(&n.address, sources);
        if sure.is_none() {
            add(
                &mut runs,
                Runs::Unknown {
                    of: n,
                    nobody: false,
                },
            );
            add(&mut runs, Runs::Pool(None));
            let maybe: Vec<String> = of.iter().map(|c| c.of.address.to_string()).collect();
            let which = match maybe.is_empty() {
                true => "is not in the state".to_string(),
                false => format!(
                    "may be {}, which the state does not settle",
                    joined(&maybe, "or")
                ),
            };
            self.say(
                n,
                format!(
                    "its cluster {which}; it is read as running as each service account of its project \
                     and as each workload identity that the state names; an override of its runsAs \
                     narrows it"
                ),
            );
        }
        self.settle(ids, n);
        let place = nets.pool_place(n, sure.map(|c| c.of));
        self.placed(n, &place);
        self.nodes_behind(ids, n);
        self.list.push(Compute {
            of: n,
            runs,
            proved,
            scoped,
            machines: !sure.is_some_and(|c| c.autopilot),
            position: Position::new(place),
        });
    }
}

/// What the nodes of a node pool run as.
fn pool_nodes(n: &Resource) -> Vec<Runs<'_>> {
    let mut out = Vec::new();
    for config in n.attrs.blocks("node_config") {
        add(&mut out, node(config, n));
    }
    if out.is_empty() {
        // The provider writes the block that the API gives, also when the configuration has none.
        out.push(Runs::Unknown {
            of: n,
            nobody: false,
        });
    }
    out
}
