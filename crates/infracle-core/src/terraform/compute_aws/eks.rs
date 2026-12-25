//! EKS (docs/compute-roles.md, Decisions 3, 5 and 13, P51d): a cluster and each of its node groups are
//! components, which run as the roles of the nodes, the roles of the pods, and the identities of the
//! cluster's issuer. Who administers a cluster is in its access entries and in the map `aws-auth`, beside
//! the rows of [`iam_actions`](super::super::iam_actions).
//!
//! Whatever belongs to a cluster names it by a bare name. It is read on the cluster of that name in the
//! account and the Region of its own ARN, and where the state does not give these, on each it may be.

use super::aws_auth::{self, Mapping};
use super::*;
use crate::terraform::state::Attr;

pub(super) const CLUSTER: &str = "aws_eks_cluster";
const NODES: &str = "aws_eks_node_group";
const PODS: &str = "pods.eks.amazonaws.com";
const CAPABILITIES: &str = "capabilities.eks.amazonaws.com";

/// The access policy that lets its holder look and not write (Decision 5). Each other either writes or is
/// not known to the import.
const VIEW: &str = "AmazonEKSViewPolicy";
/// The access policies that write.
const WRITING: [&str; 3] = [
    "AmazonEKSClusterAdminPolicy",
    "AmazonEKSAdminPolicy",
    "AmazonEKSEditPolicy",
];

/// Caller the state of a cluster lets in, past IAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) enum Caller<'a> {
    Set(&'a Address),
    /// A principal that is not in the state, by its ARN.
    Other(String),
}

/// A set that an access entry, `aws-auth` or a node of its own lets write a component. No policy of IAM is
/// asked: the cluster knows its caller by `sts:GetCallerIdentity`, and "if an administrator attaches a
/// policy to your identity that explicitly denies access to the sts:GetCallerIdentity action, you can still
/// perform this operation".
pub(in super::super) struct Admitted<'a> {
    pub who: Caller<'a>,
    /// The resource that says so, for a note.
    pub by: &'a Address,
    pub to: &'a Address,
}

struct Cluster<'a> {
    /// `None`: a node group names it, and the state does not show that it holds it.
    of: Option<&'a Resource>,
    /// What a note on it is on.
    say: &'a Address,
    at: Place<'a>,
    name: Option<&'a str>,
    /// The issuers of its tokens, as [`issuer_key`] writes them. `None`: the state does not say.
    issuers: Option<Vec<String>>,
    mode: Option<&'a str>,
    own: Roles<'a>,
    /// The state shows what its pods run on.
    shown: bool,
    /// Some of its machines are, or may be, no component.
    bare: bool,
    admitted: Vec<(Caller<'a>, &'a Address)>,
    given: Sources<'a>,
    /// Where its endpoint, its nodes and its pods are.
    place: At<'a>,
}

/// The clusters a thing may be of, by their place in the list, and whether the state shows which.
struct Of {
    clusters: Vec<usize>,
    sure: bool,
}

/// Where a thing of EKS is: by the ARN it gives of itself. Its `id` may hold the ARN of a principal, which
/// says nothing of the cluster.
fn place<'a>(r: &'a Resource) -> Place<'a> {
    let own = ["arn", "access_entry_arn", "association_arn"];
    let own = own.iter().find_map(|k| r.attrs.text(k));
    let at = own.map_or(Place::NOWHERE, Place::in_arn);
    Place {
        region: r.attrs.text("region").or(at.region),
        ..at
    }
}

/// An issuer, or the provider made of it, without its scheme. Every issuer of EKS has its Region and its
/// own path: two clusters of a Region differ in the path alone. `oidc-eks.<region>.api.aws` is "an alternate
/// host for the same discovery document and keys".
pub(super) fn issuer_key(url: &str) -> String {
    let bare = url.rsplit("oidc-provider/").next().unwrap_or(url);
    let bare = bare.strip_prefix("https://").unwrap_or(bare);
    let bare = bare.trim_end_matches('/').to_lowercase();
    match region_of_issuer(&bare) {
        Some(region) => {
            let path = bare.split_once('/').map_or("", |(_, p)| p);
            format!("eks:{region}/{path}")
        }
        None => bare,
    }
}

/// The Region of an issuer of EKS.
fn region_of_issuer(bare: &str) -> Option<&str> {
    let host = bare.split('/').next()?;
    let rest = ["oidc.eks.", "oidc-eks."];
    let rest = rest.iter().find_map(|p| host.strip_prefix(p))?;
    rest.split('.').next().filter(|r| !r.is_empty())
}

/// The keys under `data` of a config map, or `None` where the state does not give them, and whether the
/// resource states the whole of them.
struct Map<'a> {
    of: &'a Resource,
    data: Option<&'a Attrs>,
    whole: bool,
}

impl<'a> Cluster<'a> {
    /// The id of its VPC.
    fn vpc(&self) -> Option<&'a str> {
        let config = self.of?.attrs.blocks("vpc_config");
        config.first().and_then(|c| c.text("vpc_id"))
    }

    fn arn(&self) -> String {
        let named = self
            .at
            .arn("eks", &format!("cluster/{}", self.name.unwrap_or("?*")));
        self.of.map_or(named.clone(), |of| own_or(of, named))
    }

    fn called(&self) -> String {
        match self.of {
            Some(of) => of.address.to_string(),
            None => "one that the state does not hold".to_string(),
        }
    }
}

impl<'a> Reader<'a> {
    pub(super) fn eks(&self, groups: &[Group<'a>], out: &mut Computes<'a>) {
        let all = self.ids.of_type(CLUSTER).iter().copied();
        let mut clusters: Vec<Cluster<'a>> = all.map(|r| self.cluster(r, out)).collect();
        self.not_held(&mut clusters, out);
        self.node_groups(&mut clusters, out);
        self.machines(&mut clusters, groups, out);
        self.pods(&mut clusters, out);
        self.entries(&mut clusters, out);
        self.config_maps(&mut clusters, out);
        for c in &mut clusters {
            if !c.shown {
                c.bare = true;
                let what = "the state does not show what its pods run on";
                self.any_nodes(c, what, out);
            }
        }
        let providers = self.providers();
        let known: Vec<String> = clusters
            .iter()
            .flat_map(|c| c.issuers.iter().flatten().cloned())
            .collect();
        let mut issuers: Vec<Vec<String>> = Vec::new();
        for c in &clusters {
            let own = self.issuers(c, &providers, &known, out);
            self.nodes_of(c, &own, out);
            if let Some(of) = c.of {
                self.push_cluster(c, of, own.clone(), out);
            }
            issuers.push(own);
        }
        self.push_node_groups(&clusters, &issuers, out);
        out.issuers.extend(known);
    }

    // ---- the clusters ----------------------------------------------------------------------------------

    fn cluster(&self, r: &'a Resource, out: &mut Computes<'a>) -> Cluster<'a> {
        let at = place(r);
        let by_arn = r.arn().and_then(|a| a.split_once(":cluster/")).map(|x| x.1);
        let name = r.attrs.text("name").or_else(|| r.id()).or(by_arn);
        let identity = r.attrs.blocks("identity").into_iter();
        let issuers: Vec<String> = identity
            .flat_map(|i| i.blocks("oidc"))
            .filter_map(|o| o.text("issuer"))
            .map(issuer_key)
            .collect();
        let access = r.attrs.blocks("access_config");
        let mode = access.iter().find_map(|a| a.text("authentication_mode"));
        let bootstrap = "bootstrap_cluster_creator_admin_permissions";
        let mut c = Cluster {
            of: Some(r),
            say: &r.address,
            at,
            name,
            issuers: (!issuers.is_empty()).then_some(issuers),
            mode,
            own: Roles::default(),
            shown: false,
            bare: false,
            admitted: Vec::new(),
            given: Sources::of(given::in_clusters(self.ids)),
            place: self.cluster_place(r, &at),
        };
        if access.iter().find_map(|a| a.flag(bootstrap)) != Some(false) {
            out.notes.push((
                &r.address,
                "whoever created it administers it, and the state does not say who that is: give the set \
                 that created it `write` of this component"
                    .to_string(),
            ));
        }
        out.notes.push((
            &r.address,
            "what the bindings in it give whom, by name or by group, and what runs in it, are not in the \
             state; a set that can only connect to it gets nothing; nodes that the state does not hold \
             beside those it shows are not read"
                .to_string(),
        ));
        if !r.attrs.has("compute_config") {
            let what =
                "the state does not say whether Auto Mode makes nodes of it, nor as which role";
            self.any_nodes(&mut c, what, out);
        }
        for auto in r.attrs.blocks("compute_config") {
            if auto.flag("enabled") == Some(false) {
                continue;
            }
            match auto.text("node_role_arn") {
                Some(role) => {
                    self.node_role(&mut c, Some(role), &r.address, true, out);
                    c.shown = true;
                }
                // A node class in the cluster may name it instead.
                None => {
                    let what = "the state does not say as which role Auto Mode makes nodes of it";
                    self.any_nodes(&mut c, what, out);
                }
            }
            let what = "Auto Mode makes nodes of it, whose subnets and groups a node class in the cluster names";
            c.place.add(self.unknown_place(c.vpc(), &at, what));
        }
        c
    }

    /// The clusters that a node group names and the state may not hold: a pod of one may have any role that a
    /// pod there may have.
    fn not_held(&self, clusters: &mut Vec<Cluster<'a>>, out: &mut Computes<'a>) {
        for n in self.ids.of_type(NODES).iter().copied() {
            let (at, name) = (place(n), n.attrs.text("cluster_name"));
            let held = |c: &Cluster<'_>| c.of.is_none() && c.name == name && c.at == at;
            if self.clusters_of(clusters, name, &at).sure || clusters.iter().any(held) {
                continue;
            }
            let mut own = self.unknown(
                &format!(
                    "the state does not show its cluster{}",
                    name.map(|n| format!(" {n}")).unwrap_or_default()
                ),
                PODS,
                at.account,
            );
            own.extend(&self.trusting(CAPABILITIES, at.account));
            for r in &own.found {
                out.run_by.insert((&r.address, PODS));
            }
            clusters.push(Cluster {
                of: None,
                say: &n.address,
                at,
                name,
                issuers: None,
                mode: None,
                own,
                shown: false,
                bare: false,
                admitted: Vec::new(),
                given: Sources::of(given::in_clusters(self.ids)),
                place: At::default(),
            });
        }
    }

    /// The clusters a thing at `at` may name by `name`: the one the state shows there, else each that may
    /// be there. A name is one cluster's in an account and a Region.
    fn clusters_of(&self, clusters: &[Cluster<'a>], name: Option<&str>, at: &Place<'_>) -> Of {
        let near = |c: &Cluster<'_>| {
            c.at.near(at) && (name.is_none() || c.name.is_none() || c.name == name)
        };
        let all: Vec<usize> = (0..clusters.len())
            .filter(|i| near(&clusters[*i]))
            .collect();
        let shown = |i: &usize| {
            let c = &clusters[*i];
            c.of.is_some() && name.is_some() && c.name == name && c.at.same(at)
        };
        match all.iter().copied().find(shown) {
            Some(one) => Of {
                clusters: vec![one],
                sure: true,
            },
            None => Of {
                clusters: all,
                sure: false,
            },
        }
    }

    /// The clusters a resource names by its `cluster_name`. It is read into them, and says so where the
    /// state leaves open which.
    fn clusters_named(
        &self,
        clusters: &[Cluster<'a>],
        r: &'a Resource,
        out: &mut Computes<'a>,
    ) -> Of {
        let of = self.clusters_of(clusters, r.attrs.text("cluster_name"), &place(r));
        if !of.clusters.is_empty() && r.tf_type != NODES {
            out.folded.insert(&r.address);
        }
        if of.clusters.len() > 1 {
            let each: Vec<String> = of.clusters.iter().map(|i| clusters[*i].called()).collect();
            out.notes.push((
                &r.address,
                format!(
                    "the state does not show whether its cluster is {}; it is read on each",
                    joined(&each, "or")
                ),
            ));
        }
        of
    }

    // ---- nodes -------------------------------------------------------------------------------------------

    /// A role that nodes run as. A cluster lets its nodes in as `system:nodes`, a group that the import
    /// reads as it reads any other (Decision 5): its holder writes the cluster. `of_it`: the cluster names the
    /// role itself. That a pod gets the role of a node which something else names is read toward reachable.
    fn node_role(
        &self,
        c: &mut Cluster<'a>,
        role: Option<&str>,
        by: &'a Address,
        of_it: bool,
        out: &mut Computes<'a>,
    ) {
        let roles = match role {
            Some(role) => self.role_of(role),
            None => self.unknown(
                &format!("the state does not give the role of the nodes of {by}"),
                EC2,
                c.at.account,
            ),
        };
        if let (Some(role), true) = (role, roles.found.is_empty()) {
            c.admitted.push((Caller::Other(role.to_string()), by));
        }
        for r in &roles.found {
            out.run_by.insert((&r.address, EC2));
            c.admitted.push((Caller::Set(&r.address), by));
        }
        c.own.add(roles.proved_if(of_it));
    }

    /// Nodes that the state does not show: each role of an instance may be theirs, and writes the cluster then as
    /// the role of any node does.
    fn any_nodes(&self, c: &mut Cluster<'a>, what: &str, out: &mut Computes<'a>) {
        let roles = self.launched(what, &c.at);
        c.place.add(self.unknown_place(c.vpc(), &c.at, what));
        if !roles.found.is_empty() {
            let text =
                "each role that its nodes may have is read as writing it too: a cluster lets its \
                        nodes in";
            out.notes.push((c.say, text.to_string()));
        }
        for r in &roles.found {
            c.admitted.push((Caller::Set(&r.address), c.say));
        }
        c.own.add(roles);
    }

    /// The role of an ARN. `aws-auth` gives it without its path.
    fn role_of(&self, arn: &str) -> Roles<'a> {
        let found = self.principals(arn);
        if found.is_empty() {
            return self.role(arn, None);
        }
        self.settled(found, Vec::new())
    }

    /// The roles or users of the state an ARN names: the one that has it, else each of that name in the
    /// account whose path the ARN leaves out, or whose ARN the state does not give.
    fn principals(&self, arn: &str) -> Vec<&'a Resource> {
        let (ty, kind) = if arn.contains(":user/") {
            ("aws_iam_user", ":user/")
        } else {
            ("aws_iam_role", ":role/")
        };
        let all = self.ids.of_type(ty).iter().copied();
        if let Some(r) = all.clone().find(|r| r.arn() == Some(arn)) {
            return vec![r];
        }
        let Some((_, named)) = arn.split_once(kind) else {
            return Vec::new();
        };
        let name = named.rsplit('/').next();
        all.filter(|r| match r.arn() {
            None => r.attrs.text("name") == name,
            // "This value can't include a path."
            Some(own) => {
                !named.contains('/')
                    && account_in(Some(own)) == account_in(Some(arn))
                    && own.split_once(kind).and_then(|(_, n)| n.rsplit('/').next()) == name
            }
        })
        .collect()
    }

    fn node_groups(&self, clusters: &mut [Cluster<'a>], out: &mut Computes<'a>) {
        for n in self.ids.of_type(NODES).iter().copied() {
            let of = self.clusters_named(clusters, n, out);
            for i in &of.clusters {
                let c = &mut clusters[*i];
                self.node_role(c, n.attrs.text("node_role_arn"), &n.address, false, out);
                let nodes = self.nodes_place(n, &[c.of], &place(n));
                c.place.add(nodes.assumed());
                c.given.add_beside(&n.address);
                c.shown |= of.sure;
            }
        }
        for f in self.ids.of_type("aws_eks_fargate_profile").iter().copied() {
            let of = self.clusters_named(clusters, f, out);
            for i in &of.clusters {
                let c = &mut clusters[*i];
                c.shown |= of.sure;
                c.place
                    .add(self.fargate_place(f, c.of, &c.at).proved_if(of.sure));
                let Some(role) = f.attrs.text("pod_execution_role_arn") else {
                    continue;
                };
                // "The containers running in the Fargate Pod can't assume the IAM permissions associated
                // with a Pod execution role."
                out.notes.push((
                    c.say,
                    format!(
                        "the pods of {} are started by {role}, which their containers do not get; it is \
                         not in its runsAs. That role is let in as a node is, in the group system:nodes: \
                         whoever holds it is read as writing the cluster",
                        f.address
                    ),
                ));
                self.admit_arn(c, role, &f.address);
            }
        }
    }

    /// Machines of the state that nobody registers but themselves: "add the following tag to each node
    /// while making sure that `<cluster-name>` matches your cluster", `kubernetes.io/cluster/<cluster-name>`.
    fn machines(&self, clusters: &mut [Cluster<'a>], groups: &[Group<'a>], out: &mut Computes<'a>) {
        const TAG: &str = "kubernetes.io/cluster/";
        for g in groups {
            let tags = g.of.attrs.blocks("tag").into_iter();
            for name in tags.filter_map(|t| t.text("key")?.strip_prefix(TAG)) {
                let of = self.clusters_of(clusters, Some(name), &g.at);
                for i in &of.clusters {
                    let c = &mut clusters[*i];
                    c.place.add(g.place.clone().assumed());
                    self.joins(c, g.of, &g.own.found, of.sure, out);
                }
            }
        }
        for i in self.ids.of_type("aws_instance").iter().copied() {
            let tags = ["tags_all", "tags"];
            let tags = tags.iter().filter_map(|k| i.attrs.block(k));
            let names: BTreeSet<&str> = tags
                .flat_map(|t| t.iter().filter_map(|(k, _)| k.strip_prefix(TAG)))
                .collect();
            for name in names {
                let of = self.clusters_of(clusters, Some(name), &Place::of(i));
                let roles = self.names.roles_run_by(i);
                for c in &of.clusters {
                    let c = &mut clusters[*c];
                    c.place.add(self.instance_place(i).assumed());
                    self.joins(c, i, &roles, of.sure, out);
                }
            }
        }
    }

    fn joins(
        &self,
        c: &mut Cluster<'a>,
        machine: &'a Resource,
        roles: &[&'a Resource],
        sure: bool,
        out: &mut Computes<'a>,
    ) {
        c.shown |= sure && !roles.is_empty();
        c.own.extend(roles);
        c.given.add_beside(&machine.address);
        for r in roles {
            c.admitted.push((Caller::Set(&r.address), &machine.address));
        }
        out.notes.push((
            c.say,
            format!(
                "{} carries its tag, so its machines are read as nodes of this cluster",
                machine.address
            ),
        ));
    }

    // ---- pods --------------------------------------------------------------------------------------------

    /// The roles a pod may take: those of the Pod Identity associations and of the add-ons, and those the
    /// capabilities of the cluster act as.
    fn pods(&self, clusters: &mut [Cluster<'a>], out: &mut Computes<'a>) {
        let own = |r: &'a Resource| -> Vec<(Option<&'a str>, &'static str)> {
            match r.tf_type.as_str() {
                "aws_eks_pod_identity_association" => {
                    let target = r.attrs.text("target_role_arn");
                    let target = target.map(|t| (Some(t), PODS));
                    let role = (r.attrs.text("role_arn"), PODS);
                    std::iter::once(role).chain(target).collect()
                }
                "aws_eks_addon" => {
                    let blocks = r.attrs.blocks("pod_identity_association").into_iter();
                    // The trust of an add-on's own role names the issuer of the cluster.
                    let role = r.attrs.text("service_account_role_arn");
                    let role = role.map(|v| (Some(v), ""));
                    blocks
                        .map(|b| (b.text("role_arn"), PODS))
                        .chain(role)
                        .collect()
                }
                _ => vec![(r.attrs.text("role_arn"), CAPABILITIES)],
            }
        };
        for r in self.ids.of_types(&[
            "aws_eks_pod_identity_association",
            "aws_eks_addon",
            "aws_eks_capability",
        ]) {
            let of = self.clusters_named(clusters, r, out);
            for i in &of.clusters {
                let c = &mut clusters[*i];
                for (value, service) in own(r) {
                    let roles = match value {
                        Some(v) => self.role(v, c.at.account),
                        None => self.unknown(
                            &format!("the state does not give the role of {}", r.address),
                            service,
                            c.at.account,
                        ),
                    };
                    let run = roles.found.iter().map(|x| (&x.address, service));
                    out.run_by.extend(run.filter(|(_, s)| !s.is_empty()));
                    c.own.add(roles.proved_if(of.sure));
                }
                if r.tf_type == "aws_eks_capability" {
                    out.notes.push((
                        c.say,
                        format!(
                            "whoever writes the objects that {} watches has AWS act for them as its \
                             role; that role is in its runsAs",
                            r.address
                        ),
                    ));
                }
            }
        }
        for r in self.ids.of_type("aws_eks_identity_provider_config") {
            self.clusters_named(clusters, r, out);
            out.notes.push((
                &r.address,
                "its provider says who a caller of the cluster is and which groups they have; whom it \
                 lets in is not read"
                    .to_string(),
            ));
        }
    }

    /// The providers of identities that the trust of some role of the state names.
    fn providers(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for r in self.ids.of_type("aws_iam_role") {
            let Some(Ok(all)) = r.attrs.text("assume_role_policy").map(iam::statements) else {
                continue;
            };
            for st in all.iter().filter(|st| st.effect == iam::Effect::Allow) {
                if let Principal::Object { federated, .. } = &st.principal {
                    out.extend(federated.iter().cloned());
                }
            }
        }
        out.into_iter().collect()
    }

    /// The providers whose tokens a pod of the cluster gets. Where the state does not give its issuer: each
    /// of EKS in its Region that is no other cluster's.
    fn issuers(
        &self,
        c: &Cluster<'a>,
        providers: &[String],
        known: &[String],
        out: &mut Computes<'a>,
    ) -> Vec<String> {
        if let Some(own) = &c.issuers {
            let mine = providers.iter().filter(|p| own.contains(&issuer_key(p)));
            return mine.cloned().collect();
        }
        let found = self.unclaimed(providers, known, &c.at);
        out.notes.push((
            c.say,
            if found.is_empty() {
                "the state does not give its issuer; no role of the state trusts one that may be its"
                    .to_string()
            } else {
                format!(
                    "the state does not give its issuer; it is read as running as whoever {} \
                     vouches for; an override of its runsAs narrows it",
                    joined(&found, "or")
                )
            },
        ));
        found
    }

    fn unclaimed(&self, providers: &[String], known: &[String], at: &Place<'_>) -> Vec<String> {
        let may = |p: &&String| {
            let key = issuer_key(p);
            let region = key.strip_prefix("eks:").and_then(|k| k.split('/').next());
            region.is_some_and(|r| may_share_account(Some(r), at.region)) && !known.contains(&key)
        };
        providers.iter().filter(may).cloned().collect()
    }

    // ---- who administers a cluster -----------------------------------------------------------------------

    fn admit_arn(&self, c: &mut Cluster<'a>, arn: &str, by: &'a Address) {
        let found = self.principals(arn);
        if found.is_empty() {
            c.admitted.push((Caller::Other(arn.to_string()), by));
        }
        for r in found {
            c.admitted.push((Caller::Set(&r.address), by));
        }
    }

    /// Lets in every set of a type, where the state does not say whom: a cluster lets in principals of other
    /// accounts too.
    fn admit_every(&self, c: &mut Cluster<'a>, types: &[&str], by: &'a Address) {
        for r in self.ids.of_types(types) {
            c.admitted.push((Caller::Set(&r.address), by));
        }
    }

    fn entries(&self, clusters: &mut [Cluster<'a>], out: &mut Computes<'a>) {
        const PRINCIPALS: [&str; 2] = ["aws_iam_role", "aws_iam_user"];
        for e in self.ids.of_type("aws_eks_access_entry").iter().copied() {
            let of = self.clusters_named(clusters, e, out);
            let who = e.attrs.text("principal_arn");
            let kind = e.attrs.text("type");
            let groups = e.attrs.texts("kubernetes_groups");
            // Nodes that nobody else registers run as the role of an entry of these types. The containers of
            // Fargate do not get theirs, and one of an unknown type may be of nodes.
            let nodes = !matches!(kind, Some("STANDARD" | "FARGATE_LINUX"));
            let why = if kind.is_none() {
                Some("the state does not give the type of this entry".to_string())
            } else if kind != Some("STANDARD") {
                Some("it lets nodes in, in the group system:nodes".to_string())
            } else if !e.attrs.has("kubernetes_groups") {
                Some("the state does not give the groups of this entry".to_string())
            } else if !groups.is_empty() {
                Some(format!("it is in the groups {}", groups.join(", ")))
            } else {
                None
            };
            for i in &of.clusters {
                let c = &mut clusters[*i];
                if nodes {
                    if let Some(role) = who.filter(|w| !w.contains(":user/")) {
                        self.node_role(c, Some(role), &e.address, false, out);
                        c.shown |= of.sure && kind.is_some();
                        c.bare = true;
                    }
                }
                match (who, &why) {
                    (Some(arn), Some(_)) => self.admit_arn(c, arn, &e.address),
                    (None, _) => self.admit_every(c, &PRINCIPALS, &e.address),
                    _ => {}
                }
            }
            if let Some(why) = why.filter(|_| !of.clusters.is_empty()) {
                out.notes.push((
                    &e.address,
                    format!(
                        "{why}, and what the bindings of the cluster give that is not in the state; {} is \
                         read as writing the cluster",
                        who.unwrap_or("every role and user of the state")
                    ),
                ));
            }
        }
        let associations = self.ids.of_type("aws_eks_access_policy_association");
        for a in associations.iter().copied() {
            let of = self.clusters_named(clusters, a, out);
            let who = a.attrs.text("principal_arn");
            let policy = a.attrs.text("policy_arn");
            let policy = policy.map(|p| p.rsplit('/').next().unwrap_or(p));
            if policy == Some(VIEW) {
                continue;
            }
            for i in &of.clusters {
                let c = &mut clusters[*i];
                match who {
                    Some(arn) => self.admit_arn(c, arn, &a.address),
                    None => self.admit_every(c, &PRINCIPALS, &a.address),
                }
            }
            if !of.clusters.is_empty() && !policy.is_some_and(|p| WRITING.contains(&p)) {
                out.notes.push((
                    &a.address,
                    format!(
                        "what {} lets its holder do is not read; {} is read as writing the cluster",
                        policy.unwrap_or("its access policy"),
                        who.unwrap_or("every role and user of the state")
                    ),
                ));
            }
        }
    }

    /// The config maps `aws-auth` of the state, of whichever resource type of the provider.
    fn maps(&self) -> Vec<Map<'a>> {
        let named = |of: &Attrs| {
            let space = of.text("namespace");
            of.text("name") == Some("aws-auth") && space.is_none_or(|n| n == "kube-system")
        };
        let mut out = Vec::new();
        for r in self.ids.of_types(&[
            "kubernetes_config_map",
            "kubernetes_config_map_v1",
            "kubernetes_config_map_v1_data",
        ]) {
            if r.attrs.blocks("metadata").into_iter().any(named) {
                out.push(Map {
                    of: r,
                    data: r.attrs.block("data"),
                    // "Existing data not specified in the configuration will be ignored."
                    whole: r.tf_type != "kubernetes_config_map_v1_data",
                });
            }
        }
        for r in self.ids.of_type("kubernetes_manifest").iter().copied() {
            let keys = ["manifest", "object"];
            let found = keys.iter().filter_map(|k| r.attrs.block(k)).find(|m| {
                m.text("kind") == Some("ConfigMap") && m.block("metadata").is_some_and(named)
            });
            if let Some(m) = found {
                out.push(Map {
                    of: r,
                    data: m.block("data"),
                    whole: true,
                });
            }
        }
        out
    }

    fn config_maps(&self, clusters: &mut [Cluster<'a>], out: &mut Computes<'a>) {
        let maps = self.maps();
        // The map names no cluster. One whose mode is stated to be `API` reads none.
        let open: Vec<usize> = (0..clusters.len())
            .filter(|i| clusters[*i].mode != Some("API"))
            .collect();
        for i in &open {
            if maps.is_empty() && clusters[*i].of.is_some() {
                out.notes.push((
                    clusters[*i].say,
                    "its map aws-auth may let sets in, and the state holds none; whom it lets in is not \
                     read"
                        .to_string(),
                ));
            }
        }
        for m in &maps {
            let by = &m.of.address;
            out.folded.insert(by);
            if open.len() > 1 {
                let each: Vec<String> = open.iter().map(|i| clusters[*i].called()).collect();
                out.notes.push((
                    by,
                    format!(
                        "it names no cluster; it is read on each of {}",
                        joined(&each, "and")
                    ),
                ));
            }
            for (key, arn, ty) in [
                ("mapRoles", "rolearn", "aws_iam_role"),
                ("mapUsers", "userarn", "aws_iam_user"),
            ] {
                let read = match m.data {
                    None => None,
                    Some(d) if d.is_null(key) => None,
                    Some(d) if !d.has(key) => {
                        if !m.whole {
                            let note = format!(
                                "it gives a part of the map alone, and no {key}; whom that lets in is not \
                                 read"
                            );
                            out.notes.push((by, note));
                        }
                        Some(Vec::new())
                    }
                    Some(d) => match d.iter().find(|(k, _)| *k == key) {
                        Some((_, Attr::Text(text))) => aws_auth::mappings(text, arn),
                        _ => None,
                    },
                };
                if read.is_none() {
                    out.notes.push((
                        by,
                        format!(
                            "its {key} is not in the state, or in no form that is read; every {} of the \
                             state is read as writing the cluster",
                            if ty == "aws_iam_role" { "role" } else { "user" }
                        ),
                    ));
                }
                for i in &open {
                    let c = &mut clusters[*i];
                    match &read {
                        None => {
                            self.admit_every(c, &[ty], by);
                            if ty == "aws_iam_role" {
                                let what = format!("{by} does not show the roles of its nodes");
                                c.own.add(self.launched(&what, &c.at));
                                c.bare = true;
                            }
                        }
                        Some(all) => {
                            for one in all {
                                self.mapped(c, one, by, open.len() == 1, out);
                            }
                        }
                    }
                }
            }
            if m.data.is_some_and(|d| d.is_set("mapAccounts")) {
                out.notes.push((
                    by,
                    "its mapAccounts lets the users of whole accounts in by name; what the bindings give \
                     them is not read"
                        .to_string(),
                ));
            }
        }
    }

    /// One mapping of `aws-auth`: `system:masters` administers, the nodes are in `system:nodes`, and what
    /// another group may do is in no state.
    fn mapped(
        &self,
        c: &mut Cluster<'a>,
        one: &Mapping,
        by: &'a Address,
        alone: bool,
        out: &mut Computes<'a>,
    ) {
        if one.groups.iter().any(|g| g == "system:nodes") {
            self.node_role(c, Some(&one.arn), by, false, out);
            // Of several clusters it may be the map of another one.
            c.shown |= alone;
            c.bare = true;
        }
        if one.groups.is_empty() {
            return;
        }
        self.admit_arn(c, &one.arn, by);
        if !one.groups.iter().any(|g| g == "system:masters") {
            out.notes.push((
                by,
                format!(
                    "{} is in the groups {}, and what the bindings of the cluster give them is not in the \
                     state; it is read as writing the cluster",
                    one.arn,
                    one.groups.join(", ")
                ),
            ));
        }
    }

    // ---- the components ----------------------------------------------------------------------------------

    /// What is said of a cluster's nodes and pods.
    fn nodes_of(&self, c: &Cluster<'a>, issuers: &[String], out: &mut Computes<'a>) {
        if c.own.found.is_empty() && issuers.is_empty() {
            return;
        }
        out.notes.push((
            c.say,
            "a pod of the caller's may be any service account of it, and a container may take the \
             credentials of its node: whoever writes it is read as holding each; a setting that keeps \
             containers from the metadata service, and a policy that limits an association, are not read"
                .to_string(),
        ));
        let nodes: BTreeSet<&Address> = c
            .admitted
            .iter()
            .filter(|(_, by)| by.tf_type() != "aws_eks_access_policy_association")
            .filter_map(|(who, _)| match who {
                Caller::Set(r) if out.run_by.contains(&(*r, EC2)) => Some(*r),
                _ => None,
            })
            .collect();
        if !nodes.is_empty() {
            let nodes: Vec<String> = nodes.iter().map(|a| a.to_string()).collect();
            out.notes.push((
                c.say,
                format!(
                    "a node acts on it, in the group system:nodes, as {}, so whoever holds that is read \
                     as writing it",
                    joined(&nodes, "or")
                ),
            ));
        }
    }

    fn push_cluster(
        &self,
        c: &Cluster<'a>,
        of: &'a Resource,
        issuers: Vec<String>,
        out: &mut Computes<'a>,
    ) {
        let arn = c.arn();
        let mut ways = Ways::new();
        cluster_ways(&mut ways, c, Target::Eks);
        way(&mut ways, "eks:DeleteCluster", Target::Eks, arn.clone());
        let profile = format!("fargateprofile/{}/?*/?*", c.name.unwrap_or("?*"));
        way(
            &mut ways,
            "eks:DeleteFargateProfile",
            Target::Eks,
            c.at.arn("eks", &profile),
        );
        if c.bare {
            on_machines(&mut ways, Target::Eks, &c.at);
        }
        for (who, by) in &c.admitted {
            out.admit(who, by, &of.address);
        }
        let mut given = c.given.clone();
        for a in self.ids.of_type("aws_eks_addon").iter().copied() {
            let one = std::slice::from_ref(c);
            let named = self.clusters_of(one, a.attrs.text("cluster_name"), &place(a));
            if !named.clusters.is_empty() {
                given.add_from(a);
                // One that the state shows to have no settings tells whoever describes it nothing.
                let key = "configuration_values";
                let has_none = a.attrs.has(key) || a.attrs.is_null(key);
                if a.attrs.is_set(key) || a.attrs.is_partial(key) || !has_none {
                    let rest = format!("addon/{}/?*/?*", c.name.unwrap_or("?*"));
                    let on = c.at.arn("eks", &rest);
                    way(&mut ways, "eks:DescribeAddon", Target::Eks, on);
                }
            }
        }
        out.given.insert(&of.address, given);
        out.push(
            Compute {
                of,
                target: Target::Eks,
                arn,
                ways,
                roles: c.own.found.clone(),
                proved: c.own.proved.clone(),
                issuers,
                issuers_proved: c.issuers.is_some(),
                definitions: Vec::new(),
                position: Position::new(c.place.clone()),
            },
            // The roles are run by the services that give them to a node or a pod.
            &Roles {
                notes: c.own.notes.clone(),
                ..Roles::default()
            },
            EC2,
        );
    }

    /// The launch template of a node group, whose nodes start with its user data.
    fn given_nodes(&self, n: &'a Resource, at: &Place<'a>) -> Sources<'a> {
        let mut out = Sources::default();
        if !n.attrs.has("launch_template") && !n.attrs.is_null("launch_template") {
            let lack = "the state does not say which launch template its nodes start from";
            out.lacks.push(lack.to_string());
        }
        for spec in n.attrs.blocks("launch_template") {
            let (found, lacks) =
                self.templates(spec.text("id"), spec.text("name"), spec.text("version"), at);
            found.into_iter().for_each(|t| out.add_from(t));
            out.lacks.extend(lacks);
        }
        out
    }

    /// A node group runs as its cluster does (Decision 5).
    fn push_node_groups(
        &self,
        clusters: &[Cluster<'a>],
        issuers: &[Vec<String>],
        out: &mut Computes<'a>,
    ) {
        for n in self.ids.of_type(NODES).iter().copied() {
            let at = place(n);
            let cluster = n.attrs.text("cluster_name");
            let of = self.clusters_of(clusters, cluster, &at);
            let mut own = match n.attrs.text("node_role_arn") {
                Some(role) => self.role(role, at.account),
                None => self.unknown("the state does not give its role", EC2, at.account),
            };
            let mut ways = Ways::new();
            let mut of_pods: Vec<String> = Vec::new();
            let mut given = self.given_nodes(n, &at);
            for i in &of.clusters {
                let c = &clusters[*i];
                own.extend(&c.own.found);
                for b in
                    c.of.iter()
                        .map(|r| &r.address)
                        .chain(c.given.beside.iter().copied())
                {
                    if b != &n.address {
                        given.add_beside(b);
                    }
                }
                if c.of.is_none() {
                    own.notes.extend(c.own.notes.iter().cloned());
                    c.given.from.iter().for_each(|r| given.add_from(r));
                }
                for p in &issuers[*i] {
                    if !of_pods.contains(p) {
                        of_pods.push(p.clone());
                    }
                }
                cluster_ways(&mut ways, c, Target::Nodegroup);
                for (who, by) in &c.admitted {
                    out.admit(who, by, &n.address);
                }
            }
            let named: Vec<Option<&'a Resource>> =
                of.clusters.iter().map(|i| clusters[*i].of).collect();
            let nodes = self.nodes_place(n, &named, &at);
            let name = n.attrs.text("node_group_name").unwrap_or("?*");
            let rest = format!("nodegroup/{}/{name}/?*", cluster.unwrap_or("?*"));
            let arn = own_or(n, at.arn("eks", &rest));
            for action in ["eks:DeleteNodegroup", "eks:UpdateNodegroupConfig"] {
                way(&mut ways, action, Target::Nodegroup, arn.clone());
            }
            out.given.insert(&n.address, given);
            on_machines(&mut ways, Target::Nodegroup, &at);
            read_machines(&mut ways, Target::Nodegroup, &at, true);
            // EKS makes the Auto Scaling groups of a node group; the provider gives their names.
            let made = n.attrs.blocks("resources").into_iter();
            let made = made.flat_map(|r| r.blocks("autoscaling_groups"));
            let mut names: Vec<&str> = made.filter_map(|g| g.text("name")).collect();
            self.serves(n, &[], &names, &[], out);
            if names.is_empty() {
                names.push("?*");
            }
            let least = n.attrs.blocks("scaling_config");
            let least = least.iter().find_map(|s| s.int("min_size"));
            for name in names {
                let rest = format!("autoScalingGroup:?*:autoScalingGroupName/{name}");
                let on = at.arn("autoscaling", &rest);
                capacity_ways(&mut ways, Target::Nodegroup, on, least);
            }
            out.push(
                Compute {
                    of: n,
                    target: Target::Nodegroup,
                    arn,
                    ways,
                    roles: own.found.clone(),
                    proved: own.proved,
                    issuers: of_pods,
                    // Which pods run on its nodes is not in the state.
                    issuers_proved: false,
                    definitions: Vec::new(),
                    position: Position::new(nodes),
                },
                &Roles {
                    notes: own.notes,
                    ..Roles::default()
                },
                EC2,
            );
        }
    }
}

/// The ways of IAM into a cluster, on it or on a node group of it.
fn cluster_ways(ways: &mut Ways, c: &Cluster<'_>, on: Target) {
    let arn = c.arn();
    let name = c.name.unwrap_or("?*");
    let entry = c.at.arn("eks", &format!("access-entry/{name}/?*/?*/?*/?*"));
    way(ways, "eks:AssociateAccessPolicy", on, entry.clone());
    // "Note that you can't change the authentication mode back to a mode that removes the EKS API and access
    // entries": a cluster without them has first to get them.
    let config = c.mode == Some("CONFIG_MAP");
    let also: Vec<_> = config
        .then(|| ("eks:UpdateClusterConfig", arn.clone()))
        .into_iter()
        .collect();
    way_with(ways, "eks:CreateAccessEntry", on, arn.clone(), also.clone());
    way_with(ways, "eks:UpdateAccessEntry", on, entry, also);
    for action in ["eks:AssociateIdentityProviderConfig", "eks:CreateAddon"] {
        way(ways, action, on, arn.clone());
    }
    let capability = c.at.arn("eks", &format!("capability/{name}/?*/?*/?*"));
    way(ways, "eks:UpdateCapability", on, capability);
    let addon = c.at.arn("eks", &format!("addon/{name}/?*/?*"));
    way(ways, "eks:UpdateAddon", on, addon);
    let group = c.at.arn("eks", &format!("nodegroup/{name}/?*/?*"));
    let template = c.at.arn("ec2", "launch-template/?*");
    way_with(
        ways,
        "eks:UpdateNodegroupVersion",
        on,
        group,
        vec![("ec2:CreateLaunchTemplateVersion", template)],
    );
}
