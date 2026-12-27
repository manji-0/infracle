//! What Cloud Storage gives beside the grants of IAM (docs/data-policies.md, Decision 11): the
//! legacy roles a bucket's convenience values give the members of a basic role, the access control
//! lists, the prevention of public access as a guardrail, and the signing keys of a service account
//! as a set that acts on buckets only.

use super::super::build::base_name;
use super::super::iam_sets::{GuardDraft, ANYONE};
use super::super::secrets::signing_label;
use super::super::skeleton::Grantee;
use super::*;

/// The resources that hold the entries of a bucket's own list.
pub(super) const LISTS: [&str; 2] = [
    "google_storage_bucket_acl",
    "google_storage_bucket_access_control",
];

/// A new bucket's bindings of its project's convenience values, by the basic role ("Principals
/// granted `roles/viewer` gain the `roles/storage.legacyBucketReader` and
/// `roles/storage.legacyObjectReader` roles for the bucket"; the bucket reader's role holds no
/// permission of the table). The object roles are also what the default list of a bucket without
/// uniform access gives (`projectPrivate`), which "often" is there.
const DEFAULTS: [(&str, &str); 5] = [
    ("projectViewer", "roles/storage.legacyObjectReader"),
    ("projectEditor", "roles/storage.legacyBucketOwner"),
    ("projectEditor", "roles/storage.legacyObjectOwner"),
    ("projectOwner", "roles/storage.legacyBucketOwner"),
    ("projectOwner", "roles/storage.legacyObjectOwner"),
];

/// The basic role a convenience value stands for, and its project.
fn convenience(member: &str) -> Option<(&'static str, &str)> {
    let (kind, project) = member.split_once(':')?;
    let role = match kind {
        "projectViewer" => "roles/viewer",
        "projectEditor" => "roles/editor",
        "projectOwner" => "roles/owner",
        _ => return None,
    };
    Some((role, project))
}

/// Access control lists are off: "uniform bucket-level access".
pub(super) fn is_uniform(bucket: &Resource) -> bool {
    bucket.attrs.flag("uniform_bucket_level_access") == Some(true)
}

/// The permissions that end or get round the prevention of public access: changing the bucket, and
/// naming another member, which is not public.
fn lifts(permission: &str) -> bool {
    permission == "storage.buckets.update"
        || rows().any(|(p, d, k, _, _)| p == permission && d == Deed::Grant && k == Kind::Bucket)
}

fn is_for(r: &Resource, bucket: &Resource) -> bool {
    let name = r.attrs.text("bucket").map(bucket_name);
    name.is_some() && [bucket.attrs.text("name"), bucket.id()].contains(&name)
}

impl<'p, 'a> Reading<'p, 'a> {
    fn buckets(&self) -> Vec<(&'a Resource, Option<&'a str>)> {
        self.declared
            .iter()
            .filter(|(_, k, _)| *k == Kind::Bucket)
            .filter_map(|(a, _, p)| {
                let r = self.ids.resources().iter().find(|r| &r.address == *a)?;
                Some((r, *p))
            })
            .collect()
    }

    /// The grants with each binding of a convenience value on a bucket (the defaults included), a
    /// secret, a key or a ring replaced by one for each member that holds its basic role on the project.
    pub(super) fn with_convenience(
        &mut self,
        grants: Vec<Grant<'a>>,
        projects: &Projects,
    ) -> Vec<Grant<'a>> {
        let buckets = self.buckets();
        let stores = self.declared.iter().filter(|(_, k, _)| k.is_store());
        let stores: Vec<&'a Address> = stores.map(|(a, _, _)| *a).collect();
        let is_store = |s: &Scope<'a>| match s {
            Scope::Resource(a) => stores.contains(a),
            Scope::Each(those) => those.iter().all(|a| stores.contains(a)),
            Scope::Ring(_) => true,
            _ => false,
        };
        // (where, role, basic role, project)
        let mut values: Vec<(Scope<'a>, String, &'static str, String, Proof)> = Vec::new();
        let mut out: Vec<Grant<'a>> = Vec::new();
        let basics = |g: &&Grant<'a>| gcp_roles::LEGACY_BASIC.contains(&g.role.as_str());
        let known: Vec<Grant<'a>> = grants.iter().filter(basics).cloned().collect();
        for g in grants {
            match (&g.scope, convenience(&g.member)) {
                (on, Some((basic, project))) if is_store(on) => {
                    let held =
                        |x: &Grant<'a>| x.role == basic && projects.covers(&x.scope, project);
                    if !known.iter().any(held) {
                        self.notes.less(
                            &g.owner,
                            format!(
                                "{} stands for the members of {basic} on {project}, and the state \
                                 grants it to none; who they are is not read",
                                g.member
                            ),
                        );
                    }
                    if let Some(title) = &g.condition {
                        // The condition is dropped below, and the mark is not.
                        self.notes.gave(
                            &g.owner,
                            format!(
                                "the condition {title} is not read; read as granting {} to {}",
                                g.role, g.member
                            ),
                        );
                    }
                    let proof = g.proof.and(Proof::when(g.condition.is_none()));
                    let project = project.to_string();
                    values.push((on.clone(), g.role.clone(), basic, project, proof));
                }
                _ => out.push(g),
            }
        }
        let every: Vec<&str> = state_projects(self.ids);
        for (b, project) in &buckets {
            let theirs = match project {
                Some(p) => vec![*p],
                None => every.clone(),
            };
            let policy = self
                .ids
                .of_type("google_storage_bucket_iam_policy")
                .iter()
                .any(|r| is_for(r, b));
            for (member, role) in DEFAULTS {
                // An authoritative policy or binding of the state is all there is of the role; the
                // lists of the objects stay beside it.
                let bound = policy
                    || self
                        .ids
                        .of_type("google_storage_bucket_iam_binding")
                        .iter()
                        .any(|r| {
                            is_for(r, b)
                                && r.attrs.text("role") == Some(role)
                                && first(&r.attrs, "condition").is_none_or(|c| c.is_empty())
                        });
                let listed = !is_uniform(b) && role.contains("legacyObject");
                if bound && !listed {
                    continue;
                }
                for p in &theirs {
                    let named = format!("{member}:{p}");
                    let (basic, p) = convenience(&named).expect("a convenience value");
                    values.push((
                        Scope::Resource(&b.address),
                        role.to_string(),
                        basic,
                        p.to_string(),
                        // The bucket may have been made without them, or have lost them since.
                        Proof::Assumed,
                    ));
                }
            }
        }
        let mut more: Vec<Grant<'a>> = Vec::new();
        for (on, role, basic, project, proof) in values {
            for g in out.iter().filter(|g| g.role == basic) {
                if !projects.covers(&g.scope, &project) {
                    continue;
                }
                let new = Grant {
                    scope: on.clone(),
                    role: role.clone(),
                    member: g.member.clone(),
                    condition: g.condition.clone(),
                    owner: g.owner.clone(),
                    // A grant on a folder may cover the project only as far as the state guesses.
                    proof: g
                        .proof
                        .and(proof)
                        .and(Proof::when(matches!(g.scope, Scope::Projects(_)))),
                };
                let same = |x: &Grant<'a>| {
                    x.scope == new.scope
                        && x.role == new.role
                        && x.member == new.member
                        && x.condition == new.condition
                };
                match more.iter_mut().find(|x| same(x)) {
                    Some(x) => x.proof = x.proof.or(new.proof),
                    None => more.push(new),
                }
            }
        }
        out.extend(more);
        out
    }

    /// The projects each folder and organization a grant is on covers.
    pub(super) fn covered(&mut self, grants: &[Grant<'a>]) -> Projects {
        let mut out = Vec::new();
        for g in grants {
            if matches!(g.scope, Scope::Folder(_) | Scope::Organization(_)) {
                let key = format!("{:?}", g.scope);
                if !out.iter().any(|(k, _)| *k == key) {
                    out.push((key, self.projects_under(&g.scope)));
                }
            }
        }
        Projects(out)
    }

    /// Whether a grant is to anyone, on a bucket: the anonymous caller of Cloud Storage is the one
    /// of S3 (Decision 11).
    pub(super) fn anyone_on_bucket(&self, g: &Grant<'a>) -> bool {
        matches!(member(&g.member), Member::Anyone) && self.is_bucket_scope(&g.scope)
    }

    pub(super) fn is_bucket_scope(&self, scope: &Scope<'a>) -> bool {
        matches!(scope, Scope::Resource(a)
            if self.declared.iter().any(|(d, k, _)| d == a && *k == Kind::Bucket))
    }

    /// The set that holds a signing key of the service account at `address`.
    pub(super) fn signing(address: &Address) -> Identity {
        Identity::Credential(signing_label(address))
    }

    /// The set of each service account whose signing keys someone may create: its deeds on buckets,
    /// and no other of its deeds. One that does nothing to a bucket gives nothing.
    pub(super) fn write_signing(&mut self, drafts: &mut Vec<Draft>) {
        let buckets: Vec<Identity> = self
            .buckets()
            .iter()
            .map(|(b, _)| Identity::Resource(b.address.clone()))
            .collect();
        let mut made = Vec::new();
        for r in self.accounts.clone() {
            let identity = Self::signing(&r.address);
            let target = Grantee::Decl(identity.clone());
            // To make a key is no way that somebody at work takes to read a bucket.
            let creators: Vec<(Identity, Proof)> = drafts
                .iter()
                .chain(&self.outside.drafts)
                .filter(|d| d.allow.iter().any(|i| i.target == target))
                .map(|d| (d.identity.clone(), Proof::Assumed))
                .collect();
            // Who reads a secret with one of its keys holds it too (Decision 9), and so does compute that is
            // given one.
            let holds = |sets: &Vec<(Identity, bool)>| sets.iter().any(|(i, _)| *i == identity);
            let unlocked = self.outside.unlocks.iter().any(|(_, sets)| holds(sets));
            let given = self.outside.given.iter().any(|(_, sets)| holds(sets));
            if creators.is_empty() && !unlocked && !given {
                continue;
            }
            let own = Identity::Resource(r.address.clone());
            let allow: Vec<Item> = drafts
                .iter()
                .filter(|d| d.identity == own)
                .flat_map(|d| &d.allow)
                .filter(|i| matches!(&i.target, Grantee::Decl(t) if buckets.contains(t)))
                .cloned()
                .collect();
            if allow.is_empty() {
                for d in drafts.iter_mut().chain(self.outside.drafts.iter_mut()) {
                    d.allow.retain(|i| i.target != target);
                }
                for (_, sets) in &mut self.outside.unlocks {
                    sets.retain(|(i, _)| *i != identity);
                }
                self.outside.unlocks.retain(|(_, sets)| !sets.is_empty());
                for (_, sets) in &mut self.outside.given {
                    sets.retain(|(i, _)| *i != identity);
                }
                self.outside.given.retain(|(_, sets)| !sets.is_empty());
                continue;
            }
            let Identity::Credential(label) = &identity else {
                unreachable!("made above")
            };
            let mut d = Draft::new(
                identity.clone(),
                format!("{}Hmac", base_name(r)),
                label.clone(),
                Some(creators),
            );
            d.allow = allow;
            d.account = project_of_resource(r).map(|p| self.project(p));
            made.push(d);
        }
        self.signing = Some(made.iter().map(|d| d.identity.clone()).collect());
        drafts.extend(made);
    }

    // ---- lists and the prevention of public access -------------------------------------------------

    /// The entries of the buckets' own lists as grants: "Legacy Bucket IAM roles work in tandem
    /// with bucket ACLs", a Reader, a Writer and an Owner each the role of that name.
    pub(super) fn list_grants(&mut self) -> Vec<Grant<'a>> {
        let mut out = Vec::new();
        let buckets = self.buckets();
        for ty in LISTS {
            for r in self.ids.of_type(ty).to_vec() {
                let Some((bucket, _)) = buckets.iter().find(|(b, _)| is_for(r, b)) else {
                    self.outside.unmodeled.push(r.address.clone());
                    continue;
                };
                if is_uniform(bucket) {
                    continue;
                }
                let a = &r.attrs;
                let mut entries: Vec<(&str, &str)> = a
                    .texts("role_entity")
                    .iter()
                    .filter_map(|e| e.split_once(':'))
                    .collect();
                if a.text("predefined_acl") == Some("publicReadWrite") {
                    entries.push(("WRITER", "allUsers"));
                }
                entries.extend(a.text("role").zip(a.text("entity")));
                for (role, entity) in entries {
                    let role = match role {
                        "READER" => "roles/storage.legacyBucketReader",
                        "WRITER" => "roles/storage.legacyBucketWriter",
                        "OWNER" => "roles/storage.legacyBucketOwner",
                        _ => continue,
                    };
                    let members = self.listed(entity, &r.address);
                    if members.is_empty() {
                        self.notes.less(
                            &r.address,
                            format!("the entity {entity} of the list is not read"),
                        );
                    }
                    out.extend(members.into_iter().map(|member| Grant {
                        scope: Scope::Resource(&bucket.address),
                        role: role.to_string(),
                        member,
                        condition: None,
                        // How the lists and the legacy roles act together is not settled here.
                        proof: Proof::Assumed,
                        owner: Cow::Borrowed(&r.address),
                    }));
                }
            }
        }
        out
    }

    /// The members an entity of a list stands for.
    fn listed(&mut self, entity: &str, owner: &Address) -> Vec<String> {
        if ANYONE.contains(&entity) {
            return vec![entity.to_string()];
        }
        let team = [
            ("project-owners-", "projectOwner"),
            ("project-editors-", "projectEditor"),
            ("project-viewers-", "projectViewer"),
        ];
        for (prefix, value) in team {
            if let Some(number) = entity.strip_prefix(prefix) {
                // Every entry of a list is marked.
                let (projects, _) = self.projects_of_grant(number, owner);
                return projects.iter().map(|p| format!("{value}:{p}")).collect();
            }
        }
        match entity.split_once('-') {
            Some(("user", who)) if who.ends_with(".gserviceaccount.com") => {
                vec![format!("serviceAccount:{who}")]
            }
            Some((kind @ ("user" | "group" | "domain"), who)) => vec![format!("{kind}:{who}")],
            _ => Vec::new(),
        }
    }

    /// What the lists of the bucket's objects, which the state does not hold, may give anyone.
    fn list_deeds(&self, bucket: &Resource) -> BTreeSet<Deed> {
        if is_uniform(bucket) {
            BTreeSet::new()
        } else {
            BTreeSet::from([Deed::Read])
        }
    }

    /// Gives anyone what the lists of each bucket give, and writes the guardrail of each bucket that
    /// prevents public access and would be public without it. Every set that may change the bucket or
    /// name another member revokes it.
    pub(super) fn read_public(&mut self, grants: &[Grant<'a>], drafts: &mut [Draft]) {
        for (bucket, project) in self.buckets() {
            let target = Identity::Resource(bucket.address.clone());
            let lists = self.list_deeds(bucket);
            if !lists.is_empty() {
                let d = self.outside.get("*", || "IdentityAnyone".to_string());
                for deed in &lists {
                    d.allow
                        .push(Item::on(*deed, target.clone(), Proof::Assumed));
                }
            }
            let mut open: BTreeSet<Deed> = BTreeSet::new();
            let mut anyone: Vec<Grantee> = Vec::new();
            for d in self.outside.drafts.iter().filter(|d| d.anyone) {
                let deeds: BTreeSet<Deed> = d
                    .allow
                    .iter()
                    .filter(|i| i.target == Grantee::Decl(target.clone()))
                    .map(|i| i.deed)
                    .collect();
                if !deeds.is_empty() {
                    open.extend(deeds);
                    anyone.push(Grantee::Decl(d.identity.clone()));
                }
            }
            if open.is_empty() {
                continue;
            }
            if bucket.attrs.text("public_access_prevention") != Some("enforced") {
                let dropped = self.notes.denies(
                    &bucket.address,
                    "whether the organization prevents public access is not in the state; read as off",
                );
                self.doubt_public(dropped, bucket, &open, anyone);
                if !lists.is_empty() {
                    self.notes.gave(
                        &bucket.address,
                        "uniform bucket-level access is not on and public access is not prevented, so \
                         its objects are read as open to anyone; uniform_bucket_level_access = true \
                         settles it",
                    );
                }
                continue;
            }
            let guard = Identity::Guardrail {
                key: format!("prevention:{}", bucket.address),
                label: format!("the prevention of public access to {}", bucket.address),
                terraform: Some(bucket.address.clone()),
            };
            let account = project.map(|p| self.project(p));
            let managed_from = match &account {
                Some(_) => Vec::new(),
                None => state_projects(self.ids)
                    .into_iter()
                    .map(|p| self.project(p))
                    .collect(),
            };
            self.outside.guards.push(GuardDraft {
                identity: guard.clone(),
                base: format!("{}PublicAccessPrevention", base_name(bucket)),
                label: format!("the prevention of public access to {}", bucket.address),
                deny: open
                    .into_iter()
                    .map(|d| Item::on(d, target.clone(), Proof::Proven))
                    .collect(),
                allow: None,
                bounds: anyone,
                over: Vec::new(),
                account,
                managed_from,
            });
            for g in grants {
                let held = self.permissions(&g.role, &g.owner);
                let lifted = held
                    .iter()
                    .any(|p| lifts(p) && self.under(&g.scope, Kind::Bucket, p).contains(&target));
                if !lifted {
                    continue;
                }
                let holder = if self.anyone_on_bucket(g) {
                    Some(Identity::Credential("*".to_string()))
                } else {
                    self.holder(&g.member, &g.owner)
                };
                let revoke = Item::on(Deed::Revoke, guard.clone(), Proof::Proven);
                if let Some(d) = drafts
                    .iter_mut()
                    .chain(self.outside.drafts.iter_mut())
                    .find(|d| Some(&d.identity) == holder.as_ref())
                {
                    if !d.allow.contains(&revoke) {
                        d.allow.push(revoke);
                    }
                }
            }
        }
    }
}

/// The projects under each folder and organization of the grants ([`Reading::covered`]).
pub(super) struct Projects(Vec<(String, Vec<String>)>);

impl Projects {
    fn covers(&self, scope: &Scope<'_>, project: &str) -> bool {
        match scope {
            Scope::Projects(ps) => ps.iter().any(|p| p == project),
            Scope::Folder(_) | Scope::Organization(_) => {
                let key = format!("{scope:?}");
                self.0
                    .iter()
                    .any(|(k, ps)| *k == key && ps.iter().any(|p| p == project))
            }
            _ => false,
        }
    }
}
