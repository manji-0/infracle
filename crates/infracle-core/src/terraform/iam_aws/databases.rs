//! How a set reaches a database without an action on it (docs/data-policies.md, Decisions 9 and 10):
//! by a secret that holds one of its logins, by a restored copy, and by the Data API, which logs in
//! with a secret its caller reads.

use super::super::build::base_name;
use super::super::iam_actions::Target;
use super::super::secrets::{self, login_label, Login};
use super::resource::{principals_of, Named};
use super::*;

/// The action that runs SQL on an Aurora cluster with the login a secret holds.
pub(super) const DATA_API: &str = "rds-data:ExecuteStatement";
const GET: &str = "secretsmanager:GetSecretValue";
/// Who writes the policy of a secret lets a principal of its own read it.
const SHARE: &str = "secretsmanager:PutResourcePolicy";
const CREATE: &str = "secretsmanager:CreateSecret";
const CONNECT: &str = "rds-db:connect";

/// The set of who logs in to a restored copy of a database (Decision 10): it reads what the database
/// holds, and exists once some set restores it.
pub(super) struct DbCopy<'a> {
    of: &'a Resource,
    identity: Identity,
    base: String,
    label: String,
    account: Option<&'a str>,
    /// `arn:<partition>:<service>:<region>:<account>` for a service, by [`DbCopy::arn`].
    partition: &'a str,
    region: &'a str,
    /// A restore may ask RDS to keep the copy's password in a secret: "Applies to RDS for Oracle
    /// only", so for Oracle, or an engine the state does not name. RDS Custom has no such secret.
    managed_at_restore: bool,
    /// What the copies someone may make are: instances, clusters.
    instances: bool,
    clusters: bool,
    creators: BTreeSet<Identity>,
    /// Some set may restore it and let RDS keep the copy's password in a new secret.
    kept: bool,
    callers: BTreeSet<Identity>,
    /// Someone may restore it or open a copy who has no login of the database itself.
    notable: bool,
}

impl<'a> DbCopy<'a> {
    fn arn(&self, service: &str, resource: &str) -> String {
        format!(
            "arn:{}:{service}:{}:{}:{resource}",
            self.partition,
            self.region,
            self.account.unwrap_or("?*")
        )
    }

    /// The requests that open a copy on their own: a new master password, of the copy or of a tenant
    /// database in it, or a login by IAM.
    fn open(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if self.instances {
            out.push(("rds:ModifyDBInstance", self.arn("rds", "db:?*")));
            if may_have_tenants(self.of) {
                out.push(("rds:ModifyTenantDatabase", self.arn("rds", "db:?*")));
            }
        }
        if self.clusters {
            out.push(("rds:ModifyDBCluster", self.arn("rds", "cluster:?*")));
        }
        out.push((CONNECT, self.arn("rds-db", "dbuser:?*/?*")));
        out
    }

    /// The secret RDS would make for the copy, for an engine whose restore makes one.
    fn secret(&self) -> Option<String> {
        self.managed_at_restore
            .then(|| self.arn("secretsmanager", "secret:rds!?*"))
    }
}

/// Whether an RDS instance may hold tenant databases: an RDS for Oracle CDB whose state does not say
/// it is in the single-tenant configuration, or an engine the state does not name. To convert a
/// single-tenant one takes `rds:ModifyDBInstance`, which gives the database on its own.
pub(super) fn may_have_tenants(r: &Resource) -> bool {
    let cdb = |e: &str| e.starts_with("oracle") && e.ends_with("-cdb");
    r.tf_type == "aws_db_instance"
        && r.attrs.flag("multi_tenant") != Some(false)
        && r.attrs.text("engine").is_none_or(cdb)
}

/// Whether the resources of a statement name a database user of a resource id that does not exist
/// yet: AWS chooses the id, so one written out is another database's.
fn names_new_id(m: Option<&Match>) -> bool {
    let Some(Match::Is(patterns)) = m else {
        return true;
    };
    patterns.iter().any(|p| match p.split_once("dbuser:") {
        Some((_, rest)) => rest
            .split('/')
            .next()
            .unwrap_or_default()
            .contains(['*', '?']),
        None => p.contains('*'),
    })
}

impl<'a> Reading<'_, 'a> {
    // ---- restored copies -----------------------------------------------------------------------------

    /// The copies some set may restore, before any statement is read.
    pub(super) fn find_copies(&mut self, principals: &[&'a Resource], policies: &[Vec<Policy>]) {
        let restores: Vec<&iam_actions::Row> = ROWS
            .iter()
            .filter(|r| r.target == Target::DatabaseCopy)
            .collect();
        let mut out = Vec::new();
        for d in self
            .declared
            .iter()
            .filter(|d| d.target == Target::Database)
        {
            let r = self.resource(d.address);
            let account = Self::arn_account(d.arn);
            let parts: Vec<&'a str> = d.arn.split(':').collect();
            let label = format!("a restored copy of {}", d.address);
            let mut copy = DbCopy {
                of: r,
                identity: Identity::Credential(label.clone()),
                base: format!("{}Copy", base_name(r)),
                label,
                account,
                partition: parts.get(1).copied().unwrap_or("aws"),
                region: parts.get(3).copied().unwrap_or("?*"),
                managed_at_restore: r
                    .attrs
                    .text("engine")
                    .is_none_or(|e| e.starts_with("oracle")),
                instances: false,
                clusters: false,
                creators: BTreeSet::new(),
                kept: false,
                callers: BTreeSet::new(),
                notable: false,
            };
            let secret = copy.secret();
            for (i, p) in principals.iter().enumerate() {
                // RDS has no policy of its own that lets another account restore.
                let mine = p.arn().and_then(Self::arn_account);
                if account.is_some() && mine.is_some() && account != mine {
                    continue;
                }
                let allows = || {
                    let own = policies[i].iter().flat_map(|x| &x.statements);
                    own.filter(|st| st.effect == Effect::Allow && !pass_role_only(st))
                };
                for st in allows() {
                    for row in &restores {
                        let RowReading::Copies(types) = row.reading else {
                            continue;
                        };
                        let by = Statements(vec![st]);
                        let some = d
                            .copies_of(row.action, types)
                            .iter()
                            .any(|(t, _)| by.covers_some(row.action, &Template(t)));
                        if some {
                            copy.creators.insert(Identity::Resource(p.address.clone()));
                            copy.notable |= !secrets::logs_in(st, r);
                            let instance = row.action.starts_with("rds:RestoreDBInstance");
                            copy.instances |= instance;
                            copy.clusters |= !instance;
                        }
                    }
                }
                let creator = copy
                    .creators
                    .contains(&Identity::Resource(p.address.clone()));
                copy.kept |= creator
                    && secret.as_ref().is_some_and(|t| {
                        allows().any(|st| Statements(vec![st]).covers_some(CREATE, &Template(t)))
                    });
            }
            // Behind a limit, a set that is granted everything may still restore a copy.
            if !secrets::unlimited(self.ids, account) {
                copy.instances = true;
                copy.clusters = true;
            } else if copy.creators.is_empty() {
                continue;
            }
            out.push(copy);
        }
        self.copies = out;
    }

    /// The assumes of the copies an `Allow` gives.
    pub(super) fn opens_copies(
        &mut self,
        st: &Statement,
        who: Who<'a>,
        conditions: &[Condition],
    ) -> Vec<Item> {
        let mine = self.account_of(who);
        let by = Statements(vec![st]);
        let ceiling = self.in_ceiling;
        let mut out = Vec::new();
        for c in &mut self.copies {
            if c.account.is_some() && mine.is_some() && c.account != mine {
                continue;
            }
            let direct = c.open().iter().any(|(action, t)| {
                by.covers_some(action, &Template(t))
                    && (*action != CONNECT || names_new_id(st.resource.as_ref()))
            });
            // What a ceiling leaves open says nothing of who makes the secret: the set may be granted
            // the rest.
            let made = ceiling || who.set().is_none() || c.kept;
            let secret = made
                && c.secret().is_some_and(|t| {
                    [GET, SHARE]
                        .iter()
                        .any(|a| by.covers_some(a, &Template(&t)))
                });
            if !direct && !secret {
                continue;
            }
            if let Some(set) = who.set() {
                c.callers.insert(Identity::Resource(set.clone()));
                c.notable |= !secrets::logs_in(st, c.of);
            }
            out.push(Item {
                deed: Deed::Assume,
                target: Grantee::Decl(c.identity.clone()),
                conditions: conditions.to_vec(),
            });
        }
        out
    }

    /// The assumes of the copies `by` denies: every way to open one is covered.
    pub(super) fn copies_denied(&self, by: &Statements<'_>) -> Vec<(Deed, Grantee)> {
        self.copies
            .iter()
            .filter(|c| {
                let direct = c
                    .open()
                    .iter()
                    .all(|(action, t)| by.covers_every(action, &Template(t)));
                direct
                    && c.secret().is_none_or(|t| {
                        [GET, SHARE]
                            .iter()
                            .all(|a| by.covers_every(a, &Template(&t)))
                    })
            })
            .map(|c| (Deed::Assume, Grantee::Decl(c.identity.clone())))
            .collect()
    }

    /// Lets the sets that may be granted everything restore a copy and open it, where a limit keeps
    /// the grant from the database itself.
    pub(super) fn copies_of_granted(&mut self, granted: &[(Identity, Option<String>)]) {
        for c in &mut self.copies {
            if secrets::unlimited(self.ids, c.account) {
                continue;
            }
            for (set, account) in granted {
                if c.account.is_none() || account.is_none() || account.as_deref() == c.account {
                    c.creators.insert(set.clone());
                    c.callers.insert(set.clone());
                    c.notable = true;
                }
            }
        }
    }

    /// The account of the database a copy is of.
    pub(super) fn copied_account(&self, identity: &Identity) -> Option<&'a str> {
        self.copies
            .iter()
            .find(|c| &c.identity == identity)
            .and_then(|c| c.account)
    }

    /// Writes the copies. One that only sets with a login of the database itself may restore or open
    /// adds nothing.
    pub(super) fn write_copies(&mut self, drafts: &mut Vec<Draft>) {
        for c in std::mem::take(&mut self.copies) {
            let adds = c.notable || !secrets::unlimited(self.ids, c.account);
            if c.creators.is_empty() || !adds {
                let target = Grantee::Decl(c.identity.clone());
                let kept = |i: &Item| i.target != target;
                for d in drafts.iter_mut().chain(&mut self.outside.drafts) {
                    d.allow.retain(kept);
                    d.deny.retain(kept);
                    for doc in &mut d.docs {
                        doc.allow.retain(kept);
                        doc.deny.retain(kept);
                    }
                }
                for g in &mut self.outside.guards {
                    g.deny.retain(kept);
                    if let Some(allow) = &mut g.allow {
                        allow.retain(kept);
                    }
                }
                continue;
            }
            self.notes.add(
                &c.of.address,
                if c.managed_at_restore {
                    "who may restore a copy of it is known, and whether a copy exists is not: a set \
                     that may reset the password of one, connect to one or read the secret RDS makes \
                     for one is read as reading the database"
                } else {
                    "who may restore a copy of it is known, and whether a copy exists is not: a set \
                     that may reset the password of one or connect to one is read as reading the \
                     database"
                },
            );
            let mut draft = Draft::new(
                c.identity,
                c.base,
                c.label,
                Some(c.callers.into_iter().collect()),
            );
            draft.allow = vec![Item::on(
                Deed::Read,
                Identity::Resource(c.of.address.clone()),
            )];
            draft.created_by = c.creators.into_iter().collect();
            draft.account = Some(self.derived_home());
            drafts.push(draft);
        }
    }

    // ---- the Data API -----------------------------------------------------------------------------------

    /// The sets whose own calls of the Data API have a login: "Data API transparently calls Secrets
    /// Manager, which allows (or denies) the user's request for the secret".
    pub(super) fn find_data_api(&mut self, principals: &[&'a Resource], policies: &[Vec<Policy>]) {
        let clusters: Vec<&'a Address> = self
            .declared
            .iter()
            .filter(|d| d.target == Target::Database && !d.db_instance)
            .map(|d| d.address)
            .collect();
        for cluster in clusters {
            let holders: Vec<&'a Address> = self
                .declared
                .iter()
                .filter(|d| d.target == Target::Secret && self.unlocks.opens(d.address, cluster))
                .map(|d| d.address)
                .collect();
            for (i, p) in principals.iter().enumerate() {
                let own = policies[i].iter().flat_map(|x| &x.statements).any(|st| {
                    st.effect == Effect::Allow
                        && !pass_role_only(st)
                        && st.action.covers(GET, false)
                        && self.may_name_login(st.resource.as_ref(), &holders)
                });
                let named = holders.iter().any(|s| {
                    self.policy_statements(s).iter().any(|(_, st)| {
                        st.effect == Effect::Allow
                            && st.action.covers(GET, false)
                            && principals_of(st).iter().any(|x| match self.named(x) {
                                Named::Anyone => true,
                                Named::Principal { of, .. } => of.address == p.address,
                                _ => false,
                            })
                    })
                });
                if own || named {
                    let only_outside = !named
                        && holders.iter().all(|s| {
                            let names = self.declared_at(s).names(Deed::Read);
                            !policies[i].iter().flat_map(|x| &x.statements).any(|st| {
                                let by = Statements(vec![st]);
                                st.effect == Effect::Allow
                                    && names.iter().any(|a| by.covers_some(GET, &Template(a)))
                            })
                        });
                    let calls = policies[i]
                        .iter()
                        .flat_map(|x| &x.statements)
                        .any(|st| st.effect == Effect::Allow && st.action.covers(DATA_API, false));
                    // Which secret the caller names is not known, so what limits the read of one takes
                    // nothing away.
                    let limited = p.attrs.text("permissions_boundary").is_some()
                        || policies[i].iter().flat_map(|x| &x.statements).any(|st| {
                            st.action.covers(GET, false)
                                && (st.effect == Effect::Deny
                                    || st.condition.iter().flatten().next().is_some())
                        });
                    if calls && limited {
                        self.notes.add(
                            &p.address,
                            format!(
                                "a Deny, a condition or a permissions boundary on {GET} is not read for \
                                 {DATA_API} on {cluster}, which stays allowed"
                            ),
                        );
                    }
                    if only_outside && calls {
                        self.notes.add(
                            &p.address,
                            format!(
                                "it may read a secret that is not in the state, which may hold a \
                                 login of {cluster}; read as having one for {DATA_API}"
                            ),
                        );
                    }
                    self.data_api.insert((&p.address, cluster));
                }
            }
        }
    }

    /// Whether the resources of an `Allow` of `GetSecretValue` may name a secret that holds a login of
    /// a cluster: one of `holders`, or one that is not in the state.
    fn may_name_login(&self, m: Option<&Match>, holders: &[&'a Address]) -> bool {
        let Some(Match::Is(patterns)) = m else {
            return true;
        };
        let secrets: Vec<&Declared<'a>> = self
            .declared
            .iter()
            .filter(|d| d.target == Target::Secret)
            .collect();
        patterns.iter().any(|p| {
            let one = Match::Is(vec![p.clone()]);
            let some = |t: &str| one.covers_some(&Template(t), true);
            if !some("arn:?*:secretsmanager:?*:?*:secret:?*") {
                return false;
            }
            if holders.iter().any(|h| {
                self.declared_at(h)
                    .names(Deed::Read)
                    .iter()
                    .any(|a| some(a))
            }) {
                return true;
            }
            // A name that is one secret of the state, written out or with its six random characters
            // left open, is no other secret.
            let front = p.strip_suffix("-??????").unwrap_or(p);
            let known = !front.contains(['*', '?'])
                && secrets.iter().flat_map(|d| d.names(Deed::Read)).any(|a| {
                    a == p
                        || (front != p && a.len() > 7 && a.is_char_boundary(a.len() - 7))
                            && &a[..a.len() - 7] == front
                });
            !known
        })
    }

    // ---- logins ------------------------------------------------------------------------------------------

    /// Writes what each secret unlocks, and the login of each database some secret does. A login lives
    /// in an account of its own, so that no pattern of an administrator matches it.
    pub(super) fn write_logins(&mut self, drafts: &mut Vec<Draft>) {
        let unlocks = std::mem::take(&mut self.unlocks);
        let names = self.p.names_of_resources();
        for (address, text) in &unlocks.notes {
            self.notes.add(address, text.clone());
        }
        let identity = |l: &Login| match l {
            Login::Database(a) => Identity::Credential(login_label(a)),
            Login::User(a) => Identity::Resource(a.clone()),
        };
        let declared = |l: &&Login| match l {
            Login::Database(a) => names.contains_key(a),
            Login::User(_) => true,
        };
        let mut some = false;
        for (secret, held) in &unlocks.secrets {
            let Some(name) = names.get(secret) else {
                continue;
            };
            some = true;
            let proven = held
                .proven
                .iter()
                .filter(declared)
                .map(|l| (identity(l), true));
            let assumed: Vec<&Login> = held.assumed.iter().filter(declared).collect();
            if !assumed.is_empty() {
                let who: Vec<String> = assumed
                    .iter()
                    .map(|l| match l {
                        Login::Database(a) => login_label(a),
                        Login::User(a) => a.to_string(),
                    })
                    .collect();
                let why: Vec<&str> = held.why.iter().map(String::as_str).collect();
                self.notes.add(
                    secret,
                    format!(
                        "what it unlocks is not proved ({}), so whoever reads it is read as holding \
                         {}; if it holds none of them, write `override {} {{ unlocks: [] }}`",
                        why.join("; "),
                        who.join(", "),
                        name.as_str()
                    ),
                );
            }
            let sets: Vec<(Identity, bool)> = proven
                .chain(assumed.into_iter().map(|l| (identity(l), false)))
                .collect();
            if !sets.is_empty() {
                self.outside
                    .unlocks
                    .push((Identity::Resource(secret.clone()), sets));
            }
        }
        for db in unlocks.databases() {
            if !names.contains_key(db) {
                continue;
            }
            let base = format!("{}Login", base_name(self.resource(db)));
            let mut d = Draft::new(
                Identity::Credential(login_label(db)),
                base,
                login_label(db),
                Some(Vec::new()),
            );
            let on = Identity::Resource(db.clone());
            d.allow = vec![Item::on(Deed::Read, on.clone()), Item::on(Deed::Write, on)];
            d.account = Some(self.derived_home());
            drafts.push(d);
        }
        if some {
            for d in self
                .declared
                .iter()
                .filter(|d| d.target == Target::Database)
            {
                self.notes.add(
                    d.address,
                    "a user made in it with SQL is in no state, so a secret that holds only such a \
                     user's password is read as unlocking nothing here",
                );
            }
        }
    }
}
