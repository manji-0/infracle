//! What the state proves of a right that a policy of AWS gives, and what a Deny that the import does not read
//! whole may take away (docs/permission-questions.md, Decision 2).

use super::super::build::base_name;
use super::super::iam_sets::{Outside, Unread, Unseen};
use super::super::messaging::Dropped;
use super::super::proves::Proves;
use super::super::stores;
use super::{
    iam_actions, pass_role_only, Address, Condition, Declared, Effect, Grantee, Identity, Item,
    Match, Reading, RowReading, Statement, Statements, Target, Template, Who, ROWS,
};
use crate::terraform::skeleton::{Deed, Proof};
use std::collections::BTreeSet;

/// The deeds `can` asks about, or takes as a step (Decision 4).
const STEPS: [Deed; 4] = [Deed::Read, Deed::Write, Deed::Delete, Deed::Assume];

/// Whether a text of a policy holds a variable, which stands for a value of the request.
fn is_variable(text: &str) -> bool {
    text.contains("${")
}

/// `text` with each policy variable as a `*`.
fn widened(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("${") {
        out.push_str(before);
        out.push('*');
        rest = after.split_once('}').map_or("", |(_, r)| r);
    }
    out + rest
}

/// The resources a Deny may be on: a variable may stand for anything, and one that a `NotResource` names may
/// spare nothing.
fn reach(m: Option<&Match>) -> Option<Match> {
    Some(match m? {
        Match::Is(all) => Match::Is(all.iter().map(|p| widened(p)).collect()),
        Match::Not(all) => {
            let fixed = all.iter().filter(|p| !is_variable(p));
            Match::Not(fixed.cloned().collect())
        }
    })
}

/// Whether a statement is limited by the VPC or the endpoint of the request, `true` for one that names those it
/// does not hold for. The key is there only where the request comes through an endpoint, which the import does
/// not ask: `.from(Vpc)` says that it does.
fn by_endpoint(st: &Statement, negated: bool) -> bool {
    st.condition
        .iter()
        .flatten()
        .any(|c| c.key.starts_with("aws:sourcevpc") && c.operator.contains("Not") == negated)
}

impl Declared<'_> {
    /// The ARNs that whoever does the deed of `row` at work names, each a [`Template`]. All of them are needed:
    /// one that is left out is a part of the component that stays out of reach.
    fn at_work(&self, row: &iam_actions::Row) -> Vec<&str> {
        match row.reading {
            RowReading::Way(_) => {
                let ways = self.ways_of(row);
                match ways.iter().all(|w| w.also.is_empty()) {
                    true => ways.iter().map(|w| w.on.as_str()).collect(),
                    false => Vec::new(),
                }
            }
            // The index of a table holds what it projects.
            RowReading::Copies(types) if row.target == Target::Bucket => {
                let copies = self.copies_of(row.action, types).into_iter();
                copies
                    .map(|(t, _)| t)
                    .filter(|t| t.starts_with(self.arn))
                    .collect()
            }
            RowReading::Copies(_) if row.target != Target::Table => Vec::new(),
            RowReading::DbUser => Vec::new(),
            _ => vec![self.arn],
        }
    }

    /// Whether `m` names all of the component for `row`.
    fn is_whole(&self, row: &iam_actions::Row, m: Option<&Match>) -> bool {
        let on = self.at_work(row);
        let sure = m.is_none_or(|m| match m {
            Match::Is(_) => true,
            Match::Not(all) => !all.iter().any(|p| is_variable(p)),
        });
        let covers = |a: &&str| m.is_none_or(|m| m.covers_every(&Template(a), true));
        sure && !on.is_empty() && on.iter().all(covers)
    }

    /// Whether `m` names any part of it for `row`.
    fn is_touched(&self, row: &iam_actions::Row, m: Option<&Match>) -> bool {
        let Some(m) = m else {
            return true;
        };
        let some = |a: &str| m.covers_some(&Template(a), true);
        match row.reading {
            RowReading::Way(_) => self.ways_of(row).iter().any(|w| some(&w.on)),
            RowReading::Copies(types) => {
                let copies = self.copies_of(row.action, types);
                copies.iter().any(|(t, _)| some(t)) || some(self.arn)
            }
            _ => self.names(row.deed).into_iter().any(some),
        }
    }
}

impl<'p, 'a> Reading<'p, 'a> {
    /// Whether the row, whole, does its deed on `x`, as far as the state shows.
    fn row_proves(&self, row: &iam_actions::Row, x: &Declared<'_>) -> Proof {
        match row.target == x.target && x.acts(row.action) {
            true => row.proves.on(self.resource(x.address), self.ids),
            false => Proof::Assumed,
        }
    }

    /// Whether each condition of an `Allow` is read as it is.
    pub(super) fn is_read(&self, st: &Statement) -> bool {
        self.conditions(st).1.is_empty() && !by_endpoint(st, false)
    }

    /// Whether an `Allow` proves the deed of `row` on `x`. A deed that `can` never takes as a step counts as
    /// proven where the statement is read.
    pub(super) fn proof(&self, st: &Statement, row: &iam_actions::Row, x: &Declared<'_>) -> Proof {
        let read = Proof::when(self.is_read(st));
        if row.proves == Proves::NoStep {
            return read;
        }
        read.and(Proof::when(x.is_whole(row, st.resource.as_ref())))
            .and(self.row_proves(row, x))
    }

    /// Whether an `Allow` of every row of a deed on everything proves the deed on all: a kind of component may have
    /// no row that does the deed alone, but every role is assumed by one action.
    pub(super) fn pattern_proof(&self, st: &Statement, deed: Deed) -> Proof {
        let by_all = !matches!(deed, Deed::Read | Deed::Write | Deed::Delete);
        Proof::when(by_all && self.is_read(st))
    }

    /// The entries of a ceiling, each with what the state proves of it. A ceiling lets a deed through where
    /// it allows each action that does it, by one statement or several: the set may be allowed any one of them.
    pub(super) fn prove_ceiling(&self, items: Vec<Item>, statements: &[Statement]) -> Vec<Item> {
        let read: Vec<(&Statement, Vec<Condition>)> = statements
            .iter()
            .filter(|st| st.effect == Effect::Allow && !pass_role_only(st) && self.is_read(st))
            .map(|st| (st, self.conditions(st).0))
            .collect();
        let prove = |i: &Item| {
            let by = Statements(
                read.iter()
                    .filter(|(_, c)| c.is_empty() || *c == i.conditions)
                    .map(|(st, _)| *st)
                    .collect(),
            );
            let mut rows = ROWS
                .iter()
                .filter(|r| r.deed == i.deed && r.proves.ever())
                .peekable();
            match &i.target {
                Grantee::Pattern(_) => rows.all(|r| by.covers(r.action, "*")),
                Grantee::Decl(on) => {
                    let mut all = self.declared.iter();
                    let is = |x: &&Declared<'_>| *on == Identity::Resource(x.address.clone());
                    let Some(x) = all.find(is) else {
                        return false;
                    };
                    let mut rows = rows
                        .filter(|r| r.target == x.target && x.acts(r.action))
                        .peekable();
                    rows.peek().is_some()
                        && rows.all(|r| {
                            let on = x.at_work(r);
                            !on.is_empty()
                                && on.iter().all(|a| by.covers_every(r.action, &Template(a)))
                        })
                }
            }
        };
        items
            .into_iter()
            .map(|i| match STEPS.contains(&i.deed) {
                true => Item {
                    proof: Proof::when(prove(&i)),
                    ..i
                },
                false => i,
            })
            .collect()
    }

    /// What a Deny may deny whom it binds, beside what the import reads of it ([`Reading::doc_denies`]): each deed on
    /// each component of which some action that does it alone is denied on some part. `only`: the one component that
    /// a resource policy is about.
    pub(super) fn may_deny(
        &self,
        dropped: Dropped,
        st: &Statement,
        who: Who<'a>,
        only: Option<&Address>,
    ) -> Vec<Item> {
        if pass_role_only(st) {
            return Vec::new();
        }
        let (conditions, unread) = self.conditions(st);
        // One that names the endpoints it spares holds in their VPC too, for what does not go through them.
        let read = unread.is_empty() && !by_endpoint(st, true);
        let conditions = if read { conditions } else { Vec::new() };
        let on = reach(st.resource.as_ref());
        let covered = |r: &&iam_actions::Row| r.proves.ever() && st.action.covers(r.action, false);
        let rows: Vec<&iam_actions::Row> = ROWS.iter().filter(covered).collect();
        let mut out: BTreeSet<(Deed, Grantee)> = BTreeSet::new();
        for x in self.declared.iter() {
            if only.is_some_and(|o| o != x.address) {
                continue;
            }
            for r in &rows {
                if r.target == x.target && x.acts(r.action) && x.is_touched(r, on.as_ref()) {
                    let target = Identity::Resource(x.address.clone());
                    out.insert((r.deed, Grantee::Decl(target)));
                }
            }
        }
        out.extend(self.derived_touched(&st.action, on.as_ref(), only));
        let everything = only.is_none()
            && on.as_ref().is_none_or(|m| match m {
                Match::Is(all) => all.iter().any(|p| p == "*"),
                Match::Not(all) => all.is_empty(),
            });
        if everything {
            let whole = |d: &Deed| {
                let mut all = ROWS.iter().filter(|r| r.deed == *d && r.proves.ever());
                all.all(|r| st.action.covers(r.action, false))
            };
            let stars: Vec<Deed> = STEPS.into_iter().filter(whole).collect();
            out.retain(|(d, on)| !stars.contains(d) || self.is_beyond(who, on));
            let star = Grantee::Pattern("*".to_string());
            match stars.len() == STEPS.len() {
                true => {
                    out.insert((Deed::Any, star));
                }
                false => out.extend(stars.into_iter().map(|d| (d, star.clone()))),
            }
        }
        let made = out.into_iter().map(|(deed, target)| Item {
            conditions: conditions.clone(),
            ..dropped.on(deed, target)
        });
        made.collect()
    }

    /// Whether a pattern of `who` stops before the target: that of a set or of an account covers what is in
    /// its account, or in none.
    fn is_beyond(&self, who: Who<'a>, on: &Grantee) -> bool {
        let Grantee::Decl(on) = on else {
            return false;
        };
        let theirs = match on {
            Identity::Resource(a) => {
                let mut all = self.declared.iter();
                let x = all.find(|x| x.address == a);
                x.and_then(|x| Self::arn_account(x.arn))
            }
            // A derived set lives in an account of its own.
            _ => return true,
        };
        match (self.account_of(who), theirs) {
            (Some(mine), Some(theirs)) => mine != theirs,
            _ => false,
        }
    }

    /// Everything `who` may be denied, by something nobody has read.
    pub(super) fn may_deny_all(&self, dropped: Dropped, who: Who<'a>) -> Vec<Item> {
        let all = Statement {
            effect: Effect::Deny,
            ..super::iam::allow_everything()
        };
        self.may_deny(dropped, &all, who, None)
    }

    /// The deeds that some action alone does on `address`.
    fn deeds_on(&self, address: &Address) -> Vec<Deed> {
        let target = self.declared_at(address).target;
        let some = |d: &Deed| {
            let mut rows = ROWS.iter().filter(|r| r.deed == *d && r.target == target);
            rows.any(|r| r.proves.ever())
        };
        STEPS.into_iter().filter(some).collect()
    }

    /// The resource policy of `address` is not read, or its denies are not: it may deny anybody what is done on it.
    /// `outside`: nothing in the state holds one or would show it after a refresh, so that an account may say that
    /// there is none. Any other has a declaration of its own, which that does not settle.
    pub(super) fn doubt_policy(&mut self, dropped: Dropped, address: &Address, outside: bool) {
        let target = Grantee::Decl(Identity::Resource(address.clone()));
        let deeds = self.deeds_on(address);
        let declared = self.declared.iter().find(|d| d.address == address);
        let home = declared
            .and_then(|d| Self::arn_account(d.arn))
            .filter(|a| !a.is_empty());
        let unseen = match home {
            _ if !outside => Unseen::No,
            Some(home) => Unseen::In(vec![self.account(home)]),
            None => Unseen::Nowhere,
        };
        let (base, label) = match outside {
            true => (
                "UnreadPolicies".to_string(),
                "resource policies that the state does not show".to_string(),
            ),
            false => (
                format!("UnreadPolicyOf{}", base_name(self.resource(address))),
                format!("the policy of {address}, which the state should hold and is not read"),
            ),
        };
        self.outside.doubt(Unread {
            base,
            label,
            deny: deeds
                .into_iter()
                .map(|d| dropped.on(d, target.clone()))
                .collect(),
            bounds: vec![Grantee::Pattern("*".to_string())],
            over: Vec::new(),
            unseen,
        });
    }

    /// The functions and the build projects: an action writes them a resource policy, which the state shows
    /// only where it holds the resource for the whole of it ([`super::resource::ResourcePolicy::known`]).
    pub(super) fn doubt_unshown_policies(&mut self) {
        let all: Vec<&'a Address> = self
            .declared
            .iter()
            .filter(|d| d.target.hides_policy() && !self.policy_is_known(d.address))
            .map(|d| d.address)
            .collect();
        for address in all {
            let dropped = Dropped::without_note("no attribute of the resource holds its policy");
            let outside = super::resource::shows_no_policy(self.ids, self.resource(address));
            self.doubt_policy(dropped, address, outside);
        }
    }

    /// What a set may have that its resource does not show. A refresh writes every policy that a role has into its
    /// resource, those of other states too; the resource of a user holds none. It is a guardrail and no `deny` of the
    /// set, so that an `override` which says that there is none leaves each Deny that the state shows.
    pub(super) fn doubt_attachments(&mut self, set: &'a Address) {
        let r = self.resource(set);
        let shown = ["inline_policy", "managed_policy_arns"];
        if r.tf_type == "aws_iam_role" && shown.iter().all(|k| r.attrs.has(k)) {
            return;
        }
        let dropped = Dropped::without_note("a policy that another state attaches may hold a Deny");
        // Apart, since a refresh settles the one of a role and nothing but the user's word that of a user.
        let (base, label) = match r.tf_type == "aws_iam_role" {
            true => (
                "UnreadAttachmentsOfRoles",
                "policies of a role that its resource does not show",
            ),
            false => (
                "UnreadAttachmentsOfUsers",
                "policies that another state may attach to a user",
            ),
        };
        self.outside.doubt(Unread {
            base: base.to_string(),
            label: label.to_string(),
            deny: vec![dropped.on(Deed::Any, Grantee::Pattern("*".to_string()))],
            bounds: vec![Grantee::Decl(Identity::Resource(set.clone()))],
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    /// The trust policy of a role may deny what the import reads it as allowing.
    pub(super) fn doubt_trust(&mut self, dropped: Dropped, role: &Address) {
        let role = Grantee::Decl(Identity::Resource(role.clone()));
        self.outside.doubt(Unread {
            base: "UnreadTrusts".to_string(),
            label: "what trust policies hold that is not read".to_string(),
            deny: vec![dropped.on(Deed::Assume, role)],
            bounds: vec![Grantee::Pattern("*".to_string())],
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    /// What the state does not show of the keys of a component.
    pub(super) fn doubt_key(&mut self, dropped: Dropped, address: &Address) {
        let r = self.resource(address);
        let read = dropped.on(
            Deed::Read,
            Grantee::Decl(Identity::Resource(address.clone())),
        );
        self.outside.doubt(Unread {
            base: format!("UnreadKeyOf{}", base_name(r)),
            label: format!("the key that encrypts {address}, not in the state"),
            deny: vec![read],
            bounds: vec![Grantee::Pattern("*".to_string())],
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    /// Whether a reader of `x` in another account may need a key it cannot have: the key AWS manages for a service
    /// lets in the principals of its own account.
    pub(super) fn is_open_abroad(&self, x: &Declared<'_>) -> bool {
        let r = self.resource(x.address);
        x.target != Target::Secret || stores::has_customer_key(r, self.ids)
    }

    /// The guardrails that no state shows: one for the principals of each account, whose service control policies may
    /// deny them anything, and one over what is in it, for the principals of other accounts. An organization that the
    /// state holds whole settles both ([`Reading::is_settled`]).
    pub(super) fn doubt_guardrails(&mut self, homes: &[Option<Identity>]) {
        let mut accounts: BTreeSet<&'a str> = self.own.clone();
        accounts.extend(
            self.declared
                .iter()
                .filter_map(|d| Self::arn_account(d.arn)),
        );
        let named = |a: &&str| !a.is_empty() && !a.contains(['*', '?']);
        let derived = Outside::DERIVED;
        if accounts.iter().all(|a| !named(a)) && !homes.is_empty() {
            let dropped = Dropped::without_note("the state names no account of its sets");
            self.outside.doubt(Unread {
                base: "UnreadGuardrails".to_string(),
                label: "service control policies of the account, which the state does not name"
                    .to_string(),
                deny: vec![dropped.on(Deed::Any, Grantee::Pattern("*".to_string()))],
                bounds: vec![Grantee::Pattern("*".to_string())],
                over: Vec::new(),
                unseen: Unseen::Nowhere,
            });
        }
        for account in accounts.into_iter().filter(named) {
            if self.is_settled(account) {
                continue;
            }
            // A trace of one is no denial that no state shows.
            let traced = self.shows_a_guardrail(account);
            let unseen = |home: &Identity| match traced {
                true => Unseen::No,
                false => Unseen::In(vec![home.clone()]),
            };
            let dropped =
                Dropped::without_note("the organization of the account is not in the state");
            let any = || dropped.on(Deed::Any, Grantee::Pattern("*".to_string()));
            let home = self.account(account);
            let (scp, rcp) = (unseen(&home), unseen(&home));
            let abroad = homes.iter().any(|h| match h {
                Some(h) => *h != home && !matches!(h, Identity::Scope(k) if k == derived),
                None => true,
            });
            self.outside.doubt(Unread {
                base: "UnreadGuardrails".to_string(),
                label: format!("service control policies of {account}, not in the state"),
                deny: vec![any()],
                bounds: vec![Grantee::Decl(home.clone())],
                over: Vec::new(),
                unseen: scp,
            });
            if abroad {
                self.outside.doubt(Unread {
                    base: "UnreadGuardrails".to_string(),
                    label: format!("resource control policies of {account}, not in the state"),
                    deny: vec![any()],
                    bounds: vec![Grantee::Pattern("*".to_string())],
                    over: vec![home.clone()],
                    unseen: rcp,
                });
            }
        }
    }
}
