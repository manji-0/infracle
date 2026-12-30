//! Who a policy or a right of an AWS state lets call a function or send to a queue or a topic, read in one way for all
//! of them (docs/callers.md, Senders of queues and topics). What the state shows of somebody and does not say whom it is,
//! is a trace: a check would say `met` over one that is left out.

use super::super::compute_aws;
use super::super::iam::Condition;
use super::super::iam_actions::Target;
use super::super::iam_aws;
use super::calls::{self, is_account, is_strict, HOW};
use super::*;
use std::collections::BTreeMap;

/// What the state shows of the callers of each function without a permission: sources of events, subscriptions, target
/// groups and what names the function.
pub(super) type Traces<'a> = BTreeMap<&'a Address, BTreeSet<String>>;

/// A policy of the state whose holder is not in it: of a group, whose members it may not show, or attached to a role of
/// another state.
pub(super) struct Loose {
    pub owner: String,
    pub statements: Vec<Statement>,
}

/// Who may put something in one way in: a queue, a topic, the calls of a function or a URL.
#[derive(Default)]
pub(in super::super) struct Way<'a> {
    pub senders: Senders<'a>,
    /// Those of the parts that the state does not prove.
    pub assumed: takers::Assumed<'a>,
    /// What the state shows of senders it does not name.
    pub traces: BTreeSet<String>,
}

impl<'a> Way<'a> {
    pub(in super::super) fn take(&mut self, more: Way<'a>) {
        self.senders.all |= more.senders.all;
        self.senders.outside.extend(more.senders.outside);
        self.traces.extend(more.traces);
        for part in more.senders.parts {
            let known = self.senders.parts.contains(part) && !self.assumed.contains_key(part);
            self.senders.parts.insert(part);
            match more.assumed.get(part) {
                None => {
                    self.assumed.remove(part);
                }
                Some(by) if !known => {
                    let mine = self.assumed.entry(part).or_default();
                    mine.extend(by.iter().cloned());
                }
                Some(_) => {}
            }
        }
    }

    /// Whether `sendersUnread` is written.
    pub(in super::super) fn is_unread(&self) -> bool {
        !self.traces.is_empty() && !self.senders.all
    }

    /// `sendersAll`, or the senders with `sendersUnread` beside them where the state shows more.
    pub(in super::super) fn fields(&self) -> Vec<Field> {
        let unread = self.is_unread().then_some(Field::SendersUnread);
        std::iter::once(self.senders.field())
            .chain(unread)
            .collect()
    }
}

/// What a policy is asked for: the function, the queue or the topic, and what one does to it, as a note says it.
pub(super) struct Subject<'a> {
    pub at: &'a Resource,
    pub verb: &'static str,
}

/// Whom one `Allow` lets in.
#[derive(Default)]
pub(super) struct Found<'a> {
    pub way: Way<'a>,
    /// The topics of the state that it is for, which are the way in.
    pub topics: Vec<usize>,
}

pub(super) struct Reader<'p, 's, 'a> {
    pub p: &'p Pass<'a>,
    pub ids: &'a Ids<'a>,
    pub takers: &'s Takers<'a>,
    /// The topics by ARN, with their place among the channels.
    pub topics: HashMap<&'a str, usize>,
    pub apis: &'s super::apis::Apis<'a>,
}

impl<'a> Reader<'_, '_, 'a> {
    /// The roles and the users of the state that hold some action that `is_on` picks, each with its statements.
    pub(super) fn holders(
        &self,
        iam: &mut Iam<'a>,
        is_on: impl Fn(&Statement) -> bool,
    ) -> Vec<(&'a Resource, Vec<Statement>)> {
        let quiet = &mut Notes::default();
        let all = self.ids.of_types(&["aws_iam_role", USER]);
        let read = all.into_iter().map(|r| {
            iam.load(r, quiet);
            let own = &iam.read[&r.address];
            let statements = own.iter().flat_map(|p| &p.statements);
            let mut statements: Vec<Statement> =
                statements.filter(|st| is_on(st)).cloned().collect();
            if own.iter().any(|p| p.unread) {
                // One that is not read may allow it.
                statements.push(iam::allow_everything());
            }
            (r, statements)
        });
        let allows =
            |(_, own): &(_, Vec<Statement>)| own.iter().any(|st| st.effect == Effect::Allow);
        read.filter(allows).collect()
    }

    /// The policies that no role and no user of the state shows to be its own.
    pub(super) fn loose(&self, iam: &Iam<'a>, is_on: impl Fn(&Statement) -> bool) -> Vec<Loose> {
        let ids = self.ids;
        let mut out: Vec<(String, Vec<Statement>)> = Vec::new();
        let read = |text: Option<&str>| match text.map(iam::statements) {
            Some(Ok(list)) => list,
            // One that is not read may allow it.
            _ => vec![iam::allow_everything()],
        };
        let of_role = |r: &Resource| {
            let role = r.attrs.text("role");
            role.is_some_and(|n| !iam.names.roles(n, None).is_empty())
        };
        for r in ids.of_type("aws_iam_role_policy") {
            if !of_role(r) {
                out.push((r.address.to_string(), read(r.attrs.text("policy"))));
            }
        }
        for ty in ["aws_iam_user_policy", "aws_iam_group_policy"] {
            for r in ids.of_type(ty) {
                out.push((r.address.to_string(), read(r.attrs.text("policy"))));
            }
        }
        for r in ids.of_type("aws_ssoadmin_permission_set_inline_policy") {
            out.push((r.address.to_string(), read(r.attrs.text("inline_policy"))));
        }
        for (ty, key) in [
            ("aws_iam_role_policy_attachment", "policy_arn"),
            ("aws_iam_user_policy_attachment", "policy_arn"),
            ("aws_iam_group_policy_attachment", "policy_arn"),
            ("aws_iam_policy_attachment", "policy_arn"),
            (
                "aws_ssoadmin_managed_policy_attachment",
                "managed_policy_arn",
            ),
        ] {
            for r in ids.of_type(ty) {
                let mine = ty == "aws_iam_role_policy_attachment" && of_role(r);
                let shared = ty == "aws_iam_policy_attachment"
                    && r.attrs.texts("groups").is_empty()
                    && r.attrs.texts("users").is_empty()
                    && r.attrs
                        .texts("roles")
                        .iter()
                        .all(|n| !iam.names.roles(n, None).is_empty());
                if mine || shared {
                    continue;
                }
                let arn = r.attrs.text(key).unwrap_or_default();
                let statements = match iam.customer.get(arn) {
                    Some(c) => read(c.attrs.text("policy")),
                    None => iam_aws::managed_doc(ids, arn).statements(),
                };
                out.push((r.address.to_string(), statements));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter()
            .map(|(owner, statements)| Loose {
                owner,
                statements: statements.into_iter().filter(|st| is_on(st)).collect(),
            })
            .filter(|l| l.statements.iter().any(|st| st.effect == Effect::Allow))
            .collect()
    }

    /// Adds the parts that act as the role or the user `r`, and says who else may.
    pub(super) fn add(&self, r: &'a Resource, verb: &str, way: &mut Way<'a>) {
        let mut all = self.takers.iter();
        let by = all.find(|(t, _)| t.address == r.address);
        let by = by.map_or(&[][..], |(_, by)| by.as_slice());
        takers::add(by, &mut way.senders.parts, &mut way.assumed);
        let traces = &mut way.traces;
        let at = &r.address;
        if r.tf_type == USER {
            traces.insert(format!("whoever holds a login of {at} may {verb} it"));
        } else if by.is_empty() {
            traces.insert(format!(
                "{at} may {verb} it, and no part of the state is all who take it"
            ));
        } else if let Some(who) = self.takes_too(r, by) {
            traces.insert(format!("{at} may {verb} it, and {who}"));
        }
    }

    /// Who may act as the role beside the parts `by` that do, as far as its trust says.
    fn takes_too(&self, role: &Resource, by: &[Taker<'a>]) -> Option<String> {
        for t in by {
            let compute = self.p.compute.get(t.part);
            if compute.is_some_and(|c| c.target == Target::StateMachine) {
                return Some(format!("whoever starts {} makes it do so", t.part));
            }
        }
        let trust = role.attrs.text("assume_role_policy").map(iam::statements);
        let Some(Ok(trust)) = trust else {
            return Some("its trust is not read".to_string());
        };
        let types: Vec<&str> = by.iter().map(|t| t.part.tf_type()).collect();
        for st in trust.iter().filter(|st| st.effect == Effect::Allow) {
            let Principal::Object {
                aws,
                service,
                federated,
                canonical,
            } = &st.principal
            else {
                return Some("its trust lets anybody take it".to_string());
            };
            let of_part = |s: &&String| {
                let s = s.strip_suffix(".cn").unwrap_or(s);
                let mut all = types.iter();
                all.any(|ty| compute_aws::services_of(ty).contains(&s))
            };
            let of_pod = |f: &&String| {
                let mut all = by.iter();
                all.any(|t| matches!(&t.by, Identity::Credential(l) if l == *f))
            };
            let mut others = aws.iter().flatten().chain(canonical);
            let mut others = others
                .next()
                .or_else(|| service.iter().find(|s| !of_part(s)));
            others = others.or_else(|| federated.iter().find(|f| !of_pod(f)));
            if let Some(who) = others {
                return Some(format!("its trust lets {who} take it"));
            }
        }
        None
    }

    /// Whom an `Allow` of the policy of `f` names.
    pub(super) fn principals(
        &self,
        st: &Statement,
        owner: &str,
        of: &Subject<'a>,
        notes: &mut Notes,
    ) -> Found<'a> {
        let mut out = Found::default();
        let (at, verb) = (of.at, of.verb);
        let home = at.arn().and_then(|a| a.split(':').nth(4)).unwrap_or("");
        let Principal::Object {
            aws,
            service,
            federated,
            canonical,
        } = &st.principal
        else {
            self.anyone(st, owner, of, &mut out, notes);
            return out;
        };
        for who in aws.iter().flatten() {
            let account = account_of(who);
            if who == "*" {
                self.anyone(st, owner, of, &mut out, notes);
            } else if !is_account(account) {
                out.way
                    .traces
                    .insert(format!("{owner} lets {who} {verb} it"));
            } else if account != home {
                let account = Identity::Account(account.to_string());
                out.way.senders.outside.insert(account);
            } else if who != account && !who.ends_with(":root") {
                // The account itself hands the right on to the policies of its roles, which are read.
                let mut all = self.ids.of_types(&["aws_iam_role", USER]).into_iter();
                let named = all.find(|r| {
                    let arn = r.arn();
                    arn.is_some_and(|a| a == who || is_session_of(who, a))
                });
                match named {
                    Some(r) => self.add(r, verb, &mut out.way),
                    None => {
                        let trace = format!("{owner} lets {who} {verb} it");
                        out.way.traces.insert(trace);
                    }
                }
            }
        }
        for who in service {
            self.service(st, Some(who), owner, of, &mut out, notes);
        }
        for who in federated.iter().chain(canonical) {
            out.way
                .traces
                .insert(format!("{owner} lets {who} {verb} it"));
        }
        if aws.is_none() && service.is_empty() && federated.is_empty() && canonical.is_empty() {
            out.way.traces.insert(format!(
                "{owner} names whom it lets {verb} it in no way that is read"
            ));
        }
        out
    }

    fn anyone(
        &self,
        st: &Statement,
        owner: &str,
        of: &Subject<'a>,
        out: &mut Found<'a>,
        notes: &mut Notes,
    ) {
        if for_services(st) {
            self.service(st, None, owner, of, out, notes);
            return;
        }
        out.way.senders.all = true;
        let keys: Vec<String> = st.condition_keys().into_iter().flatten().collect();
        let unread = keys.iter().map(String::as_str);
        let unread: Vec<&str> = unread.filter(|k| !HOW.contains(k)).collect();
        if !unread.is_empty() {
            notes.beside(
                owner,
                format!(
                    "the condition on {} is not read; read as letting anyone {} {}",
                    unread.join(", "),
                    of.verb,
                    of.at.address
                ),
            );
        }
    }

    /// An `Allow` for a service, or for anyone on behalf of a resource. The resource of the state that it names is the way
    /// in. "If you grant permission to a service principal without specifying the source, other accounts could
    /// potentially configure resources in their account to invoke your Lambda function" (AddPermission).
    fn service(
        &self,
        st: &Statement,
        service: Option<&str>,
        owner: &str,
        of: &Subject<'a>,
        out: &mut Found<'a>,
        notes: &mut Notes,
    ) {
        let who = service.unwrap_or("an AWS service");
        let (at, verb) = (of.at, of.verb);
        let narrows = |c: &&Condition| is_strict(c) && !c.values.iter().any(|v| v == "*");
        let strict: Vec<&Condition> = st.condition.iter().flatten().filter(narrows).collect();
        let (sources, others): (Vec<&Condition>, Vec<&Condition>) =
            strict.into_iter().partition(|c| c.key == "aws:sourcearn");
        let mut open = sources.is_empty() && others.is_empty();
        let trace = format!("{owner} lets {who} {verb} it");
        if sources.is_empty() && !others.is_empty() {
            out.way.traces.insert(trace.clone());
        }
        for source in sources.first().iter().flat_map(|c| &c.values) {
            let is =
                |name: &str| service.is_none_or(|s| s.strip_suffix(".cn").unwrap_or(s) == name);
            let account = source.split(':').nth(4).unwrap_or("");
            let wild = |t: &str| t.contains(['*', '?']);
            let of_any = source.starts_with("arn:") || source.starts_with(['*', '?']);
            if others.is_empty() && of_any && wild(source) && (account.is_empty() || wild(account))
            {
                open = true;
            } else if let (true, Some(topic)) = (
                // A topic delivers to no topic.
                is("sns.amazonaws.com") && at.tf_type != "aws_sns_topic",
                self.topics.get(source.as_str()).copied(),
            ) {
                out.topics.push(topic);
            } else if is("elasticloadbalancing.amazonaws.com") && self.is_carried(source, at) {
                // The load balancer of the state calls it, by the target group that it fulfils.
            } else if is("apigateway.amazonaws.com")
                && (at.tf_type != "aws_lambda_function" || calls::is_direct(st))
                && self.apis.deliver(source, &at.address)
            {
                // The API of the state calls it, by the channel of its routes. It calls by no URL.
            } else {
                out.way.traces.insert(format!("{trace} for {source}"));
            }
        }
        if open {
            out.way.senders.all = true;
            notes.beside(
                owner,
                format!(
                    "it lets {who} {verb} {} for a resource of any account; read as letting anyone {verb} it",
                    at.address
                ),
            );
        }
    }

    /// Whether a load balancer of the state forwards to the target group, and the function is in it.
    fn is_carried(&self, group: &str, f: &Resource) -> bool {
        let mut groups = self.ids.of_type("aws_lb_target_group").iter();
        let Some(tg) = groups.find(|t| t.arn() == Some(group)) else {
            return false;
        };
        let calling = f
            .arn()
            .map(|a| super::super::registry::target_groups_calling(a, self.ids));
        self.p.is_forwarded_to(&tg.address) && calling.is_some_and(|all| all.contains(&&tg.address))
    }
}
