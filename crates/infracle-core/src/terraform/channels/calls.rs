//! Who may call the functions of an AWS state (docs/callers.md, Decision 5). A call is a message, and its way in a
//! channel: one for whoever may call the function by a permission, `<Function>Calls`, which no resource backs, and one
//! for each URL. The roles and the users of the state, the accounts outside it and everybody are its senders, as those
//! of a queue. What the state shows of a caller and does not say whom it is, is a trace, and the channel is then
//! `sendersUnread`: no trace may be left out, since a check would say `met` over it.

use super::super::compute_aws::some_of;
use super::super::iam::{Condition, Match, Template};
use super::super::iam_actions::{Reading, Row, Target, ROWS};
use super::super::iam_aws::resource::{is_part_of, policy_of};
use super::super::skeleton::Deed;
use super::super::state::{Attr, Attrs, State};
use super::who::{Loose, Reader, Subject, Traces, Way};
use super::*;
use std::collections::BTreeMap;

/// The type of the resource that [`complete`] adds for the calls of a function.
pub(in super::super) const CALLS: &str = "aws_lambda_function_calls";
pub(in super::super) const URL: &str = "aws_lambda_function_url";
const FUNCTION: &str = "aws_lambda_function";
/// The attribute of both that holds the address of the function.
const OF: &str = "the function it calls";

/// The state with what the calls of its functions need: a resource for those of each, under the ARN of the function,
/// and the ARN of each URL, which is on the function or on an alias. `None`: it holds no function.
pub(in super::super) fn complete(state: &State) -> Option<State> {
    let is_function = |r: &&Resource| r.tf_type == FUNCTION && !r.is_data() && r.arn().is_some();
    let functions: Vec<Resource> = state
        .resources
        .iter()
        .filter(is_function)
        .cloned()
        .collect();
    if functions.is_empty() {
        return None;
    }
    let mut full = state.clone();
    for r in full.resources.iter_mut().filter(|r| r.tf_type == URL) {
        let Some(f) = functions.iter().find(|f| url_names(r, f) == Names::Yes) else {
            continue;
        };
        let written = ["function_arn", "function_name"].iter();
        let mut written =
            written.filter_map(|k| Some(called(r.attrs.text(k)?).qualifier?.to_string()));
        let qualifier = r.attrs.text("qualifier").map(str::to_string);
        let mut arn = f.arn().unwrap_or_default().to_string();
        if let Some(q) = qualifier.or_else(|| written.next_back()) {
            arn = format!("{arn}:{q}");
        }
        let with = r.clone().with_text("arn", arn);
        *r = with.with_text(OF, f.address.to_string());
    }
    full.resources.extend(functions.iter().map(|f| {
        let made = Resource {
            address: Address::made(format!("{} (calls)", f.address)),
            tf_type: CALLS.to_string(),
            name: format!("{}Calls", super::super::build::base_name(f)),
            index: None,
            attrs: Attrs::default(),
        };
        made.with_text("arn", f.arn().unwrap_or_default().to_string())
            .with_text(OF, f.address.to_string())
    }));
    Some(full)
}

/// The function that the calls or the URL `r` is of.
pub(in super::super) fn function_of<'a>(ids: &Ids<'a>, r: &Resource) -> Option<&'a Resource> {
    let of = r.attrs.text(OF)?;
    let mut all = ids.of_type(FUNCTION).iter().copied();
    all.find(|f| f.address.as_str() == of)
}

// ---- the names of a function --------------------------------------------------------------------------------

/// Whether a text names a function. `Maybe`: the state gives none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Names {
    No,
    Maybe,
    Yes,
}

/// What a name of a function says: "Function name – `my-function` (name-only), `my-function:v1` (with alias). Function ARN
/// – `arn:aws:lambda:us-west-2:123456789012:function:my-function`. Partial ARN – `123456789012:function:my-function`"
/// (Lambda API, AddPermission), and the pattern there lets a Region stand before the account.
struct Called<'t> {
    region: Option<&'t str>,
    account: Option<&'t str>,
    name: &'t str,
    qualifier: Option<&'t str>,
}

pub(super) fn is_account(text: &str) -> bool {
    text.len() == 12 && text.bytes().all(|b| b.is_ascii_digit())
}

fn called(text: &str) -> Called<'_> {
    let is_region = |t: &str| {
        let parts: Vec<&str> = t.split('-').collect();
        parts.len() >= 3
            && parts[0].len() == 2
            && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
    };
    let mut parts: Vec<&str> = text.split(':').collect();
    let (mut region, mut account) = (None, None);
    if parts.first() == Some(&"arn") {
        parts.drain(..parts.len().min(3));
    }
    if parts.len() > 1 && (is_region(parts[0]) || parts[0].is_empty()) {
        region = Some(parts.remove(0)).filter(|r| !r.is_empty());
    }
    if parts.len() > 1 && is_account(parts[0]) {
        account = Some(parts.remove(0));
    }
    if parts.len() > 1 && parts[0] == "function" {
        parts.remove(0);
    }
    Called {
        region,
        account,
        name: parts.first().copied().unwrap_or_default(),
        qualifier: parts.get(1).copied().filter(|q| !q.is_empty()),
    }
}

/// Whether `text`, in a resource of the Region `region`, names the function `f`, a version or an alias of it.
pub(in super::super) fn names(text: Option<&str>, region: Option<&str>, f: &Resource) -> Names {
    let (Some(text), Some(arn)) = (text, f.arn()) else {
        return Names::Maybe;
    };
    let (asked, own) = (called(text), called(arn));
    let same = |a: Option<&str>, b: Option<&str>| a.is_none() || b.is_none() || a == b;
    let named = f.attrs.text("function_name").unwrap_or(own.name);
    let is_it = (asked.name == own.name || asked.name == named)
        && same(asked.region.or(region), own.region)
        && same(asked.account, own.account);
    match is_it {
        true => Names::Yes,
        false => Names::No,
    }
}

/// The qualifier in a name of a function: a version or an alias.
pub(in super::super) fn has_qualifier(text: &str) -> bool {
    qualifier_of(text).is_some()
}

/// The version or the alias in a name of a function.
pub(super) fn qualifier_of(text: &str) -> Option<&str> {
    called(text).qualifier
}

/// The function that `r` names by the attribute `arn`, else by `function_name`.
fn names_by(r: &Resource, arn: &str, f: &Resource) -> Names {
    let text = r.attrs.text(arn).or_else(|| r.attrs.text("function_name"));
    names(text, r.attrs.text("region"), f)
}

fn url_names(url: &Resource, f: &Resource) -> Names {
    names_by(url, "function_arn", f)
}

// ---- what a statement counts for -----------------------------------------------------------------------------

/// Whether the condition holds only where the request has its key: "a context key that is not present in the request is
/// considered a mismatch", but for the operators that say otherwise.
pub(super) fn is_strict(c: &Condition) -> bool {
    !c.operator.contains("Not")
        && !c.operator.ends_with("IfExists")
        && !c.operator.starts_with("ForAllValues")
        && c.operator != "Null"
}

/// The keys that say how a call comes.
pub(in super::super) const HOW: [&str; 2] =
    ["lambda:functionurlauthtype", "lambda:invokedviafunctionurl"];

/// The authorization of a URL, where the state gives one that is known. One that it does not give may be any.
pub(in super::super) fn auth_of(r: &Resource) -> Option<&str> {
    let auth = r.attrs.text("authorization_type");
    auth.filter(|a| ["NONE", "AWS_IAM"].contains(a))
}

/// Whether an `Allow` of `action` counts for a call of the function itself, or for one through a URL of the authorization
/// `auth`. The console and the CLI write two statements for an open URL: `lambda:InvokeFunctionUrl` under
/// `lambda:FunctionUrlAuthType`, and `lambda:InvokeFunction` under `lambda:InvokedViaFunctionUrl`, which lets nobody
/// call the function directly.
pub(in super::super) fn counts(st: &Statement, action: &str, auth: Option<&str>) -> bool {
    let mut read = st.condition.iter().flatten().filter(|c| is_strict(c));
    match action {
        "lambda:InvokeFunction" => !read.any(|c| {
            let via = c.key == "lambda:invokedviafunctionurl"
                && !c.values.is_empty()
                && c.values.iter().all(|v| v.eq_ignore_ascii_case("true"));
            via || c.key == "lambda:functionurlauthtype"
        }),
        "lambda:InvokeFunctionUrl" => auth.is_none_or(|auth| {
            read.all(|c| {
                c.key != "lambda:functionurlauthtype"
                    || c.values.iter().any(|v| iam::glob(v, auth, false))
            })
        }),
        _ => true,
    }
}

/// Whether the statement lets whom it names call the function itself, and not by a URL alone.
pub(super) fn is_direct(st: &Statement) -> bool {
    let action = "lambda:InvokeFunction";
    st.action.covers(action, false) && counts(st, action, None)
}

/// The actions that count for a call through a URL, or that open one.
const BY_URL: [&str; 3] = [
    "lambda:InvokeFunctionUrl",
    "lambda:InvokeFunction",
    "lambda:UpdateFunctionUrlConfig",
];

/// The deeds on the calls of a function that a statement gives through a URL alone, each with its action.
/// `lambda:InvokeFunction` has no key `lambda:FunctionUrlAuthType`: a condition that asks for it is never true.
fn by_url(st: &Statement) -> impl Iterator<Item = (&'static str, Deed)> + '_ {
    let mut read = st.condition.iter().flatten().filter(|c| is_strict(c));
    let never = read.any(|c| c.key == "lambda:functionurlauthtype");
    let covered = BY_URL.iter().filter(|a| st.action.covers(a, false));
    covered.filter_map(move |a| match *a {
        "lambda:InvokeFunction" if never || counts(st, a, None) => None,
        "lambda:UpdateFunctionUrlConfig" => Some((*a, Deed::Grant)),
        _ => Some((*a, Deed::Write)),
    })
}

/// Whether no URL of `f` in the state is the one for which the statement gives `action`: there may be one elsewhere.
fn by_url_alone(ids: &Ids<'_>, f: &Resource, st: &Statement, action: &str) -> bool {
    let urls = ids.of_type(URL).iter();
    // One that may as well be of another function settles nothing for this one.
    let mut urls = urls.filter(|u| function_of(ids, u).is_some_and(|of| of.address == f.address));
    by_url(st).any(|(a, _)| a == action)
        && !urls.any(|u| match action {
            // Where the policy closes the URL, the statement is for another one.
            "lambda:InvokeFunction" => auth_of(u) != Some("AWS_IAM") && !policy_of(ids, u).known,
            _ => counts(st, action, auth_of(u)),
        })
}

/// What the statement gives on the calls `c` through a URL, of this state or not, beside the `Deny`s of its holder.
pub(in super::super) fn given_by_url(
    ids: &Ids<'_>,
    c: &Resource,
    st: &Statement,
    denies: &[Statement],
) -> Vec<Deed> {
    let Some(f) = function_of(ids, c) else {
        return Vec::new();
    };
    let on = forms(c, f);
    let allows = [st.resource.clone().unwrap_or(Match::Not(Vec::new()))];
    let left: Vec<&String> = on.iter().filter(|arn| some_of(&allows[0], arn)).collect();
    let is_denied = |action: &str, arn: &str| {
        let mut all = denies.iter().filter(|d| d.action.covers(action, false));
        all.any(|d| Match::covers_every_of(d.resource.as_ref(), &allows, &Template(arn), true))
    };
    by_url(st)
        .filter(|(action, _)| left.iter().any(|arn| !is_denied(action, arn)))
        .map(|(_, deed)| deed)
        .collect()
}

/// Whether the statement is a `Deny` without a condition of an action that counts through a URL.
pub(in super::super) fn denies_by_url(st: &Statement) -> bool {
    st.effect == Effect::Deny
        && st.condition.iter().flatten().next().is_none()
        && BY_URL.iter().any(|a| st.action.covers(a, false))
}

/// What a sender of these channels does, as a note says it.
const CALL: &str = "call";

// ---- who calls -----------------------------------------------------------------------------------------------

/// The channel of the calls of a function, or of one of its URLs.
pub(super) struct Callee<'a> {
    pub resource: &'a Resource,
    pub function: &'a Resource,
    pub target: Target,
    pub way: Way<'a>,
}

impl<'a> Callee<'a> {
    fn subject(&self) -> Subject<'a> {
        Subject {
            at: self.function,
            verb: CALL,
        }
    }

    /// Whether somebody may call by it. A URL is a channel all the same: it is there.
    fn is_used(&self) -> bool {
        self.target == Target::Url
            || self.way.senders.all
            || !self.way.traces.is_empty()
            || !self.way.senders.parts.is_empty()
            || !self.way.senders.outside.is_empty()
    }

    fn word(&self) -> &'static str {
        match self.target {
            Target::Url => "url",
            _ => "call",
        }
    }
}

impl<'a> Reader<'_, '_, 'a> {
    /// The channels of the calls of the functions, in the order of the state, those of the URLs after them; and the
    /// functions that a topic of the state may call.
    pub(super) fn find(
        &self,
        traces: &mut Traces<'a>,
        iam: &mut Iam<'a>,
        notes: &mut Notes,
    ) -> (Vec<Callee<'a>>, Vec<(usize, &'a Address)>) {
        let mut out = Vec::new();
        let mut delivered = Vec::new();
        let holders = self.holders(iam, is_on_calls);
        let loose = self.loose(iam, is_on_calls);
        for r in self.ids.of_types(&[CALLS, URL]) {
            let Some(function) = function_of(self.ids, r) else {
                continue;
            };
            let target = match r.tf_type.as_str() {
                URL => Target::Url,
                _ => Target::Calls,
            };
            let mut c = Callee {
                resource: r,
                function,
                target,
                way: Way::default(),
            };
            self.by_identity(&mut c, &holders, &loose);
            self.by_policy(&mut c, &mut delivered, notes);
            if target == Target::Calls {
                self.by_unseen_url(&mut c, &holders, &loose);
                c.way.traces.extend(self.of_other_urls(function));
                c.way
                    .traces
                    .extend(traces.remove(&function.address).unwrap_or_default());
            }
            if c.is_used() {
                self.note(&c, notes);
                out.push(c);
            }
        }
        out.sort_by_key(|c| c.target == Target::Url);
        (out, delivered)
    }

    /// The actions that call, or that say who does, each with the resources that it is on.
    fn rows(&self, c: &Callee<'a>) -> Vec<(&'static Row, Vec<String>)> {
        let mine = |r: &&Row| r.target == c.target && matches!(r.deed, Deed::Write | Deed::Grant);
        let ways = &self.p.compute.calls;
        ROWS.iter()
            .filter(mine)
            .map(|r| {
                let on = match r.reading {
                    Reading::Way(_) => {
                        let ways = ways.get(&(r.action, r.target)).into_iter().flatten();
                        ways.map(|w| w.on.clone()).collect()
                    }
                    _ => forms(c.resource, c.function),
                };
                (r, on)
            })
            .collect()
    }

    /// The roles, the users and the loose policies that let somebody call by `c`. A role of another account is read as
    /// let in by the policy of the function, which the state never shows whole: an alias has one of its own.
    fn by_identity(
        &self,
        c: &mut Callee<'a>,
        holders: &[(&'a Resource, Vec<Statement>)],
        loose: &[Loose],
    ) {
        let rows = self.rows(c);
        let auth = auth_of(c.resource);
        for (r, own) in holders {
            if may_call(own, &rows, |st, a| counts(st, a, auth)) {
                self.add(r, CALL, &mut c.way);
            }
        }
        for l in loose {
            if may_call(&l.statements, &rows, |st, a| counts(st, a, auth)) {
                let of = &l.owner;
                c.way
                    .traces
                    .insert(format!("whoever {of} is attached to may call it"));
            }
        }
    }

    /// What the resource policy of the function lets call by `c`.
    fn by_policy(
        &self,
        c: &mut Callee<'a>,
        delivered: &mut Vec<(usize, &'a Address)>,
        notes: &mut Notes,
    ) {
        let ids = self.ids;
        let policy = policy_of(ids, c.resource);
        let auth = auth_of(c.resource);
        let maybe = self.unclear_policies(c.function);
        for (owner, why) in &maybe {
            c.way.traces.insert(format!("{owner} {why}"));
        }
        for (owner, st) in &policy.statements {
            if maybe.contains_key(owner) || st.effect != Effect::Allow {
                continue;
            }
            let lets = |r: &Row| {
                r.target == c.target
                    && matches!(r.deed, Deed::Write | Deed::Grant)
                    && !matches!(r.reading, Reading::Way(_))
                    && st.action.covers(r.action, false)
                    && counts(st, r.action, auth)
            };
            if !touches(st, c.function) || !ROWS.iter().any(lets) {
                continue;
            }
            let mut found = self.principals(st, owner, &c.subject(), notes);
            if c.target == Target::Calls {
                delivered.extend(found.topics.iter().map(|i| (*i, &c.function.address)));
            } else if !found.topics.is_empty() && !is_direct(st) {
                // A topic calls by no URL, so the statement does not say who does.
                let trace = format!("{owner} lets a topic call it, which calls by no URL");
                found.way.traces.insert(trace);
            }
            c.way.take(found.way);
        }
        if c.target == Target::Url && auth != Some("AWS_IAM") && !policy.known {
            // "Your function's resource-based policy must grant public access before your function URL can receive
            // requests", and the console writes that policy.
            if !c.way.senders.all {
                notes.beside(
                    &c.resource.address,
                    match auth {
                        Some(_) => "it asks for no authorization, and the state does not hold the policy of the \
                                    function whole; read as open to anyone",
                        None => "the state does not give its authorization; read as open to anyone",
                    },
                );
            }
            c.way.senders.all = true;
        }
    }

    /// The resources that hold a part of the policy of `f`, or may, and do not say what it is.
    fn unclear_policies(&self, f: &Resource) -> BTreeMap<String, &'static str> {
        let mut out = BTreeMap::new();
        for p in self.ids.of_type("aws_lambda_permission") {
            let unsaid = ["principal", "action"]
                .iter()
                .any(|k| p.attrs.text(k).is_none());
            let why = match names(p.attrs.text("function_name"), p.attrs.text("region"), f) {
                Names::No => continue,
                Names::Maybe => "does not say of which function it is",
                Names::Yes if unsaid => "does not say whom it lets do what",
                Names::Yes => continue,
            };
            out.insert(p.address.to_string(), why);
        }
        for p in self.ids.of_type("aws_lambda_resource_policy") {
            if !is_part_of(p, f) {
                continue;
            }
            if p.attrs.text("resource_arn").is_none() {
                out.insert(
                    p.address.to_string(),
                    "does not say of which function it is",
                );
            } else if !matches!(p.attrs.text("policy").map(iam::statements), Some(Ok(_))) {
                out.insert(p.address.to_string(), "holds a policy that is not read");
            }
        }
        out
    }

    /// Who may call the function by a URL alone, where no URL of the state is the one: there may be one elsewhere. Whom
    /// the state names is a sender here. A URL more takes nothing away that it does not say itself.
    fn by_unseen_url(
        &self,
        c: &mut Callee<'a>,
        holders: &[(&'a Resource, Vec<Statement>)],
        loose: &[Loose],
    ) {
        let f = c.function;
        let on = forms(c.resource, f);
        let of_url = ROWS.iter().filter(|r| BY_URL.contains(&r.action));
        let of_url: Vec<_> = of_url.map(|r| (r, on.clone())).collect();
        let elsewhere =
            |own: &[Statement]| may_call(own, &of_url, |st, a| by_url_alone(self.ids, f, st, a));
        for (r, own) in holders {
            if elsewhere(own) {
                self.add(r, CALL, &mut c.way);
            }
        }
        for l in loose {
            if elsewhere(&l.statements) {
                c.way.traces.insert(format!(
                    "whoever {} is attached to may call a URL of it",
                    l.owner
                ));
            }
        }
        let maybe = self.unclear_policies(c.function);
        for (owner, st) in &policy_of(self.ids, c.resource).statements {
            if maybe.contains_key(owner) || st.effect != Effect::Allow {
                continue;
            }
            let f = c.function;
            if !touches(st, f) || !by_url(st).any(|(a, _)| by_url_alone(self.ids, f, st, a)) {
                continue;
            }
            let mut found = self.principals(st, owner, &c.subject(), &mut Notes::default());
            if found.way.senders.all || (!is_direct(st) && !found.topics.is_empty()) {
                found.way.senders.all = false;
                found.way.traces.insert(format!(
                    "{owner} opens a URL of it that the state does not hold"
                ));
            }
            c.way.take(found.way);
        }
    }

    /// The URLs that may be of the function `f`, and that the state does not show to be.
    fn of_other_urls(&self, f: &Resource) -> Vec<String> {
        let urls = self.ids.of_type(URL).iter();
        let other = urls.filter(|u| {
            let is_it = function_of(self.ids, u).is_some_and(|of| of.address == f.address);
            !is_it && url_names(u, f) != Names::No
        });
        other
            .map(|u| format!("{} may be a URL of it", u.address))
            .collect()
    }

    fn note(&self, c: &Callee<'a>, notes: &mut Notes) {
        if c.way.is_unread() {
            let all: Vec<&str> = c.way.traces.iter().map(String::as_str).collect();
            notes.beside(
                match c.target {
                    Target::Url => &c.resource.address,
                    _ => &c.function.address,
                },
                format!(
                    "the state does not show everyone who calls it, so its channel has sendersUnread: {}",
                    all.join("; ")
                ),
            );
        }
    }
}

/// The ARNs under which a statement names the calls or the URL `r` of `f`: its own first, then those of the function and
/// of its versions and aliases, which are read as the function (docs/callers.md, Decision 5).
pub(in super::super) fn forms(r: &Resource, f: &Resource) -> Vec<String> {
    let function = f.arn().unwrap_or_default().to_string();
    let part = format!("{function}:?*");
    let own = r.arn().unwrap_or_default().to_string();
    let rest = [function, part].into_iter().filter(|a| *a != own);
    std::iter::once(own.clone()).chain(rest).collect()
}

/// Whether the statement names the function, a version or an alias of it.
fn touches(st: &Statement, f: &Resource) -> bool {
    let arn = f.arn().unwrap_or_default();
    let part = format!("{arn}:?*");
    st.resource
        .as_ref()
        .is_none_or(|m| m.covers(arn, true) || some_of(m, &part))
}

/// Whether the statement covers some action that calls a function, or that says who may.
fn is_on_calls(st: &Statement) -> bool {
    let mut rows = ROWS.iter().filter(|r| r.target.is_call());
    rows.any(|r| st.action.covers(r.action, false))
}

/// Whether the statements of one principal let it do some of `rows`: an `Allow` covers the action on one of its
/// resources, and no `Deny` without a condition covers it on all that the `Allow`s do. A condition on an `Allow` is not
/// read, but for those that say how the call comes, which `for_it` reads.
pub(super) fn may_call(
    own: &[Statement],
    rows: &[(&Row, Vec<String>)],
    for_it: impl Fn(&Statement, &str) -> bool,
) -> bool {
    let every = || Match::Not(Vec::new());
    rows.iter().any(|(row, on)| {
        let of = |effect: Effect| {
            let mine = own.iter().filter(move |st| st.effect == effect);
            mine.filter(|st| st.action.covers(row.action, false))
        };
        let allows = of(Effect::Allow).filter(|st| for_it(st, row.action));
        let allows: Vec<Match> = allows
            .map(|st| st.resource.clone().unwrap_or_else(every))
            .collect();
        if allows.is_empty() {
            return false;
        }
        let denies = of(Effect::Deny).filter(|st| st.condition.iter().flatten().next().is_none());
        let denies: Vec<&Statement> = denies.collect();
        on.iter().any(|arn| {
            let t = Template(arn);
            allows.iter().any(|m| some_of(m, arn))
                && !denies.iter().any(|st| match arn.as_str() {
                    // The action has no resource type, and only a `"*"` names it.
                    "*" => st.resource.as_ref().is_none_or(|m| m.covers("*", true)),
                    _ => Match::covers_every_of(st.resource.as_ref(), &allows, &t, true),
                })
        })
    })
}

/// The types of the resources that name a function and do not call it by that: what calls it does so as a role, by a
/// permission or by a source of events, which are read by themselves, or it only describes it. One that ends with `_` is
/// each type that starts so. A type beside these that is no caller costs a trace too many, one here that is a caller a
/// wrong `met`: the rotation of a secret, the subscription of a log group and the hook of an ECS service call.
const INERT: &[&str] = &[
    "aws_lambda_",
    "aws_iam_",
    "aws_kms_",
    "aws_sqs_",
    "aws_sns_",
    "aws_codebuild_",
    "aws_launch_",
    "aws_cloudwatch_dashboard",
    "aws_cloudwatch_log_group",
    "aws_cloudwatch_log_resource_policy",
    "aws_ecs_express_gateway_service",
    "aws_ecs_task_definition",
    "aws_instance",
    "aws_lb_target_group_attachment",
    "aws_secretsmanager_secret",
    "aws_secretsmanager_secret_policy",
    "aws_secretsmanager_secret_version",
    "aws_ssm_parameter",
    "local_",
];

/// The resources of the other provider of AWS that are of one function, each with the attribute that names it. The import
/// reads none of them, and a name alone says of which function they are.
const OF_ANOTHER_PROVIDER: &[(&str, &str)] = &[
    ("awscc_lambda_permission", "function_name"),
    ("awscc_lambda_url", "target_function_arn"),
    ("awscc_lambda_event_source_mapping", "function_name"),
];

fn is_inert(ty: &str) -> bool {
    INERT.iter().any(|t| match t.ends_with('_') {
        true => ty.starts_with(t),
        false => ty == *t,
    })
}

fn texts_in<'t>(value: &'t Attr, out: &mut Vec<&'t str>) {
    match value {
        Attr::Text(t) => out.push(t),
        Attr::List(all) => all.iter().for_each(|a| texts_in(a, out)),
        Attr::Block(b) => b.iter().for_each(|(_, a)| texts_in(a, out)),
        Attr::Flag(_) | Attr::Int(_) => {}
    }
}

/// Whether a text holds the ARN or the URL of a resource, whole or before a version or an alias. A queue `x` is not the
/// queue `x.fifo`.
pub(super) fn holds(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let rest = &text[at + name.len()..];
        let next = rest.chars().next();
        let longer = next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        !longer && !rest.starts_with(".fifo")
    })
}

/// Whether the text holds the ARN of the function, the queue or the topic `f`, or the URL of the queue.
pub(super) fn is_named_in(f: &Resource, text: &str) -> bool {
    let mut forms = f.arn().into_iter().chain(f.attrs.text("url"));
    forms.any(|name| holds(text, name))
}

/// The texts by which a resource may say to whom it gives something. A function, its settings and an event source mapping
/// name where what they could not handle goes, or what a function returns: whoever gives the function its event may have
/// chosen it, and the function sends it by a role that the state may not hold.
fn texts_of(r: &Resource) -> Vec<&str> {
    let mut texts = Vec::new();
    let block = match r.tf_type.as_str() {
        "aws_lambda_function" => "dead_letter_config",
        "aws_lambda_function_event_invoke_config" | "aws_lambda_event_source_mapping" => {
            "destination_config"
        }
        ty => {
            if !is_inert(ty) {
                r.attrs.iter().for_each(|(_, a)| texts_in(a, &mut texts));
            }
            return texts;
        }
    };
    for b in r.attrs.blocks(block) {
        b.iter().for_each(|(_, a)| texts_in(a, &mut texts));
    }
    texts
}

/// What names a function, a queue or a topic and may give it something: an API, a rule, a notification, an alarm, a
/// distribution whose requests a function answers at the edge, the destination of what another function returns. A
/// resource of another provider is not read, so that it names it is all there is. `read`: the resources of API Gateway,
/// each with what it was read to deliver to, which its channel says.
pub(super) fn name_it<'a>(
    ids: &'a Ids<'a>,
    functions: &[&'a Resource],
    channels: &[&'a Resource],
    read: &BTreeSet<(&'a Address, &'a Address)>,
    traces: &mut Traces<'a>,
) {
    let all: Vec<&'a Resource> = functions.iter().chain(channels).copied().collect();
    for r in ids.resources() {
        let of_one = OF_ANOTHER_PROVIDER.iter().find(|(ty, _)| r.tf_type == *ty);
        if let Some((_, key)) = of_one {
            for f in functions {
                if names(r.attrs.text(key), r.attrs.text("region"), f) != Names::No {
                    let of = traces.entry(&f.address).or_default();
                    of.insert(format!("{} names it", r.address));
                }
            }
        }
        let mut texts = texts_of(r);
        // A queue also by its URL.
        const OF: [&str; 4] = [":function:", ":sqs:", ":sns:", "://"];
        texts.retain(|t| OF.iter().any(|s| t.contains(s)));
        if texts.is_empty() {
            continue;
        }
        for f in &all {
            if of_one.is_some() && f.tf_type == FUNCTION || read.contains(&(&r.address, &f.address))
            {
                continue;
            }
            if texts.iter().any(|t| is_named_in(f, t)) {
                let of = traces.entry(&f.address).or_default();
                of.insert(format!("{} names it", r.address));
            }
        }
    }
}

/// The target groups that the function is in and that no load balancer of the state forwards to.
pub(super) fn in_groups<'a>(p: &Pass<'a>, functions: &[&'a Resource], traces: &mut Traces<'a>) {
    let ids = p.ids;
    for a in ids.of_type("aws_lb_target_group_attachment") {
        let arn = a.attrs.text("target_group_arn");
        let mut groups = ids.of_type("aws_lb_target_group").iter();
        let group = groups.find(|t| arn.is_some() && t.arn() == arn);
        let on = a.attrs.text("target_id");
        let of_functions = match on {
            Some(on) => on.contains(":function:"),
            None => {
                let ty = group.and_then(|t| t.attrs.text("target_type"));
                ty.is_none_or(|ty| ty == "lambda")
            }
        };
        let is_read = on.is_some() && group.is_some_and(|t| p.is_forwarded_to(&t.address));
        if is_read || !of_functions {
            continue;
        }
        for f in functions {
            let why = match names(on, None, f) {
                Names::No => continue,
                Names::Maybe => format!("{} does not say what it puts in its group", a.address),
                Names::Yes => format!(
                    "{} is a target group that no load balancer of the state forwards to",
                    group.map_or(arn.unwrap_or("an unknown one"), |t| t.address.as_str())
                ),
            };
            traces.entry(&f.address).or_default().insert(why);
        }
    }
}

/// Declares the channels, last, so that they take the name of nothing else, and the roles of their readers.
pub(super) fn declare(p: &mut Pass<'_>, callees: &[Callee<'_>]) -> Result<(), BuildError> {
    let mut named = Vec::new();
    for c in callees {
        let region = p.region_named(arn_parts(c.function)?.0);
        let mut fields = vec![Field::Type(c.word()), Field::In(vec![region])];
        fields.extend(c.way.fields());
        let reads = [&c.function.address];
        fields.push(messaging::delivers_to(&c.resource.address, &reads));
        named.push(p.declare_channel(c.resource, Ty::Component, fields));
    }
    for (c, name) in callees.iter().zip(&named) {
        messaging::declare_readers(p, &c.resource.address, name);
    }
    Ok(())
}
