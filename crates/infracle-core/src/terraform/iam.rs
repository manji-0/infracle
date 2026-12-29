//! IAM policies as the send of a message reads them (docs/compromise.md, S3b, Reading AWS
//! permissions): a statement says who may do what to which resource, and a policy is its list of
//! statements. Everything here is pure: text in, typed statements out.

use serde_json::Value;
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

/// The condition keys that limit a grant to an AWS service sending on behalf of a resource: the
/// service delivers through a subscription, which the generator reads instead. In lower case, as
/// [`Statement::condition`] holds them. From
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html>; `aws:SourceOwner` is
/// SNS's older key, <https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html>.
pub(super) const SOURCE_KEYS: [&str; 5] = [
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:sourceowner",
];

/// The AWS managed policies, whole default versions, generated from the AWS Managed Policy
/// Reference Guide by `scripts/gen-aws-managed-policies.py` (docs/managed-templates.md, Decisions
/// 1, 2 and 15). Every ARN is in the `aws` partition, as the guide gives it. The content of a
/// managed policy is not in a state, unless a `data "aws_iam_policy"` holds it. One table serves
/// the senders of S3b, the permission sets of P45 and the boundaries of P53.
const MANAGED_TABLE: &str = include_str!("aws_managed_policies.tsv");

/// One policy of the table: its default version, the edit time of that version as the guide
/// gives it, and the document.
#[derive(Debug)]
pub(super) struct ManagedEntry {
    pub version: &'static str,
    pub edited: &'static str,
    pub document: &'static str,
}

/// The table by ARN, indexed once; a document is parsed when it is read.
fn managed_table() -> &'static HashMap<&'static str, ManagedEntry> {
    static TABLE: OnceLock<HashMap<&'static str, ManagedEntry>> = OnceLock::new();
    TABLE.get_or_init(|| {
        MANAGED_TABLE
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| {
                let f: Vec<&str> = l.splitn(6, '\t').collect();
                assert_eq!(f.len(), 6, "a line of the table of managed policies: {l}");
                (
                    f[0],
                    ManagedEntry {
                        version: f[1],
                        edited: f[2],
                        document: f[5],
                    },
                )
            })
            .collect()
    })
}

/// The date the table was fetched (UTC), as its header gives it.
pub(super) fn managed_fetched() -> &'static str {
    fetched(MANAGED_TABLE)
}

/// A generated table the import may read (docs/managed-templates.md, Decisions 4 and 15).
#[derive(Clone, Copy)]
pub(super) enum Table {
    AwsManagedPolicies,
    GcpPredefinedRoles,
}

thread_local! {
    /// The tables the import running on this thread has read: AWS's, Google Cloud's.
    static READ: Cell<(bool, bool)> = const { Cell::new((false, false)) };
}

/// That the import read a table.
pub(super) fn read_table(table: Table) {
    READ.with(|r| {
        let (aws, gcp) = r.get();
        r.set(match table {
            Table::AwsManagedPolicies => (true, gcp),
            Table::GcpPredefinedRoles => (aws, true),
        });
    });
}

/// The tables read since the last call, named with their fetch dates for the generated file's
/// first line (Decision 4: a stale `import --check` shows why); none forgets them.
pub(super) fn take_tables() -> Vec<String> {
    let (aws, gcp) = READ.with(|r| r.replace((false, false)));
    let mut out = Vec::new();
    if aws {
        out.push(format!(
            "the AWS managed policies fetched {}",
            managed_fetched()
        ));
    }
    if gcp {
        out.push(format!(
            "the Google Cloud predefined roles fetched {}",
            super::gcp_roles::fetched()
        ));
    }
    out
}

/// The `fetched YYYY-MM-DD` of a generated table's header.
pub(super) fn fetched(table: &'static str) -> &'static str {
    let at = table
        .lines()
        .take_while(|l| l.starts_with('#'))
        .find_map(|l| l.find("fetched ").map(|i| &l[i + "fetched ".len()..]))
        .expect("a generated table names its fetch date");
    &at[..10]
}

/// The entry of the table with exactly this ARN, path and partition included (Decision 3).
pub(super) fn managed_entry(arn: &str) -> Option<&'static ManagedEntry> {
    managed_table().get(arn)
}

/// The ARNs of the table with the policy name of `arn` and another path: an ARN with a wrong path
/// names no policy AWS has (Decision 3), and a note says which one it may have meant.
pub(super) fn managed_same_name(arn: &str) -> Vec<&'static str> {
    let name = arn.rsplit('/').next().unwrap_or(arn);
    let mut found: Vec<&'static str> = managed_table()
        .keys()
        .copied()
        .filter(|a| *a != arn && a.rsplit('/').next() == Some(name))
        .collect();
    found.sort_unstable();
    found
}

impl ManagedEntry {
    pub(super) fn statements(&self) -> Vec<Statement> {
        statements(self.document).expect("the managed policies of the table are JSON")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    Allow,
    Deny,
}

/// The `Action` and `Resource` of a statement, or what it leaves out (`NotAction`,
/// `NotResource`): patterns with `*` and `?`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Match {
    Is(Vec<String>),
    Not(Vec<String>),
}

impl Match {
    pub(super) fn covers(&self, value: &str, case_sensitive: bool) -> bool {
        match self {
            Match::Is(patterns) => patterns.iter().any(|p| glob(p, value, case_sensitive)),
            Match::Not(patterns) => !patterns.iter().any(|p| glob(p, value, case_sensitive)),
        }
    }
}

/// Who a resource policy's statement is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Principal {
    /// `"*"`.
    Any,
    /// A `Principal` object: `AWS` (accounts, roles and users by ARN, or `"*"`; `None` when the
    /// object has no `AWS` key), `Service` and `Federated`. A sender is read from `AWS` only;
    /// services are read through the subscriptions.
    Object {
        aws: Option<Vec<String>>,
        service: Vec<String>,
        federated: Vec<String>,
        /// `CanonicalUser`: an account of S3 by its canonical id.
        canonical: Vec<String>,
    },
    /// No `Principal`, which an identity policy's statement has, or a text other than `"*"`.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Statement {
    pub effect: Effect,
    pub action: Match,
    /// `None` when the statement names no resource, as a resource policy's may.
    pub resource: Option<Match>,
    pub principal: Principal,
    /// It has a `NotPrincipal`: it is for everyone but those it names, which are not kept.
    pub not_principal: bool,
    /// The `Condition`: each operator, key and values, in the order written. `None` when the
    /// statement has no `Condition`; `Some` of none when it has an empty one.
    pub condition: Option<Vec<Condition>>,
}

/// One key of a `Condition` block under its operator: `"StringEquals": {"aws:SourceVpc": "vpc-1"}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Condition {
    pub operator: String,
    /// In lower case: condition keys are not case-sensitive.
    pub key: String,
    pub values: Vec<String>,
}

impl Statement {
    /// The keys of the `Condition`, in lower case, once each. `None` when the statement has no
    /// `Condition`.
    pub fn condition_keys(&self) -> Option<BTreeSet<String>> {
        self.condition
            .as_ref()
            .map(|c| c.iter().map(|k| k.key.clone()).collect())
    }

    /// A statement that allows `actions` on every resource.
    fn allow(actions: &[&str]) -> Statement {
        Statement {
            effect: Effect::Allow,
            action: Match::Is(actions.iter().map(|a| a.to_string()).collect()),
            resource: Some(Match::Is(vec!["*".to_string()])),
            principal: Principal::None,
            not_principal: false,
            condition: None,
        }
    }

    /// Whether the actions and the resources of the statement cover the send of `action` to
    /// `arn`. Actions are read without regard to case, resources with it; a statement with no
    /// resource covers every one.
    pub fn applies(&self, action: &str, arn: &str) -> bool {
        self.action.covers(action, false)
            && self.resource.as_ref().is_none_or(|r| r.covers(arn, true))
    }

    fn parse(statement: &Value) -> Option<Statement> {
        let st = statement.as_object()?;
        let effect = match st.get("Effect")?.as_str()? {
            "Allow" => Effect::Allow,
            "Deny" => Effect::Deny,
            _ => return None,
        };
        // A statement with neither `Action` nor `NotAction` leaves no action out.
        let action = match (st.get("Action"), st.get("NotAction")) {
            (Some(a), _) => Match::Is(texts(a)),
            (None, Some(a)) => Match::Not(texts(a)),
            (None, None) => Match::Not(Vec::new()),
        };
        let resource = match (st.get("Resource"), st.get("NotResource")) {
            (Some(r), _) => Some(Match::Is(texts(r))),
            (None, Some(r)) => Some(Match::Not(texts(r))),
            (None, None) => None,
        };
        let principal = match st.get("Principal") {
            Some(Value::String(s)) if s == "*" => Principal::Any,
            Some(Value::Object(o)) => Principal::Object {
                aws: o.get("AWS").map(texts),
                service: o.get("Service").map(texts).unwrap_or_default(),
                federated: o.get("Federated").map(texts).unwrap_or_default(),
                canonical: o.get("CanonicalUser").map(texts).unwrap_or_default(),
            },
            _ => Principal::None,
        };
        let condition = st.get("Condition").map(|c| {
            c.as_object()
                .into_iter()
                .flat_map(|ops| ops.iter())
                .filter_map(|(op, keys)| Some((op, keys.as_object()?)))
                .flat_map(|(op, keys)| {
                    keys.iter().map(move |(k, v)| Condition {
                        operator: op.clone(),
                        key: k.to_lowercase(),
                        values: match v {
                            Value::Bool(b) => vec![b.to_string()],
                            Value::Number(n) => vec![n.to_string()],
                            other => texts(other),
                        },
                    })
                })
                .collect()
        });
        Some(Statement {
            effect,
            action,
            resource,
            principal,
            not_principal: st.contains_key("NotPrincipal"),
            condition,
        })
    }
}

/// A JSON string, or a list of them, as a list. Anything else is none.
fn texts(value: &Value) -> Vec<String> {
    match value {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(|i| i.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

/// The statements of a policy document. `Statement` may be one object or a list. A document that
/// is no JSON is an error.
pub(super) fn statements(policy: &str) -> Result<Vec<Statement>, serde_json::Error> {
    let doc: Value = serde_json::from_str(policy)?;
    Ok(match doc.get("Statement") {
        Some(Value::Array(items)) => items.iter().filter_map(Statement::parse).collect(),
        Some(one) => Statement::parse(one).into_iter().collect(),
        None => Vec::new(),
    })
}

/// The statements of an AWS managed policy of the table, `None` for any other.
#[cfg(test)]
pub(super) fn managed(arn: &str) -> Option<Vec<Statement>> {
    managed_entry(arn).map(ManagedEntry::statements)
}

/// What a managed policy with no known content is read as: every action on every resource.
pub(super) fn allow_everything() -> Statement {
    Statement::allow(&["*"])
}

/// Whether `value` matches `pattern`, where `*` stands for any run of characters and `?` for one
/// (IAM has no other wildcard). With `case_sensitive` false both are read in lower case.
pub(crate) fn glob(pattern: &str, value: &str, case_sensitive: bool) -> bool {
    // Nearly every action and ARN is ASCII, where a byte is a character and has one lower case.
    if pattern.is_ascii() && value.is_ascii() {
        let (p, v) = (pattern.as_bytes(), value.as_bytes());
        return if case_sensitive {
            matches(p, v, (b'*', b'?'), |a, b| a == b)
        } else {
            matches(p, v, (b'*', b'?'), |a, b| a.eq_ignore_ascii_case(&b))
        };
    }
    let fold = |s: &str| -> Vec<char> {
        if case_sensitive {
            s.chars().collect()
        } else {
            s.to_lowercase().chars().collect()
        }
    };
    matches(&fold(pattern), &fold(value), ('*', '?'), |a, b| a == b)
}

/// [`glob`] over characters: `any` stands for any run of them and `one` for one.
fn matches<C: Copy + PartialEq>(
    p: &[C],
    v: &[C],
    (any, one): (C, C),
    same: impl Fn(C, C) -> bool,
) -> bool {
    let (mut pi, mut vi) = (0, 0);
    // Where the last `*` was, and the part of the value it has taken so far.
    let mut star: Option<(usize, usize)> = None;
    while vi < v.len() {
        if pi < p.len() && p[pi] == any {
            star = Some((pi, vi));
            pi += 1;
        } else if pi < p.len() && (p[pi] == one || same(p[pi], v[vi])) {
            pi += 1;
            vi += 1;
        } else if let Some((sp, sv)) = star {
            pi = sp + 1;
            vi = sv + 1;
            star = Some((sp, sv + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == any)
}

/// A value of which parts are not known: a glob whose `*` and `?` stand for the unknown parts
/// (`arn:aws:rds-db:r:a:dbuser:db-1/?*`: some database user, of one character or more).
pub(super) struct Template<'t>(pub &'t str);

impl Match {
    /// Some value the template stands for is covered.
    pub(super) fn covers_some(&self, t: &Template<'_>, case_sensitive: bool) -> bool {
        match self {
            // One pattern after the other: a text that is no pattern is a value of the template or is none.
            Match::Is(all) => all.iter().any(|p| match is_open(p) {
                false => glob(t.0, p, case_sensitive),
                true if p.chars().all(|c| c == '*') => true,
                true => profiles(std::slice::from_ref(p), t.0, case_sensitive)
                    .iter()
                    .any(|v| v[0]),
            }),
            Match::Not(all) => {
                let found = profiles(all, t.0, case_sensitive);
                found.iter().any(|v| v.iter().all(|m| !*m))
            }
        }
    }

    /// Every value the template stands for is covered.
    pub(super) fn covers_every(&self, t: &Template<'_>, case_sensitive: bool) -> bool {
        let found = profiles(self.patterns(), t.0, case_sensitive);
        !found.is_empty()
            && match self {
                Match::Is(_) => found.iter().all(|v| v.iter().any(|m| *m)),
                Match::Not(_) => found.iter().all(|v| v.iter().all(|m| !*m)),
            }
    }

    /// Some value of the template is covered by `self` and by `other` (`None`: every value), as
    /// one value: the two statements meet on it.
    pub(super) fn meets(
        &self,
        other: Option<&Match>,
        t: &Template<'_>,
        case_sensitive: bool,
    ) -> bool {
        let mine = self.patterns().len();
        let mut all: Vec<String> = self.patterns().to_vec();
        all.extend(other.map(|o| o.patterns().to_vec()).unwrap_or_default());
        let hit = |m: &Match, v: &[bool]| match m {
            Match::Is(_) => v.iter().any(|x| *x),
            Match::Not(_) => v.iter().all(|x| !*x),
        };
        profiles(&all, t.0, case_sensitive)
            .iter()
            .any(|v| hit(self, &v[..mine]) && other.is_none_or(|o| hit(o, &v[mine..])))
    }

    /// Every value of the template that some of `within` covers is covered by `self` (`None`:
    /// every value), and some value is: a deny over the values another statement allows.
    pub(super) fn covers_every_of(
        resource: Option<&Match>,
        within: &[Match],
        t: &Template<'_>,
        case_sensitive: bool,
    ) -> bool {
        let mut all: Vec<String> = Vec::new();
        let mut spans = Vec::new();
        for m in within {
            spans.push((all.len(), all.len() + m.patterns().len()));
            all.extend(m.patterns().iter().cloned());
        }
        let mine = all.len();
        all.extend(resource.map(|r| r.patterns().to_vec()).unwrap_or_default());
        let hit = |m: &Match, v: &[bool]| match m {
            Match::Is(_) => v.iter().any(|x| *x),
            Match::Not(_) => v.iter().all(|x| !*x),
        };
        let found = profiles(&all, t.0, case_sensitive);
        let made: Vec<&Vec<bool>> = found
            .iter()
            .filter(|v| {
                within
                    .iter()
                    .zip(&spans)
                    .any(|(m, (a, b))| hit(m, &v[*a..*b]))
            })
            .collect();
        !made.is_empty()
            && made
                .iter()
                .all(|v| resource.is_none_or(|r| hit(r, &v[mine..])))
    }

    fn patterns(&self) -> &[String] {
        match self {
            Match::Is(p) | Match::Not(p) => p,
        }
    }
}

/// Whether a text has a wildcard.
fn is_open(text: &str) -> bool {
    text.contains(['*', '?'])
}

/// For the values of the template `t`, which of `patterns` match each: the distinct vectors.
fn profiles(patterns: &[String], t: &str, case_sensitive: bool) -> BTreeSet<Vec<bool>> {
    if !is_open(t) {
        // Its one value is itself.
        let hits = patterns.iter().map(|p| glob(p, t, case_sensitive));
        return BTreeSet::from([hits.collect()]);
    }
    explored(patterns, t, case_sensitive)
}

/// [`profiles`] of any template. Exact: the patterns and the template are automata over the characters they name plus one
/// character that stands for every other, explored together state by state.
fn explored(patterns: &[String], t: &str, case_sensitive: bool) -> BTreeSet<Vec<bool>> {
    let fold = |s: &str| -> Vec<char> {
        if case_sensitive {
            s.chars().collect()
        } else {
            s.to_lowercase().chars().collect()
        }
    };
    let t = fold(t);
    let ps: Vec<Vec<char>> = patterns.iter().map(|p| fold(p)).collect();
    let mut alphabet: BTreeSet<char> = ps
        .iter()
        .chain(std::iter::once(&t))
        .flatten()
        .copied()
        .filter(|c| !matches!(c, '*' | '?'))
        .collect();
    // No pattern or template names it: it stands for every character they do not name.
    alphabet.insert('\u{0}');
    fn closure(p: &[char], mut set: BTreeSet<usize>) -> BTreeSet<usize> {
        let mut todo: Vec<usize> = set.iter().copied().collect();
        while let Some(i) = todo.pop() {
            if i < p.len() && p[i] == '*' && set.insert(i + 1) {
                todo.push(i + 1);
            }
        }
        set
    }
    fn step(p: &[char], set: &BTreeSet<usize>, c: char) -> BTreeSet<usize> {
        let mut next = BTreeSet::new();
        for &i in set {
            if i < p.len() {
                if p[i] == '*' {
                    next.insert(i);
                } else if p[i] == '?' || p[i] == c {
                    next.insert(i + 1);
                }
            }
        }
        closure(p, next)
    }
    type State = (BTreeSet<usize>, Vec<BTreeSet<usize>>);
    let start: State = (
        closure(&t, BTreeSet::from([0])),
        ps.iter().map(|p| closure(p, BTreeSet::from([0]))).collect(),
    );
    let mut seen: BTreeSet<State> = BTreeSet::from([start.clone()]);
    let mut todo = vec![start];
    let mut out = BTreeSet::new();
    while let Some((ts, pss)) = todo.pop() {
        if ts.contains(&t.len()) {
            out.insert(
                ps.iter()
                    .zip(&pss)
                    .map(|(p, s)| s.contains(&p.len()))
                    .collect(),
            );
        }
        for &c in &alphabet {
            let nt = step(&t, &ts, c);
            if nt.is_empty() {
                continue;
            }
            let next: State = (
                nt,
                ps.iter().zip(&pss).map(|(p, s)| step(p, s, c)).collect(),
            );
            if seen.insert(next.clone()) {
                todo.push(next);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The short ways give what the automata give: each pair of texts of up to three characters.
    #[test]
    fn a_text_without_a_wildcard_needs_no_automaton() {
        let mut texts = vec![String::new()];
        for from in [0, 1, 6] {
            for i in from..texts.len() {
                let longer = "aAb*?".chars().map(|c| format!("{}{c}", texts[i]));
                let longer: Vec<String> = longer.collect();
                texts.extend(longer);
            }
        }
        assert_eq!(texts.len(), 156);
        for p in &texts {
            for t in &texts {
                for case in [true, false] {
                    let all = std::slice::from_ref(p);
                    let slow = explored(all, t, case);
                    assert_eq!(profiles(all, t, case), slow, "{p} {t}");
                    let some = slow.iter().any(|v| v[0]);
                    let is = Match::Is(all.to_vec());
                    assert_eq!(is.covers_some(&Template(t), case), some, "{p} {t}");
                }
            }
        }
    }

    /// Every pattern of up to three characters against every value of up to three, over characters whose
    /// lower case is another byte, another length or a letter of ASCII (`K`, the Kelvin sign, is `k`).
    #[test]
    fn a_glob_reads_ascii_as_it_reads_any_text() {
        fn texts(alphabet: &[char]) -> Vec<String> {
            let mut all = vec![String::new()];
            let mut from = 0;
            for _ in 0..3 {
                let to = all.len();
                for i in from..to {
                    all.extend(
                        alphabet
                            .iter()
                            .map(|c| format!("{}{c}", all[i]))
                            .collect::<Vec<_>>(),
                    );
                }
                from = to;
            }
            all
        }
        // By the definition: `*` takes nothing, or one character and stays.
        fn plain(p: &[char], v: &[char]) -> bool {
            match (p.split_first(), v.split_first()) {
                (None, None) => true,
                (Some(('*', rest)), None) => plain(rest, v),
                (Some(('*', rest)), Some((_, tail))) => plain(rest, v) || plain(p, tail),
                (Some((c, rest)), Some((d, tail))) => (*c == '?' || c == d) && plain(rest, tail),
                _ => false,
            }
        }
        let chars = |s: &str| s.chars().collect::<Vec<char>>();
        for p in texts(&['*', '?', 'a', 'A', 'k', '\u{212a}']) {
            for v in texts(&['a', 'A', 'k', '\u{212a}', '\u{130}']) {
                let folded = plain(&chars(&p.to_lowercase()), &chars(&v.to_lowercase()));
                assert_eq!(glob(&p, &v, true), plain(&chars(&p), &chars(&v)), "{p} {v}");
                assert_eq!(glob(&p, &v, false), folded, "{p} {v}, no case");
            }
        }
    }

    #[test]
    fn a_template_is_covered_by_some_or_every_value() {
        let is = |p: &[&str]| Match::Is(p.iter().map(|s| s.to_string()).collect());
        let not = |p: &[&str]| Match::Not(p.iter().map(|s| s.to_string()).collect());
        let user = Template("arn:aws:rds-db:r:1:dbuser:db-A/?*");
        assert!(is(&["arn:aws:rds-db:r:1:dbuser:db-A/app"]).covers_some(&user, true));
        assert!(!is(&["arn:aws:rds-db:r:1:dbuser:db-A/app"]).covers_every(&user, true));
        assert!(is(&["arn:aws:rds-db:r:1:dbuser:*/app"]).covers_some(&user, true));
        assert!(!is(&["arn:aws:rds-db:r:1:dbuser:db-B/app"]).covers_some(&user, true));
        assert!(!is(&["arn:aws:rds-db:r:1:dbuser:db-A/"]).covers_some(&user, true));
        assert!(is(&["arn:aws:rds-db:r:1:dbuser:db-A/*"]).covers_every(&user, true));
        assert!(is(&["*"]).covers_every(&user, true));
        assert!(!is(&["arn:aws:rds-db:r:1:dbuser:db-A/?"]).covers_every(&user, true));
        assert!(is(&[
            "arn:aws:rds-db:r:1:dbuser:db-A/?",
            "arn:aws:rds-db:r:1:dbuser:db-A/??*"
        ])
        .covers_every(&user, true));
        assert!(not(&["arn:aws:rds-db:r:1:dbuser:db-A/app"]).covers_some(&user, true));
        assert!(!not(&["*"]).covers_some(&user, true));
        let any_id = Template("arn:aws:rds-db:r:1:dbuser:?*/?*");
        assert!(is(&["arn:aws:rds-db:r:1:dbuser:db-B/app"]).covers_some(&any_id, true));
        assert!(!is(&["arn:aws:rds-db:r:2:dbuser:*"]).covers_some(&any_id, true));
    }

    #[test]
    fn a_deny_covers_every_value_another_statement_allows_or_not() {
        let is = |p: &[&str]| Match::Is(p.iter().map(|s| s.to_string()).collect());
        let not = |p: &[&str]| Match::Not(p.iter().map(|s| s.to_string()).collect());
        let role = Template("arn:aws:iam::1:role/?*");
        let tmp = [is(&["arn:aws:iam::1:role/tmp-*"])];
        let every = |r: Option<&Match>, w: &[Match]| Match::covers_every_of(r, w, &role, true);
        assert!(every(Some(&is(&["arn:aws:iam::1:role/tmp-*"])), &tmp));
        assert!(every(Some(&is(&["arn:aws:iam::1:role/*"])), &tmp));
        assert!(every(None, &tmp));
        assert!(!every(Some(&is(&["arn:aws:iam::1:role/tmp-a*"])), &tmp));
        assert!(!every(Some(&not(&["arn:aws:iam::1:role/tmp-x"])), &tmp));
        assert!(every(Some(&not(&["arn:aws:iam::1:role/app"])), &tmp));
        let two = [tmp[0].clone(), is(&["arn:aws:iam::1:role/ci-*"])];
        assert!(!every(Some(&is(&["arn:aws:iam::1:role/tmp-*"])), &two));
        // Nothing of the template is allowed: nothing to cover.
        assert!(!every(None, &[is(&["arn:aws:iam::2:role/*"])]));
    }

    #[test]
    fn a_glob_has_star_and_question_mark_and_nothing_else() {
        assert!(glob("sqs:Send*", "sqs:SendMessage", true));
        assert!(glob("*", "", true));
        assert!(glob("a*b*c", "aXXbYYc", true));
        assert!(!glob("a*b*c", "aXXbYY", true));
        assert!(glob(
            "arn:aws:sqs:*:*:result*",
            "arn:aws:sqs:ap-northeast-1:1:results",
            true
        ));
        assert!(glob("s?s:*", "sqs:SendMessage", true));
        assert!(!glob("sqs:Send?", "sqs:SendMessage", true));
        // `[` is no wildcard of IAM.
        assert!(glob("q[1]", "q[1]", true));
        assert!(!glob("q[1]", "q1", true));
    }

    #[test]
    fn actions_ignore_case_and_resources_do_not() {
        let st = &statements(
            r#"{"Statement":{"Effect":"Allow","Action":"SNS:Publish","Resource":"arn:aws:sns:r:1:Orders"}}"#,
        )
        .unwrap()[0];
        assert!(st.applies("sns:Publish", "arn:aws:sns:r:1:Orders"));
        assert!(!st.applies("sns:Publish", "arn:aws:sns:r:1:orders"));
    }

    #[test]
    fn a_statement_may_leave_things_out() {
        let docs = [
            // Not an action, not a resource.
            (
                r#"{"Statement":[{"Effect":"Allow","NotAction":"sqs:Receive*","NotResource":"arn:q:b"}]}"#,
                [
                    ("sqs:SendMessage", "arn:q:a", true),
                    ("sqs:ReceiveMessage", "arn:q:a", false),
                    ("sqs:SendMessage", "arn:q:b", false),
                ],
            ),
            // No resource, as in a resource policy.
            (
                r#"{"Statement":[{"Effect":"Allow","Action":["sqs:*"],"Principal":"*"}]}"#,
                [
                    ("sqs:SendMessage", "arn:q:a", true),
                    ("sns:Publish", "arn:q:a", false),
                    ("sqs:SendMessage", "arn:q:b", true),
                ],
            ),
        ];
        for (doc, cases) in docs {
            let st = &statements(doc).unwrap()[0];
            for (action, arn, covered) in cases {
                assert_eq!(st.applies(action, arn), covered, "{doc} {action} {arn}");
            }
        }
    }

    #[test]
    fn a_principal_and_a_condition_are_read_as_the_statement_has_them() {
        let one = |principal: &str, condition: &str| {
            let doc = format!(
                r#"{{"Statement":{{"Effect":"Allow","Action":"*","Principal":{principal}{condition}}}}}"#
            );
            statements(&doc).unwrap().remove(0)
        };
        assert_eq!(one(r#""*""#, "").principal, Principal::Any);
        assert_eq!(one(r#""*""#, "").condition, None);
        assert_eq!(
            one(r#"{"AWS":["arn:aws:iam::1:root","*"]}"#, "").principal,
            Principal::Object {
                aws: Some(vec!["arn:aws:iam::1:root".into(), "*".into()]),
                service: Vec::new(),
                federated: Vec::new(),
                canonical: Vec::new(),
            }
        );
        assert_eq!(
            one(r#"{"Service":"sns.amazonaws.com"}"#, "").principal,
            Principal::Object {
                aws: None,
                service: vec!["sns.amazonaws.com".into()],
                federated: Vec::new(),
                canonical: Vec::new(),
            }
        );
        assert_eq!(
            one(r#""arn:aws:iam::1:root""#, "").principal,
            Principal::None
        );
        let keys: BTreeSet<String> = ["aws:sourcearn", "aws:username"].map(String::from).into();
        let values = one(
            r#""*""#,
            r#","Condition":{"StringNotEquals":{"aws:SourceVpc":["vpc-1","vpc-2"]},"Bool":{"aws:SecureTransport":false}}"#,
        )
        .condition
        .unwrap();
        assert!(values.contains(&Condition {
            operator: "StringNotEquals".into(),
            key: "aws:sourcevpc".into(),
            values: vec!["vpc-1".into(), "vpc-2".into()],
        }));
        assert!(values.contains(&Condition {
            operator: "Bool".into(),
            key: "aws:securetransport".into(),
            values: vec!["false".into()],
        }));
        assert_eq!(
            one(
                r#"{"AWS":"*"}"#,
                r#","Condition":{"ArnEquals":{"AWS:SourceArn":"x"},"StringEquals":{"aws:username":"y"}}"#
            )
            .condition_keys(),
            Some(keys)
        );
        assert_eq!(
            one(r#""*""#, r#","Condition":{}"#).condition_keys(),
            Some(BTreeSet::new())
        );
    }

    #[test]
    fn a_policy_is_one_statement_or_a_list_and_may_not_be_json() {
        assert_eq!(
            statements(r#"{"Statement":{"Effect":"Deny","Action":"*"}}"#)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(statements(r#"{"Statement":[]}"#).unwrap().len(), 0);
        assert_eq!(statements(r#"{"Version":"2012-10-17"}"#).unwrap().len(), 0);
        assert!(statements("not json").is_err());
    }

    #[test]
    fn the_managed_policies_that_are_known_are_read_whole() {
        let sqs = managed("arn:aws:iam::aws:policy/AmazonSQSFullAccess").unwrap();
        assert!(sqs[0].applies("sqs:SendMessage", "arn:aws:sqs:r:1:q"));
        assert!(!sqs[0].applies("sns:Publish", "arn:aws:sns:r:1:t"));
        let execution =
            managed("arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole").unwrap();
        assert!(execution[0].applies("sqs:ReceiveMessage", "arn:aws:sqs:r:1:q"));
        assert!(!execution[0].applies("sqs:SendMessage", "arn:aws:sqs:r:1:q"));
        for (arn, entry) in managed_table() {
            assert!(!entry.statements().is_empty(), "{arn}");
        }
        assert_eq!(managed("arn:aws:iam::aws:policy/Other"), None);
        assert!(allow_everything().applies("sqs:SendMessage", "arn:aws:sqs:r:1:q"));
    }
}
