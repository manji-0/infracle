//! IAM policies as the send of a message reads them (docs/compromise.md, S3b, Reading AWS
//! permissions): a statement says who may do what to which resource, and a policy is its list of
//! statements. Everything here is pure: text in, typed statements out.

use serde_json::Value;
use std::collections::BTreeSet;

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

/// What a managed policy of AWS allows that a send can use: the actions it allows on every
/// resource. The content is not in a state, so the ones that are common are here, from the AWS
/// Managed Policy Reference
/// (`https://docs.aws.amazon.com/aws-managed-policy/latest/reference/<name>.html`, read
/// 2026-12-06). Only the statements that can allow or deny a send.
const MANAGED: [(&str, &[&str]); 5] = [
    (
        "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole",
        &[],
    ),
    (
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
        &[],
    ),
    (
        "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
        &[],
    ),
    ("arn:aws:iam::aws:policy/AmazonSQSFullAccess", &["sqs:*"]),
    ("arn:aws:iam::aws:policy/AmazonSNSFullAccess", &["sns:*"]),
];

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
    fn covers(&self, value: &str, case_sensitive: bool) -> bool {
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
    /// `{"AWS": ...}`: accounts and roles by ARN, or `"*"`.
    Aws(Vec<String>),
    /// Any other `Principal` object: a service, a federated user. Read through the
    /// subscriptions, not as a sender.
    Service,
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
    /// The keys of the `Condition`, in lower case, once each. `None` when the statement has no
    /// `Condition`; `Some` of none when it has an empty one.
    pub condition: Option<BTreeSet<String>>,
}

impl Statement {
    /// A statement that allows `actions` on every resource.
    fn allow(actions: &[&str]) -> Statement {
        Statement {
            effect: Effect::Allow,
            action: Match::Is(actions.iter().map(|a| a.to_string()).collect()),
            resource: Some(Match::Is(vec!["*".to_string()])),
            principal: Principal::None,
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
            Some(Value::Object(o)) => match o.get("AWS") {
                Some(aws) => Principal::Aws(texts(aws)),
                None => Principal::Service,
            },
            _ => Principal::None,
        };
        let condition = st.get("Condition").map(|c| {
            c.as_object()
                .into_iter()
                .flat_map(|ops| ops.values())
                .filter_map(Value::as_object)
                .flat_map(|keys| keys.keys())
                .map(|k| k.to_lowercase())
                .collect()
        });
        Some(Statement {
            effect,
            action,
            resource,
            principal,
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

/// The statements of an AWS managed policy this reading knows, `None` for any other.
pub(super) fn managed(arn: &str) -> Option<Vec<Statement>> {
    let (_, actions) = MANAGED.iter().find(|(known, _)| *known == arn)?;
    Some(if actions.is_empty() {
        Vec::new()
    } else {
        vec![Statement::allow(actions)]
    })
}

/// What a managed policy with no known content is read as: every action on every resource.
pub(super) fn allow_everything() -> Statement {
    Statement::allow(&["*"])
}

/// Whether `value` matches `pattern`, where `*` stands for any run of characters and `?` for one
/// (IAM has no other wildcard). With `case_sensitive` false both are read in lower case.
pub(super) fn glob(pattern: &str, value: &str, case_sensitive: bool) -> bool {
    let fold = |s: &str| -> Vec<char> {
        if case_sensitive {
            s.chars().collect()
        } else {
            s.to_lowercase().chars().collect()
        }
    };
    let (p, v) = (fold(pattern), fold(value));
    let (mut pi, mut vi) = (0, 0);
    // Where the last `*` was, and the part of the value it has taken so far.
    let mut star: Option<(usize, usize)> = None;
    while vi < v.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, vi));
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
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
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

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
            Principal::Aws(vec!["arn:aws:iam::1:root".into(), "*".into()])
        );
        assert_eq!(
            one(r#"{"Service":"sns.amazonaws.com"}"#, "").principal,
            Principal::Service
        );
        assert_eq!(
            one(r#""arn:aws:iam::1:root""#, "").principal,
            Principal::None
        );
        let keys: BTreeSet<String> = ["aws:sourcearn", "aws:username"].map(String::from).into();
        assert_eq!(
            one(
                r#"{"AWS":"*"}"#,
                r#","Condition":{"ArnEquals":{"AWS:SourceArn":"x"},"StringEquals":{"aws:username":"y"}}"#
            )
            .condition,
            Some(keys)
        );
        assert_eq!(
            one(r#""*""#, r#","Condition":{}"#).condition,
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
    fn the_managed_policies_that_are_known_send_nothing_or_everything_of_their_service() {
        let sqs = managed("arn:aws:iam::aws:policy/AmazonSQSFullAccess").unwrap();
        assert!(sqs[0].applies("sqs:SendMessage", "arn:aws:sqs:r:1:q"));
        assert!(!sqs[0].applies("sns:Publish", "arn:aws:sns:r:1:t"));
        let execution =
            managed("arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole").unwrap();
        assert!(execution.is_empty());
        assert_eq!(managed("arn:aws:iam::aws:policy/Other"), None);
        assert!(allow_everything().applies("sqs:SendMessage", "arn:aws:sqs:r:1:q"));
    }
}
