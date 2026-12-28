//! The check `can` (docs/permission-questions.md, Decisions 1, 3 and 4).

use super::permissions::pattern;
use super::Resolver;
use crate::diag::Code;
use crate::model::*;
use crate::types::Root;
use infracle_syntax::{Arg, Predicate};

/// What a method that another check has, or that a later stage reads, is not on a `can`.
pub(super) fn why_not(method: &str) -> &'static str {
    match method {
        "except" => {
            ". It takes `.from(N)` and `.during(S)`, and has one subject, so there is none to take out"
        }
        _ => ". It takes `.from(N)` and `.during(S)`",
    }
}

impl Resolver {
    /// The one argument of the method `word` of `p`: `Some(None)` when the method is not there, `None` after
    /// an error.
    fn once(&mut self, p: &Predicate, word: &str, kind: Root) -> Option<Option<Node>> {
        let mut all = p.chain.iter().filter(|c| c.name.name == word);
        match (all.next(), all.next()) {
            (None, _) => Some(None),
            (Some(_), Some(second)) => {
                let message = format!("`.{word}` is given twice");
                self.err(Code::InvalidClause, second.name.span, message);
                None
            }
            (Some(call), None) => match call.args.as_slice() {
                [arg] => self.node(arg, &[kind]).map(Some),
                _ => None,
            },
        }
    }

    /// `can(X, "deed", target).from(N).during(S)`.
    pub(super) fn can(&mut self, p: &Predicate) {
        let call = &p.call;
        let subject = match &call.args[0] {
            Arg::Str { text, span } => {
                self.err(
                    Code::InvalidClause,
                    *span,
                    format!(
                        "`can` has one subject, a permission set or a component, and \"{text}\" is a pattern; write one check for each set that has to be able to"
                    ),
                );
                None
            }
            arg => match self.node(arg, &[Root::PermissionSet, Root::Component]) {
                Some(Node::PermissionSet(s)) => Some(Holder::Set(s)),
                Some(Node::Component(c)) => Some(Holder::Component(c)),
                _ => None,
            },
        };
        let access = self.access(&call.args[1], &call.args[2]);
        let origin = self.once(p, "from", Root::Network);
        let during = self.once(p, "during", Root::Scenario);
        if let (Some(subject), Some(access), Some(origin), Some(during)) =
            (subject, access, origin, during)
        {
            let origin = origin.map(|n| match n {
                Node::Network(n) => n,
                _ => unreachable!("a network was asked for"),
            });
            let during = during.map(|s| match s {
                Node::Scenario(s) => s,
                _ => unreachable!("a scenario was asked for"),
            });
            self.model.can.push(CanCheck {
                subject,
                access,
                origin,
                during,
                span: p.span,
            });
        }
    }

    /// The deed, `word`, and what it is done to.
    fn access(&mut self, word: &Arg, target: &Arg) -> Option<Access> {
        let Arg::Str { text, span } = word else {
            let message = match word {
                Arg::Call(_) => "`can` asks about one deed; write one check for each",
                _ => "`can` takes the deed in quotes, as in `can(BreakGlass, \"delete\", Orders)`",
            };
            self.err(Code::InvalidClause, word.span(), message);
            return None;
        };
        if text == HOLD {
            return match target {
                Arg::Str { text, span } => {
                    Some(Access::Hold(SetRef::Pattern(pattern(text, *span))))
                }
                _ => match self.node(target, &[Root::PermissionSet]) {
                    Some(Node::PermissionSet(s)) => Some(Access::Hold(SetRef::Set(s))),
                    _ => None,
                },
            };
        }
        let action = Action::DATA.into_iter().find(|a| a.word() == text);
        let Some(action) = action else {
            let message = match text.as_str() {
                "any" => "`can` asks about one deed, and \"any\" is met by the least of three; write a check for each of \"read\", \"write\" and \"delete\"".to_string(),
                _ => format!("`can` asks about \"read\", \"write\", \"delete\" or \"hold\", not \"{text}\""),
            };
            self.err(Code::InvalidClause, *span, message);
            return None;
        };
        let data = match target {
            Arg::Str { text, span } => Data::Pattern(pattern(text, *span)),
            _ => match self.node(target, &[Root::Component, Root::Role]) {
                Some(Node::Component(c)) => Data::Component(c),
                Some(Node::Role(r)) => Data::Role(r),
                _ => return None,
            },
        };
        Some(Access::Do(action, data))
    }
}
