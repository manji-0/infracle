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
        "during" => {
            ". It takes `.from(N)`; what can be done while something is down is not asked yet"
        }
        "except" => ". It takes `.from(N)`, and has one subject, so there is none to take out",
        _ => ". It takes `.from(N)`",
    }
}

impl Resolver {
    /// `can(X, "deed", target).from(N)`.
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
        let mut from = p.chain.iter().filter(|c| c.name.name == "from");
        let origin = match (from.next(), from.next()) {
            (None, _) => Some(None),
            (Some(_), Some(second)) => {
                let message = "`.from` is given twice";
                self.err(Code::InvalidClause, second.name.span, message);
                None
            }
            (Some(from), None) => match from.args.first() {
                Some(arg) if from.args.len() == 1 => match self.node(arg, &[Root::Network]) {
                    Some(Node::Network(n)) => Some(Some(n)),
                    _ => None,
                },
                _ => None,
            },
        };
        if let (Some(subject), Some(access), Some(origin)) = (subject, access, origin) {
            self.model.can.push(CanCheck {
                subject,
                access,
                origin,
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
