use super::Resolver;
use crate::diag::Code;
use crate::model::*;
use crate::types::Root;
use infracle_syntax::{Arg, Call, Ident};

impl Resolver {
    /// Records that `id` names the declaration `first_decl` holds for it, if there is one.
    fn refer_decl(&mut self, id: &Ident) {
        if let Some(&decl) = self.first_decl.get(&id.name) {
            self.refer(id.span, RefTarget::Decl(decl));
        }
    }

    pub(super) fn arity(&mut self, call: &Call, want: usize) -> bool {
        let ok = call.args.len() == want;
        if !ok {
            self.err(
                Code::BadArity,
                call.span,
                format!(
                    "`{}` takes {want} argument(s), found {}",
                    call.name.name,
                    call.args.len()
                ),
            );
        }
        ok
    }

    /// Resolves an argument that must name a declaration of one of the given roots.
    pub(super) fn node(&mut self, arg: &Arg, roots: &[Root]) -> Option<Node> {
        let Arg::Ident(id) = arg else {
            self.err(Code::WrongKind, arg.span(), "expected a name");
            return None;
        };
        if self.poisoned.contains(&id.name) {
            self.refer_decl(id);
            return None;
        }
        let Some(node) = self.model.lookup(&id.name) else {
            if self.use_of_deleted(&id.name, id.span) {
                return None;
            }
            self.err(
                Code::UnknownReference,
                id.span,
                format!("`{}` is not declared", id.name),
            );
            return None;
        };
        let root = match node {
            Node::Domain(_) => Root::Domain,
            Node::Component(_) => Root::Component,
            Node::Role(_) => Root::Role,
            Node::Service(_) => Root::Service,
            Node::Scenario(_) => Root::Scenario,
            Node::Network(_) => Root::Network,
            Node::Link(_) => Root::Link,
            Node::Flow(_) => Root::Flow,
            Node::Firewall(_) => Root::Firewall,
            Node::PermissionSet(_) => Root::PermissionSet,
            Node::Account(_) => Root::Account,
            Node::Policy(_) => Root::Policy,
            Node::Guardrail(_) | Node::UnreadGuardrail(_) => Root::Guardrail,
        };
        self.refer_decl(id);
        if roots.contains(&root) {
            Some(node)
        } else {
            self.err(
                Code::WrongKind,
                id.span,
                format!(
                    "`{}` is {}, expected {}",
                    id.name,
                    with_article(root.word()),
                    roots
                        .iter()
                        .map(|r| with_article(r.word()))
                        .collect::<Vec<_>>()
                        .join(" or ")
                ),
            );
            None
        }
    }
}

/// `a component`, `an account`.
fn with_article(word: &str) -> String {
    let an = word.starts_with(['a', 'e', 'i', 'o', 'u']);
    format!("{} {word}", if an { "an" } else { "a" })
}
