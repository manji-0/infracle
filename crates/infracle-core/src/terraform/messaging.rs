//! What the channels of every provider share (docs/compromise.md, S3b and S3c): the notes, in
//! the order of the state; who may send to a channel, and the rule that a channel anyone may
//! send to names no part outside the state; the role of its readers; and the external component
//! that stands for a sender outside the state.

use super::build::{Ids, Pass};
use super::iam_sets::Item;
use super::skeleton::{
    DeclName, Deed, Field, Fulfil, Grantee, Identity, KeyNeed, Proof, Target, Ty, Wrap,
};
use super::state::Address;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Display;

/// The notes of a provider's channels, each with the resource it names: they are written in the
/// order of the state by that resource, and the ones that name none last.
#[derive(Default)]
pub(super) struct Notes(Vec<(String, String)>);

/// A Deny, a ceiling or a boundary that the import reads as less than it may be. Whoever has one writes
/// the marked deny it calls for ([`Dropped::on`], [`Unread`](super::iam_sets::Unread)): nothing else
/// takes it.
#[must_use = "a deny that is left out is written with a mark"]
#[derive(Clone, Copy, Debug)]
pub(super) struct Dropped(());

impl Dropped {
    /// The marked denies are written where the statement is read, from the statement itself.
    pub(super) fn is_read_in(self, _place: &'static str) {}

    /// What is dropped binds nobody of the model.
    pub(super) fn binds_nobody(self, _why: &'static str) {}

    /// One that no note tells of. `why` is for who reads the code.
    pub(super) fn without_note(_why: &'static str) -> Dropped {
        Dropped(())
    }

    /// The marked deny of `deed` on `target`.
    pub(super) fn on(self, deed: Deed, target: Grantee) -> Item {
        Item {
            deed,
            target,
            conditions: Vec::new(),
            proof: Proof::Assumed,
        }
    }
}

/// A note says which way it errs (docs/permission-questions.md, Decision 2), and one that calls for a
/// mark gives what the mark is made from.
impl Notes {
    /// It gives a right that may not be there: the right is only assumed.
    pub(super) fn gives(&mut self, owner: impl Display, rest: impl Display) -> Proof {
        self.add(owner, rest);
        Proof::Assumed
    }

    /// The same, of rights that were marked where they were made: the note gathers them.
    pub(super) fn gave(&mut self, owner: impl Display, rest: impl Display) {
        self.add(owner, rest);
    }

    /// It leaves out a deny, a ceiling or a boundary, or reads less of it than there may be.
    pub(super) fn denies(&mut self, owner: impl Display, rest: impl Display) -> Dropped {
        self.add(owner, rest);
        Dropped(())
    }

    /// Whoever reads the data may need the key.
    pub(super) fn key(&mut self, owner: impl Display, rest: impl Display) -> KeyNeed {
        self.add(owner, rest);
        KeyNeed::Maybe
    }

    /// It gives too much or denies too little on a step that `can` never takes (Decision 4): `pass`,
    /// `grant`, `revoke`, a takeover, `codeFrom`, a sender.
    pub(super) fn beside(&mut self, owner: impl Display, rest: impl Display) {
        self.add(owner, rest);
    }

    /// It leaves the account of a component out, which the missing field shows.
    pub(super) fn place(&mut self, owner: impl Display, rest: impl Display) {
        self.add(owner, rest);
    }

    /// It leaves a right out.
    pub(super) fn less(&mut self, owner: impl Display, rest: impl Display) {
        self.add(owner, rest);
    }

    /// It says nothing of what a set may do.
    pub(super) fn other(&mut self, owner: impl Display, rest: impl Display) {
        self.add(owner, rest);
    }

    /// `owner: rest`, once.
    fn add(&mut self, owner: impl Display, rest: impl Display) {
        let (owner, text) = (owner.to_string(), format!("{owner}: {rest}"));
        if !self.0.iter().any(|(_, t)| *t == text) {
            self.0.push((owner, text));
        }
    }

    pub(super) fn sorted(mut self, ids: &Ids<'_>) -> Vec<String> {
        // A stable sort: notes that name the same resource stay in the order they were found.
        self.0
            .sort_by_cached_key(|(owner, _)| ids.position(owner).unwrap_or(usize::MAX));
        self.0.into_iter().map(|(_, text)| text).collect()
    }
}

/// Who may put a message in a channel.
#[derive(Default)]
pub(super) struct Senders<'a> {
    /// The parts of the state that may send.
    pub(super) parts: BTreeSet<&'a Address>,
    /// The senders outside the state, each an external component an attacker may take over:
    /// another AWS account, a principal of Google Cloud.
    pub(super) outside: BTreeSet<Identity>,
    /// Anyone may send.
    pub(super) all: bool,
}

impl Senders<'_> {
    /// The senders outside the state that make a part of their own. None when anyone may send:
    /// a part to take over adds nothing to that (as S2c's `allowsAll` adds no external source
    /// for a range of Cloudflare).
    pub(super) fn outside(&self) -> impl Iterator<Item = &Identity> {
        self.outside.iter().filter(|_| !self.all)
    }

    /// `sendersAll: true`, or the senders.
    pub(super) fn field(&self) -> Field {
        if self.all {
            return Field::SendersAll;
        }
        let parts = self.parts.iter().map(|a| Identity::Resource((*a).clone()));
        Field::Senders(parts.chain(self.outside().cloned()).collect())
    }
}

/// `deliversTo` of a channel: the role of its readers, or nothing when it has none.
pub(super) fn delivers_to(channel: &Address, readers: &[&Address]) -> Field {
    Field::DeliversTo(if readers.is_empty() {
        Vec::new()
    } else {
        vec![Identity::Readers(channel.clone())]
    })
}

/// The readers roles each reader fulfils, in the order of the channels.
pub(super) fn readers_fulfils<'a: 'c, 'c>(
    channels: impl IntoIterator<Item = (&'c Address, &'c [&'a Address])>,
) -> HashMap<&'a Address, Vec<Fulfil>> {
    let mut fulfils: HashMap<&'a Address, Vec<Fulfil>> = HashMap::new();
    for (channel, readers) in channels {
        for reader in readers {
            fulfils.entry(*reader).or_default().push(Fulfil {
                role: Identity::Readers(channel.clone()),
                wrap: Wrap::Plain,
            });
        }
    }
    fulfils
}

/// The role of the readers of the channel `channel`, declared as `name`: `<Name>Readers`.
pub(super) fn declare_readers(p: &mut Pass<'_>, channel: &Address, name: &DeclName) {
    p.declare_channel_identity(
        Identity::Readers(channel.clone()),
        format!("{}Readers", name.as_str()),
        Ty::Role,
        format!("{channel} (readers)"),
        vec![Field::Needs(1)],
    );
}

/// A sender outside the state, declared as `name`: an external component on the Internet that
/// an attacker may take over.
pub(super) fn declare_external(
    p: &mut Pass<'_>,
    identity: Identity,
    name: DeclName,
    label: String,
) {
    p.declare_channel_named(
        identity,
        name,
        Ty::Component,
        label,
        vec![
            Field::Type("external"),
            Field::Scope("external"),
            Field::Attaches(vec![Target::Internet(Proof::Proven)]),
            Field::Compromisable(true),
        ],
    );
    p.use_internet();
}
