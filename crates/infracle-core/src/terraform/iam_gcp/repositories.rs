//! The rows on the repositories of images of Artifact Registry (docs/compute-roles.md, Implemented (P51g)). The page of
//! the roles gives each permission a name and no sentence, so which of them moves a tag is an inference from the
//! REST methods of tags, versions and repositories.

use super::super::images;
use super::*;
use Source::{Inference, Page};

pub(super) const REPOSITORIES: [(&str, Deed, Source); 14] = [
    (UPLOAD, Deed::Write, Page),
    ("artifactregistry.tags.update", Deed::Write, Inference),
    ("artifactregistry.tags.create", Deed::Write, Inference),
    // What a remote or a virtual repository takes its images from ([`applies`]).
    (UPDATE, Deed::Write, Inference),
    (
        "artifactregistry.repositories.downloadArtifacts",
        Deed::Read,
        Page,
    ),
    (
        "artifactregistry.repositories.exportArtifacts",
        Deed::Read,
        Inference,
    ),
    ("artifactregistry.files.download", Deed::Read, Inference),
    (DELETE, Deed::Delete, Page),
    (
        "artifactregistry.repositories.deleteArtifacts",
        Deed::Delete,
        Page,
    ),
    ("artifactregistry.packages.delete", Deed::Delete, Page),
    ("artifactregistry.versions.delete", Deed::Delete, Page),
    ("artifactregistry.tags.delete", Deed::Delete, Inference),
    // A cleanup policy that deletes every version.
    (UPDATE, Deed::Delete, Inference),
    (
        "artifactregistry.repositories.setIamPolicy",
        Deed::Grant,
        Page,
    ),
];

const UPLOAD: &str = "artifactregistry.repositories.uploadArtifacts";
const UPDATE: &str = "artifactregistry.repositories.update";
const DELETE: &str = "artifactregistry.repositories.delete";

/// What the same member needs beside a write of the repository. A push names an image by a tag that is there, and
/// moves it. Where the tags are immutable, "all tags" are kept "from being modified, moved or deleted", and whoever may
/// change the setting, or delete the repository and make it again, first does that. A tag that is only created is
/// new, unless its old one can be deleted.
pub(super) fn beside(permission: &str, r: Option<&Resource>) -> Need {
    let opens = r.is_none_or(|r| images::opens(r, None));
    match permission {
        UPDATE => Need::Nothing,
        "artifactregistry.tags.create" if opens => Need::Beside(&FREES),
        _ if opens => Need::Nothing,
        _ => Need::Beside(&FIXES),
    }
}

/// What frees a tag of a repository whose tags may move.
const FREES: [&str; 5] = [
    "artifactregistry.tags.delete",
    "artifactregistry.versions.delete",
    "artifactregistry.packages.delete",
    "artifactregistry.repositories.deleteArtifacts",
    DELETE,
];
/// What ends the immutability of the tags of a repository.
const FIXES: [&str; 2] = [UPDATE, DELETE];

pub(super) fn seconds() -> impl Iterator<Item = &'static str> {
    FREES.into_iter().chain([UPDATE])
}

/// Whether a permission gives its deed on `r`: nobody pushes to a remote or a virtual repository, and what it serves
/// is in its settings.
pub(super) fn applies(permission: &str, deed: Deed, r: &Resource) -> bool {
    match (permission, deed) {
        (UPDATE, Deed::Write) => r.attrs.text("mode").is_none() || !images::takes_pushes(r),
        (_, Deed::Write) => images::takes_pushes(r),
        ("artifactregistry.tags.delete", _) => images::opens(r, None),
        _ => true,
    }
}

pub(super) fn rows() -> impl Iterator<Item = (&'static str, Deed, Kind, bool)> {
    let all = REPOSITORIES.iter();
    all.map(|(p, d, _)| (*p, *d, Kind::Repository, false))
}
