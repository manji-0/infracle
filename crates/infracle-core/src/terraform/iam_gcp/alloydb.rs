//! The rows of AlloyDB (docs/iam-import.md, the action table). No policy is on a
//! cluster or an instance, so a grant on the project, the folder or the organization is what reaches them, and it reaches
//! every instance there. Those of a cluster share one storage.

use super::super::alloydb::same_cluster;
use super::*;
use Source::{Inference, Page};

const USER: &str = "google_alloydb_user";

/// The permissions that open a session in the database, as a user of it. What the session may do is up to the user.
const SESSIONS: [&str; 3] = [
    "alloydb.users.login",
    "alloydb.instances.executeSql",
    "alloydb.instances.executeSqlReadOnly",
];

pub(super) const ROWS: [(&str, Deed, Source, Proves); 13] = [
    ("alloydb.clusters.export", Deed::Read, Page, No),
    ("alloydb.clusters.import", Deed::Write, Page, No),
    // A user with a password of the caller's.
    ("alloydb.users.create", Deed::Read, Inference, No),
    ("alloydb.users.create", Deed::Write, Inference, No),
    ("alloydb.users.update", Deed::Read, Inference, No),
    ("alloydb.users.update", Deed::Write, Inference, No),
    (SESSIONS[0], Deed::Read, Inference, No),
    (SESSIONS[0], Deed::Write, Inference, No),
    (SESSIONS[1], Deed::Read, Inference, No),
    (SESSIONS[1], Deed::Write, Inference, No),
    (SESSIONS[2], Deed::Read, Inference, No),
    // "You cannot delete the primary instance if the cluster contains any read pool instances", and the state does not
    // show that there is none.
    (
        "alloydb.instances.delete",
        Deed::Delete,
        Page,
        When(AlloyDbReadPool),
    ),
    // It takes the instances with it only where the caller asks for that.
    ("alloydb.clusters.delete", Deed::Delete, Page, No),
];

pub(super) fn rows() -> impl Iterator<Item = RowOf> {
    ROWS.iter()
        .map(|(p, d, _, x)| (*p, *d, Kind::AlloyDb, false, *x))
}

/// Whether `member` may hold what a permission gives on an instance: any but one that opens a session, and such a one
/// where the member may be a user of the database. Where the state lists the IAM users of the cluster, it is one of
/// them. A group, and a member that is not one person or one service account, may hold any.
pub(super) fn admits(ids: &Ids<'_>, permission: &str, r: &Resource, member: &str) -> bool {
    let of_one = ["user:", "serviceAccount:"];
    let email = of_one.iter().find_map(|k| member.strip_prefix(k));
    let (true, Some(email)) = (SESSIONS.contains(&permission), email) else {
        return true;
    };
    let of_this = |u: &Resource| match (u.attrs.text("cluster"), r.attrs.text("cluster")) {
        (Some(a), Some(b)) => same_cluster(ids, a, b),
        _ => Same::Maybe,
    };
    let users = ids.of_type(USER).iter().copied();
    let users: Vec<(&Resource, Same)> = users
        .filter(|u| u.attrs.text("user_type") != Some("ALLOYDB_BUILT_IN"))
        .map(|u| (u, of_this(u)))
        .filter(|(_, of)| *of != Same::No)
        .collect();
    let is_listed = users.iter().any(|(_, of)| *of == Same::Yes);
    // The user of a service account is its email without the last part.
    let own = [Some(email), email.strip_suffix(".gserviceaccount.com")];
    !is_listed
        || users.iter().any(|(u, _)| {
            let is_one = u.attrs.text("user_type") == Some("ALLOYDB_IAM_USER");
            let name = u.attrs.text("user_id");
            let is_own = |n: &str| own.iter().flatten().any(|o| o.eq_ignore_ascii_case(n));
            !is_one || name.is_none_or(is_own)
        })
}
