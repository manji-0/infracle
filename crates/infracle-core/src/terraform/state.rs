//! The records of a Terraform state, as the generator reads them. A reader of
//! `terraform show -json` builds these at the boundary (`infracle-cli`); nothing here knows
//! JSON.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The address of a managed resource: `module.net.aws_subnet.private["a"]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(String, bool);

impl Address {
    pub fn new(text: impl Into<String>) -> Self {
        Address(text.into(), false)
    }

    /// The name of something the state proves to exist and holds no resource of: the secret RDS
    /// keeps a master password in. The import reads it as a resource, but no declaration writes it
    /// as `terraform`.
    pub(super) fn made(label: impl Into<String>) -> Self {
        Address(label.into(), true)
    }

    pub(super) fn is_made(&self) -> bool {
        self.1
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The modules the address is inside, outermost first, each with its `for_each` key or
    /// `count` index: `module.net["a"].module.db[0].aws_db_instance.x` is `net["a"]`, `db[0]`.
    pub fn modules(&self) -> Vec<&str> {
        let segments = split_segments(&self.0);
        let mut names = Vec::new();
        let mut at = segments.iter();
        while let Some(&word) = at.next() {
            if word != "module" {
                break;
            }
            match at.next() {
                Some(&name) => names.push(name),
                None => break,
            }
        }
        names
    }
}

impl Address {
    /// The type of the resource: `aws_vpc` of `module.net.aws_vpc.main["a.b"]`.
    pub fn tf_type(&self) -> &str {
        split_segments(&self.0)
            .iter()
            .rev()
            .nth(1)
            .copied()
            .unwrap_or_default()
    }
}

/// The dot-separated parts of an address, keeping a quoted index such as `["a.b"]` whole.
fn split_segments(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut depth, mut quoted, mut escaped) = (0, 0, false, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '[' if !quoted => depth += 1,
            ']' if !quoted => depth -= 1,
            '.' if !quoted && depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The `for_each` key or `count` index of an instance of a resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Index {
    Key(String),
    Count(u64),
}

/// An attribute value. Of the numbers, only integers are kept (a route's `priority`), and no
/// null: an attribute that is not here reads as absent.
#[derive(Clone, Debug, PartialEq)]
pub enum Attr {
    Text(String),
    Flag(bool),
    Int(i64),
    List(Vec<Attr>),
    Block(Attrs),
}

/// The attributes of a resource, or of one of its nested blocks, the names of those the state writes as
/// null, and of those of which a part is left out: a null or a fraction in a list, or a value that the state
/// marks as withheld.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Attrs(BTreeMap<String, Attr>, BTreeSet<String>, BTreeSet<String>);

impl Attrs {
    pub fn new(entries: impl IntoIterator<Item = (String, Attr)>) -> Self {
        Attrs(
            entries.into_iter().collect(),
            BTreeSet::new(),
            BTreeSet::new(),
        )
    }

    /// The same attributes, with the names of those that are null.
    pub fn with_nulls(self, names: impl IntoIterator<Item = String>) -> Self {
        Attrs(self.0, names.into_iter().collect(), self.2)
    }

    /// The same attributes, with the names of those of which a part is left out.
    pub fn with_partial(self, names: impl IntoIterator<Item = String>) -> Self {
        Attrs(self.0, self.1, names.into_iter().collect())
    }

    /// Whether the attribute is not whole here: see [`Attrs`].
    pub(super) fn is_partial(&self, name: &str) -> bool {
        self.2.contains(name)
    }

    pub(super) fn partial(&self) -> impl Iterator<Item = &str> {
        self.2.iter().map(String::as_str)
    }

    /// The names of the attributes that the state writes as null.
    pub(super) fn nulls(&self) -> impl Iterator<Item = &str> {
        self.1.iter().map(String::as_str)
    }

    pub(super) fn get(&self, name: &str) -> Option<&Attr> {
        self.0.get(name)
    }

    /// Whether the state writes the attribute as null, which [`Attrs::has`] does not tell from one that is
    /// not there. In a map whose keys are free, only one that is not there is stated to be none.
    pub fn is_null(&self, name: &str) -> bool {
        self.1.contains(name)
    }

    /// Replaces the text `from` with `to` in the attribute `key`, a text or a list of texts.
    fn rename(&mut self, key: &str, from: &str, to: &str) {
        match self.0.get_mut(key) {
            Some(Attr::Text(t)) if t == from => *t = to.to_string(),
            Some(Attr::List(items)) => {
                for item in items {
                    if matches!(item, Attr::Text(t) if t == from) {
                        *item = Attr::Text(to.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    /// A string attribute. An empty string reads as absent: the provider writes `""` for a
    /// reference that is not set.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.0.get(name) {
            Some(Attr::Text(s)) if !s.is_empty() => Some(s),
            _ => None,
        }
    }

    pub fn flag(&self, name: &str) -> Option<bool> {
        match self.0.get(name) {
            Some(Attr::Flag(b)) => Some(*b),
            _ => None,
        }
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        match self.0.get(name) {
            Some(Attr::Int(n)) => Some(*n),
            _ => None,
        }
    }

    /// The strings of a list attribute; none when it is absent or not a list.
    pub fn texts(&self, name: &str) -> Vec<&str> {
        match self.0.get(name) {
            Some(Attr::List(items)) => items
                .iter()
                .filter_map(|a| match a {
                    Attr::Text(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// A nested object, such as a Cloudflare zone's `plan` or a load balancer's `region_pools`.
    pub fn block(&self, name: &str) -> Option<&Attrs> {
        match self.0.get(name) {
            Some(Attr::Block(b)) => Some(b),
            _ => None,
        }
    }

    /// Every attribute the state writes, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Attr)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the state writes the attribute at all, even as `""`. A null is left out when the
    /// state is read, so `false` is also a value the state does not give (a plan writes null
    /// for one known only after apply).
    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Whether the attribute is set to something: a non-empty text, list or object, `true`, or
    /// a number other than zero. The provider writes an unset list as `null` or as `[]`, and an
    /// unset flag as `null` or `false`; both read as not set.
    pub fn is_set(&self, name: &str) -> bool {
        match self.0.get(name) {
            None => false,
            Some(Attr::Text(t)) => !t.is_empty(),
            Some(Attr::Flag(b)) => *b,
            Some(Attr::Int(n)) => *n != 0,
            Some(Attr::List(items)) => !items.is_empty(),
            Some(Attr::Block(b)) => !b.is_empty(),
        }
    }

    /// The nested blocks of a list-of-blocks attribute, such as a route table's `route`.
    pub fn blocks(&self, name: &str) -> Vec<&Attrs> {
        match self.0.get(name) {
            Some(Attr::List(items)) => items
                .iter()
                .filter_map(|a| match a {
                    Attr::Block(b) => Some(b),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// One managed resource instance of the state.
#[derive(Clone, Debug, PartialEq)]
pub struct Resource {
    pub address: Address,
    /// The Terraform resource type: `aws_subnet`.
    pub tf_type: String,
    pub name: String,
    pub index: Option<Index>,
    pub attrs: Attrs,
}

impl Resource {
    /// The `id` the provider gave the resource. Other resources name it in their attributes.
    pub fn id(&self) -> Option<&str> {
        self.attrs.text("id")
    }

    pub fn arn(&self) -> Option<&str> {
        self.attrs.text("arn")
    }

    /// A data source the import reads (`data.aws_iam_policy.basic`), not a managed resource: its
    /// type may be a managed resource's too.
    pub fn is_data(&self) -> bool {
        let segments = split_segments(self.address.as_str());
        segments.len() >= 3 && segments[segments.len() - 3] == "data"
    }
}

/// The managed resources of a state, in the order `terraform show -json` lists them. Data
/// sources are not part of it, but for the few the import reads.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub resources: Vec<Resource>,
    /// The states with the guardrails of this one were added ([`State::add_guardrails`]).
    pub guardrails: bool,
    /// Such a state holds a limit on Google Cloud that the import does not read.
    pub google_limits: bool,
    /// What the state does not prove is read as the widest world has it, and no mark is written: as the import
    /// wrote it before the marks (docs/permission-questions.md, Decision 2). [`super::drift`] compares a
    /// declaration without `marked: true` with that.
    pub unmarked: bool,
}

/// The types read from a state given with `--guardrails` as guardrails (docs/guardrail-import.md,
/// Decision 14): the organization's structure, its SCPs, RCPs and delegation policy, GCP deny
/// policies and the hierarchy of projects and folders.
pub const GUARDRAIL_TYPES: &[&str] = &[
    "aws_organizations_organization",
    "aws_organizations_organizational_unit",
    "aws_organizations_account",
    "aws_organizations_policy",
    "aws_organizations_policy_attachment",
    "aws_organizations_resource_policy",
    "aws_organizations_policies_for_target",
    "google_iam_deny_policy",
    "google_folder",
    "google_project",
];

/// What limits a principal or a project of Google Cloud beside a deny policy, and is not read.
const GOOGLE_LIMITS: &[&str] = &[
    "google_iam_principal_access_boundary_policy",
    "google_iam_organizations_policy_binding",
    "google_iam_folders_policy_binding",
    "google_iam_projects_policy_binding",
    "google_access_context_manager_service_perimeter",
    "google_access_context_manager_service_perimeters",
    "google_access_context_manager_service_perimeter_resource",
];

pub(super) fn is_google_limit(r: &Resource) -> bool {
    GOOGLE_LIMITS.contains(&r.tf_type.as_str())
}

/// Whether a resource of a state given with `--guardrails` is read: a guardrail type, or the IAM
/// of its principals and of its organization, folders and projects, read with the import's
/// rules, since who it lets lift a guardrail matters (Decisions 5, 13). The IAM of a resource
/// (a bucket's, a topic's) is not: its resource is not read.
fn read_from_guardrails(tf_type: &str) -> bool {
    GUARDRAIL_TYPES.contains(&tf_type)
        || tf_type.starts_with("aws_iam_")
        || tf_type == "google_service_account"
        || [
            "google_service_account_iam_",
            "google_project_iam_",
            "google_folder_iam_",
            "google_organization_iam_",
        ]
        .iter()
        .any(|p| tf_type.starts_with(p))
}

/// The AWS principal types whose policies name them by name, with the attributes that do.
const NAMED_BY: &[(&str, &[&str])] = &[
    ("aws_iam_role", &["role", "roles"]),
    ("aws_iam_user", &["user", "users"]),
    ("aws_iam_group", &["group", "groups"]),
];

/// What [`State::add_guardrails`] did besides adding.
#[derive(Debug, Default)]
pub struct Merged {
    /// Resources at an address this state has too, with the address they were given.
    pub moved: Vec<(Address, Address)>,
    /// AWS principals with the name of one of this state's of the same type, with the name they
    /// were given: an inline policy finds its role by name, which no account qualifies.
    pub renamed: Vec<(Address, String)>,
    /// The IAM resources not read.
    pub unread: Vec<Address>,
}

impl Resource {
    /// The resource with the attribute `key` set to `text`.
    pub(super) fn with_text(mut self, key: &str, text: String) -> Self {
        self.attrs.0.insert(key.to_string(), Attr::Text(text));
        self
    }
}

impl State {
    /// This state, read as the import did before the marks ([`State::unmarked`]).
    pub fn without_marks(&self) -> State {
        State {
            unmarked: true,
            ..self.clone()
        }
    }

    pub fn get(&self, address: &Address) -> Option<&Resource> {
        self.resources.iter().find(|r| &r.address == address)
    }

    /// Adds the guardrails of `other`, a state that holds guardrails for this one, and the IAM
    /// that may lift them (see [`read_from_guardrails`]). `module` tells `other` apart: a
    /// resource at an address this state has is moved into that module, and an AWS principal
    /// with the name of one of this state's of its type gets `.module` after its name, in the
    /// references of `other`'s IAM to it too.
    pub fn add_guardrails(&mut self, other: State, module: &str) -> Merged {
        let mut merged = Merged::default();
        self.guardrails = true;
        self.google_limits |= other.resources.iter().any(is_google_limit);
        let taken: BTreeSet<(&str, &str)> = self
            .resources
            .iter()
            .filter(|r| NAMED_BY.iter().any(|(t, _)| *t == r.tf_type))
            .filter_map(|r| Some((r.tf_type.as_str(), r.attrs.text("name")?)))
            .collect();
        // By type: the attributes that name it, and each name with the one it is given.
        let mut renames: Vec<(&str, &[&str], String, String)> = Vec::new();
        for r in &other.resources {
            let Some((ty, keys)) = NAMED_BY.iter().find(|(t, _)| *t == r.tf_type) else {
                continue;
            };
            let Some(name) = r.attrs.text("name") else {
                continue;
            };
            if taken.contains(&(*ty, name)) {
                let to = format!("{name}.{module}");
                merged.renamed.push((r.address.clone(), to.clone()));
                renames.push((ty, keys, name.to_string(), to));
            }
        }
        for mut r in other.resources {
            if !read_from_guardrails(&r.tf_type) {
                if r.tf_type.contains("_iam_") {
                    merged.unread.push(r.address);
                }
                continue;
            }
            if r.tf_type.starts_with("aws_iam_") {
                for (ty, keys, from, to) in &renames {
                    if r.tf_type == *ty && r.attrs.text("name") == Some(from) {
                        r.attrs.0.insert("name".into(), Attr::Text(to.clone()));
                    }
                    for key in keys.iter() {
                        r.attrs.rename(key, from, to);
                    }
                }
            }
            if self.get(&r.address).is_some() {
                let to = Address::new(format!("module.{module}.{}", r.address.as_str()));
                merged.moved.push((r.address.clone(), to.clone()));
                r.address = to;
            }
            self.resources.push(r);
        }
        merged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_are_the_module_steps_with_their_index() {
        let names = |a: &str| {
            Address::new(a)
                .modules()
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        };
        assert_eq!(names("aws_vpc.shop"), Vec::<String>::new());
        assert_eq!(names("module.net.aws_vpc.main"), ["net"]);
        assert_eq!(
            names("module.net[\"a.b\"].module.db[0].aws_db_instance.x[\"k\"]"),
            ["net[\"a.b\"]", "db[0]"]
        );
        for a in [
            "aws_vpc.a",
            "module.net.aws_vpc.a",
            "module.n[\"a.b\"].aws_vpc.a[\"c.d\"]",
        ] {
            assert_eq!(Address::new(a).tf_type(), "aws_vpc", "{a}");
        }
    }

    #[test]
    fn an_attribute_is_set_when_python_would_read_it_as_true() {
        // gfw_import.py reads `disabled`, `deny`, `allow` and the route actions by their truth.
        let attrs = Attrs::new([
            ("text".to_string(), Attr::Text("x".into())),
            ("empty_text".to_string(), Attr::Text(String::new())),
            ("on".to_string(), Attr::Flag(true)),
            ("off".to_string(), Attr::Flag(false)),
            ("one".to_string(), Attr::Int(1)),
            ("zero".to_string(), Attr::Int(0)),
            ("list".to_string(), Attr::List(vec![Attr::Flag(false)])),
            ("empty_list".to_string(), Attr::List(Vec::new())),
            (
                "block".to_string(),
                Attr::Block(Attrs::new([("k".to_string(), Attr::Int(0))])),
            ),
            ("empty_block".to_string(), Attr::Block(Attrs::default())),
        ]);
        for set in ["text", "on", "one", "list", "block"] {
            assert!(attrs.is_set(set), "{set}");
        }
        for unset in [
            "empty_text",
            "off",
            "zero",
            "empty_list",
            "empty_block",
            "absent",
        ] {
            assert!(!attrs.is_set(unset), "{unset}");
        }
    }
}
