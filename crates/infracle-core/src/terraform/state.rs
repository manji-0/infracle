//! The records of a Terraform state, as the generator reads them. A reader of
//! `terraform show -json` builds these at the boundary (`infracle-cli`); nothing here knows
//! JSON.

use std::collections::BTreeMap;
use std::fmt;

/// The address of a managed resource: `module.net.aws_subnet.private["a"]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(String);

impl Address {
    pub fn new(text: impl Into<String>) -> Self {
        Address(text.into())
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

/// The attributes of a resource, or of one of its nested blocks.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Attrs(BTreeMap<String, Attr>);

impl Attrs {
    pub fn new(entries: impl IntoIterator<Item = (String, Attr)>) -> Self {
        Attrs(entries.into_iter().collect())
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
}

/// The managed resources of a state, in the order `terraform show -json` lists them. Data
/// sources are not part of it, but for the few the import reads.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub resources: Vec<Resource>,
}

/// The types read from a state given with `--guardrails` (docs/guardrail-import.md, Decision 14):
/// the organization's structure, its SCPs, RCPs and delegation policy, GCP deny policies and the
/// hierarchy of projects and folders.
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

impl State {
    pub fn get(&self, address: &Address) -> Option<&Resource> {
        self.resources.iter().find(|r| &r.address == address)
    }

    /// Adds the resources of [`GUARDRAIL_TYPES`] of `other`, a state that holds guardrails for
    /// this one. A resource at an address this state already has is left out. Returns those
    /// addresses, and the IAM resources of `other` that are not read: who they let lift a
    /// guardrail is then not known.
    pub fn add_guardrails(&mut self, other: State) -> (Vec<Address>, Vec<Address>) {
        let mut left_out = Vec::new();
        let mut iam = Vec::new();
        for r in other.resources {
            if !GUARDRAIL_TYPES.contains(&r.tf_type.as_str()) {
                if r.tf_type.contains("_iam_") || r.tf_type.starts_with("aws_iam_") {
                    iam.push(r.address);
                }
                continue;
            }
            if self.get(&r.address).is_some() {
                left_out.push(r.address);
                continue;
            }
            self.resources.push(r);
        }
        (left_out, iam)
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
