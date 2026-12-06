//! Symbolic links (docs/import.md): two paths of one file are one library and one base, and a
//! chain of imports or bases that comes back to a file through a link is a cycle. The files a
//! test has are a table; the links are a table of path prefixes and what they point at.

use infracle_core::presets::Module;
use infracle_core::{load_reading, Files, Model};

const FX: Module = Module {
    name: "fx",
    source: "module fx\nexport interface Vm extends Component {\n  label = \"vm\"\n  type = \"vm\"\n  sla = 99\n}\n",
};

/// Files by real path, and links as `(link, target)`: a path that starts with `link/` names
/// the file at `target/` and the rest.
struct Table<'a> {
    files: &'a [(&'a str, &'a str)],
    links: &'a [(&'a str, &'a str)],
}

impl Files for Table<'_> {
    fn read(&self, path: &str) -> Option<String> {
        let real = self.real(path);
        self.files
            .iter()
            .find(|(p, _)| *p == real)
            .map(|(_, t)| t.to_string())
    }

    fn real(&self, path: &str) -> String {
        let mut path = path.to_string();
        // A link may lead into another: follow until none applies, as a disk does.
        for _ in 0..40 {
            let Some((link, target)) = self
                .links
                .iter()
                .find(|(link, _)| path.starts_with(&format!("{link}/")))
            else {
                break;
            };
            path = format!("{target}{}", &path[link.len()..]);
        }
        path
    }
}

fn load(members: &[(&str, &str)], table: &Table) -> (Model, Vec<String>) {
    let sources = members
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect();
    let (model, diags) = load_reading(sources, &[FX], table);
    let out = diags
        .iter()
        .map(|d| {
            let at = model.sources.location(d.span);
            format!(
                "{} {}:{}:{} {}",
                d.code, at.path, at.line, at.col, d.message
            )
        })
        .collect();
    (model, out)
}

const BODY: &str = r#"const Z: Zone = { label: "z" }
const R: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", requires: [R] }
const C: Vm2 = { label: "c", in: Z, fulfils: R }
"#;

const LIB: &str = "import { Vm } from \"fx\"\nexport interface Vm2 extends Vm { sla = 99.5 }\n";

#[test]
fn an_import_back_to_itself_through_a_link_is_one_cycle() {
    // `lib/sub` points at `lib`: `./sub/a.infra` from `lib/a.infra` is `lib/a.infra` again.
    let a = "import { Vm2 } from \"./sub/a.infra\"\nimport { Vm } from \"fx\"\nexport interface Vm2 extends Vm { sla = 99.5 }\n";
    let table = Table {
        files: &[("lib/a.infra", a)],
        links: &[("lib/sub", "lib")],
    };
    let shop = format!("import {{ Vm2 }} from \"./lib/a.infra\"\n{BODY}");
    let (_, diags) = load(&[("shop.infra", &shop)], &table);
    let cycles: Vec<_> = diags
        .iter()
        .filter(|d| d.starts_with("ImportCycle"))
        .collect();
    assert_eq!(
        cycles,
        ["ImportCycle lib/a.infra:1:21 `lib/a.infra` imports this file again, directly or through other libraries"],
        "{diags:#?}"
    );
    assert!(
        diags.iter().all(|d| !d.contains("lib/sub")),
        "no path through the link is read: {diags:#?}"
    );
}

#[test]
fn one_library_reached_by_two_paths_is_loaded_once() {
    // `lib/b.infra` reaches `lib/a.infra` through `alias`, which points at `lib`.
    let b = "import { Vm2 } from \"../alias/a.infra\"\nexport interface Vm3 extends Vm2 { sla = 99.9 }\n";
    let table = Table {
        files: &[("lib/a.infra", LIB), ("lib/b.infra", b)],
        links: &[("alias", "lib")],
    };
    let shop = format!(
        "import {{ Vm2 }} from \"./lib/a.infra\"\nimport {{ Vm3 }} from \"./lib/b.infra\"\n{BODY}const D: Vm3 = {{ label: \"d\", in: Z, fulfils: R }}\n"
    );
    let (model, diags) = load(&[("shop.infra", &shop)], &table);
    assert_eq!(diags, Vec::<String>::new());
    let libraries: Vec<_> = model
        .sources
        .files()
        .map(|(_, p)| p)
        .filter(|p| p.ends_with("a.infra"))
        .collect();
    assert_eq!(libraries, ["lib/a.infra"], "the first path names the file");
}

#[test]
fn a_base_that_extends_its_variant_through_a_link_is_a_cycle() {
    let base = format!("extends \"./link/v.infra\"\n{BODY}");
    let table = Table {
        files: &[("m/base.infra", &base), ("m/v.infra", "")],
        links: &[("m/link", "m")],
    };
    let variant = "extends \"./base.infra\"\n";
    let (_, diags) = load(&[("m/v.infra", variant)], &table);
    let cycles: Vec<_> = diags
        .iter()
        .filter(|d| d.starts_with("ImportCycle"))
        .collect();
    assert_eq!(
        cycles,
        ["ImportCycle m/base.infra:1:9 `m/v.infra` extends this file again, directly or through other models"],
        "{diags:#?}"
    );
}

#[test]
fn without_links_a_path_is_its_own_file() {
    // A reader that only reads keeps every path its own: the default `real`.
    let read = |path: &str| (path == "lib/a.infra").then(|| LIB.to_string());
    let shop = format!("import {{ Vm2 }} from \"./lib/a.infra\"\n{BODY}");
    let sources = vec![("shop.infra".to_string(), shop)];
    let (_, diags) = load_reading(sources, &[FX], &read);
    assert!(diags.is_empty(), "{diags:?}");
}
