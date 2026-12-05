//! The syntax of a variant (docs/variants.md): `extends`, `override const` and `delete`.

use infracle_syntax::{parse, DeleteTarget, File, FileId, Item, ParseError};

fn parsed(text: &str) -> (File, Vec<ParseError>) {
    parse(FileId(0), text)
}

#[test]
fn extends_override_and_delete_parse() {
    let (file, errors) = parsed(
        "module m\nimport { A } from \"aws\"\nextends \"./base.infra\"\n\
         override const X: T = { label: \"x\" }\nconst Y: T = { label: \"y\" }\n\
         delete Z\ndelete survives(S, L)\ndelete tolerates(S, 1).over(\"zone\")\n",
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(file.extends.unwrap().path, "./base.infra");
    let [Item::Const(x), Item::Const(y), Item::Delete(z), Item::Delete(c), Item::Delete(d)] =
        &file.items[..]
    else {
        panic!("{:?}", file.items)
    };
    assert!(x.overrides && !y.overrides);
    assert!(matches!(&z.target, DeleteTarget::Name(id) if id.name == "Z"));
    assert!(matches!(&c.target, DeleteTarget::Check(p) if p.call.name.name == "survives"));
    assert!(matches!(&d.target, DeleteTarget::Check(p) if p.chain.len() == 1));
}

#[test]
fn a_field_may_be_named_with_a_clause_word() {
    let (file, errors) = parsed(
        "const A: T = { delete: true, override: 1, extends: \"x\" }\n\
         interface I extends Component {\n  delete = true\n  override: boolean\n}\n",
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(file.items.len(), 2);
}

#[test]
fn a_second_extends_is_an_error_at_the_second() {
    let text = "extends \"./a.infra\"\nextends \"./b.infra\"\nconst A: T = { label: \"a\" }\n";
    let (file, errors) = parsed(text);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(
        errors[0].span.start as usize,
        text.rfind("extends").unwrap()
    );
    assert_eq!(file.extends.unwrap().path, "./a.infra");
    assert_eq!(file.items.len(), 1, "the declaration after it is kept");
}

#[test]
fn extends_after_a_declaration_is_an_error() {
    let (file, errors) = parsed("const A: T = { label: \"a\" }\nextends \"./a.infra\"\n");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(file.extends.is_none());
}

#[test]
fn module_and_import_go_before_extends() {
    let (_, errors) = parsed("extends \"./a.infra\"\nmodule m\n");
    assert_eq!(errors.len(), 1, "{errors:?}");
    let (_, errors) = parsed("extends \"./a.infra\"\nimport { A } from \"aws\"\n");
    assert_eq!(errors.len(), 1, "{errors:?}");
}

#[test]
fn override_needs_const() {
    let (file, errors) =
        parsed("override interface I extends Component {}\nconst A: T = { label: \"a\" }\n");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(file.items.len(), 1, "the next statement is read");
}
