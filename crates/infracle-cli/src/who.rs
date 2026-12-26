//! `compromise --who NAME`: who reaches one component, role or permission set
//! (docs/permission-questions.md, Decision 6).

use crate::{load, write_smt};
use infracle_core::model::{Asset, Model, Node};
use infracle_core::permissions::{who, WhoTarget};
use infracle_core::stop::Stop;
use infracle_core::{render, Checked};
use std::path::Path;
use std::process::ExitCode;

pub fn run(path: &Path, name: &str, smt2: Option<&Path>) -> ExitCode {
    let sources = match load::read(path) {
        Ok(s) => s,
        Err(e) => return failed(&e),
    };
    let (model, diags) = load::model(sources);
    let mut out = render::who_bounds_line();
    let checked = match Checked::new(&model, diags) {
        Ok(checked) => checked,
        Err(diags) => {
            print!("{out}{}", render::diagnostics(&model, &diags));
            return ExitCode::from(1);
        }
    };
    let target = match target(&model, name) {
        Ok(target) => target,
        Err(e) => return failed(&e),
    };
    out.push_str(&render::diagnostics(&model, &checked.warnings));
    let found = who(&model, target, smt2.is_some(), &Stop::never()).expect("nothing stops it");
    if let Some(dir) = smt2 {
        if let Err(e) = write_smt(dir, &found.smt) {
            return failed(&format!("{}: {e}", dir.display()));
        }
    }
    render::who(&model, &found, &mut out);
    print!("{out}");
    ExitCode::SUCCESS
}

fn target(model: &Model, name: &str) -> Result<WhoTarget, String> {
    match model.lookup(name) {
        Some(Node::Component(c)) => Ok(WhoTarget::Data(Asset::Component(c))),
        Some(Node::Role(r)) => Ok(WhoTarget::Data(Asset::Role(r))),
        Some(Node::PermissionSet(s)) => Ok(WhoTarget::Set(s)),
        Some(_) => Err(format!(
            "`--who` takes a component, a role or a permission set, and `{name}` is none"
        )),
        None => Err(format!("`{name}` is not declared")),
    }
}

fn failed(message: &dyn std::fmt::Display) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::from(1)
}
