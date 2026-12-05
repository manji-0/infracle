use infracle_core::presets::MODULES;
use infracle_core::{Diagnostic, Model};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

/// Reads one file, or every `.infra` file under a directory in path order.
pub fn read(path: &Path) -> Result<Vec<(String, String)>, String> {
    let files: Vec<_> = if path.is_dir() {
        let mut files: Vec<_> = WalkDir::new(path)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "infra")
            })
            .map(|e| e.into_path())
            .collect();
        files.sort();
        if files.is_empty() {
            return Err(format!("no .infra files under {}", path.display()));
        }
        files
    } else {
        vec![path.to_path_buf()]
    };
    files
        .into_iter()
        .map(|p| {
            let text =
                fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            Ok((p.display().to_string(), text))
        })
        .collect()
}

/// Resolves the files `read` returned into one model. A library a file imports that is not
/// among them is read from the file system.
pub fn model(sources: Vec<(String, String)>) -> (Model, Vec<Diagnostic>) {
    infracle_core::load_reading(sources, MODULES, &|path| fs::read_to_string(path).ok())
}
