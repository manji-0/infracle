use infracle_core::presets::MODULES;
use infracle_core::{Diagnostic, Model};
use infracle_lsp::workspace::{model_files, MODEL_MARKER};
use std::fs;
use std::path::Path;

/// Reads one file, or the files of the model a directory holding a `MODEL` file is
/// ([`model_files`]).
pub fn read(path: &Path) -> Result<Vec<(String, String)>, String> {
    let files: Vec<_> = if path.is_dir() {
        if !path.join(MODEL_MARKER).is_file() {
            return Err(format!(
                "{} has no {MODEL_MARKER} file: a directory is one model only when it holds one. \
                 Pass a single .infra file, or add an empty {MODEL_MARKER} file to read every \
                 .infra file under it as one model",
                path.display()
            ));
        }
        let files = model_files(path);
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
