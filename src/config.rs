use std::path::Path;

pub use twinx_engine::config::*;

pub fn parse(text: &str, file: &Path, files: &impl Files) -> Result<Vec<Directive>, String> {
    read(text, file, files).map(|p| p.directives)
}

pub fn read(text: &str, file: &Path, files: &impl Files) -> Result<Parsed, String> {
    read_in(text, file, file.parent().unwrap_or(Path::new("")), files)
}

pub fn read_in(text: &str, file: &Path, dir: &Path, files: &impl Files) -> Result<Parsed, String> {
    read_noting(text, file, dir, files, &mut Notes::default())
}
