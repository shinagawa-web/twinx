use std::path::Path;

pub use twinx_engine::config::*;

thread_local! {
    static NOTES: std::cell::RefCell<Option<Vec<Note>>> = const { std::cell::RefCell::new(None) };
}

pub fn analysis<T>(f: impl FnOnce() -> T) -> (T, Vec<Note>) {
    let old = NOTES.replace(Some(Vec::new()));
    let out = f();
    let notes = NOTES.replace(old).unwrap_or_default();
    (out, notes)
}

pub fn analyzing() -> bool {
    NOTES.with_borrow(Option::is_some)
}

pub fn note(at: &str, what: String) {
    NOTES.with_borrow_mut(|n| if let Some(n) = n { n.push(Note { at: at.to_string(), what }) });
}

pub fn mark() -> usize {
    NOTES.with_borrow(|n| n.as_ref().map_or(0, Vec::len))
}

pub fn pending(from: usize) -> Vec<Note> {
    NOTES.with_borrow_mut(|n| n.as_mut().map(|n| n.split_off(from.min(n.len()))).unwrap_or_default())
}

pub fn restore(notes: Notes) {
    extend(notes.into_vec())
}

pub fn extend(notes: Vec<Note>) {
    NOTES.with_borrow_mut(|n| if let Some(n) = n { n.extend(notes) });
}

pub fn unread_includes() -> bool {
    NOTES.with_borrow(|n| n.iter().flatten().any(|n| n.what.starts_with("include \"") && n.what.contains("\" not read: ")))
}

pub fn parse(text: &str, file: &Path, files: &impl Files) -> Result<Vec<Directive>, String> {
    read(text, file, files).map(|p| p.directives)
}

pub fn read(text: &str, file: &Path, files: &impl Files) -> Result<Parsed, String> {
    read_in(text, file, file.parent().unwrap_or(Path::new("")), files)
}

pub fn read_in(text: &str, file: &Path, dir: &Path, files: &impl Files) -> Result<Parsed, String> {
    let mut notes = if analyzing() { Notes::taking() } else { Notes::default() };
    let read = read_noting(text, file, dir, files, &mut notes);
    restore(notes);
    read
}
