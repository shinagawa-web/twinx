use crate::conf::LevelOf;
use crate::conf::kind::Kind;

#[derive(Debug, PartialEq)]
pub enum Target {
    Uri(String),
    NoDirectory,
    NoIndex,
}

pub fn target(names: impl Iterator<Item = Option<String>>, uri: &str, exists: impl Fn(&str) -> Option<bool>, is_dir: impl Fn() -> Option<bool>) -> Option<Target> {
    let mut dir_tested = false;
    for name in names {
        let name = name?;
        if name.starts_with('/') { return Some(Target::Uri(name)) }
        if exists(&name)? { return Some(Target::Uri(format!("{uri}{name}"))) }
        if !dir_tested && !is_dir()? { return Some(Target::NoDirectory) }
        dir_tested = true;
    }
    Some(Target::NoIndex)
}

fn read<K: Kind>(level: &LevelOf<K>, method: &str) -> bool {
    let content = level.proxy_id.is_some() || level.fastcgi_id.is_some() || level.memcached_id.is_some() || level.stub_status || level.empty_gif;
    matches!(method, "GET" | "HEAD" | "POST") && !content
}

pub fn handled<K: Kind>(level: &LevelOf<K>, method: &str, uri: &str) -> bool {
    uri.ends_with('/') && read(level, method) && !level.random_index
}

pub fn ends_static<K: Kind>(level: &LevelOf<K>, method: &str, uri: &str) -> bool {
    let guarded = !level.access.is_empty() || level.auth_basic.is_some() || level.auth_request.is_some();
    let other = level.mp4 || level.flv || level.gzip_static.is_some();
    read(level, method) && !guarded && !other && !(level.random_index && uri.ends_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picked(names: &[Option<&str>], files: Option<&[&str]>, dir: bool) -> Option<Target> {
        target(names.iter().map(|n| n.map(str::to_string)), "/d/", |n| files.map(|f| f.contains(&n)), || Some(dir))
    }

    fn uri(path: &str) -> Option<Target> {
        Some(Target::Uri(path.into()))
    }

    #[test]
    fn the_first_file_that_exists_or_an_absolute_name_is_the_target() {
        let names = [Some("a"), Some("b"), Some("/c")];
        assert_eq!(picked(&names, Some(&["a", "b"]), true), uri("/d/a"));
        assert_eq!(picked(&names, Some(&["b"]), true), uri("/d/b"));
        assert_eq!(picked(&names, Some(&[]), true), uri("/c"));
        assert_eq!(picked(&names[..2], Some(&[]), true), Some(Target::NoIndex));
    }

    #[test]
    fn a_missing_directory_or_an_unknown_name_or_file_ends_the_search() {
        assert_eq!(picked(&[Some("a"), Some("/c")], Some(&[]), false), Some(Target::NoDirectory));
        assert_eq!(picked(&[None, Some("/c")], Some(&[]), true), None);
        assert_eq!(picked(&[Some("a"), Some("/c")], None, true), None);
        assert_eq!(picked(&[Some("/c")], None, true), uri("/c"));
    }
}
