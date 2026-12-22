use crate::conf::LevelOf;
use crate::conf::kind::Kind;

pub fn target(names: impl Iterator<Item = Option<String>>, uri: &str, exists: impl Fn(&str) -> Option<bool>, is_dir: impl Fn() -> Option<bool>) -> Option<String> {
    let mut dir_tested = false;
    for name in names {
        let name = name?;
        if name.starts_with('/') { return Some(name) }
        if exists(&name)? { return Some(format!("{uri}{name}")) }
        if !dir_tested && !is_dir()? { return None }
        dir_tested = true;
    }
    None
}

pub fn handled<K: Kind>(level: &LevelOf<K>, method: &str, uri: &str) -> bool {
    let content = level.proxy_id.is_some() || level.fastcgi_id.is_some() || level.memcached_id.is_some() || level.stub_status || level.empty_gif || level.random_index;
    uri.ends_with('/') && matches!(method, "GET" | "HEAD" | "POST") && !content
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picked(names: &[Option<&str>], files: Option<&[&str]>, dir: bool) -> Option<String> {
        target(names.iter().map(|n| n.map(str::to_string)), "/d/", |n| files.map(|f| f.contains(&n)), || Some(dir))
    }

    #[test]
    fn the_first_file_that_exists_or_an_absolute_name_is_the_target() {
        let names = [Some("a"), Some("b"), Some("/c")];
        assert_eq!(picked(&names, Some(&["a", "b"]), true).as_deref(), Some("/d/a"));
        assert_eq!(picked(&names, Some(&["b"]), true).as_deref(), Some("/d/b"));
        assert_eq!(picked(&names, Some(&[]), true).as_deref(), Some("/c"));
        assert_eq!(picked(&names[..2], Some(&[]), true), None);
    }

    #[test]
    fn a_missing_directory_or_an_unknown_name_or_file_ends_the_search() {
        assert_eq!(picked(&[Some("a"), Some("/c")], Some(&[]), false), None);
        assert_eq!(picked(&[None, Some("/c")], Some(&[]), true), None);
        assert_eq!(picked(&[Some("a"), Some("/c")], None, true), None);
        assert_eq!(picked(&[Some("/c")], None, true).as_deref(), Some("/c"));
    }
}
