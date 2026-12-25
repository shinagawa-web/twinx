use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::conf::LevelOf;
use crate::conf::kind::Kind;
use crate::location::TryFiles;
use crate::vars::{Part, Template};

pub fn name(t: &Template, render: impl Fn(&Template) -> String) -> String {
    render(t);
    render(t)
}

pub fn dir<K: Kind>(level: &LevelOf<K>, render: impl Fn(&Template) -> String) -> Cow<'_, Path> {
    let (base, vars) = level.alias.as_ref().map_or((&level.root, &level.root_vars), |alias| (alias, &level.alias_vars));
    vars.as_ref().map_or_else(|| Cow::Borrowed(base.as_path()), |t| Cow::Owned(os_path(&full(base, t, render(t)))))
}

pub fn under(base: &Path, rest: &str) -> PathBuf {
    let Some(base) = base.to_str().filter(|base| [base, rest].iter().all(|part| crate::vars::plain(part.as_bytes()))) else {
        let mut path = base.as_os_str().to_owned();
        path.push(os_path(rest));
        return path.into()
    };
    let mut path = String::with_capacity(base.len() + rest.len());
    path.push_str(base);
    path.push_str(rest);
    path.into()
}

pub fn full(prefix: &Path, t: &Template, value: String) -> String {
    if value.starts_with('/') || !matches!(t.0.first(), Some(Part::Var(_))) { return value }
    let prefix = path_text(prefix);
    let slash = if prefix.is_empty() || prefix.ends_with('/') { "" } else { "/" };
    format!("{prefix}{slash}{value}")
}

pub fn path_text(path: &Path) -> String {
    crate::vars::text(path.as_os_str().as_encoded_bytes())
}

#[cfg(unix)]
pub fn os_path(name: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_vec(crate::vars::bytes(name)))
}

#[cfg(not(unix))]
pub fn os_path(name: &str) -> PathBuf {
    PathBuf::from(name)
}

pub fn alias_refused<K: Kind>(level: &LevelOf<K>, rewritten: bool) -> bool {
    level.alias.is_some() && rewritten
}

pub fn tried<K: Kind>(tf: &TryFiles, level: &LevelOf<K>, uri: &str, render: impl Fn(&Template) -> String, is_dir: impl Fn(&Path) -> Option<bool>) -> Option<(String, PathBuf, bool)> {
    tf.files.iter().find_map(|(t, wants_dir)| {
        let name = name(t, &render);
        let alias = level.alias.as_ref().and(level.alias_len).filter(|_| t.0.iter().any(|p| matches!(p, Part::Var(_))));
        let rest = alias.and_then(|n| name.strip_prefix(uri.get(..n)?)).unwrap_or(&name);
        let path = under(&dir(level, &render), rest);
        (is_dir(&path) == Some(*wants_dir)).then(|| (found(level, uri, rest, *wants_dir), path, *wants_dir))
    })
}

pub fn found<K: Kind>(level: &LevelOf<K>, uri: &str, rest: &str, wants_dir: bool) -> String {
    match (&level.alias, level.alias_len) {
        (Some(_), Some(n)) => format!("{}{rest}", uri.get(..n).unwrap_or_default()),
        (Some(_), None) if wants_dir => uri.to_string(),
        _ => rest.to_string(),
    }
}

pub fn unaliased(name: &str, measured: usize, alias: Option<usize>, uri: &str) -> (String, String) {
    let whole = || (name.to_string(), name.to_string());
    let (Some(prefix), mut buf) = (alias.and_then(|n| uri.get(..n)).map(crate::vars::bytes), crate::vars::bytes(name)) else { return whole() };
    if !buf.starts_with(&prefix) { return whole() }
    let n = prefix.len();
    let len = if crate::nginx_version::since("1.31") { buf.len() } else { measured };
    let sent = buf.len() - n;
    buf.push(0);
    let end = (len + 1).clamp(n, buf.len());
    buf.copy_within(n..end, 0);
    let opened = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    (crate::vars::text(&buf[..opened]), crate::vars::text(&buf[..sent]))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::HashMap;

    use super::*;
    use crate::conf::kind::Plain;
    use crate::location::try_files;

    fn rendered(t: &Template) -> String {
        t.0.iter().map(|p| match p { crate::vars::Part::Text(s) => s.clone(), crate::vars::Part::Var(_) => "/v".to_string() }).collect()
    }

    fn files(paths: &[(&str, bool)]) -> impl Fn(&Path) -> Option<bool> {
        let map: HashMap<PathBuf, bool> = paths.iter().map(|(p, d)| (PathBuf::from(p), *d)).collect();
        move |p: &Path| map.get(p).copied()
    }

    #[test]
    fn the_first_name_whose_kind_matches_is_picked_under_root() {
        let tf = try_files(&Default::default(), &["/a".into(), "/b/".into(), "/c".into(), "=404".into()]).unwrap();
        let level = LevelOf::<Plain> { root: "/r".into(), ..LevelOf::default() };
        let test = files(&[("/r/a", true), ("/r/b", true), ("/r/c", false)]);
        assert_eq!(tried(&tf, &level, "/x", rendered, &test), Some(("/b".to_string(), PathBuf::from("/r/b"), true)));
        assert_eq!(tried(&tf, &level, "/x", rendered, files(&[("/r/a", true)])), None);
    }

    #[test]
    fn alias_strips_the_location_prefix_from_names_with_variables_and_root_variables_are_rendered() {
        let tf = try_files(&Default::default(), &["/l/f".into(), "$uri".into(), "=404".into()]).unwrap();
        let level = LevelOf::<Plain> { alias: Some("/al/".into()), alias_len: Some(3), ..LevelOf::default() };
        let named = |value: &'static str| move |t: &Template| if matches!(t.0.first(), Some(Part::Var(_))) { value.to_string() } else { rendered(t) };
        let test = files(&[("/al/f", false), ("/al//l", false)]);
        assert_eq!(tried(&tf, &level, "/l/x", named("/l/f"), &test), Some(("/l/f".to_string(), PathBuf::from("/al/f"), false)));
        assert_eq!(tried(&tf, &level, "/l/x", named("/l"), &test), Some(("/l//l".to_string(), PathBuf::from("/al//l"), false)));
        assert_eq!(tried(&tf, &level, "/l/x", named("/none"), &test), None);
        assert_eq!(tried(&tf, &level, "/l/x", named("/l/f"), files(&[("/al//l/f", false)])), Some(("/l//l/f".to_string(), PathBuf::from("/al//l/f"), false)));
        assert_eq!(dir(&level, rendered), PathBuf::from("/al/"));
        let level = LevelOf::<Plain> { root: "/fixed".into(), root_vars: Some(Template::parse("/w$uri").unwrap()), ..LevelOf::default() };
        assert_eq!(dir(&level, rendered), PathBuf::from("/w/v"));
    }

    #[test]
    fn a_directory_found_with_a_regex_alias_keeps_the_uri() {
        let level = |alias: Option<&str>| LevelOf::<Plain> { alias: alias.map(Into::into), ..LevelOf::default() };
        assert_eq!(found(&level(Some("/al")), "/x/q", "/d", true), "/x/q");
        assert_eq!(found(&level(Some("/al")), "/x/q", "/f", false), "/f");
        assert_eq!(found(&level(None), "/x/q", "/d", true), "/d");
    }

    #[test]
    fn alias_is_refused_only_with_a_rewritten_uri() {
        let level = |alias: Option<&str>| LevelOf::<Plain> { alias: alias.map(Into::into), ..LevelOf::default() };
        assert!(alias_refused(&level(Some("/al/")), true));
        assert!(!alias_refused(&level(Some("/al/")), false) && !alias_refused(&level(None), true));
    }

    #[test]
    fn a_leading_variable_is_joined_to_the_prefix_only_when_its_value_is_relative() {
        let t = Template::parse("$uri/w").unwrap();
        for (prefix, value, path) in [("/p", "/v/w", "/v/w"), ("/p", "v/w", "/p/v/w"), ("/p/", "v/w", "/p/v/w"), ("/p", "", "/p/"), ("/p/", "", "/p/")] {
            assert_eq!(full(Path::new(prefix), &t, value.into()), path);
        }
        assert_eq!(full(Path::new("w/$uri"), &Template::parse("w/$uri").unwrap(), "w/v".into()), "w/v");
        for alias_len in [Some(3), None] {
            let level = LevelOf::<Plain> { alias: Some("/p".into()), alias_vars: Some(t.clone()), alias_len, ..LevelOf::default() };
            assert_eq!(dir(&level, rendered), PathBuf::from("/v/w"));
        }
    }

    #[test]
    fn a_name_is_rendered_twice_and_the_second_value_kept() {
        let calls = Cell::new(0);
        let t = Template::parse("/n").unwrap();
        assert_eq!(name(&t, |_| { calls.set(calls.get() + 1); format!("/{}", calls.get()) }), "/2");
    }

    #[test]
    fn a_name_longer_than_measured_is_moved_whole_from_1_31() {
        let at = |minor: &str, name: &str, measured| crate::nginx_version::with(Some(crate::nginx_version::NginxVersion::find(minor).unwrap()), || unaliased(name, measured, Some(3), "/l/x"));
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(at("1.30", "/l/file", 3), pair("fl/file", "fl/f"));
        assert_eq!(at("1.29", "/l//fb/abcdef", 7), pair("/fb/ab/abcdef", "/fb/ab/abc"));
        for minor in ["1.18", "1.30", "1.31"] {
            assert_eq!(at(minor, "/l/file", 7), pair("file", "file"));
            assert_eq!(at(minor, "/l/file", 9), pair("file", "file"));
            assert_eq!(at(minor, "/m/file", 3), pair("/m/file", "/m/file"));
        }
        assert_eq!(at("1.31", "/l/file", 3), pair("file", "file"));
    }
}
