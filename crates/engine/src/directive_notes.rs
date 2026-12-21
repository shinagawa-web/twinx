use crate::directive_checks::{NOT_BUILT, nginx_has};
use crate::lua_directives::LUA_DIRECTIVES;

pub fn unimplemented_note(name: &str) -> String {
    if nginx_has(name) {
        not_implemented(name)
    } else if NOT_BUILT.contains(&name) {
        format!("unknown directive \"{name}\"")
    } else if LUA_DIRECTIVES.iter().any(|l| l.0 == name) {
        format!("\"{name}\" is Lua (lua-nginx-module), which twinx does not run")
    } else if let Some(what) = removed(name) {
        format!("unknown directive \"{name}\"; {what}")
    } else if let Some(close) = close_match(name) {
        format!("unknown directive \"{name}\"; did you mean \"{close}\"?")
    } else {
        format!("unknown directive \"{name}\", perhaps from a third-party module")
    }
}

fn removed(name: &str) -> Option<&'static str> {
    if name.starts_with("spdy_") { return Some("SPDY was removed in nginx 1.9.5, \"http2 on\" replaces it") }
    REMOVED.iter().find(|r| r.0 == name).map(|r| r.1)
}

const REMOVED: &[(&str, &str)] = &[
    ("ssl", "it was removed in nginx 1.25.1, \"listen ... ssl\" replaces it"),
    ("limit_zone", "it was removed in nginx 1.7.6, \"limit_conn_zone\" replaces it"),
    ("secure_link_expires", "it was removed in nginx 0.8.51"),
    ("optimize_server_names", "it was removed in nginx 0.7.1"),
    ("open_file_cache_retest", "it was renamed to \"open_file_cache_valid\" in nginx 0.6.23"),
    ("proxy_redirect_errors", "it was renamed to \"proxy_intercept_errors\" in nginx 0.3.50"),
    ("fastcgi_redirect_errors", "it was renamed to \"fastcgi_intercept_errors\" in nginx 0.3.50"),
];

pub fn not_implemented(name: &str) -> String {
    if ["json_set", "json_max_depth"].contains(&name) { return format!("\"{name}\" is accepted by nginx; twinx's server does not run it") }
    let lacks = |n: &&str| name == *n || n.strip_suffix('*').is_some_and(|start| name.starts_with(start));
    match LACKS.iter().find(|l| l.0.iter().any(lacks)) {
        Some((_, needs)) => format!("\"{name}\" directive is not supported by twinx: it needs {needs}"),
        None => format!("\"{name}\" directive is not implemented by twinx"),
    }
}

const LACKS: &[(&[&str], &str)] = &[
    (&["xslt_*", "xml_entities", "xml_external_entities"], "libxslt"),
    (&["image_filter*"], "libgd"),
    (&["ssl_engine"], "an OpenSSL ENGINE"),
    (&["ssl_ech_file"], "ECH keys"),
];

pub fn close_match(name: &str) -> Option<&'static str> {
    let most = if name.len() <= 6 { 1 } else { 2 };
    crate::nginx_version::directives().iter()
        .map(|d| d.name)
        .filter(|n| n.len().abs_diff(name.len()) <= most && !NOT_BUILT.contains(n))
        .map(|n| (edit_distance(name, n), n))
        .filter(|&(d, _)| d <= most)
        .min_by_key(|&(d, _)| d)
        .map(|(_, n)| n)
}

pub fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut rows = vec![(0..=b.len()).collect::<Vec<usize>>()];
    for i in 1..=a.len() {
        let mut row = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            row[j] = (rows[i - 1][j] + 1).min(row[j - 1] + 1).min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                row[j] = row[j].min(rows[i - 2][j - 2] + 1);
            }
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_distance_counts_edits_and_swaps() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("abc", "abd"), 1);
        assert_eq!(edit_distance("abc", "ab"), 1);
        assert_eq!(edit_distance("abc", "acb"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn close_match_suggests_built_directives_near_the_name() {
        assert_eq!(close_match("proxy_pas"), Some("proxy_pass"));
        assert_eq!(close_match("lsiten"), Some("listen"));
        assert_eq!(close_match("foo_bar"), None);
    }

    #[test]
    fn notes_for_directives_twinx_does_not_read() {
        assert_eq!(unimplemented_note("perl_set"), "unknown directive \"perl_set\"");
        assert_eq!(unimplemented_note("access_by_lua_file"), "\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run");
        assert_eq!(unimplemented_note("proxy_pas"), "unknown directive \"proxy_pas\"; did you mean \"proxy_pass\"?");
        assert_eq!(unimplemented_note("foo_bar"), "unknown directive \"foo_bar\", perhaps from a third-party module");
        assert_eq!(unimplemented_note("xslt_stylesheet"), "\"xslt_stylesheet\" directive is not supported by twinx: it needs libxslt");
        let v131 = Some(crate::nginx_version::NginxVersion::find("1.31").unwrap());
        assert_eq!(crate::nginx_version::with(v131, || unimplemented_note("json_set")), "\"json_set\" is accepted by nginx; twinx's server does not run it");
        assert_eq!(unimplemented_note("image_filter_buffer"), "\"image_filter_buffer\" directive is not supported by twinx: it needs libgd");
    }

    #[test]
    fn notes_for_directives_removed_from_nginx() {
        assert_eq!(unimplemented_note("ssl"), "unknown directive \"ssl\"; it was removed in nginx 1.25.1, \"listen ... ssl\" replaces it");
        assert_eq!(unimplemented_note("spdy_headers_comp"), "unknown directive \"spdy_headers_comp\"; SPDY was removed in nginx 1.9.5, \"http2 on\" replaces it");
        assert_eq!(unimplemented_note("limit_zone"), "unknown directive \"limit_zone\"; it was removed in nginx 1.7.6, \"limit_conn_zone\" replaces it");
        assert!(REMOVED.iter().all(|r| !nginx_has(r.0)));
    }

    #[test]
    fn not_implemented_names_what_twinx_lacks() {
        assert_eq!(not_implemented("ssl_engine"), "\"ssl_engine\" directive is not supported by twinx: it needs an OpenSSL ENGINE");
        assert_eq!(not_implemented("ssl_ech_file"), "\"ssl_ech_file\" directive is not supported by twinx: it needs ECH keys");
        assert_eq!(not_implemented("xml_entities"), "\"xml_entities\" directive is not supported by twinx: it needs libxslt");
        assert_eq!(not_implemented("perl"), "\"perl\" directive is not implemented by twinx");
    }

    #[test]
    fn lua_directives_are_not_nginx_directives() {
        assert!(LUA_DIRECTIVES.iter().all(|l| !nginx_has(l.0)));
    }
}
