//! The backends module: the free functions that read the fastcgi, grpc, uwsgi, scgi and memcached directives.

use super::*;

/// Finds the FastCGI traps at each level with its own `fastcgi_pass`, from the directives
/// analysis kept: no `fastcgi_param SCRIPT_FILENAME` applies there (the stock `fastcgi_params`
/// file has none, unlike `fastcgi.conf`), so PHP-FPM finds no script; or a regex location for
/// `.php` passes the request on without checking that the script exists (`try_files`, or an
/// `if` with `-f` or `-e`), so with `cgi.fix_pathinfo` a request such as `/uploads/x.jpg/a.php`
/// runs `x.jpg` as PHP. Whether SCRIPT_FILENAME is passed is only noted as not known when an
/// include was not read, since it may have set it.
pub(super) fn fastcgi_traps(block: &[Directive]) -> Vec<(String, String)> {
    fn kept(block: &[Directive], name: &str) -> Vec<Skipped> {
        SKIPPED.with_borrow(|t| t.get(&(block.as_ptr() as usize)).map(|k| k.iter().filter(|s| s.name == name).cloned().collect()).unwrap_or_default())
    }
    fn checks(d: &Directive) -> bool {
        d.name == "try_files" || d.name == "if" && d.args.iter().any(|a| matches!(a.trim_start_matches('('), "-f" | "!-f" | "-e" | "!-e"))
    }
    fn walk(block: &[Directive], params: &[Skipped], php: Option<&Directive>, unread: bool, out: &mut Vec<(String, String)>) {
        for d in block.iter().filter(|d| matches!(d.name.as_str(), "server" | "location" | "if")) {
            let inner = d.block.as_deref().unwrap_or_default();
            let own = kept(inner, "fastcgi_param");
            let params = if own.is_empty() { params } else { &own };
            let regex = d.name == "location" && matches!(d.args.first().map(String::as_str), Some("~" | "~*"))
                && d.args.get(1).is_some_and(|r| r.to_ascii_lowercase().contains("\\.php"));
            let php = if regex && !inner.iter().any(checks) { Some(d) } else if d.name == "if" { php } else { None };
            if let Some(pass) = kept(inner, "fastcgi_pass").first() {
                let at = format!("{}:{}", pass.file, pass.line);
                if params.iter().any(|p| p.args.first().is_some_and(|n| n == "SCRIPT_FILENAME")) {
                } else if unread {
                    crate::config::note(&at, "whether \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\" is not known: an include was not read".into());
                } else {
                    out.push((at.clone(), "no \"fastcgi_param SCRIPT_FILENAME\" applies to \"fastcgi_pass\": PHP-FPM gets no script to run (the stock \"fastcgi_params\" has none, \"fastcgi.conf\" has it)".into()));
                }
                if let Some(l) = php {
                    out.push((at, format!("location \"{}\" of {} passes to FastCGI without checking that the script exists, as \"try_files $uri =404\" does: with cgi.fix_pathinfo, \"/uploads/x.jpg/a.php\" runs \"/uploads/x.jpg\" as PHP", l.args.join(" "), l.at)));
                }
            }
            walk(inner, params, php, unread, out);
        }
    }
    let mut out = Vec::new();
    walk(block, &kept(block, "fastcgi_param"), None, crate::config::unread_includes(), &mut out);
    out
}
