//! The location module: the free functions that read server names, locations, try_files and error pages.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const LOCATION_DIRECTIVES: &[Spec] = &[
    ("index", HSL, 1, usize::MAX, false),
    ("try_files", SRV | LOC, 2, usize::MAX, false),
    ("root", HSL | LIF, 1, 1, false),
    ("recursive_error_pages", HSL, 1, 1, false),
    ("error_page", HSL | LIF, 2, usize::MAX, false),
    ("internal", LOC, 0, 0, false),
    ("alias", LOC, 1, 1, false),
    ("default_type", HSL, 1, 1, false),
    ("types", HSL, 0, 0, true),
];

// The fields of `Level` that this module's directives set, with nginx's defaults (see `level!` in mod.rs).
macro_rules! location_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub root: PathBuf,
    pub root_vars: Option<Template>,
    /// The root or alias directive in effect, its name and where it is, as `twinx explain` says it;
    /// none for nginx's default root.
    pub root_written: Option<(&'static str, Written)>,
    /// The index directive in effect, as `twinx explain` says it; none for nginx's default index.html.
    pub index_written: Option<Written>,
    pub error_page: Vec<ErrorPage>,
    pub index: Vec<Template>,
    pub alias: Option<PathBuf>,
    pub alias_len: Option<usize>,
    pub internal: bool,
    pub alias_vars: Option<Template>,
    pub try_files: Option<Arc<TryFiles>>,
    pub recursive_error_pages: bool,
    pub default_type: String = "text/plain".into(),
    pub types: Option<Arc<HashMap<String, String>>>,
} } }

pub(super) fn nested(kind: &Match, path: &str, around: Option<(Kind, &str)>) -> Result<(), String> {
    let Some((outer, name)) = around else { return Ok(()) };
    if outer == Kind::Exact { return Err(format!("location \"{path}\" cannot be inside the exact location \"{name}\"")); }
    if outer == Kind::Named { return Err(format!("location \"{path}\" cannot be inside the named location \"{name}\"")); }
    if matches!(kind, Match::Named) { return Err(format!("named location \"{path}\" can be on the server level only")); }
    if !matches!(kind, Match::Regex(_)) && !path.starts_with(name) { return Err(format!("location \"{path}\" is outside location \"{name}\"")); }
    Ok(())
}

pub(super) fn same_locations(block: &[Directive]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for d in block.iter().filter(|d| d.name == "location") {
        let key = match &d.args[..] {
            [p] if !p.starts_with(['@', '~']) => (false, p),
            [m, p] if m == "=" || m == "^~" => (m == "=", p), _ => continue,
        };
        if !seen.insert(key) { return Err(format!("duplicate location \"{}\" in {}", key.1, d.at)); }
    }
    block.iter().filter(|d| d.name == "location").try_for_each(|d| same_locations(d.block.as_deref().unwrap_or_default()))
}

pub(super) fn try_files(args: &[String]) -> Result<TryFiles, String> {
    let (last, files) = args.split_last().unwrap_or((&args[0], &[]));
    let files = files.iter().map(|f| {
        let dir = f.ends_with('/');
        Template::parse(&f[..f.len() - dir as usize]).map(|t| (t, dir))
    });
    let fallback = match last.strip_prefix('=') {
        Some(code) => Fallback::Status(code.parse().ok().filter(|c| *c <= 999).ok_or_else(|| format!("invalid code \"{last}\""))?),
        None => Fallback::Uri(Template::parse(last)?),
    };
    Ok(TryFiles { files: files.collect::<Result<_, _>>()?, fallback, at: String::new(), written: String::new() })
}

pub(super) fn location(args: &[String]) -> Result<(Match, String), String> {
    let (modifier, path) = if args.len() == 2 { (args[0].as_str(), &args[1]) } else { ("", &args[0]) };
    let kind = match modifier {
        "~" | "~*" => Match::Regex(bytes_regex(path, modifier == "~*").map_err(|e| format!("invalid regular expression \"{path}\": {e}"))?),
        _ => {
            let plain = [("", Match::Prefix), ("=", Match::Exact), ("^~", Match::NoRegex)].into_iter().find(|k| k.0 == modifier);
            let kind = plain.ok_or_else(|| format!("invalid location modifier \"{modifier}\""))?.1;
            if modifier.is_empty() && path.starts_with('@') { Match::Named } else { kind }
        }
    };
    Ok((kind, path.clone()))
}

pub(crate) fn server_name(n: &str) -> Result<Vec<ServerName>, String> {
    if n.starts_with('*') && (n.len() < 3 || !n[1..].starts_with('.')) || n == "." { return Err(format!("server name \"{n}\" is invalid")); }
    if n == "~" { return Err(format!("empty regex in server name \"{n}\"")); }
    let star = n.matches('*').count();
    if !n.starts_with('~') && (star > 1 || star == 1 && !(n.len() > 1 && n.starts_with('.') || n.len() > 2 && (n.starts_with("*.") || n.ends_with(".*")))) { return Err(format!("invalid server name or wildcard \"{n}\"")); }
    let lower = n.to_lowercase();
    if let Some(re) = n.strip_prefix('~') {
        let re = regex::Regex::new(&format!("(?i){}", pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
        crate::vars::add_captures(re.capture_names().flatten());
        return Ok(vec![ServerName::Regex(re)]);
    }
    Ok(match (lower.strip_prefix('*'), lower.strip_suffix('*'), lower.strip_prefix('.')) {
        (Some(suffix), _, _) => vec![ServerName::Leading(suffix.to_string())],
        (_, Some(prefix), _) => vec![ServerName::Trailing(prefix.to_string())],
        (_, _, Some(name)) => vec![ServerName::Exact(name.to_string()), ServerName::Leading(lower.clone())],
        _ => vec![ServerName::Exact(lower)],
    })
}

pub(super) fn error_page(args: &[String]) -> Result<ErrorPage, String> {
    let (url, rest) = args.split_last().unwrap();
    let (status, codes) = match rest.split_last() {
        Some((last, codes)) if last.starts_with('=') => {
            let status = if last.len() == 1 { 0 } else { last[1..].parse::<u16>().map_err(|_| format!("invalid value \"{last}\""))? };
            (Some(status), codes)
        }
        _ => (None, rest),
    };
    let codes = codes.iter().map(|c| c.parse::<u16>().ok().filter(|c| (300..=599).contains(c) && *c != 499).ok_or_else(|| format!("value \"{c}\" must be between 300 and 599")));
    let codes = codes.collect::<Result<Vec<u16>, String>>()?;
    Ok(ErrorPage { codes, status, url: Template::parse(url)? })
}

impl Builder<'_> {
    pub(super) fn location_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { pages, types, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "root" => {
                let path = self.path(&d.args[0]);
                let vars = Template::parse(&path.to_string_lossy()).map_err(at)?;
                (level.root, level.root_vars, level.alias, level.alias_vars) = (path, vars.0.iter().any(|p| matches!(p, Part::Var(_))).then_some(vars), None, None);
                level.root_written = Some(("root", Written { value: d.args[0].clone(), at: d.at.clone() }));
            }
            "alias" => {
                let path = self.path(&d.args[0]);
                level.alias_vars = d.args[0].contains('$').then(|| Template::parse(&path.to_string_lossy())).transpose().map_err(at)?;
                level.alias = Some(path);
                level.root_written = Some(("alias", Written { value: d.args[0].clone(), at: d.at.clone() }));
            }
            "try_files" => level.try_files = Some(Arc::new(TryFiles { at: d.at.clone(), written: d.args.join(" "), ..try_files(&d.args).map_err(at)? })),
            "internal" => level.internal = true,
            "recursive_error_pages" => level.recursive_error_pages = flag(d).map_err(at)?,
            "error_page" => pages.get_or_insert_default().push(error_page(&d.args).map_err(at)?),
            "index" => {
                level.index = d.args.iter().map(|a| Template::parse(a)).collect::<Result<_, _>>().map_err(at)?;
                level.index_written = Some(Written { value: d.args.join(" "), at: d.at.clone() });
            }
            "default_type" => level.default_type = d.args[0].clone(),
            "types" => {
                let types = types.get_or_insert_default();
                for t in d.block.as_deref().unwrap_or_default() {
                    if t.block.is_some() { return Err(format!("unexpected \"{{\" in {}", t.at)); }
                    types.extend(t.args.iter().map(|ext| (ext.to_ascii_lowercase(), t.name.clone())));
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}
