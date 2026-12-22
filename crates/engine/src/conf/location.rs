use super::*;

pub const LOCATION_DIRECTIVES: &[Spec] = &[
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

pub fn nested(kind: &Match, path: &str, around: Option<(Kind, &str)>) -> Result<(), String> {
    let Some((outer, name)) = around else { return Ok(()) };
    if outer == Kind::Exact { return Err(format!("location \"{path}\" cannot be inside the exact location \"{name}\"")); }
    if outer == Kind::Named { return Err(format!("location \"{path}\" cannot be inside the named location \"{name}\"")); }
    if matches!(kind, Match::Named) { return Err(format!("named location \"{path}\" can be on the server level only")); }
    if !matches!(kind, Match::Regex(_) | Match::Predicate(_)) && outer != Kind::Predicate && !path.starts_with(name) { return Err(format!("location \"{path}\" is outside location \"{name}\"")); }
    Ok(())
}

pub fn same_locations(block: &[Directive]) -> Result<(), String> {
    let (mut plain, mut predicates) = (Vec::new(), Vec::new());
    for d in block.iter().filter(|d| d.name == "location") {
        let (exact, name) = match &d.args[..] {
            [p] if p.starts_with(['@', '~']) => continue,
            [p] if p.starts_with('$') && crate::nginx_version::since("1.31") => { predicates.push(d); continue }
            [p] => match p.strip_prefix('=') { Some(name) => (true, name), None => (false, p.strip_prefix("^~").unwrap_or(p)) },
            [m, p] if m == "=" || m == "^~" => (m == "=", p.as_str()),
            _ => continue,
        };
        plain.push((name, exact, d));
    }
    plain.sort_by_cached_key(|(name, exact, _)| (name.bytes().map(|c| if c == b'/' { 0 } else { c }).collect::<Vec<u8>>(), !exact));
    predicates.into_iter().chain(plain.iter().map(|l| l.2)).try_for_each(|d| same_locations(d.block.as_deref().unwrap_or_default()))?;
    match plain.windows(2).find(|w| (w[0].0, w[0].1) == (w[1].0, w[1].1)) {
        Some(w) => Err(format!("duplicate location \"{}\" in {}", w[1].0, w[1].2.at)),
        None => Ok(()),
    }
}

impl Builder<'_> {
    pub fn location_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { pages, types, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        match d.name.as_str() {
            "root" => {
                let path = self.path(&d.args[0]);
                let vars = self.template(&path.to_string_lossy()).map_err(at)?;
                (level.root, level.root_vars, level.alias, level.alias_vars) = (path, vars.0.iter().any(|p| matches!(p, Part::Var(_))).then_some(vars), None, None);
                level.root_written = Some(("root", Written { value: d.args[0].clone(), at: d.at.clone() }));
            }
            "alias" => {
                let path = self.path(&d.args[0]);
                level.alias_vars = d.args[0].contains('$').then(|| self.template(&path.to_string_lossy())).transpose().map_err(at)?;
                level.alias = Some(path);
                level.root_written = Some(("alias", Written { value: d.args[0].clone(), at: d.at.clone() }));
            }
            "try_files" => level.try_files = Some(Arc::new(TryFiles { at: d.at.clone(), written: d.args.join(" "), ..try_files(&self.names, &d.args).map_err(at)? })),
            "internal" => level.internal = true,
            "recursive_error_pages" => level.recursive_error_pages = flag(d).map_err(at)?,
            "error_page" => pages.get_or_insert_default().push(error_page(&self.names, &d.args).map_err(at)?),
            "index" => {
                let mut index = Vec::new();
                for (k, a) in d.args.iter().enumerate() {
                    if a.starts_with('/') && k + 1 < d.args.len() { self.obsolete.push(format!("only the last index in \"index\" directive should be absolute in {}", d.at)) }
                    if a.is_empty() { return Err(at(format!("index \"{}\" in \"index\" directive is invalid", if crate::nginx_version::since("1.28") { a } else { &d.args[0] }))); }
                    index.push(self.template(a).map_err(at)?);
                }
                level.index = index;
                level.index_written = Some(Written { value: d.args.join(" "), at: d.at.clone() });
            }
            "default_type" => level.default_type = d.args[0].clone(),
            "types" => {
                let types = types.get_or_insert_default();
                for t in d.block.as_deref().unwrap_or_default() {
                    if t.block.is_some() { return Err(format!("unexpected \"{{\" in {}", t.at)); }
                    for ext in &t.args {
                        let ext = ext.to_ascii_lowercase();
                        if let Some(old) = types.insert(ext.clone(), t.name.clone()) {
                            self.obsolete.push(format!("duplicate extension \"{ext}\", content type: \"{}\", previous content type: \"{old}\" in {}", t.name, t.at));
                        }
                    }
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! location_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub root: PathBuf,
    pub root_vars: Option<Template>,
    pub root_written: Option<(&'static str, Written)>,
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
