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

fn root_variables(d: &Directive) -> Result<(), String> {
    let used = |name: &&str| d.args[0].contains(&format!("${name}")) || d.args[0].contains(&format!("${{{name}}}"));
    match ["document_root", "realpath_root"].iter().find(|n| used(n)) {
        Some(name) => Err(format!("the ${name} variable cannot be used in the \"{}\" directive", d.name)),
        None => Ok(()),
    }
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
    fn document_path(&self, written: &str) -> (PathBuf, String) {
        if written.starts_with('$') { return (self.prefixed(""), written.to_string()) }
        let path = self.prefixed(written);
        let text = path.to_string_lossy().into_owned();
        (path, text)
    }

    pub fn location_directive(&mut self, block: &[Directive], i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { pages, types, .. } = p;
        let at = |e: String| crate::units::at(d, e);
        match d.name.as_str() {
            "root" => {
                root_variables(d).map_err(at)?;
                let (path, text) = match d.args[0].strip_suffix('/') {
                    Some("") => Default::default(),
                    cut => self.document_path(cut.unwrap_or(&d.args[0])),
                };
                let vars = self.template(&text).map_err(at)?;
                (level.root, level.root_vars, level.alias, level.alias_vars) = (path, vars.0.iter().any(|p| matches!(p, Part::Var(_))).then_some(vars), None, None);
                level.root_written = Some(("root", Written { value: d.args[0].clone(), at: d.at.clone() }));
            }
            "alias" => {
                if self.location_named { return Err(at("the \"alias\" directive cannot be used inside the named location".into())); }
                root_variables(d).map_err(at)?;
                let (path, text) = self.document_path(&d.args[0]);
                level.alias_vars = d.args[0].contains('$').then(|| self.template(&text)).transpose().map_err(at)?;
                level.alias = Some(path);
                level.root_written = Some(("alias", Written { value: d.args[0].clone(), at: d.at.clone() }));
            }
            "try_files" => level.try_files = Some(Arc::new(TryFiles { at: d.at.clone(), written: d.args.join(" "), ..try_files(&self.names, &d.args).map_err(at)? })),
            "internal" => level.internal = true,
            "recursive_error_pages" => level.recursive_error_pages = flag(d).map_err(at)?,
            "error_page" => pages.get_or_insert_default().push(error_page(&self.names, &d.args).map_err(at)?),
            "index" => {
                let mut index = Vec::new();
                let earlier = d.args.len() - block[i].args.len();
                for (k, a) in d.args.iter().enumerate() {
                    if a.starts_with('/') && k >= earlier && k + 1 < d.args.len() { self.obsolete.push(format!("only the last index in \"index\" directive should be absolute in {}", d.at)) }
                    if a.is_empty() { return Err(at(format!("index \"{}\" in \"index\" directive is invalid", if crate::nginx_version::since("1.28") { a } else { &d.args[0] }))); }
                    index.push(self.template(a).map_err(at)?);
                }
                level.index = index;
                level.index_written = Some(Written { value: d.args.join(" "), at: d.at.clone() });
            }
            "default_type" => level.default_type = d.args[0].as_str().into(),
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
    pub default_type: Arc<str> = "text/plain".into(),
    pub types: Option<Arc<HashMap<String, String>>>,
} } }

#[cfg(test)]
mod tests {
    use super::super::tests::{at_minor, checked_alone};

    fn error(minor: &str, lines: &str) -> Option<String> {
        let conf = format!("events {{ }}\nhttp {{\nserver {{\nlisten 8080;\n{lines}\n}}\n}}\n");
        crate::nginx_version::with(at_minor(minor), || checked_alone(&conf).0.err())
    }

    #[test]
    fn root_and_alias_refuse_the_variables_made_from_them() {
        for minor in ["1.18", "1.31"] {
            for name in ["root", "alias"] {
                for var in ["document_root", "realpath_root"] {
                    let want = Some(format!("the ${var} variable cannot be used in the \"{name}\" directive in t.conf:6"));
                    for value in [format!("${var}"), format!("\"/a/${{{var}}}/b\""), format!("${var}x")] {
                        assert_eq!(error(minor, &format!("location / {{\n{name} {value};\n}}")), want, "{value}");
                    }
                }
            }
            assert_eq!(error(minor, "root $realpath_root$document_root;"), Some("the $document_root variable cannot be used in the \"root\" directive in t.conf:5".into()));
        }
    }

    #[test]
    fn alias_is_refused_in_a_named_location_only() {
        let named = |line: u32| Some(format!("the \"alias\" directive cannot be used inside the named location in t.conf:{line}"));
        for minor in ["1.18", "1.31"] {
            assert_eq!(error(minor, "location @a {\nalias /b;\n}"), named(6));
            assert_eq!(error(minor, "location @a {\nalias $document_root;\n}"), named(6));
            assert_eq!(error(minor, "location @a {\nroot /a;\nalias /b;\n}"), Some("\"alias\" directive is duplicate, \"root\" directive was specified earlier in t.conf:7".into()));
            assert_eq!(error(minor, "location @a {\nroot /b;\n}\nlocation = @a {\nalias /b;\n}"), None);
        }
    }

    #[test]
    fn a_joined_modifier_is_no_part_of_the_name() {
        for minor in ["1.18", "1.31"] {
            assert_eq!(error(minor, "location =/a {\nlocation /b { }\n}"), Some("location \"/b\" cannot be inside the exact location \"/a\" in t.conf:6".into()));
            assert_eq!(error(minor, "location ^~/a {\nlocation =/b { }\n}"), Some("location \"/b\" is outside location \"/a\" in t.conf:6".into()));
            assert_eq!(error(minor, "location ^~/a {\nlocation =/a/b { }\nlocation ~*x { }\n}"), None);
        }
    }
}
