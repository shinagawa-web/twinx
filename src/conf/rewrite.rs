use super::*;

pub(super) const REWRITE_DIRECTIVES: &[Spec] = &[
    ("return", SSRV, 1, 1, false),
    ("set", SSRV, 2, 2, false),
    ("rewrite_log", HSL | SIF | LIF, 1, 1, false),
    ("return", SRV | LOC | SIF | LIF, 1, 2, false),
    ("break", SRV | LOC | SIF | LIF, 0, 0, false),
    ("set", SRV | LOC | SIF | LIF, 2, 2, false),
    ("if", SRV | LOC, 1, usize::MAX, true),
    ("rewrite", SRV | LOC | SIF | LIF, 2, 3, false),
    ("uninitialized_variable_warn", HSL | SIF | LIF, 1, 1, false),
];

macro_rules! rewrite_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub rewrite_log: bool,
    pub uninitialized_variable_warn: bool = true,
} } }

pub(super) fn rewrite(names: &crate::vars::Names, args: &[String]) -> Result<Rewrite, String> {
    if args[1].is_empty() { return Err("empty replacement".into()); }
    let regex = regex::Regex::new(&args[0]).map_err(|e| format!("invalid regular expression \"{}\": {e}", args[0]))?;
    let flag = args.get(2).map_or("", |f| f.as_str());
    if !["", "last", "break", "redirect", "permanent"].contains(&flag) { return Err(format!("invalid parameter \"{flag}\"")); }
    let (url, add_args) = args[1].strip_suffix('?').map_or((args[1].as_str(), true), |u| (u, false));
    let redirect = ["http://", "https://", "$scheme"].iter().any(|p| url.starts_with(p)) || ["redirect", "permanent"].contains(&flag);
    let flag = match flag { "last" => Flag::Last, "break" => Flag::Break, _ => Flag::Next };
    Ok(Rewrite { regex, url: Template::parse_in(names, url)?, status: if args.get(2).is_some_and(|f| f == "permanent") { 301 } else { 302 }, add_args, redirect, flag, written: Written::default() })
}

pub(super) fn ret(names: &crate::vars::Names, args: &[String]) -> Result<(u16, Template), String> {
    let url = |p: &str| args[0].len() > p.len() && args[0].starts_with(p) || p == "$scheme" && args[0].starts_with(p);
    if args.len() == 1 && ["http://", "https://", "$scheme"].into_iter().any(url) { return Ok((302, Template::parse_in(names, &args[0])?)); }
    let code = args[0].parse::<u16>().ok().filter(|c| *c <= 999);
    let code = code.ok_or_else(|| format!("invalid return code \"{}\"", args[0]))?;
    Ok((code, Template::parse_in(names, args.get(1).map_or("", |t| t.as_str()))?))
}

pub(super) fn set(b: &Builder<'_>, args: &[String], at: &str) -> Result<ReadOp, String> {
    let names = &b.names;
    let name = args[0].strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{}\"", args[0]))?;
    if crate::vars::builtin_in(names, name) && !crate::vars::changeable(names, name) { return Err(format!("the duplicate \"{name}\" variable")); }
    if matches!(name, "proxy_host" | "proxy_port") {
        let what = format!("\"set\" of the \"${name}\" variable is not implemented by twinx");
        if !b.analysis { return Err(what); }
        b.note(at, what);
    }
    Ok(ReadOp::Set(name.to_string(), Template::parse_in(names, &args[1])?))
}

pub(super) fn condition(names: &crate::vars::Names, args: &[String]) -> Result<Condition, String> {
    let invalid = format!("invalid condition \"{}\"", args[0]);
    let mut words: Vec<&str> = args.iter().map(String::as_str).collect();
    let last = words.len() - 1;
    words[0] = words[0].strip_prefix('(').ok_or(invalid.clone())?;
    words[last] = words[last].strip_suffix(')').ok_or(invalid.clone())?;
    let (open, close) = (words[0].is_empty(), last > 0 && words[last].is_empty());
    match words[usize::from(open)..words.len() - usize::from(close)] {
        [var] if var.starts_with('$') => Ok(Condition::Var(Template::parse_in(names, var)?)),
        [var, op @ ("=" | "!="), value] if var.starts_with('$') => Ok(Condition::Equal(Template::parse_in(names, var)?, Template::parse_in(names, value)?, op == "!=")),
        [var, op @ ("~" | "~*" | "!~" | "!~*"), re] if var.starts_with('$') => {
            let regex = regex::Regex::new(&format!("{}{}", if op.ends_with('*') { "(?i)" } else { "" }, pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e}"))?;
            Ok(Condition::Match(Template::parse_in(names, var)?, regex, op.starts_with('!')))
        }
        [op @ ("-f" | "-d" | "-e" | "-x" | "!-f" | "!-d" | "!-e" | "!-x"), path] => Ok(Condition::File(Template::parse_in(names, path)?, op.chars().last().unwrap_or_default(), op.starts_with('!'))), _ => Err(invalid),
    }
}

impl Builder<'_> {
    pub(super) fn rewrite_directive<'d>(&mut self, _block: &[Directive], _i: usize, d: &'d Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending<'d>) -> Result<bool, String> {
        let Pending { ifs, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "return" => level.script.push(ret(&self.names, &d.args).map(|(code, text)| ReadOp::Return(code, text, d.at.clone())).map_err(at)?),
            "rewrite" => level.script.push(rewrite(&self.names, &d.args).map(|rw| ReadOp::Rewrite(Rewrite { written: Written { value: d.args.join(" "), at: d.at.clone() }, ..rw })).map_err(at)?),
            "break" => level.script.push(ReadOp::Break),
            "set" => level.script.push(set(self, &d.args, &d.at).map_err(at)?),
            "if" => {
                ifs.push((level.script.len(), d));
                level.script.push(condition(&self.names, &d.args).map(|c| ReadOp::If(c, Vec::new(), Arc::default(), Written { value: d.args.join(" "), at: d.at.clone() })).map_err(at)?);
            }
            "rewrite_log" => level.rewrite_log = flag(d).map_err(at)?,
            "uninitialized_variable_warn" => level.uninitialized_variable_warn = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
