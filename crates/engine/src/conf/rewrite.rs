use super::*;

pub const REWRITE_DIRECTIVES: &[Spec] = &[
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

pub fn set(b: &Builder<'_>, args: &[String], at: &str) -> Result<ReadOp, String> {
    let names = &b.names;
    let written = args[0].strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{}\"", args[0]))?;
    let name = &*crate::template::lowered(written);
    if crate::vars::builtin_in(names, name) && !crate::vars::changeable(names, name) { return Err(format!("the duplicate \"{written}\" variable")); }
    if matches!(name, "proxy_host" | "proxy_port") {
        let what = format!("\"set\" of the \"${name}\" variable is not implemented by twinx");
        if !b.analysis { return Err(what); }
        b.note(at, what);
    }
    Ok(ReadOp::Set(name.to_string(), Template::parse_in(names, &args[1])?))
}

impl Builder<'_> {
    pub fn rewrite_directive<'d>(&mut self, _block: &[Directive], _i: usize, d: &'d Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending<'d>) -> Result<bool, String> {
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

macro_rules! rewrite_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub rewrite_log: bool,
    pub uninitialized_variable_warn: bool = true,
} } }
