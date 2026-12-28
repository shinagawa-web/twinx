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
    if written.is_empty() { return Err("invalid variable name \"$\"".into()); }
    let name = &*crate::template::lowered(written);
    crate::vars::definable(written, "http")?;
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
        let at = |e: String| crate::units::at(d, e);
        match d.name.as_str() {
            "return" => level.script.push(ret(&self.names, &d.args).map(|(code, text)| ReadOp::Return(code, text, Written { value: d.args.join(" "), at: d.at.clone() })).map_err(at)?),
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    fn error(minor: &str, text: &str) -> Option<String> {
        let main = crate::config::parse(text, Path::new("t.conf"), &crate::config::tests::Mem(Vec::new())).unwrap();
        let version = crate::nginx_version::NginxVersion::find(minor).ok();
        crate::nginx_version::with(version, || crate::conf::check(&main, Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.err().map(|r| r.error))
    }

    #[test]
    fn set_refuses_an_empty_variable_name() {
        for minor in ["1.18", "1.31"] {
            for (server, line) in [("set $ a;", 2), ("set $ $nosuch;", 2), ("location / {\nset $ a;\n}", 3), ("if ($uri) {\nset $ a;\n}", 3)] {
                let text = format!("events {{ }} http {{ server {{ listen 8080;\n{server}\n}} }}");
                assert_eq!(error(minor, &text), Some(format!("invalid variable name \"$\" in t.conf:{line}")), "{minor} {server}");
            }
        }
    }

    #[test]
    fn set_takes_the_variables_nginx_lets_a_configuration_change() {
        let http = |http: &str, server: &str| format!("events {{ }} http {{ {http} server {{ listen 8080; {server} }} }}");
        let duplicate = |name: &str| Some(format!("the duplicate \"{name}\" variable in t.conf:1"));
        for minor in ["1.18", "1.24", "1.31"] {
            for name in ["invalid_referer", "Invalid_Referer", "modern_browser", "ancient_browser", "msie", "http_x_own"] {
                for server in [format!("set ${name} x;"), format!("valid_referers a.example; location / {{ set ${name} x; }}")] {
                    assert_eq!(error(minor, &http("", &server)), None, "{minor} {server}");
                }
            }
            for name in ["uri", "http_host", "query_string", "sent_http_location"] {
                assert_eq!(error(minor, &http("", &format!("set ${name} x;"))), duplicate(name), "{minor} {name}");
                assert_eq!(error(minor, &http(&format!("split_clients a ${name} {{ * a; }}"), "")), duplicate(name), "{minor} {name}");
            }
        }
        for (name, before, from) in [("connection_time", "1.18", "1.19"), ("request_port", "1.24", "1.31")] {
            let set = http("", &format!("set ${name} x;"));
            assert_eq!((error(before, &set), error(from, &set)), (None, duplicate(name)));
        }
    }
}
