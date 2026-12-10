use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use twinx_engine::check;
use twinx_engine::config::{self, Directive, Files};
use twinx_engine::nginx_directives::{Args, Context, NGINX_DIRECTIVES};
use twinx_engine::nginx_variables::NGINX_VARIABLES;
use wasm_bindgen::prelude::*;

pub const NGINX_VERSION: &str = "1.30.6";

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = JSON, js_name = stringify)]
    fn json_stringify(value: &JsValue) -> JsValue;
    #[wasm_bindgen(js_namespace = JSON, js_name = parse)]
    fn json_parse(text: &str) -> JsValue;
}

#[wasm_bindgen]
pub fn parse(files: JsValue, main: &str) -> JsValue {
    let text = json_stringify(&files).as_string().unwrap_or_default();
    json_parse(&parse_json(&text, main))
}

#[wasm_bindgen]
pub fn check(files: JsValue, main: &str) -> JsValue {
    let text = json_stringify(&files).as_string().unwrap_or_default();
    json_parse(&check_json(&text, main))
}

#[wasm_bindgen]
pub fn directives() -> JsValue {
    json_parse(&directives_json())
}

#[wasm_bindgen]
pub fn variables() -> JsValue {
    json_parse(&variables_json())
}

#[wasm_bindgen]
pub fn version() -> JsValue {
    json_parse(&version_json())
}

pub const MAX_OPEN_FILES: usize = 128;

pub struct MapFiles {
    files: BTreeMap<String, String>,
    open: Cell<usize>,
}

impl MapFiles {
    pub fn new(files: BTreeMap<String, String>) -> MapFiles {
        MapFiles { files, open: Cell::new(0) }
    }
}

struct OpenFile<'a>(&'a Cell<usize>);

impl<'a> OpenFile<'a> {
    fn open(count: &'a Cell<usize>) -> Option<OpenFile<'a>> {
        if count.get() == MAX_OPEN_FILES { return None; }
        count.set(count.get() + 1);
        Some(OpenFile(count))
    }
}

impl Drop for OpenFile<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

impl Files for MapFiles {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
        let key = path.to_string_lossy();
        let open = OpenFile::open(&self.open).ok_or_else(|| format!("open() \"{key}\" {}", config::TOO_MANY_OPEN))?;
        match self.files.get(key.as_ref()) {
            Some(text) => Ok((text.clone().into_bytes(), open)),
            None => Err(format!("open() \"{key}\" failed (2: No such file or directory)")),
        }
    }

    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, config::Unread> {
        let _open = OpenFile::open(&self.open).ok_or_else(|| config::Unread::Open(24, "Too many open files".into()))?;
        let text = self.files.get(path.to_string_lossy().as_ref()).ok_or_else(|| config::Unread::Open(2, "No such file or directory".into()))?;
        Ok(config::first(text.clone().into_bytes(), limit))
    }

    fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> {
        let pattern = pattern.to_str()?;
        Some(self.files.keys().filter(|p| glob_match(pattern, p)).map(PathBuf::from).collect())
    }
}

pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let parts: Vec<&str> = path.split('/').collect();
    pat.len() == parts.len()
        && pat.iter().zip(&parts).all(|(p, s)| {
            if s.starts_with('.') && !p.starts_with('.') { return false; }
            name_match(&p.chars().collect::<Vec<_>>(), &s.chars().collect::<Vec<_>>())
        })
}

fn name_match(p: &[char], s: &[char]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some('*') => (0..=s.len()).any(|i| name_match(&p[1..], &s[i..])),
        Some('?') => !s.is_empty() && name_match(&p[1..], &s[1..]),
        Some('[') => match class(&p[1..]) {
            Some((matches, rest)) => !s.is_empty() && matches(s[0]) && name_match(rest, &s[1..]),
            None => s.first() == Some(&'[') && name_match(&p[1..], &s[1..]),
        },
        Some('\\') if p.len() > 1 => s.first() == Some(&p[1]) && name_match(&p[2..], &s[1..]),
        Some(c) => s.first() == Some(c) && name_match(&p[1..], &s[1..]),
    }
}

type Class<'a> = (Box<dyn Fn(char) -> bool + 'a>, &'a [char]);

fn class(p: &[char]) -> Option<Class<'_>> {
    let negate = matches!(p.first(), Some('!') | Some('^'));
    let start = usize::from(negate);
    let end = start + 1 + p.get(start + 1..)?.iter().position(|&c| c == ']')?;
    let set = &p[start..end];
    let matches = move |c: char| {
        let mut i = 0;
        let mut hit = false;
        while i < set.len() {
            if i + 2 < set.len() && set[i + 1] == '-' {
                hit |= set[i] <= c && c <= set[i + 2];
                i += 3;
            } else {
                hit |= set[i] == c;
                i += 1;
            }
        }
        hit != negate
    };
    Some((Box::new(matches), &p[end + 1..]))
}

pub fn read_files(json: &str) -> Option<BTreeMap<String, String>> {
    let mut r = Reader { s: json.chars().collect(), i: 0 };
    let mut out = BTreeMap::new();
    r.skip_ws();
    r.eat('{')?;
    r.skip_ws();
    if r.eat('}').is_none() {
        loop {
            r.skip_ws();
            let k = r.string()?;
            r.skip_ws();
            r.eat(':')?;
            r.skip_ws();
            let v = r.string()?;
            out.insert(k, v);
            r.skip_ws();
            if r.eat(',').is_some() { continue; }
            r.eat('}')?;
            break;
        }
    }
    r.skip_ws();
    (r.i == r.s.len()).then_some(out)
}

struct Reader {
    s: Vec<char>,
    i: usize,
}

impl Reader {
    fn skip_ws(&mut self) {
        while self.s.get(self.i).is_some_and(|c| c.is_whitespace()) { self.i += 1; }
    }

    fn eat(&mut self, c: char) -> Option<()> {
        (self.s.get(self.i) == Some(&c)).then(|| self.i += 1)
    }

    fn hex4(&mut self) -> Option<u32> {
        let h: String = self.s.get(self.i..self.i + 4)?.iter().collect();
        self.i += 4;
        u32::from_str_radix(&h, 16).ok()
    }

    fn string(&mut self) -> Option<String> {
        self.eat('"')?;
        let mut out = String::new();
        loop {
            let c = *self.s.get(self.i)?;
            self.i += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    match e {
                        '"' | '\\' | '/' => out.push(e),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&hi) && self.s.get(self.i..self.i + 2) == Some(&['\\', 'u'][..]) {
                                self.i += 2;
                                let lo = self.hex4()?;
                                0x10000 + ((hi - 0xd800) << 10) + (lo.wrapping_sub(0xdc00) & 0x3ff)
                            } else { hi };
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return None,
                    }
                }
                c => out.push(c),
            }
        }
    }
}

pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn at_json(file: Option<&str>, line: Option<usize>) -> String {
    format!(
        "\"file\":{},\"line\":{}",
        file.map_or("null".into(), quote),
        line.map_or("null".into(), |l| l.to_string())
    )
}

fn split_at(at: &str) -> (Option<&str>, Option<usize>) {
    match at.rsplit_once(':') {
        Some((file, line)) => match line.parse() {
            Ok(line) => (Some(file), Some(line)),
            Err(_) => (Some(at), None),
        },
        None => (Some(at), None),
    }
}

fn directive_json(d: &Directive, out: &mut String) {
    let (file, line) = split_at(&d.at);
    let args: Vec<String> = d.args.iter().map(|a| quote(a)).collect();
    out.push_str(&format!("{{\"name\":{},\"args\":[{}],\"block\":", quote(&d.name), args.join(",")));
    match &d.block {
        Some(block) => list_json(block, out),
        None => out.push_str("null"),
    }
    out.push_str(&format!(",\"at\":{{{}}}}}", at_json(file, line)));
}

fn list_json(list: &[Directive], out: &mut String) {
    out.push('[');
    for (i, d) in list.iter().enumerate() {
        if i > 0 { out.push(','); }
        directive_json(d, out);
    }
    out.push(']');
}

fn error_body(message: &str) -> String {
    let (msg, file, line) = match message.rsplit_once(" in ") {
        Some((msg, at)) => match split_at(at) {
            (file, Some(line)) => (msg, file, Some(line)),
            _ => (message, None, None),
        },
        None => (message, None, None),
    };
    format!("{{\"message\":{},{}}}", quote(msg), at_json(file, line))
}

fn error_json(message: &str) -> String {
    format!("{{\"error\":{}}}", error_body(message))
}

fn parse_files(files_json: &str, main: &str) -> Result<Vec<Directive>, String> {
    let map = read_files(files_json).ok_or("files must be an object that maps paths to text")?;
    let files = MapFiles::new(map);
    let (text, _open) = files.read(Path::new(main))?;
    config::parse(&text, Path::new(main), &files)
}

pub fn check_json(files_json: &str, main: &str) -> String {
    let checked = match parse_files(files_json, main) {
        Ok(list) => check::check(&list),
        Err(e) => check::Checked { error: Some(e), notes: Vec::new() },
    };
    let notes: Vec<String> = checked
        .notes
        .iter()
        .map(|(at, note)| {
            let (file, line) = split_at(at);
            format!("{{\"message\":{},{}}}", quote(note), at_json(file, line))
        })
        .collect();
    format!("{{\"error\":{},\"notes\":[{}]}}", checked.error.as_deref().map_or("null".into(), error_body), notes.join(","))
}

pub fn parse_json(files_json: &str, main: &str) -> String {
    match parse_files(files_json, main) {
        Ok(list) => {
            let mut out = String::from("{\"directives\":");
            list_json(&list, &mut out);
            out.push('}');
            out
        }
        Err(e) => error_json(&e),
    }
}

fn args_name(args: Args) -> String {
    match args {
        Args::Counts(c) => c.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("|"),
        Args::Flag => "flag".into(),
        Args::OneOrMore => "1+".into(),
        Args::TwoOrMore => "2+".into(),
        Args::Any => "any".into(),
    }
}

pub fn context_name(context: Context) -> &'static str {
    match context {
        Context::Main => "main",
        Context::Any => "any",
        Context::Events => "events",
        Context::Http => "http",
        Context::HttpServer => "server",
        Context::HttpLocation => "location",
        Context::HttpUpstream => "upstream",
        Context::HttpServerIf => "if in server",
        Context::HttpLocationIf => "if in location",
        Context::HttpLimitExcept => "limit_except",
        Context::Stream => "stream",
        Context::StreamServer => "server",
        Context::StreamUpstream => "upstream",
        Context::Mail => "mail",
        Context::MailServer => "server",
    }
}

pub fn directives_json() -> String {
    let rows: Vec<String> = NGINX_DIRECTIVES
        .iter()
        .map(|d| {
            let contexts: Vec<String> = d.contexts.iter().map(|&c| quote(context_name(c))).collect();
            format!(
                "{{\"name\":{},\"module\":{},\"contexts\":[{}],\"args\":{},\"block\":{}}}",
                quote(d.name),
                quote(d.module),
                contexts.join(","),
                quote(&args_name(d.args)),
                d.block
            )
        })
        .collect();
    format!("[{}]", rows.join(","))
}

pub fn variables_json() -> String {
    let rows: Vec<String> = NGINX_VARIABLES
        .iter()
        .map(|v| {
            format!(
                "{{\"name\":{},\"protocol\":{},\"module\":{},\"prefix\":{}}}",
                quote(v.name),
                quote(v.protocol),
                quote(v.module),
                v.prefix
            )
        })
        .collect();
    format!("[{}]", rows.join(","))
}

pub fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn version_json() -> String {
    format!("{{\"engine\":{},\"nginx\":{}}}", quote(engine_version()), quote(NGINX_VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(list: &[&str]) -> MapFiles {
        MapFiles::new(list.iter().map(|p| (p.to_string(), String::new())).collect())
    }

    #[test]
    fn a_directive_over_several_lines_is_given_the_line_of_its_first_word() {
        let conf = "{\"m\":\"http\\n{\\n listen\\n 80\\n ;\\n}\\n\"}";
        assert_eq!(parse_json(conf, "m"), "{\"directives\":[{\"name\":\"http\",\"args\":[],\"block\":[{\"name\":\"listen\",\"args\":[\"80\"],\"block\":null,\"at\":{\"file\":\"m\",\"line\":3}}],\"at\":{\"file\":\"m\",\"line\":1}}]}");
        assert_eq!(check_json(conf, "m"), "{\"error\":{\"message\":\"\\\"listen\\\" directive is not allowed here\",\"file\":\"m\",\"line\":3},\"notes\":[]}");
    }

    fn glob(f: &MapFiles, pattern: &str) -> Vec<String> {
        f.glob(Path::new(pattern)).unwrap().into_iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn a_star_matches_within_one_directory_in_sorted_order() {
        let f = files(&["conf.d/b.conf", "conf.d/a.conf", "conf.d/sub/c.conf", "conf.d/a.txt", "other/a.conf"]);
        assert_eq!(glob(&f, "conf.d/*.conf"), ["conf.d/a.conf", "conf.d/b.conf"]);
        assert_eq!(glob(&f, "*/a.conf"), ["conf.d/a.conf", "other/a.conf"]);
        assert_eq!(glob(&f, "conf.d/*/*.conf"), ["conf.d/sub/c.conf"]);
    }

    #[test]
    fn a_star_skips_hidden_files_unless_the_pattern_names_the_dot() {
        let f = files(&["d/.hidden.conf", "d/shown.conf"]);
        assert_eq!(glob(&f, "d/*.conf"), ["d/shown.conf"]);
        assert_eq!(glob(&f, "d/.*.conf"), ["d/.hidden.conf"]);
    }

    #[test]
    fn question_marks_and_classes_match_one_character() {
        let f = files(&["s/a1.conf", "s/a2.conf", "s/b1.conf", "s/a10.conf"]);
        assert_eq!(glob(&f, "s/a?.conf"), ["s/a1.conf", "s/a2.conf"]);
        assert_eq!(glob(&f, "s/[ab]1.conf"), ["s/a1.conf", "s/b1.conf"]);
        assert_eq!(glob(&f, "s/a[0-1].conf"), ["s/a1.conf"]);
        assert_eq!(glob(&f, "s/a[!1].conf"), ["s/a2.conf"]);
        assert_eq!(glob(&f, "s/[^a]1.conf"), ["s/b1.conf"]);
    }

    #[test]
    fn an_unclosed_bracket_is_literal_and_no_match_is_empty() {
        let f = files(&["x/[a.conf", "x/a.conf"]);
        assert_eq!(glob(&f, "x/[a.conf"), ["x/[a.conf"]);
        assert!(glob(&f, "y/*.conf").is_empty());
    }

    #[test]
    fn absolute_paths_match_like_relative_ones() {
        let f = files(&["/etc/nginx/conf.d/a.conf", "/etc/nginx/nginx.conf"]);
        assert_eq!(glob(&f, "/etc/nginx/conf.d/*.conf"), ["/etc/nginx/conf.d/a.conf"]);
    }

    #[test]
    fn reading_a_missing_path_fails_like_open() {
        let f = files(&["a.conf"]);
        assert!(f.read(Path::new("a.conf")).is_ok());
        assert_eq!(f.read(Path::new("b.conf")).err().unwrap(), "open() \"b.conf\" failed (2: No such file or directory)");
    }

    fn object(list: &[(String, String)]) -> String {
        let fields: Vec<String> = list.iter().map(|(p, t)| format!("{}:{}", quote(p), quote(t))).collect();
        format!("{{{}}}", fields.join(","))
    }

    fn chain(n: usize) -> String {
        let text = |i: usize| if i + 1 == n { "events { }\n".to_string() } else { format!("include f{}.conf;\n", i + 1) };
        object(&(0..n).map(|i| (format!("f{i}.conf"), text(i))).collect::<Vec<_>>())
    }

    #[test]
    fn a_file_is_open_until_its_guard_is_dropped() {
        let f = files(&["a.conf"]);
        let mut held: Vec<_> = (0..MAX_OPEN_FILES).map(|_| f.read(Path::new("a.conf")).unwrap()).collect();
        assert_eq!(f.read(Path::new("a.conf")).err().unwrap(), "open() \"a.conf\" failed (24: Too many open files)");
        held.pop();
        assert!(f.read(Path::new("missing.conf")).is_err());
        assert!(f.read(Path::new("a.conf")).is_ok());
        drop(held);
        assert_eq!(f.open.get(), 0);
    }

    #[test]
    fn an_include_loop_is_an_error_and_a_good_config_still_reads_after_it() {
        let own = |list: &[(&str, &str)]| object(&list.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect::<Vec<_>>());
        let loops = [
            (own(&[("nginx.conf", "\ninclude nginx.conf;\n")]), "nginx.conf", "nginx.conf", 2),
            (own(&[("nginx.conf", "\ninclude b.conf;\n"), ("b.conf", "include nginx.conf;\n")]), "nginx.conf", "b.conf", 1),
            (own(&[("nginx.conf", "http {\ninclude conf.d/*.conf;\n}\n"), ("conf.d/a.conf", "\n\ninclude conf.d/*.conf;\n")]), "conf.d/a.conf", "conf.d/a.conf", 3),
            (own(&[("nginx.conf", "include nginx.conf;\ninclude nginx.conf;\n")]), "nginx.conf", "nginx.conf", 1),
        ];
        for (json, opened, file, line) in loops {
            let error = format!(r#"{{"message":"open() \"{opened}\" failed (24: Too many open files)","file":"{file}","line":{line}}}"#);
            assert_eq!(parse_json(&json, "nginx.conf"), format!(r#"{{"error":{error}}}"#));
            assert_eq!(check_json(&json, "nginx.conf"), format!(r#"{{"error":{error},"notes":[]}}"#));
            assert_eq!(checked("events { }\n"), r#"{"error":null,"notes":[]}"#);
        }
    }

    #[test]
    fn a_chain_of_includes_reads_up_to_the_limit() {
        for n in [1, 10, MAX_OPEN_FILES] {
            assert_eq!(check_json(&chain(n), "f0.conf"), r#"{"error":null,"notes":[]}"#);
        }
        assert!(check_json(&chain(MAX_OPEN_FILES + 1), "f0.conf").contains("(24: Too many open files)"));
    }

    #[test]
    fn many_files_side_by_side_are_not_limited() {
        let mut list: Vec<(String, String)> = (0..MAX_OPEN_FILES * 4).map(|i| (format!("conf.d/{i}.conf"), "server { }\n".to_string())).collect();
        list.push(("nginx.conf".into(), "events { }\nhttp {\ninclude conf.d/*.conf;\n}\n".into()));
        assert_eq!(check_json(&object(&list), "nginx.conf"), r#"{"error":null,"notes":[]}"#);
    }

    #[test]
    fn the_files_object_is_read_with_escapes() {
        let m = read_files(r#"{"a.conf":"x \"q\"\né😀","b":""}"#).unwrap();
        assert_eq!(m["a.conf"], "x \"q\"\n\u{e9}\u{1f600}");
        assert_eq!(m["b"], "");
        assert_eq!(read_files("{}").unwrap().len(), 0);
        assert!(read_files(r#"{"a":1}"#).is_none());
        assert!(read_files("[]").is_none());
        assert!(read_files("").is_none());
    }

    #[test]
    fn an_include_over_a_glob_becomes_one_tree() {
        let json = r#"{"nginx.conf":"http {\n  include conf.d/*.conf;\n}\n","conf.d/a.conf":"server { listen 80; }\n"}"#;
        assert_eq!(
            parse_json(json, "nginx.conf"),
            concat!(
                r#"{"directives":[{"name":"http","args":[],"block":["#,
                r#"{"name":"server","args":[],"block":[{"name":"listen","args":["80"],"block":null,"at":{"file":"conf.d/a.conf","line":1}}],"at":{"file":"conf.d/a.conf","line":1}}"#,
                r#"],"at":{"file":"nginx.conf","line":1}}]}"#
            )
        );
    }

    #[test]
    fn errors_carry_the_file_and_line() {
        let json = r#"{"nginx.conf":"events {}\ninclude missing.conf;\n"}"#;
        assert_eq!(
            parse_json(json, "nginx.conf"),
            r#"{"error":{"message":"open() \"missing.conf\" failed (2: No such file or directory)","file":"nginx.conf","line":2}}"#
        );
        assert_eq!(
            parse_json("{}", "nginx.conf"),
            r#"{"error":{"message":"open() \"nginx.conf\" failed (2: No such file or directory)","file":null,"line":null}}"#
        );
    }

    fn checked(text: &str) -> String {
        check_json(&format!("{{\"t.conf\":{}}}", quote(text)), "t.conf")
    }

    #[test]
    fn check_gives_the_first_refusal_twinx_check_gives() {
        assert_eq!(
            checked("events { }\nhttp {\nproxy_timeout 1s;\n}"),
            r#"{"error":{"message":"\"proxy_timeout\" directive is not allowed here","file":"t.conf","line":3},"notes":[]}"#
        );
        assert_eq!(
            checked("events { }\nstream {\nserver {\nlisten 1;\nuserid_p3p x;\n}\n}"),
            r#"{"error":{"message":"\"userid_p3p\" directive is not allowed here","file":"t.conf","line":5},"notes":[]}"#
        );
        assert_eq!(
            checked("events { }\nmail {\nserver {\nlisten 1;\nprotocol;\n}\n}"),
            r#"{"error":{"message":"invalid number of arguments in \"protocol\" directive","file":"t.conf","line":5},"notes":[]}"#
        );
        assert_eq!(
            checked("events { }\nstream {\nserver {\nlisten 1;\nproxy_timeout;\n}\n}"),
            r#"{"error":{"message":"invalid number of arguments in \"proxy_timeout\" directive","file":"t.conf","line":5},"notes":[]}"#
        );
        assert_eq!(
            checked("events { }\nhttp {\nserver {\nlocation / {\nmap $a $b { }\n}\n}\n}"),
            r#"{"error":{"message":"\"map\" directive is not allowed here","file":"t.conf","line":5},"notes":[]}"#
        );
    }

    #[test]
    fn check_notes_what_twinx_does_not_implement_in_order() {
        let text = "http {\nmore_set_headers \"X: y\";\nserver {\nlisten 127.0.0.1:8080;\nmodsecurity on;\nlocation / {\ncontent_by_lua_block { ngx.say(\"}\") }\naccess_by_lua_file x.lua;\n}\nlocation /p { proxy_pass http://late.invalid; }\n}\n}\n";
        assert_eq!(
            checked(text),
            concat!(
                r#"{"error":null,"notes":["#,
                r#"{"message":"unknown directive \"more_set_headers\", perhaps from a third-party module","file":"t.conf","line":2},"#,
                r#"{"message":"unknown directive \"modsecurity\", perhaps from a third-party module","file":"t.conf","line":5},"#,
                r#"{"message":"\"content_by_lua_block\" is Lua (lua-nginx-module), which twinx does not run","file":"t.conf","line":7},"#,
                r#"{"message":"\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run","file":"t.conf","line":8}"#,
                r#"]}"#
            )
        );
        let text = "events { }\nstream {\nssl_ech_file x;\nserver {\nlisten 127.0.0.1:9000;\nproxy_pass 127.0.0.1:9001;\n}\n}\nmail {\nauth_http 127.0.0.1:9002;\nserver {\nlisten 127.0.0.1:2525;\nprotocol smtp;\n}\n}\nhttp { server { listen 127.0.0.1:8080; } }\n";
        assert_eq!(
            checked(text),
            r#"{"error":null,"notes":[{"message":"\"ssl_ech_file\" directive is not supported by twinx: it needs ECH keys","file":"t.conf","line":3}]}"#
        );
    }

    #[test]
    fn check_passes_parse_errors_through() {
        assert_eq!(
            check_json(r#"{"nginx.conf":"events {}\ninclude missing.conf;\n"}"#, "nginx.conf"),
            r#"{"error":{"message":"open() \"missing.conf\" failed (2: No such file or directory)","file":"nginx.conf","line":2},"notes":[]}"#
        );
    }

    #[test]
    fn the_version_is_the_workspace_version_and_nginx() {
        let root = include_str!("../../../Cargo.toml");
        let workspace = root.split("[workspace.package]").nth(1).and_then(|s| s.lines().find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"')));
        assert_eq!(Some(engine_version()), workspace);
        assert!(version_json().ends_with(r#","nginx":"1.30.6"}"#));
    }

    #[test]
    fn contexts_are_nginx_context_names() {
        let json = directives_json();
        assert!(json.contains(r#"{"name":"proxy_pass","module":"ngx_http_proxy_module","contexts":["location","if in location","limit_except"],"#));
        assert!(json.contains(r#"{"name":"proxy_pass","module":"ngx_stream_proxy_module","contexts":["server"],"#));
        assert!(json.contains(r#"{"name":"worker_processes","module":"ngx_core_module","contexts":["main"],"#));
        assert!(json.contains(r#"{"name":"include","module":"ngx_conf_module","contexts":["any"],"#));
        assert!(!json.contains("Http"));
    }
}
