use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Word(String),
    Semi,
    Open,
    Close,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub block: Option<Vec<Directive>>,
    pub at: String,
}

pub fn tokenize(text: &str) -> Result<Vec<(Tok, usize)>, (String, usize)> {
    let b = text.as_bytes();
    // stmt: the index in out of the first token of the current directive.
    let (mut out, mut i, mut line, mut stmt) = (Vec::new(), 0, 1, 0);
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => line += 1,
            b' ' | b'\t' | b'\r' => {}
            b';' => out.push((Tok::Semi, line)),
            b'{' if matches!(out.get(stmt), Some((Tok::Word(w), _)) if w.ends_with("_by_lua_block")) => {
                // As lua-nginx-module does, the body is read as Lua up to its closing brace.
                // The Lua text becomes the last argument, and the block is empty.
                let (start, end) = (line, lua_block(b, i + 1, &mut line)?);
                out.push((Tok::Word(String::from_utf8_lossy(&b[i + 1..end]).into_owned()), start));
                out.push((Tok::Open, start));
                out.push((Tok::Close, line));
                i = end;
            }
            b'{' => out.push((Tok::Open, line)),
            b'}' => out.push((Tok::Close, line)),
            b'#' => i = text[i..].find('\n').map_or(b.len(), |n| i + n) - 1,
            b'"' | b'\'' => {
                let (start, mut raw) = (line, Vec::new());
                i += 1;
                while i < b.len() && b[i] != c {
                    if b[i] == b'\\' && i + 1 < b.len() { raw.push(b[i]); i += 1; }
                    line += (b[i] == b'\n') as usize;
                    raw.push(b[i]);
                    i += 1;
                }
                if i >= b.len() { return Err(("unexpected end of file, expecting \";\" or \"}\"".into(), line)); }
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                // ")" may follow, as a word of its own (the end of a condition of if).
                if !b" \t\r\n;{})".contains(&next) { return Err((format!("unexpected \"{}\"", next as char), line)); }
                out.push((Tok::Word(unescape(&raw)), start));
            }
            _ => {
                let (start, mut raw, mut var) = (i, Vec::new(), false);
                while i < b.len() && !b" \t\r\n;".contains(&b[i]) {
                    let opens = b[i] == b'{' && i > start && b[i - 1] == b'$';
                    if !var && !opens && b"{}".contains(&b[i]) { break; }
                    if b[i] == b'\\' && i + 1 < b.len() { raw.push(b[i]); i += 1; }
                    var = (var && b[i] != b'}') || opens;
                    raw.push(b[i]);
                    i += 1;
                }
                out.push((Tok::Word(unescape(&raw)), line));
                continue;
            }
        }
        if matches!(out.last(), Some((Tok::Semi | Tok::Open | Tok::Close, _))) { stmt = out.len(); }
        i += 1;
    }
    Ok(out)
}

/// Reads the Lua text that starts at i, just after the opening brace of a `*_by_lua_block`,
/// and returns the index of the brace that closes it. Braces in Lua strings, long strings
/// ("[[...]]", "[=[...]=]") and comments ("--...", "--[[...]]") do not count.
fn lua_block(b: &[u8], mut i: usize, line: &mut usize) -> Result<usize, (String, usize)> {
    let mut depth = 0;
    while i < b.len() {
        match b[i] {
            b'{' => depth += 1,
            b'}' if depth == 0 => return Ok(i),
            b'}' => depth -= 1,
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += (b[i] == b'\\') as usize;
                    *line += (b.get(i) == Some(&b'\n')) as usize;
                    i += 1;
                }
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                i += 2;
                match long_bracket(b, i) {
                    Some(n) => i = long_end(b, i + n + 2, n, line),
                    None => while i + 1 < b.len() && b[i + 1] != b'\n' { i += 1; },
                }
            }
            b'[' => if let Some(n) = long_bracket(b, i) { i = long_end(b, i + n + 2, n, line) },
            _ => {}
        }
        *line += (b.get(i) == Some(&b'\n')) as usize;
        i += 1;
    }
    Err(("unexpected end of file, expecting \"}\"".into(), *line))
}

/// The level of the opening long bracket ("[[", "[==[") at i, if one is there.
fn long_bracket(b: &[u8], i: usize) -> Option<usize> {
    let n = b.get(i + 1..)?.iter().take_while(|&&c| c == b'=').count();
    (b[i] == b'[' && b.get(i + 1 + n) == Some(&b'[')).then_some(n)
}

/// The index of the last byte of the closing long bracket of level n at or after i.
fn long_end(b: &[u8], mut i: usize, n: usize, line: &mut usize) -> usize {
    while i < b.len() {
        let closes = b[i] == b']' && b.get(i + 1 + n) == Some(&b']') && b[i + 1..i + 1 + n].iter().all(|&c| c == b'=');
        if closes { return i + 1 + n; }
        *line += (b[i] == b'\n') as usize;
        i += 1;
    }
    b.len()
}

fn unescape(raw: &[u8]) -> String {
    let (mut out, mut i) = (Vec::with_capacity(raw.len()), 0);
    while i < raw.len() {
        let escaped = raw[i] == b'\\' && matches!(raw.get(i + 1), Some(b'"' | b'\'' | b'\\' | b't' | b'r' | b'n'));
        i += escaped as usize;
        out.push(if escaped { match raw[i] { b't' => b'\t', b'r' => b'\r', b'n' => b'\n', c => c } } else { raw[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse(text: &str, file: &Path) -> Result<Vec<Directive>, String> {
    parse_in(text, file, file.parent().unwrap_or(Path::new("")))
}

pub fn parse_in(text: &str, file: &Path, dir: &Path) -> Result<Vec<Directive>, String> {
    let at = |line: usize| format!("{}:{}", file.display(), line);
    let toks = tokenize(text).map_err(|(msg, line)| format!("{msg} in {}", at(line)))?;
    let mut stack: Vec<Vec<Directive>> = vec![Vec::new()];
    let mut words: Vec<(String, usize)> = Vec::new();
    for (tok, line) in toks {
        match tok {
            Tok::Word(w) => words.push((w, line)),
            Tok::Semi | Tok::Open => {
                let c = if tok == Tok::Semi { ';' } else { '{' };
                if words.is_empty() { return Err(format!("unexpected \"{c}\" in {}", at(line))); }
                let first = words.remove(0);
                if first.0 == "include" {
                    if tok == Tok::Open { return Err(format!("directive \"include\" is not terminated by \";\" in {}", at(first.1))); }
                    if words.len() != 1 { return Err(format!("invalid number of arguments in \"include\" directive in {}", at(first.1))); }
                    let included = include(&words.pop().unwrap().0, dir, &at(first.1))?;
                    stack.last_mut().unwrap().extend(included);
                    continue;
                }
                let d = Directive {
                    name: first.0,
                    args: words.drain(..).map(|w| w.0).collect(),
                    block: (tok == Tok::Open).then(Vec::new),
                    at: at(first.1),
                };
                stack.last_mut().unwrap().push(d);
                if tok == Tok::Open { stack.push(Vec::new()); }
            }
            Tok::Close => {
                if stack.len() == 1 || !words.is_empty() { return Err(format!("unexpected \"}}\" in {}", at(line))); }
                let inner = stack.pop().unwrap();
                stack.last_mut().unwrap().last_mut().unwrap().block = Some(inner);
            }
        }
    }
    let line = text.lines().count().max(1);
    if !words.is_empty() || stack.len() > 1 { return Err(format!("unexpected end of file, expecting \";\" or \"}}\" in {}", at(line))); }
    Ok(stack.pop().unwrap())
}

thread_local! {
    pub static DUMP: std::cell::RefCell<Option<Vec<(PathBuf, String)>>> = const { std::cell::RefCell::new(None) };
    static NOTES: std::cell::RefCell<Option<Vec<Note>>> = const { std::cell::RefCell::new(None) };
}

/// What reading a configuration for checking and explaining left out, and where.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub at: String,
    pub what: String,
}

impl std::fmt::Display for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: {}", self.at, self.what)
    }
}

/// Runs `f` reading the configuration for checking and explaining, not for serving it:
/// nothing outside is created, resolved or loaded, and what is left out is noted instead.
pub fn analysis<T>(f: impl FnOnce() -> T) -> (T, Vec<Note>) {
    let old = NOTES.replace(Some(Vec::new()));
    let out = f();
    let notes = NOTES.replace(old).unwrap_or_default();
    (out, notes)
}

/// Whether the configuration is being read for checking and explaining.
pub fn analyzing() -> bool {
    NOTES.with_borrow(Option::is_some)
}

/// Notes what was left out at `at`, when the configuration is read for checking and explaining.
pub fn note(at: &str, what: String) {
    NOTES.with_borrow_mut(|n| if let Some(n) = n { n.push(Note { at: at.to_string(), what }) });
}

/// Whether reading the configuration for checking and explaining left out an include it could not read.
pub fn unread_includes() -> bool {
    NOTES.with_borrow(|n| n.iter().flatten().any(|n| n.what.starts_with("include \"") && n.what.contains("\" not read: ")))
}

fn include(name: &str, dir: &Path, at: &str) -> Result<Vec<Directive>, String> {
    let path = dir.join(name);
    let files = if path.to_string_lossy().contains(['*', '?', '[']) {
        match glob(&path) {
            Some(files) => files,
            None if analyzing() => { note(at, format!("include \"{}\" not read: glob() failed", path.display())); Vec::new() }
            None => return Err(format!("glob() \"{}\" failed in {at}", path.display())),
        }
    } else { vec![path] };
    let mut out = Vec::new();
    for file in files {
        // Kept open while its own includes are read, so that a loop of includes ends when descriptors run out.
        let read = File::open(&file).map_err(|e| crate::spool::failed("open()", &file, &e)).and_then(|mut f| {
            let mut text = String::new();
            f.read_to_string(&mut text).map(|_| (f, text)).map_err(|e| crate::spool::failed("read()", &file, &e))
        });
        let (_f, text) = match read {
            Ok(read) => read,
            Err(e) if analyzing() => { note(at, format!("include \"{}\" not read: {e}", file.display())); continue }
            Err(e) => return Err(format!("{e} in {at}")),
        };
        DUMP.with_borrow_mut(|d| if let Some(d) = d { d.push((file.clone(), text.clone())) });
        out.extend(parse_in(&text, &file, dir)?);
    }
    Ok(out)
}

fn glob(pattern: &Path) -> Option<Vec<PathBuf>> {
    let c = CString::new(pattern.as_os_str().as_bytes()).ok()?;
    // SAFETY: glob fills the zeroed glob_t; its paths are copied out before globfree releases them.
    unsafe {
        let mut g: libc::glob_t = std::mem::zeroed();
        let n = libc::glob(c.as_ptr(), 0, None, &mut g);
        let paths = (0..g.gl_pathc).map(|i| PathBuf::from(OsStr::from_bytes(CStr::from_ptr(*g.gl_pathv.add(i)).to_bytes()))).collect();
        libc::globfree(&mut g);
        (n == 0 || n == libc::GLOB_NOMATCH).then_some(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Result<Vec<Directive>, String> {
        parse(text, Path::new("t.conf"))
    }

    #[test]
    fn nested_blocks_and_args() {
        let d = p("http { server { listen 80; } }\n").unwrap();
        assert_eq!(d[0].name, "http");
        let server = &d[0].block.as_ref().unwrap()[0];
        let listen = &server.block.as_ref().unwrap()[0];
        assert_eq!((listen.name.as_str(), listen.args.clone()), ("listen", vec!["80".to_string()]));
        assert_eq!(listen.at, "t.conf:1");
    }

    #[test]
    fn quotes_escapes_comments_and_variables() {
        let d = p("a 'x y' \"q\\\"\" b\\;c ${v} t\\tn\\n{ # c\n}\nf $u;").unwrap();
        assert_eq!(d[0].args, vec!["x y", "q\"", "b\\;c", "${v}", "t\tn\n"]);
        assert_eq!(d[1].at, "t.conf:3");
    }

    #[test]
    fn errors() {
        assert_eq!(p("a;\n}").unwrap_err(), "unexpected \"}\" in t.conf:2");
        assert_eq!(p("a {").unwrap_err(), "unexpected end of file, expecting \";\" or \"}\" in t.conf:1");
        assert_eq!(p(";").unwrap_err(), "unexpected \";\" in t.conf:1");
        assert_eq!(p("a \"b\"c;").unwrap_err(), "unexpected \"c\" in t.conf:1");
        assert_eq!(p("if ($a = \"b\") { }").unwrap()[0].args, ["($a", "=", "b", ")"]);
    }

    fn lua(text: &str) -> Vec<Directive> {
        p(&format!("location / {{ content_by_lua_block {{{text}}} return 204; }}")).unwrap()[0].block.clone().unwrap()
    }

    #[test]
    fn lua_blocks_are_read_as_lua() {
        let text = " local t = { a = { 1 } } ngx.say(t.a[1]) ";
        let d = lua(text);
        assert_eq!((d[0].name.as_str(), d[0].args.clone(), d[0].block.clone()), ("content_by_lua_block", vec![text.to_string()], Some(vec![])));
        assert_eq!((d[1].name.as_str(), d[1].args.clone()), ("return", vec!["204".to_string()]));
        assert_eq!(d.len(), 2);
    }

    #[test]
    fn lua_strings_and_comments_hide_braces() {
        for text in [
            " ngx.say('}') ngx.say(\"{\") ",
            " ngx.say('\\'}') ngx.say(\"\\\"}\\\\\") ",
            " ngx.say([[}\n}]]) ngx.say([==[ ]] ]=] } ]==]) ",
            " -- }\n ngx.say(1) --[[ } \n } ]] --[=[ ]] } ]=]\n",
            " local s = '#' -- }\n",
        ] {
            let d = lua(text);
            assert_eq!(d[0].args, [text], "{text:?}");
            assert_eq!(d[1].name, "return", "{text:?}");
        }
    }

    #[test]
    fn lua_blocks_keep_lines_and_report_their_end() {
        let d = p("init_by_lua_block {\n s = '\n' -- }\n x = [[\n]] }\nworker_processes 1;\n").unwrap();
        assert_eq!((d[0].at.as_str(), d[1].at.as_str()), ("t.conf:1", "t.conf:6"));
        assert_eq!(p("http {\n access_by_lua_block { f({)\n}").unwrap_err(), "unexpected end of file, expecting \"}\" in t.conf:3");
        assert_eq!(p("a_by_lua_block { [[ } }").unwrap_err(), "unexpected end of file, expecting \"}\" in t.conf:1");
        // Only the name of a directive opens Lua, not an argument.
        assert_eq!(p("a x_by_lua_block { b; }").unwrap()[0].block.as_ref().unwrap()[0].name, "b");
    }
}
