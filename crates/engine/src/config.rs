use std::path::{Path, PathBuf};

use crate::check::inner_context;
use crate::directive_checks::{Refusal, nginx_refusal};
use crate::nginx_directives::Context;

pub const TOO_MANY_OPEN: &str = "failed (24: Too many open files)";

pub const TOO_LARGE: &str = "is too large to be read here";

pub const MAX_NESTED: usize = 64;

const FILE_BUFFER: usize = 4096;

pub trait Files {
    fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> where Self: Sized;
    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread>;
    fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>>;
    fn is_dir(&self, _: &Path) -> Result<bool, Unread> { Err(Unread::NotGiven) }
    fn complete(&self) -> bool { true }
    fn whole(&self) -> bool { false }
    fn nginx_prefix(&self) -> Option<&Path> { None }
    fn conf_prefix(&self) -> Option<&Path> { None }
    fn deepest(&self) -> usize { MAX_NESTED }
    fn mtime(&self, _: &Path) -> Option<i64> { None }
    fn arch(&self) -> &str { DEFAULT_ARCH }
}

pub const DEFAULT_ARCH: &str = if cfg!(target_arch = "wasm32") { "x86_64" } else { std::env::consts::ARCH };

#[derive(Debug, Clone, PartialEq)]
pub enum Unread {
    NotGiven,
    Open(i32, String),
    Read(i32, String),
}

pub fn not_given(directive: &str, path: &Path) -> String {
    format!("not checked: file \"{}\" in \"{directive}\" was not given", path.display())
}

pub fn first(mut bytes: Vec<u8>, limit: Option<u64>) -> Vec<u8> {
    if let Some(limit) = limit.and_then(|n| usize::try_from(n).ok()) { bytes.truncate(limit) }
    bytes
}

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
    pub end: String,
}

fn tokenize(b: &[u8], limit: usize, ended: &str, out: &mut Vec<(Tok, usize)>) -> Result<(), (String, usize)> {
    let (mut i, mut line, mut stmt) = (0, 1, 0);
    let mut lua = None;
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => line += 1,
            b' ' | b'\t' | b'\r' => {}
            b';' => out.push((Tok::Semi, line)),
            b'{' if matches!(out.get(stmt), Some((Tok::Word(w), _)) if w.ends_with("_by_lua_block")) => {
                let start = line;
                let (from, ends) = lua.get_or_insert_with(|| (i + 1, lua_ends(&b[i + 1..])));
                match Some(*from + ends[i + 1 - *from]).filter(|&end| end < b.len()) {
                    Some(end) => {
                        let text = &b[i + 1..end];
                        out.push((Tok::Word(String::from_utf8_lossy(utf8(text, start)?).into_owned()), start));
                        out.push((Tok::Open, start));
                        line += text.iter().filter(|&&c| c == b'\n').count();
                        out.push((Tok::Close, line));
                        i = end;
                    }
                    None => out.push((Tok::Open, line)),
                }
            }
            b'{' => out.push((Tok::Open, line)),
            b'}' => out.push((Tok::Close, line)),
            b'#' => {
                let end = b[i..].iter().position(|&c| c == b'\n').map_or(b.len(), |n| i + n);
                too_long(b, i, end, limit, None).map_err(|e| (e, line))?;
                i = end - 1;
            }
            b'"' | b'\'' => {
                let start = line;
                i += 1;
                let from = i;
                while i < b.len() && b[i] != c {
                    if b[i] == b'\\' && i + 1 < b.len() { i += 1; }
                    line += (b[i] == b'\n') as usize;
                    i += 1;
                }
                too_long(b, from, i, limit, Some(c)).map_err(|e| (e, start))?;
                if i >= b.len() { return Err((ended.into(), line)); }
                too_long(b, from, i + 1 + blank(b, i + 1), limit, None).map_err(|e| (e, start))?;
                let next = b.get(i + 1).copied().unwrap_or(b' ');
                if !b" \t\r\n;{})".contains(&next) { return Err((format!("unexpected \"{}\"", next as char), line)); }
                out.push((Tok::Word(unescape(utf8(&b[from..i], start)?)), start));
            }
            _ => {
                let (start, first, mut var) = (i, line, false);
                while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b';') {
                    if b[i] == b'{' && !var { break; }
                    var = matches!(b[i], b'$' | b'{');
                    if b[i] == b'\\' && i + 1 < b.len() { i += 1; }
                    line += (b[i] == b'\n') as usize;
                    i += 1;
                }
                too_long(b, start, i + blank(b, i), limit, None).map_err(|e| (e, first))?;
                out.push((Tok::Word(unescape(utf8(&b[start..i], first)?)), first));
                continue;
            }
        }
        if matches!(out.last(), Some((Tok::Semi | Tok::Open | Tok::Close, _))) { stmt = out.len(); }
        i += 1;
    }
    Ok(())
}

fn blank(b: &[u8], i: usize) -> usize {
    matches!(b.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) as usize
}

fn too_long(b: &[u8], start: usize, end: usize, limit: usize, quote: Option<u8>) -> Result<(), String> {
    if end - start < limit || b.len() - start <= limit { return Ok(()); }
    Err(match quote {
        Some(q) => format!("too long parameter, probably missing terminating \"{}\" character", q as char),
        None => format!("too long parameter \"{}...\" started", String::from_utf8_lossy(&b[start..start + 10])),
    })
}

fn lua_ends(b: &[u8]) -> Vec<usize> {
    let none = b.len();
    let mut ends = vec![none; none + 2];
    let (mut newline, mut double, mut single) = (none, [none; 2], [none; 2]);
    let mut long = std::collections::HashMap::new();
    for i in (0..none).rev() {
        let c = b[i];
        let last = match c {
            b'{' => ends[i + 1],
            b'"' => double[0],
            b'\'' => single[0],
            b'-' if b.get(i + 1) == Some(&b'-') => match long_bracket(b, i + 2, b'[') {
                Some(n) => long.get(&n).copied().unwrap_or(none),
                None => newline,
            },
            b'[' => long_bracket(b, i, b'[').map_or(i, |n| long.get(&n).copied().unwrap_or(none)),
            _ => i,
        };
        ends[i] = if c == b'}' { i } else { ends[last + 1] };
        for (q, closes) in [(b'"', &mut double), (b'\'', &mut single)] {
            let here = if c == q { i } else { closes[(c == b'\\') as usize] };
            *closes = [here, closes[0]];
        }
        if c == b'\n' { newline = i; }
        if let Some(n) = long_bracket(b, i, b']') { long.insert(n, i + n + 1); }
    }
    ends
}

fn long_bracket(b: &[u8], i: usize, bracket: u8) -> Option<usize> {
    if b.get(i) != Some(&bracket) { return None; }
    let n = b[i + 1..].iter().take_while(|&&c| c == b'=').count();
    (b.get(i + 1 + n) == Some(&bracket)).then_some(n)
}

fn utf8(raw: &[u8], line: usize) -> Result<&[u8], (String, usize)> {
    let Err(e) = std::str::from_utf8(raw) else { return Ok(raw) };
    let (before, rest) = raw.split_at(e.valid_up_to());
    Err((format!("invalid UTF-8 byte 0x{:02X} outside a comment", rest[0]), line + before.iter().filter(|&&c| c == b'\n').count()))
}

fn unescape(raw: &[u8]) -> String {
    if !raw.contains(&b'\\') { return crate::vars::text(raw) }
    let (mut out, mut i) = (Vec::with_capacity(raw.len()), 0);
    while i < raw.len() {
        let escaped = raw[i] == b'\\' && matches!(raw.get(i + 1), Some(b'"' | b'\'' | b'\\' | b't' | b'r' | b'n'));
        i += escaped as usize;
        out.push(if escaped { match raw[i] { b't' => b'\t', b'r' => b'\r', b'n' => b'\n', c => c } } else { raw[i] });
        i += 1;
    }
    crate::vars::text(&out)
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Parsed {
    pub directives: Vec<Directive>,
    pub read: Vec<(PathBuf, Vec<u8>)>,
    pub warnings: Vec<String>,
}

pub fn parse(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, files: &impl Files) -> Result<Vec<Directive>, String> {
    parse_in(text, file, file.parent().unwrap_or(Path::new("")), files)
}

pub fn parse_in(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, dir: &Path, files: &impl Files) -> Result<Vec<Directive>, String> {
    read_in(text, file, dir, files).map(|p| p.directives)
}

pub fn read(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, files: &impl Files) -> Result<Parsed, String> {
    read_in(text, file, file.parent().unwrap_or(Path::new("")), files)
}

pub fn read_in(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, dir: &Path, files: &impl Files) -> Result<Parsed, String> {
    read_noting(text, file, dir, files, &mut Notes::default())
}

pub fn read_noting(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, dir: &Path, files: &impl Files, notes: &mut Notes) -> Result<Parsed, String> {
    let (parsed, error) = read_lines(text.as_ref(), file, dir, files, LineOf::FirstWord, notes);
    error.map_or(Ok(parsed), Err)
}

pub fn read_as_nginx(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, dir: &Path, files: &impl Files) -> Result<Parsed, String> {
    let (parsed, error) = read_up_to_error(text, file, dir, files);
    error.map_or(Ok(parsed), Err)
}

pub fn read_up_to_error(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, dir: &Path, files: &impl Files) -> (Parsed, Option<String>) {
    read_lines(text.as_ref(), file, dir, files, LineOf::LastToken, &mut Notes::default())
}

pub fn read_up_to_error_by_first_word(text: &(impl AsRef<[u8]> + ?Sized), file: &Path, dir: &Path, files: &impl Files) -> (Parsed, Option<String>) {
    read_lines(text.as_ref(), file, dir, files, LineOf::FirstWordUpToError, &mut Notes::default())
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum LineOf {
    FirstWord,
    FirstWordUpToError,
    LastToken,
}

fn named_at_its_end(name: &str) -> bool {
    matches!(name, "uwsgi_pass" | "scgi_pass" | "memcached_pass" | "pass" | "resolver")
}

fn read_lines(text: &[u8], file: &Path, dir: &Path, files: &impl Files, line_of: LineOf, notes: &mut Notes) -> (Parsed, Option<String>) {
    let mut parsed = Parsed::default();
    let error = walk(text, FILE_BUFFER, 0, false, file, dir, files, line_of, &mut parsed.directives, &mut parsed.read, notes).err();
    parsed.warnings = std::mem::take(&mut notes.warnings);
    notes.read = parsed.read.iter().map(|(file, _)| file.display().to_string()).collect();
    (parsed, error)
}

pub const COMMAND_LINE: &str = "command line";
const END_OF_PARAMETER: &str = "unexpected end of parameter, expecting \";\"";
const END_OF_FILE: &str = "unexpected end of file, expecting \";\" or \"}\"";

pub fn read_parameter(text: &str, dir: &Path, files: &impl Files) -> (Parsed, Option<String>) {
    let mut parsed = Parsed::default();
    let error = walk(text.as_bytes(), usize::MAX, 0, false, Path::new(COMMAND_LINE), dir, files, LineOf::LastToken, &mut parsed.directives, &mut parsed.read, &mut Notes::default()).err();
    (parsed, error)
}

#[allow(clippy::too_many_arguments)]
fn walk(text: &[u8], limit: usize, depth: usize, geo: bool, file: &Path, dir: &Path, files: &impl Files, line_of: LineOf, out: &mut Vec<Directive>, read: &mut Vec<(PathBuf, Vec<u8>)>, notes: &mut Notes) -> Result<(), String> {
    let mut stack: Vec<Vec<Directive>> = vec![Vec::new()];
    let result = fill(text, limit, depth, geo, file, dir, files, line_of, &mut stack, read, notes);
    while let Some(inner) = stack.pop() {
        match stack.last_mut() {
            Some(outer) => {
                let unclosed = outer.last_mut().unwrap();
                unclosed.block = Some(inner);
                unclosed.end.clear();
            }
            None => out.extend(inner),
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn fill(text: &[u8], limit: usize, depth: usize, geo: bool, file: &Path, dir: &Path, files: &impl Files, line_of: LineOf, stack: &mut Vec<Vec<Directive>>, read: &mut Vec<(PathBuf, Vec<u8>)>, notes: &mut Notes) -> Result<(), String> {
    let parameter = file == Path::new(COMMAND_LINE);
    let ended = if parameter { END_OF_PARAMETER } else { END_OF_FILE };
    let at = |line: usize| if parameter { COMMAND_LINE.to_string() } else { format!("{}:{}", file.display(), line) };
    let mut toks = Vec::new();
    let split = tokenize(text, limit, ended, &mut toks).map_err(|(msg, line)| format!("{msg} in {}", at(line)));
    if line_of == LineOf::FirstWord { split.clone()?; }
    let mut words: Vec<(String, usize)> = Vec::new();
    let mut toks = toks.into_iter();
    while let Some((tok, line)) = toks.next() {
        match tok {
            Tok::Word(w) => words.push((w, line)),
            Tok::Semi | Tok::Open => {
                let c = if tok == Tok::Semi { ';' } else { '{' };
                if words.is_empty() { return Err(format!("unexpected \"{c}\" in {}", at(line))); }
                if parameter && tok == Tok::Open { return Err(format!("block directives are not supported in -g option in {COMMAND_LINE}")); }
                let first = words.remove(0);
                let open_lua = line_of == LineOf::FirstWordUpToError && tok == Tok::Open && words.is_empty() && first.0.ends_with("_by_lua_block");
                let ends_file = toks.as_slice().is_empty() && split.is_ok() && stack.len() == 1;
                let as_nginx = line_of == LineOf::LastToken || open_lua || named_at_its_end(&first.0) || ends_file && nginx_refusal(&first.0, None, words.len(), None) == Some(Refusal::Arguments);
                let here = at(if as_nginx { line } else { first.1 });
                let parent = stack.len().checked_sub(2).and_then(|n| stack[n].last()).map(|d| d.name.as_str());
                let in_geo = parent.map_or(geo, |name| name == "geo");
                if first.0 == "include" && !matches!(parent, Some("split_clients" | "charset_map")) {
                    if tok == Tok::Open { return Err(format!("directive \"include\" is not terminated by \";\" in {here}")); }
                    if words.len() != 1 { return Err(format!("invalid number of arguments in \"include\" directive in {here}")); }
                    include(&words.pop().unwrap().0, depth + stack.len() - 1, in_geo, dir, &here, files, line_of, stack.last_mut().unwrap(), read, notes)?;
                    continue;
                }
                if tok == Tok::Open && depth + stack.len() > files.deepest() { return Err(format!("blocks are nested too deeply to be read here in {here}")); }
                let d = Directive {
                    name: first.0,
                    args: words.drain(..).map(|w| w.0).collect(),
                    block: (tok == Tok::Open).then(Vec::new),
                    end: here.clone(),
                    at: here,
                };
                if tok == Tok::Open { notes.enter(&d.name); notes.geo.enter(&d.name); }
                let d = if in_geo && tok == Tok::Semi { notes.geo.entry(d) } else { d };
                stack.last_mut().unwrap().push(d);
                if tok == Tok::Open { stack.push(Vec::new()); }
            }
            Tok::Close => {
                if stack.len() == 1 || !words.is_empty() { return Err(format!("unexpected \"}}\" in {}", at(line))); }
                notes.leave();
                let inner = stack.pop().unwrap();
                let d = stack.last_mut().unwrap().last_mut().unwrap();
                d.block = Some(inner);
                d.end = at(line);
            }
        }
    }
    split?;
    let end = at(1 + text.iter().filter(|&&c| c == b'\n').count());
    if !words.is_empty() { return Err(format!("{ended} in {end}")); }
    if stack.len() > 1 { return Err(format!("unexpected end of file, expecting \"}}\" in {end}")); }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub enum NoteKind {
    Plain,
    Unread { inside: Option<Context>, nth: usize },
    Partial { inside: Context },
    Refused { error: String },
    Unknown { name: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub at: String,
    pub what: String,
    pub kind: NoteKind,
}

impl Note {
    pub fn new(at: impl Into<String>, what: impl Into<String>) -> Note {
        Note { at: at.into(), what: what.into(), kind: NoteKind::Plain }
    }
}

impl std::fmt::Display for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: {}", self.at, self.what)
    }
}

#[derive(Debug, Default)]
pub struct Notes {
    list: Option<Vec<Note>>,
    blocks: Vec<Open>,
    top: Counts,
    warnings: Vec<String>,
    pub(crate) read: Vec<String>,
    geo: GeoBlock,
}

#[derive(Debug, Default)]
struct Counts {
    servers: usize,
    upstreams: usize,
}

impl Counts {
    fn next(&mut self, block: &str) -> usize {
        let count = match block {
            "server" => &mut self.servers,
            "upstream" => &mut self.upstreams,
            _ => return 0,
        };
        *count += 1;
        *count - 1
    }
}

#[derive(Debug)]
struct Open {
    context: Option<Context>,
    nth: usize,
    counts: Counts,
}

#[derive(Debug, Default)]
struct GeoBlock {
    stream: bool,
    ranges: bool,
    entries: bool,
    binary: bool,
    refused: bool,
    included: PathBuf,
}

impl GeoBlock {
    fn enter(&mut self, block: &str) {
        match block {
            "http" | "stream" => self.stream = block == "stream",
            "geo" => *self = GeoBlock { stream: self.stream, refused: self.refused, ..GeoBlock::default() },
            _ => {}
        }
    }

    fn refuse(&mut self, message: String, at: &str) -> Directive {
        self.refused = true;
        Directive { name: "include".into(), args: vec![message], block: None, at: at.into(), end: at.into() }
    }

    fn entry(&mut self, d: Directive) -> Directive {
        self.ranges |= d.name == "ranges" && d.args.is_empty();
        if !self.ranges || d.args.len() != 1 || d.name == "default" || d.name == "proxy" && !self.stream { return d }
        self.entries = true;
        if !self.binary || self.refused { return d }
        self.refuse(mixed_geo_base(&self.included), &d.at)
    }
}

fn mixed_geo_base(name: &Path) -> String {
    format!("binary geo range base \"{}\" cannot be mixed with usual entries", name.display())
}

const USING_GEO_BASE: &str = "using binary geo range base \"";

pub fn level(warning: &str) -> &'static str {
    if warning.starts_with(USING_GEO_BASE) { "notice" } else { "warn" }
}

impl Notes {
    pub fn taking() -> Notes {
        Notes { list: Some(Vec::new()), ..Notes::default() }
    }

    pub fn analyzing(&self) -> bool {
        self.list.is_some()
    }

    pub fn refused(&self) -> bool {
        self.list.iter().flatten().any(|n| matches!(n.kind, NoteKind::Refused { .. }))
    }

    pub fn note(&mut self, at: &str, what: String) {
        self.push(Note::new(at, what))
    }

    pub fn push(&mut self, note: Note) {
        if let Some(n) = &mut self.list { n.push(note) }
    }

    fn unread(&mut self, at: &str, what: String) {
        let (inside, nth) = (self.inside(), self.blocks.last().map_or(0, |b| b.nth));
        self.push(Note { kind: NoteKind::Unread { inside, nth }, ..Note::new(at, what) })
    }

    fn inside(&self) -> Option<Context> {
        self.blocks.last().map_or(Some(Context::Main), |b| b.context)
    }

    fn enter(&mut self, block: &str) {
        if !self.analyzing() { return }
        let context = match self.inside() {
            Some(Context::Main) => inner_context(Context::Main, block).or_else(|| inner_context(Context::Http, block)),
            around => around.and_then(|c| inner_context(c, block)),
        };
        let nth = self.blocks.last_mut().map_or(&mut self.top, |b| &mut b.counts).next(block);
        self.blocks.push(Open { context, nth, counts: Counts::default() })
    }

    fn leave(&mut self) {
        self.blocks.pop();
    }

    pub fn into_vec(self) -> Vec<Note> {
        self.list.unwrap_or_default()
    }
}

#[allow(clippy::too_many_arguments)]
fn include(name: &str, depth: usize, geo: bool, dir: &Path, at: &str, source: &impl Files, line_of: LineOf, out: &mut Vec<Directive>, read: &mut Vec<(PathBuf, Vec<u8>)>, notes: &mut Notes) -> Result<(), String> {
    let path = dir.join(crate::try_files::os_path(name));
    let pattern = path.to_string_lossy().contains(['*', '?', '[']) && !(geo && crate::nginx_version::before("1.29"));
    let one_geo_file = geo && !pattern;
    if one_geo_file {
        if notes.geo.ranges && !notes.geo.refused && include_binary_geo_base(&path, at, source, out, notes) { return Ok(()) }
        notes.geo.included = path.clone();
    }
    let files = if pattern {
        match source.glob(&path) {
            Some(files) if files.is_empty() && notes.analyzing() && !source.complete() => { notes.unread(at, format!("include \"{}\" not read: no matching file was given", path.display())); files }
            Some(files) => files,
            None if notes.analyzing() => { notes.unread(at, format!("include \"{}\" not read: glob() failed", path.display())); Vec::new() }
            None => return Err(format!("glob() \"{}\" failed in {at}", path.display())),
        }
    } else { vec![path] };
    for file in files {
        let (text, _open) = match source.read(&file) {
            Ok(read) => read,
            Err(e) if e.starts_with("pread() ") => return Err(e),
            Err(e) if (source.whole() || !notes.analyzing() || e.ends_with("failed (21: Is a directory)")) && source.is_dir(&file) == Ok(true) => return Err(format!("pread() \"{}\" failed (21: Is a directory)", file.display())),
            Err(e) if source.whole() && !e.ends_with(TOO_MANY_OPEN) && !e.ends_with(TOO_LARGE) => return Err(format!("open() \"{}\" failed (2: No such file or directory) in {at}", file.display())),
            Err(e) if notes.analyzing() && !e.ends_with(TOO_MANY_OPEN) && !e.ends_with(TOO_LARGE) => { notes.unread(at, format!("include \"{}\" not read: {e}", file.display())); continue }
            Err(e) => return Err(format!("{e} in {at}")),
        };
        read.push((file.clone(), text.clone()));
        walk(&text, FILE_BUFFER, depth, geo, &file, dir, source, line_of, out, read, notes)?;
    }
    if one_geo_file { notes.geo.entries = false }
    Ok(())
}

fn pointer_size(arch: &str) -> usize {
    match arch {
        "x86" | "i386" | "i586" | "i686" | "arm" | "armv7" | "mips" | "mipsel" | "powerpc" | "riscv32" | "sparc" | "wasm32" => 4,
        _ => 8,
    }
}

fn include_binary_geo_base(text: &Path, at: &str, source: &impl Files, out: &mut Vec<Directive>, notes: &mut Notes) -> bool {
    let mut bin = text.as_os_str().to_owned();
    bin.push(".bin");
    let bin = PathBuf::from(bin);
    if source.bytes(&bin, Some(0)).is_err() { return false }
    let geo = &mut notes.geo;
    if geo.entries {
        out.push(geo.refuse(mixed_geo_base(&bin), at));
        return true
    }
    if geo.binary {
        let message = format!("second binary geo range base \"{}\" cannot be mixed with \"{}\"", bin.display(), geo.included.display());
        out.push(geo.refuse(message, at));
        return true
    }
    match binary_geo_base(text, &bin, source) {
        None => false,
        Some(Err(what)) => {
            notes.warnings.push(format!("{what} binary geo range base \"{}\" in {at}", bin.display()));
            false
        }
        Some(Ok(base)) => {
            notes.warnings.push(format!("{USING_GEO_BASE}{}\" in {at}", bin.display()));
            geo_base_entries(&base, pointer_size(source.arch()), at, out);
            (geo.binary, geo.included) = (true, bin);
            true
        }
    }
}

fn binary_geo_base(text: &Path, bin: &Path, source: &impl Files) -> Option<Result<Vec<u8>, &'static str>> {
    if source.mtime(bin)? < source.mtime(text)? { return Some(Err("stale")) }
    let base = source.bytes(bin, None).ok()?;
    let ptr = pointer_size(source.arch());
    Some(if base.len() < 16 || base[..8] != [b'G', b'E', b'O', b'R', b'N', b'G', 0, ptr as u8] || base[8..12] != 0x1234_5678u32.to_ne_bytes() {
        Err("incompatible")
    } else if crate::nginx_version::since("1.30") && base.len() < 16 + 2 * ptr + 0x10000 * ptr {
        Err("truncated")
    } else if (crate::nginx_version::before("1.30") && !geo_base_walks(&base, ptr)) || crate::stream_upstream::crc32(0, &base[16..]).to_ne_bytes() != base[12..16] {
        Err("CRC32 mismatch in")
    } else {
        Ok(base)
    })
}

fn geo_base_entries(base: &[u8], ptr: usize, at: &str, out: &mut Vec<Directive>) {
    let bytes = |from: usize, len: usize| base.get(from..from.checked_add(len)?);
    let short = |from: usize| Some(u16::from_ne_bytes(bytes(from, 2)?.try_into().ok()?));
    let int = |from: usize| Some(u32::from_ne_bytes(bytes(from, 4)?.try_into().ok()?) as usize);
    let word = |from: usize| if ptr == 4 { int(from) } else { usize::try_from(u64::from_ne_bytes(bytes(from, 8)?.try_into().ok()?)).ok() };
    let value = |from: usize| Some(crate::vars::text(bytes(word(from.checked_add(ptr)?)?, int(from)? & 0x0fff_ffff)?));
    let mut table = 16;
    while let Some(data) = word(table + ptr).filter(|&data| data != 0) {
        let Some(len) = int(table).filter(|_| data < base.len()) else { return };
        table += (2 * ptr + (len & 0x0fff_ffff)).div_ceil(ptr) * ptr;
    }
    table += 2 * ptr;
    for high in 0..0x10000 {
        let Some(mut range) = word(table + high * ptr).filter(|&range| range != 0) else { continue };
        let mut next = 0;
        while let Some(of) = word(range).filter(|&of| of != 0) {
            let (Some(value), Some(start), Some(end)) = (value(of), short(range + ptr), short(range + ptr + 2)) else { break };
            if u32::from(start) < next || start > end { break }
            let ip = |low: u16| core::net::Ipv4Addr::from((high as u32) << 16 | u32::from(low));
            out.push(Directive { name: format!("{}-{}", ip(start), ip(end)), args: vec![value], block: None, at: at.into(), end: at.into() });
            next = u32::from(end) + 1;
            range += 2 * ptr;
        }
    }
}

fn geo_base_walks(base: &[u8], ptr: usize) -> bool {
    let zero = |at: usize| base.get(at..at + ptr).map(|b| b.iter().all(|&c| c == 0));
    let mut at = 16;
    loop {
        let Some(end) = zero(at + ptr) else { return false };
        if end { break }
        let len = u32::from_ne_bytes(base[at..at + 4].try_into().unwrap()) as usize & 0x0fff_ffff;
        at += (2 * ptr + len).div_ceil(ptr) * ptr;
    }
    at += 2 * ptr + 0x10000 * ptr;
    while at < base.len() {
        loop {
            let Some(end) = zero(at) else { return false };
            if end { break }
            if at + 2 * ptr > base.len() { return false }
            at += 2 * ptr;
        }
        at += ptr;
    }
    at == base.len()
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn the_pointer_size_follows_the_arch_and_is_the_build_size_by_default() {
        assert_eq!(["x86_64", "aarch64", "i386", "arm"].map(pointer_size), [8, 8, 4, 4]);
        assert_eq!(pointer_size(DEFAULT_ARCH), if cfg!(target_arch = "wasm32") { 8 } else { size_of::<usize>() });
    }

    #[test]
    fn the_default_arch_is_x86_64_on_wasm_and_the_build_arch_elsewhere() {
        assert_eq!(DEFAULT_ARCH, if cfg!(target_arch = "wasm32") { "x86_64" } else { std::env::consts::ARCH });
    }

    use super::*;

    pub(crate) struct Mem(pub(crate) Vec<(&'static str, &'static str)>);

    impl Files for Mem {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
            let text = self.0.iter().find(|(p, _)| Path::new(p) == path).map(|(_, t)| t.as_bytes().to_vec());
            text.map(|t| (t, ())).ok_or_else(|| format!("open() \"{}\" failed (2: No such file or directory)", path.display()))
        }

        fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> {
            self.read(path).map(|(text, _)| first(text, limit)).map_err(|_| Unread::Open(2, "No such file or directory".into()))
        }

        fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> {
            let (head, tail) = pattern.to_str()?.split_once('*')?;
            let mut out: Vec<PathBuf> = self.0.iter().map(|(p, _)| *p).filter(|p| p.len() >= head.len() + tail.len() && p.starts_with(head) && p.ends_with(tail)).map(PathBuf::from).collect();
            out.sort();
            Some(out)
        }
    }

    pub(crate) struct Timed(pub(crate) Vec<(&'static str, Vec<u8>, i64)>);

    impl Files for Timed {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
            let found = self.0.iter().find(|f| Path::new(f.0) == path);
            found.map(|f| (f.1.clone(), ())).ok_or_else(|| format!("open() \"{}\" failed (2: No such file or directory)", path.display()))
        }

        fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> {
            self.read(path).map(|(text, _)| first(text, limit)).map_err(|_| Unread::Open(2, "No such file or directory".into()))
        }

        fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> { None }

        fn mtime(&self, path: &Path) -> Option<i64> {
            self.0.iter().find(|f| Path::new(f.0) == path).map(|f| f.2)
        }
    }

    fn geo_header() -> Vec<u8> {
        let mut h = b"GEORNG\0".to_vec();
        h.push(size_of::<usize>() as u8);
        h.extend(0x1234_5678u32.to_ne_bytes());
        h.extend([0; 4]);
        h
    }

    fn binary_warnings(module: &str, geo: &str, bin: Option<(Vec<u8>, i64)>) -> Result<Parsed, String> {
        let mut files = vec![("/c/r.conf", b"10.0.0.0-10.0.0.255 a;\n".to_vec(), 100)];
        files.extend(bin.map(|(b, t)| ("/c/r.conf.bin", b, t)));
        read(&format!("{module} {{\n geo $g {{\n{geo}\n }}\n}}\n"), Path::new("/c/main.conf"), &Timed(files))
    }

    #[test]
    fn a_binary_geo_range_base_that_is_stale_or_incompatible_warns_and_the_text_file_is_read() {
        use crate::nginx_version::{VERSIONS, with};
        let mut short = geo_header();
        short.truncate(15);
        let mut version = geo_header();
        version[6] = 1;
        let mut order = geo_header();
        order[8..12].reverse();
        let cases: Vec<(Option<(Vec<u8>, i64)>, &str, Option<&str>)> = vec![
            (Some((geo_header(), 99)), "ranges;\ninclude r.conf;", Some("stale")),
            (Some((b"GEORNG".to_vec(), 99)), "ranges;\ninclude r.conf;", Some("stale")),
            (Some((short, 100)), "ranges;\ninclude r.conf;", Some("incompatible")),
            (Some((version, 101)), "ranges;\ninclude r.conf;", Some("incompatible")),
            (Some((order, 101)), "ranges;\ninclude r.conf;", Some("incompatible")),
            (Some((b"10.0.0.0-10.0.0.255 b;\n".to_vec(), 100)), "ranges;\ninclude r.conf;", Some("incompatible")),
            (Some((geo_base(&[], 0), 100)), "ranges;\ninclude r.conf;", Some("using")),
            (Some((geo_header(), 99)), "include r.conf;", None),
            (Some((Vec::new(), 100)), "default d;\ninclude r.conf;", None),
            (None, "ranges;\ninclude r.conf;", None),
        ];
        for v in VERSIONS {
            for module in ["http", "stream"] {
                for (bin, geo, warned) in &cases {
                    let parsed = with(Some(v), || binary_warnings(module, geo, bin.clone())).unwrap();
                    let expected: Vec<String> = warned.iter().map(|w| format!("{w} binary geo range base \"/c/r.conf.bin\" in /c/main.conf:4")).collect();
                    assert_eq!(parsed.warnings, expected, "{} {module} {geo} {warned:?}", v.minor);
                    let block = parsed.directives[0].block.as_ref().unwrap()[0].block.as_ref().unwrap();
                    assert_eq!(block.last().unwrap().name, if *warned == Some("using") { "0.10.0.0-0.10.0.0" } else { "10.0.0.0-10.0.0.255" }, "{} {module} {geo}", v.minor);
                }
            }
        }
    }

    pub(crate) fn geo_base(tail: &[u8], crc_off: u32) -> Vec<u8> {
        let ptr = size_of::<usize>();
        let mut body = 1u32.to_ne_bytes().to_vec();
        body.resize(ptr, 0);
        body.extend((16 + 2 * ptr).to_ne_bytes());
        body.extend(b"a");
        body.resize(3 * ptr, 0);
        body.resize(5 * ptr, 0);
        let ranges = body.len();
        body.resize(ranges + 0x10000 * ptr, 0);
        let first = 16 + body.len();
        body[ranges + 10 * ptr..ranges + 11 * ptr].copy_from_slice(&first.to_ne_bytes());
        body.extend(16usize.to_ne_bytes());
        body.extend([0; 4]);
        body.resize(body.len().div_ceil(ptr) * ptr, 0);
        body.resize(body.len() + ptr, 0);
        body.extend(tail);
        let mut base = geo_header();
        base[12..16].copy_from_slice(&(crate::stream_upstream::crc32(0, &body) ^ crc_off).to_ne_bytes());
        base.extend(body);
        base
    }

    #[test]
    fn a_truncated_or_corrupt_binary_geo_range_base_warns_as_the_chosen_nginx_does_and_the_text_file_is_read() {
        use crate::nginx_version::{VERSIONS, before, with};
        let mut header_only = geo_header();
        header_only[12..16].copy_from_slice(&crate::stream_upstream::crc32(0, &[]).to_ne_bytes());
        let mut short = geo_base(&[], 0);
        short.truncate(short.len() - 1);
        let mut body = short[16..].to_vec();
        body.truncate(2 * size_of::<usize>() + 0x10000 * size_of::<usize>() - 1);
        let mut cut = geo_header();
        cut[12..16].copy_from_slice(&crate::stream_upstream::crc32(0, &body).to_ne_bytes());
        cut.extend(body);
        type Case = (Vec<u8>, fn() -> Option<&'static str>);
        let cases: Vec<Case> = vec![
            (geo_base(&[], 0), || Some("using")),
            (geo_base(&[], 1), || Some("CRC32 mismatch in")),
            (short, || Some("CRC32 mismatch in")),
            (header_only, || Some(if before("1.30") { "CRC32 mismatch in" } else { "truncated" })),
            (cut, || Some(if before("1.30") { "CRC32 mismatch in" } else { "truncated" })),
            (geo_base(&[1, 2, 3], 0), || if before("1.30") { Some("CRC32 mismatch in") } else { Some("using") }),
        ];
        for v in VERSIONS {
            for module in ["http", "stream"] {
                for (i, (bin, warned)) in cases.iter().enumerate() {
                    let (parsed, warned) = with(Some(v), || (binary_warnings(module, "ranges;\ninclude r.conf;", Some((bin.clone(), 100))).unwrap(), warned()));
                    let expected: Vec<String> = warned.iter().map(|w| format!("{w} binary geo range base \"/c/r.conf.bin\" in /c/main.conf:4")).collect();
                    assert_eq!(parsed.warnings, expected, "{} {module} case {i}", v.minor);
                    let block = parsed.directives[0].block.as_ref().unwrap()[0].block.as_ref().unwrap();
                    assert_eq!(block.last().unwrap().name, if warned == Some("using") { "0.10.0.0-0.10.0.0" } else { "10.0.0.0-10.0.0.255" }, "{} {module} case {i}", v.minor);
                }
            }
        }
    }

    #[test]
    fn a_binary_geo_range_base_mixed_with_entries_or_a_second_base_is_refused_as_nginx_does() {
        use crate::nginx_version::{VERSIONS, with};
        let text = |s: &str| s.as_bytes().to_vec();
        let mixed = |name: &str, at: &str| Some(format!("binary geo range base \"/c/{name}\" cannot be mixed with usual entries in /c/{at}"));
        let using = |line: usize| vec![format!("using binary geo range base \"/c/r.conf.bin\" in /c/main.conf:{line}")];
        let cases = [
            ("ranges;\n10.1.0.0-10.1.0.1 b;\ninclude r.conf;", mixed("r.conf.bin", "main.conf:5"), vec![]),
            ("ranges;\ndelete 10.1.0.0-10.1.0.1;\ninclude bad.conf;", mixed("bad.conf.bin", "main.conf:5"), vec![]),
            ("ranges;\ninclude r.conf;\n10.1.0.0-10.1.0.1 b;", mixed("r.conf.bin", "main.conf:5"), using(4)),
            ("ranges;\ninclude r.conf;\ninclude t.conf;", mixed("t.conf", "t.conf:2"), using(4)),
            ("ranges;\ninclude r.conf;\ninclude r.conf;", Some("second binary geo range base \"/c/r.conf.bin\" cannot be mixed with \"/c/r.conf.bin\" in /c/main.conf:5".into()), using(4)),
            ("ranges;\ninclude r.conf;\ninclude empty.conf;\ninclude bad.conf;", Some("second binary geo range base \"/c/bad.conf.bin\" cannot be mixed with \"/c/empty.conf\" in /c/main.conf:6".into()), using(4)),
            ("ranges;\nbad b;\ninclude r.conf;", Some("invalid range \"bad\" in /c/main.conf:4".into()), vec![]),
            ("ranges;\ninclude t.conf;\ninclude r.conf;", None, using(5)),
            ("ranges;\ndefault d;\ninclude r.conf;\ndefault e;", None, using(5)),
        ];
        for v in VERSIONS {
            for module in ["http", "stream"] {
                for (geo, refused, warned) in &cases {
                    let files = Timed(vec![
                        ("/c/r.conf", text("not read;\n"), 100), ("/c/r.conf.bin", geo_base(&[], 0), 100),
                        ("/c/t.conf", text("\n10.2.0.0-10.2.0.1 t;\n"), 100), ("/c/empty.conf", text("\n"), 100),
                        ("/c/bad.conf", text("\n"), 100), ("/c/bad.conf.bin", text("x"), 100),
                    ]);
                    with(Some(v), || {
                        let parsed = read(&format!("{module} {{\n geo $g {{\n{geo}\n }}\n}}\n"), Path::new("/c/main.conf"), &files).unwrap();
                        let d = &parsed.directives[0].block.as_ref().unwrap()[0];
                        let built = crate::geo::parse(&d.args, d.block.as_ref().unwrap(), &d.at, module == "stream");
                        assert_eq!(built.as_ref().err(), refused.as_ref(), "{} {module} {geo}", v.minor);
                        assert_eq!(&parsed.warnings, warned, "{} {module} {geo}", v.minor);
                        if let Ok((_, g)) = built { assert_eq!(g.lookup(crate::geo::addr("0.10.0.0")), "a", "{} {module} {geo}", v.minor) }
                    })
                }
            }
        }
    }

    #[test]
    fn a_proxy_beside_a_binary_geo_range_base_is_an_entry_in_stream_only() {
        for (module, line) in [("http", None), ("stream", Some("5"))] {
            let parsed = binary_warnings(module, "ranges;\ninclude r.conf;\nproxy 10.0.0.1;", Some((geo_base(&[], 0), 100))).unwrap();
            let d = &parsed.directives[0].block.as_ref().unwrap()[0];
            let refused = crate::geo::parse(&d.args, d.block.as_ref().unwrap(), &d.at, module == "stream").err();
            assert_eq!(refused, line.map(|l| format!("binary geo range base \"/c/r.conf.bin\" cannot be mixed with usual entries in /c/main.conf:{l}")));
        }
    }

    #[test]
    fn using_a_binary_geo_range_base_is_a_notice() {
        assert_eq!([level("using binary geo range base \"/r.bin\" in t:1"), level("stale binary geo range base \"/r.bin\" in t:1")], ["notice", "warn"]);
    }

    #[test]
    fn ranges_in_an_included_file_count_for_a_later_binary_geo_include() {
        let files = Timed(vec![("/c/head.conf", b"ranges;\n".to_vec(), 100), ("/c/r.conf", b"10.0.0.0-10.0.0.255 a;\n".to_vec(), 100), ("/c/r.conf.bin", geo_header(), 50)]);
        let parsed = read("stream {\n geo $g {\n  include head.conf;\n  include r.conf;\n }\n}\n", Path::new("/c/main.conf"), &files).unwrap();
        assert_eq!(parsed.warnings, ["stale binary geo range base \"/c/r.conf.bin\" in /c/main.conf:4"]);
    }

    fn p(text: &str) -> Result<Vec<Directive>, String> {
        parse(text, Path::new("t.conf"), &Mem(Vec::new()))
    }

    #[test]
    fn a_geo_include_glob_is_one_file_name_before_1_29() {
        use crate::nginx_version::{NginxVersion, with};
        let files = Mem(vec![("/c/geo/a.conf", "10.0.0.0/8 1;\n")]);
        let text = "http {\n geo $g {\n  include geo/*.conf;\n }\n include geo/*.conf;\n}\n";
        let at = |minor| with(NginxVersion::find(minor).ok(), || parse(text, Path::new("/c/main.conf"), &files));
        assert_eq!(at("1.28").unwrap_err(), "open() \"/c/geo/*.conf\" failed (2: No such file or directory) in /c/main.conf:3");
        let d = at("1.29").unwrap();
        let http = d[0].block.as_ref().unwrap();
        assert_eq!((http[0].block.as_ref().unwrap()[0].name.as_str(), http[1].name.as_str()), ("10.0.0.0/8", "10.0.0.0/8"));
    }

    #[test]
    fn includes_read_through_the_given_files() {
        let files = Mem(vec![("/c/conf.d/b.conf", "b;\n"), ("/c/conf.d/a.conf", "a 1;\ninclude one.conf;\n"), ("/c/one.conf", "one;\n")]);
        let d = parse("http {\n include conf.d/*.conf;\n}\n", Path::new("/c/main.conf"), &files).unwrap();
        let inner = d[0].block.as_ref().unwrap();
        let got: Vec<(&str, &str)> = inner.iter().map(|d| (d.name.as_str(), d.at.as_str())).collect();
        assert_eq!(got, [("a", "/c/conf.d/a.conf:1"), ("one", "/c/one.conf:1"), ("b", "/c/conf.d/b.conf:1")]);
        let missing = parse("a;\n\ninclude missing.conf;\n", Path::new("/c/main.conf"), &files).unwrap_err();
        assert_eq!(missing, "open() \"/c/missing.conf\" failed (2: No such file or directory) in /c/main.conf:3");
        let mut notes = Notes::taking();
        let read = read_noting("include missing.conf;\n", Path::new("/c/main.conf"), Path::new("/c"), &files, &mut notes).map(|p| p.directives);
        assert_eq!((read.unwrap(), notes.into_vec().iter().map(Note::to_string).collect::<Vec<_>>()), (Vec::new(), vec!["/c/main.conf:1: include \"/c/missing.conf\" not read: open() \"/c/missing.conf\" failed (2: No such file or directory)".to_string()]));
    }

    struct Limited {
        files: Mem,
        limit: usize,
        reads: std::cell::Cell<usize>,
        open: std::rc::Rc<()>,
    }

    impl Limited {
        fn new(limit: usize, files: Vec<(&'static str, &'static str)>) -> Limited {
            Limited { files: Mem(files), limit, reads: Default::default(), open: Default::default() }
        }

        fn noting(&self, text: &str) -> (Result<Vec<Directive>, String>, Vec<String>) {
            let mut notes = Notes::taking();
            let read = read_noting(text, Path::new("/c/main.conf"), Path::new("/c"), self, &mut notes).map(|p| p.directives);
            (read, notes.into_vec().iter().map(Note::to_string).collect())
        }
    }

    impl Files for Limited {
        fn read(&self, path: &Path) -> Result<(Vec<u8>, impl Sized), String> {
            self.reads.set(self.reads.get() + 1);
            if std::rc::Rc::strong_count(&self.open) > self.limit { return Err(format!("open() \"{}\" failed (24: Too many open files)", path.display())) }
            let (text, _) = self.files.read(path)?;
            Ok((text, self.open.clone()))
        }

        fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, Unread> {
            self.files.bytes(path, limit)
        }

        fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> {
            self.files.glob(pattern)
        }
    }

    #[test]
    fn blocks_nested_deeper_than_the_limit_are_refused() {
        let nested = |block: &str, n: usize| format!("{}{}", format!("{block} {{\n").repeat(n), "}\n".repeat(n));
        let read = |text: &str, files: &Mem| parse(text, Path::new("/c/main.conf"), files).map(|d| d.len());
        let deep = |at: &str| Err(format!("blocks are nested too deeply to be read here in {at}"));
        let none = Mem(vec![]);
        let line = MAX_NESTED + 1;
        assert_eq!(read(&nested("location /", MAX_NESTED), &none), Ok(1));
        for n in [line, 100_000] { assert_eq!(read(&nested("location /", n), &none), deep(&format!("/c/main.conf:{line}"))); }
        assert_eq!(read(&"a_by_lua_block {\n".repeat(100_000), &none), deep(&format!("/c/main.conf:{line}")));
        let lua = |n: usize| format!("{}a_by_lua_block {{ {} }}\n{}", "location / {\n".repeat(n), nested("if", 1000), "}\n".repeat(n));
        assert_eq!(read(&lua(MAX_NESTED - 1), &none), Ok(1));
        assert_eq!(read(&lua(MAX_NESTED), &none), deep(&format!("/c/main.conf:{line}")));
        let included = Mem(vec![("/c/b.conf", "a {\nb {\n}\n}\n")]);
        let including = |n: usize| format!("{}include b.conf;\n{}", "a {\n".repeat(n), "}\n".repeat(n));
        assert_eq!(read(&including(MAX_NESTED - 2), &included), Ok(1));
        assert_eq!(read(&including(MAX_NESTED - 1), &included), deep("/c/b.conf:2"));
        let (parsed, error) = read_up_to_error(&nested("a", 100_000), Path::new("/c/main.conf"), Path::new("/c"), &none);
        assert_eq!((parsed.directives.len(), error), (1, deep(&format!("/c/main.conf:{line}")).err()));
    }

    #[test]
    fn two_looping_includes_stop_at_the_first_that_cannot_be_opened() {
        let twice = "include loop.conf;\ninclude loop.conf;\n";
        let reads: Vec<usize> = [5, 10, 15].into_iter().map(|limit| {
            let files = Limited::new(limit, vec![("/c/loop.conf", twice)]);
            let _ = files.noting(twice);
            files.reads.get()
        }).collect();
        assert_eq!(reads, [6, 11, 16]);
    }

    #[test]
    fn an_include_loop_ends_with_the_same_error_with_and_without_notes() {
        let loops = [
            (vec![("/c/main.conf", "a;\ninclude main.conf;\n")], "a;\ninclude main.conf;\n", "/c/main.conf", "/c/main.conf:2"),
            (vec![("/c/a.conf", "\n\ninclude b.conf;\n"), ("/c/b.conf", "include a.conf;\n")], "include a.conf;\n", "/c/a.conf", "/c/b.conf:1"),
            (vec![("/c/conf.d/a.conf", "include conf.d/*.conf;\n"), ("/c/conf.d/b.conf", "b;\n")], "http {\ninclude conf.d/*.conf;\n}\n", "/c/conf.d/a.conf", "/c/conf.d/a.conf:1"),
        ];
        for (list, main, file, at) in loops {
            let files = Limited::new(20, list);
            let error = format!("open() \"{file}\" failed (24: Too many open files) in {at}");
            assert_eq!(parse(main, Path::new("/c/main.conf"), &files), Err(error.clone()));
            assert_eq!(files.reads.replace(0), 21);
            assert_eq!(files.noting(main), (Err(error), Vec::new()));
            assert_eq!(files.reads.get(), 21);
            assert!(files.noting("events { }\n").0.is_ok());
        }
    }

    #[test]
    fn some_directives_are_named_at_the_line_where_they_end_at_every_minor() {
        for v in crate::nginx_version::VERSIONS {
            let line = |text: &str| crate::report::tests::checked_at(v.minor, text).error.unwrap().to_string().rsplit_once(':').unwrap().1.parse::<usize>().unwrap();
            for name in ["uwsgi_pass", "scgi_pass", "memcached_pass"] {
                assert_eq!(line(&format!("events {{ }}\nhttp {{ server {{ location / {{\n{name}\n127.0.0.1x:\n;\n}} }} }}\n")), 5, "{name} {}", v.minor);
            }
            for (text, want) in [
                ("events { }\nstream { server { listen 1;\npass\n127.0.0.1;\n} }\n", 4),
                ("events { }\nresolver\n127.0.0.1;\n", 3),
                ("events { }\nworker_processes 1\nnosuch 1;\n", 3),
            ] {
                assert_eq!(line(text), want, "{text} {}", v.minor);
            }
        }
    }

    #[test]
    fn files_are_closed_once_read_and_a_missing_one_stays_a_note() {
        let files = Limited::new(2, vec![("/c/a.conf", "include b.conf;\n"), ("/c/b.conf", "b;\n")]);
        let (read, notes) = files.noting("include a.conf;\ninclude missing.conf;\ninclude a.conf;\ninclude a.conf;\n");
        assert_eq!(read.unwrap().len(), 3);
        assert_eq!(notes, ["/c/main.conf:2: include \"/c/missing.conf\" not read: open() \"/c/missing.conf\" failed (2: No such file or directory)"]);
    }

    #[test]
    fn only_a_closed_block_has_an_end_before_a_syntax_error() {
        let ends = |text: &str| {
            let (parsed, error) = read_up_to_error(text, Path::new("t"), Path::new("/c"), &Mem(Vec::new()));
            assert!(error.is_some(), "{text}");
            parsed.directives.into_iter().map(|d| d.end).collect::<Vec<_>>()
        };
        assert_eq!(ends("a { b { } }\n}\n"), ["t:1"]);
        assert_eq!(ends("a { b { }\n"), [""]);
        assert_eq!(ends("a { }\nb {\n c { }\n"), ["t:1", ""]);
    }

    #[test]
    fn the_line_is_that_of_the_first_word_or_as_nginx_of_the_last_token() {
        let files = Mem(vec![("/c/a.conf", "\na\n1\n;\n")]);
        let text = "http\n{\n b\n  'x\ny'\n ;\n include\n a.conf\n ;\n}\n";
        let (main, dir) = (Path::new("/c/main.conf"), Path::new("/c"));
        let lines = |p: Parsed| {
            let http = &p.directives[0];
            std::iter::once(http).chain(http.block.as_ref().unwrap()).map(|d| d.at.clone()).collect::<Vec<_>>()
        };
        assert_eq!(lines(read(text, main, &files).unwrap()), ["/c/main.conf:1", "/c/main.conf:3", "/c/a.conf:2"]);
        assert_eq!(lines(read_as_nginx(text, main, dir, &files).unwrap()), ["/c/main.conf:2", "/c/main.conf:6", "/c/a.conf:4"]);
        assert_eq!(read(text, main, &files).unwrap().directives[0].end, "/c/main.conf:10");
        assert_eq!(read_as_nginx(text, main, dir, &files).unwrap().directives[0].end, "/c/main.conf:10");
        for (text, line, message) in [
            ("include\nmissing.conf\n;\n", 1, "open() \"/c/missing.conf\" failed (2: No such file or directory)"),
            ("include\na\nb;\n", 3, "invalid number of arguments in \"include\" directive"),
            ("include\na\nb;\nc;\n", 1, "invalid number of arguments in \"include\" directive"),
            ("include\na.conf\n{ }\n", 1, "directive \"include\" is not terminated by \";\""),
        ] {
            assert_eq!(read(text, main, &files), Err(format!("{message} in /c/main.conf:{line}")));
            assert_eq!(read_as_nginx(text, main, dir, &files), Err(format!("{message} in /c/main.conf:3")));
        }
    }

    #[test]
    fn read_lists_included_files_in_read_order() {
        let files = Mem(vec![("/c/b.conf", "b;\n"), ("/c/a.conf", "a;\ninclude b.conf;\n"), ("/c/z.conf", "z;\n")]);
        let parsed = read("http {\n include a.conf;\n}\ninclude z.conf;\n", Path::new("/c/main.conf"), &files).unwrap();
        let names: Vec<&str> = parsed.directives.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["http", "z"]);
        let got: Vec<(String, &str)> = parsed.read.iter().map(|(p, t)| (p.display().to_string(), std::str::from_utf8(t).unwrap())).collect();
        assert_eq!(got, [("/c/a.conf".to_string(), "a;\ninclude b.conf;\n"), ("/c/b.conf".to_string(), "b;\n"), ("/c/z.conf".to_string(), "z;\n")]);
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
    fn syntax_errors_match_the_table_checked_on_nginx() {
        let table = include_str!("../../../harness/nginx-tests/extra/twinx_conf_syntax.tsv");
        assert!(!table.is_empty());
        for row in table.lines() {
            let ([name, line, message, input] | [name, line, message, input, "ci"]) = row.split('\t').collect::<Vec<_>>()[..]
            else {
                panic!("not four columns and an optional ci: {row}")
            };
            let input = repeats(input).replace("\\n", "\n").replace("\\r", "\r");
            assert_eq!(p(&input), Err(format!("{message} in t.conf:{line}")), "{name}");
        }
    }

    fn repeats(input: &str) -> String {
        let mut parts = input.split('<');
        let mut out = parts.next().unwrap().to_string();
        for part in parts {
            let (repeat, rest) = part.split_once('>').unwrap();
            let (text, times) = repeat.split_once('*').unwrap();
            out += &text.repeat(times.parse().unwrap());
            out += rest;
        }
        out
    }

    #[test]
    fn command_line_errors_name_the_command_line_without_a_line() {
        let files = Mem(vec![]);
        let error = |text: &str| read_parameter(text, Path::new("/c"), &files).1;
        assert_eq!(error("pid x;\n}").as_deref(), Some("unexpected \"}\" in command line"));
        assert_eq!(error(";").as_deref(), Some("unexpected \";\" in command line"));
        for text in ["daemon off", "env \"A", "env 'A;"] {
            assert_eq!(error(text).as_deref(), Some("unexpected end of parameter, expecting \";\" in command line"), "{text}");
        }
        for text in ["events {", "events { }"] {
            assert_eq!(error(text).as_deref(), Some("block directives are not supported in -g option in command line"), "{text}");
        }
        assert_eq!(read_parameter("pid x;", Path::new("/c"), &files).0.directives[0].at, "command line");
    }

    #[test]
    fn long_words_are_refused_in_files_and_not_on_the_command_line() {
        let (fits, long) = ("x".repeat(4095), "x".repeat(4096));
        for text in [format!("a {fits};"), format!("a {fits}{{ }}"), format!("a \"{}\";", &fits[1..])] {
            assert_eq!(args(&text).len(), 1);
        }
        let refused = "too long parameter \"xxxxxxxxxx...\" started in /c/long.conf:2";
        let text: &'static str = format!("\na {long};").leak();
        let files = Mem(vec![("/c/long.conf", text)]);
        assert_eq!(parse("include long.conf;", Path::new("/c/main.conf"), &files).unwrap_err(), refused);
        let (parsed, error) = read_parameter(&format!("a {long} '{long}'; #{long}"), Path::new("/c"), &files);
        assert_eq!((parsed.directives[0].args.clone(), error), (vec![long.clone(), long.clone()], None));
        assert_eq!(read_parameter("include long.conf;", Path::new("/c"), &files).1.as_deref(), Some(refused));
    }

    fn args(text: &str) -> Vec<String> {
        let d = p(text).unwrap();
        assert_eq!((d.len(), d[0].name.as_str()), (1, "a"), "{text:?}");
        d[0].args.clone()
    }

    #[test]
    fn quoted_words_keep_spaces_and_special_characters() {
        assert_eq!(args("a \"x y\" 'x y';"), ["x y", "x y"]);
        assert_eq!(args("a \"it's\" 'say \"x\"';"), ["it's", "say \"x\""]);
        assert_eq!(args("a \"; { } #\" '; { } #';"), ["; { } #", "; { } #"]);
        assert_eq!(args("'a' b;"), ["b"]);
        assert_eq!(args("a b\"c\" d'e;"), ["b\"c\"", "d'e"]);
        assert_eq!(args("a ($a = \"b\") { }"), ["($a", "=", "b", ")"]);
    }

    #[test]
    fn empty_arguments_are_words() {
        assert_eq!(args("a \"\" '';"), ["", ""]);
        assert_eq!(args("a b \"\" c;"), ["b", "", "c"]);
    }

    #[test]
    fn escapes_are_read_in_and_out_of_quotes() {
        for (text, want) in [
            (r"x\ty", "x\ty"),
            (r"x\ry", "x\ry"),
            (r"x\ny", "x\ny"),
            (r"x\'y", "x'y"),
            (r#"x\"y"#, "x\"y"),
            (r"x\\y", r"x\y"),
            (r"x\\ny", r"x\ny"),
            (r"x\.y\d", r"x\.y\d"),
            (r"\'x", "'x"),
        ] {
            for quote in ["", "\"", "'"] {
                assert_eq!(args(&format!("a {quote}{text}{quote};")), [want], "{quote}{text}{quote}");
            }
        }
        assert_eq!(args(r"a x\ y \;z;"), [r"x\ y", r"\;z"]);
    }

    #[test]
    fn a_sharp_starts_a_comment_only_where_a_word_can_start() {
        assert_eq!(args("a b#c \"d # e\" '#f' g # h;\n i;"), ["b#c", "d # e", "#f", "g", "i"]);
        assert_eq!(args("# x {\na b;# y }\n#"), ["b"]);
    }

    #[test]
    fn crlf_ends_words_and_lines() {
        let d = p("a b\r\n  c;\r\n# x\r\nd \"e\"\r\n;\r\n").unwrap();
        let got: Vec<(&str, Vec<String>)> = d.iter().map(|d| (d.name.as_str(), d.args.clone())).collect();
        assert_eq!(got, [("a", vec!["b".to_string(), "c".to_string()]), ("d", vec!["e".to_string()])]);
        assert_eq!(d[1].at, "t.conf:4");
    }

    #[test]
    fn a_newline_in_quotes_stays_in_the_word_and_counts_as_a_line() {
        let d = p("a \"b\nc\" 'd\r\ne';\nf;").unwrap();
        assert_eq!(d[0].args, ["b\nc", "d\r\ne"]);
        assert_eq!((d[1].name.as_str(), d[1].at.as_str()), ("f", "t.conf:4"));
    }

    #[test]
    fn a_closing_brace_ends_a_block_only_where_a_word_can_start() {
        assert_eq!(args("a b}c d} e}};"), ["b}c", "d}", "e}}"]);
        assert_eq!(args("a ${v}} $v} b\\}c;"), ["${v}}", "$v}", "b\\}c"]);
        assert_eq!(args("a x} { }"), ["x}"]);
        assert_eq!(args("a x}{}"), ["x}"]);
        let d = p("a {b c};}\nd;").unwrap();
        assert_eq!(d[0].block.as_ref().unwrap()[0].args, ["c}"]);
        assert_eq!((d[1].name.as_str(), d[1].at.as_str()), ("d", "t.conf:2"));
    }

    #[test]
    fn an_opening_brace_stays_in_an_unquoted_word_only_right_after_a_dollar() {
        for word in ["${v}", "x${v}y", "${v}${w}", "$${v}", "${", "x${", "${{", "x${{v}", r"$\{", r"${v\{w}", r"x\{2}"] {
            assert_eq!(args(&format!("a {word};")), [word]);
            assert_eq!(args(&format!("a {word} {{ }}")), [word]);
        }
        assert_eq!(args(r"a x\\${v};"), [r"x\${v}"]);
        for word in ["$v", "${v}", "${v", "x${v", "${{v", r"\$", r"x\$", r"$\{", r"^/\d"] {
            assert_eq!(args(&format!("a {word}{{ }}")), [word]);
        }
        for word in ["${v{w}", r"\${v}", r"^/\d{2}$", "$", "${{"] {
            assert_eq!(args(&format!("a \"{word}\" '{word}'{{ }}")), [word, word]);
        }
    }

    #[test]
    fn an_escaped_newline_stays_in_an_unquoted_word_and_counts_as_a_line() {
        let d = p("a b\\\nc \\\nd;\ne\\\nf;\ng;").unwrap();
        assert_eq!(d[0].args, ["b\\\nc", "\\\nd"]);
        let got: Vec<(&str, &str)> = d.iter().map(|d| (d.name.as_str(), d.at.as_str())).collect();
        assert_eq!(got, [("a", "t.conf:1"), ("e\\\nf", "t.conf:4"), ("g", "t.conf:6")]);
    }

    #[test]
    fn comments_hold_any_bytes() {
        let text = b"a; # \x83\x5c\n# \xc6\xfc\xcb\xdc\r\nb x#y '# z'; # caf\xe9 { ; \"\n# \x95\x5c";
        let d = parse(text, Path::new("t.conf"), &Mem(Vec::new())).unwrap();
        let got: Vec<(&str, &str)> = d.iter().map(|d| (d.name.as_str(), d.at.as_str())).collect();
        assert_eq!(got, [("a", "t.conf:1"), ("b", "t.conf:3")]);
        assert_eq!(d[1].args, ["x#y", "# z"]);
    }

    #[test]
    fn bytes_that_are_not_utf8_are_refused_outside_comments() {
        for (text, byte, line) in [
            (&b"a;\nb caf\xe9;\n"[..], "E9", 2),
            (&b"a x#\x83\x5c;"[..], "83", 1),
            (&b"a;\nb '\n# \xc6\xfc';"[..], "C6", 3),
            (&b"\xff;"[..], "FF", 1),
            (&b"a_by_lua_block {\n\n# \x95\x5c\n}"[..], "95", 3),
        ] {
            let error = format!("invalid UTF-8 byte 0x{byte} outside a comment in t.conf:{line}");
            assert_eq!(parse(text, Path::new("t.conf"), &Mem(Vec::new())), Err(error));
        }
        assert_eq!(p("a caf\u{e9} '\u{65e5}';").unwrap()[0].args, ["caf\u{e9}", "\u{65e5}"]);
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
    fn lua_comments_end_where_lua_ends_them() {
        for (text, at) in [
            ("a_by_lua_block {\n--\n}\nb;\n", "t.conf:4"),
            ("a_by_lua_block {\n--\n f()\n}\nb;\n", "t.conf:5"),
            ("a_by_lua_block {\n--\n--\n\n}\nb;\n", "t.conf:6"),
            ("a_by_lua_block {\r\n--\r\n}\r\nb;\r\n", "t.conf:4"),
            ("a_by_lua_block {\n-- }\n}\nb;\n", "t.conf:4"),
            ("a_by_lua_block {\n--[[ }\n]]\n--[==[ ]] }\n]=] }\n]==]\n}\nb;\n", "t.conf:8"),
        ] {
            let d = p(text).unwrap();
            assert_eq!((d.len(), d[1].name.as_str(), d[1].at.as_str()), (2, "b", at), "{text:?}");
        }
        assert_eq!(p("a_by_lua_block {\n--\n f()\n}\n;\n").unwrap_err(), "unexpected \";\" in t.conf:5");
        for (text, at) in [("a_by_lua_block {\n--", " in t.conf:2"), ("a_by_lua_block {\n--\n f()", " in t.conf:3")] {
            let e = p(text).unwrap_err();
            assert!(e.ends_with(at), "{text:?}: {e}");
        }
    }

    #[test]
    fn lua_blocks_keep_lines_and_report_their_end() {
        let d = p("init_by_lua_block {\n s = '\n' -- }\n x = [[\n]] }\nworker_processes 1;\n").unwrap();
        assert_eq!((d[0].at.as_str(), d[1].at.as_str()), ("t.conf:1", "t.conf:6"));
        assert_eq!(p("http {\n access_by_lua_block { f({)\n}").unwrap_err(), "unexpected \"}\" in t.conf:3");
        assert_eq!(p("a_by_lua_block { [[ } }").unwrap_err(), "unexpected \"}\" in t.conf:1");
        assert_eq!(p("a x_by_lua_block { b; }").unwrap()[0].block.as_ref().unwrap()[0].name, "b");
    }

    #[test]
    fn unclosed_lua_blocks_are_read_as_nginx_tokens() {
        let (parsed, error) = read_up_to_error("http {\ncontent_by_lua_block {\nf( 'a'..b)\n", Path::new("t.conf"), Path::new(""), &Mem(Vec::new()));
        assert_eq!(error.unwrap(), "unexpected \".\" in t.conf:3");
        let lua = &parsed.directives[0].block.as_ref().unwrap()[0];
        assert_eq!((lua.name.as_str(), lua.args.len(), lua.at.as_str(), lua.block.as_ref().map(Vec::len)), ("content_by_lua_block", 0, "t.conf:2", Some(0)));
        let d = p("a_by_lua_block\n{\n--[[ b;\nc { d; }\n}\ne;\n").unwrap();
        assert_eq!(d.iter().map(|d| (d.name.as_str(), d.at.as_str())).collect::<Vec<_>>(), [("a_by_lua_block", "t.conf:1"), ("e", "t.conf:6")]);
        assert_eq!(d[0].block.as_ref().unwrap().iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), ["--[[", "c"]);
        assert_eq!(p("a_by_lua_block {\nngx.say(1)\n").unwrap_err(), "unexpected end of file, expecting \";\" or \"}\" in t.conf:3");
    }

    #[test]
    fn many_unclosed_lua_blocks_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        for body in ["-- ;", "[[ ;", "x \\\" ;"] {
            let text = format!("a_by_lua_block {{ {body} }}\n").repeat(40_000);
            let d = p(&text).unwrap();
            assert_eq!(d.len(), 40_000, "{body}");
            assert!(d.iter().all(|d| d.args.is_empty() && d.block.as_ref().unwrap().len() == 1), "{body}");
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    #[test]
    fn a_lua_block_after_an_unclosed_one_keeps_its_end() {
        let d = p("a_by_lua_block { -- ; }\nb_by_lua_block { f('}', {}) }\nc_by_lua_block { [=[ ; }\nd_by_lua_block { g() -- ]] }\n}\ne;\n").unwrap();
        let got: Vec<(&str, usize, &str)> = d.iter().map(|d| (d.name.as_str(), d.args.len(), d.at.as_str())).collect();
        assert_eq!(got, [("a_by_lua_block", 0, "t.conf:1"), ("b_by_lua_block", 1, "t.conf:2"), ("c_by_lua_block", 0, "t.conf:3"), ("d_by_lua_block", 1, "t.conf:4"), ("e", 0, "t.conf:6")]);
    }
}
