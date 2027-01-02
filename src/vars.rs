use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Local};

use twinx_engine::pattern::{BytesCaptures, BytesRegex, Captures, Failed, Regex};
pub use twinx_engine::vars::{as_text, bytes, decode_base64, plain, push_text, raw, text, Names, Part, Template, Var};
#[cfg(test)]
pub use twinx_engine::vars::{add_set, add_user, builtin_in, changeable, nginx_has};

#[derive(Debug, Default)]
pub struct Shared {
    pub number: u64,
    pub unread: RefCell<Option<crate::http::Unread>>,
    pub finished: RefCell<Option<(Option<BodyFile>, Vec<u8>)>>,
    pub limit_rate: Rate,
    pub vars: RefCell<Vars>,
    pub geo: RefCell<Vec<(usize, String)>>,
    pub unparsed: OnceCell<String>,
    pub trailers: RefCell<Vec<(String, String)>>,
    pub cache_status: RefCell<Option<&'static str>>,
    pub updater: bool,
    pub updated: Option<usize>,
    pub subrequest: bool,
    pub depth: u8,
    pub background: RefCell<Option<tokio::task::JoinHandle<()>>>,
    pub mirrors: RefCell<Vec<tokio::task::JoinHandle<()>>>,
    pub config: OnceCell<std::sync::Arc<crate::conf::Config>>,
    pub err_status: Cell<u16>,
    pub files: RefCell<Option<Files>>,
    pub id: Lent<OnceCell<String>>,
    pub fd: Option<i32>,
    pub completion: OnceCell<bool>,
    pub gzip: RefCell<Option<(u64, u64)>>,
    pub nodelay: Cell<bool>,
    pub sent: Cell<usize>,
    pub rewritten: Cell<bool>,
    pub prefix_lost: Cell<bool>,
    pub root_tested: Cell<bool>,
    pub unlocated: Cell<bool>,
    pub steps: twinx_engine::backtrack::Steps,
    pub internal: Cell<bool>,
    pub body_read: Cell<bool>,
    pub body_taken: Cell<bool>,
    pub discarded: Cell<bool>,
    pub preread: Cell<u64>,
    pub heard: OnceCell<Rc<crate::http::Heard>>,
    pub timedout: Cell<bool>,
    pub reset_timedout: Cell<bool>,
    pub counted: Lent<Counted>,
    pub accessed: Cell<bool>,
    pub scripted: Cell<Option<(Option<usize>, bool)>>,
    pub server_scripted: Cell<bool>,
    pub moves: Cell<u8>,
    pub limited: RefCell<Option<Box<crate::http::Response>>>,
    pub realip: OnceCell<(SocketAddr, SocketAddr)>,
    pub client: [Cell<Option<SocketAddr>>; 3],
    pub held: Lent<RefCell<Vec<crate::limit::Held>>>,
    pub referers: Kept<crate::referer::Referers>,
    pub browser: Kept<crate::browser::Browser>,
    pub secure_link: Kept<crate::secure_link::SecureLink>,
    pub secure_link_expires: RefCell<Option<Vec<u8>>>,
    pub slice_range: RefCell<Option<String>>,
    pub userid: Kept<crate::userid::Userid>,
    pub userid_ctx: RefCell<Option<crate::userid::Ctx>>,
    pub uninitialized: KeptLogs,
    pub warned: RefCell<Vec<String>>,
    pub errors: KeptLogs,
    pub evaluating: Cell<u8>,
    pub cycled: Cell<bool>,
    pub cycle_values: RefCell<Vec<(Var, Option<Vec<u8>>)>>,
    pub tables: Kept<Tables>,
    pub ahead: RefCell<Option<Box<crate::http::Ahead>>>,
    pub texts: Lent<Texts>,
}

pub type Texts = [RefCell<Option<(std::net::IpAddr, String)>>; 2];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Vars {
    set: Vec<(String, String)>,
    groups: String,
    ends: Vec<usize>,
}

impl Vars {
    pub fn get(&self, name: &str) -> Option<&str> {
        if let Some(v) = self.set.iter().find(|v| v.0 == name) { return Some(&v.1) }
        let i = match name.as_bytes() {
            [c @ b'0'..=b'9'] => usize::from(c - b'0'),
            [b'1'..=b'9', rest @ ..] if rest.iter().all(u8::is_ascii_digit) => name.parse().ok()?,
            _ => return None,
        };
        let end = *self.ends.get(i)?;
        Some(&self.groups[i.checked_sub(1).map_or(0, |before| self.ends[before])..end])
    }

    pub fn put(&mut self, name: &str, value: String) {
        match self.set.iter_mut().find(|v| v.0 == name) {
            Some(v) => v.1 = value,
            None => self.set.push((name.to_string(), value)),
        }
    }

    pub fn remove(&mut self, name: &str) {
        self.set.retain(|v| v.0 != name);
    }

    fn forget(&mut self) {
        if self.set.capacity() > 0 || self.groups.capacity() > 0 || self.ends.capacity() > 0 { *self = Vars::default(); }
    }

    fn clear_captures(&mut self) {
        self.set.retain(|v| !v.0.bytes().all(|c| c.is_ascii_digit()));
        self.groups.clear();
        self.ends.clear();
    }

    fn trade(&mut self, other: &mut Vars) {
        let numbered = |v: &mut (String, String)| v.0.bytes().all(|c| c.is_ascii_digit());
        let own: Vec<_> = self.set.extract_if(.., numbered).collect();
        let others: Vec<_> = other.set.extract_if(.., numbered).collect();
        std::mem::swap(&mut self.set, &mut other.set);
        self.set.extend(own);
        other.set.extend(others);
    }

    fn capture<'n, 'c>(&mut self, count: usize, names: impl Iterator<Item = Option<&'n str>>, group: impl Fn(usize) -> Cow<'c, str>) {
        self.clear_captures();
        self.ends.reserve(count);
        for i in 0..count {
            self.groups.push_str(&group(i));
            self.ends.push(self.groups.len());
        }
        names.enumerate().for_each(|(i, name)| if let Some(name) = name { self.put(name, group(i).into_owned()) });
    }
}

#[derive(Debug, Default)]
pub struct Counted {
    pub req: OnceCell<&'static str>,
    pub conn: OnceCell<&'static str>,
}

impl Shared {
    pub fn trade_vars(&self, other: &Shared) {
        self.vars.borrow_mut().trade(&mut other.vars.borrow_mut());
        self.geo.swap(&other.geo);
    }

    pub fn copy_vars(&self, other: &Shared) {
        self.vars.borrow_mut().trade(&mut other.vars.borrow().clone());
        self.geo.borrow_mut().clone_from(&other.geo.borrow());
    }

    pub fn next(&mut self) {
        let Shared {
            number, unread, finished, limit_rate, vars, geo, unparsed, trailers, cache_status, updater, updated, subrequest, depth, background, mirrors, config, err_status, files, id, fd, completion, gzip,
            nodelay, rewritten, prefix_lost, root_tested, unlocated, steps, internal, body_read, body_taken, discarded, timedout, reset_timedout, counted, accessed, scripted, server_scripted, moves, limited, realip, client, held, referers, browser, secure_link,
            secure_link_expires, slice_range, userid, userid_ctx, uninitialized, warned, errors, evaluating, cycled, cycle_values, tables, sent, preread, heard, ahead, texts: _,
        } = self;
        (*number, *limit_rate, *steps, *fd) = Default::default();
        (*updater, *updated, *subrequest, *depth) = (false, None, false, 0);
        (err_status.set(0), evaluating.set(0), sent.set(0), preread.set(0), scripted.set(None), moves.set(0));
        for flag in [nodelay, rewritten, prefix_lost, root_tested, unlocated, internal, body_read, body_taken, discarded, timedout, reset_timedout, accessed, server_scripted, cycled] { flag.set(false); }
        vars.get_mut().forget();
        (forget(geo), forget(trailers), forget(mirrors), forget(warned), forget(cycle_values));
        (*unread.get_mut(), *finished.get_mut(), *cache_status.get_mut(), *background.get_mut(), *files.get_mut(), *gzip.get_mut()) = Default::default();
        *ahead.get_mut() = None;
        (*limited.get_mut(), *secure_link_expires.get_mut(), *slice_range.get_mut(), *userid_ctx.get_mut()) = Default::default();
        (*config, *unparsed, *completion, *realip, *client, *heard) = Default::default();
        (id.0, held.0, counted.0) = Default::default();
        (referers.unset(), browser.unset(), secure_link.unset(), userid.unset(), uninitialized.unset(), errors.unset(), tables.unset());
    }

    pub fn begin(&mut self, config: &Arc<crate::conf::Config>, number: u64, fd: Option<i32>, nodelay: bool, held: Lent<RefCell<Vec<crate::limit::Held>>>) {
        (self.config, self.number, self.fd, self.nodelay, self.held) = (config.clone().into(), number, fd, Cell::new(nodelay), held);
    }
}

fn forget<T>(list: &mut RefCell<Vec<T>>) {
    let list = list.get_mut();
    if list.capacity() > 0 { *list = Vec::new(); }
}

#[derive(Debug, Default)]
pub struct Lent<T>(OnceCell<Rc<T>>);

impl<T: Default> std::ops::Deref for Lent<T> {
    type Target = T;
    fn deref(&self) -> &T { self.0.get_or_init(Rc::default) }
}

impl<T: Default> Clone for Lent<T> {
    fn clone(&self) -> Lent<T> { self.0.get_or_init(Rc::default).clone().into() }
}

impl<T> From<Rc<T>> for Lent<T> {
    fn from(of: Rc<T>) -> Lent<T> { Lent(of.into()) }
}

#[derive(Debug)]
pub struct Kept<T> {
    value: RefCell<Option<Arc<T>>>,
    set: Cell<bool>,
}

impl<T> Default for Kept<T> {
    fn default() -> Kept<T> { Kept { value: RefCell::new(None), set: Cell::new(false) } }
}

impl<T> Kept<T> {
    pub fn set(&self, value: Option<&Arc<T>>) {
        self.set.set(value.is_some());
        let Some(value) = value else { return };
        let mut kept = self.value.borrow_mut();
        if !kept.as_ref().is_some_and(|k| Arc::ptr_eq(k, value)) { *kept = Some(value.clone()); }
    }

    pub fn get(&self) -> Option<Arc<T>> {
        self.value.borrow().as_ref().filter(|_| self.set.get()).cloned()
    }

    fn unset(&self) { self.set.set(false) }
}

type Logs = Vec<(Arc<crate::log::Log>, usize)>;

#[derive(Debug, Default)]
pub struct KeptLogs {
    logs: RefCell<Logs>,
    set: Cell<bool>,
}

impl KeptLogs {
    pub fn set(&self, logs: Option<&Logs>) {
        self.set.set(logs.is_some());
        let Some(logs) = logs else { return };
        let mut kept = self.logs.borrow_mut();
        let same = kept.len() == logs.len() && kept.iter().zip(logs).all(|(a, b)| Arc::ptr_eq(&a.0, &b.0) && a.1 == b.1);
        if !same { kept.clone_from(logs); }
    }

    pub fn get(&self) -> Option<Logs> {
        self.set.get().then(|| self.logs.borrow().clone())
    }

    fn unset(&self) { self.set.set(false) }
}

#[derive(Debug, Clone, Default)]
pub struct Files {
    pub root: PathBuf,
    pub root_vars: Option<Template>,
    pub alias: Option<PathBuf>,
    pub alias_vars: Option<Template>,
    pub alias_len: Option<usize>,
    pub prefix: String,
    pub fastcgi_split: Option<Regex>,
    pub fastcgi_index: Option<String>,
}

impl Files {
    pub fn of<K: twinx_engine::conf::kind::Kind>(level: &twinx_engine::conf::LevelOf<K>, prefix: &str) -> Files {
        Files {
            root: level.root.clone(), root_vars: level.root_vars.clone(), alias: level.alias.clone(), alias_vars: level.alias_vars.clone(),
            alias_len: level.alias_len, prefix: prefix.to_string(),
            fastcgi_split: level.fastcgi_split_path_info.clone(), fastcgi_index: level.fastcgi_index.clone(),
        }
    }

    pub fn fastcgi_split<T>(&self, r: &Request, with: impl FnOnce(&str, &str, &str) -> T) -> T {
        let index = |script: &str| self.fastcgi_index.as_deref().filter(|_| script.ends_with('/')).unwrap_or_default();
        match self.fastcgi_split.as_ref().map_or(Ok(None), |re| re.captures(&r.uri, &Default::default())) {
            Ok(Some(c)) if c.count() >= 3 => { let script = c.get(1); with(&script, index(&script), &c.get(2)) }
            Err(failed) => { regex_failed(r, &failed); with("", "", "") }
            _ => with(&r.uri, index(&r.uri), ""),
        }
    }

    pub fn fixed_root(&self) -> Option<&str> {
        let (base, vars) = self.alias.as_ref().map_or((&self.root, &self.root_vars), |alias| (alias, &self.alias_vars));
        base.to_str().filter(|_| vars.is_none())
    }

    fn root(&self, r: &Request, s: &Sent) -> String {
        let (base, vars) = self.alias.as_ref().map_or((&self.root, &self.root_vars), |alias| (alias, &self.alias_vars));
        vars.as_ref().map_or_else(|| twinx_engine::try_files::path_text(base), |t| twinx_engine::try_files::full(base, t, t.render(r, s)))
    }

    pub fn below_root<'a>(&self, r: &'a Request) -> Option<&'a str> {
        if self.alias.is_none() { return Some(&r.uri) }
        if r.rewritten() { return None }
        Some(self.alias_len.and_then(|n| r.uri.get(n..)).unwrap_or_default())
    }

    fn filename(&self, r: &Request, s: &Sent) -> Option<String> {
        let rest = self.below_root(r)?;
        Some(self.root(r, s) + rest)
    }
}

pub(crate) fn hostname() -> &'static str {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        let mut buf = [0u8; 256];
        let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
        if ok { String::from_utf8_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(buf.len())]).to_ascii_lowercase() } else { String::new() }
    })
}

fn tcpinfo(fd: i32, which: u8) -> Option<u32> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let got = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, (&raw mut info).cast(), &mut len) };
    (got == 0).then_some(match which { 0 => info.tcpi_rtt, 1 => info.tcpi_rttvar, 2 => info.tcpi_snd_cwnd, _ => info.tcpi_rcv_space })
}

fn request_id() -> String {
    let mut id = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id).ok();
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Headers(std::rc::Rc<Vec<(String, String)>>);

impl Headers {
    pub fn emptied(mut self) -> Option<Headers> {
        let mut lines = std::mem::take(std::rc::Rc::get_mut(&mut self.0)?);
        lines.clear();
        LINES.with_borrow_mut(|spare| if (1..=32).contains(&lines.capacity()) && spare.len() < 32 { spare.push(lines) });
        Some(self)
    }

    pub fn roomy(mut self) -> Headers {
        if let Some(lines) = std::rc::Rc::get_mut(&mut self.0).filter(|lines| lines.capacity() == 0) { *lines = LINES.with_borrow_mut(Vec::pop).unwrap_or_default(); }
        self
    }
}

thread_local! {
    static LINES: std::cell::RefCell<Vec<Vec<(String, String)>>> = const { std::cell::RefCell::new(Vec::new()) }
}

impl From<Vec<(String, String)>> for Headers {
    fn from(headers: Vec<(String, String)>) -> Headers { Headers(headers.into()) }
}

impl std::ops::Deref for Headers {
    type Target = Vec<(String, String)>;
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl std::ops::DerefMut for Headers {
    fn deref_mut(&mut self) -> &mut Self::Target { std::rc::Rc::make_mut(&mut self.0) }
}

#[derive(Clone, Debug, Default)]
pub struct Lines(Option<Arc<Held>>);

#[derive(Debug)]
enum Held {
    Pairs(Vec<(String, String)>),
    Head(Head),
}

#[derive(Debug)]
pub struct Head {
    text: String,
    count: usize,
    ends: [(u32, u32); 16],
    more: Vec<(u32, u32)>,
    lengths: u32,
}

impl Head {
    pub fn with_room(length: usize) -> Head {
        Head { text: String::with_capacity(length), count: 0, ends: Default::default(), more: Vec::new(), lengths: 0 }
    }

    fn length_bit(name: &str) -> u32 { 1 << (name.len() % 32) }

    pub fn push(&mut self, name: &str, value: &str) {
        self.text.push_str(name);
        let named = self.text.len();
        self.text.push_str(value);
        let ends = (named as u32, self.text.len() as u32);
        match self.ends.get_mut(self.count) { Some(to) => *to = ends, None => self.more.push(ends) }
        self.count += 1;
        self.lengths |= Head::length_bit(name);
    }

    fn ends(&self, i: usize) -> (usize, usize) {
        let (named, end) = self.ends.get(i).copied().unwrap_or_else(|| self.more[i - self.ends.len()]);
        (named as usize, end as usize)
    }
}

impl Lines {
    pub fn len(&self) -> usize {
        match self.0.as_deref() {
            None => 0,
            Some(Held::Pairs(pairs)) => pairs.len(),
            Some(Held::Head(head)) => head.count,
        }
    }

    pub fn is_empty(&self) -> bool { self.len() == 0 }

    fn line(&self, i: usize) -> (&str, &str) {
        match self.0.as_deref() {
            None => ("", ""),
            Some(Held::Pairs(pairs)) => (&pairs[i].0, &pairs[i].1),
            Some(Held::Head(head)) => {
                let (start, (named, end)) = (i.checked_sub(1).map_or(0, |before| head.ends(before).1), head.ends(i));
                (&head.text[start..named], &head.text[named..end])
            }
        }
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&str, &str)> + ExactSizeIterator {
        (0..self.len()).map(|i| self.line(i))
    }

    pub fn named<'a>(&'a self, name: &'a str) -> impl DoubleEndedIterator<Item = &'a str> {
        let count = match self.0.as_deref() {
            Some(Held::Head(head)) if head.lengths & Head::length_bit(name) == 0 => 0,
            _ => self.len(),
        };
        (0..count).map(|i| self.line(i)).filter(move |line| line.0.eq_ignore_ascii_case(name)).map(|line| line.1)
    }
}

impl PartialEq for Lines {
    fn eq(&self, other: &Lines) -> bool { self.iter().eq(other.iter()) }
}

impl From<Vec<(String, String)>> for Lines {
    fn from(lines: Vec<(String, String)>) -> Lines {
        Lines((!lines.is_empty()).then(|| Arc::new(Held::Pairs(lines))))
    }
}

impl From<Head> for Lines {
    fn from(head: Head) -> Lines {
        Lines((head.count > 0).then(|| Arc::new(Held::Head(head))))
    }
}

pub type Field = (Text, Text);

#[derive(Clone)]
pub enum Text {
    Fixed(&'static str),
    Own(String),
    Name(std::rc::Rc<Lines>, u32),
    Value(std::rc::Rc<Lines>, u32),
}

impl Text {
    pub fn line(of: &std::rc::Rc<Lines>, i: usize) -> Field {
        (Text::Name(of.clone(), i as u32), Text::Value(of.clone(), i as u32))
    }

    pub fn as_str(&self) -> &str { self }
}

impl std::ops::Deref for Text {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Text::Fixed(text) => text,
            Text::Own(text) => text,
            Text::Name(of, i) => of.line(*i as usize).0,
            Text::Value(of, i) => of.line(*i as usize).1,
        }
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { self.as_str().fmt(f) }
}

impl std::fmt::Display for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self) }
}

impl PartialEq for Text {
    fn eq(&self, other: &Text) -> bool { self.as_str() == other.as_str() }
}

impl From<&'static str> for Text {
    fn from(text: &'static str) -> Text { Text::Fixed(text) }
}

impl From<String> for Text {
    fn from(text: String) -> Text { Text::Own(text) }
}

#[derive(Debug, Clone, Default)]
pub struct Body(Option<std::rc::Rc<Vec<u8>>>);

impl From<Vec<u8>> for Body {
    fn from(body: Vec<u8>) -> Body { Body((!body.is_empty()).then(|| body.into())) }
}

impl std::ops::Deref for Body {
    type Target = [u8];
    fn deref(&self) -> &[u8] { self.0.as_ref().map_or(&[], |b| b.as_slice()) }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub uri: String,
    pub target: String,
    pub line: String,
    pub headers: Headers,
    pub host: Option<String>,
    pub server_name: std::sync::Arc<str>,
    pub peer: Cell<SocketAddr>,
    pub local: SocketAddr,
    pub started: crate::clock::Stamp,
    pub pipelined: bool,
    pub connected: Instant,
    pub requests: u64,
    pub length: usize,
    pub body: Body,
    pub body_file: Option<BodyFile>,
    pub upstream_past: Option<Box<Past>>,
    pub upstream: Lines,
    pub captures: Vec<(String, String)>,
    pub shared: std::rc::Rc<Shared>,
    pub ssl: Option<std::sync::Arc<crate::tls::Session>>,
}

pub type Tried = (Option<String>, Option<String>, Option<Vec<[Option<u128>; 3]>>, Option<Vec<[u64; 3]>>);

#[derive(Clone, Debug)]
pub struct Past {
    tried: Tried,
    earlier: Option<Box<Past>>,
}

impl Past {
    fn state(&self, i: usize) -> Option<String> {
        let (addrs, statuses, times, bytes) = &self.tried;
        let own = match i {
            0 => addrs.clone(),
            1 => statuses.clone(),
            2..5 => times_of(times.as_deref(), i - 2),
            _ => lengths_of(bytes.as_deref(), i - 5),
        };
        after(self.earlier.as_ref().and_then(|past| past.state(i)), own)
    }
}

impl Drop for Past {
    fn drop(&mut self) { crate::http::recycle_tries(std::mem::take(&mut self.tried)); }
}

#[derive(Clone, Debug)]
pub struct BodyFile {
    path: PathBuf,
    file: Option<Arc<std::fs::File>>,
    moved: Rc<(Cell<bool>, u64)>,
}

impl From<(PathBuf, std::fs::File)> for BodyFile {
    fn from((path, file): (PathBuf, std::fs::File)) -> BodyFile {
        BodyFile { path, file: Some(Arc::new(file)), moved: Rc::default() }
    }
}

impl AsRef<std::path::Path> for BodyFile {
    fn as_ref(&self) -> &std::path::Path {
        &self.path
    }
}

impl BodyFile {
    pub fn dropped(len: u64) -> BodyFile {
        BodyFile { path: PathBuf::new(), file: None, moved: Rc::new((Cell::default(), len)) }
    }

    pub fn moved(&self) {
        self.moved.0.set(true);
    }

    pub fn opened(&self) -> std::io::Result<(u64, Arc<std::fs::File>)> {
        let file = self.file.as_ref().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        Ok((file.metadata()?.len(), file.clone()))
    }

    pub fn len(&self) -> u64 {
        self.file.as_ref().map_or(self.moved.1, |file| file.metadata().map_or(0, |m| m.len()))
    }

    pub fn remove(self) {
        if self.file.is_some() && !self.moved.0.get() { let _ = std::fs::remove_file(&self.path); }
    }
}

impl Request {
    pub fn connection(peer: SocketAddr, local: SocketAddr, ssl: Option<std::sync::Arc<crate::tls::Session>>) -> Request {
        let now = Instant::now();
        Request {
            method: String::new(), uri: String::new(), target: String::new(), line: String::new(), headers: Headers::default(), host: None,
            server_name: "".into(), peer: Cell::new(peer), local, started: crate::clock::Stamp::now(), pipelined: false, connected: now, requests: 0, length: 0,
            body: Body::default(), body_file: None, upstream_past: None, upstream: Lines::default(), captures: Vec::new(),
            shared: Default::default(), ssl,
        }
    }

    pub fn read_length(&self) -> Option<u64> {
        let chunked = self.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"));
        if !chunked || !self.shared.body_read.get() { return None }
        Some(self.body_file.as_ref().map_or(self.body.len() as u64, BodyFile::len))
    }

    pub fn recycle(&mut self) {
        twinx_engine::request::recycle(|spare| {
            for text in [&mut self.uri, &mut self.target] { spare.keep(std::mem::take(text)); }
            if let Some(host) = self.host.take() { spare.keep(host); }
            for (name, value) in std::rc::Rc::get_mut(&mut self.headers.0).into_iter().flat_map(|lines| lines.drain(..).rev()) { (spare.keep(value), spare.keep(name)); }
            for text in [&mut self.method, &mut self.line] { spare.keep(std::mem::take(text)); }
        });
    }

    pub fn rewritten(&self) -> bool { self.shared.rewritten.get() }

    fn past(&self, i: usize) -> Option<String> { self.upstream_past.as_ref()?.state(i) }

    pub fn keep_states(&mut self, tried: Tried) {
        let earlier = self.upstream_past.take();
        self.upstream_past = Some(Box::new(Past { tried, earlier }));
    }

    pub fn whole_length(&self) -> usize { self.length + self.shared.heard.get().map_or(0, |heard| heard.bytes.get()) }

    pub fn internal(&self) -> bool { self.shared.internal.get() }

    pub fn set_internal(&self) { self.shared.internal.set(true) }

    pub fn request_uri(&self) -> &str { self.shared.unparsed.get().unwrap_or(&self.target) }

    pub fn args_at(&self) -> Option<usize> {
        if self.shared.unparsed.get().is_none() { return twinx_engine::script::raw_args(&self.target).map(|a| a.start) }
        match self.target.strip_prefix(self.uri.as_str()) { Some(a) if a.is_empty() || a.starts_with('?') => (!a.is_empty()).then_some(self.uri.len()), _ => self.target.find('?') }
    }

    pub fn from_args(&self) -> Option<&str> {
        if self.shared.unparsed.get().is_none() { return self.target.get(twinx_engine::script::raw_args(&self.target)?) }
        self.target.get(self.args_at()?..)
    }

    pub fn client(&self, var: &Var) -> SocketAddr {
        let kept = &self.shared.client[match var { Var::RemoteAddr => 0, Var::BinaryRemoteAddr => 1, _ => 2 }];
        let addr = kept.get().unwrap_or_else(|| self.peer.get());
        if self.shared.realip.get().is_none() { kept.set(Some(addr)); }
        addr
    }

    pub fn redirect(&mut self, uri: String, target: String) {
        let old = std::mem::replace(&mut self.target, target);
        self.shared.unparsed.get_or_init(|| old);
        self.uri = uri;
    }

    pub fn redirected(&self, uri: String, target: String) -> Request {
        self.shared.unparsed.get_or_init(|| self.target.clone());
        Request {
            method: self.method.clone(), uri, target, line: self.line.clone(), headers: self.headers.clone(), host: self.host.clone(),
            server_name: self.server_name.clone(), peer: self.peer.clone(), local: self.local, started: self.started, pipelined: self.pipelined, connected: self.connected,
            requests: self.requests, length: self.length, body: self.body.clone(), body_file: self.body_file.clone(), upstream_past: self.upstream_past.clone(),
            upstream: self.upstream.clone(), captures: self.captures.clone(), shared: self.shared.clone(), ssl: self.ssl.clone(),
        }
    }

    pub fn set_var(&self, name: &str, value: String) {
        self.shared.vars.borrow_mut().put(name, value);
    }

    pub fn set_captures(&self, re: &Regex, caps: &Captures) {
        self.shared.vars.borrow_mut().capture(caps.count(), re.names(), |i| caps.get(i));
    }

    pub fn clear_captures(&self) {
        self.shared.vars.borrow_mut().clear_captures();
    }

    pub fn set_byte_captures(&self, re: &BytesRegex, caps: &BytesCaptures) {
        let group = |i: usize| as_text(caps.get(i));
        self.shared.vars.borrow_mut().capture(caps.count(), re.names(), group);
    }
}

#[derive(Debug)]
pub struct Rate(Cell<u64>);

impl Default for Rate {
    fn default() -> Rate { Rate(Cell::new(u64::MAX)) }
}

impl Rate {
    pub fn set(&self, rate: u64) { self.0.set(rate) }
    pub fn get(&self) -> Option<u64> { Some(self.0.get()).filter(|r| *r != u64::MAX) }
}

#[derive(Default)]
pub struct Tables {
    pub names: Names,
    pub set: Vec<String>,
    pub geoip: Option<std::sync::Arc<crate::geoip::Conf>>,
}

impl std::fmt::Debug for Tables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Tables") }
}

fn uninitialized(r: &Request, name: &str) {
    if !r.shared.tables.get().is_some_and(|t| t.set.iter().any(|n| n == name)) { return }
    {
        let mut warned = r.shared.warned.borrow_mut();
        if warned.iter().any(|n| n == name) { return }
        warned.push(name.to_string());
    }
    let Some(logs) = r.shared.uninitialized.get() else { return };
    crate::http::log_to(&logs, r, "warn", &format!("using uninitialized \"{name}\" variable"), "");
}

const DEPTH: u8 = 100;

fn cycle(var: &Var, r: &Request) {
    r.shared.cycled.set(true);
    let line = format!("cycle while evaluating variable \"{}\"", name_of(var, r));
    let logs = r.shared.errors.get();
    let config = r.shared.config.get();
    let server = config.map(|c| c.servers.iter().find(|s| s.name == r.server_name).unwrap_or(&c.servers[0]));
    let Some(logs) = logs.as_ref().or(server.map(|s| &s.level.error_log)) else { return };
    for _ in ["length", "value"] { crate::http::log_to(logs, r, "error", &line, ""); }
}

fn name_of(var: &Var, r: &Request) -> String {
    let prefixed = |prefix: &str, name: &str| format!("{prefix}{}", name.replace('-', "_"));
    match var {
        Var::User(name) | Var::Set(name, _) | Var::Capture(name) | Var::Unprovided(name) => return name.clone(),
        Var::Arg(name) => return format!("arg_{name}"),
        Var::Cookie(name) => return format!("cookie_{name}"),
        Var::UpstreamCookie(name) => return format!("upstream_cookie_{name}"),
        Var::ProxyProtocolTlv(name) => return format!("proxy_protocol_tlv_{name}"),
        Var::Http(name) => return prefixed("http_", name),
        Var::SentHttp(name) => return prefixed("sent_http_", name),
        Var::SentTrailer(name) => return prefixed("sent_trailer_", name),
        Var::UpstreamHttp(name) => return prefixed("upstream_http_", name),
        Var::UpstreamTrailer(name) => return prefixed("upstream_trailer_", name),
        _ => {}
    }
    let tables = r.shared.tables.get();
    let own = tables.as_ref().and_then(|t| t.names.defined.iter().find(|d| Var::named_in(&t.names, &d.0).as_ref() == Some(var))).map(|d| d.0.as_str());
    let builtin = || twinx_engine::nginx_version::variables().iter().filter(|v| !v.prefix && Var::named(v.name).as_ref() == Some(var)).map(|v| v.name).min_by_key(|n| n.len());
    own.or_else(builtin).unwrap_or_default().to_string()
}

fn cycle_value(var: &Var, r: &Request) -> Option<Option<Vec<u8>>> {
    r.shared.cycle_values.borrow().iter().find(|v| v.0 == *var).map(|v| v.1.clone())
}

fn keep_cycle_value(var: &Var, r: &Request, value: &Option<Vec<u8>>) {
    let mut values = r.shared.cycle_values.borrow_mut();
    if matches!(var, Var::SecureLink | Var::DocumentRoot | Var::RealpathRoot | Var::RequestFilename) {
        values.retain(|v| v.0 != *var);
        values.push((var.clone(), value.clone()));
    }
    if r.shared.evaluating.get() == 0 {
        values.retain(|v| v.0 == Var::SecureLink);
        r.shared.cycled.set(!values.is_empty());
    }
}

#[derive(Debug, Clone, Default)]
pub struct Sent {
    pub status: u16,
    pub bytes: usize,
    pub body: usize,
    pub ctype: Option<Cow<'static, str>>,
    pub headers: Vec<Field>,
    pub upstream: Lines,
    pub trailers: Vec<(String, String)>,
    pub upstream_addr: Option<String>,
    pub upstream_status: Option<String>,
    pub upstream_time: Option<Vec<[Option<u128>; 3]>>,
    pub upstream_bytes: Option<Vec<[u64; 3]>>,
    pub proxy_host: Option<ProxyHost>,
    pub complete: bool,
    pub connection: Option<&'static str>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyHost {
    pub host: Box<str>,
    pub ssl: bool,
    pub unix: bool,
}

impl ProxyHost {
    pub fn new(mut host: String, ssl: bool, unix: bool) -> ProxyHost {
        let default = if ssl { 443 } else { 80 };
        if !unix && let Some((name, port)) = host.rsplit_once(':') && !port.contains(']') && port.parse() == Ok(default) { host.truncate(name.len()) }
        ProxyHost { host: host.into(), ssl, unix }
    }

    fn port(&self) -> &str {
        let (default, number) = if self.ssl { ("443", 443) } else { ("80", 80) };
        if self.unix { return "" }
        self.host.rsplit_once(':').map(|(_, p)| p).filter(|p| !p.contains(']') && p.parse() != Ok(number)).unwrap_or(default)
    }
}

impl Sent {
    fn header(&self, name: &str) -> Option<String> {
        let lines = joined_lines(self.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())), name, ", ");
        let Some(ctype) = self.ctype.as_deref().filter(|_| name.eq_ignore_ascii_case("content-type")) else { return lines };
        Some(lines.map_or_else(|| ctype.to_string(), |l| format!("{ctype}, {l}")))
    }

    fn times(&self, i: usize) -> Option<String> { times_of(self.upstream_time.as_deref(), i) }

    fn lengths(&self, i: usize) -> Option<String> { lengths_of(self.upstream_bytes.as_deref(), i) }
}

fn times_of(times: Option<&[[Option<u128>; 3]]>, i: usize) -> Option<String> {
    let time = |t: &[Option<u128>; 3]| t[i].map_or("-".to_string(), |ms| format!("{}.{:03}", ms / 1000, ms % 1000));
    Some(times?.iter().map(time).collect::<Vec<_>>().join(", "))
}

fn lengths_of(bytes: Option<&[[u64; 3]]>, i: usize) -> Option<String> {
    Some(bytes?.iter().map(|b| b[i].to_string()).collect::<Vec<_>>().join(", "))
}

fn after(past: Option<String>, now: Option<String>) -> Option<String> {
    match (past, now) {
        (Some(past), Some(now)) => Some(format!("{past} : {now}")),
        (past, now) => now.or(past),
    }
}

#[derive(Debug, Default)]
pub struct Now(OnceCell<DateTime<Local>>);

impl Now {
    pub fn get(&self) -> &DateTime<Local> {
        self.0.get_or_init(crate::clock::local)
    }

    pub fn text(&self, iso: bool) -> Vec<u8> { self.with_text(iso, <[u8]>::to_vec) }

    fn with_text<T>(&self, iso: bool, take: impl FnOnce(&[u8]) -> T) -> T {
        thread_local! { static TEXT: RefCell<[(i64, String); 2]> = const { RefCell::new([(i64::MIN, String::new()), (i64::MIN, String::new())]) } }
        let now = self.get();
        TEXT.with_borrow_mut(|texts| {
            let (at, text) = &mut texts[iso as usize];
            if *at != now.timestamp() {
                (*at, *text) = (now.timestamp(), now.format(if iso { "%Y-%m-%dT%H:%M:%S%:z" } else { "%d/%b/%Y:%H:%M:%S %z" }).to_string());
            }
            take(text.as_bytes())
        })
    }
}

pub trait Evaluate: Sized {
    fn requested(r: &Request, name: &str) -> Option<Self>;
    fn value(&self, r: &Request, s: &Sent, now: &Now) -> Option<Vec<u8>>;
    fn evaluated(&self, r: &Request, s: &Sent, now: &Now) -> Option<Vec<u8>>;
}

impl Evaluate for Var {
    fn requested(r: &Request, name: &str) -> Option<Var> {
        let tables = r.shared.tables.get();
        match tables {
            Some(t) => Var::named_in(&t.names, name),
            None => Var::named(name),
        }
    }

    fn value(&self, r: &Request, s: &Sent, now: &Now) -> Option<Vec<u8>> {
        if r.shared.cycled.get() && let Some(value) = cycle_value(self, r) { return value }
        let depth = r.shared.evaluating.get();
        if depth == DEPTH { cycle(self, r); return None }
        r.shared.evaluating.set(depth + 1);
        let value = self.evaluated(r, s, now);
        r.shared.evaluating.set(depth);
        if r.shared.cycled.get() { keep_cycle_value(self, r, &value) }
        value
    }

    fn evaluated(&self, r: &Request, s: &Sent, now: &Now) -> Option<Vec<u8>> {
        Some(into_bytes(match self {
            Var::Uri | Var::RequestMethod if r.method.is_empty() => return None,
            Var::Uri => r.uri.clone(),
            Var::RequestMethod => r.method.clone(),
            Var::Status => format!("{:03}", if s.status == 0 { r.shared.err_status.get() } else { s.status }),
            Var::RequestLength => r.whole_length().to_string(),
            Var::RequestTime => seconds(crate::clock::tick_instant().saturating_duration_since(r.started.instant())),
            Var::BytesSent => s.bytes.to_string(),
            Var::BodyBytesSent => s.body.to_string(),
            Var::Pipe => (if r.pipelined { "p" } else { "." }).to_string(),
            Var::Msec => { let now = now.get(); format!("{}.{:03}", now.timestamp(), now.timestamp_subsec_millis()) }
            Var::TimeIso8601 => return Some(now.text(true)),
            Var::TimeLocal => return Some(now.text(false)),
            Var::Date(gmt) => return crate::ssi::date(*gmt, crate::ssi::TIMEFMT),
            Var::RemoteAddr => crate::unix::ip(&r.client(self)),
            Var::RemotePort => match r.client(self).port() { 0 => String::new(), port => port.to_string() },
            Var::BinaryRemoteAddr => return Some(match r.client(self) { a if crate::unix::is(&a) => crate::unix::ip(&a).into_bytes(), a => match a.ip() { IpAddr::V4(a) => a.octets().to_vec(), IpAddr::V6(a) => a.octets().to_vec() } }),
            Var::ServerAddr => crate::unix::ip(&r.local),
            Var::ServerPort => if r.local.port() == 0 { String::new() } else { r.local.port().to_string() },
            Var::RemoteUser => basic_user(r)?,
            Var::Request => r.line.clone(),
            Var::Connection => r.shared.number.to_string(),
            Var::ConnectionRequests => r.requests.to_string(),
            Var::ConnectionTime => { let ms = crate::clock::since(r.connected).as_millis(); format!("{}.{:03}", ms / 1000, ms % 1000) }
            Var::Host => r.host.clone().unwrap_or_else(|| r.server_name.to_string()),
            Var::RequestUri => Some(r.request_uri()).filter(|u| !u.is_empty())?.to_string(),
            Var::RequestPort => request_port(r).to_string(),
            Var::IsRequestPort => (if request_port(r).is_empty() { "" } else { ":" }).to_string(),
            Var::Pid => std::process::id().to_string(),
            Var::Stat(s) => crate::shm::stat(*s).to_string(),
            Var::ServerName => r.server_name.to_string(),
            Var::Scheme => (if r.ssl.is_some() { "https" } else { "http" }).to_string(),
            Var::Https => (if r.ssl.is_some() { "on" } else { "" }).to_string(),
            Var::Http2 => (if !r.line.ends_with(" HTTP/2.0") { "" } else if r.ssl.is_some() { "h2" } else { "h2c" }).to_string(),
            Var::Http3 => match r.ssl.as_ref().map(|s| &*s.alpn) { Some("h3") => "h3", Some("hq-interop") => "hq", _ => "" }.to_string(),
            Var::ServerProtocol => r.line.split(' ').filter(|w| !w.is_empty()).nth(2).unwrap_or_default().to_string(),
            Var::SslProtocol => r.ssl.as_ref()?.protocol.clone(),
            Var::SslServerName => r.ssl.as_ref().map(|s| s.resumed_name.clone().unwrap_or_else(|| s.server_name.clone()))?,
            Var::SslSessionReused => (if r.ssl.as_ref()?.reused { "r" } else { "." }).to_string(),
            Var::SslClientVerify => r.ssl.as_ref()?.verify.clone(),
            Var::SslClientSDn => r.ssl.as_ref()?.subject.clone()?,
            Var::SslSessionId => r.ssl.as_ref()?.id.clone(),
            Var::SslCipher => r.ssl.as_ref()?.cipher.clone(),
            Var::SslCiphers => r.ssl.as_ref()?.ciphers.clone(),
            Var::SslCurve => r.ssl.as_ref()?.curve.clone(),
            Var::SslSigalg => r.ssl.as_ref()?.sigalg.clone(),
            Var::SslClientSigalg => r.ssl.as_ref()?.client_sigalg.clone(),
            Var::SslCurves => r.ssl.as_ref()?.curves.clone(),
            Var::SslAlpnProtocol => r.ssl.as_ref()?.alpn.clone(),
            Var::SslNone => { r.ssl.as_ref()?; String::new() }
            Var::SslEarlyData => r.ssl.as_ref().filter(|s| s.early && (s.alpn != "h3" || r.requests == 1)).map(|_| "1".to_string())?,
            Var::DocumentRoot => r.shared.files.borrow().as_ref()?.root(r, s),
            Var::FastcgiScriptName => r.shared.files.borrow().as_ref()?.fastcgi_split(r, |script, index, _| [script, index].concat()),
            Var::FastcgiPathInfo => r.shared.files.borrow().as_ref()?.fastcgi_split(r, |_, _, info| info.to_string()),
            Var::RealpathRoot => {
                let files = r.shared.files.borrow();
                let files = files.as_ref()?;
                let root = if files.fixed_root() == Some("") { "/".to_string() } else { files.root(r, s) };
                twinx_engine::try_files::path_text(&std::fs::canonicalize(twinx_engine::try_files::os_path(&root)).ok()?)
            }
            Var::RequestFilename => r.shared.files.borrow().as_ref()?.filename(r, s)?,
            Var::RequestId => r.shared.id.get_or_init(request_id).clone(),
            Var::InvalidReferer => {
                let referers = r.shared.referers.get();
                let referer = r.headers.iter().find(|h| h.0.eq_ignore_ascii_case("referer")).map(|h| h.1.as_str());
                if referers.is_none_or(|v| v.valid(referer, &Default::default(), &mut |failed| regex_failed(r, &failed))) { String::new() } else { "1".to_string() }
            }
            Var::Browser(modern) => {
                let browser = r.shared.browser.get();
                crate::browser::Browser::value(browser.as_deref(), r.headers.iter().find(|h| h.0.eq_ignore_ascii_case("user-agent")).map(|h| h.1.as_str()), *modern)
            }
            Var::Msie => if r.headers.iter().find(|h| h.0.eq_ignore_ascii_case("user-agent")).is_some_and(|h| crate::browser::msie(&h.1)) { "1".to_string() } else { String::new() },
            Var::SecureLink => { let link = r.shared.secure_link.get(); return crate::secure_link::value(link.as_deref()?, r, s) }
            Var::SecureLinkExpires => return r.shared.secure_link_expires.borrow().clone(),
            Var::UidGot => { let u = r.shared.userid.get(); return crate::userid::got_value(u.as_deref()?, r).map(String::into_bytes) }
            Var::UidSet => { let u = r.shared.userid.get(); return crate::userid::set_value(u.as_deref()?, r).map(String::into_bytes) }
            Var::UidReset => String::new(),
            Var::SliceRange => r.shared.slice_range.borrow().clone()?,
            Var::IsArgs => (if args(r).is_some_and(|a| !a.is_empty()) { "?" } else { "" }).to_string(),
            Var::NginxVersion => env!("CARGO_PKG_VERSION").to_string(),
            Var::Hostname => hostname().to_string(),
            Var::TcpInfo(which) => tcpinfo(r.shared.fd?, *which)?.to_string(),
            Var::RequestCompletion => (if *r.shared.completion.get_or_init(|| s.complete) { "OK" } else { "" }).to_string(),
            Var::LimitReq => r.shared.counted.req.get()?.to_string(),
            Var::LimitConn => r.shared.counted.conn.get()?.to_string(),
            Var::ProxyProtocol(server, port) => { let p = crate::proxy_protocol::of(r.shared.number)?; let a = if *server { p.dst } else { p.src }?; if *port { a.port().to_string() } else { a.ip().to_string() } }
            Var::RealipRemote(port) => { let a = r.shared.realip.get().map_or(r.peer.get(), |a| a.0); if *port { a.port().to_string() } else { crate::unix::ip(&a) } }
            Var::GzipRatio => ratio((*r.shared.gzip.borrow_mut())?)?,
            Var::ProxyProtocolTlv(name) => return crate::proxy_protocol::of(r.shared.number)?.tlv(name),
            Var::SslClient(var) => r.ssl.as_ref()?.client_var(var),
            Var::LimitRate => r.shared.limit_rate.get().unwrap_or(0).to_string(),
            Var::Capture(name) => r.captures.iter().find(|c| c.0 == *name)?.1.clone(),
            Var::Unprovided(_) => return None,
            Var::User(name) => {
                let found = r.shared.vars.borrow().get(name).map(str::to_string);
                found.or_else(|| { uninitialized(r, name); None })?
            }
            Var::UpstreamAddr => after(r.past(0), s.upstream_addr.clone())?,
            Var::UpstreamStatus => after(r.past(1), s.upstream_status.clone())?,
            Var::UpstreamCacheStatus => r.shared.cache_status.borrow().map(str::to_string)?,
            Var::UpstreamBytes(i) => after(r.past(5 + *i), s.lengths(*i))?,
            Var::UpstreamTime(i) => after(r.past(2 + *i), s.times(*i))?,
            Var::ProxyHost => s.proxy_host.as_ref()?.host.to_string(),
            Var::ProxyPort => s.proxy_host.as_ref()?.port().to_string(),
            Var::ProxyAddXForwardedFor => joined(&r.headers, "x-forwarded-for", ", ").map_or_else(|| crate::unix::ip(&r.peer.get()), |x| format!("{x}, {}", crate::unix::ip(&r.peer.get()))),
            Var::Args => args(r)?.to_string(),
            Var::RequestBody => return (!r.body.is_empty() && r.body_file.is_none()).then(|| r.body.to_vec()),
            Var::RequestBodyFile => twinx_engine::try_files::path_text(r.body_file.as_ref()?.as_ref()),
            Var::ContentLength => joined(&r.headers, "content-length", ", ").or_else(|| r.read_length().map(|n| n.to_string()))?,
            Var::Arg(name) => arg(r, name)?.to_string(),
            Var::Http(name) => joined(&r.headers, name, if name.eq_ignore_ascii_case("cookie") { "; " } else { ", " })?,
            Var::Cookie(name) => cookie(&r.headers, name)?,
            Var::SentHttp(name) if name.eq_ignore_ascii_case("connection") && s.connection.is_some() => s.connection?.to_string(),
            Var::SentHttp(name) => s.header(name)?,
            Var::SentTrailer(name) => joined(&s.trailers, name, ", ")?,
            Var::UpstreamHttp(name) => joined_lines(if s.upstream.is_empty() { &r.upstream } else { &s.upstream }.iter(), name, ", ")?,
            Var::UpstreamCookie(name) => set_cookie(if s.upstream.is_empty() { &r.upstream } else { &s.upstream }, name)?,
            Var::UpstreamTrailer(name) => joined(&r.shared.trailers.borrow_mut(), name, ", ")?,
            Var::Geo(geo) => return Some(crate::geo::cached(geo, r, s)),
            Var::Geoip(name) => return crate::geoip::value(name, r),
            Var::Map(map) => return crate::map::value(map, r, s),
            Var::Split(split) => crate::split::value(split, r, s)?,
            Var::Set(name, var) => {
                let found = r.shared.vars.borrow().get(name).map(str::to_string);
                match found { Some(v) => v, None => return var.evaluated(r, s, now) }
            }
        }))
    }
}

pub(crate) fn into_bytes(value: String) -> Vec<u8> {
    if plain(value.as_bytes()) { value.into_bytes() } else { bytes(&value) }
}

fn args(r: &Request) -> Option<&str> {
    r.from_args()?.get(1..).filter(|a| !a.is_empty() || r.shared.unparsed.get().is_some())
}

fn arg<'r>(r: &'r Request, name: &str) -> Option<&'r str> {
    let args = r.from_args()?.get(1..)?.split('&');
    Some(args.filter_map(|a| a.split_once('=')).find(|(n, _)| n.eq_ignore_ascii_case(name))?.1)
}

pub fn put(var: &Var, r: &Request, out: &mut String) -> bool {
    let vars;
    let value = match var {
        Var::Uri if !r.method.is_empty() => r.uri.as_str(),
        Var::Host => r.host.as_deref().unwrap_or(&r.server_name),
        Var::Args => args(r).unwrap_or_default(),
        Var::Arg(name) => arg(r, name).unwrap_or_default(),
        Var::LimitReq => r.shared.counted.req.get().copied().unwrap_or_default(),
        Var::LimitConn => r.shared.counted.conn.get().copied().unwrap_or_default(),
        Var::User(name) => {
            vars = r.shared.vars.borrow();
            let Some(value) = vars.get(name) else { return false };
            value
        }
        _ => return false,
    };
    let direct = plain(value.as_bytes());
    if direct { out.push_str(value) }
    direct
}

fn seconds(took: std::time::Duration) -> String {
    let ms = took.as_millis();
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

fn ratio((taken, made): (u64, u64)) -> Option<String> {
    let hundredths = taken.checked_mul(100)?.checked_div(made)? + u64::from(taken * 1000 / made % 10 > 4);
    Some(format!("{}.{:02}", hundredths / 100, hundredths % 100))
}

pub fn regex_failed(r: &Request, failed: &Failed) {
    let Some(config) = r.shared.config.get() else { return };
    let server = config.servers.iter().find(|s| s.name == r.server_name).unwrap_or(&config.servers[0]);
    crate::http::log_to(&server.level.error_log, r, "alert", &failed.0, "");
}

pub fn header(r: &Request, name: &str) -> Option<String> {
    joined(&r.headers, name, ", ")
}

use twinx_engine::script::joined;
pub(crate) use twinx_engine::script::named;
pub use twinx_engine::script::cookie;

fn joined_lines<'a>(lines: impl Iterator<Item = (&'a str, &'a str)>, name: &str, sep: &str) -> Option<String> {
    let mut values = lines.filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v);
    let mut all = values.next()?.to_string();
    values.for_each(|value| { all.push_str(sep); all.push_str(value) });
    Some(all)
}

fn set_cookie(headers: &Lines, name: &str) -> Option<String> {
    headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie")).find_map(|(_, v)| {
        let starts = v.len() > name.len() && v.as_bytes()[..name.len()].eq_ignore_ascii_case(name.as_bytes());
        let value = v.get(name.len()..).filter(|_| starts)?.trim_start_matches(' ').strip_prefix('=')?.trim_start_matches(' ');
        Some(value.split(';').next().unwrap_or_default().to_string())
    })
}

pub fn request_port(r: &Request) -> &str {
    let target = r.line.split(' ').filter(|w| !w.is_empty()).nth(1).unwrap_or_default();
    let absolute = target.split_once("://").filter(|_| !target.starts_with('/')).map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or_default());
    let host = absolute.or_else(|| r.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("host")).map(|h| h.1.as_str())).unwrap_or_default();
    let host = host.rsplit_once(']').map_or(host, |(_, after)| after);
    host.split_once(':').map_or("", |(_, port)| port)
}

fn basic_user(r: &Request) -> Option<String> {
    basic_credentials(r).map(|(user, _)| text(&user))
}

pub fn basic_credentials(r: &Request) -> Option<(Vec<u8>, Vec<u8>)> {
    twinx_engine::vars::credentials(&r.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("authorization"))?.1)
}

pub use twinx_engine::template::Escape;
pub(crate) use twinx_engine::template::{escape_default, escape_json};

pub trait Render: Sized {
    fn requested(r: &Request, s: &str) -> Result<Self, String>;
    fn value(&self, r: &Request, s: &Sent) -> Cow<'_, str>;
    fn render(&self, r: &Request, s: &Sent) -> String;
    fn log_line(&self, r: &Request, s: &Sent, escape: Escape, out: &mut Vec<u8>);
}

impl Render for Template {
    fn requested(r: &Request, s: &str) -> Result<Template, String> {
        Template::parse_with(s, |name| Var::requested(r, name).ok_or_else(|| format!("unknown \"{name}\" variable")))
    }

    fn value(&self, r: &Request, s: &Sent) -> Cow<'_, str> {
        self.fixed().map_or_else(|| Cow::Owned(self.render(r, s)), Cow::Borrowed)
    }

    fn render(&self, r: &Request, s: &Sent) -> String {
        let now = Now::default();
        let mut out = String::new();
        for part in &self.0 {
            match part {
                Part::Text(t) => out.push_str(t),
                Part::Var(v) if r.shared.evaluating.get() < DEPTH && put(v, r, &mut out) => {}
                Part::Var(v) => if let Some(v) = v.value(r, s, &now) { push_text(&mut out, v) },
            }
        }
        out
    }

    fn log_line(&self, r: &Request, s: &Sent, escape: Escape, out: &mut Vec<u8>) {
        let now = Now::default();
        for part in &self.0 {
            let var = match part { Part::Text(t) => { out.extend_from_slice(&raw(t)); continue } Part::Var(v) => v };
            if log(var, r, s, &now, escape, out) { continue }
            match (var.value(r, s, &now), escape) {
                (None, Escape::Default) => out.push(b'-'),
                (None, _) => {}
                (Some(v), _) => escaped(&v, escape, out),
            }
        }
    }
}

fn log(var: &Var, r: &Request, s: &Sent, now: &Now, escape: Escape, out: &mut Vec<u8>) -> bool {
    let value = match var {
        Var::Uri if !r.method.is_empty() => r.uri.as_str(),
        Var::RequestMethod if !r.method.is_empty() => r.method.as_str(),
        Var::Request => r.line.as_str(),
        Var::Host => r.host.as_deref().unwrap_or(&r.server_name),
        Var::RequestUri if !r.request_uri().is_empty() => r.request_uri(),
        Var::Http(name) => match twinx_engine::script::joined_or_only(&r.headers, name, ", ") { Some(Cow::Borrowed(value)) => value, _ => return false },
        Var::Status => return write!(out, "{:03}", if s.status == 0 { r.shared.err_status.get() } else { s.status }).is_ok(),
        Var::RequestLength => return write!(out, "{}", r.whole_length()).is_ok(),
        Var::BytesSent => return write!(out, "{}", s.bytes).is_ok(),
        Var::BodyBytesSent => return write!(out, "{}", s.body).is_ok(),
        Var::RemoteAddr if !crate::unix::is(&r.client(var)) => return write!(out, "{}", r.client(var).ip()).is_ok(),
        Var::TimeIso8601 | Var::TimeLocal => { now.with_text(matches!(var, Var::TimeIso8601), |text| out.extend_from_slice(text)); return true }
        _ => return false,
    };
    let direct = plain(value.as_bytes());
    if direct { escaped(value.as_bytes(), escape, out) }
    direct
}

#[derive(Clone, Copy)]
pub struct Passed<'a> {
    pub addr: &'a str,
    pub status: u16,
    pub times: [std::time::Duration; 3],
    pub bytes: [usize; 3],
    pub kept: &'a [(&'a str, String)],
}

pub struct Brief<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub target: &'a [u8],
    pub version: &'a str,
    pub host: &'a str,
    pub host_line: &'a [u8],
    pub server_name: &'a str,
    pub local: SocketAddr,
    pub tls: bool,
    pub passed: Option<Passed<'a>>,
    pub referer: Option<&'a [u8]>,
    pub agent: Option<&'a [u8]>,
    pub forwarded: Option<&'a [u8]>,
    pub peer: SocketAddr,
    pub number: u64,
    pub requests: u64,
    pub started: crate::clock::Stamp,
    pub length: usize,
    pub status: u16,
    pub bytes: usize,
    pub body: usize,
}

impl Brief<'_> {
    pub fn knows(line: &Template, kept: impl Fn(&Part) -> bool) -> bool {
        line.0.iter().all(|part| match part {
            Part::Text(_) => true,
            Part::Var(Var::Http(name)) => ["referer", "user-agent", "host", "x-forwarded-for"].iter().any(|n| name.eq_ignore_ascii_case(n)),
            Part::Var(var) => matches!(var, Var::RemoteAddr | Var::RemoteUser | Var::GzipRatio | Var::TimeLocal | Var::TimeIso8601 | Var::Msec | Var::Request | Var::RequestMethod | Var::Uri | Var::RequestUri
                | Var::Status | Var::BodyBytesSent | Var::BytesSent | Var::Host | Var::Connection | Var::ConnectionRequests | Var::RequestTime | Var::RequestLength
                | Var::ServerPort | Var::ServerAddr | Var::ServerName | Var::ServerProtocol | Var::Scheme | Var::RemotePort | Var::UpstreamAddr | Var::UpstreamStatus | Var::UpstreamTime(_) | Var::UpstreamBytes(_)) || kept(part),
        })
    }

    pub fn log_line(&self, line: &Template, escape: Escape, out: &mut Vec<u8>) {
        let now = Now::default();
        for part in &line.0 {
            let var = match part { Part::Text(t) => { out.extend_from_slice(&raw(t)); continue } Part::Var(v) => v };
            let held;
            let value = match var {
                Var::Uri => Some(self.uri.as_bytes()),
                Var::RequestMethod => Some(self.method.as_bytes()),
                Var::RequestUri => Some(self.target),
                Var::Request => {
                    out.extend_from_slice(self.method.as_bytes());
                    out.push(b' ');
                    escaped(self.target, escape, out);
                    out.push(b' ');
                    Some(self.version.as_bytes())
                }
                Var::Host => Some(self.host.as_bytes()),
                Var::Http(name) if name.eq_ignore_ascii_case("referer") => self.referer,
                Var::Http(name) if name.eq_ignore_ascii_case("user-agent") => self.agent,
                Var::Http(name) if name.eq_ignore_ascii_case("x-forwarded-for") => self.forwarded,
                Var::Http(name) if name.eq_ignore_ascii_case("host") => Some(self.host_line),
                Var::RemoteUser | Var::GzipRatio | Var::Http(_) => None,
                Var::ServerName => Some(self.server_name.as_bytes()),
                Var::ServerProtocol => Some(self.version.as_bytes()),
                Var::Scheme => Some(if self.tls { &b"https"[..] } else { b"http" }),
                Var::UpstreamAddr => self.passed.map(|p| p.addr.as_bytes()),
                Var::User(name) | Var::Set(name, _) => match self.passed.and_then(|p| p.kept.iter().rfind(|k| k.0 == name)) {
                    Some((_, value)) => { held = bytes(value); Some(&held[..]) }
                    None => None,
                },
                Var::UpstreamStatus | Var::UpstreamTime(_) | Var::UpstreamBytes(_) if self.passed.is_none() => None,
                _ => { self.number(var, &now, out); continue }
            };
            match (value, escape) {
                (Some(value), _) => escaped(value, escape, out),
                (None, Escape::Default) => out.push(b'-'),
                (None, _) => {}
            }
        }
    }

    fn number(&self, var: &Var, now: &Now, out: &mut Vec<u8>) {
        let _ = match var {
            Var::Status => write!(out, "{:03}", self.status),
            Var::RequestLength => write!(out, "{}", self.length),
            Var::BytesSent => write!(out, "{}", self.bytes),
            Var::BodyBytesSent => write!(out, "{}", self.body),
            Var::RemoteAddr => write!(out, "{}", self.peer.ip()),
            Var::RemotePort => if self.peer.port() == 0 { Ok(()) } else { write!(out, "{}", self.peer.port()) },
            Var::ServerAddr => write!(out, "{}", self.local.ip()),
            Var::ServerPort => if self.local.port() == 0 { Ok(()) } else { write!(out, "{}", self.local.port()) },
            Var::UpstreamStatus => write!(out, "{}", self.passed.map_or(0, |p| p.status)),
            Var::UpstreamTime(i) => write!(out, "{}", seconds(self.passed.map_or(Default::default(), |p| p.times[*i]))),
            Var::UpstreamBytes(i) => write!(out, "{}", self.passed.map_or(0, |p| p.bytes[*i])),
            Var::Connection => write!(out, "{}", self.number),
            Var::ConnectionRequests => write!(out, "{}", self.requests),
            Var::RequestTime => write!(out, "{}", seconds(crate::clock::tick_instant().saturating_duration_since(self.started.instant()))),
            Var::Msec => { let now = now.get(); write!(out, "{}.{:03}", now.timestamp(), now.timestamp_subsec_millis()) }
            _ => { now.with_text(matches!(var, Var::TimeIso8601), |text| out.extend_from_slice(text)); Ok(()) }
        };
    }
}

fn escaped(value: &[u8], escape: Escape, out: &mut Vec<u8>) {
    let same = |&b: &u8| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\';
    match escape {
        Escape::Default if !value.iter().all(same) => value.iter().for_each(|&b| escape_default(b, out)),
        Escape::Json if !value.iter().all(same) => value.iter().for_each(|&b| escape_json(b, out)),
        _ => out.extend_from_slice(value),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    trait Logged { fn logged(&self, r: &Request, s: &Sent, escape: Escape) -> Vec<u8>; }

    impl Logged for Template {
        fn logged(&self, r: &Request, s: &Sent, escape: Escape) -> Vec<u8> {
            let mut out = Vec::new();
            self.log_line(r, s, escape, &mut out);
            out
        }
    }

    #[test]
    fn lines_are_found_by_name_whatever_their_number() {
        let mut head = Head::with_room(0);
        for i in 0..20 { head.push(if i % 9 == 0 { "X-One" } else { "Other" }, &i.to_string()); }
        head.push(&"n".repeat(37), "long");
        let pairs = Lines::from(vec![("a".to_string(), "1".to_string()), ("A".to_string(), "2".to_string())]);
        let head = Lines::from(head);
        assert_eq!(head.named("x-one").collect::<Vec<_>>(), ["0", "9", "18"]);
        assert_eq!(head.named("OTHER").next_back(), Some("19"));
        assert_eq!(head.named(&"N".repeat(37)).next(), Some("long"));
        assert_eq!((head.named("x-two").next(), head.named("x").next(), Lines::default().named("a").next()), (None, None, None));
        assert_eq!(pairs.named("a").collect::<Vec<_>>(), ["1", "2"]);
    }

    #[test]
    fn a_kept_value_is_hidden_until_the_next_request_sets_it() {
        let (one, two) = (Arc::new(Tables::default()), Arc::new(Tables::default()));
        let config = Arc::new(crate::conf::build(&crate::config::parse("events { } http { server { } }", std::path::Path::new("t"), &crate::disk::Disk).unwrap(), &std::env::temp_dir()).unwrap());
        let mut shared = Shared::default();
        shared.begin(&config, 7, Some(3), true, Lent::default());
        shared.tables.set(Some(&one));
        shared.tables.set(Some(&one));
        shared.uninitialized.set(Some(&Vec::new()));
        shared.vars.borrow_mut().put("a", "b".into());
        assert_eq!(Arc::strong_count(&one), 2);
        shared.next();
        assert_eq!((shared.number, shared.fd, shared.nodelay.get()), (0, None, false));
        assert!(shared.config.get().is_none() && Arc::strong_count(&config) == 1);
        shared.begin(&config, 8, Some(4), true, Lent::default());
        assert!(shared.tables.get().is_none() && shared.uninitialized.get().is_none() && *shared.vars.borrow() == Vars::default());
        assert_eq!((shared.number, shared.fd, shared.nodelay.get()), (8, Some(4), true));
        assert!(Arc::ptr_eq(shared.config.get().unwrap(), &config) && Arc::strong_count(&config) == 2);
        shared.tables.set(Some(&one));
        assert!(Arc::ptr_eq(&shared.tables.get().unwrap(), &one) && Arc::strong_count(&one) == 2);
        shared.tables.set(Some(&two));
        assert!(Arc::ptr_eq(&shared.tables.get().unwrap(), &two) && Arc::strong_count(&one) == 1);
        shared.tables.set(None);
        assert!(shared.tables.get().is_none());
    }

    #[test]
    fn nothing_of_a_request_is_left_for_the_next() {
        let mut shared = Shared::default();
        let fresh = format!("{shared:?}");
        (shared.number, shared.fd, shared.updater, shared.updated, shared.subrequest, shared.depth) = (7, Some(3), true, Some(1), true, 1);
        shared.limit_rate.set(5);
        shared.steps.set(1);
        shared.err_status.set(502);
        shared.scripted.set(Some((Some(1), true)));
        shared.moves.set(1);
        for flag in [&shared.nodelay, &shared.rewritten, &shared.prefix_lost, &shared.root_tested, &shared.unlocated, &shared.internal, &shared.body_read, &shared.body_taken, &shared.discarded, &shared.timedout, &shared.reset_timedout, &shared.accessed, &shared.server_scripted] { flag.set(true); }
        shared.vars.borrow_mut().put("a", "b".into());
        shared.geo.borrow_mut().push((1, "g".into()));
        shared.trailers.borrow_mut().push(("t".into(), "v".into()));
        shared.warned.borrow_mut().push("w".into());
        for cell in [&shared.counted.req, &shared.counted.conn] { cell.set("PASSED").unwrap(); }
        shared.unparsed.set("/u".into()).unwrap();
        shared.completion.set(true).unwrap();
        shared.realip.set((([127, 0, 0, 1], 1).into(), ([127, 0, 0, 1], 2).into())).unwrap();
        shared.client[0].set(Some(([127, 0, 0, 1], 1).into()));
        shared.id.set("i".into()).unwrap();
        shared.held.borrow_mut().clear();
        (*shared.cache_status.borrow_mut(), *shared.files.borrow_mut(), *shared.gzip.borrow_mut()) = (Some("HIT"), Some(Files::default()), Some((1, 2)));
        (*shared.secure_link_expires.borrow_mut(), *shared.slice_range.borrow_mut()) = (Some(vec![1]), Some("r".into()));
        *shared.limited.borrow_mut() = Some(Box::default());
        shared.next();
        assert_eq!(format!("{shared:?}"), fresh);
        shared.vars.borrow_mut().capture(1, [None].into_iter(), |_| "c".into());
        shared.next();
        assert_eq!(format!("{shared:?}"), fresh);
    }

    #[test]
    fn request_time_counts_whole_milliseconds_only() {
        let at = |us: u64| seconds(std::time::Duration::from_micros(us));
        assert_eq!([at(0), at(500), at(999), at(1000), at(1999), at(61_234_567)], ["0.000", "0.000", "0.000", "0.001", "0.001", "61.234"]);
    }

    #[test]
    fn request_time_in_one_poll_is_zero_after_a_busy_wait() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (now, later) = crate::clock::block_on(&runtime, async {
            crate::clock::spawn_local(async {
                let t = Template::parse("$request_time").unwrap();
                let r = Request { started: crate::clock::Stamp::now(), ..request() };
                let start = Instant::now();
                while start.elapsed() < std::time::Duration::from_millis(30) { std::hint::spin_loop() }
                let now = t.render(&r, &Sent::default());
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                (now, t.render(&r, &Sent::default()))
            }).await.unwrap()
        });
        assert_eq!(now, "0.000");
        assert!(later.as_str() >= "0.029" && later.as_str() < "1.000", "{later}");
    }

    #[test]
    fn connection_time_in_one_poll_is_zero_after_a_busy_wait() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (now, later) = crate::clock::block_on(&runtime, async {
            crate::clock::spawn_local(async {
                let t = Template::parse("$connection_time").unwrap();
                let r = Request { connected: crate::clock::tick_instant(), ..request() };
                let start = Instant::now();
                while start.elapsed() < std::time::Duration::from_millis(30) { std::hint::spin_loop() }
                let now = t.render(&r, &Sent::default());
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                (now, t.render(&r, &Sent::default()))
            }).await.unwrap()
        });
        assert_eq!(now, "0.000");
        assert!(later.as_str() >= "0.029" && later.as_str() < "1.000", "{later}");
    }

    #[test]
    fn request_time_is_zero_when_the_start_is_ahead() {
        let t = Template::parse("$request_time").unwrap();
        assert_eq!(t.render(&Request { started: { let s = crate::clock::Stamp::now(); crate::clock::Stamp { tick_ms: s.tick_ms + 5000, ..s } }, ..request() }, &Sent::default()), "0.000");
    }

    #[test]
    fn date_time_local_and_msec_in_one_poll_keep_one_second_over_a_boundary() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (second, date, local, msec, real) = crate::clock::block_on(&runtime, async {
            crate::clock::spawn_local(async {
                let second = crate::clock::seconds();
                while chrono::Utc::now().timestamp() <= second { std::hint::spin_loop() }
                let mut date = String::new();
                crate::clock::date(|d| date += d);
                let render = |t: &str| Template::parse(t).unwrap().render(&request(), &Sent::default());
                (second, date, render("$time_local"), render("$msec"), chrono::Utc::now().timestamp())
            }).await.unwrap()
        });
        assert!(real > second);
        assert_eq!(crate::expires::http_time(&date), Some(second), "{date}");
        assert_eq!(DateTime::parse_from_str(&local, "%d/%b/%Y:%H:%M:%S %z").unwrap().timestamp(), second, "{local}");
        assert_eq!(msec.split('.').next().unwrap().parse::<i64>().unwrap(), second, "{msec}");
    }

    pub(crate) fn request() -> Request {
        Request {
            method: "GET".into(),
            uri: "/a".into(),
            target: "/a?b".into(),
            line: "GET /a?b HTTP/1.0".into(),
            headers: vec![("User-Agent".into(), "x\"y".into())].into(),
            host: None,
            server_name: "localhost".into(),
            peer: Cell::new("127.0.0.1:1234".parse().unwrap()),
            local: "127.0.0.1:8080".parse().unwrap(),
            started: crate::clock::Stamp::now(),
            pipelined: true,
            connected: Instant::now(),
            requests: 2,
            length: 39,
            body: b"xy".to_vec().into(),
            body_file: None,
            upstream_past: None,
            upstream: Lines::default(),
            captures: Vec::new(),
            shared: Default::default(),
            ssl: None,
        }
    }

    #[test]
    fn prefixed_variables_that_set_assigns() {
        let mut names = Names::default();
        add_user(&mut names.user, "http_x_set_test");
        assert!(changeable(&names, "http_x_set_test"));
        assert!(!changeable(&names, "http_x_unset_test") && !changeable(&names, "uri") && !changeable(&names, "content_type"));
        let mut r = request();
        r.headers.push(("X-Set-Test".into(), "own".into()));
        let t = Template::parse_in(&names, "[$http_x_set_test]").unwrap();
        assert_eq!(t.render(&r, &Sent::default()), "[own]");
        r.set_var("http_x_set_test", "set".into());
        assert_eq!(t.render(&r, &Sent::default()), "[set]");
    }

    #[test]
    fn captures_are_kept_until_the_next_regular_expression() {
        let r = request();
        let shown = |text: &str| Template::parse(text).unwrap().render(&r, &Sent::default());
        let get = |name: &str| r.shared.vars.borrow().get(name).map(str::to_string);
        let run = |pattern: &str, subject: &str| {
            let re = Regex::new(pattern, false).unwrap();
            r.set_captures(&re, &re.captures(subject, &Default::default()).unwrap().unwrap());
        };
        r.set_var("n", "before".into());
        run("(?<n>a)(x)?(b)()()()()()()(c)", "-abc-");
        assert_eq!(["0", "1", "2", "3", "10", "n"].map(|n| get(n).unwrap()), ["abc", "a", "", "b", "c", "a"]);
        assert_eq!(["11", "01", "", "99999999999999999999999"].map(get), [None, None, None, None]);
        r.set_var("1", "set".into());
        assert_eq!(get("1").as_deref(), Some("set"));
        run("(z)", "yz");
        assert_eq!((shown("$1"), get("2"), get("n").as_deref()), ("z".into(), None, Some("a")));
        r.clear_captures();
        assert_eq!((get("0"), get("1"), get("n").as_deref()), (None, None, Some("a")));
        let re = twinx_engine::pattern::bytes_regex("^/(.)(?<m>.*)$", false).unwrap();
        r.set_byte_captures(&re, &re.captures(b"/\xff\xc3\xa9", &Default::default()).unwrap().unwrap());
        assert_eq!(["1", "2", "m"].map(|n| bytes(&get(n).unwrap())), [&b"\xff"[..], b"\xc3\xa9", b"\xc3\xa9"]);
        assert_eq!(bytes(&Template::parse_with("$1-$m", |n| Ok(Var::User(n.into()))).unwrap().render(&r, &Sent::default())), b"\xff-\xc3\xa9");
    }

    #[test]
    fn content_length_of_a_chunked_body_once_read() {
        let t = Template::parse("[$content_length]").unwrap();
        let mut r = request();
        assert_eq!(t.render(&r, &Sent::default()), "[]");
        r.headers.push(("Transfer-Encoding".into(), "chunked".into()));
        assert_eq!(t.render(&r, &Sent::default()), "[]");
        r.shared.body_read.set(true);
        assert_eq!(t.render(&r, &Sent::default()), "[2]");
        r.body = Default::default();
        assert_eq!(t.render(&r, &Sent::default()), "[0]");
        let mut r = request();
        r.headers.push(("Content-Length".into(), "7".into()));
        assert_eq!(t.render(&r, &Sent::default()), "[7]");
    }

    #[test]
    fn a_value_written_straight_into_a_log_line_is_the_value_of_its_variable() {
        let mut odd = request();
        (odd.uri, odd.line, odd.host) = ("/\u{e9}\"\\\n".into(), text(b"GET /\xff\x01 HTTP/1.0"), Some("h\u{e9}".into()));
        odd.headers = vec![("X-A".into(), text(b"a\xffb\"")), ("X-B".into(), "1".into()), ("X-B".into(), "2".into()), ("Cookie".into(), "a=b".into()), ("Cookie".into(), "c=d".into()), ("X-C".into(), String::new())].into();
        odd.peer.set("[2001:db8::1]:5".parse().unwrap());
        let empty = Request { method: String::new(), uri: String::new(), target: String::new(), line: String::new(), ..request() };
        let (now, s) = (Now::default(), Sent { status: 7, bytes: 12, body: 3, ..Sent::default() });
        for r in [request(), odd, empty] {
            for name in ["uri", "request_method", "request", "host", "request_uri", "status", "request_length", "bytes_sent", "body_bytes_sent", "remote_addr", "time_local", "time_iso8601", "http_x_a", "http_x_b", "http_x_c", "http_cookie", "http_user_agent", "http_none", "remote_user"] {
                let var = Var::named(name).unwrap();
                for sent in [&s, &Sent::default()] {
                    for escape in [Escape::Default, Escape::Json, Escape::None] {
                        let (mut out, mut want) = (Vec::new(), Vec::new());
                        if !log(&var, &r, sent, &now, escape, &mut out) { assert!(out.is_empty(), "{name}"); continue }
                        for b in var.value(&r, sent, &now).unwrap_or_else(|| panic!("{name}")) {
                            match escape { Escape::Default => escape_default(b, &mut want), Escape::Json => escape_json(b, &mut want), Escape::None => want.push(b) }
                        }
                        assert_eq!(out, want, "{name}");
                    }
                }
            }
        }
    }

    #[test]
    fn connections_variables() {
        let t = Template::parse("$connections_active $connections_reading $connections_writing $connections_waiting").unwrap();
        assert!(t.render(&request(), &Sent::default()).split(' ').all(|n| n.parse::<u64>().is_ok()));
    }

    #[test]
    fn compiles_and_renders() {
        let t = Template::parse("$uri ${status}x $pipe $request_length $http_user_agent").unwrap();
        let s = Sent { status: 200, bytes: 10, body: 2, ..Sent::default() };
        assert_eq!(t.render(&request(), &s), "/a 200x p 39 x\"y");
        assert_eq!((t.fixed(), t.value(&request(), &s).as_ref()), (None, "/a 200x p 39 x\"y"));
        let fixed = Template::parse("ok").unwrap();
        assert_eq!((fixed.fixed(), fixed.value(&request(), &s).as_ref(), Template::default().fixed()), (Some("ok"), "ok", Some("")));
        assert_eq!(t.logged(&request(), &s, Escape::Default), b"/a 200x p 39 x\\x22y");
    }

    #[test]
    fn variables_of_files_and_the_request() {
        let r = request();
        let t = Template::parse("[$document_root][$request_filename][$realpath_root]").unwrap();
        assert_eq!(t.render(&r, &Sent::default()), "[][][]");
        *r.shared.files.borrow_mut() = Some(Files { root: "/no/such/root".into(), ..Files::default() });
        assert_eq!(t.render(&r, &Sent::default()), "[/no/such/root][/no/such/root/a][]");
        let alias = |alias_vars: Option<Template>, alias_len| Files { alias: Some("/al/".into()), alias_vars, alias_len, prefix: "/".into(), ..Files::default() };
        *r.shared.files.borrow_mut() = Some(alias(None, Some(1)));
        assert_eq!(t.render(&r, &Sent::default()), "[/al/][/al/a][]");
        *r.shared.files.borrow_mut() = Some(alias(None, None));
        assert_eq!(t.render(&r, &Sent::default()), "[/al/][/al/][]");
        *r.shared.files.borrow_mut() = Some(alias(Some(Template::parse("/x$uri").unwrap()), None));
        assert_eq!(t.render(&r, &Sent::default()), "[/x/a][/x/a][]");
        r.shared.rewritten.set(true);
        assert_eq!(t.render(&r, &Sent::default()), "[/x/a][][]");
        r.shared.rewritten.set(false);
        *r.shared.files.borrow_mut() = Some(Files { root: "/".into(), ..Files::default() });
        assert_eq!(Template::parse("$realpath_root").unwrap().render(&r, &Sent::default()), "/");
        *r.shared.files.borrow_mut() = Some(Files::default());
        assert_eq!(t.render(&r, &Sent::default()), "[][/a][/]");
        let fcgi = Template::parse("[$fastcgi_script_name][$fastcgi_path_info]").unwrap();
        assert_eq!(fcgi.render(&r, &Sent::default()), "[/a][]");
        let split = |uri: &str| {
            let mut r = r.clone();
            r.uri = uri.into();
            *r.shared.files.borrow_mut() = Some(Files { fastcgi_split: Regex::new(r"^(.+\.php)(/.+)$", false).ok(), fastcgi_index: Some("index.php".into()), ..Files::default() });
            fcgi.render(&r, &Sent::default())
        };
        assert_eq!(split("/info.php/extra/path"), "[/info.php][/extra/path]");
        assert_eq!(split("/index.php"), "[/index.php][]");
        assert_eq!(split("/dir/"), "[/dir/index.php][]");
        *r.shared.files.borrow_mut() = Some(Files { root: "/".into(), ..Files::default() });
        let t = Template::parse("$request_id $request_id").unwrap().render(&r, &Sent::default());
        assert!(t.len() == 65 && t[..32] == t[33..] && t[..32] != *request_id(), "{t}");
        let t = Template::parse("$is_args|$document_uri|$query_string|$request_completion|$proxy_protocol_addr|$tcpinfo_rtt").unwrap();
        assert_eq!(t.render(&r, &Sent { complete: true, ..Sent::default() }), "?|/a|b|OK||");
        assert_eq!(tcpinfo(-1, 0), None);
        assert!(!hostname().is_empty() && Template::parse("$nginx_version").unwrap().render(&r, &Sent::default()) == env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn not_found_variables() {
        let t = Template::parse("[$remote_user][$http_referer][$request_body_file]").unwrap();
        assert_eq!(t.render(&request(), &Sent::default()), "[][][]");
        assert_eq!(t.logged(&request(), &Sent::default(), Escape::Default), b"[-][-][-]");
        assert_eq!(t.logged(&request(), &Sent::default(), Escape::Json), b"[][][]");
        let t = Template::parse("$request_uri $request_body").unwrap();
        assert_eq!(t.render(&request(), &Sent::default()), "/a?b xy");
        assert_eq!(Template::parse("[$args]").unwrap().render(&request(), &Sent::default()), "[b]");
        let mut r = request();
        r.target = "/a?x=1&E=2".into();
        assert_eq!(Template::parse("[$arg_e][$arg_y]").unwrap().render(&r, &Sent::default()), "[2][]");
        r.redirect("/a?x=3".into(), "/a?x=3?x=4".into());
        assert_eq!(Template::parse("[$arg_x][$args]").unwrap().render(&r, &Sent::default()), "[4][x=4]");
        r.redirect("/a?x=3".into(), "/a?x=3".into());
        assert_eq!(Template::parse("[$arg_x][$args]").unwrap().render(&r, &Sent::default()), "[][]");
    }

    #[test]
    fn addresses_and_escaping() {
        let t = Template::parse("$remote_addr:$remote_port:$server_addr:$server_port|$binary_remote_addr|$http_x").unwrap();
        let mut r = request();
        r.headers = vec![("X".into(), "\"\\\n\x01\u{e9}".into())].into();
        assert_eq!(t.logged(&r, &Sent::default(), Escape::Default), b"127.0.0.1:1234:127.0.0.1:8080|\\x7F\\x00\\x00\\x01|\\x22\\x5C\\x0A\\x01\\xC3\\xA9");
        assert_eq!(t.logged(&r, &Sent::default(), Escape::Json), b"127.0.0.1:1234:127.0.0.1:8080|\x7F\\u0000\\u0000\\u0001|\\\"\\\\\\n\\u0001\xC3\xA9".as_slice());
        assert_eq!(t.logged(&r, &Sent::default(), Escape::None), b"127.0.0.1:1234:127.0.0.1:8080|\x7F\x00\x00\x01|\"\\\n\x01\xC3\xA9");
    }

    #[test]
    fn bytes_that_are_not_utf8() {
        let raw = b"/\xff\xfe?q=\xc3\xa9\xc3";
        assert_eq!(text(raw), "/\u{10ffff}\u{10fffe}?q=\u{e9}\u{10ffc3}");
        assert_eq!(bytes(&text(raw)), raw);
        assert_eq!((bytes("\u{10fffd}\u{10fe00}"), bytes("\u{e9}a")), ([&b"\xfd"[..], "\u{10fe00}".as_bytes()].concat(), "\u{e9}a".as_bytes().to_vec()));
        let mut r = request();
        r.target = text(raw);
        assert_eq!(Template::parse("$args").unwrap().logged(&r, &Sent::default(), Escape::Default), b"q=\\xC3\\xA9\\xC3");
        r.target = "/a?".into();
        assert_eq!(Template::parse("[$args]").unwrap().logged(&r, &Sent::default(), Escape::Default), b"[-]");
        r.redirect("/b".into(), "/b?".into());
        assert_eq!(Template::parse("[$args][$is_args]").unwrap().logged(&r, &Sent::default(), Escape::Default), b"[][]");
    }

    #[test]
    fn proxy_variables() {
        let t = Template::parse("$proxy_host|$proxy_port|$proxy_add_x_forwarded_for|$upstream_connect_time|$upstream_header_time").unwrap();
        let mut r = request();
        let s = Sent { proxy_host: Some(ProxyHost { host: "h:81".into(), ..ProxyHost::default() }), upstream_time: Some(vec![[Some(2), None, None], [Some(1001), Some(1002), None]]), ..Sent::default() };
        assert_eq!(t.render(&r, &s), "h:81|81|127.0.0.1|0.002, 1.001|-, 1.002");
        r.headers.push(("X-Forwarded-For".into(), "192.0.2.1".into()));
        let s = Sent { proxy_host: Some(ProxyHost { host: "u".into(), ..ProxyHost::default() }), ..Sent::default() };
        assert_eq!(t.render(&r, &s), "u|80|192.0.2.1, 127.0.0.1||");
    }

    #[test]
    fn http3_is_the_protocol_of_a_quic_connection() {
        let mut r = request();
        let http3 = |r: &Request| Template::parse("[$http3]").unwrap().render(r, &Sent::default());
        assert_eq!(http3(&r), "[]");
        for (alpn, expected) in [("h3", "[h3]"), ("hq-interop", "[hq]"), ("h2", "[]"), ("", "[]")] {
            r.ssl = Some(crate::tls::Session { alpn: alpn.into(), ..Default::default() }.into());
            assert_eq!(http3(&r), expected, "{alpn}");
        }
    }

    #[test]
    fn pid_and_upstream_addr() {
        let mut r = request();
        r.keep_states((Some("a".into()), None, None, None));
        let t = Template::parse("$pid|$upstream_addr").unwrap();
        assert_eq!(t.render(&r, &Sent::default()), format!("{}|a", std::process::id()));
        r.method = "PUT".into();
        assert_eq!(Template::parse("$request_method").unwrap().render(&r, &Sent::default()), "PUT");
        assert_eq!(Template::parse("$scheme://x").unwrap().render(&r, &Sent::default()), "http://x");
        r.line = "GET /a HTTP/2.0".into();
        assert_eq!(Template::parse("[$https][$http2][$server_protocol]").unwrap().render(&r, &Sent::default()), "[][h2c][HTTP/2.0]");
        r.line = "GET /a".into();
        assert_eq!(Template::parse("[$http2][$server_protocol]").unwrap().render(&r, &Sent::default()), "[][]");
        assert_eq!(t.render(&r, &Sent { upstream_addr: Some("b".into()), ..Sent::default() }), format!("{}|a : b", std::process::id()));
        r.keep_states((None, Some("404, 404".into()), None, None));
        assert_eq!(Template::parse("x${upstream_status}x").unwrap().render(&r, &Sent::default()), "x404, 404x");
        assert_eq!(Template::parse("$upstream_status").unwrap().render(&r, &Sent { upstream_status: Some("200".into()), ..Sent::default() }), "404, 404 : 200");
        let t = Template::parse("$upstream_response_time|$limit_rate").unwrap();
        assert_eq!(t.logged(&r, &Sent::default(), Escape::Default), b"-|0");
        r.shared.limit_rate.set(5);
        assert_eq!(t.render(&r, &Sent { upstream_time: Some(vec![[Some(1), None, Some(1)], [None, None, Some(2040)]]), ..Sent::default() }), "0.001, 2.040|5");
        let t = Template::parse("$upstream_response_length:$upstream_bytes_received:$upstream_bytes_sent").unwrap();
        assert_eq!(t.render(&r, &Sent { upstream_bytes: Some(vec![[0, 0, 0], [23, 68, 45]]), ..Sent::default() }), "0, 23:0, 68:0, 45");
    }

    #[test]
    fn what_earlier_upstreams_did_is_written_when_read() {
        const ALL: &str = "$upstream_addr|$upstream_status|$upstream_connect_time|$upstream_header_time|$upstream_response_time|$upstream_response_length|$upstream_bytes_received|$upstream_bytes_sent";
        let one = || Sent { upstream_addr: Some("a:1".into()), upstream_status: Some("200".into()), upstream_time: Some(vec![[Some(0), Some(12), Some(3456)]]), upstream_bytes: Some(vec![[5, 60, 70]]), ..Sent::default() };
        let several = || Sent {
            upstream_addr: Some("b:1, unix:/c".into()), upstream_status: Some("502, 404".into()),
            upstream_time: Some(vec![[None, None, Some(7)], [Some(1), Some(1000), None]]), upstream_bytes: Some(vec![[0, 0, 0], [8, 9, 10]]), ..Sent::default()
        };
        let t = Template::parse(ALL).unwrap();
        let after = |past: Vec<Sent>, now: Sent| {
            let mut r = request();
            past.into_iter().for_each(|s| keep(&mut r, s));
            assert_eq!(t.render(&r.clone(), &now), t.render(&r, &now));
            t.render(&r, &now)
        };
        for (past, now, expected) in [
            (vec![one()], Sent::default(), "a:1|200|0.000|0.012|3.456|5|60|70"), (vec![several()], Sent::default(), "b:1, unix:/c|502, 404|-, 0.001|-, 1.000|0.007, -|0, 8|0, 9|0, 10"), (vec![one()], several(), "a:1 : b:1, unix:/c|200 : 502, 404|0.000 : -, 0.001|0.012 : -, 1.000|3.456 : 0.007, -|5 : 0, 8|60 : 0, 9|70 : 0, 10"),
            (vec![several(), one()], one(), "b:1, unix:/c : a:1 : a:1|502, 404 : 200 : 200|-, 0.001 : 0.000 : 0.000|-, 1.000 : 0.012 : 0.012|0.007, - : 3.456 : 3.456|0, 8 : 5 : 5|0, 9 : 60 : 60|0, 10 : 70 : 70"), (vec![Sent { upstream_addr: Some("n".into()), ..Sent::default() }, one()], Sent::default(), "n : a:1|200|0.000|0.012|3.456|5|60|70"),
        ] {
            assert_eq!(after(past, now), expected);
        }
    }

    fn keep(r: &mut Request, s: Sent) { r.keep_states((s.upstream_addr, s.upstream_status, s.upstream_time, s.upstream_bytes)) }

    #[test]
    fn request_port() {
        let t = Template::parse("[$is_request_port$request_port]").unwrap();
        let port = |line: &str, host: &str| {
            let mut r = request();
            r.line = line.into();
            r.headers = vec![("Host".into(), host.into())].into();
            t.render(&r, &Sent::default())
        };
        assert_eq!(port("GET / HTTP/1.0", "a"), "[]");
        assert_eq!(port("GET / HTTP/1.0", "a:81"), "[:81]");
        assert_eq!(port("GET / HTTP/1.0", "[::1]:82"), "[:82]");
        assert_eq!(port("GET http://a:83/x HTTP/1.0", "a:9"), "[:83]");
        assert_eq!(port("GET http://[::1] HTTP/1.0", "a:9"), "[]");
        assert_eq!(Template::parse("[$request_port]").unwrap().render(&request(), &Sent::default()), "[]");
    }

    #[test]
    fn errors() {
        assert_eq!(Template::parse("$nope").unwrap_err(), "unknown \"nope\" variable");
        assert_eq!(Template::parse("a $").unwrap_err(), "invalid variable name");
        assert_eq!(Template::parse("${uri").unwrap_err(), "the closing bracket in \"uri\" variable is missing");
    }

    #[test]
    fn variables_of_nginx_that_twinx_does_not_provide() {
        let parse = |s: &str| {
            let names = Names { analyzing: true, ..Default::default() };
            (Template::parse_in(&names, s), std::mem::take(&mut *names.unprovided.lock().unwrap()))
        };
        let (t, taken) = parse("$upstream_cache_last_modified $upstream_cache_etag $grpc_internal_trailers $upstream_cache_etag");
        assert_eq!(t.unwrap().render(&request(), &Sent::default()), "   ");
        assert_eq!(taken, ["upstream_cache_last_modified", "upstream_cache_etag", "grpc_internal_trailers"]);
        let (t, taken) = parse("$uri $sent_http_x_foo $upstream_http_x");
        assert!(t.is_ok() && taken.is_empty(), "{taken:?}");
        assert_eq!(parse("$upstream_cache_last_modified$nope").0.unwrap_err(), "unknown \"nope\" variable");
        assert_eq!(Template::parse("$upstream_cache_last_modified").unwrap_err(), "unknown \"upstream_cache_last_modified\" variable");
        assert!(Template::parse("$upstream_cache_etag").is_err());
        assert!(Template::parse_named(&Names { analyzing: true, ..Default::default() }, "$upstream_cache_etag").is_ok());
        assert!(Template::parse_in(&Names::default(), "$upstream_cache_etag").is_err());
    }

    #[test]
    fn nginx_has_its_variables_by_protocol() {
        for name in ["fastcgi_script_name", "date_gmt", "geoip_country_code", "upstream_cookie_x", "sent_http_x_foo"] {
            assert!(nginx_has(name, "http"), "{name}");
        }
        for name in ["bytes_received", "geoip_country_code", "proxy_protocol_tlv_x", "upstream_addr"] {
            assert!(nginx_has(name, "stream"), "{name}");
        }
        for name in ["fastcgi_script_name", "http_host", "request_uri"] {
            assert!(!nginx_has(name, "stream"), "{name}");
        }
        assert!(!nginx_has("bytes_received", "http"));
        assert!(!nginx_has("nope", "http") && !nginx_has("nope", "stream"));
        assert!(nginx_has("arg_", "http"));
    }

    #[test]
    fn headers_cookies_and_users() {
        let mut r = request();
        let h = |n: &str, v: &str| (n.to_string(), v.to_string());
        r.headers = vec![h("Cookie", "foo=1, qux=0; bar = 2"), h("cookie", "a; a=1; x=3"), h("X", "a"), h("x", "b"), h("Authorization", "basic dXNlcjpzZWNyZXQ=")].into();
        let s = Sent { headers: vec![("L".into(), "1".into()), ("L".into(), "2".into())], upstream: vec![h("Set-Cookie", "s = 5; path=/"), h("Set-Cookie", "t")].into(), trailers: vec![h("T", "x")], ..Sent::default() };
        let t = Template::parse("$http_cookie|$http_x|$cookie_foo|$cookie_bar|[$cookie_qux]|[$cookie_a]|$cookie_x|$sent_http_l|$sent_trailer_t|$upstream_cookie_s|[$upstream_cookie_t]|$remote_user").unwrap();
        assert_eq!(t.render(&r, &s), "foo=1, qux=0; bar = 2; a; a=1; x=3|a, b|1, qux=0|2|[]|[]|3|1, 2|x|5|[]|user");
        assert_eq!(Template::parse("$upstream_http_set_cookie").unwrap().render(&r, &s), "s = 5; path=/, t");
        for (auth, user) in [("Basic dXNlcg==", None), ("Basic OnB3", None), ("Basic a", None), ("Basic !!!!", None), ("Basic ", None), ("Digest x", None), ("Basic dTpw", Some("u"))] {
            r.headers = vec![h("Authorization", auth)].into();
            assert_eq!(basic_user(&r).as_deref(), user, "{auth}");
        }
    }

    #[test]
    fn sent_connection_is_the_one_answered() {
        let (r, t) = (request(), Template::parse("$sent_http_connection").unwrap());
        let h: Vec<Field> = vec![("Connection".into(), "x".into())];
        assert_eq!(t.render(&r, &Sent { connection: Some("upgrade"), headers: h.clone(), ..Sent::default() }), "upgrade");
        assert_eq!(t.render(&r, &Sent { headers: h, ..Sent::default() }), "x");
        assert_eq!(t.render(&r, &Sent::default()), "");
    }

    #[test]
    fn connection_variables() {
        let t = Template::parse("$connection:$connection_requests:$connection_time").unwrap();
        let r = Request { shared: std::rc::Rc::new(Shared { number: 7, ..Default::default() }), ..request() };
        assert!(t.render(&r, &Sent::default()).starts_with("7:2:0."));
    }

    #[test]
    fn times() {
        let t = Template::parse("$msec|$time_iso8601|$time_local").unwrap();
        let line = t.render(&request(), &Sent::default());
        let parts: Vec<&str> = line.split('|').collect();
        assert!(parts[0].contains('.') && parts[1].contains('T') && parts[2].contains('/'));
    }

    #[test]
    fn times_of_another_second_are_formatted_again() {
        let at = |t: i64| Now(OnceCell::from(DateTime::from_timestamp(t, 0).unwrap().with_timezone(&Local)));
        for t in [1_700_000_000, 1_700_000_000, 1_700_000_001, 1_700_003_600, 1_700_000_000] {
            let now = at(t);
            assert_eq!(now.text(false), now.get().format("%d/%b/%Y:%H:%M:%S %z").to_string().into_bytes());
            assert_eq!(now.text(true), now.get().format("%Y-%m-%dT%H:%M:%S%:z").to_string().into_bytes());
        }
    }

    #[test]
    fn variables_of_what_ended() {
        let r = request();
        let t = Template::parse("[$request_completion]").unwrap();
        assert_eq!(t.render(&r, &Sent::default()), "[]");
        assert_eq!(t.render(&r, &Sent { complete: true, ..Sent::default() }), "[]");
        let t = Template::parse("[$gzip_ratio][$upstream_trailer_x_a]").unwrap();
        assert_eq!(t.logged(&r, &Sent::default(), Escape::Default), b"[-][-]");
        *r.shared.gzip.borrow_mut() = Some((800, 44));
        r.shared.trailers.borrow_mut().push(("X-A".into(), "b".into()));
        assert_eq!(t.render(&r, &Sent::default()), "[18.18][b]");
        assert_eq!([(1000, 3), (2000, 1001), (1999, 1000), (1, 0), (2, 3)].map(ratio), [Some("333.33".into()), Some("2.00".into()), Some("2.00".into()), None, Some("0.67".into())]);
    }

    #[test]
    fn variables_of_a_request_not_read() {
        let r = Request { method: String::new(), target: String::new(), uri: String::new(), ..request() };
        let t = Template::parse("$request_method $request_uri $uri").unwrap();
        assert_eq!(t.logged(&r, &Sent::default(), Escape::Default), b"- - -");
        let r = Request { target: String::new(), uri: String::new(), ..request() };
        assert_eq!(t.logged(&r, &Sent::default(), Escape::Default), b"GET - ");
    }
}
