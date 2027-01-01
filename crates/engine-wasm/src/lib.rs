use core::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use twinx_engine::addr::Socket;
use twinx_engine::conf;
use twinx_engine::conf::mail::MailRead;
use twinx_engine::conf::stream::StreamRead;
use twinx_engine::config::{self, Directive, Files, Note};
use twinx_engine::explain::{self, Ask, Chosen, Connect, Setting, Taken};
use twinx_engine::follow::{self, Answer, Step};
use twinx_engine::location::error_page_for;
use twinx_engine::server_name::ServerName;
use twinx_engine::script;
use twinx_engine::host::Host;
use twinx_engine::nginx_directives::{Args, Context};
use twinx_engine::nginx_version::{self, NginxVersion, VERSIONS};
use twinx_engine::report::{self, Analysis, Said};
use wasm_bindgen::prelude::*;

pub const NGINX_VERSION: &str = "1.30.6";

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
export type Files = Record<string, string | Uint8Array | number[]>;

export interface CheckHost {
  mtimes?: Record<string, number> | null;
  control_api?: boolean | null;
  bpf?: boolean | null;
  taken?: number[] | null;
  unresolved?: string[] | null;
  missing_dirs?: string[] | null;
  hostname?: string | null;
  globals?: string | null;
}

export interface ExplainHost {
  mtimes?: Record<string, number> | null;
  hostname?: string | null;
}

export interface Place {
  file: string | null;
  line: number | null;
}

export interface Message extends Place {
  message: string;
}

export interface Directive {
  name: string;
  args: string[];
  block: Directive[] | null;
  at: Place;
}

export type ParseAnswer = { directives: Directive[] } | { error: Message };

export interface CheckAnswer {
  error: Message | null;
  notes: Message[];
  warnings: Message[];
  ignored: Message[];
  conflicts: Message[];
  advice: Message[];
  start: Message[];
  refused: boolean;
  wrapped: boolean;
}

export type ExplainRequest = HttpRequest | StreamRequest | MailRequest;

export interface HttpRequest {
  scheme: "http" | "https";
  host: string;
  port?: number | null;
  unix?: string | null;
  method: string;
  path: string;
  headers?: Record<string, string | null> | null;
  version?: "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0" | "HTTP/3" | "HTTP/3.0";
  host_header?: boolean;
  authority?: string;
  files?: string[] | null;
  sni?: string | null;
  resumed_hostname?: string | null;
  client?: string | null;
}

export interface StreamRequest {
  scheme: "stream";
  host: string;
  port: number;
  unix?: string | null;
  sni?: string | null;
  udp?: boolean;
  client?: string | null;
}

export interface MailRequest {
  scheme: "mail";
  host: string;
  port: number;
}

export interface Setting extends Place {
  name: string;
  value: string;
}

export interface ExplainServer extends Place {
  reason: "exact" | "wildcard" | "regex" | "default_server" | "first";
  name: string | null;
  address: string | null;
  default_at: Place | null;
}

export interface ExplainLocation extends Place {
  reason: "exact" | "prefix" | "prefix_no_regex" | "regex" | "named" | "predicate";
  args: string[];
  adds_slash: boolean;
}

export interface ExplainAnswer {
  error: Message | null;
  notes: Message[];
  handshake: "unrecognized_name" | "access_denied" | "no_application_protocol" | null;
  status: number | null;
  server: ExplainServer | null;
  location: ExplainLocation | null;
  settings: Setting[];
  not_evaluated: Setting[];
  steps: string[];
  answer: Followed | null;
  may_differ: boolean;
}

export interface Followed {
  status: number | null;
  text: string | null;
  location: string | null;
}

export interface NginxDirective {
  name: string;
  module: string;
  contexts: string[];
  args: string;
  block: boolean;
}

export interface NginxVariable {
  name: string;
  protocol: string;
  module: string;
  prefix: boolean;
}

export interface NginxMinor {
  minor: string;
  tag: string;
}

export interface Version {
  engine: string;
  nginx: string;
  versions: NginxMinor[];
  default: string;
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = JSON, js_name = stringify)]
    fn json_stringify(value: &JsValue) -> JsValue;
    #[wasm_bindgen(catch, js_namespace = JSON, js_name = stringify)]
    fn json_stringify_any(value: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_namespace = JSON, js_name = parse)]
    fn json_parse(text: &str) -> JsValue;
}

#[wasm_bindgen(unchecked_return_type = "ParseAnswer")]
pub fn parse(#[wasm_bindgen(unchecked_param_type = "Files")] files: JsValue, main: &str, nginx: Option<String>) -> JsValue {
    let text = json_stringify(&files).as_string().unwrap_or_default();
    json_parse(&at_nginx(nginx.as_deref(), |e| error_json(&Said { message: e, at: None }), || parse_json(&text, main)))
}

fn host_text(host: Option<JsValue>) -> String {
    host.filter(|h| !h.is_null()).map_or("{}".into(), |h| json_stringify_any(&h).ok().and_then(|v| v.as_string()).unwrap_or_default())
}

#[wasm_bindgen(unchecked_return_type = "CheckAnswer")]
pub fn check(#[wasm_bindgen(unchecked_param_type = "Files")] files: JsValue, main: &str, #[wasm_bindgen(unchecked_optional_param_type = "string | null")] nginx: Option<String>, #[wasm_bindgen(unchecked_optional_param_type = "boolean | null")] whole: Option<bool>, #[wasm_bindgen(unchecked_optional_param_type = "CheckHost | null")] host: Option<JsValue>) -> JsValue {
    let text = json_stringify(&files).as_string().unwrap_or_default();
    let host = host_text(host);
    json_parse(&at_nginx(nginx.as_deref(), check_failed, || check_json_given(&text, main, whole.unwrap_or(false), &host)))
}

#[wasm_bindgen(unchecked_return_type = "ExplainAnswer")]
pub fn explain(#[wasm_bindgen(unchecked_param_type = "Files")] files: JsValue, main: &str, #[wasm_bindgen(unchecked_param_type = "ExplainRequest")] request: JsValue, #[wasm_bindgen(unchecked_optional_param_type = "string | null")] nginx: Option<String>, #[wasm_bindgen(unchecked_optional_param_type = "ExplainHost | null")] host: Option<JsValue>) -> JsValue {
    let text = json_stringify(&files).as_string().unwrap_or_default();
    let request = json_stringify_any(&request).ok().and_then(|v| v.as_string()).unwrap_or_default();
    let host = host_text(host);
    json_parse(&at_nginx(nginx.as_deref(), explain_failed, || explain_json_given(&text, main, &request, &host)))
}

#[wasm_bindgen(unchecked_return_type = "NginxDirective[]")]
pub fn directives(nginx: Option<String>) -> JsValue {
    json_parse(&at_nginx(nginx.as_deref(), no_rows, directives_json))
}

#[wasm_bindgen(unchecked_return_type = "NginxVariable[]")]
pub fn variables(nginx: Option<String>) -> JsValue {
    json_parse(&at_nginx(nginx.as_deref(), no_rows, variables_json))
}

#[wasm_bindgen(unchecked_return_type = "Version")]
pub fn version() -> JsValue {
    json_parse(&version_json())
}

pub const MAX_OPEN_FILES: usize = 128;

pub const MAX_NESTED: usize = 32;

pub const MAX_TEXT: usize = 4 << 20;

const READ_COST: usize = 64;

const IMAGE_PREFIX: &str = "/etc/nginx";

const NOT_HOST: &str = "host must be an object with perhaps mtimes, an object that maps paths to whole seconds since 1970, control_api and bpf, each true or false, taken, an array of port numbers, unresolved, an array of host names, missing_dirs, an array of paths, hostname, the host name of the server, and globals, the text given to nginx -g";

const NOT_EXPLAIN_HOST: &str = "host must be an object with perhaps mtimes, an object that maps paths to whole seconds since 1970, and hostname, the host name of the server";

const NOT_FILES: &str = "files must be an object that maps paths to text or bytes";

fn plain(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => { parts.pop(); }
            ".." if rooted => {}
            _ => parts.push(part),
        }
    }
    let end = if !parts.is_empty() && matches!(path.rsplit('/').next(), Some("" | "." | "..")) { "/" } else { "" };
    format!("{}{}{end}", if rooted { "/" } else { "" }, parts.join("/"))
}

struct Named<T> {
    given: BTreeMap<String, T>,
    plain: BTreeMap<String, String>,
}

impl<T> Named<T> {
    fn new(given: BTreeMap<String, T>) -> Named<T> {
        let mut names = BTreeMap::new();
        for key in given.keys() { names.entry(plain(key)).or_insert_with(|| key.clone()); }
        Named { given, plain: names }
    }

    fn get(&self, path: &str) -> Option<&T> {
        self.given.get(path).or_else(|| self.given.get(self.plain.get(&plain(path))?))
    }

    fn under(&self, dir: &str) -> impl Iterator<Item = &str> {
        let dir = plain(dir);
        self.plain.range(dir.clone()..).map_while(move |(k, _)| k.strip_prefix(&dir).map(|rest| (dir.is_empty(), rest))).filter(|(top, rest)| !(*top && rest.starts_with('/'))).map(|(_, rest)| rest)
    }
}

pub struct MapFiles {
    files: Named<Vec<u8>>,
    mtimes: Named<i64>,
    whole: bool,
    arch: Option<String>,
    open: Cell<usize>,
    left: Cell<usize>,
}

impl MapFiles {
    pub fn new(files: BTreeMap<String, Vec<u8>>) -> MapFiles {
        MapFiles { files: Named::new(files), mtimes: Named::new(BTreeMap::new()), whole: false, arch: None, open: Cell::new(0), left: Cell::new(MAX_TEXT) }
    }

    pub fn whole(files: BTreeMap<String, Vec<u8>>) -> MapFiles {
        MapFiles { whole: true, ..MapFiles::new(files) }
    }

    pub fn timed(self, mtimes: BTreeMap<String, i64>) -> MapFiles {
        MapFiles { mtimes: Named::new(mtimes), ..self }
    }

    pub fn arched(self, arch: Option<String>) -> MapFiles {
        MapFiles { arch, ..self }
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
        match self.files.get(&key) {
            Some(text) => {
                let left = self.left.get().checked_sub(text.len().saturating_add(READ_COST)).ok_or_else(|| format!("the configuration with \"{key}\" {}", config::TOO_LARGE))?;
                self.left.set(left);
                Ok((text.clone(), open))
            }
            None => Err(format!("file \"{key}\" was not given")),
        }
    }

    fn bytes(&self, path: &Path, limit: Option<u64>) -> Result<Vec<u8>, config::Unread> {
        let _open = OpenFile::open(&self.open).ok_or_else(|| config::Unread::Open(24, "Too many open files".into()))?;
        let text = self.files.get(&path.to_string_lossy()).ok_or_else(|| match self.is_dir(path) { Ok(true) => config::Unread::Read(21, "Is a directory".into()), _ => config::Unread::NotGiven })?;
        Ok(config::first(text.clone(), limit))
    }

    fn glob(&self, pattern: &Path) -> Option<Vec<PathBuf>> {
        let pattern = pattern.to_str()?;
        let last = pattern.split('/').count() - 1;
        let mut found = vec![String::new()];
        for (i, part) in pattern.split('/').enumerate() {
            let end = if i == last { "" } else { "/" };
            if !part.contains(['*', '?', '[', '\\']) {
                for name in &mut found { name.push_str(part); name.push_str(end); }
                continue;
            }
            found = found.iter().flat_map(|name| {
                let mut matched: Vec<&str> = self.files.under(name).filter_map(|rest| match rest.split_once('/') {
                    Some((dir, _)) if i < last => Some(dir),
                    None if i == last => Some(rest),
                    _ => None,
                }).filter(|n| glob_match(part, n)).collect();
                matched.dedup();
                matched.into_iter().map(move |n| format!("{name}{n}{end}"))
            }).collect();
        }
        found.retain(|name| self.files.get(name).is_some());
        found.sort();
        Some(found.into_iter().map(PathBuf::from).collect())
    }

    fn is_dir(&self, path: &Path) -> Result<bool, config::Unread> {
        let key = path.to_string_lossy();
        if self.files.get(&key).is_some() { Ok(false) } else if self.files.under(&format!("{key}/")).next().is_some() { Ok(true) } else { Err(config::Unread::NotGiven) }
    }

    fn complete(&self) -> bool { false }

    fn whole(&self) -> bool { self.whole }
    fn nginx_prefix(&self) -> Option<&Path> { Some(Path::new(IMAGE_PREFIX)) }
    fn arch(&self) -> &str { self.arch.as_deref().unwrap_or(twinx_engine::config::DEFAULT_ARCH) }

    fn deepest(&self) -> usize { MAX_NESTED }

    fn mtime(&self, path: &Path) -> Option<i64> {
        self.mtimes.get(&path.to_string_lossy()).copied()
    }
}

pub struct Page<'a>(pub &'a MapFiles);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    pub open_files: Option<u64>,
    pub cpus: usize,
    pub root: bool,
    pub arch: Option<String>,
    pub control_api: bool,
    pub bpf: bool,
    pub taken: Vec<u16>,
    pub unresolved: Vec<String>,
    pub missing_dirs: Vec<String>,
    pub hostname: Option<String>,
    pub globals: String,
}

impl Default for Machine {
    fn default() -> Self { Machine { open_files: None, cpus: 1, root: true, arch: None, control_api: false, bpf: true, taken: Vec::new(), unresolved: Vec::new(), missing_dirs: Vec::new(), hostname: None, globals: String::new() } }
}

impl Machine {
    pub fn parse(text: &str) -> Result<Machine, String> {
        let mut m = Machine::default();
        for pair in text.split(',').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').ok_or_else(|| format!("host input \"{pair}\" is not key=value"))?;
            let bad = || format!("host input \"{pair}\" has an invalid value");
            match key {
                "open_files" => m.open_files = Some(value.parse().map_err(|_| bad())?),
                "cpus" => m.cpus = value.parse().ok().filter(|&n| n > 0).ok_or_else(bad)?,
                "root" => m.root = match value { "yes" => true, "no" => false, _ => return Err(bad()) },
                "control_api" => m.control_api = match value { "yes" => true, "no" => false, _ => return Err(bad()) },
                "bpf" => m.bpf = match value { "yes" => true, "no" => false, _ => return Err(bad()) },
                "arch" => m.arch = Some(Some(value.to_string()).filter(|a| !a.is_empty() && a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')).ok_or_else(bad)?),
                _ => return Err(format!("unknown host input \"{key}\"")),
            }
        }
        Ok(m)
    }
}

pub struct Hosted<'a>(pub &'a MapFiles, pub Machine);

impl Host for Hosted<'_> {
    fn asks_system(&self) -> bool { false }
    fn only_checks(&self) -> bool { true }
    fn open_files(&self) -> Option<u64> { self.1.open_files }
    fn control_api(&self) -> bool { self.1.control_api }
    fn bpf(&self) -> bool { self.1.bpf }
    fn taken(&self) -> &[u16] { &self.1.taken }
    fn unresolved(&self) -> &[String] { &self.1.unresolved }
    fn cannot_open(&self, path: &Path) -> Option<(i32, &'static str)> {
        self.1.missing_dirs.iter().map(Path::new).any(|dir| path != dir && path.starts_with(dir)).then_some((2, "No such file or directory")).or_else(|| Page(self.0).cannot_open(path))
    }
    fn cannot_open_default(&self, path: &Path) -> Option<(i32, &'static str)> { self.cannot_open(path) }
    fn root(&self) -> bool { self.1.root }
    fn cpus(&self) -> usize { self.1.cpus }
    fn page_size(&self) -> u64 { Page(self.0).page_size() }
    fn cacheline(&self) -> u64 { Page(self.0).cacheline() }
    fn hostname(&self) -> Option<String> { self.1.hostname.clone() }
    fn user(&self, name: &str) -> std::io::Result<u32> { Page(self.0).user(name) }
    fn group(&self, name: &str) -> std::io::Result<u32> { Page(self.0).group(name) }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> { Page(self.0).resolve(host, port) }
    fn addrinfo(&self, _: &str) -> Vec<IpAddr> { Vec::new() }
    fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { twinx_engine::host::sized_only(size) }
    fn files(&self) -> &dyn Files { self.0 }
}

impl Host for Page<'_> {
    fn asks_system(&self) -> bool { false }
    fn only_checks(&self) -> bool { true }
    fn cannot_open(&self, path: &Path) -> Option<(i32, &'static str)> {
        (path.as_os_str().as_encoded_bytes().ends_with(b"/") || matches!(self.0.is_dir(path), Ok(true))).then_some((21, "Is a directory"))
    }
    fn root(&self) -> bool { true }
    fn cpus(&self) -> usize { 1 }
    fn page_size(&self) -> u64 { 4096 }
    fn cacheline(&self) -> u64 { 64 }
    fn hostname(&self) -> Option<String> { None }
    fn user(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn group(&self, _: &str) -> std::io::Result<u32> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> { Err(std::io::ErrorKind::Unsupported.into()) }
    fn addrinfo(&self, _: &str) -> Vec<IpAddr> { Vec::new() }
    fn trial_map(&self, size: u64) -> Result<Box<dyn core::any::Any>, String> { twinx_engine::host::sized_only(size) }
    fn files(&self) -> &dyn Files { self.0 }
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
    let (mut i, mut k, mut star) = (0, 0, None);
    loop {
        if p.get(i) == Some(&'*') {
            star = Some((i + 1, k));
            i += 1;
            continue;
        }
        if i == p.len() && k == s.len() { return true; }
        if let Some(next) = s.get(k).and_then(|&c| one_match(&p[i..], c)) {
            (i, k) = (i + next, k + 1);
            continue;
        }
        let Some((after, from)) = star.filter(|&(_, from)| from < s.len()) else { return false };
        star = Some((after, from + 1));
        (i, k) = (after, from + 1);
    }
}

fn one_match(p: &[char], c: char) -> Option<usize> {
    let (ok, used) = match p.first()? {
        '?' => (true, 1),
        '[' => match class(&p[1..]) {
            Some((matches, rest)) => (matches(c), p.len() - rest.len()),
            None => (c == '[', 1),
        },
        '\\' if p.len() > 1 => (c == p[1], 2),
        &own => (c == own, 1),
    };
    ok.then_some(used)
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

pub fn read_files(json: &str) -> Option<BTreeMap<String, Vec<u8>>> {
    let mut r = Reader { s: json.chars().collect(), i: 0 };
    let mut out = BTreeMap::new();
    r.object(|r, k| { out.insert(k, r.content()?); Some(()) })?;
    (r.i == r.s.len()).then_some(out)
}

pub fn read_host(json: &str) -> Option<(BTreeMap<String, i64>, Machine)> {
    let mut r = Reader { s: json.chars().collect(), i: 0 };
    let (mut out, mut machine) = (BTreeMap::new(), Machine::default());
    r.object(|r, k| match k.as_str() {
        "control_api" | "bpf" | "taken" | "unresolved" | "missing_dirs" | "hostname" if r.null().is_some() => Some(()),
        "bpf" => { machine.bpf = r.boolean()?; Some(()) }
        "taken" => { machine.taken = r.ports()?; Some(()) }
        "unresolved" => { machine.unresolved = r.strings()?; Some(()) }
        "missing_dirs" => { machine.missing_dirs = r.strings()?; Some(()) }
        "hostname" => { machine.hostname = Some(r.string()?); Some(()) }
        "control_api" => { machine.control_api = r.boolean()?; Some(()) }
        "globals" if r.null().is_some() => Some(()),
        "globals" => { machine.globals = r.string()?; Some(()) }
        "mtimes" if r.null().is_some() => Some(()),
        "mtimes" => r.object(|r, k| { out.insert(k, r.integer()?); Some(()) }),
        _ => None,
    })?;
    (r.i == r.s.len()).then_some((out, machine))
}

pub fn read_explain_host(json: &str) -> Option<(BTreeMap<String, i64>, Option<String>)> {
    let mut r = Reader { s: json.chars().collect(), i: 0 };
    let (mut out, mut hostname) = (BTreeMap::new(), None);
    r.object(|r, k| match k.as_str() {
        "hostname" if r.null().is_some() => Some(()),
        "hostname" => { hostname = Some(r.string()?); Some(()) }
        "mtimes" if r.null().is_some() => Some(()),
        "mtimes" => r.object(|r, k| { out.insert(k, r.integer()?); Some(()) }),
        _ => None,
    })?;
    (r.i == r.s.len()).then_some((out, hostname))
}

pub enum Request {
    Http(Ask),
    Stream(Connect),
    Mail(Connect),
}

pub fn read_request(json: &str) -> Result<Request, String> {
    let mut r = Reader { s: json.chars().collect(), i: 0 };
    let (mut scheme, mut host, mut method, mut path, mut port, mut headers, mut bare) = (None, None, None, None, None, Vec::new(), Vec::new());
    let (mut version, mut host_header, mut unix, mut authority, mut files) = (String::from("HTTP/1.1"), true, None, None, None);
    let (mut sni, mut resumed_hostname, mut udp, mut client) = (None, None, None, None);
    let (mut http_only, mut not_mail) = (None, None);
    let read = r.object(|r, k| {
        let given = r.s.get(r.i..r.i + 4).is_none_or(|v| v != ['n', 'u', 'l', 'l']);
        if given && ["method", "path", "headers", "version", "host_header", "authority", "files", "resumed_hostname"].contains(&k.as_str()) { http_only.get_or_insert(k.clone()); }
        if given && ["unix", "sni", "udp", "client"].contains(&k.as_str()) { not_mail.get_or_insert(k.clone()); }
        match k.as_str() {
            "scheme" => scheme = Some(r.string()?),
            "host" => host = Some(r.string()?),
            "method" => method = Some(r.string()?),
            "path" => path = Some(r.string()?),
            "port" if r.null().is_none() => port = Some(r.number()?),
            "headers" if r.null().is_none() => r.object(|r, k| { if r.null().is_some() { bare.push(k) } else { headers.push((k, r.string()?)) } Some(()) })?,
            "version" => version = r.string()?,
            "host_header" => host_header = r.boolean()?,
            "authority" => authority = Some(r.string()?),
            "unix" if r.null().is_none() => unix = Some(r.string()?),
            "files" if r.null().is_none() => files = Some(r.strings()?),
            "sni" if r.null().is_none() => sni = Some(r.string()?),
            "resumed_hostname" if r.null().is_none() => resumed_hostname = Some(r.string()?),
            "client" if r.null().is_none() => client = Some(r.string()?),
            "udp" => udp = Some(r.boolean()?),
            "port" | "headers" | "unix" | "files" | "sni" | "resumed_hostname" | "client" => {}
            _ => return None,
        }
        Some(())
    });
    let read = read.filter(|()| r.i == r.s.len());
    let broken = |s: &str| s.contains(['\r', '\n']);
    if scheme.as_deref() == Some("stream") {
        if let Some(name) = http_only { return Err(format!("\"{name}\" is not allowed in a request with scheme \"stream\"")) }
        let (Some(()), Some(host), Some(port)) = (read, host, port) else {
            return Err("request with scheme \"stream\" must be an object with scheme, host and port, and perhaps unix, sni, udp and client".into())
        };
        if let Some(path) = unix.as_deref().filter(|p| p.is_empty() || p.contains('\0')) { return Err(format!("invalid unix socket path \"{path}\" in the request")) }
        if [&host].into_iter().chain(&sni).any(|s| broken(s)) { return Err("line break in the request".into()) }
        return Ok(Request::Stream(Connect { client: client_address(client, &unix)?, host, port, unix, udp: udp.unwrap_or(false), sni }))
    }
    if scheme.as_deref() == Some("mail") {
        if let Some(name) = http_only.or(not_mail) { return Err(format!("\"{name}\" is not allowed in a request with scheme \"mail\"")) }
        let (Some(()), Some(host), Some(port)) = (read, host, port) else {
            return Err("request with scheme \"mail\" must be an object with scheme, host and port".into())
        };
        if broken(&host) { return Err("line break in the request".into()) }
        return Ok(Request::Mail(Connect { host, port, unix: None, udp: false, sni: None, client: None }))
    }
    let (Some(()), Some(scheme), Some(host), Some(method), Some(target), None) = (read, scheme, host, method, path, udp) else {
        return Err("request must be an object with scheme, host, method and path, and perhaps port, unix, headers, version, host_header, authority, files, sni, resumed_hostname and client".into())
    };
    let default = match scheme.as_str() { "http" => 80, "https" => 443, _ => return Err(format!("invalid scheme \"{scheme}\" in the request")) };
    if version == "HTTP/2" { version = "HTTP/2.0".into() }
    if version == "HTTP/3" { version = "HTTP/3.0".into() }
    if !matches!(version.as_str(), "HTTP/1.0" | "HTTP/1.1" | "HTTP/2.0" | "HTTP/3.0") { return Err(format!("invalid version \"{version}\" in the request")) }
    if let Some(path) = unix.as_deref().filter(|p| p.is_empty() || p.contains('\0')) { return Err(format!("invalid unix socket path \"{path}\" in the request")) }
    if let Some(path) = files.iter().flatten().find(|p: &&String| !p.starts_with('/') || p.contains('\0')) { return Err(format!("invalid file path \"{path}\" in the request")) }
    let files = files.map(|list: Vec<String>| list.into_iter().map(|p| { let dir = p.ends_with('/'); (p, dir) }).collect());
    if [&host, &method, &target].into_iter().chain(&authority).chain(&sni).chain(&resumed_hostname).any(|s| broken(s)) || headers.iter().any(|(n, v)| broken(n) || broken(v)) || bare.iter().any(|n| broken(n)) { return Err("line break in the request".into()) }
    if method.is_empty() || method.contains(' ') { return Err(format!("invalid method \"{method}\" in the request")) }
    if !bare.is_empty() && !version.starts_with("HTTP/1.") { return Err(format!("a header without a value cannot be sent over {version}")) }
    if let Some(n) = headers.iter().map(|(n, _)| n).chain(&bare).find(|n| n.contains(':')) { return Err(format!("invalid header name \"{n}\" in the request")) }
    let host = if host.parse::<Ipv6Addr>().is_ok() { format!("[{host}]") } else { host };
    let authority = authority.unwrap_or_else(|| port.map_or_else(|| host.clone(), |p: u16| format!("{host}:{p}")));
    Ok(Request::Http(Ask { client: client_address(client, &unix)?, method, host, authority, port: port.unwrap_or(default), target, headers, bare, version, host_header, unix, files, sni, resumed_hostname }))
}

fn client_address(client: Option<String>, unix: &Option<String>) -> Result<Option<IpAddr>, String> {
    let Some(client) = client else { return Ok(None) };
    if unix.is_some() { return Err("\"client\" is not allowed in a request with \"unix\"".into()) }
    client.parse().map(Some).map_err(|_| format!("invalid client address \"{client}\" in the request"))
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

    fn object(&mut self, mut field: impl FnMut(&mut Reader, String) -> Option<()>) -> Option<()> {
        self.skip_ws();
        self.eat('{')?;
        self.skip_ws();
        if self.eat('}').is_none() {
            loop {
                self.skip_ws();
                let k = self.string()?;
                self.skip_ws();
                self.eat(':')?;
                self.skip_ws();
                field(self, k)?;
                self.skip_ws();
                if self.eat(',').is_some() { continue; }
                self.eat('}')?;
                break;
            }
        }
        self.skip_ws();
        Some(())
    }

    fn null(&mut self) -> Option<()> {
        (self.s.get(self.i..self.i + 4)? == ['n', 'u', 'l', 'l']).then(|| self.i += 4)
    }

    fn boolean(&mut self) -> Option<bool> {
        let word = |w: &str| self.s.get(self.i..self.i + w.len()).is_some_and(|s| s.iter().copied().eq(w.chars()));
        let (value, len) = if word("true") { (true, 4) } else if word("false") { (false, 5) } else { return None };
        self.i += len;
        Some(value)
    }

    fn number(&mut self) -> Option<u16> {
        let digits: String = self.s[self.i..].iter().take_while(|c| c.is_ascii_digit()).collect();
        self.i += digits.len();
        digits.parse().ok()
    }

    fn integer(&mut self) -> Option<i64> {
        let text: String = self.s[self.i..].iter().take_while(|c| c.is_ascii_digit() || **c == '-').collect();
        self.i += text.len();
        text.parse().ok()
    }

    fn ports(&mut self) -> Option<Vec<u16>> {
        let mut out = Vec::new();
        self.eat('[')?;
        self.skip_ws();
        if self.eat(']').is_none() {
            loop {
                self.skip_ws();
                out.push(self.number()?);
                self.skip_ws();
                if self.eat(',').is_some() { continue; }
                self.eat(']')?;
                break;
            }
        }
        Some(out)
    }

    fn strings(&mut self) -> Option<Vec<String>> {
        let mut out = Vec::new();
        self.eat('[')?;
        self.skip_ws();
        if self.eat(']').is_none() {
            loop {
                self.skip_ws();
                out.push(self.string()?);
                self.skip_ws();
                if self.eat(',').is_some() { continue; }
                self.eat(']')?;
                break;
            }
        }
        Some(out)
    }

    fn byte(&mut self) -> Option<u8> {
        u8::try_from(self.number()?).ok()
    }

    fn content(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        match self.s.get(self.i)? {
            '"' => return Some(self.string()?.into_bytes()),
            '[' => {
                self.i += 1;
                self.skip_ws();
                if self.eat(']').is_none() {
                    loop {
                        self.skip_ws();
                        out.push(self.byte()?);
                        self.skip_ws();
                        if self.eat(',').is_some() { continue; }
                        self.eat(']')?;
                        break;
                    }
                }
            }
            _ => self.object(|r, k| { (k == out.len().to_string()).then_some(())?; out.push(r.byte()?); Some(()) })?,
        }
        Some(out)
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

fn error_json(error: &Said) -> String {
    format!("{{\"error\":{}}}", said_json(error))
}

fn parse_files(files_json: &str, main: &str) -> Result<Vec<Directive>, Said> {
    let unplaced = |message| Said { message, at: None };
    let map = read_files(files_json).ok_or_else(|| unplaced(NOT_FILES.into()))?;
    let _among = twinx_engine::place::among(map.keys().cloned().collect());
    let files = MapFiles::new(map);
    let (text, _open) = files.read(Path::new(main)).map_err(unplaced)?;
    config::parse(&text, Path::new(main), &files).map_err(Said::from)
}

fn said_json(said: &Said) -> String {
    let (file, line) = said.at.as_ref().map_or((None, None), |(file, line)| (Some(file.as_str()), usize::try_from(*line).ok()));
    format!("{{\"message\":{},{}}}", quote(&said.message), at_json(file, line))
}

fn check_files(files_json: &str, main: &str, whole: bool, mtimes: BTreeMap<String, i64>, machine: Machine) -> Result<report::Report, String> {
    let map = read_files(files_json).ok_or(NOT_FILES)?;
    let files = if whole { MapFiles::whole(map) } else { MapFiles::new(map) }.timed(mtimes).arched(machine.arch.clone());
    let (text, _open) = files.read(Path::new(main))?;
    Ok(if machine == Machine::default() { report::check(&text, Path::new(main), &files, &Page(&files)) } else { report::check_given(&machine.globals.clone(), &text, Path::new(main), &files, &Hosted(&files, machine)) })
}

fn failed_report(message: String) -> report::Report {
    report::Report { included: 0, wrapped: None, error: Some(Said { message, at: None }), notes: Vec::new(), ignored: Vec::new(), warnings: Vec::new(), conflicts: Vec::new(), advice: Vec::new(), start: Vec::new(), refused: true, read: Default::default() }
}

pub fn check_failed(message: String) -> String {
    report_json(&failed_report(message))
}

pub fn check_json(files_json: &str, main: &str) -> String {
    check_json_with(files_json, main, false)
}

pub fn check_json_with(files_json: &str, main: &str, whole: bool) -> String {
    check_json_timed(files_json, main, whole, BTreeMap::new())
}

pub fn check_json_timed(files_json: &str, main: &str, whole: bool, mtimes: BTreeMap<String, i64>) -> String {
    check_json_hosted(files_json, main, whole, mtimes, Machine::default())
}

pub fn check_json_given(files_json: &str, main: &str, whole: bool, host_json: &str) -> String {
    match read_host(host_json) {
        Some((mtimes, machine)) => check_json_hosted(files_json, main, whole, mtimes, machine),
        None => check_failed(NOT_HOST.into()),
    }
}

pub fn check_json_hosted(files_json: &str, main: &str, whole: bool, mtimes: BTreeMap<String, i64>, machine: Machine) -> String {
    report_json(&check_files(files_json, main, whole, mtimes, machine).unwrap_or_else(failed_report))
}

fn report_json(report: &report::Report) -> String {
    let notes: Vec<String> = report.notes.iter().map(note_json).collect();
    let list = |said: &[Said]| said.iter().map(said_json).collect::<Vec<_>>().join(",");
    format!(
        "{{\"error\":{},\"notes\":[{}],\"warnings\":[{}],\"ignored\":[{}],\"conflicts\":[{}],\"advice\":[{}],\"start\":[{}],\"refused\":{},\"wrapped\":{}}}",
        report.error.as_ref().map_or("null".into(), said_json),
        notes.join(","),
        list(&report.warnings),
        list(&report.ignored),
        list(&report.conflicts),
        list(&report.advice),
        list(&report.start),
        report.refused,
        report.wrapped.is_some()
    )
}

fn note_json(n: &Note) -> String {
    let (file, line) = split_at(&n.at);
    format!("{{\"message\":{},{}}}", quote(&n.what), at_json(file, line))
}

fn place_json(at: Option<&str>) -> String {
    let (file, line) = at.map_or((None, None), split_at);
    at_json(file, line)
}

fn settings_json(list: &[Setting]) -> String {
    list.iter().map(|s| format!("{{\"name\":{},\"value\":{},{}}}", quote(s.name), quote(&s.value), place_json(s.at.as_deref()))).collect::<Vec<_>>().join(",")
}

fn chosen_json(c: &Chosen<'_>) -> String {
    let text = |s: Option<String>| s.map_or("null".into(), |s| quote(&s));
    let server = format!(
        "{{{},\"reason\":{},\"name\":{},\"address\":{},\"default_at\":{}}}",
        place_json(Some(&c.server.at)),
        quote(c.server_reason()),
        text(c.named.map(explain::name)),
        text(Some(c.on).filter(|a| !a.is_stand_in()).map(|a| a.to_string())),
        c.default_at().map_or("null".into(), |at| format!("{{{}}}", place_json(Some(at))))
    );
    let location = c.location.map_or("null".into(), |l| {
        let args: Vec<String> = l.args.iter().map(|a| quote(a)).collect();
        format!("{{{},\"reason\":{},\"args\":[{}],\"adds_slash\":{}}}", place_json(Some(&l.at)), quote(explain::location_reason(l)), args.join(","), c.adds_slash)
    });
    format!("\"server\":{server},\"location\":{location},\"settings\":[{}]", settings_json(&c.settings()))
}

const NOTHING: &str = "\"server\":null,\"location\":null,\"settings\":[]";

fn answer(error: Option<&Said>, notes: &[Note], handshake: Option<&str>, status: Option<u16>, chosen: &str, open: &[Setting], followed: &str, differs: bool) -> String {
    format!(
        "{{\"error\":{},\"notes\":[{}],\"handshake\":{},\"status\":{},{chosen},\"not_evaluated\":[{}],{followed},\"may_differ\":{differs}}}",
        error.map_or("null".into(), said_json),
        notes.iter().map(note_json).collect::<Vec<_>>().join(","),
        handshake.map_or("null".into(), quote),
        status.map_or("null".into(), |s| s.to_string()),
        settings_json(open)
    )
}

const UNFOLLOWED: &str = "\"steps\":[],\"answer\":null";

fn uri_step(f: &follow::Followed<conf::Reading>) -> Option<String> {
    Some(quote(&format!("uri {} {}", f.level.proxy_pass.as_ref()?.at, f.uri.as_ref()?)))
}

fn followed_json(c: &mut Chosen<'_>) -> String {
    if c.location.is_some_and(|l| error_page_for(&l.level.error_page, 404, true).is_some()) { c.status = None }
    if c.status.is_some() { return UNFOLLOWED.into() }
    let server = c.server;
    let f = follow::follow(server, &mut c.asked, &Default::default());
    let name = |i: Option<usize>| i.map_or("none".to_string(), |i| server.locations[i].path.clone());
    let steps: Vec<String> = f.steps.iter().map(|s| match s { Step::Location(i) => quote(&format!("location {}", name(*i))), Step::Said(s) => quote(s) }).chain(uri_step(&f)).collect();
    if let Some(&Step::Location(last)) = f.steps.iter().rev().find(|s| matches!(s, Step::Location(_))) {
        c.location = last.map(|i| &server.locations[i]);
        c.level = f.level;
        c.adds_slash = f.adds_slash;
    }
    c.predicates = f.predicates.unknown.iter().map(|&i| &server.locations[i]).collect();
    let text = |s: Option<String>| s.map_or("null".into(), |s| quote(&s));
    let (status, body, location) = match f.answer {
        Answer::Location(_) => (None, None, None),
        Answer::Return(code, t) => {
            let rendered = Some(script::render(t, &c.asked)).filter(|r| r.unknown.is_empty()).map(|r| r.text);
            if matches!(code, 301 | 302 | 303 | 307 | 308) { (Some(code), None, rendered) } else { (Some(code), rendered, None) }
        }
        Answer::Redirect(code, to) => (Some(code), None, Some(to)),
        Answer::Status(code) => (Some(code), None, None),
    };
    let (status, location) = (f.status.or(status), location.or(f.location));
    format!(
        "\"steps\":[{}],\"answer\":{{\"status\":{},\"text\":{},\"location\":{}}}",
        steps.join(","), status.map_or("null".into(), |s| s.to_string()), text(body), text(location)
    )
}

pub fn explain_failed(message: String) -> String {
    answer(Some(&Said { message, at: None }), &[], None, None, NOTHING, &[], UNFOLLOWED, false)
}

fn stream_listen<'a>(s: &'a StreamRead, to: &Connect) -> &'a [Socket] {
    if to.udp { &s.server.udp_listen } else { &s.server.listen }
}

fn connected_json(at: &str, on: &Socket, reason: &str, named: Option<&ServerName>, default_at: Option<&str>, settings: &[Setting]) -> String {
    format!(
        "\"server\":{{{},\"reason\":{},\"name\":{},\"address\":{},\"default_at\":{}}},\"location\":null,\"settings\":[{}]",
        place_json(Some(at)),
        quote(reason),
        named.map_or("null".into(), |n| quote(&explain::name(n))),
        Some(on).filter(|a| !a.is_stand_in()).map_or("null".into(), |a| quote(&a.to_string())),
        default_at.map_or("null".into(), |at| format!("{{{}}}", place_json(Some(at)))),
        settings_json(settings)
    )
}

fn mail_json(servers: &[MailRead], to: &Connect, notes: &[Note], unread: bool) -> String {
    let c = match explain::choose_mail(servers, to) {
        Ok(c) => c,
        Err(e) => return answer(Some(&Said { message: e, at: None }), notes, None, None, NOTHING, &[], UNFOLLOWED, unread),
    };
    let addresses = servers.iter().flat_map(|s| &s.server.listen).any(|a| a.is_stand_in() && *a != c.on && matches!(a, Socket::Inet(a) if a.port() == to.port));
    answer(None, notes, None, None, &connected_json(&c.server.at, &c.on, "first", None, None, &c.settings()), &[], UNFOLLOWED, unread || addresses)
}

fn stream_json(accepted: &conf::Accepted, to: &Connect, notes: &[Note], unread: bool) -> String {
    let servers = &accepted.stream[..];
    let c = match explain::choose_stream(servers, to) {
        Ok(c) => c,
        Err(e) => return answer(Some(&Said { message: e, at: None }), notes, None, None, NOTHING, &[], UNFOLLOWED, unread),
    };
    let addresses = to.unix.is_none() && servers.iter().flat_map(|s| stream_listen(s, to)).any(|a| a.is_stand_in() && a != c.on && matches!(a, Socket::Inet(a) if a.port() == to.port));
    if c.rejects {
        let open = c.unevaluated_access();
        return answer(None, notes, Some("unrecognized_name"), None, NOTHING, &open, UNFOLLOWED, unread || addresses || !open.is_empty())
    }
    let chosen = connected_json(&c.server.at, c.on, c.server_reason(), c.named, c.default_at, &c.settings_with(&accepted.stream_maps));
    let passed = match explain::follow_pass(accepted, c, to) {
        Ok(p) => p,
        Err(e) => return answer(Some(&Said { message: e, at: None }), notes, None, None, NOTHING, &[], UNFOLLOWED, unread),
    };
    let (open, text, handshake) = match &passed.last {
        Taken::Stream(c) if c.access == explain::Access::Denied => (Vec::new(), Some(String::new()), None),
        Taken::Stream(c) if c.rejects => (c.unevaluated_access(), None, Some("unrecognized_name")),
        Taken::Stream(c) => (c.not_evaluated(accepted, to), c.text(&accepted.stream_maps), None),
        Taken::Closed(_) => (Vec::new(), Some(String::new()), None),
        Taken::Http(..) | Taken::Mail(_) => (Vec::new(), None, None),
    };
    let denied = matches!(&passed.last, Taken::Stream(c) if c.access == explain::Access::Denied);
    let steps: Vec<String> = passed.steps.iter().map(|s| quote(s)).collect();
    let text = text.filter(|_| open.is_empty()).map_or("null".into(), |t| format!("{{\"status\":{},\"text\":{},\"location\":null}}", if denied { "403" } else { "null" }, quote(&t)));
    let followed = format!("\"steps\":[{}],\"answer\":{text}", steps.join(","));
    answer(None, notes, handshake, None, &chosen, &open, &followed, unread || addresses || passed.may_differ || !open.is_empty())
}

pub fn explain_json(files_json: &str, main: &str, request_json: &str) -> String {
    explain_json_timed(files_json, main, request_json, BTreeMap::new())
}

pub fn explain_json_given(files_json: &str, main: &str, request_json: &str, host_json: &str) -> String {
    match read_explain_host(host_json) {
        Some((mtimes, hostname)) => explain_json_hosted(files_json, main, request_json, mtimes, hostname),
        None => explain_failed(NOT_EXPLAIN_HOST.into()),
    }
}

pub fn explain_json_timed(files_json: &str, main: &str, request_json: &str, mtimes: BTreeMap<String, i64>) -> String {
    explain_json_hosted(files_json, main, request_json, mtimes, None)
}

pub fn explain_json_hosted(files_json: &str, main: &str, request_json: &str, mtimes: BTreeMap<String, i64>, hostname: Option<String>) -> String {
    let request = match read_request(request_json) { Ok(request) => request, Err(e) => return explain_failed(e) };
    let Some(map) = read_files(files_json) else { return explain_failed(NOT_FILES.into()) };
    let files = MapFiles::new(map).timed(mtimes);
    let (text, _open) = match files.read(Path::new(main)) { Ok(read) => read, Err(e) => return explain_failed(e) };
    let Analysis { answer: accepted, notes, .. } = report::analyze(&text, Path::new(main), &files, &Hosted(&files, Machine { hostname, ..Machine::default() }), conf::accept);
    let accepted = match accepted { Ok(a) => a, Err(refused) => return answer(Some(&Said::from(refused.error)), &notes, None, None, NOTHING, &[], UNFOLLOWED, false) };
    let unread = conf::unread_includes(&notes);
    let ask = match request {
        Request::Http(ask) => ask,
        Request::Stream(to) => return stream_json(&accepted, &to, &notes, unread),
        Request::Mail(to) => return mail_json(&accepted.mail, &to, &notes, unread),
    };
    if let Ok(Some(alert)) = explain::handshake(&accepted.config, &ask) { return answer(None, &notes, Some(alert), None, NOTHING, &[], UNFOLLOWED, unread) }
    match explain::choose(&accepted.config, &ask) {
        Err(e) => answer(Some(&Said { message: e, at: None }), &notes, None, None, NOTHING, &[], UNFOLLOWED, unread),
        Ok(Err(status)) => answer(None, &notes, None, Some(status), NOTHING, &[], UNFOLLOWED, unread),
        Ok(Ok(mut c)) => {
            let followed = followed_json(&mut c);
            let open = c.not_evaluated();
            let addresses = accepted.config.servers.iter().flat_map(|s| &s.listen).any(|a| a.is_stand_in() && a != c.on && ask.unix.is_none() && matches!(a, Socket::Inet(a) if a.port() == ask.port));
            answer(None, &notes, None, c.status, &chosen_json(&c), &open, &followed, unread || addresses || !open.is_empty())
        }
    }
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
    let rows: Vec<String> = nginx_version::directives()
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
    let rows: Vec<String> = nginx_version::variables()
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

pub fn at_nginx(version: Option<&str>, failed: impl FnOnce(String) -> String, answer: impl FnOnce() -> String) -> String {
    match version.map(NginxVersion::find).transpose() {
        Ok(chosen) => nginx_version::with(chosen, answer),
        Err(e) => failed(e),
    }
}

fn no_rows(_: String) -> String {
    "[]".into()
}

pub fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn version_json() -> String {
    let versions: Vec<String> = VERSIONS.iter().map(|v| format!("{{\"minor\":{},\"tag\":{}}}", quote(v.minor), quote(v.tag))).collect();
    format!(
        "{{\"engine\":{},\"nginx\":{},\"versions\":[{}],\"default\":{}}}",
        quote(engine_version()),
        quote(NGINX_VERSION),
        versions.join(","),
        quote(nginx_version::DEFAULT.minor)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(error: &str, notes: &str, refused: bool) -> String {
        let start = if refused { "" } else { r#"{"message":"using the \"epoll\" event method","file":null,"line":null},{"message":"nginx/1.30.6","file":null,"line":null},{"message":"start worker processes","file":null,"line":null},{"message":"start worker process <pid>","file":null,"line":null}"# };
        format!(r#"{{"error":{error},"notes":[{notes}],"warnings":[],"ignored":[],"conflicts":[],"advice":[],"start":[{start}],"refused":{refused},"wrapped":false}}"#)
    }

    fn files(list: &[&str]) -> MapFiles {
        MapFiles::new(list.iter().map(|p| (p.to_string(), Vec::new())).collect())
    }

    #[test]
    fn a_place_in_a_directory_with_in_in_its_name_is_whole() {
        let files = r#"{"/a in b/m.conf":"events { }\ninclude \"/a in b/c in d.conf\";\n","/a in b/c in d.conf":"\n}\n"}"#;
        let error = r#""error":{"message":"unexpected \"}\"","file":"/a in b/c in d.conf","line":2}"#;
        for answer in [parse_json(files, "/a in b/m.conf"), check_json(files, "/a in b/m.conf")] { assert!(answer.contains(error), "{answer}") }
    }

    #[test]
    fn host_inputs_are_read_as_key_value_pairs() {
        assert_eq!(Machine::parse(""), Ok(Machine::default()));
        assert_eq!(Machine::parse("open_files=20000,cpus=4,root=no"), Ok(Machine { open_files: Some(20000), cpus: 4, root: false, arch: None, control_api: false, bpf: true, taken: Vec::new(), unresolved: Vec::new(), missing_dirs: Vec::new(), hostname: None, globals: String::new() }));
        assert_eq!(Machine::parse("arch=aarch64").map(|m| m.arch), Ok(Some("aarch64".into())));
        assert!(Machine::parse("arch=").is_err() && Machine::parse("arch=a/b").is_err());
        assert!(Machine::parse("cpus=0").is_err());
        assert!(Machine::parse("nofile=1").is_err());
        assert!(Machine::parse("root").is_err());
    }

    #[test]
    fn the_mtimes_given_as_a_host_input_decide_which_geo_base_is_read() {
        let base = |ptr: u8| [&b"GEORNG\0"[..], &[ptr], &0x1234_5678u32.to_ne_bytes(), &[0; 4], &[0; 0x90000]].concat();
        let files = |ptr: u8| {
            let conf = "events { }\nhttp { geo $g { ranges; include r.conf; } }\n";
            let bin: Vec<String> = base(ptr).iter().map(u8::to_string).collect();
            format!("{{\"m\":{},\"r.conf\":\"10.0.0.0-10.0.0.255 a;\",\"r.conf.bin\":[{}]}}", quote(conf), bin.join(","))
        };
        let (wide, narrow) = (files(8), files(4));
        let said = |files: &str, host: &str| check_json_given(files, "m", true, host);
        let newer = r#"{"mtimes":{"r.conf":1000,"r.conf.bin":2000}}"#;
        let older = r#"{"mtimes":{"r.conf":1000,"r.conf.bin":-2000}}"#;
        assert_eq!(said(&wide, "{}"), check_json_with(&wide, "m", true));
        assert!(!said(&wide, "{}").contains("binary geo range base"));
        assert!(said(&wide, older).contains("stale binary geo range base"), "{}", said(&wide, older));
        assert!(said(&wide, newer).contains("CRC32 mismatch in binary geo range base"), "{}", said(&wide, newer));
        assert!(said(&narrow, newer).contains("incompatible binary geo range base"), "{}", said(&narrow, newer));
    }

    #[test]
    fn the_mtimes_given_to_explain_decide_which_geo_base_answers() {
        let mut body = [&1u64.to_ne_bytes()[..], &32u64.to_ne_bytes(), b"b", &[0; 7], &[0; 16]].concat();
        let ranges = body.len();
        body.resize(ranges + 0x10000 * 8, 0);
        let first = 16 + body.len() as u64;
        body[ranges + 0x0a00 * 8..][..8].copy_from_slice(&first.to_ne_bytes());
        body.extend([&16u64.to_ne_bytes()[..], &0u16.to_ne_bytes(), &255u16.to_ne_bytes(), &[0; 12]].concat());
        let crc = !body.iter().fold(!0u32, |crc, &b| (0..8).fold(crc ^ u32::from(b), |c, _| (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg())));
        let base = [&b"GEORNG\0\x08"[..], &0x1234_5678u32.to_ne_bytes(), &crc.to_ne_bytes(), &body].concat();
        let bin = base.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
        let conf = "events { }\nhttp { geo $arg_a $g { ranges; default none; include r.conf; } server { listen 80; return 200 $g; } }\n";
        let files = format!("{{\"m\":{},\"r.conf\":\"10.0.0.0-10.0.0.255 t;\",\"r.conf.bin\":[{bin}]}}", quote(conf));
        let ask = |host: &str| explain_json_given(&files, "m", r#"{"scheme":"http","host":"a","method":"GET","path":"/?a=10.0.0.1"}"#, host);
        assert!(ask(r#"{"mtimes":{"r.conf":1000,"r.conf.bin":1000}}"#).contains(r#""text":"b""#), "{}", ask(r#"{"mtimes":{"r.conf":1000,"r.conf.bin":1000}}"#));
        for text in ["{}", r#"{"mtimes":null}"#, r#"{"mtimes":{"r.conf":1000,"r.conf.bin":999}}"#] {
            assert!(ask(text).contains(r#""text":"t""#), "{text} {}", ask(text));
        }
        for bad in ["", "[]", r#"{"globals":""}"#, r#"{"mtimes":{"a":1.5}}"#, "{} x"] {
            assert_eq!(ask(bad), explain_failed(NOT_EXPLAIN_HOST.into()), "{bad}");
        }
    }

    #[test]
    fn mtimes_are_read_as_whole_seconds_for_each_path() {
        let read = |json: &str| read_host(json).map(|(m, _)| m.into_iter().collect::<Vec<_>>());
        assert_eq!(read("{}"), Some(vec![]));
        assert_eq!(read(r#"{"mtimes":null}"#), Some(vec![]));
        assert_eq!(read(r#"{"mtimes":{"a":1000000000,"b":-1}}"#), Some(vec![("a".into(), 1_000_000_000), ("b".into(), -1)]));
        for bad in ["", "[]", "{\"mtime\":{}}", "{\"mtimes\":[]}", "{\"mtimes\":{\"a\":1.5}}", "{\"mtimes\":{\"a\":\"1\"}}", "{\"mtimes\":{\"a\":null}}", "{} x"] {
            assert_eq!(read(bad), None, "{bad}");
            assert_eq!(check_json_given("{\"m\":\"\"}", "m", false, bad), check_failed(NOT_HOST.into()));
        }
    }

    #[test]
    fn a_host_without_bpf_stops_the_start_list_at_the_quic_bpf_map() {
        let files = r#"{"m":"quic_bpf on;\nevents { }\nhttp { server { listen 8080 quic reuseport; ssl_reject_handshake on; } }\n"}"#;
        let stops = |host: &str| check_json_given(files, "m", true, host).contains("failed to create BPF map (1: Operation not permitted)");
        assert!(stops(r#"{"bpf":false}"#));
        for host in ["{}", r#"{"bpf":true}"#, r#"{"bpf":null}"#] { assert!(!stops(host), "{host}") }
        assert_eq!(check_json_given("{\"m\":\"\"}", "m", false, r#"{"bpf":"no"}"#), check_failed(NOT_HOST.into()));
        assert_eq!(Machine::parse("bpf=no").map(|m| m.bpf), Ok(false));
        assert_eq!(Machine::parse("bpf=no,bpf=yes"), Ok(Machine::default()));
        assert!(Machine::parse("bpf=0").is_err());
    }

    #[test]
    fn a_host_with_a_taken_port_stops_the_start_list_at_the_bind() {
        let files = r#"{"m":"events { }\nhttp { server { listen 8080; } }\n"}"#;
        let stops = |host: &str| check_json_given(files, "m", true, host).contains("still could not bind()");
        for host in [r#"{"taken":[8080]}"#, r#"{"taken":[ 80 , 8080 ]}"#] { assert!(stops(host), "{host}") }
        for host in ["{}", r#"{"taken":null}"#, r#"{"taken":[]}"#, r#"{"taken":[8081]}"#] { assert!(!stops(host), "{host}") }
        for bad in ["8080", "[65536]", "[-1]", "[\"8080\"]", "[8080,]", "[8080"] {
            assert_eq!(check_json_given(files, "m", true, &format!("{{\"taken\":{bad}}}")), check_failed(NOT_HOST.into()), "{bad}");
        }
    }

    #[test]
    fn a_host_with_unresolved_names_refuses_them_where_nginx_looks_them_up() {
        let error = |text: &str, host: &str| check_json_given(&format!("{{\"/c/a\":{}}}", quote(text)), "/c/a", true, host);
        let given = r#"{"unresolved":["other.invalid","Foo.invalid"]}"#;
        for (text, message) in [
            ("http { set_real_ip_from foo.invalid; }", r#"host not found in set_real_ip_from \"foo.invalid\""#),
            ("stream { set_real_ip_from foo.invalid; }", r#"host not found in set_real_ip_from \"foo.invalid\""#),
            ("mail { set_real_ip_from foo.invalid; }", r#"host not found in set_real_ip_from \"foo.invalid\""#),
            ("http { server { listen foo.invalid:8080; } }", r#"host not found in \"foo.invalid:8080\" of the \"listen\" directive"#),
            ("stream { server { listen foo.invalid:8080; return x; } }", r#"host not found in \"foo.invalid:8080\" of the \"listen\" directive"#),
            ("mail { auth_http 127.0.0.1:1; server { listen foo.invalid:25; protocol smtp; } }", r#"host not found in \"foo.invalid:25\" of the \"listen\" directive"#),
            ("mail { auth_http foo.invalid:9000/auth; }", r#"host not found in auth_http \"foo.invalid:9000/auth\""#),
            ("http { upstream u { server foo.invalid; } }", r#"host not found in upstream \"foo.invalid\""#),
            ("http { server { location / { proxy_pass http://foo.invalid:81; } } }", r#"host not found in upstream \"foo.invalid\""#),
            ("http { server { location / { fastcgi_pass foo.invalid:9000; } } }", r#"host not found in upstream \"foo.invalid\""#),
            ("stream { server { listen 8080; proxy_pass foo.invalid:81; } }", r#"host not found in upstream \"foo.invalid\""#),
            ("http { resolver foo.invalid:5353; }", r#"host not found in resolver \"foo.invalid:5353\""#),
            ("error_log syslog:server=foo.invalid;", r#"host not found in syslog server \"foo.invalid\""#),
        ] {
            let text = format!("events {{ }}\n{text}\n");
            let refused = error(&text, given);
            assert!(refused.contains(&format!(r#"{{"error":{{"message":"{message}"#)), "{text}: {refused}");
            for host in ["{}", r#"{"unresolved":null}"#, r#"{"unresolved":[]}"#, r#"{"unresolved":["invalid"]}"#] {
                let said = error(&text, host);
                assert!(said.contains(r#""error":null"#) && said.contains("foo.invalid"), "{text} {host}: {said}");
            }
        }
        for bad in ["\"foo\"", "[1]", "[\"foo\",]", "[\"foo\""] {
            assert_eq!(error("events { }", &format!("{{\"unresolved\":{bad}}}")), check_failed(NOT_HOST.into()), "{bad}");
        }
    }

    #[test]
    fn a_host_with_missing_directories_refuses_the_pid_and_log_files_in_them() {
        let error = |text: &str, host: &str| check_json_given(&format!("{{\"/c/a\":{}}}", quote(text)), "/c/a", true, host);
        let given = r#"{"missing_dirs":["/none","/etc/nginx/logs/"]}"#;
        for (text, path) in [
            ("pid /none/p;", "/none/p"),
            ("error_log logs/e.log;", "/etc/nginx/logs/e.log"),
            ("http { access_log /none/deep/a.log; }", "/none/deep/a.log"),
        ] {
            let text = format!("events {{ }}\n{text}\n");
            let refused = error(&text, given);
            assert!(refused.contains(&format!(r#"{{"error":{{"message":"open() \"{path}\" failed (2: No such file or directory)""#)), "{text}: {refused}");
            for host in ["{}", r#"{"missing_dirs":null}"#, r#"{"missing_dirs":[]}"#, r#"{"missing_dirs":["/non"]}"#] {
                assert!(error(&text, host).contains(r#""error":null"#), "{text} {host}");
            }
        }
        assert!(error("events { }\nerror_log /none;", given).contains(r#""error":null"#));
        for bad in ["\"/none\"", "[1]", "[\"/none\""] {
            assert_eq!(error("events { }", &format!("{{\"missing_dirs\":{bad}}}")), check_failed(NOT_HOST.into()), "{bad}");
        }
    }

    #[test]
    fn a_host_with_missing_directories_refuses_the_default_files_and_a_directory_of_files_is_no_log() {
        let error = |files: &str, host: &str| check_json_given(files, "/c/a", true, host);
        let conf = |text: &str, more: &str| format!("{{\"/c/a\":{}{more}}}", quote(&format!("events {{ }}\n{text}\n")));
        let refused = |path: &str, why: &str| format!(r#"{{"error":{{"message":"open() \"{path}\" failed ({why})""#);
        let server = conf("http { server { listen 8080; } }", "");
        let given = r#"{"missing_dirs":["/var/log/nginx"]}"#;
        assert!(error(&server, given).contains(&refused("/var/log/nginx/access.log", "2: No such file or directory")));
        assert!(error(&conf("", ""), given).contains(&refused("/var/log/nginx/error.log", "2: No such file or directory")));
        assert!(error(&server, r#"{"missing_dirs":["/run"]}"#).contains(&refused("/run/nginx.pid", "2: No such file or directory")));
        assert!(error(&server, "{}").contains(r#""error":null"#));
        for host in ["{}", given] {
            assert!(error(&conf("pid /logs;", ",\"/logs/old\":\"\""), host).contains(&refused("/logs", "21: Is a directory")), "{host}");
            assert!(error(&conf("error_log /logs/;", ""), host).contains(&refused("/logs/", "21: Is a directory")), "{host}");
        }
    }

    #[test]
    fn a_directory_in_place_of_a_host_key_or_an_include_is_refused_at_the_read() {
        let error = |text: &str| at_nginx(Some("1.31"), check_failed, || check_json_given(&format!("{{\"/c/a\":{},\"/d/f\":\"\"}}", quote(text)), "/c/a", true, "{}"));
        let read = r#"{"error":{"message":"pread() \"/d\" failed (21: Is a directory)""#;
        for (text, start) in [
            ("events { }\nhttp { server {\nquic_host_key /d;\n} }\n", format!("{read},\"file\":\"/c/a\",\"line\":3")),
            ("events { }\nhttp { server {\nnosuch;\nquic_host_key /d;\n} }\n", r#"{"error":{"message":"unknown directive \"nosuch\"""#.to_string()),
            ("events { }\ninclude /d;\n", format!("{read},\"file\":null,\"line\":null")),
        ] {
            let said = error(text);
            assert!(said.starts_with(&start), "{text} {said}");
        }
    }

    #[test]
    fn a_host_name_takes_the_place_of_the_hostname_variable_in_server_name_at_every_minor() {
        let files = |text: &str| format!("{{\"m\":{}}}", quote(&format!("events {{ }}\n{text}\n")));
        let hosts = [r#"{"hostname":"Web1.Example"}"#, r#"{"hostname":null}"#, "{}"];
        let pair = |last: &str| format!("server {{ listen 8080; server_name $hostname; {last} }}\nserver {{ listen 8080; server_name web1.example; {last} }}");
        let conflict = r#""conflicts":[{"message":"conflicting server name \"web1.example\" on 0.0.0.0:8080, ignored""#;
        let referers = "http { server { listen 8080; server_name $hostname; valid_referers server_names web1.example; } }";
        let requested = "http {\nserver { listen 8080; server_name other; }\nserver { listen 8080; server_name $HOSTNAME; }\n}";
        for v in twinx_engine::nginx_version::VERSIONS {
            for (i, host) in hosts.iter().enumerate() {
                let check = |text: &str| at_nginx(Some(v.minor), check_failed, || check_json_given(&files(text), "m", true, host));
                let said = check(&format!("http {{ {} }}", pair("")));
                assert_eq!(said.contains(conflict), i == 0, "{} {host}: {said}", v.minor);
                assert_eq!(said.contains(r#""conflicts":[]"#), i != 0, "{} {host}: {said}", v.minor);
                if v.number() >= (1, 25) {
                    let said = check(&format!("stream {{ {} }}", pair("return a;")));
                    assert_eq!(said.contains(conflict), i == 0, "{} {host}: {said}", v.minor);
                }
                let said = check(referers);
                assert_eq!(said.contains(r#"conflicting parameter \"web1.example\""#), i == 0, "{} {host}: {said}", v.minor);
                let request = r#"{"scheme":"http","host":"web1.example","port":8080,"method":"GET","path":"/"}"#;
                let said = at_nginx(Some(v.minor), explain_failed, || explain_json_given(&files(requested), "m", request, host));
                assert!(said.contains(&format!(r#""line":{}"#, if i == 0 { 4 } else { 3 })), "{} {host}: {said}", v.minor);
            }
        }
        for bad in ["1", "[\"a\"]", "true", "\"a"] {
            assert_eq!(check_json_given(&files(""), "m", true, &format!("{{\"hostname\":{bad}}}")), check_failed(NOT_HOST.into()), "{bad}");
            assert_eq!(explain_json_given(&files(""), "m", "{}", &format!("{{\"hostname\":{bad}}}")), explain_failed(NOT_EXPLAIN_HOST.into()), "{bad}");
        }
    }

    #[test]
    fn globals_are_read_before_the_main_file_and_placed_in_the_command_line() {
        let error = |globals: &str, text: &str| check_json_given(&format!("{{\"/c/a\":{}}}", quote(text)), "/c/a", true, &format!("{{\"globals\":{}}}", quote(globals)));
        for (globals, message) in [("worker_processes abc;", r#"\"worker_processes\" directive invalid value in command line"#), ("nosuch;", r#"unknown directive \"nosuch\" in command line"#), ("}", r#"unexpected \"}\" in command line"#)] {
            let said = error(globals, "events { }\nhttp { nosuch on; }\n");
            assert!(said.contains(&format!("{{\"message\":\"{message}\",\"file\":null,\"line\":null}}")), "{globals}: {said}");
        }
        assert!(error("worker_processes 2;", "events { }\n").contains("\"refused\":false"));
        assert!(error("worker_processes 2;", "worker_processes 3;\nevents { }\n").contains(r#""message":"\"worker_processes\" directive is duplicate","file":"/c/a","line":1"#));
    }

    #[test]
    fn a_header_given_as_null_is_sent_without_a_colon() {
        let status = |minor: &str, version: &str| at_nginx(Some(minor), explain_failed, || explain_json(r#"{"/c/a":"events { } http { server { listen 80; } }"}"#, "/c/a", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"/","headers":{{"X-Bare":null}},"version":"{version}"}}"#)));
        assert!(status("1.31", "HTTP/1.1").contains("\"status\":400"));
        assert!(!status("1.30", "HTTP/1.1").contains("\"status\":400"));
        assert!(status("1.31", "HTTP/2.0").contains("a header without a value cannot be sent over HTTP/2.0"));
    }

    #[test]
    fn the_control_api_given_as_a_host_input_warns_in_the_start_list_from_1_31() {
        let warned = |minor: &str, host: &str| at_nginx(Some(minor), check_failed, || check_json_given(r#"{"m":"master_process off;\nevents { }\n"}"#, "m", true, host)).contains("control API unavailable in single process mode");
        assert!(warned("1.31", r#"{"control_api":true}"#) && warned("1.31", r#"{"mtimes":{"a":1},"control_api":true}"#));
        assert!(!warned("1.30", r#"{"control_api":true}"#));
        for host in ["{}", r#"{"control_api":false}"#, r#"{"control_api":null}"#] { assert!(!warned("1.31", host), "{host}") }
        for bad in [r#"{"control_api":1}"#, r#"{"control_api":"yes"}"#] {
            assert_eq!(check_json_given("{\"m\":\"\"}", "m", false, bad), check_failed(NOT_HOST.into()));
        }
        assert_eq!(Machine::parse("control_api=yes").map(|m| m.control_api), Ok(true));
        assert_eq!(Machine::parse("control_api=no"), Ok(Machine::default()));
        assert!(Machine::parse("control_api=1").is_err());
    }

    #[test]
    fn the_engine_path_follows_the_arch_given_as_a_host_input() {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIBbTCCAROgAwIBAgIUVEV0akAhGtUt/h40Dr3Diz4+//EwCgYIKoZIzj0EAwIw\nDDEKMAgGA1UEAwwBYTAeFw0yNjEyMjEyMzEyMzNaFw0zNjEyMTgyMzEyMzNaMAwx\nCjAIBgNVBAMMAWEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQnrDgVrGxszqhr\nt1PU6OZ7SqMHYDYX0PGeG6PP5LrKnod6EEhtmSHQb8GkamI5oMvP8znA5OzQMy36\noc8lY5WNo1MwUTAdBgNVHQ4EFgQUYeCVpsxncSgTMIRAe3J1V7fq+bYwHwYDVR0j\nBBgwFoAUYeCVpsxncSgTMIRAe3J1V7fq+bYwDwYDVR0TAQH/BAUwAwEB/zAKBggq\nhkjOPQQDAgNIADBFAiEAon7af6Ga31GMn7MSUXLGKxvoX5Nh8CHtg6NpFtIjelIC\nIDjEba1vTz4rsx7kB9Tum9VWh7/64dxuJbrudLW5K7ts\n-----END CERTIFICATE-----\n";
        let conf = format!("{{\"m\":\"events {{ }}\\nhttp {{ server {{ listen 443 ssl; ssl_certificate c.pem; ssl_certificate_key engine:nosuchengine:k; }} }}\\n\",\"c.pem\":{}}}", quote(cert));
        let said = |machine: Machine| check_json_hosted(&conf, "m", true, BTreeMap::new(), machine);
        let dir = |arch: &str| format!("/usr/lib/{arch}-linux-gnu/engines-3/nosuchengine.so");
        let native = said(Machine::default());
        assert!(native.contains(&dir(twinx_engine::config::DEFAULT_ARCH)), "{native}");
        let arm = said(Machine { arch: Some("aarch64".into()), ..Machine::default() });
        assert!(arm.contains(&dir("aarch64")) && !arm.contains(&dir("x86_64")), "{arm}");
        assert_eq!(MapFiles::new(BTreeMap::new()).arch(), twinx_engine::config::DEFAULT_ARCH);
        assert_eq!(MapFiles::new(BTreeMap::new()).arched(Some("riscv64".into())).arch(), "riscv64");
    }

    #[test]
    fn the_open_file_limit_given_as_a_host_input_warns_as_nginx_t_does() {
        let conf = |events: &str| format!("{{\"m\":{}}}", quote(&format!("error_log stderr warn;\n{events}\nevents {{ worker_connections 30000; }}\n")));
        let warned = |text: &str, machine| check_json_hosted(text, "m", false, BTreeMap::new(), machine).contains("30000 worker_connections exceed open file resource limit: ");
        let limit = Machine { open_files: Some(20000), ..Machine::default() };
        assert!(!warned(&conf(""), Machine::default()));
        assert!(warned(&conf(""), limit.clone()));
        assert!(check_json_hosted(&conf(""), "m", false, BTreeMap::new(), limit.clone()).contains("limit: 20000"));
        assert!(check_json_hosted(&conf("worker_rlimit_nofile 25000;"), "m", false, BTreeMap::new(), limit.clone()).contains("limit: 25000"));
        assert!(!warned(&conf("worker_rlimit_nofile 30000;"), limit));
        assert!(!warned(&conf(""), Machine { open_files: Some(30000), ..Machine::default() }));
    }

    #[test]
    fn a_directive_over_several_lines_is_given_the_line_of_its_first_word() {
        let conf = "{\"m\":\"http\\n{\\n listen\\n 80\\n ;\\n}\\n\"}";
        assert_eq!(parse_json(conf, "m"), "{\"directives\":[{\"name\":\"http\",\"args\":[],\"block\":[{\"name\":\"listen\",\"args\":[\"80\"],\"block\":null,\"at\":{\"file\":\"m\",\"line\":3}}],\"at\":{\"file\":\"m\",\"line\":1}}]}");
        assert_eq!(check_json(conf, "m"), answer(r#"{"message":"\"listen\" directive is not allowed here","file":"m","line":3}"#, "", true));
    }

    #[test]
    fn a_request_is_explained_with_places_and_reasons() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nserver_name *.a.example;\nroot /srv;\nlocation ^~ /b/ {\ntry_files $uri /c;\n}\n}\n}\n"));
        assert_eq!(
            explain_json(&conf, "m", r#"{"scheme":"http","host":"www.a.example","method":"GET","path":"/b/x?q=1"}"#),
            concat!(
                r#"{"error":null,"notes":[],"handshake":null,"status":null,"server":{"file":"m","line":3,"reason":"wildcard","name":"*.a.example","address":"0.0.0.0:80","default_at":null},"#,
                r#""location":{"file":"m","line":7,"reason":"prefix_no_regex","args":["^~","/b/"],"adds_slash":false},"#,
                r#""settings":[{"name":"root","value":"/srv","file":"m","line":6},{"name":"index","value":"index.html","file":null,"line":null},{"name":"try_files","value":"$uri /c","file":"m","line":8}],"#,
                r#""not_evaluated":[{"name":"try_files","value":"$uri /c","file":"m","line":8}],"steps":["location /b/"],"answer":{"status":null,"text":null,"location":null},"may_differ":true}"#
            )
        );
        let none = |error: &str, status: &str| format!(r#"{{"error":{error},"notes":[],"handshake":null,"status":{status},"server":null,"location":null,"settings":[],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false}}"#);
        assert_eq!(explain_json(&conf, "m", r#"{"scheme":"http","host":"a","method":"GET","path":"/../x"}"#), none("null", "400"));
        assert_eq!(explain_json(&conf, "m", r#"{"scheme":"https","host":"a","method":"GET","path":"/"}"#), none(r#"{"message":"no server listens on port 443","file":null,"line":null}"#, "null"));
        let rejecting = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 443 ssl;\nssl_reject_handshake on;\n}\n}\n"));
        let rejected = r#"{"error":null,"notes":[],"handshake":"unrecognized_name","status":null,"server":null,"location":null,"settings":[],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false}"#;
        assert_eq!(explain_json(&rejecting, "m", r#"{"scheme":"https","host":"a","sni":"a","method":"GET","path":"/"}"#), rejected);
        assert!(explain_json(&rejecting, "m", r#"{"scheme":"https","host":"a","method":"GET","path":"/"}"#).contains(r#""handshake":null,"#));
        let verifying = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 443 ssl;\nserver_name a;\nssl_certificate c;\nssl_certificate_key k;\nssl_verify_client on;\nssl_client_certificate ca;\n}\n}\n"));
        let resumed = r#"{"scheme":"https","host":"a","sni":"a","resumed_hostname":"b","method":"GET","path":"/"}"#;
        let denied = at_nginx(Some("1.28"), explain_failed, || explain_json(&verifying, "m", resumed));
        assert!(denied.contains(r#""handshake":"access_denied","status":null,"server":null,"#), "{denied}");
        assert!(at_nginx(Some("1.29"), explain_failed, || explain_json(&verifying, "m", resumed)).contains(r#""handshake":null,"#));
        assert_eq!(explain_json("{\"m\":\"events { }\\nhttp {\\nproxy_timeout 1s;\\n}\"}", "m", r#"{"scheme":"http","host":"a","method":"GET","path":"/"}"#), none(r#"{"message":"\"proxy_timeout\" directive is not allowed here","file":"m","line":3}"#, "null"));
    }

    #[test]
    fn the_type_of_a_location_has_every_reason_that_explain_gives() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation = /e { }\nlocation /p { }\nlocation ^~ /n { }\nlocation ~ ^/r { }\nlocation /t {\nerror_page 403 @t;\nreturn 403;\n}\nlocation @t {\nreturn 200 t;\n}\nlocation $arg_v { }\n}\n}\n"));
        let reasons = [("/e", "exact"), ("/p", "prefix"), ("/n", "prefix_no_regex"), ("/r", "regex"), ("/t", "named"), ("/v?v=1", "predicate")];
        for (path, reason) in reasons {
            let said = at_nginx(Some("1.31"), explain_failed, || explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#)));
            let location = said.split_once(r#""location":{"#).unwrap_or_else(|| panic!("{path}: {said}")).1;
            assert!(location.split_once('}').unwrap().0.contains(&format!(r#""reason":"{reason}""#)), "{path}: {said}");
        }
        let written = include_str!("lib.rs").split_once("interface ExplainLocation extends Place {\n  reason: ").unwrap().1.split_once(';').unwrap().0;
        assert_eq!(written, reasons.map(|(_, r)| format!("\"{r}\"")).join(" | "));
    }

    #[test]
    fn the_type_of_a_request_has_every_version_that_explain_takes() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nhttp2 on;\n}\nserver {\nlisten 80 quic;\n}\n}\n"));
        let versions = (0..=4).flat_map(|major| std::iter::once(format!("HTTP/{major}")).chain((0..=9).map(move |minor| format!("HTTP/{major}.{minor}"))));
        let taken: Vec<String> = versions.filter(|version| {
            let said = at_nginx(Some("1.31"), explain_failed, || explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"/","version":"{version}"}}"#)));
            let refused = said.contains(&quote(&format!("invalid version \"{version}\" in the request")));
            assert!(refused || said.starts_with(r#"{"error":null,"#), "{version}: {said}");
            !refused
        }).map(|version| format!("\"{version}\"")).collect();
        let written = include_str!("lib.rs").split_once("interface HttpRequest {\n").unwrap().1.split_once("\n  version?: ").unwrap().1.split_once(';').unwrap().0;
        assert_eq!(written, taken.join(" | "));
    }

    #[test]
    fn a_request_follows_rewrites_to_its_final_location_and_answer() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation /a/ {\nrewrite ^/a/(.*)$ /b/$1 last;\n}\nlocation /b/ {\nreturn 200 b$uri;\n}\nlocation /i/ {\ninternal;\n}\nlocation /r {\nrewrite ^ /s permanent;\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        let a = ask("/a/x?q=1");
        assert!(a.contains(r#""location":{"file":"m","line":8,"reason":"prefix","args":["/b/"],"adds_slash":false}"#), "{a}");
        assert!(a.contains(r#""steps":["location /a/","rewrite m:6 /a/x -> /b/x?q=1 (last)","location /b/","return m:9 200 b/b/x"],"answer":{"status":200,"text":"b/b/x","location":null}"#), "{a}");
        assert!(ask("/r?z=1").contains(r#""answer":{"status":301,"text":null,"location":"/s?z=1"}"#));
        let slash = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation \"/p q/\" {\nproxy_pass http://127.0.0.1:81;\n}\n}\n}\n"));
        let p = explain_json(&slash, "m", r#"{"scheme":"http","host":"a","method":"GET","path":"/p%20q?k=v"}"#);
        assert!(p.contains(r#""adds_slash":true}"#) && p.contains(r#""steps":["location /p q/","adds slash status=301 /p%20q/?k=v"],"answer":{"status":301,"text":null,"location":"/p%20q/?k=v"}"#), "{p}");
        let moved = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nrewrite ^/o$ /p;\nrewrite ^/a$ /n;\nlocation /p/ {\nproxy_pass http://127.0.0.1:81;\n}\nlocation /a/ {\nproxy_pass http://127.0.0.1:81;\n}\nlocation /n {\nreturn 200 n;\n}\n}\n}\n"));
        let at = |path: &str| explain_json(&moved, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        let (o, a) = (at("/o"), at("/a"));
        assert!(o.contains(r#""line":7,"reason":"prefix","args":["/p/"],"adds_slash":true}"#) && o.contains(r#""answer":{"status":301,"text":null,"location":"/p/"}"#), "{o}");
        assert!(a.contains(r#""args":["/n"],"adds_slash":false}"#) && a.contains(r#""answer":{"status":200,"text":"n","location":null}"#), "{a}");
        let i = ask("/i/");
        assert!(i.contains(r#""status":404,"#) && i.contains(r#""steps":[],"answer":null"#), "{i}");
        let server_script = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nset $x 1;\nrewrite ^/o(.*)$ /n$1;\nlocation /n {\nreturn 200 n$uri$x;\n}\n}\n}\n"));
        let s = explain_json(&server_script, "m", r#"{"scheme":"http","host":"a","method":"GET","path":"/ox"}"#);
        assert!(s.contains(r#""steps":["rewrite m:6 /ox -> /nx (no flag)","location /n","return m:8 200 n/nx1"],"answer":{"status":200,"text":"n/nx1","location":null}"#), "{s}");
    }

    #[test]
    fn the_last_step_is_the_uri_proxy_pass_sends() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation /a/ {\nrewrite ^/a/(.*)$ /b/$1 last;\n}\nlocation /b/ {\nproxy_pass http://127.0.0.1:81/c/;\n}\nlocation /k/ {\nrewrite ^/k/(.*)$ /b/$1 break;\nproxy_pass http://127.0.0.1:81/c/;\n}\nlocation /d/ {\ndeny all;\nproxy_pass http://127.0.0.1:81/c/;\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        assert!(ask("/a/x").contains(r#""steps":["location /a/","rewrite m:6 /a/x -> /b/x (last)","location /b/","uri m:9 /c/x"],"#), "{}", ask("/a/x"));
        assert!(ask("/k/x").contains(r#""steps":["location /k/","rewrite m:12 /k/x -> /b/x (break)","uri m:13 /b/x"],"#), "{}", ask("/k/x"));
        assert!(ask("/d/x").contains(r#""steps":["location /d/"],"#), "{}", ask("/d/x"));
    }

    #[test]
    fn return_forms_answer_a_code_a_text_or_a_location() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation /c {\nreturn 403;\n}\nlocation /t {\nreturn 404 gone;\n}\nlocation /e {\nreturn 200;\n}\nlocation /r {\nreturn 301 /x;\n}\nlocation /u {\nreturn http://b/y;\n}\nlocation /n {\nreturn 302;\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        assert!(ask("/c").contains(r#""answer":{"status":403,"text":"","location":null}"#), "{}", ask("/c"));
        assert!(ask("/t").contains(r#""answer":{"status":404,"text":"gone","location":null}"#), "{}", ask("/t"));
        assert!(ask("/e").contains(r#""answer":{"status":200,"text":"","location":null}"#), "{}", ask("/e"));
        assert!(ask("/r").contains(r#""answer":{"status":301,"text":null,"location":"/x"}"#), "{}", ask("/r"));
        assert!(ask("/u").contains(r#""answer":{"status":302,"text":null,"location":"http://b/y"}"#), "{}", ask("/u"));
        assert!(ask("/n").contains(r#""answer":{"status":302,"text":null,"location":""}"#), "{}", ask("/n"));
    }

    #[test]
    fn a_rewrite_last_loop_answers_500_and_break_stays_in_its_location() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation /loop/ {\nrewrite ^/loop/(.*)$ /loop/x$1 last;\n}\nlocation /c/ {\nrewrite ^/c/(.*)$ /d/$1 break;\nreturn 403;\n}\nlocation /d/ {\nreturn 200 d;\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        let l = ask("/loop/y");
        assert_eq!(l.matches("\"location /loop/\"").count(), 11, "{l}");
        assert!(l.contains(r#""answer":{"status":500,"text":null,"location":null}"#), "{l}");
        let c = ask("/c/z");
        assert!(c.contains(r#""steps":["location /c/","rewrite m:9 /c/z -> /d/z (break)"],"answer":{"status":null,"text":null,"location":null}"#), "{c}");
        assert!(c.contains(r#""args":["/c/"]"#), "{c}");
    }

    #[test]
    fn try_files_with_an_unknown_variable_is_not_evaluated() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nroot /r;\nlocation / {\ntry_files $uri /x$pid =404;\n}\nlocation /n {\ntry_files /none @n$pid;\n}\nlocation /q {\ntry_files /none /f?a=$pid;\n}\nlocation /f {\nreturn 200 $args;\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}","files":["/r/","/r/a","/r/x"]}}"#));
        for (path, location, written, line) in [("/b", "/", "$uri /x$pid =404", 7), ("/n", "/n", "/none @n$pid", 10), ("/q", "/q", "/none /f?a=$pid", 13)] {
            let said = ask(path);
            let open = format!(r#"{{"name":"try_files","value":"{written}","file":"m","line":{line}}}"#);
            assert!(said.split(r#""not_evaluated":"#).nth(1).unwrap().contains(&open), "{said}");
            assert!(said.contains(&format!(r#""steps":["location {location}","try_files m:{line} unevaluated {written}"],"answer":{{"status":null,"text":null,"location":null}},"may_differ":true"#)), "{said}");
        }
        assert!(ask("/a").contains(r#""steps":["location /"],"#), "{}", ask("/a"));
    }

    #[test]
    fn try_files_that_finds_another_name_keeps_the_uri_as_received() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nroot /r;\nlocation / {\ntry_files $uri.html =404;\nproxy_pass http://127.0.0.1:81;\n}\nlocation /old/ {\nrewrite ^/old(/.*)$ $1 break;\ntry_files $uri.html =404;\nproxy_pass http://127.0.0.1:81;\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}","files":["/r/x.html"]}}"#));
        assert!(ask("/x?q=1").contains(r#""uri m:8 /x?q=1"]"#), "{}", ask("/x?q=1"));
        assert!(ask("/old/x?q=1").contains(r#""uri m:13 /x.html?q=1"]"#), "{}", ask("/old/x?q=1"));
    }

    #[test]
    fn a_client_that_is_refused_does_not_reach_try_files() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation / {\ndeny all;\ntry_files $uri @app;\n}\nlocation /r {\nallow 10.0.0.0/8;\ndeny all;\ntry_files $uri @app;\n}\nlocation @app {\nreturn 200 app;\n}\n}\n}\n"));
        let ask = |path: &str, client: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}","files":[]{client}}}"#));
        let refused = r#""access status=403"],"answer":{"status":403,"text":null,"location":null}"#;
        let app = r#""answer":{"status":200,"text":"app","location":null}"#;
        let open = r#""not_evaluated":[{"name":"try_files","value":"$uri @app","file":"m","line":12}],"steps":["location /r","access unevaluated"],"answer":{"status":null,"text":null,"location":null},"may_differ":true"#;
        for (path, client, expected) in [("/", "", refused), ("/r", "", open), ("/r", r#","client":"10.0.0.1""#, app), ("/r", r#","client":"192.0.2.7""#, refused)] {
            let said = ask(path, client);
            assert!(said.contains(expected), "{said}");
        }
    }

    #[test]
    fn a_password_or_a_subrequest_is_asked_for_before_try_files() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nauth_basic_user_file u;\nlocation /b {\nauth_basic r;\ntry_files $uri @app;\n}\nlocation /r {\nauth_request /auth;\ntry_files $uri @app;\n}\nlocation /off {\nauth_basic off;\nauth_request off;\ntry_files $uri @app;\n}\nlocation /deny {\nauth_basic r;\ndeny all;\ntry_files $uri @app;\n}\nlocation /any {\nsatisfy any;\nauth_basic r;\nallow 10.0.0.0/8;\ndeny all;\ntry_files $uri @app;\n}\nlocation @app {\nreturn 200 app;\n}\n}\n}\n"));
        let ask = |path: &str, client: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}","files":[]{client}}}"#));
        let app = r#""answer":{"status":200,"text":"app","location":null}"#.to_string();
        let open = |path: &str, by: &str, line: u32| format!(r#""not_evaluated":[{{"name":"try_files","value":"$uri @app","file":"m","line":{line}}}],"steps":["location {path}","{by} unevaluated"],"answer":{{"status":null,"text":null,"location":null}},"may_differ":true"#);
        for (path, client, expected) in [
            ("/b", "", open("/b", "auth_basic", 8)), ("/r", "", open("/r", "auth_request", 12)), ("/off", "", app.clone()),
            ("/deny", "", r#""access status=403"],"answer":{"status":403,"text":null,"location":null}"#.into()),
            ("/any", "", open("/any", "auth_basic", 29)), ("/any", r#","client":"192.0.2.7""#, open("/any", "auth_basic", 29)), ("/any", r#","client":"10.0.0.1""#, app),
        ] {
            let said = ask(path, client);
            assert!(said.contains(&expected), "{said}");
        }
    }

    #[test]
    fn a_matching_location_if_gives_the_if_level_settings() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nroot /r;\nlocation /a/ {\nadd_header X loc;\nif ($arg_q) {\nroot /q;\nadd_header X if;\n}\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        let hit = ask("/a/x?q=1");
        assert!(hit.contains(r#""settings":[{"name":"root","value":"/q","file":"m","line":9},"#), "{hit}");
        assert!(hit.contains(r#"{"name":"add_header","value":"X if","file":"m","line":10}]"#), "{hit}");
        assert!(hit.contains(r#""not_evaluated":[{"name":"if","#), "{hit}");
        let miss = ask("/a/x");
        assert!(miss.contains(r#""settings":[{"name":"root","value":"/r","file":"m","line":5},"#), "{miss}");
        assert!(miss.contains(r#"{"name":"add_header","value":"X loc","file":"m","line":7}]"#), "{miss}");
    }

    #[test]
    fn a_matching_location_if_keeps_the_fastcgi_settings() {
        let conf = format!("{{\"m\":{}}}", quote("events { }\nhttp {\nserver {\nlisten 80;\nlocation / {\nfastcgi_param A b;\nfastcgi_pass 127.0.0.1:81;\nif ($arg_a) { }\nif ($arg_b) {\nfastcgi_pass 127.0.0.1:82;\n}\n}\n}\n}\n"));
        let ask = |path: &str| explain_json(&conf, "m", &format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"{path}"}}"#));
        let param = r#"{"name":"fastcgi_param","value":"A b","file":"m","line":6},"#;
        for path in ["/", "/?a=1"] {
            let kept = ask(path);
            assert!(kept.contains(&format!(r#"{param}{{"name":"fastcgi_pass","value":"127.0.0.1:81","file":"m","line":7}}]"#)), "{kept}");
        }
        let own = ask("/?b=1");
        assert!(own.contains(&format!(r#"{param}{{"name":"fastcgi_pass","value":"127.0.0.1:82","file":"m","line":10}}]"#)), "{own}");
    }

    fn read_request(json: &str) -> Result<Ask, String> {
        super::read_request(json).and_then(|r| match r { Request::Http(ask) => Ok(ask), Request::Stream(..) | Request::Mail(_) => Err("not http".into()) })
    }

    fn streamed(minor: &str, stream: &str, more: &str) -> String {
        let conf = format!("{{\"m\":{}}}", quote(&format!("events {{ }}\nstream {{\n{stream}\n}}\n")));
        at_nginx(Some(minor), explain_failed, || explain_json(&conf, "m", &format!(r#"{{"scheme":"stream","host":"127.0.0.1",{more}}}"#)))
    }

    #[test]
    fn a_stream_connection_is_explained_with_its_server_settings_and_text() {
        for minor in ["1.18", "1.31"] {
            assert_eq!(
                streamed(minor, "server {\nlisten 9000;\nreturn \"a b\";\n}", r#""port":9000"#),
                concat!(
                    r#"{"error":null,"notes":[],"handshake":null,"status":null,"server":{"file":"m","line":3,"reason":"first","name":null,"address":"0.0.0.0:9000","default_at":null},"location":null,"#,
                    r#""settings":[{"name":"listen","value":"9000","file":"m","line":4},{"name":"return","value":"a b","file":"m","line":5}],"#,
                    r#""not_evaluated":[],"steps":[],"answer":{"status":null,"text":"a b","location":null},"may_differ":false}"#
                )
            );
        }
        let marked = "server { listen 9000; server_name a; return a; }\nserver { listen 9000 default_server; server_name b; return b; }\nserver { listen 9000 udp; return u; }\nserver { listen unix:/s; return s; }";
        let b = streamed("1.31", marked, r#""port":9000,"sni":"a""#);
        assert!(b.contains(r#""line":4,"reason":"default_server","name":null,"address":"0.0.0.0:9000","default_at":{"file":"m","line":4}}"#), "{b}");
        assert!(b.contains(r#""not_evaluated":[],"steps":[],"answer":{"status":null,"text":"b","location":null},"may_differ":false"#), "{b}");
        assert!(streamed("1.31", marked, r#""port":9000,"udp":true"#).contains(r#""text":"u""#));
        assert!(streamed("1.31", marked, r#""port":0,"unix":"/s""#).contains(r#""text":"s""#));
        assert!(streamed("1.31", marked, r#""port":9001"#).contains(r#"{"error":{"message":"no server listens on port 9001","#));
    }

    #[test]
    fn a_stream_return_or_pass_with_an_unknown_variable_is_not_evaluated() {
        let v = streamed("1.31", "server {\nlisten 9000;\nreturn $remote_addr;\n}", r#""port":9000"#);
        assert!(v.contains(r#""not_evaluated":[{"name":"return","value":"$remote_addr","file":"m","line":5}],"steps":[],"answer":null,"may_differ":true"#), "{v}");
        let m = streamed("1.31", "map $server_addr $m { 127.0.0.1 \"on $server_port\"; }\nserver {\nlisten 9000;\nreturn $m;\n}", r#""port":9000"#);
        assert!(m.contains(r#""not_evaluated":[],"steps":[],"answer":{"status":null,"text":"on 9000","location":null},"may_differ":false"#), "{m}");
        let p = streamed("1.31", "server {\nlisten 9000;\npass 127.0.0.1:$server_port;\n}", r#""port":9000"#);
        assert!(p.contains(r#""not_evaluated":[{"name":"pass","value":"127.0.0.1:$server_port","file":"m","line":5}],"steps":[],"answer":null,"may_differ":true"#), "{p}");
        let x = streamed("1.31", "server {\nlisten 9000;\nproxy_pass 127.0.0.1:81;\n}", r#""port":9000"#);
        assert!(x.contains(r#"{"name":"proxy_pass","value":"127.0.0.1:81","file":"m","line":5}],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false"#), "{x}");
    }

    #[test]
    fn a_stream_proxy_pass_has_the_values_of_its_variables() {
        let conf = "map $server_port $to { 9000 127.0.0.1:81; }\nserver {\nlisten 9000;\nproxy_pass $to;\n}\nserver {\nlisten 9001;\nproxy_pass $remote_addr:81;\n}\nserver { listen 9002; pass 127.0.0.1:9001; }";
        let known = streamed("1.31", conf, r#""port":9000"#);
        assert!(known.contains(r#"{"name":"proxy_pass","value":"127.0.0.1:81","file":"m","line":6}],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false"#), "{known}");
        let unknown = streamed("1.31", conf, r#""port":9001"#);
        assert!(unknown.contains(r#"{"name":"proxy_pass","value":"$remote_addr:81","file":"m","line":10}],"not_evaluated":[{"name":"proxy_pass","value":"$remote_addr:81","file":"m","line":10}],"steps":[],"answer":null,"may_differ":true"#), "{unknown}");
        let passed = streamed("1.31", conf, r#""port":9002"#);
        assert!(passed.contains(r#""not_evaluated":[{"name":"proxy_pass","value":"$remote_addr:81","file":"m","line":10}],"steps":["pass 127.0.0.1:9001","stream server m:8"],"answer":null,"may_differ":true"#), "{passed}");
    }

    #[test]
    fn a_stream_pass_is_followed_to_the_server_that_answers() {
        let conf = "server {\nlisten 9000;\npass 127.0.0.1:81;\n}\nserver { listen 9001; pass 127.0.0.1:9002; }\nserver { listen 9002; return r; }\nserver { listen 9003; pass 127.0.0.1:9004; }\nserver { listen 9004 ssl; ssl_reject_handshake on; return j; }\n}\nhttp {\nserver { listen 81; }";
        let said = |port: u16| streamed("1.31", conf, &format!(r#""port":{port}"#));
        let h = said(9000);
        assert!(h.contains(r#""server":{"file":"m","line":3,"#) && h.contains(r#""not_evaluated":[],"steps":["pass 127.0.0.1:81","http default server m:13"],"answer":null,"may_differ":false"#), "{h}");
        let s = said(9001);
        assert!(s.contains(r#""steps":["pass 127.0.0.1:9002","stream server m:8"],"answer":{"status":null,"text":"r","location":null},"may_differ":false"#), "{s}");
        let j = said(9003);
        assert!(j.contains(r#""handshake":"unrecognized_name","status":null,"server":{"file":"m","line":9,"#) && j.contains(r#""steps":["pass 127.0.0.1:9004","stream server m:10"],"answer":null"#), "{j}");
        let none = streamed("1.31", "server { listen 9000; pass 127.0.0.1:81; }", r#""port":9000"#);
        assert!(none.contains(r#""steps":["pass 127.0.0.1:81","port not found for \"127.0.0.1:81\""],"answer":{"status":null,"text":"","location":null}"#), "{none}");
    }

    #[test]
    fn a_stream_connection_the_rules_refuse_is_closed_with_403() {
        let conf = "deny 192.0.2.0/24;\nserver {\nlisten 9000;\nreturn a;\n}\nserver { listen 9001; allow all; pass 127.0.0.1:9000; }\nserver { listen 9002 ssl; ssl_reject_handshake on; return b; }";
        let said = |port: u16, client: &str| streamed("1.31", conf, &format!(r#""port":{port}{client}"#));
        let (inside, outside) = (r#","client":"192.0.2.7""#, r#","client":"198.51.100.1""#);
        let closed = r#""answer":{"status":403,"text":"","location":null},"may_differ":false"#;
        let d = said(9000, inside);
        assert!(d.contains(&format!(r#""not_evaluated":[],"steps":["access forbidden by rule"],{closed}"#)) && d.contains(r#""server":{"file":"m","line":4,"#), "{d}");
        let p = said(9001, inside);
        assert!(p.contains(&format!(r#""steps":["pass 127.0.0.1:9000","stream server m:4","access forbidden by rule"],{closed}"#)), "{p}");
        assert!(said(9002, inside).contains(&format!(r#""steps":["access forbidden by rule"],{closed}"#)));
        assert!(said(9000, outside).contains(r#""steps":[],"answer":{"status":null,"text":"a","location":null},"may_differ":false"#));
        let open = r#""not_evaluated":[{"name":"deny","value":"192.0.2.0/24","file":"m","line":3}]"#;
        let u = said(9000, "");
        assert!(u.contains(&format!(r#"{open},"steps":[],"answer":null,"may_differ":true"#)), "{u}");
        let r = said(9002, "");
        assert!(r.contains(r#""handshake":"unrecognized_name""#) && r.contains(open) && r.contains(r#""may_differ":true"#), "{r}");
    }

    #[test]
    fn a_stream_choice_by_sni_is_made_over_tls_and_by_preread_without_it() {
        let closed = r#""not_evaluated":[],"steps":[],"answer":{"status":null,"text":"a","location":null},"may_differ":false"#;
        let two = |listen: &str, more: &str| format!("server {{ listen 9000{listen}; server_name a; {more} return a; }}\nserver {{ listen 9000; server_name b *.c; return b; }}\nserver {{ listen 9001; server_name d; return d; }}");
        let (sni, none) = (r#""port":9000,"sni":"b""#, r#""port":9000,"sni":null"#);
        let ssl = two(" ssl", "ssl_certificate c; ssl_certificate_key k;");
        let preread = two("", "ssl_preread on;");
        for minor in ["1.25", "1.31"] {
            for conf in [&ssl, &preread] {
                let b = streamed(minor, conf, sni);
                assert!(b.contains(r#""server":{"file":"m","line":4,"reason":"exact","name":"b","address":"0.0.0.0:9000","default_at":null}"#), "{b}");
                assert!(b.contains(r#""not_evaluated":[],"steps":[],"answer":{"status":null,"text":"b","location":null},"may_differ":false"#), "{b}");
                assert!(streamed(minor, conf, r#""port":9000,"sni":"x.c""#).contains(r#""reason":"wildcard","name":"*.c""#));
                assert!(streamed(minor, conf, none).contains(closed), "{}", streamed(minor, conf, none));
            }
        }
        assert!(streamed("1.24", "server { listen 9000; ssl_preread on; return a; }", sni).contains(closed));
        let both = two(" ssl", "ssl_certificate c; ssl_certificate_key k; ssl_preread on;");
        assert!(streamed("1.31", &both, none).contains(r#""not_evaluated":[{"name":"ssl_preread","value":"on","file":"m","line":3}],"steps":[],"answer":null,"may_differ":true"#));
        let rejecting = streamed("1.31", "server { listen 9000 ssl; ssl_reject_handshake on; return a; }", none);
        assert_eq!(rejecting, r#"{"error":null,"notes":[],"handshake":"unrecognized_name","status":null,"server":null,"location":null,"settings":[],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false}"#);
    }

    #[test]
    fn a_stream_request_is_read_strictly() {
        let read = |more: &str| super::read_request(&format!(r#"{{"scheme":"stream","host":"a"{more}}}"#)).map(|r| match r { Request::Stream(to) => (to.port, to.unix, to.udp, to.sni), _ => panic!("not stream") });
        assert_eq!(read(r#","port":1"#), Ok((1, None, false, None)));
        assert_eq!(read(r#","port":1,"unix":"/s","udp":true,"sni":"b","headers":null"#), Ok((1, Some("/s".into()), true, Some("b".into()))));
        for (name, value) in [("method", "\"GET\""), ("path", "\"/\""), ("headers", "{}"), ("version", "\"HTTP/1.1\""), ("host_header", "true"), ("authority", "\"a\""), ("files", "[]"), ("resumed_hostname", "\"a\"")] {
            assert_eq!(read(&format!(r#","port":1,"{name}":{value}"#)), Err(format!("\"{name}\" is not allowed in a request with scheme \"stream\"")));
        }
        for bad in ["", r#","port":null"#, r#","port":"1""#, r#","port":1,"udp":1"#, r#","port":1,"extra":1"#, r#","port":1,"unix":"""#, r#","port":1,"sni":"a\nb""#] { assert!(read(bad).is_err(), "{bad}") }
        let http = |more: &str| super::read_request(&format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"/"{more}}}"#)).err();
        assert_eq!(http(""), None);
        assert_eq!(http(r#","udp":false"#), http(r#","extra":1"#));
    }

    fn mailed(minor: &str, mail: &str, port: u16) -> String {
        let conf = format!("{{\"m\":{}}}", quote(&format!("events {{ }}\nmail {{\nauth_http 127.0.0.1:9;\n{mail}\n}}\n")));
        at_nginx(Some(minor), explain_failed, || explain_json(&conf, "m", &format!(r#"{{"scheme":"mail","host":"127.0.0.1","port":{port}}}"#)))
    }

    #[test]
    fn a_mail_connection_is_explained_with_its_server_protocol_and_tls_mode() {
        for minor in ["1.18", "1.31"] {
            assert_eq!(
                mailed(minor, "server {\nlisten 143;\n}\nserver {\nlisten 127.0.0.2:143;\nprotocol pop3;\n}", 143),
                concat!(
                    r#"{"error":null,"notes":[],"handshake":null,"status":null,"server":{"file":"m","line":4,"reason":"first","name":null,"address":"0.0.0.0:143","default_at":null},"location":null,"#,
                    r#""settings":[{"name":"listen","value":"143","file":"m","line":5},{"name":"protocol","value":"imap","file":null,"line":null},{"name":"auth_http","value":"127.0.0.1:9","file":"m","line":3}],"#,
                    r#""not_evaluated":[],"steps":[],"answer":null,"may_differ":false}"#
                )
            );
        }
        let keys = "ssl_certificate c;\nssl_certificate_key k;";
        let only = mailed("1.31", &format!("{keys}\nserver {{\nlisten 2525;\nprotocol smtp;\nstarttls only;\n}}"), 2525);
        assert!(only.contains(r#"{"name":"protocol","value":"smtp","file":"m","line":8},{"name":"starttls","value":"only","file":"m","line":9},{"name":"auth_http","#), "{only}");
        let listen = mailed("1.31", &format!("{keys}\nserver {{\nlisten 993 ssl;\n}}"), 993);
        assert!(listen.contains(r#""settings":[{"name":"listen","value":"993 ssl","file":"m","line":7},{"name":"protocol","value":"imap","file":null,"line":null},{"name":"auth_http","#), "{listen}");
        let on = |minor: &str| mailed(minor, &format!("{keys}\nserver {{\nlisten 995;\nssl on;\n}}"), 995);
        assert!(on("1.24").contains(r#"{"name":"protocol","value":"pop3","file":null,"line":null},{"name":"ssl","value":"on","file":"m","line":8},{"name":"auth_http","#), "{}", on("1.24"));
        assert!(on("1.31").contains(r#""server":null"#), "{}", on("1.31"));
        assert!(mailed("1.31", "server { listen 143; }", 25).contains(r#"{"error":{"message":"no server listens on port 25","#));
    }

    #[test]
    fn a_mail_server_on_a_host_name_may_be_the_one() {
        let named = "server { listen 143; }\nserver { listen a.example:143; }";
        let both = mailed("1.31", named, 143);
        assert!(both.contains(r#""address":"0.0.0.0:143""#) && both.contains(r#""may_differ":true"#), "{both}");
    }

    #[test]
    fn a_mail_request_is_read_strictly() {
        let read = |more: &str| super::read_request(&format!(r#"{{"scheme":"mail","host":"a"{more}}}"#)).map(|r| match r { Request::Mail(to) => (to.host, to.port), _ => panic!("not mail") });
        assert_eq!(read(r#","port":25"#), Ok(("a".into(), 25)));
        assert_eq!(read(r#","port":25,"sni":null,"unix":null,"headers":null"#), Ok(("a".into(), 25)));
        for (name, value) in [("method", "\"GET\""), ("path", "\"/\""), ("headers", "{}"), ("version", "\"HTTP/1.1\""), ("host_header", "true"), ("authority", "\"a\""), ("files", "[]"), ("resumed_hostname", "\"a\""), ("sni", "\"a\""), ("udp", "false"), ("unix", "\"/s\"")] {
            assert_eq!(read(&format!(r#","port":25,"{name}":{value}"#)), Err(format!("\"{name}\" is not allowed in a request with scheme \"mail\"")));
        }
        for bad in ["", r#","port":null"#, r#","port":"25""#, r#","port":25,"extra":1"#, r#","port":25,"host":"a\nb""#] { assert!(read(bad).is_err(), "{bad}") }
    }

    #[test]
    fn a_request_is_read_strictly() {
        let read = |json: &str| read_request(json).map(|a| (a.host, a.authority, a.port, a.headers.len()));
        assert_eq!(read(r#"{"scheme":"https","host":"::1","port":null,"method":"GET","path":"/","headers":null}"#), Ok(("[::1]".into(), "[::1]".into(), 443, 0)));
        assert_eq!(read(r#"{"scheme":"http","host":"a","port":8080,"method":"GET","path":"/","headers":{"X":"y"}}"#), Ok(("a".into(), "a:8080".into(), 8080, 1)));
        assert_eq!(read_request(r#"{"scheme":"http","host":"a","unix":"/a.sock","method":"GET","path":"/"}"#).map(|a| a.unix), Ok(Some("/a.sock".into())));
        assert_eq!(read_request(r#"{"scheme":"http","host":"a","unix":null,"method":"GET","path":"/"}"#).map(|a| a.unix), Ok(None));
        assert_eq!(read_request(r#"{"scheme":"https","host":"a","sni":"b","method":"GET","path":"/"}"#).map(|a| a.sni), Ok(Some("b".into())));
        assert_eq!(read_request(r#"{"scheme":"https","host":"a","sni":null,"method":"GET","path":"/"}"#).map(|a| a.sni), Ok(None));
        assert_eq!(read_request(r#"{"scheme":"https","host":"a","sni":"b","resumed_hostname":"c","method":"GET","path":"/"}"#).map(|a| a.resumed_hostname), Ok(Some("c".into())));
        assert_eq!(read_request(r#"{"scheme":"https","host":"a","resumed_hostname":null,"method":"GET","path":"/"}"#).map(|a| a.resumed_hostname), Ok(None));
        assert!(read_request(r#"{"scheme":"https","host":"a","resumed_hostname":"c\nd","method":"GET","path":"/"}"#).is_err());
        let files = |json: &str| read_request(&format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"/","files":{json}}}"#)).map(|a| a.files);
        assert_eq!(files(r#"["/srv/a", "/srv/d/", "/"]"#), Ok(Some(vec![("/srv/a".into(), false), ("/srv/d/".into(), true), ("/".into(), true)])));
        assert_eq!(files("[]"), Ok(Some(Vec::new())));
        assert_eq!(files("null"), Ok(None));
        for bad in ["\"/a\"", "[\"a\"]", "[1]", "[\"/a\",]", "{}"] { assert!(files(bad).is_err(), "{bad}") }
        let head = |json: &str| read_request(json).map(|a| explain::head(&a));
        assert_eq!(head(r#"{"scheme":"http","host":"a","method":"GET","path":"/","version":"HTTP/1.0","host_header":false}"#), Ok("GET / HTTP/1.0\r\n\r\n".into()));
        assert_eq!(head(r#"{"scheme":"http","host":"a","port":8080,"authority":"b","method":"GET","path":"/","version":"HTTP/2"}"#), Ok("GET / HTTP/2.0\r\nHost: b\r\n\r\n".into()));
        for version in ["HTTP/3", "HTTP/3.0"] {
            assert_eq!(head(&format!(r#"{{"scheme":"https","host":"a","authority":"b","method":"GET","path":"/","version":"{version}"}}"#)), Ok("GET / HTTP/3.0\r\nHost: b\r\n\r\n".into()));
        }
        for json in ["", "null", "[]", "{}", r#"{"scheme":"http","host":"a","method":"GET"}"#, r#"{"scheme":"ftp","host":"a","method":"GET","path":"/"}"#] { assert!(read(json).is_err(), "{json}") }
        for more in [r#""port":65536"#, r#""port":-1"#, r#""port":80.5"#, r#""port":"80""#, r#""extra":1"#, r#""headers":[]"#, r#""headers":{"a":{}}"#, r#""headers":{"a":"b\nc: d"}"#, r#""headers":{"a:b":"c"}"#, r#""method":"GET /x""#, r#""path":"/ HTTP/1.1\r\nX: y""#, r#""version":"HTTP/4.0""#, r#""authority":"a\nb""#, r#""host_header":1"#, r#""unix":"""#, r#""unix":1"#] {
            let json = format!(r#"{{"scheme":"http","host":"a","method":"GET","path":"/",{more}}}"#);
            assert!(read(&json).is_err(), "{json}");
        }
    }

    #[test]
    fn a_client_address_decides_a_geo_of_the_client() {
        let conf = |more: &str, listen: &str| format!(r#"{{"m":"events {{ }}\nhttp {{\ngeo $g {{ default out; 192.0.2.0/24 in; }}\ngeo $p {{ default out; proxy 192.0.2.0/24; 203.0.113.0/24 forwarded; }}\nserver {{\nlisten {listen}; {more}\nlocation / {{ return 200 \"$remote_addr $g $p\"; }}\n}}\n}}"}}"#);
        let ask = |more: &str, listen: &str, host: &str, given: &str| explain_json(&conf(more, listen), "m", &format!(r#"{{"scheme":"http","host":"{host}","method":"GET","path":"/"{given}}}"#));
        let text = |given: &str| ask("", "80", "10.0.0.7", given);
        assert!(text(r#","client":"192.0.2.7""#).contains(r#""text":"192.0.2.7 in out""#), "{}", text(r#","client":"192.0.2.7""#));
        assert!(text(r#","client":"198.51.100.1""#).contains(r#""text":"198.51.100.1 out out""#));
        assert!(text(r#","client":"192.0.2.7","headers":{"X-Forwarded-For":"203.0.113.5"}"#).contains(r#""text":"192.0.2.7 in forwarded""#));
        let unknown = text("");
        assert!(!unknown.contains(r#""text":"192"#) && unknown.contains(r#""text":null"#), "{unknown}");
        for same in [text(r#","client":null"#), text(r#","client":"2001:db8::1""#)] { assert_eq!(same, unknown) }
        assert!(ask("", "[::]:80", "::1", r#","client":"2001:db8::1""#).contains(r#""text":"2001:db8::1 out out""#));
        let given = r#","client":"192.0.2.7""#;
        for more in ["set_real_ip_from 192.0.2.0/24;", "location /x { set_real_ip_from 192.0.2.7; }"] { assert!(ask(more, "80", "10.0.0.7", given).contains(r#""text":null"#), "{more}") }
        assert!(ask("set_real_ip_from 10.0.0.0/8;", "80", "10.0.0.7", given).contains(r#""text":"192.0.2.7 in out""#));
        for bad in [r#","client":"a""#, r#","client":"192.0.2.7:80""#, r#","client":"""#] { assert!(text(bad).contains("invalid client address"), "{bad}") }
        assert!(text(r#","client":"192.0.2.7","unix":"/s""#).contains(r#"\"client\" is not allowed in a request with \"unix\""#));
    }

    #[test]
    fn a_client_address_gives_the_text_of_a_stream_return() {
        let given = |client: &str| streamed("1.31", "geo $g { default out; 192.0.2.0/24 in; }\nserver { listen 9000; return \"$remote_addr $g\"; }", &format!(r#""port":9000,"client":"{client}""#));
        assert!(given("192.0.2.7").contains(r#""answer":{"status":null,"text":"192.0.2.7 in","location":null},"may_differ":false"#), "{}", given("192.0.2.7"));
        assert!(given("198.51.100.1").contains(r#""text":"198.51.100.1 out""#));
        assert!(explain_json(r#"{"m":""}"#, "m", r#"{"scheme":"mail","host":"a","port":25,"client":"192.0.2.7"}"#).contains("is not allowed in a request with scheme"));
    }

    #[test]
    fn the_request_type_names_every_key_read() {
        let types = include_str!("lib.rs");
        let start = types.find("export interface HttpRequest {").unwrap();
        let block = &types[start..start + types[start..].find("\n}").unwrap()];
        for key in ["scheme", "host", "port", "unix", "method", "path", "headers", "version", "host_header", "authority", "files", "sni", "resumed_hostname", "client"] {
            assert!(block.contains(&format!("\n  {key}")), "{key}");
        }
        let start = types.find("export interface StreamRequest {").unwrap();
        let block = &types[start..start + types[start..].find("\n}").unwrap()];
        for key in ["scheme", "host", "port", "unix", "sni", "udp", "client"] {
            assert!(block.contains(&format!("\n  {key}")), "{key}");
        }
        let start = types.find("export interface MailRequest {").unwrap();
        let block = &types[start..start + types[start..].find("\n}").unwrap()];
        assert_eq!(block.lines().skip(1).collect::<Vec<_>>(), ["  scheme: \"mail\";", "  host: string;", "  port: number;"]);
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
    fn a_path_outside_the_given_files_is_not_given() {
        let f = files(&["a.conf"]);
        assert!(f.read(Path::new("a.conf")).is_ok());
        assert_eq!(f.read(Path::new("b.conf")).err().unwrap(), "file \"b.conf\" was not given");
    }

    const CONF: &str = "/etc/nginx/nginx.conf";

    const FORMS: [&str; 5] = ["./conf.d/", "../nginx/conf.d/", ".//conf.d//", "conf.d/./", "/etc//nginx/x/../conf.d/"];

    fn included(form: &str, name: &str, given: &str, whole: bool) -> String {
        let main = format!("include {form}{name};\nevents {{ }}\n");
        check_json_with(&object(&[(CONF.into(), main), (given.into(), "\nbogus;\n".into())]), CONF, whole)
    }

    fn named(form: &str) -> String {
        let file = if form.starts_with('/') { format!("{form}a.conf") } else { format!("/etc/nginx/{form}a.conf") };
        format!(r#""error":{{"message":"unknown directive \"bogus\"","file":"{file}","line":2}}"#)
    }

    #[test]
    fn a_plain_include_in_another_form_finds_the_file_and_names_it_as_written() {
        for form in FORMS {
            for whole in [false, true] {
                let answer = included(form, "a.conf", "/etc/nginx/conf.d/a.conf", whole);
                assert!(answer.contains(&named(form)), "{form} {whole} {answer}");
            }
        }
    }

    #[test]
    fn a_pattern_in_another_form_finds_the_file_and_names_it_as_written() {
        for form in FORMS {
            for whole in [false, true] {
                let answer = included(form, "*.conf", "/etc/nginx/conf.d/a.conf", whole);
                assert!(answer.contains(&named(form)), "{form} {whole} {answer}");
            }
        }
    }

    #[test]
    fn a_file_given_under_another_form_is_found_by_its_plain_name() {
        for given in FORMS.map(|f| if f.starts_with('/') { format!("{f}a.conf") } else { format!("/etc/nginx/{f}a.conf") }) {
            for name in ["a.conf", "*.conf"] {
                for whole in [false, true] {
                    let answer = included("conf.d/", name, &given, whole);
                    assert!(answer.contains(&named("conf.d/")), "{given} {name} {whole} {answer}");
                }
            }
        }
    }

    #[test]
    fn relative_names_are_found_in_another_form() {
        let f = files(&["conf.d/a.conf", "../x.conf"]);
        for path in ["./conf.d/a.conf", "conf.d//a.conf", "conf.d/../conf.d/a.conf", "./../x.conf", "conf.d/../../x.conf"] { assert!(f.read(Path::new(path)).is_ok(), "{path}") }
        assert_eq!(glob(&f, "./conf.d/*.conf"), ["./conf.d/a.conf"]);
        assert_eq!(glob(&f, ".././*.conf"), [".././x.conf"]);
        assert_eq!(glob(&f, "*/../conf.d//?.conf"), ["conf.d/../conf.d//a.conf"]);
    }

    #[test]
    fn the_given_name_equal_as_text_comes_first() {
        let f = MapFiles::new(["/c/./a", "/c/a", "/c//a"].map(|k| (k.to_string(), k.as_bytes().to_vec())).into());
        for path in ["/c/./a", "/c/a", "/c//a"] { assert_eq!(f.bytes(Path::new(path), None), Ok(path.as_bytes().to_vec())) }
        assert_eq!(glob(&f, "/c/*"), ["/c/a"]);
        assert_eq!(glob(&f, "/c/./*"), ["/c/./a"]);
    }

    #[test]
    fn other_files_directories_and_times_are_found_in_another_form() {
        let f = files(&["/etc/nginx/tls/a.pem"]).timed([("/etc/nginx/tls/a.pem".to_string(), 7)].into());
        for path in ["/etc/nginx/./tls/a.pem", "/etc/nginx/../nginx/tls/a.pem", "/etc/nginx//tls/a.pem"] {
            assert_eq!((f.bytes(Path::new(path), None), f.mtime(Path::new(path)), f.is_dir(Path::new(path))), (Ok(Vec::new()), Some(7), Ok(false)), "{path}");
        }
        for path in ["/etc/nginx/./tls", "/etc/nginx/tls/../tls/", "/etc//nginx", "/"] { assert_eq!(f.is_dir(Path::new(path)), Ok(true), "{path}") }
        for path in ["/etc/nginx/tls/a.pem/", "/etc/nginx/tls/a.pem/."] { assert_eq!(f.bytes(Path::new(path), None), Err(config::Unread::NotGiven), "{path}") }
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
            assert_eq!(check_json(&json, "nginx.conf"), answer(&error, "", true));
            assert_eq!(checked("events { }\n"), answer("null", "", false));
        }
    }

    #[test]
    fn a_chain_of_includes_reads_up_to_the_limit() {
        for n in [1, 10, MAX_OPEN_FILES] {
            assert_eq!(check_json(&chain(n), "f0.conf"), answer("null", "", false));
        }
        assert!(check_json(&chain(MAX_OPEN_FILES + 1), "f0.conf").contains("(24: Too many open files)"));
    }

    #[test]
    fn many_files_side_by_side_are_not_limited() {
        let mut list: Vec<(String, String)> = (0..MAX_OPEN_FILES * 4).map(|i| (format!("conf.d/{i}.conf"), format!("server {{ listen 127.0.0.1:{}; }}\n", 1000 + i))).collect();
        list.push(("nginx.conf".into(), "events { worker_connections 1024; }\nhttp {\ninclude conf.d/*.conf;\n}\n".into()));
        assert_eq!(check_json(&object(&list), "nginx.conf"), answer("null", "", false));
    }

    #[test]
    fn the_files_object_is_read_with_escapes() {
        let m = read_files(r#"{"a.conf":"x \"q\"\né😀","b":""}"#).unwrap();
        assert_eq!(m["a.conf"], "x \"q\"\n\u{e9}\u{1f600}".as_bytes());
        assert_eq!(m["b"], b"");
        assert_eq!(read_files("{}").unwrap().len(), 0);
        assert!(read_files(r#"{"a":1}"#).is_none());
        assert!(read_files("[]").is_none());
        assert!(read_files("").is_none());
    }

    #[test]
    fn a_file_may_be_given_as_bytes() {
        let m = read_files(r#"{"a":[0, 255,1],"b":{"0":171,"1":205},"c":[],"d":{}}"#).unwrap();
        assert_eq!(m["a"], [0, 255, 1]);
        assert_eq!(m["b"], [171, 205]);
        assert!(m["c"].is_empty() && m["d"].is_empty());
        assert!(read_files(r#"{"a":[256]}"#).is_none());
        assert!(read_files(r#"{"a":[1,]}"#).is_none());
        assert!(read_files(r#"{"a":{"1":1}}"#).is_none());
        assert!(read_files(r#"{"a":{"0":"x"}}"#).is_none());
        assert!(read_files(r#"{"a":true}"#).is_none());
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
            r#"{"error":{"message":"file \"missing.conf\" was not given","file":"nginx.conf","line":2}}"#
        );
        assert_eq!(
            parse_json("{}", "nginx.conf"),
            r#"{"error":{"message":"file \"nginx.conf\" was not given","file":null,"line":null}}"#
        );
    }

    fn checked(text: &str) -> String {
        check_json(&format!("{{\"t.conf\":{}}}", quote(text)), "t.conf")
    }

    #[test]
    fn check_gives_the_first_refusal_twinx_check_gives() {
        assert_eq!(
            checked("events { }\nhttp {\nproxy_timeout 1s;\n}"),
            answer(r#"{"message":"\"proxy_timeout\" directive is not allowed here","file":"t.conf","line":3}"#, "", true)
        );
        assert_eq!(
            checked("events { }\nstream {\nserver {\nlisten 1;\nuserid_p3p x;\n}\n}"),
            answer(r#"{"message":"\"userid_p3p\" directive is not allowed here","file":"t.conf","line":5}"#, "", true)
        );
        assert_eq!(
            checked("events { }\nmail {\nserver {\nlisten 1;\nprotocol;\n}\n}"),
            answer(r#"{"message":"invalid number of arguments in \"protocol\" directive","file":"t.conf","line":5}"#, "", true)
        );
        assert_eq!(
            checked("events { }\nstream {\nserver {\nlisten 1;\nproxy_timeout;\n}\n}"),
            answer(r#"{"message":"invalid number of arguments in \"proxy_timeout\" directive","file":"t.conf","line":5}"#, "", true)
        );
        assert_eq!(
            checked("events { }\nhttp {\nserver {\nlocation / {\nmap $a $b { }\n}\n}\n}"),
            answer(r#"{"message":"\"map\" directive is not allowed here","file":"t.conf","line":5}"#, "", true)
        );
    }

    #[test]
    fn check_notes_what_twinx_does_not_implement_in_order() {
        let text = "events { } http {\nmore_set_headers \"X: y\";\nserver {\nlisten 127.0.0.1:8080;\nmodsecurity on;\nlocation / {\ncontent_by_lua_block { ngx.say(\"}\") }\naccess_by_lua_file x.lua;\n}\nlocation /p { proxy_pass http://late.invalid; }\n}\n}\n";
        assert_eq!(
            checked(text),
            answer(r#"{"message":"unknown directive \"more_set_headers\"","file":"t.conf","line":2}"#, concat!(
                r#"{"message":"unknown directive \"more_set_headers\", perhaps from a third-party module","file":"t.conf","line":2},"#,
                r#"{"message":"unknown directive \"modsecurity\", perhaps from a third-party module","file":"t.conf","line":5},"#,
                r#"{"message":"\"content_by_lua_block\" is Lua (lua-nginx-module), which twinx does not run","file":"t.conf","line":7},"#,
                r#"{"message":"\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run","file":"t.conf","line":8},"#,
                r#"{"message":"host \"late.invalid\" not resolved","file":"t.conf","line":10}"#
            ), true)
        );
        let text = "events { }\nstream {\nfoo_bar x;\nserver {\nlisten 127.0.0.1:9000;\nproxy_pass 127.0.0.1:9001;\n}\n}\nmail {\nauth_http 127.0.0.1:9002;\nserver {\nlisten 127.0.0.1:2525;\nprotocol smtp;\n}\n}\nhttp { server { listen 127.0.0.1:8080; } }\n";
        assert_eq!(
            checked(text),
            answer(r#"{"message":"unknown directive \"foo_bar\"","file":"t.conf","line":3}"#, r#"{"message":"unknown directive \"foo_bar\", perhaps from a third-party module","file":"t.conf","line":3}"#, true)
        );
    }

    #[test]
    fn an_include_that_was_not_given_is_a_note() {
        assert_eq!(
            check_json(r#"{"nginx.conf":"events {}\ninclude missing.conf;\ninclude conf.d/*;\n"}"#, "nginx.conf"),
            answer("null", concat!(
                r#"{"message":"include \"missing.conf\" not read: file \"missing.conf\" was not given","file":"nginx.conf","line":2},"#,
                r#"{"message":"include \"conf.d/*\" not read: no matching file was given","file":"nginx.conf","line":3}"#
            ), false)
        );
        assert_eq!(check_json("{}", "a.conf"), answer(r#"{"message":"file \"a.conf\" was not given","file":null,"line":null}"#, "", true));
    }

    #[test]
    fn a_whole_map_makes_certificates_keys_and_included_files_missing() {
        let include = r#"{"nginx.conf":"events {}\nhttp {\ninclude case/missing.conf;\n}\n"}"#;
        assert_eq!(check_json_with(include, "nginx.conf", true), answer(r#"{"message":"open() \"case/missing.conf\" failed (2: No such file or directory)","file":"nginx.conf","line":3}"#, "", true));
        let tls = r#"{"nginx.conf":"events {}\nhttp {\nserver {\nlisten 443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n}\n}\n"}"#;
        assert!(check_json_with(tls, "nginx.conf", true).contains("BIO_new_file() failed"));
        assert!(check_json_with(tls, "nginx.conf", false).contains(r#""refused":false"#));
    }

    #[test]
    fn a_module_is_looked_for_in_the_prefix_and_missing_only_from_a_whole_map() {
        let elf = format!("\u{7f}ELF{}", "x".repeat(60));
        let check = |module: &str, given: &str, whole: bool| {
            let files = [("/srv/a/nginx.conf", format!("load_module {module};\nevents {{}}\n")), (given, elf.clone())];
            let files: Vec<String> = files.iter().map(|(path, text)| format!("{}:{}", quote(path), quote(text))).collect();
            check_json_with(&format!("{{{}}}", files.join(",")), "/srv/a/nginx.conf", whole)
        };
        let refused = |path: &str| answer(&format!(r#"{{"message":"dlopen() \"{path}\" failed ({path}: cannot open shared object file: No such file or directory)","file":"/srv/a/nginx.conf","line":1}}"#), "", true);
        let unchecked = |path: &str| answer("null", &format!(r#"{{"message":"not checked: file \"{path}\" in \"load_module\" was not given","file":"/srv/a/nginx.conf","line":1}}"#), false);
        for (module, path) in [("modules/a.so", "/etc/nginx/modules/a.so"), ("/opt/a.so", "/opt/a.so")] {
            assert_eq!(check(module, "/srv/a/modules/a.so", true), refused(path));
            assert_eq!(check(module, "/srv/a/modules/a.so", false), unchecked(path));
            for whole in [true, false] { assert_eq!(check(module, path, whole), answer("null", "", false)) }
        }
    }

    #[test]
    fn a_working_directory_is_missing_only_from_a_whole_map() {
        let at = |minor: &str, extra: &str, whole: bool| at_nginx(Some(minor), check_failed, || check_json_with(&format!(r#"{{"nginx.conf":"working_directory /srv/a;\nevents {{}}\n"{extra}}}"#), "nginx.conf", whole));
        let missing = r#"chdir(\"/srv/a\") failed (2: No such file or directory)"#;
        assert!(at("1.30", "", true).contains(missing));
        assert!(!at("1.30", "", false).contains("chdir("));
        for whole in [true, false] {
            assert!(at("1.30", r#","/srv/a":"x""#, whole).contains(r#"chdir(\"/srv/a\") failed (20: Not a directory)"#));
            assert!(!at("1.30", r#","/srv/a/b":"x""#, whole).contains("chdir("));
        }
        assert!(at("1.31", "", true).contains(r#"stat() \"/srv/a\" failed (2: No such file or directory)"#));
        assert!(at("1.31", "", false).contains(r#""refused":false"#));
    }

    #[test]
    fn stream_trusted_certificates_and_crls_are_read_without_verify_from_1_27() {
        let conf = |verify: &str| format!(r#"{{"nginx.conf":"events {{}}\nstream {{\nserver {{\nlisten 9443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n{verify}ssl_trusted_certificate ca.pem;\nssl_crl crl.pem;\nproxy_pass 127.0.0.1:9001;\n}}\n}}\n","ca.pem":"not a certificate","crl.pem":"not a certificate revocation list"}}"#);
        let at = |minor: &str, verify: &str| at_nginx(Some(minor), check_failed, || check_json_with(&conf(verify), "nginx.conf", false));
        assert!(at("1.26", "").contains(r#""refused":false"#));
        assert!(at("1.27", "").contains("cannot load certificate"));
        assert!(at("1.26", "ssl_verify_client optional_no_ca;\n").contains("SSL_CTX_load_verify_locations("));
        assert!(at("1.27", "ssl_verify_client optional_no_ca;\n").contains("cannot load certificate"));
    }

    #[test]
    fn stream_client_certificates_are_read_only_with_verify() {
        let conf = |verify: &str| format!(r#"{{"nginx.conf":"events {{}}\nstream {{\nserver {{\nlisten 9443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\n{verify}ssl_client_certificate ca.pem;\nproxy_pass 127.0.0.1:9001;\n}}\n}}\n","ca.pem":"not a certificate"}}"#);
        let at = |minor: &str, verify: &str| at_nginx(Some(minor), check_failed, || check_json_with(&conf(verify), "nginx.conf", false));
        for minor in ["1.26", "1.27"] {
            assert!(at(minor, "").contains(r#""refused":false"#), "{minor}");
        }
        assert!(at("1.26", "ssl_verify_client on;\n").contains("SSL_CTX_load_verify_locations("));
        assert!(at("1.27", "ssl_verify_client on;\n").contains("cannot load certificate"));
    }

    #[test]
    fn ticket_key_errors_name_the_closing_line_of_the_http_or_mail_block() {
        let http = r#"{"nginx.conf":"events {}\nhttp {\nserver {\nlisten 443 ssl;\nssl_certificate a.crt;\nssl_certificate_key a.key;\nssl_session_ticket_key t.key;\n}\n}\n","t.key":"short"}"#;
        let mail = r#"{"nginx.conf":"events {}\nmail {\nserver {\nlisten 993 ssl;\nprotocol imap;\nauth_http 127.0.0.1:9000;\nssl_certificate a.crt;\nssl_certificate_key a.key;\nssl_session_ticket_key t.key;\n}\n}\n","t.key":"short"}"#;
        for (files, line) in [(http, 9), (mail, 11)] {
            let said = at_nginx(Some("1.30"), check_failed, || check_json_with(files, "nginx.conf", false));
            assert!(said.contains(&format!(r#"must be 48 or 80 bytes","file":"nginx.conf","line":{line}}}"#)), "{said}");
        }
    }

    #[test]
    fn stream_certificates_are_read_without_listen_ssl_from_1_25() {
        let conf = |listen: &str| format!(r#"{{"nginx.conf":"events {{}}\nstream {{\nserver {{\nlisten {listen};\nssl_certificate a.crt;\nssl_certificate_key a.key;\nproxy_pass 127.0.0.1:9001;\n}}\n}}\n"}}"#);
        let at = |minor: &str, listen: &str| at_nginx(Some(minor), check_failed, || check_json_with(&conf(listen), "nginx.conf", true));
        for minor in ["1.24", "1.25", "1.27"] {
            assert!(at(minor, "9443 ssl").contains("BIO_new_file() failed"), "{minor}");
        }
        assert!(at("1.24", "9000").contains(r#""refused":false"#));
        for minor in ["1.25", "1.27"] {
            assert!(at(minor, "9000").contains("BIO_new_file() failed"), "{minor}");
        }
    }

    #[test]
    fn warnings_ignored_parameters_and_conflicts_have_their_own_fields() {
        let text = "server {\nlisten a.example:80 http2 accept_filter=x;\nserver_name n;\n}\nserver {\nlisten a.example:80;\nserver_name n;\n}\n";
        assert_eq!(checked(text), concat!(
            r#"{"error":null,"notes":[{"message":"host \"a.example\" not resolved","file":"t.conf","line":2},{"message":"host \"a.example\" not resolved","file":"t.conf","line":6}],"#,
            r#""warnings":[{"message":"the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead","file":"t.conf","line":2}],"#,
            r#""ignored":[{"message":"accept filters \"accept_filter=x\" are not supported on this platform, ignored","file":"t.conf","line":2}],"#,
            r#""conflicts":[{"message":"conflicting server name \"n\" on a.example:80, ignored","file":null,"line":null}],"advice":[],"start":[{"message":"using the \"epoll\" event method","file":null,"line":null},{"message":"nginx/1.30.6","file":null,"line":null},{"message":"start worker processes","file":null,"line":null},{"message":"start worker process <pid>","file":null,"line":null}],"refused":false,"wrapped":true}"#
        ));
    }

    #[test]
    fn a_duplicate_of_a_name_shows_the_name() {
        for (text, message) in [
            ("http { server { listen a.example:80; listen a.example:80; } }", "a duplicate listen a.example:80"),
            ("http { server { listen a.example:80 bind; } server { listen a.example:80 bind; } }", "duplicate listen options for a.example:80"),
            ("http { server { listen a.example default_server; } server { listen a.example default_server; } }", "a duplicate default server for a.example:80"),
            ("stream { server { listen a.example:53; listen a.example:53; return x; } }", "a duplicate listen a.example:53"),
            ("stream { server { listen a.example:53 default_server; return x; } server { listen a.example:53 default_server; return x; } }", "a duplicate default server for a.example:53"),
            ("stream { server { listen a.example:53 bind default_server; return x; } server { listen a.example:53 backlog=5 default_server; return x; } }", "duplicate listen options for a.example:53"),
            ("mail { auth_http 127.0.0.1:1; server { listen a.example:25; } server { listen a.example:25; } }", "duplicate \"a.example:25\" address and port pair"),
        ] {
            let got = checked(&format!("events {{ }} {text}"));
            assert!(got.starts_with(&format!(r#"{{"error":{{"message":{},"file":"t.conf","line":1}}"#, quote(message))), "{got}");
        }
    }

    #[test]
    fn deep_nesting_and_multiplied_includes_are_errors() {
        let nested = |n: usize| format!("{}{}", "a {\n".repeat(n), "}\n".repeat(n));
        assert!(checked(&format!("events {{ }}\n{}", nested(MAX_NESTED))).starts_with(r#"{"error":{"message":"unknown directive \"a\"","file":"t.conf","line":2}"#));
        let deep = r#"{"error":{"message":"blocks are nested too deeply to be read here""#;
        for n in [MAX_NESTED + 1, 100_000] { assert!(checked(&nested(n)).starts_with(deep)); }
        let halves = object(&[("m".into(), "a {\n".repeat(MAX_NESTED - 1) + "include b;\n" + &"}\n".repeat(MAX_NESTED - 1)), ("b".into(), nested(2))]);
        assert!(check_json(&halves, "m").starts_with(deep));
        let text = |i: usize| if i == 40 { "a;\n".to_string() } else { format!("include f{};\ninclude f{};\n", i + 1, i + 1) };
        let doubling = object(&(0..=40).map(|i| (format!("f{i}"), text(i))).collect::<Vec<_>>());
        assert!(check_json(&doubling, "f0").contains("is too large to be read here"));
    }

    #[test]
    fn many_stars_match_quickly() {
        assert!(!glob_match(&format!("{}b", "*a".repeat(1000)), &"a".repeat(4000)));
        assert!(glob_match(&"*a".repeat(1000), &"a".repeat(4000)) && glob_match("a**", "a") && !glob_match("a?*", "a"));
    }

    #[test]
    fn the_version_is_the_workspace_version_and_nginx() {
        let root = include_str!("../../../Cargo.toml");
        let workspace = root.split("[workspace.package]").nth(1).and_then(|s| s.lines().find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"')));
        assert_eq!(Some(engine_version()), workspace);
        assert!(version_json().contains(r#","nginx":"1.30.6","versions":["#));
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

    #[test]
    fn answers_follow_the_given_nginx_version() {
        let conf = r#"{"m":"events { }\nhttp {\nserver {\nssl on;\n}\n}"}"#;
        let refused = answer(r#"{"message":"unknown directive \"ssl\"","file":"m","line":4}"#, "", true);
        assert_eq!(at_nginx(None, check_failed, || check_json(conf, "m")), refused);
        assert_eq!(at_nginx(Some("1.30"), check_failed, || check_json(conf, "m")), refused);
        let old = at_nginx(Some("1.18"), check_failed, || check_json(conf, "m"));
        assert!(old.starts_with(r#"{"error":{"message":"no \"ssl_certificate\" is defined for the \"ssl\" directive","file":"m","line":4}"#), "{old}");
        assert!(old.contains(r#""warnings":[{"message":"the \"ssl\" directive is deprecated, use the \"listen ... ssl\" directive instead","file":"m","line":4}]"#), "{old}");
        assert!(old.contains(r#""refused":true"#), "{old}");
    }

    const UNKNOWN: &str = r#"{"message":"unknown nginx version \"1.99\"","file":null,"line":null}"#;

    #[test]
    fn check_at_an_unknown_nginx_version_is_a_refused_answer() {
        let conf = r#"{"m":"events { }"}"#;
        assert_eq!(at_nginx(Some("1.99"), check_failed, || check_json(conf, "m")), answer(UNKNOWN, "", true));
    }

    #[test]
    fn explain_at_an_unknown_nginx_version_is_an_answer_without_a_server() {
        let conf = r#"{"m":"events { }\nhttp {\nserver {\nlisten 80;\n}\n}"}"#;
        let request = r#"{"scheme":"http","host":"a","method":"GET","path":"/"}"#;
        assert_eq!(
            at_nginx(Some("1.99"), explain_failed, || explain_json(conf, "m", request)),
            format!(r#"{{"error":{UNKNOWN},"notes":[],"handshake":null,"status":null,"server":null,"location":null,"settings":[],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false}}"#)
        );
        let rest = r#","notes":[],"handshake":null,"status":null,"server":null,"location":null,"settings":[],"not_evaluated":[],"steps":[],"answer":null,"may_differ":false}"#;
        assert!(explain_json(conf, "m", "{}").ends_with(rest));
    }

    #[test]
    fn the_version_lists_every_nginx_minor_with_its_tag_and_the_default() {
        let minors: Vec<String> = VERSIONS.iter().map(|v| format!(r#"{{"minor":"{}","tag":"{}"}}"#, v.minor, v.tag)).collect();
        assert_eq!(version_json(), format!(r#"{{"engine":"{}","nginx":"1.30.6","versions":[{}],"default":"1.30"}}"#, engine_version(), minors.join(",")));
        assert!(version_json().contains(r#""versions":[{"minor":"1.18","tag":"release-1.18.0"},{"minor":"1.19","#));
        assert!(version_json().contains(r#"{"minor":"1.30","tag":"release-1.30.6"},{"minor":"1.31","#));
    }

    #[test]
    fn directives_and_variables_follow_the_given_nginx_version() {
        let directives = |v: Option<&str>| at_nginx(v, no_rows, directives_json);
        let variables = |v: Option<&str>| at_nginx(v, no_rows, variables_json);
        assert!(directives(None).contains(r#"{"name":"early_hints","#));
        assert!(!directives(Some("1.18")).contains(r#""early_hints""#));
        assert!(variables(None).contains(r#"{"name":"connection_time","#));
        assert!(!variables(Some("1.18")).contains(r#""connection_time""#));
        assert_eq!(directives(Some("1.99")), "[]");
        assert_eq!(variables(Some("1.99")), "[]");
    }
}
