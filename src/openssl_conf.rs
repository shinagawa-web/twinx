use std::path::{Path, PathBuf};

pub const DEBIAN_CONF: &str = "/usr/lib/ssl/openssl.cnf";

#[cfg(target_arch = "aarch64")]
pub const DEBIAN_P11_KIT_PROXY: &str = "/usr/lib/aarch64-linux-gnu/p11-kit-proxy.so";
#[cfg(not(target_arch = "aarch64"))]
pub const DEBIAN_P11_KIT_PROXY: &str = "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so";

const MAX_INCLUDES: usize = 1000;

const MODULES: [&str; 7] = [
    "oid_section",
    "stbl_section",
    "engines",
    "alg_section",
    "ssl_conf",
    "providers",
    "random",
];

#[derive(Debug, Default, PartialEq)]
pub struct OpensslConf {
    pub engine: Option<Engine>,
    pub provider: Option<Provider>,
    pub module_env: [Option<String>; 2],
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Engine {
    pub module_path: Option<String>,
    pub pin: Option<String>,
    pub init: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct Provider {
    pub module_path: Option<String>,
    pub token_pin: Option<TokenPin>,
    pub cache_pins: Option<String>,
    pub activate: bool,
}

#[derive(Debug, PartialEq)]
pub enum TokenPin {
    Value(String),
    File(PathBuf),
}

impl Engine {
    pub fn module(&self, env: Option<String>) -> String {
        self.module_path
            .clone()
            .or(env)
            .unwrap_or_else(|| DEBIAN_P11_KIT_PROXY.to_string())
    }
}

pub fn conf_path() -> PathBuf {
    std::env::var_os("OPENSSL_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEBIAN_CONF))
}

pub fn load() -> &'static OpensslConf {
    static LOADED: std::sync::OnceLock<OpensslConf> = std::sync::OnceLock::new();
    LOADED.get_or_init(|| OpensslConf { module_env: ["PKCS11_MODULE_PATH", "PKCS11_PROVIDER_MODULE"].map(|n| std::env::var(n).ok()), ..load_from(&conf_path()) })
}

pub fn load_from(path: &Path) -> OpensslConf {
    if path.as_os_str().is_empty() {
        return OpensslConf::default();
    }
    match std::fs::read(path) {
        Ok(text) => from_bytes(&text, std::env::var("OPENSSL_CONF_INCLUDE").ok()),
        Err(_) => OpensslConf::default(),
    }
}

fn from_bytes(text: &[u8], include_dir: Option<String>) -> OpensslConf {
    match Nconf::parse(text, include_dir) {
        Ok(nconf) => nconf.modules(),
        Err(_) => OpensslConf::default(),
    }
}

#[derive(Debug, Default)]
struct Nconf {
    sections: Vec<(String, Vec<(String, String)>)>,
    include_env: Option<String>,
    include_dir: Option<String>,
    abspath: bool,
}

struct Source {
    text: Vec<u8>,
    pos: usize,
}

impl Source {
    fn new(text: Vec<u8>) -> Source {
        Source { text, pos: 0 }
    }

    fn next_line(&mut self) -> Option<Vec<u8>> {
        if self.pos >= self.text.len() {
            return None;
        }
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let rest = &self.text[self.pos..];
            let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            let mut line = &rest[..end];
            while let [head @ .., b'\r'] = line {
                line = head;
            }
            buf.extend_from_slice(line);
            self.pos = (self.pos + end + 1).min(self.text.len());
            if let [head @ .., b'\\'] = buf.as_slice() {
                if head.last() != Some(&b'\\') {
                    buf.pop();
                    if self.pos < self.text.len() {
                        continue;
                    }
                }
            }
            return Some(buf);
        }
    }
}

fn is_conf_name(name: &[u8]) -> bool {
    [&b".conf"[..], b".cnf"].iter().any(|suffix| {
        name.len() > suffix.len() && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    })
}

fn next_in_dir(dir: &mut Option<std::fs::ReadDir>) -> Option<Source> {
    let next = dir.as_mut()?.map_while(Result::ok).find_map(|entry| {
        if !is_conf_name(entry.file_name().as_encoded_bytes()) {
            return None;
        }
        std::fs::read(entry.path()).ok().map(Source::new)
    });
    if next.is_none() {
        *dir = None;
    }
    next
}

fn open_include(path: &str, dir: &mut Option<std::fs::ReadDir>) -> Option<Source> {
    if !std::fs::metadata(path).ok()?.is_dir() {
        return std::fs::read(path).ok().map(Source::new);
    }
    if dir.is_some() {
        return None;
    }
    *dir = std::fs::read_dir(path).ok();
    next_in_dir(dir)
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn is_alnum_punct(c: u8) -> bool {
    is_alnum(c) || b"!%&*+,-./;?@^|~".contains(&c)
}

fn is_quote(c: u8) -> bool {
    matches!(c, b'"' | b'\'' | b'`')
}

fn at(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

fn eat_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && is_ws(b[i]) {
        i += 1;
    }
    i
}

fn eat_alpha_numeric(b: &[u8], mut i: usize) -> usize {
    loop {
        if at(b, i) == b'\\' {
            i += if at(b, i + 1) == 0 { 1 } else { 2 };
            continue;
        }
        if !is_alnum_punct(at(b, i)) {
            return i.min(b.len());
        }
        i += 1;
    }
}

fn scan_quote(b: &[u8], mut i: usize) -> usize {
    let q = b[i];
    i += 1;
    while i < b.len() && b[i] != q {
        if b[i] == b'\\' {
            i += 1;
            if i >= b.len() {
                return i;
            }
        }
        i += 1;
    }
    if i < b.len() {
        i += 1;
    }
    i
}

fn clear_comments(b: &mut Vec<u8>) {
    let mut i = 0;
    loop {
        let c = at(b, i);
        if c == 0 {
            return;
        }
        if c == b'#' {
            b.truncate(i);
            return;
        }
        if is_quote(c) {
            i = scan_quote(b, i);
        } else if c == b'\\' {
            i += if at(b, i + 1) == 0 { 1 } else { 2 };
        } else {
            i += 1;
        }
    }
}

fn trim_end(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && is_ws(b[end - 1]) {
        end -= 1;
    }
    &b[..end]
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl Nconf {
    fn parse(input: &[u8], include_env: Option<String>) -> Result<Nconf, String> {
        let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
        let mut nconf = Nconf {
            sections: vec![("default".to_string(), Vec::new())],
            include_env,
            ..Nconf::default()
        };
        let mut section = "default".to_string();
        let mut source = Source::new(input.to_vec());
        let mut parents: Vec<Source> = Vec::new();
        let mut dir = None;
        let mut includes = 0;
        loop {
            let Some(mut l) = source.next_line() else {
                match next_in_dir(&mut dir).or_else(|| parents.pop()) {
                    Some(next) => source = next,
                    None => return Ok(nconf),
                }
                continue;
            };
            clear_comments(&mut l);
            let Some(include) = nconf.line(&l, &mut section)? else {
                continue;
            };
            if includes == MAX_INCLUDES {
                continue;
            }
            includes += 1;
            if let Some(next) = open_include(&include, &mut dir) {
                parents.push(std::mem::replace(&mut source, next));
            }
        }
    }

    fn pragma(&mut self, value: &[u8]) -> Result<(), String> {
        let invalid = || "invalid pragma".to_string();
        let colon = value.iter().position(|&c| c == b':').ok_or_else(invalid)?;
        if colon == 0 || colon + 1 == value.len() {
            return Err(invalid());
        }
        let v = text(&value[eat_ws(value, colon + 1)..]);
        let flag = || match v.to_ascii_lowercase().as_str() {
            "on" | "true" => Ok(true),
            "off" | "false" => Ok(false),
            _ => Err(invalid()),
        };
        match trim_end(&value[..colon]) {
            b"dollarid" => {
                flag()?;
            }
            b"abspath" => self.abspath = flag()?,
            b"includedir" => self.include_dir = Some(v),
            _ => {}
        }
        Ok(())
    }

    fn include_path(&self, include: String) -> Result<String, String> {
        let path = match self.include_env.as_ref().or(self.include_dir.as_ref()) {
            Some(dir) if !include.starts_with('/') => {
                let sep = if dir.ends_with('/') { "" } else { "/" };
                format!("{dir}{sep}{include}")
            }
            _ => include,
        };
        if self.abspath && !path.starts_with('/') {
            return Err("relative path".to_string());
        }
        Ok(path)
    }

    fn line(&mut self, l: &[u8], section: &mut String) -> Result<Option<String>, String> {
        let s = eat_ws(l, 0);
        if s >= l.len() {
            return Ok(None);
        }
        if l[s] == b'[' {
            let start = eat_ws(l, s + 1);
            let mut ss = start;
            let end = loop {
                let end = eat_alpha_numeric(l, ss);
                let p = eat_ws(l, end);
                if at(l, p) == b']' {
                    break end;
                }
                if p < l.len() && ss != p {
                    ss = p;
                    continue;
                }
                return Err("missing close square bracket".to_string());
            };
            *section = self.str_copy("default", &l[start..end])?;
            self.section_mut(section);
            return Ok(None);
        }
        let mut end = eat_alpha_numeric(l, s);
        let (psection, pname) = if at(l, end) == b':' && at(l, end + 1) == b':' {
            let psection = text(&l[s..end]);
            let n = end + 2;
            end = eat_alpha_numeric(l, n);
            (psection, text(&l[n..end]))
        } else {
            (section.clone(), text(&l[s..end]))
        };
        let p = eat_ws(l, end);
        let directive = |name: &str| {
            pname
                .strip_prefix(name)
                .is_some_and(|rest| !rest.is_empty() || p != end || at(l, p) == b'=')
        };
        let argument = || {
            let start = if at(l, p) == b'=' { eat_ws(l, p + 1) } else { p };
            trim_end(&l[start..])
        };
        if directive(".pragma") {
            self.pragma(argument())?;
            return Ok(None);
        }
        if directive(".include") {
            let include = self.str_copy(&psection, argument())?;
            return self.include_path(include).map(Some);
        }
        if at(l, p) != b'=' {
            return Err("missing equal sign".to_string());
        }
        let start = eat_ws(l, p + 1);
        let value = self.str_copy(&psection, trim_end(&l[start..]))?;
        let values = self.section_mut(&psection);
        values.retain(|(name, _)| *name != pname);
        values.push((pname, value));
        Ok(None)
    }

    fn section_mut(&mut self, name: &str) -> &mut Vec<(String, String)> {
        let i = match self.sections.iter().position(|(n, _)| n == name) {
            Some(i) => i,
            None => {
                self.sections.push((name.to_string(), Vec::new()));
                self.sections.len() - 1
            }
        };
        &mut self.sections[i].1
    }

    fn section(&self, name: &str) -> Option<&[(String, String)]> {
        self.sections
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    fn get(&self, section: &str, name: &str) -> Option<String> {
        let find = |s: &str| {
            self.section(s)
                .and_then(|v| v.iter().find(|(n, _)| n == name))
                .map(|(_, v)| v.clone())
        };
        if let Some(v) = find(section) {
            return Some(v);
        }
        if section == "ENV" {
            if let Ok(v) = std::env::var(name) {
                return Some(v);
            }
        }
        find("default")
    }

    fn str_copy(&self, section: &str, from: &[u8]) -> Result<String, String> {
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0;
        loop {
            let c = at(from, i);
            if is_quote(c) {
                i += 1;
                while i < from.len() && from[i] != c {
                    if from[i] == b'\\' {
                        i += 1;
                        if i >= from.len() {
                            break;
                        }
                    }
                    out.push(from[i]);
                    i += 1;
                }
                if at(from, i) == c {
                    i += 1;
                }
            } else if c == b'\\' {
                let v = at(from, i + 1);
                i += 2;
                if v == 0 {
                    break;
                }
                out.push(match v {
                    b'r' => b'\r',
                    b'n' => b'\n',
                    b'b' => 0x08,
                    b't' => b'\t',
                    v => v,
                });
            } else if c == 0 {
                break;
            } else if c == b'$' {
                let mut s = i + 1;
                let close = match at(from, s) {
                    b'{' => b'}',
                    b'(' => b')',
                    _ => 0,
                };
                if close != 0 {
                    s += 1;
                }
                let mut e = s;
                while is_alnum(at(from, e)) {
                    e += 1;
                }
                let mut cp = section.to_string();
                let mut np = s;
                if at(from, e) == b':' && at(from, e + 1) == b':' {
                    cp = text(&from[s..e]);
                    e += 2;
                    np = e;
                    while is_alnum(at(from, e)) {
                        e += 1;
                    }
                }
                let name = text(&from[np..e]);
                if close != 0 {
                    if at(from, e) != close {
                        return Err("no close brace".to_string());
                    }
                    e += 1;
                }
                let value = self
                    .get(&cp, &name)
                    .ok_or_else(|| format!("variable has no value: {name}"))?;
                out.extend_from_slice(value.as_bytes());
                i = e;
            } else {
                out.push(c);
                i += 1;
            }
        }
        Ok(text(&out))
    }

    fn modules(&self) -> OpensslConf {
        let mut conf = OpensslConf::default();
        let Some(vsection) = self.get("default", "openssl_conf") else {
            return conf;
        };
        let Some(values) = self.section(&vsection) else {
            return conf;
        };
        for (name, value) in values {
            let n = name.rfind('.').unwrap_or(name.len());
            let module = MODULES
                .iter()
                .find(|m| m.as_bytes().get(..n) == Some(&name.as_bytes()[..n]));
            let ok = match module {
                Some(&"engines") => self.engines(value, &mut conf),
                Some(&"providers") => self.providers(value, &mut conf),
                Some(_) => true,
                None => false,
            };
            if !ok {
                break;
            }
        }
        conf
    }

    fn engines(&self, value: &str, conf: &mut OpensslConf) -> bool {
        let Some(list) = self.section(value) else {
            return false;
        };
        for (name, section) in list {
            let Some(cmds) = self.section(section) else {
                return false;
            };
            let mut id = skip_dot(name).to_string();
            let mut chosen: Option<String> = None;
            let mut init = true;
            let mut module_path = None;
            let mut pin = None;
            for (ctrl, v) in cmds {
                match skip_dot(ctrl) {
                    "engine_id" => id = v.clone(),
                    "soft_load" | "dynamic_path" => {}
                    ctrl => {
                        if chosen.get_or_insert_with(|| id.clone()).as_str() != "pkcs11" {
                            continue;
                        }
                        let v = (v != "EMPTY").then(|| v.clone());
                        match ctrl {
                            "init" => {
                                let digits: String = self
                                    .get(section, "init")
                                    .unwrap_or_default()
                                    .chars()
                                    .take_while(|c| c.is_ascii_digit())
                                    .collect();
                                match digits.parse::<u64>().unwrap_or(0) {
                                    1 => init = true,
                                    0 => init = false,
                                    _ => return false,
                                }
                            }
                            "MODULE_PATH" => module_path = v,
                            "PIN" => pin = v,
                            _ => {}
                        }
                    }
                }
            }
            if chosen.as_deref() == Some("pkcs11") {
                let engine = conf.engine.get_or_insert_with(Engine::default);
                engine.init = init;
                if module_path.is_some() {
                    engine.module_path = module_path;
                }
                if pin.is_some() {
                    engine.pin = pin;
                }
            }
        }
        true
    }

    fn providers(&self, value: &str, conf: &mut OpensslConf) -> bool {
        let Some(list) = self.section(value) else {
            return false;
        };
        for (name, section) in list {
            let Some(cmds) = self.section(section) else {
                return false;
            };
            let mut id = skip_dot(name).to_string();
            let mut activate = false;
            for (cmd, v) in cmds {
                match skip_dot(cmd) {
                    "identity" => id = v.clone(),
                    "soft_load" => {
                        if parse_bool(v).is_none() {
                            return false;
                        }
                    }
                    "activate" => match parse_bool(v) {
                        Some(b) => activate = b,
                        None => return false,
                    },
                    _ => {}
                }
            }
            if id != "pkcs11" {
                continue;
            }
            let param = |key: &str| {
                cmds.iter()
                    .find(|(n, _)| n == key)
                    .map(|(_, v)| v.clone())
            };
            conf.provider = Some(Provider {
                module_path: param("pkcs11-module-path"),
                token_pin: param("pkcs11-module-token-pin").map(|p| match p.strip_prefix("file:") {
                    Some(path) => TokenPin::File(PathBuf::from(path)),
                    None => TokenPin::Value(p.clone()),
                }),
                cache_pins: param("pkcs11-module-cache-pins"),
                activate,
            });
        }
        true
    }
}

fn skip_dot(name: &str) -> &str {
    name.find('.').map_or(name, |i| &name[i + 1..])
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "yes" | "YES" | "true" | "TRUE" | "on" | "ON" => Some(true),
        "0" | "no" | "NO" | "false" | "FALSE" | "off" | "OFF" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(text: &[u8]) -> OpensslConf {
        from_bytes(text, None)
    }

    const HEAD: &str = "openssl_conf = def\n[def]\nengines = e\n[e]\npkcs11 = s\n";

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str, files: &[(&str, &str)]) -> Dir {
            let dir = Dir(std::env::temp_dir().join(format!("twinx-openssl-conf-{name}-{}", std::process::id())));
            let _ = std::fs::remove_dir_all(&dir.0);
            for (file, text) in files {
                let path = dir.0.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text.replace("%DIR%", dir.path())).unwrap();
            }
            dir
        }

        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }

        fn pin(&self, text: &str, include_dir: Option<&str>) -> Option<String> {
            let text = format!("{HEAD}{}", text.replace("%DIR%", self.path()));
            from_bytes(text.as_bytes(), include_dir.map(String::from)).engine.and_then(|e| e.pin)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const ENGINE_CONF: &str = "openssl_conf = openssl_def

[openssl_def]
engines = engine_section

[engine_section]
pkcs11 = pkcs11_section

[pkcs11_section]
engine_id = pkcs11
# dynamic_path = /usr/local/lib/engines/pkcs11.so
MODULE_PATH = /usr/lib/softhsm/libsofthsm2.so
init = 1
PIN = 1234

[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
";

    const PROVIDER_CONF: &str = "openssl_conf = openssl_def

[openssl_def]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
pkcs11-module-path = /usr/lib/softhsm/libsofthsm2.so
pkcs11-module-cache-pins = cache
# https://github.com/latchset/pkcs11-provider/commit/ab6370fd
pkcs11-module-quirks = no-deinit no-operation-state
# module = /usr/local/lib/ossl-modules/pkcs11.so
activate = 1

[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
";

    #[test]
    fn the_engine_conf_of_ssl_engine_keys_gives_module_pin_and_init() {
        let conf = plain(ENGINE_CONF.as_bytes());
        assert_eq!(
            conf.engine,
            Some(Engine {
                module_path: Some("/usr/lib/softhsm/libsofthsm2.so".to_string()),
                pin: Some("1234".to_string()),
                init: true,
            })
        );
        assert_eq!(conf.provider, None);
    }

    #[test]
    fn the_provider_conf_of_ssl_provider_keys_gives_module_and_activate() {
        let conf = plain(PROVIDER_CONF.as_bytes());
        assert_eq!(conf.engine, None);
        assert_eq!(
            conf.provider,
            Some(Provider {
                module_path: Some("/usr/lib/softhsm/libsofthsm2.so".to_string()),
                token_pin: None,
                cache_pins: Some("cache".to_string()),
                activate: true,
            })
        );
    }

    #[test]
    fn a_missing_file_configures_nothing() {
        let path = std::env::temp_dir().join(format!("twinx-no-openssl-{}.cnf", std::process::id()));
        assert_eq!(load_from(&path), OpensslConf::default());
        assert_eq!(load_from(Path::new("")), OpensslConf::default());
        assert_eq!(plain(b""), OpensslConf::default());
    }

    #[test]
    fn no_engines_section_configures_no_engine() {
        let conf = plain(b"openssl_conf = def\n[def]\nengines = gone\n");
        assert_eq!(conf, OpensslConf::default());
        let conf = plain(b"openssl_conf = def\n[def]\nssl_conf = s\n[s]\n");
        assert_eq!(conf, OpensslConf::default());
        assert_eq!(plain(b"[def]\nengines = e\n[e]\npkcs11 = p\n[p]\nPIN = 1\n"), OpensslConf::default());
    }

    #[test]
    fn a_provider_without_activate_is_not_activated() {
        let conf = plain(
            b"openssl_conf = def\n[def]\nproviders = p\n[p]\npkcs11 = k\n[k]\npkcs11-module-path = /m.so\npkcs11-module-token-pin = file:/run/pin\n",
        );
        let provider = conf.provider.unwrap();
        assert!(!provider.activate);
        assert_eq!(provider.module_path.as_deref(), Some("/m.so"));
        assert_eq!(provider.token_pin, Some(TokenPin::File(PathBuf::from("/run/pin"))));
        let conf = plain(b"openssl_conf = def\n[def]\nproviders = p\n[p]\npkcs11 = k\n[k]\nactivate = 0\npkcs11-module-token-pin = 1234\n");
        let provider = conf.provider.unwrap();
        assert!(!provider.activate);
        assert_eq!(provider.token_pin, Some(TokenPin::Value("1234".to_string())));
    }

    #[test]
    fn variables_quotes_and_escapes_expand_as_nconf() {
        let conf = plain(
            b"dir = /opt/p11\nopenssl_conf = def\n[def]\nengines = e\n[e]\nx.pkcs11 = s\n[s]\nlib = lib.so\nMODULE_PATH = ${default::dir}/$lib\nPIN = \"12 34\" # pin\\x\n",
        );
        let engine = conf.engine.unwrap();
        assert_eq!(engine.module_path.as_deref(), Some("/opt/p11/lib.so"));
        assert_eq!(engine.pin.as_deref(), Some("12 34"));
        assert!(engine.init);
    }

    #[test]
    fn a_syntax_error_configures_nothing() {
        let conf = plain(b"openssl_conf = def\n[def]\nengines = e\n[e]\npkcs11 = s\n[s]\nPIN 1234\n");
        assert_eq!(conf, OpensslConf::default());
        let conf = plain(b"openssl_conf = def\n[def]\nengines = e\n[e]\npkcs11 = s\n[s]\nPIN = $nothing\n");
        assert_eq!(conf, OpensslConf::default());
    }

    #[test]
    fn the_engine_module_falls_back_as_libp11() {
        let engine = Engine::default();
        assert_eq!(engine.module(Some("/env.so".to_string())), "/env.so");
        assert_eq!(engine.module(None), DEBIAN_P11_KIT_PROXY);
        let engine = Engine {
            module_path: Some("/conf.so".to_string()),
            ..Engine::default()
        };
        assert_eq!(engine.module(Some("/env.so".to_string())), "/conf.so");
    }

    #[test]
    fn an_included_file_or_directory_is_read() {
        let dir = Dir::new("read", &[("a.txt", "[s]\nPIN = 1\n"), ("d/b.CNF", "[s]\nPIN = 2"), ("d/c.txt", "[s]\nPIN = 3\n"), ("d/.cnf", "bad"), ("n/x.conf", "[s]\nPIN = 4\n")]);
        for (text, pin) in [
            (".include %DIR%/a.txt\n", Some("1")),
            (".include = %DIR%/a.txt # c\n", Some("1")),
            (".include=\"%DIR%/a.txt\"", Some("1")),
            (".include $none/a.txt\n[s]\nPIN = 1\n", None),
            ("[s]\ndir = %DIR%\n.include ${dir}/a.txt\n", Some("1")),
            (".include %DIR%/d\n", Some("2")),
            (".include = %DIR%/n/\n", Some("4")),
            (".include %DIR%/none\n[s]\nPIN = 5\n", Some("5")),
            (".include %DIR%/a.txt\nPIN = 6\n", Some("6")),
            (".include\n[s]\nPIN = 7\n", None),
        ] {
            assert_eq!(dir.pin(text, None).as_deref(), pin, "{text}");
        }
    }

    #[test]
    fn a_relative_include_is_under_the_include_directory() {
        let dir = Dir::new("relative", &[("a.cnf", "[s]\nPIN = 1\n"), ("o/a.cnf", "[s]\nPIN = 2\n")]);
        let other = format!("{}/o/", dir.path());
        assert_eq!(dir.pin(".include a.cnf\n", Some(dir.path())).as_deref(), Some("1"));
        assert_eq!(dir.pin(".include a.cnf\n", Some(&other)).as_deref(), Some("2"));
        assert_eq!(dir.pin(".include a.cnf\n", None), None);
        assert_eq!(dir.pin(".pragma = includedir:%DIR%\n.include a.cnf\n", None).as_deref(), Some("1"));
        assert_eq!(dir.pin(".pragma includedir:%DIR%\n.include a.cnf\n", Some(&other)).as_deref(), Some("2"));
        assert_eq!(dir.pin(".include %DIR%/a.cnf\n.pragma abspath:on\n.include b.cnf\n", None), None);
        assert_eq!(dir.pin(".pragma abspath:true\n.include a.cnf\n", Some(dir.path())).as_deref(), Some("1"));
        assert_eq!(dir.pin(".include %DIR%/a.cnf\n.pragma abspath\n", None), None);
    }

    #[test]
    fn an_include_inside_a_directory_resumes_after_the_directory() {
        let dir = Dir::new("nested", &[
            ("d/a.cnf", ".include %DIR%/b.txt\n.include %DIR%/e\nPIN = $PIN-a\n"),
            ("b.txt", "[s]\nPIN = b\n"),
            ("e/c.cnf", "[s]\nPIN = c\n"),
        ]);
        assert_eq!(dir.pin(".include %DIR%/d\nPIN = $PIN-m\n", None).as_deref(), Some("c-a-m"));
        std::fs::write(dir.0.join("d/a.cnf"), format!(".include {}/e\n[s]\nPIN = a\n", dir.path())).unwrap();
        assert_eq!(dir.pin(".include %DIR%/d\n", None).as_deref(), Some("a"));
    }

    #[test]
    fn a_file_that_includes_itself_ends() {
        let dir = Dir::new("loop", &[("a.cnf", ".include %DIR%/a.cnf\n.include %DIR%/a.cnf\n[s]\nPIN = 1\n")]);
        assert_eq!(dir.pin(".include %DIR%/a.cnf\n", None).as_deref(), Some("1"));
    }
}
