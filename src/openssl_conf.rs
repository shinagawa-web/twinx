use std::path::{Path, PathBuf};

pub const DEBIAN_CONF: &str = "/usr/lib/ssl/openssl.cnf";

#[cfg(target_arch = "aarch64")]
pub const DEBIAN_P11_KIT_PROXY: &str = "/usr/lib/aarch64-linux-gnu/p11-kit-proxy.so";
#[cfg(not(target_arch = "aarch64"))]
pub const DEBIAN_P11_KIT_PROXY: &str = "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so";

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
        Ok(text) => from_bytes(&text),
        Err(_) => OpensslConf::default(),
    }
}

pub fn from_bytes(text: &[u8]) -> OpensslConf {
    match Nconf::parse(text) {
        Ok(nconf) => nconf.modules(),
        Err(_) => OpensslConf::default(),
    }
}

#[derive(Debug, Default)]
struct Nconf {
    sections: Vec<(String, Vec<(String, String)>)>,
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
    fn parse(input: &[u8]) -> Result<Nconf, String> {
        let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
        let mut nconf = Nconf {
            sections: vec![("default".to_string(), Vec::new())],
        };
        let mut section = "default".to_string();
        let mut buf: Vec<u8> = Vec::new();
        let mut lines = input.split(|&c| c == b'\n').peekable();
        while let Some(raw) = lines.next() {
            let mut line = raw;
            while let [rest @ .., b'\r' | b'\n'] = line {
                line = rest;
            }
            buf.extend_from_slice(line);
            let n = buf.len();
            if n >= 1 && buf[n - 1] == b'\\' && (n == 1 || buf[n - 2] != b'\\') {
                buf.pop();
                if lines.peek().is_some() {
                    continue;
                }
            }
            let mut l = std::mem::take(&mut buf);
            clear_comments(&mut l);
            nconf.line(&l, &mut section)?;
        }
        Ok(nconf)
    }

    fn line(&mut self, l: &[u8], section: &mut String) -> Result<(), String> {
        let s = eat_ws(l, 0);
        if s >= l.len() {
            return Ok(());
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
            return Ok(());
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
        if pname.starts_with(".pragma") || pname.starts_with(".include") {
            return Ok(());
        }
        let p = eat_ws(l, end);
        if at(l, p) != b'=' {
            return Err("missing equal sign".to_string());
        }
        let start = eat_ws(l, p + 1);
        let value = self.str_copy(&psection, trim_end(&l[start..]))?;
        let values = self.section_mut(&psection);
        values.retain(|(name, _)| *name != pname);
        values.push((pname, value));
        Ok(())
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
        let conf = from_bytes(ENGINE_CONF.as_bytes());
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
        let conf = from_bytes(PROVIDER_CONF.as_bytes());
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
        assert_eq!(from_bytes(b""), OpensslConf::default());
    }

    #[test]
    fn no_engines_section_configures_no_engine() {
        let conf = from_bytes(b"openssl_conf = def\n[def]\nengines = gone\n");
        assert_eq!(conf, OpensslConf::default());
        let conf = from_bytes(b"openssl_conf = def\n[def]\nssl_conf = s\n[s]\n");
        assert_eq!(conf, OpensslConf::default());
        assert_eq!(from_bytes(b"[def]\nengines = e\n[e]\npkcs11 = p\n[p]\nPIN = 1\n"), OpensslConf::default());
    }

    #[test]
    fn a_provider_without_activate_is_not_activated() {
        let conf = from_bytes(
            b"openssl_conf = def\n[def]\nproviders = p\n[p]\npkcs11 = k\n[k]\npkcs11-module-path = /m.so\npkcs11-module-token-pin = file:/run/pin\n",
        );
        let provider = conf.provider.unwrap();
        assert!(!provider.activate);
        assert_eq!(provider.module_path.as_deref(), Some("/m.so"));
        assert_eq!(provider.token_pin, Some(TokenPin::File(PathBuf::from("/run/pin"))));
        let conf = from_bytes(b"openssl_conf = def\n[def]\nproviders = p\n[p]\npkcs11 = k\n[k]\nactivate = 0\npkcs11-module-token-pin = 1234\n");
        let provider = conf.provider.unwrap();
        assert!(!provider.activate);
        assert_eq!(provider.token_pin, Some(TokenPin::Value("1234".to_string())));
    }

    #[test]
    fn variables_quotes_and_escapes_expand_as_nconf() {
        let conf = from_bytes(
            b"dir = /opt/p11\nopenssl_conf = def\n[def]\nengines = e\n[e]\nx.pkcs11 = s\n[s]\nlib = lib.so\nMODULE_PATH = ${default::dir}/$lib\nPIN = \"12 34\" # pin\\x\n",
        );
        let engine = conf.engine.unwrap();
        assert_eq!(engine.module_path.as_deref(), Some("/opt/p11/lib.so"));
        assert_eq!(engine.pin.as_deref(), Some("12 34"));
        assert!(engine.init);
    }

    #[test]
    fn a_syntax_error_configures_nothing() {
        let conf = from_bytes(b"openssl_conf = def\n[def]\nengines = e\n[e]\npkcs11 = s\n[s]\nPIN 1234\n");
        assert_eq!(conf, OpensslConf::default());
        let conf = from_bytes(b"openssl_conf = def\n[def]\nengines = e\n[e]\npkcs11 = s\n[s]\nPIN = $nothing\n");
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
}
