use super::*;

pub const QUIC_DIRECTIVES: &[Spec] = &[
    ("http3_stream_buffer_size", HTTP | SRV, 1, 1, false),
    ("quic_retry", HTTP | SRV, 1, 1, false),
    ("http3", HTTP | SRV, 1, 1, false),
    ("http3_hq", HTTP | SRV, 1, 1, false),
    ("http3_max_concurrent_streams", HTTP | SRV, 1, 1, false),
    ("quic_active_connection_id_limit", HTTP | SRV, 1, 1, false),
    ("quic_gso", HTTP | SRV, 1, 1, false),
    ("quic_host_key", HTTP | SRV, 1, 1, false),
];

impl Builder<'_> {
    pub fn quic_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| crate::units::at(d, e);
        match d.name.as_str() {
            "quic_retry" => level.quic_retry = flag(d).map_err(at)?,
            "http3" => level.http3 = flag(d).map_err(at)?,
            "http3_hq" => level.http3_hq = flag(d).map_err(at)?,
            "http3_max_concurrent_streams" => level.http3_max_concurrent_streams = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            "quic_active_connection_id_limit" => level.quic_active_connection_id_limit = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            "quic_gso" => level.quic_gso = flag(d).map_err(at)?,
            "quic_host_key" => level.quic_host_key_id = Some(self.quic_host_key(d)?),
            "http3_stream_buffer_size" => level.http3_stream_buffer_size = size(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl Builder<'_> {
    pub fn quic_host_key(&mut self, d: &Directive) -> Result<usize, String> {
        let id = std::ptr::from_ref(d) as usize;
        let path = self.conf_path(&d.args[0]);
        let load = Load { path: path.clone(), at: d.at.clone(), id };
        let key = if self.analysis { self.journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::File(load))); None } else { load.read(self.host.files())? };
        self.quic_keys.insert(id, (path, key));
        Ok(id)
    }
}

pub type PlainKeys = HashMap<usize, (PathBuf, Option<Box<[u8]>>)>;

pub struct Load {
    pub path: PathBuf,
    pub at: String,
    pub id: usize,
}

impl Load {
    pub fn read(&self, files: &dyn crate::config::Files) -> Result<Option<Box<[u8]>>, String> {
        use crate::config::Unread;
        let key = match files.bytes(&self.path, None) {
            Ok(key) => key,
            Err(Unread::NotGiven) if files.whole() => return Err(format!("open() \"{}\" failed (2: No such file or directory) in {}", self.path.display(), self.at)),
            Err(Unread::NotGiven) => return Ok(None),
            Err(Unread::Open(code, text)) => return Err(format!("open() \"{}\" failed ({code}: {text}) in {}", self.path.display(), self.at)),
            Err(Unread::Read(code, text)) => return Err(format!("pread() \"{}\" failed ({code}: {text}) in {}", self.path.display(), self.at)),
        };
        if key.is_empty() { return Err(format!("\"{}\" zero key size in {}", self.path.display(), self.at)) }
        Ok(Some(key.into()))
    }
}

macro_rules! quic_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub http3_stream_buffer_size: u64 = 64 << 10,
    pub quic_retry: bool,
    pub quic_gso: bool,
    pub quic_host_key: K::QuicHostKey,
    pub quic_host_key_id: Option<usize>,
    pub http3: bool = true,
    pub http3_hq: bool,
    pub http3_max_concurrent_streams: u64 = 128,
    pub quic_active_connection_id_limit: u64 = 2,
} } }

pub fn bpf_failure(config: &ReadConfig, host: &dyn Host) -> Vec<String> {
    let steered = config.quic_bpf && config.servers.iter().any(|s| s.reuseport.iter().any(|&(_, quic)| quic));
    if host.bpf() || !steered { return Vec::new() }
    vec!["failed to create BPF map (1: Operation not permitted)".to_string(), "ngx_quic_bpf_module failed to initialize, check limits".to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Unread;
    use crate::nginx_version::VERSIONS;
    use crate::report::tests::checked_at;

    struct Given { whole: bool }

    impl crate::config::Files for Given {
        fn read(&self, _: &Path) -> Result<(Vec<u8>, impl Sized), String> { Err::<(Vec<u8>, ()), _>("not given".into()) }
        fn bytes(&self, path: &Path, _: Option<u64>) -> Result<Vec<u8>, Unread> {
            match path.to_str() {
                Some("/c/empty.key") => Ok(Vec::new()),
                Some("/c/one.key") => Ok(b"x".to_vec()),
                Some("/c/directory") => Err(Unread::Read(21, "Is a directory".into())),
                Some("/c/closed.key") => Err(Unread::Open(13, "Permission denied".into())),
                _ => Err(Unread::NotGiven),
            }
        }
        fn glob(&self, _: &Path) -> Option<Vec<PathBuf>> { None }
        fn whole(&self) -> bool { self.whole }
    }

    #[test]
    fn a_host_key_that_was_not_given_is_missing_only_when_every_file_was() {
        let read = |path: &str, whole| Load { path: path.into(), at: "t:3".into(), id: 0 }.read(&Given { whole }).map(|key| key.map(Vec::from));
        assert_eq!(read("/c/gone.key", true), Err("open() \"/c/gone.key\" failed (2: No such file or directory) in t:3".into()));
        assert_eq!(read("/c/gone.key", false), Ok(None));
        for whole in [true, false] {
            assert_eq!(read("/c/empty.key", whole), Err("\"/c/empty.key\" zero key size in t:3".into()));
            assert_eq!(read("/c/one.key", whole), Ok(Some(b"x".to_vec())));
        }
    }

    #[test]
    fn a_host_key_that_opens_and_cannot_be_read_is_refused_at_the_read() {
        let read = |path: &str| Load { path: path.into(), at: "t:3".into(), id: 0 }.read(&Given { whole: true }).unwrap_err();
        assert_eq!(read("/c/directory"), "pread() \"/c/directory\" failed (21: Is a directory) in t:3");
        assert_eq!(read("/c/closed.key"), "open() \"/c/closed.key\" failed (13: Permission denied) in t:3");
    }

    #[test]
    fn a_missing_host_key_is_refused_before_a_later_missing_stylesheet() {
        let sheet = "location / {\nxslt_stylesheet /m.xsl;\n}";
        let key = "quic_host_key gone.key;";
        for (http, server, line) in [(key, sheet.to_string(), 2), ("", format!("{key}\n{sheet}"), 4), ("", format!("{sheet}\n{key}"), 0)] {
            let text = format!("load_module modules/ngx_http_xslt_filter_module.so; events {{ }}\nhttp {{ {http}\nserver {{\n{server}\n}}\n}}\n");
            for v in VERSIONS {
                let known = crate::nginx_version::with(Some(v), || crate::nginx_version::since("1.25"));
                let want = match line {
                    0 => "xsltParseStylesheetFile(\"/m.xsl\") failed in /c/t.conf:5".to_string(),
                    _ if known => format!("open() \"/c/gone.key\" failed (2: No such file or directory) in /c/t.conf:{line}"),
                    _ => format!("unknown directive \"quic_host_key\" in /c/t.conf:{line}"),
                };
                assert_eq!(checked_at(v.minor, &text).error.map(|e| e.to_string()), Some(want), "{} {text}", v.minor);
            }
        }
    }

    #[test]
    fn the_first_of_a_host_key_and_another_refusal_is_reported() {
        let key = "open() \"/c/gone.key\" failed (2: No such file or directory) in /c/t.conf:3";
        let unknown = |line: usize| format!("unknown directive \"nosuch\" in /c/t.conf:{line}");
        for (server, want) in [
            ("nosuch;\nquic_host_key gone.key;", unknown(3)),
            ("nosuch; quic_host_key gone.key;", unknown(3)),
            ("quic_host_key gone.key;\nnosuch;", key.to_string()),
            ("quic_host_key gone.key; nosuch;", key.to_string()),
        ] {
            for v in VERSIONS.iter().filter(|v| crate::nginx_version::with(Some(v), || crate::nginx_version::since("1.25"))) {
                let text = format!("events {{ }}\nhttp {{ server {{\n{server}\n}} }}\n");
                assert_eq!(checked_at(v.minor, &text).error.map(|e| e.to_string()), Some(want.clone()), "{} {text}", v.minor);
            }
        }
    }
}
