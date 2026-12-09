use super::*;

pub(super) const QUIC_DIRECTIVES: &[Spec] = &[
    ("http3_stream_buffer_size", HTTP | SRV, 1, 1, false),
    ("quic_retry", HTTP | SRV, 1, 1, false),
    ("http3", HTTP | SRV, 1, 1, false),
    ("http3_hq", HTTP | SRV, 1, 1, false),
    ("http3_max_concurrent_streams", HTTP | SRV, 1, 1, false),
    ("quic_active_connection_id_limit", HTTP | SRV, 1, 1, false),
    ("quic_gso", HTTP | SRV, 1, 1, false),
    ("quic_host_key", HTTP | SRV, 1, 1, false),
];

macro_rules! quic_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub http3_stream_buffer_size: u64 = 64 << 10,
    pub quic_retry: bool,
    pub quic_gso: bool,
    pub quic_host_key: K::QuicHostKey,
    pub http3: bool = true,
    pub http3_hq: bool,
    pub http3_max_concurrent_streams: u64 = 128,
    pub quic_active_connection_id_limit: u64 = 2,
} } }

impl Builder<'_> {
    pub(super) fn quic_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "quic_retry" => level.quic_retry = flag(d).map_err(at)?,
            "http3" => level.http3 = flag(d).map_err(at)?,
            "http3_hq" => level.http3_hq = flag(d).map_err(at)?,
            "http3_max_concurrent_streams" => level.http3_max_concurrent_streams = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "quic_active_connection_id_limit" => level.quic_active_connection_id_limit = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "quic_gso" => level.quic_gso = flag(d).map_err(at)?,
            "quic_host_key" => level.quic_host_key = self.runtime_quic_host_key(&Some(PathBuf::from(&d.args[0])), &d.at)?,
            "http3_stream_buffer_size" => level.http3_stream_buffer_size = size(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl Builder<'_> {
    pub(super) fn runtime_quic_host_key(&mut self, plain: &<kind::Plain as kind::Kind>::QuicHostKey, at: &str) -> Result<<kind::Runtime as kind::Kind>::QuicHostKey, String> {
        let Some(path) = plain else { return Ok(None) };
        let key = HostKey::default();
        let load = Load { path: self.prefix.join(path), at: at.to_string(), key: key.clone() };
        if crate::config::analyzing() { self.journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::File(load))) } else { load.run()? }
        Ok(Some(key))
    }
}

pub(super) type HostKey = std::sync::Arc<std::sync::OnceLock<Box<[u8]>>>;

pub(super) struct Load {
    pub(super) path: PathBuf,
    pub(super) at: String,
    pub(super) key: HostKey,
}

impl Load {
    pub(super) fn run(self) -> Result<(), String> {
        let key = std::fs::read(&self.path).map_err(|e| format!("{} in {}", crate::spool::failed("open()", &self.path, &e), self.at))?;
        if key.is_empty() { return Err(format!("\"{}\" zero key size in {}", self.path.display(), self.at)) }
        let _ = self.key.set(key.into());
        Ok(())
    }
}
