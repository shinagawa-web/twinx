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
    pub quic_host_key_id: Option<usize>,
    pub http3: bool = true,
    pub http3_hq: bool,
    pub http3_max_concurrent_streams: u64 = 128,
    pub quic_active_connection_id_limit: u64 = 2,
} } }

impl Builder<'_> {
    pub(super) fn quic_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "quic_retry" => level.quic_retry = flag(d).map_err(at)?,
            "http3" => level.http3 = flag(d).map_err(at)?,
            "http3_hq" => level.http3_hq = flag(d).map_err(at)?,
            "http3_max_concurrent_streams" => level.http3_max_concurrent_streams = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "quic_active_connection_id_limit" => level.quic_active_connection_id_limit = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            "quic_gso" => level.quic_gso = flag(d).map_err(at)?,
            "quic_host_key" => level.quic_host_key_id = Some(self.quic_host_key(d)?),
            "http3_stream_buffer_size" => level.http3_stream_buffer_size = size(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

impl Builder<'_> {
    pub(super) fn quic_host_key(&mut self, d: &Directive) -> Result<usize, String> {
        let id = std::ptr::from_ref(d) as usize;
        let path = self.path(&d.args[0]);
        let load = Load { path: path.clone(), at: d.at.clone(), id };
        let key = if self.analysis { self.journal.push(super::journal::Event::Load(super::journal::Phase::Directive, super::journal::Load::File(load))); None } else { Some(load.read(self.host.files())?) };
        self.quic_keys.insert(id, (path, key));
        Ok(id)
    }
}

pub(super) type HostKey = std::sync::Arc<std::sync::OnceLock<Box<[u8]>>>;

pub(super) type PlainKeys = HashMap<usize, (PathBuf, Option<Box<[u8]>>)>;

pub(super) type BuiltKeys = HashMap<usize, HostKey>;

pub(super) fn host_key(key: Option<Box<[u8]>>) -> HostKey {
    let built = HostKey::default();
    if let Some(key) = key { let _ = built.set(key); }
    built
}

pub(super) struct Load {
    pub(super) path: PathBuf,
    pub(super) at: String,
    pub(super) id: usize,
}

impl Load {
    pub(super) fn read(&self, files: &dyn crate::config::Files) -> Result<Box<[u8]>, String> {
        let key = files.bytes(&self.path, None).map_err(|e| {
            let (crate::config::Unread::Open(code, text) | crate::config::Unread::Read(code, text)) = e;
            format!("open() \"{}\" failed ({code}: {text}) in {}", self.path.display(), self.at)
        })?;
        if key.is_empty() { return Err(format!("\"{}\" zero key size in {}", self.path.display(), self.at)) }
        Ok(key.into())
    }

    pub(super) fn run_into(self, files: &dyn crate::config::Files, keys: &BuiltKeys) -> Result<(), String> {
        let key = self.read(files)?;
        if let Some(built) = keys.get(&self.id) { let _ = built.set(key); }
        Ok(())
    }
}
