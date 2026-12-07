//! The quic module: the QUIC and HTTP/3 directives.

use super::*;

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
            "quic_host_key" => {
                let path = self.path(&d.args[0]);
                let key = std::fs::read(&path).map_err(|e| at(crate::spool::failed("open()", &path, &e)))?;
                if key.is_empty() { return Err(at(format!("\"{}\" zero key size", path.display()))) }
                level.quic_host_key = Some(key.into());
            }
            "http3_stream_buffer_size" => level.http3_stream_buffer_size = size(&d.args[0]).map_err(|_| at(format!("\"{}\" directive invalid value", d.name)))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
