//! The http2 module: the HTTP/2 directives.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const HTTP2_DIRECTIVES: &[Spec] = &[
    ("http2", HTTP | SRV, 1, 1, false),
    // no-op `http2_max_field_size` / `http2_max_header_size` / `http2_max_requests`: obsolete in
    // nginx, which only warns that `large_client_header_buffers` (`keepalive_requests` for
    // `http2_max_requests`) is used instead, whatever the value; twinx gives the same warning, and
    // the answers are the same.
    ("http2_max_field_size", HTTP | SRV, 1, 1, false),
    ("http2_max_header_size", HTTP | SRV, 1, 1, false),
    ("http2_max_requests", HTTP | SRV, 1, 1, false),
    ("http2_idle_timeout", HTTP | SRV, 1, 1, false),
    ("http2_recv_timeout", HTTP | SRV, 1, 1, false),
    ("http2_max_concurrent_pushes", HTTP | SRV, 1, 1, false),
    ("http2_push", HSL, 1, 1, false),
    ("http2_push_preload", HSL, 1, 1, false),
    ("http2_pool_size", HTTP | SRV, 1, 1, false),
    ("http2_streams_index_size", HTTP | SRV, 1, 1, false),
    ("http2_recv_buffer_size", HTTP, 1, 1, false),
    ("http2_chunk_size", HSL, 1, 1, false),
    ("http2_body_preread_size", HTTP | SRV, 1, 1, false),
    ("http2_max_concurrent_streams", HTTP | SRV, 1, 1, false),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! http2_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub http2_chunk_size: usize = 8 << 10,
    pub http2_body_preread_size: i64 = 1 << 16,
    pub http2_max_concurrent_streams: usize = 128,
    pub http2: bool,
} } }

impl Builder<'_> {
    pub(super) fn http2_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "http2" => level.http2 = flag(d).map_err(at)?,
            // Obsolete: nginx only warns, whatever the value.
            "http2_max_field_size" | "http2_max_header_size" | "http2_max_requests" | "http2_idle_timeout" | "http2_recv_timeout" => {
                let instead = match d.name.as_str() { "http2_max_requests" => "keepalive_requests", "http2_idle_timeout" => "keepalive_timeout", "http2_recv_timeout" => "client_header_timeout", _ => "large_client_header_buffers" };
                self.obsolete.push(format!("the \"{}\" directive is obsolete, use the \"{instead}\" directive instead in {}", d.name, d.at));
            }
            "http2_push" | "http2_push_preload" | "http2_max_concurrent_pushes" => self.obsolete.push(format!("the \"{}\" directive is obsolete, ignored in {}", d.name, d.at)),
            // Only checked: they size nginx's own memory (the pool of an HTTP/2 connection,
            // each worker's read buffer, the table that finds a stream by its id), not what a
            // client gets; twinx's HTTP/2 library keeps its own.
            "http2_pool_size" => { pool_size(&d.name, size(&d.args[0]).map_err(|_| invalid())?).map_err(at)?; }
            "http2_recv_buffer_size" => if size(&d.args[0]).map_err(|_| invalid())? <= 16 { return Err(at(format!("\"{}\" directive value is too small", d.name))) },
            "http2_streams_index_size" => {
                let n: u64 = d.args[0].parse().ok().filter(|_| atoi(&d.args[0])).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?;
                if !n.is_power_of_two() { return Err(at(format!("\"{}\" directive must be a power of two", d.name))) }
            }
            "http2_chunk_size" => level.http2_chunk_size = size(&d.args[0]).map_err(at)?.try_into().ok().filter(|&n| n > 0).ok_or_else(|| at("the http2 chunk size cannot be zero".into()))?,
            "http2_body_preread_size" => level.http2_body_preread_size = size(&d.args[0]).map_err(at)?.try_into().ok().filter(|&n| n < 1 << 31).ok_or_else(|| at("value is too large".into()))?,
            "http2_max_concurrent_streams" => level.http2_max_concurrent_streams = d.args[0].parse().map_err(|_| at("invalid number".into()))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
