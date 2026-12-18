use super::*;
use crate::nginx_version::{before, since};

pub const HTTP2_DIRECTIVES: &[Spec] = &[
    ("http2", HTTP | SRV, 1, 1, false),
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
    ("spdy_chunk_size", HSL, 1, 1, false),
    ("spdy_headers_comp", HTTP | SRV, 1, 1, false),
    ("spdy_keepalive_timeout", HTTP | SRV, 1, 1, false),
    ("spdy_max_concurrent_streams", HTTP | SRV, 1, 1, false),
    ("spdy_pool_size", HTTP | SRV, 1, 1, false),
    ("spdy_recv_buffer_size", HTTP, 1, 1, false),
    ("spdy_recv_timeout", HTTP | SRV, 1, 1, false),
    ("spdy_streams_index_size", HTTP | SRV, 1, 1, false),
];

#[allow(dead_code)]
pub const HTTP2_NOTES: &[(&str, &str, &str)] = &[
    (
        "validated",
        "http2_max_field_size` / `http2_max_header_size` / `http2_max_requests",
        "obsolete in nginx, which sets nothing from them, whatever the value, and the answers are the same. twinx checks them as nginx does: one argument of any value, in the http or server block, with the warning that they are obsolete and `large_client_header_buffers` (`keepalive_requests` for `http2_max_requests`) is used instead.",
    ),
    (
        "validated",
        "http2_recv_buffer_size",
        "only sizes the buffer each nginx worker reads HTTP/2 frames into; a smaller one only makes nginx read in more steps, and the answers are the same. twinx checks the size as nginx does: more than 16 bytes, in the http block only.",
    ),
    (
        "validated",
        "http2_streams_index_size",
        "only sizes the hash nginx finds a connection's streams in; every stream is found whatever the size, and the answers are the same. twinx checks the value as nginx does: a power of two.",
    ),
    (
        "validated",
        "http2_pool_size",
        "only sizes the memory pool nginx gives an HTTP/2 connection while it reads and sends frames; no answer changes. twinx checks the size as nginx does: no less than 112 and a multiple of 16.",
    ),
];

impl Builder<'_> {
    pub fn http2_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "http2" => level.http2 = flag(d).map_err(at)?,
            "http2_max_field_size" | "http2_max_header_size" => if before("1.19") { size(&d.args[0]).map_err(|_| invalid())?; } else { self.obsolete.push(format!("the \"{}\" directive is obsolete, use the \"large_client_header_buffers\" directive instead in {}", d.name, d.at)) },
            "http2_max_requests" | "http2_idle_timeout" | "http2_recv_timeout" if before("1.19") => {
                if d.name == "http2_max_requests" { d.args[0].parse::<u64>().ok().filter(|_| atoi(&d.args[0])).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?; } else { seconds(&d.args[0]).map_err(|_| invalid())?; }
            }
            "http2_push_preload" if before("1.25") => { flag(d).map_err(at)?; }
            "http2_max_concurrent_pushes" if before("1.25") => { d.args[0].parse::<u64>().ok().filter(|_| atoi(&d.args[0])).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?; }
            "http2_push" if before("1.25") => {}
            "http2_max_requests" | "http2_idle_timeout" | "http2_recv_timeout" => {
                let instead = match d.name.as_str() { "http2_max_requests" => "keepalive_requests", "http2_idle_timeout" => "keepalive_timeout", "http2_recv_timeout" => "client_header_timeout", _ => "large_client_header_buffers" };
                self.obsolete.push(format!("the \"{}\" directive is obsolete, use the \"{instead}\" directive instead in {}", d.name, d.at));
            }
            "http2_push" | "http2_push_preload" | "http2_max_concurrent_pushes" => self.obsolete.push(format!("the \"{}\" directive is obsolete, ignored in {}", d.name, d.at)),
            "http2_pool_size" => { pool_size(&d.name, size(&d.args[0]).map_err(|_| invalid())?).map_err(at)?; }
            "http2_recv_buffer_size" => if size(&d.args[0]).map_err(|_| invalid())? <= if since("1.25") { 16 } else { 32 } { return Err(at(format!("\"{}\" directive value is too small", d.name))) },
            "http2_streams_index_size" => {
                let n: u64 = d.args[0].parse().ok().filter(|_| atoi(&d.args[0])).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?;
                if !n.is_power_of_two() { return Err(at(format!("\"{}\" directive must be a power of two", d.name))) }
            }
            "http2_chunk_size" => level.http2_chunk_size = Some(size(&d.args[0]).map_err(at)?).filter(|&n| n > 0).ok_or_else(|| at("the http2 chunk size cannot be zero".into()))?,
            "http2_body_preread_size" => level.http2_body_preread_size = size(&d.args[0]).map_err(at)?.try_into().ok().filter(|&n| n < 1 << 31).ok_or_else(|| at("value is too large".into()))?,
            "http2_max_concurrent_streams" => level.http2_max_concurrent_streams = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            n if n.starts_with("spdy_") => self.obsolete.push(format!("invalid directive \"{n}\": ngx_http_spdy_module was superseded by ngx_http_v2_module in {}", d.at)),
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! http2_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub http2_chunk_size: K::Size = 8 << 10,
    pub http2_body_preread_size: i64 = 1 << 16,
    pub http2_max_concurrent_streams: K::Size = 128,
    pub http2: bool,
} } }
