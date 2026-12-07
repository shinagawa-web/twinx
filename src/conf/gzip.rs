//! The gzip module: the directives of gzip, gunzip and gzip_static.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const GZIP_DIRECTIVES: &[Spec] = &[
    ("gzip", HSL | LIF, 1, 1, false),
    ("gzip_static", HSL, 1, 1, false),
    ("gunzip", HSL, 1, 1, false),
    ("gzip_vary", HSL, 1, 1, false),
    ("gzip_http_version", HSL, 1, 1, false),
    ("gzip_types", HSL, 1, usize::MAX, false),
    ("gzip_min_length", HSL, 1, 1, false),
    ("gzip_comp_level", HSL, 1, 1, false),
    ("gzip_buffers", HSL, 2, 2, false),
    ("gzip_no_buffer", HSL, 1, 1, false),
    ("gzip_window", HSL, 1, 1, false),
    ("gzip_hash", HSL, 1, 1, false),
    ("postpone_gzipping", HSL, 1, 1, false),
    ("gunzip_buffers", HSL, 2, 2, false),
    ("gzip_proxied", HSL, 1, usize::MAX, false),
    ("gzip_disable", HSL, 1, usize::MAX, false),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! gzip_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub gzip_static: Option<bool>,
    pub gzip: bool,
    pub gzip_types: Vec<String>,
    pub gunzip: bool,
    pub gzip_vary: bool,
    pub gzip_min_length: u64 = 20,
    /// postpone_gzipping in bytes, 0 by default.
    pub postpone_gzipping: usize,
    pub gzip_no_buffer: bool,
    /// gzip_buffers' number and size; (0, 0) is nginx's default, 32 4k.
    pub gzip_buffers: (usize, usize),
    /// 0 is nginx's default, 1.
    pub gzip_comp_level: u32,
    /// log2 of gzip_window and gzip_hash's memory level; 0 is nginx's default, 15 and 8.
    pub gzip_window: u8,
    pub gzip_hash: u8,
    pub gzip_http_11: bool = true,
    /// gzip_proxied as nginx's bits of GZIP_PROXIED, for requests with Via.
    pub gzip_proxied: u16 = GZIP_PROXIED[0].1,
    /// gzip_disable: the caseless regexes of the User-Agent, and "msie6".
    pub gzip_disable: Vec<regex::Regex>,
    pub gzip_disable_msie6: bool,
} } }

impl Builder<'_> {
    pub(super) fn gzip_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { disables, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "gzip_static" => level.gzip_static = [("off", None), ("on", Some(false)), ("always", Some(true))].into_iter().find(|v| v.0 == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\" in \"gzip_static\" directive, it must be \"on\", \"off\" or \"always\"", d.args[0])))?.1,
            "gunzip" => level.gunzip = flag(d).map_err(at)?,
            "gzip" => level.gzip = flag(d).map_err(at)?,
            "gzip_types" => level.gzip_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
            "gzip_vary" => level.gzip_vary = flag(d).map_err(at)?,
            "gzip_proxied" => level.gzip_proxied = d.args.iter().try_fold(0, |mask, a| {
                GZIP_PROXIED.iter().find(|m| m.0 == a).map(|m| mask | m.1).ok_or_else(|| at(format!("invalid value \"{a}\"")))
            })?,
            // nginx keeps the regexes of the block's own gzip_disable, or else the parent's,
            // and "msie6" once set in the block or a parent.
            "gzip_disable" => {
                let regexes = disables.get_or_insert_default();
                for a in &d.args {
                    if a == "msie6" { level.gzip_disable_msie6 = true; continue; }
                    regexes.push(regex::Regex::new(&format!("(?i){}", pcre(a))).map_err(|e| at(format!("pcre2_compile() failed: {e} in \"{a}\"")))?);
                }
            }
            "gzip_min_length" => level.gzip_min_length = size(&d.args[0]).map_err(at)?,
            "gzip_comp_level" => {
                let n = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).ok_or_else(|| at(format!("\"{}\" directive invalid number", d.name)))?;
                level.gzip_comp_level = n.parse().ok().filter(|l| (1..=9).contains(l)).ok_or_else(|| at("value must be between 1 and 9".into()))?;
            }
            // Only checked: twinx compresses in buffers of its own, and the body is the same.
            "gzip_window" | "gzip_hash" => {
                let n = size(&d.args[0]).map_err(|_| invalid())?;
                let (top, sizes) = if d.name == "gzip_window" { (15, "512, 1k, 2k, 4k, 8k, 16k, or 32k") } else { (17, "512, 1k, 2k, 4k, 8k, 16k, 32k, 64k, or 128k") };
                let bits = (9..=top).find(|b| n == 1 << b).ok_or_else(|| at(format!("\"{}\" directive must be {sizes}", d.name)))? as u8;
                if d.name == "gzip_window" { level.gzip_window = bits } else { level.gzip_hash = bits - 8 }
            }
            "postpone_gzipping" => level.postpone_gzipping = size(&d.args[0]).map_err(|_| invalid())? as usize,
            // gunzip_buffers is only checked: the number and size of the buffers nginx
            // decompresses into; twinx's stream makes the same bytes whatever they are, and
            // only how the body is cut into chunks may differ.
            "gzip_buffers" | "gunzip_buffers" => {
                let n = Some(&d.args[0]).filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).and_then(|v| v.parse::<u64>().ok()).filter(|n| *n > 0);
                let (Some(n), Ok(s)) = (n, size(&d.args[1])) else { return Err(invalid()) };
                if s == 0 { return Err(invalid()) }
                if d.name == "gzip_buffers" { level.gzip_buffers = (n.min(usize::MAX as u64) as usize, s as usize); }
            }
            "gzip_no_buffer" => level.gzip_no_buffer = flag(d).map_err(at)?,
            "gzip_http_version" => level.gzip_http_11 = ["1.0", "1.1"].iter().position(|v| *v == d.args[0]).ok_or_else(|| at(format!("invalid value \"{}\"", d.args[0])))? == 1,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
