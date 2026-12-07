//! The media module: the directives of mp4 and flv.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const MEDIA_DIRECTIVES: &[Spec] = &[
    ("mp4", LOC, 0, 0, false),
    ("flv", LOC, 0, 0, false),
    ("mp4_buffer_size", HSL, 1, 1, false),
    ("mp4_max_buffer_size", HSL, 1, 1, false),
    ("mp4_start_key_frame", HSL, 1, 1, false),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! media_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub mp4: bool,
    pub flv: bool,
    pub mp4_buffer_size: u64 = 512 << 10,
    pub mp4_max_buffer_size: u64 = 10 << 20,
    pub mp4_start_key_frame: bool,
} } }

impl Builder<'_> {
    pub(super) fn media_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "mp4" => level.mp4 = true,
            "flv" => level.flv = true,
            "mp4_buffer_size" => level.mp4_buffer_size = size(&d.args[0]).map_err(|_| invalid())?,
            "mp4_max_buffer_size" => level.mp4_max_buffer_size = size(&d.args[0]).map_err(|_| invalid())?,
            "mp4_start_key_frame" => level.mp4_start_key_frame = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
