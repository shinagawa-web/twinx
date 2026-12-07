//! The media module: the directives of mp4 and flv.

use super::*;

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
