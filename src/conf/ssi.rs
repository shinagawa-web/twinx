//! The ssi module: the SSI directives.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const SSI_DIRECTIVES: &[Spec] = &[
    ("ssi", HSL | LIF, 1, 1, false),
    ("ssi_types", HSL, 1, usize::MAX, false),
    ("ssi_last_modified", HSL, 1, 1, false),
    ("ssi_silent_errors", HSL, 1, 1, false),
    ("ssi_value_length", HSL, 1, 1, false),
    ("ssi_min_file_chunk", HSL, 1, 1, false),
    ("ssi_ignore_recycled_buffers", HSL, 1, 1, false),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! ssi_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub ssi: bool,
    pub ssi_types: Vec<String>,
    pub ssi_last_modified: bool,
    pub ssi_silent_errors: bool,
    pub ssi_value_length: usize = 256,
    pub ssi_ignore_recycled_buffers: bool,
} } }

impl Builder<'_> {
    pub(super) fn ssi_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        let invalid = || at(format!("\"{}\" directive invalid value", d.name));
        match d.name.as_str() {
            "ssi" => level.ssi = flag(d).map_err(at)?,
            "ssi_types" => level.ssi_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
            "ssi_last_modified" => level.ssi_last_modified = flag(d).map_err(at)?,
            "ssi_silent_errors" => level.ssi_silent_errors = flag(d).map_err(at)?,
            "ssi_value_length" => level.ssi_value_length = size(&d.args[0]).map_err(|_| invalid())? as usize,
            // Only checked: the size from which nginx sends an SSI part of a file with
            // sendfile; the bytes are the same.
            "ssi_min_file_chunk" => { size(&d.args[0]).map_err(|_| invalid())?; }
            "ssi_ignore_recycled_buffers" => level.ssi_ignore_recycled_buffers = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
