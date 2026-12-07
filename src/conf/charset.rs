//! The charset module: the charset directives.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const CHARSET_DIRECTIVES: &[Spec] = &[
    ("charset", HSL | LIF, 1, 1, false),
    ("source_charset", HSL | LIF, 1, 1, false),
    ("override_charset", HSL | LIF, 1, 1, false),
    ("charset_types", HSL, 1, usize::MAX, false),
    ("charset_map", HTTP, 2, 2, true),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! charset_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub charset: Option<Template>,
    pub source_charset: Option<Template>,
    pub override_charset: bool,
    pub charset_types: Option<Vec<String>>,
    pub charset_maps: Arc<Vec<crate::charset::Map>>,
} } }

impl Builder<'_> {
    pub(super) fn charset_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "charset" => level.charset = (d.args[0] != "off").then(|| Template::parse(&d.args[0])).transpose().map_err(at)?,
            "source_charset" => level.source_charset = Some(Template::parse(&d.args[0]).map_err(at)?),
            "override_charset" => level.override_charset = flag(d).map_err(at)?,
            "charset_types" => level.charset_types = Some(d.args.iter().map(|t| t.to_ascii_lowercase()).collect()),
            "charset_map" => match crate::charset::map(&d.args, d.block.as_deref().unwrap_or_default(), &level.charset_maps) {
                // What twinx does not implement is only noted when checking, and the rest is still read.
                Err(e) if crate::config::analyzing() && e.ends_with("is not implemented by twinx") => crate::config::note(&d.at, e),
                map => { let map = map.map_err(at)?; Arc::make_mut(&mut level.charset_maps).push(map); }
            },
            _ => return Ok(false),
        }
        Ok(true)
    }
}
