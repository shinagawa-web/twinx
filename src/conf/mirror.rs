//! The mirror module: the mirror directives.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const MIRROR_DIRECTIVES: &[Spec] = &[
    ("mirror", HSL, 1, 1, false),
    ("mirror_request_body", HSL, 1, 1, false),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! mirror_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub mirror: Vec<String>,
    pub mirror_request_body: bool = true,
} } }

impl Builder<'_> {
    pub(super) fn mirror_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { mirrors, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "mirror" => match (&mut *mirrors, d.args[0] == "off") {
                (None, true) => *mirrors = Some(Vec::new()),
                (None, false) => *mirrors = Some(vec![d.args[0].clone()]),
                (Some(m), false) if !m.is_empty() => m.push(d.args[0].clone()),
                _ => return Err(at("\"mirror\" directive is duplicate".into())),
            },
            "mirror_request_body" => level.mirror_request_body = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
