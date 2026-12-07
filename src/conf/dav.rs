//! The dav module: the WebDAV directives.

use super::*;

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! dav_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub dav_methods: u8,
    pub dav_access: u32 = 0o600,
    pub create_full_put_path: bool,
    pub min_delete_depth: usize,
} } }

impl Builder<'_> {
    pub(super) fn dav_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "dav_methods" => level.dav_methods = d.args.iter().try_fold(0, |m, a| {
                if a.eq_ignore_ascii_case("off") { return Ok(m); }
                crate::dav::METHODS.iter().find(|x| x.0.eq_ignore_ascii_case(a)).map(|x| m | x.1).ok_or_else(|| at(format!("invalid value \"{a}\"")))
            })?,
            "dav_access" => level.dav_access = crate::dav::access(&d.args).map_err(at)?,
            "create_full_put_path" => level.create_full_put_path = flag(d).map_err(at)?,
            "min_delete_depth" => level.min_delete_depth = d.args[0].parse().map_err(|_| at(format!("invalid number \"{}\"", d.args[0])))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}
