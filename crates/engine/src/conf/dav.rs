use super::*;

pub const DAV_DIRECTIVES: &[Spec] = &[
    ("dav_methods", HSL, 1, usize::MAX, false),
    ("dav_access", HSL, 1, 3, false),
    ("create_full_put_path", HSL, 1, 1, false),
    ("min_delete_depth", HSL, 1, 1, false),
];

impl Builder<'_> {
    pub fn dav_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "dav_methods" => level.dav_methods = d.args.iter().try_fold(0, |m, a| {
                if a.eq_ignore_ascii_case("off") { return Ok(m); }
                crate::dav::METHODS.iter().find(|x| x.0.eq_ignore_ascii_case(a)).map(|x| m | x.1).ok_or_else(|| at(format!("invalid value \"{a}\"")))
            })?,
            "dav_access" => level.dav_access = crate::dav::access(&d.args).map_err(at)?,
            "create_full_put_path" => level.create_full_put_path = flag(d).map_err(at)?,
            "min_delete_depth" => level.min_delete_depth = crate::units::num(&d.args[0]).map_err(|()| at(format!("\"{}\" directive invalid number", d.name)))?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! dav_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub dav_methods: u8,
    pub dav_access: u32 = 0o600,
    pub create_full_put_path: bool,
    pub min_delete_depth: K::Size,
} } }
