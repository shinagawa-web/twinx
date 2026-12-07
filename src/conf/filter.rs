//! The filter module: the directives of sub_filter and addition.

use super::*;

/// This module's directives, its rows of `DIRECTIVES` (see `Spec` in mod.rs).
pub(super) const FILTER_DIRECTIVES: &[Spec] = &[
    ("add_before_body", HSL, 1, 1, false),
    ("add_after_body", HSL, 1, 1, false),
    ("addition_types", HSL, 1, usize::MAX, false),
    ("sub_filter", HSL, 2, 2, false),
    ("sub_filter_once", HSL, 1, 1, false),
    ("sub_filter_last_modified", HSL, 1, 1, false),
    ("sub_filter_types", HSL, 1, usize::MAX, false),
];

// The fields of `Level` for this module's directives, with nginx's defaults (see `level!` in mod.rs).
macro_rules! filter_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub addition: [String; 2],
    pub addition_types: Vec<String>,
    pub sub_filter: Vec<(Template, Template)>,
    pub sub_filter_once: bool = true,
    pub sub_filter_last_modified: bool,
    pub sub_filter_types: Vec<String>,
} } }

impl Builder<'_> {
    pub(super) fn filter_directive(&mut self, _block: &[Directive], _i: usize, d: &Directive, _ctx: u16, level: &mut Level, p: &mut Pending) -> Result<bool, String> {
        let Pending { subs, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "add_before_body" | "add_after_body" => level.addition[usize::from(d.name == "add_after_body")] = d.args[0].clone(),
            "addition_types" => level.addition_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
            "sub_filter" => {
                if d.args[0].is_empty() { return Err(at("empty search pattern".to_string())); }
                let subs = subs.get_or_insert_default();
                if subs.len() == 255 { return Err(at("number of search patterns exceeds 255".to_string())); }
                subs.push((Template::parse(&d.args[0].to_ascii_lowercase()).map_err(at)?, Template::parse(&d.args[1]).map_err(at)?));
            }
            "sub_filter_once" => level.sub_filter_once = flag(d).map_err(at)?,
            "sub_filter_last_modified" => level.sub_filter_last_modified = flag(d).map_err(at)?,
            "sub_filter_types" => level.sub_filter_types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect(),
            _ => return Ok(false),
        }
        Ok(true)
    }
}
