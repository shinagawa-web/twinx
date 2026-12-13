use super::*;

pub const CHARSET_DIRECTIVES: &[Spec] = &[
    ("charset", HSL | LIF, 1, 1, false),
    ("source_charset", HSL | LIF, 1, 1, false),
    ("override_charset", HSL | LIF, 1, 1, false),
    ("charset_types", HSL, 1, usize::MAX, false),
    ("charset_map", HTTP, 2, 2, true),
];

impl Builder<'_> {
    pub fn charset_directive(&mut self, block: &[Directive], i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, _p: &mut Pending) -> Result<bool, String> {
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "charset" => level.charset = (d.args[0] != "off").then(|| self.template(&d.args[0])).transpose().map_err(at)?,
            "source_charset" => level.source_charset = Some(self.template(&d.args[0]).map_err(at)?),
            "override_charset" => level.override_charset = flag(d).map_err(at)?,
            "charset_types" => {
                self.obsolete.extend(super::filter::duplicate_types("text/html", block, i));
                level.charset_types = Some(d.args.iter().map(|t| t.to_ascii_lowercase()).collect());
            }
            "charset_map" => match crate::charset::map(&d.args, d.block.as_deref().unwrap_or_default(), &level.charset_maps) {
                Err(e) if self.analysis && e.ends_with("is not implemented by twinx") => self.note(&d.at, e),
                map => { let map = map.map_err(at)?; Arc::make_mut(&mut level.charset_maps).push(map); }
            },
            _ => return Ok(false),
        }
        Ok(true)
    }
}

macro_rules! charset_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub charset: Option<Template>,
    pub source_charset: Option<Template>,
    pub override_charset: bool,
    pub charset_types: Option<Vec<String>>,
    pub charset_maps: Arc<Vec<crate::charset::Map>>,
} } }
