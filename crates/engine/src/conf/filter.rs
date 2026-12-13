use super::*;

pub const FILTER_DIRECTIVES: &[Spec] = &[
    ("add_before_body", HSL, 1, 1, false),
    ("add_after_body", HSL, 1, 1, false),
    ("addition_types", HSL, 1, usize::MAX, false),
    ("sub_filter", HSL, 2, 2, false),
    ("sub_filter_once", HSL, 1, 1, false),
    ("sub_filter_last_modified", HSL, 1, 1, false),
    ("sub_filter_types", HSL, 1, usize::MAX, false),
];

impl Builder<'_> {
    pub fn filter_directive(&mut self, block: &[Directive], i: usize, d: &Directive, _ctx: u16, level: &mut ReadLevel, p: &mut Pending) -> Result<bool, String> {
        let Pending { subs, .. } = p;
        let at = |e: String| format!("{e} in {}", d.at);
        match d.name.as_str() {
            "add_before_body" | "add_after_body" => level.addition[usize::from(d.name == "add_after_body")] = d.args[0].clone(),
            "addition_types" | "sub_filter_types" => {
                self.obsolete.extend(duplicate_types("text/html", block, i));
                let types = d.args.iter().map(|t| t.to_ascii_lowercase()).collect();
                if d.name == "addition_types" { level.addition_types = types } else { level.sub_filter_types = types }
            }
            "sub_filter" => {
                if d.args[0].is_empty() { return Err(at("empty search pattern".to_string())); }
                let subs = subs.get_or_insert_default();
                if subs.len() == 255 { return Err(at("number of search patterns exceeds 255".to_string())); }
                subs.push((self.template(&d.args[0].to_ascii_lowercase()).map_err(at)?, self.template(&d.args[1]).map_err(at)?));
            }
            "sub_filter_once" => level.sub_filter_once = flag(d).map_err(at)?,
            "sub_filter_last_modified" => level.sub_filter_last_modified = flag(d).map_err(at)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

pub fn duplicate_types(default: &str, block: &[Directive], i: usize) -> Vec<String> {
    let mut seen = vec![default.to_string()];
    let mut warnings = Vec::new();
    for (k, b) in block[..=i].iter().enumerate().filter(|(_, b)| b.name == block[i].name) {
        for a in &b.args {
            if a == "*" { return if k == i { warnings } else { Vec::new() } }
            let a = a.to_ascii_lowercase();
            if !seen.contains(&a) { seen.push(a) } else if k == i { warnings.push(format!("duplicate MIME type \"{a}\" in {}", b.at)) }
        }
    }
    warnings
}

macro_rules! filter_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub addition: [String; 2],
    pub addition_types: Vec<String>,
    pub sub_filter: Vec<(Template, Template)>,
    pub sub_filter_once: bool = true,
    pub sub_filter_last_modified: bool,
    pub sub_filter_types: Vec<String>,
} } }
