use std::sync::{Arc, OnceLock};

use crate::config::Directive;
use crate::vars::Template;

pub struct Split {
    pub source: Template,
    pub volatile: bool,
    parts: Parts,
}

#[derive(Clone)]
pub struct Slot(pub Arc<OnceLock<Split>>);

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot")
    }
}

impl PartialEq for Slot {
    fn eq(&self, other: &Slot) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

pub type Names = Vec<(String, Arc<OnceLock<Split>>)>;

pub fn find_in(names: &Names, name: &str) -> Option<Slot> {
    names.iter().rfind(|s| s.0 == name).map(|s| Slot(s.1.clone()))
}

pub type Parts = Vec<(u32, String)>;

pub type Declared<'a> = Vec<(&'a Directive, Arc<OnceLock<Split>>, Parts)>;

pub fn declare<'a>(names: &mut crate::vars::Names, block: &'a [Directive]) -> Result<Declared<'a>, String> {
    let mut declared = Vec::new();
    for d in block.iter().filter(|d| d.name == "split_clients") {
        let (name, parts) = read(d, "http")?;
        let slot = Arc::new(OnceLock::new());
        names.splits.push((name, slot.clone()));
        declared.push((d, slot, parts));
    }
    Ok(declared)
}

pub fn read(d: &Directive, protocol: &str) -> Result<(String, Parts), String> {
    let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
    crate::vars::definable(name, protocol).map_err(|e| crate::units::at(d, e))?;
    Ok((name.to_ascii_lowercase(), parts(&d.args[0], d.block.as_deref().unwrap_or_default(), &d.end)?))
}

pub fn define(names: &crate::vars::Names, declared: Declared) -> Result<(), String> {
    for (d, slot, parts) in declared {
        let source = Template::parse_in(names, &d.args[0]).map_err(|e| crate::units::at(d, e))?;
        let _ = slot.set(Split { source, volatile: crate::vars::uncached(&d.args[1][1..]), parts });
    }
    Ok(())
}

fn percent(s: &str) -> Option<u32> {
    let digits = s.strip_suffix('%').filter(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit() || c == b'.'))?;
    let (int, frac) = digits.split_once('.').unwrap_or((digits, ""));
    if frac.contains('.') || frac.len() > 2 { return None }
    let frac: String = frac.chars().chain("00".chars()).take(2).collect();
    let value = format!("{int}{frac}").parse::<u64>().ok().filter(|v| *v != 0 && *v <= i64::MAX as u64)?;
    Some(value as u32)
}

fn share(last_value: &mut String, d: &Directive) -> Result<(u32, String), String> {
    if d.block.is_some() { return Err(format!("unexpected \"{{\" in {}", d.at)) }
    let share = if d.name == "*" { Some(0) } else { percent(&d.name) };
    let share = share.ok_or_else(|| format!("invalid percent value \"{}\" in {}", d.name, d.at))?;
    if let Some(value) = d.args.first() { last_value.clone_from(value) }
    Ok((share, last_value.clone()))
}

pub fn parts(source: &str, block: &[Directive], end: &str) -> Result<Parts, String> {
    let mut last_value = source.to_string();
    let mut parts = block.iter().map(|d| share(&mut last_value, d)).collect::<Result<Parts, String>>()?;
    let (mut sum, mut last) = (0u32, 0u32);
    for (share, _) in &mut parts {
        sum = if *share == 0 { 10000 } else { sum.wrapping_add(*share) };
        if sum == 10000 && crate::nginx_version::since("1.31") { *share = 0 }
        if sum > 10000 { return Err(format!("percent total is greater than 100% in {end}")) }
        if *share != 0 {
            last = last.wrapping_add((u64::from(*share) * 0xffff_ffff / 10000) as u32);
            *share = last;
        }
    }
    Ok(parts)
}

pub fn pick(parts: &[(u32, String)], hash: u32) -> &str {
    parts.iter().find(|p| hash < p.0 || p.0 == 0).map_or("", |p| p.1.as_str())
}

pub fn murmur2(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let chunks = data.chunks_exact(4);
    let rest = chunks.remainder();
    let h = chunks.fold(data.len() as u32, |h, c| { let k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]).wrapping_mul(M); h.wrapping_mul(M) ^ (k ^ k >> 24).wrapping_mul(M) });
    let h = if rest.is_empty() { h } else { (h ^ rest.iter().rev().fold(0, |k, &b| k << 8 | u32::from(b))).wrapping_mul(M) };
    let h = (h ^ h >> 13).wrapping_mul(M);
    h ^ h >> 15
}

impl Split {
    pub fn find(&self, hash: u32) -> &str {
        pick(&self.parts, hash)
    }
}

pub fn evaluate(split: &Split, env: &impl crate::script::Values) -> crate::script::Value {
    let source = crate::script::render(&split.source, env);
    source.known().map_or(crate::script::Value::Unknown, |key| crate::script::Value::Known(crate::vars::bytes(split.find(murmur2(&crate::vars::raw(key))))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_as_murmur2() {
        assert_eq!([murmur2(b""), murmur2(b"a"), murmur2(b"ab"), murmur2(b"abc"), murmur2(b"abcd"), murmur2(b"abcde")],
            [0, 0x9268_5f5e, 0x1aa1_4063, 0x1357_7c9b, 0x2687_3021, 0x5f09_a8de]);
    }

    #[test]
    fn percents() {
        assert_eq!(["51.2%", "10%", "0.01%", "100%", "1.%", ".5%"].map(percent), [Some(5120), Some(1000), Some(1), Some(10000), Some(100), Some(50)]);
        assert_eq!(["0%", "%", "5", "1.2.3%", "x%", "99999999999999999999%", "1.234%", "0.015%", "1.000%", "1.23.%"].map(percent), [None; 10]);
    }

    #[test]
    fn a_share_without_a_value_keeps_the_word_read_before_it() {
        let part = |name: &str, args: &[&str]| Directive { name: name.into(), args: args.iter().map(ToString::to_string).collect(), block: None, at: "t:2".into(), end: String::new() };
        let block = [part("1%", &[]), part("2%", &["a", "b"]), part("3%", &[]), part("*", &[])];
        let values: Vec<String> = parts("$remote_addr", &block, "t:3").unwrap().into_iter().map(|p| p.1).collect();
        assert_eq!(values, ["$remote_addr", "a", "a", "a"]);
        assert_eq!(parts("$remote_addr", &[part("1.234%", &["a"])], "t:3").unwrap_err(), "invalid percent value \"1.234%\" in t:2");
        assert_eq!(parts("$remote_addr", &[part("0%", &[])], "t:3").unwrap_err(), "invalid percent value \"0%\" in t:2");
    }

    #[test]
    fn full_total_catches_all_since_1_31() {
        let part = |name: &str, value: &str| Directive { name: name.into(), args: vec![value.into()], block: None, at: String::new(), end: String::new() };
        let block = [part("50%", "a"), part("50%", "b")];
        let at = |minor| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || parts("$args", &block, "end").unwrap());
        let (old, new) = (at("1.30"), at("1.31"));
        assert_eq!(pick(&old, u32::MAX), "");
        assert_eq!(pick(&new, u32::MAX), "b");
        assert_eq!(new[1].0, 0);
    }
}
