use std::sync::{Arc, Mutex, OnceLock};

use crate::config::Directive;
use crate::vars::{Request, Sent, Template};

pub struct Split {
    source: Template,
    parts: Vec<(u32, String)>,
}

#[derive(Clone)]
pub struct Slot(Arc<OnceLock<Split>>);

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

static SPLITS: Mutex<Names> = Mutex::new(Vec::new());

thread_local! {
    static READ: std::cell::RefCell<Names> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn find(name: &str) -> Option<Slot> {
    let read = READ.with_borrow(|read| read.iter().rfind(|s| s.0 == name).map(|s| s.1.clone()));
    read.or_else(|| SPLITS.lock().unwrap().iter().rfind(|s| s.0 == name).map(|s| s.1.clone())).map(Slot)
}

pub fn find_in(names: &Names, name: &str) -> Option<Slot> {
    names.iter().rfind(|s| s.0 == name).map(|s| Slot(s.1.clone())).or_else(|| find(name))
}

pub fn install(names: Names) {
    READ.with_borrow_mut(Vec::clear);
    SPLITS.lock().unwrap().extend(names);
}

pub type Declared<'a> = Vec<(&'a Directive, Arc<OnceLock<Split>>)>;

pub fn declare<'a>(names: &mut crate::vars::Names, block: &'a [Directive]) -> Result<Declared<'a>, String> {
    let mut declared = Vec::new();
    for d in block.iter().filter(|d| d.name == "split_clients") {
        let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
        let slot = Arc::new(OnceLock::new());
        names.splits.push((name.to_string(), slot.clone()));
        READ.with_borrow_mut(|read| read.push((name.to_string(), slot.clone())));
        declared.push((d, slot));
    }
    Ok(declared)
}

pub fn define(names: &crate::vars::Names, declared: Declared) -> Result<(), String> {
    for (d, slot) in declared {
        let _ = slot.set(parse(names, &d.args[0], d.block.as_deref().unwrap_or_default(), &d.at)?);
    }
    Ok(())
}

fn percent(s: &str) -> Option<u32> {
    let digits = s.strip_suffix('%').filter(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit() || c == b'.'))?;
    let (int, frac) = digits.split_once('.').unwrap_or((digits, ""));
    if frac.contains('.') { return None }
    let frac: String = frac.chars().chain("00".chars()).take(2).collect();
    let value = format!("{int}{frac}").parse::<u64>().ok().filter(|v| *v != 0 && *v <= i64::MAX as u64)?;
    Some(value as u32)
}

fn parse(names: &crate::vars::Names, source: &str, block: &[Directive], at: &str) -> Result<Split, String> {
    let source = Template::parse_in(names, source).map_err(|e| format!("{e} in {at}"))?;
    Ok(Split { source, parts: parts(block, at)? })
}

pub fn parts(block: &[Directive], at: &str) -> Result<Vec<(u32, String)>, String> {
    let (mut parts, mut sum, mut last) = (Vec::new(), 0u32, 0u32);
    for d in block {
        let share = if d.name == "*" { Some(0) } else { percent(&d.name) };
        let share = share.filter(|_| d.args.len() == 1 && d.block.is_none()).ok_or_else(|| format!("invalid percent value \"{}\" in {}", d.name, d.at))?;
        sum = sum.wrapping_add(share);
        if sum > 10000 { return Err(format!("\"split_clients\" directive percent total is greater than 100% in {at}")) }
        if share != 0 { last = last.wrapping_add((u64::from(share) * 0xffff_ffff / 10000) as u32) }
        parts.push((if share == 0 { 0 } else { last }, d.args[0].clone()));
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

impl Slot {
    pub fn value(&self, r: &Request, s: &Sent) -> Option<String> {
        self.0.get().map(|split| split.cached(r, s))
    }
}

impl Split {
    fn cached(&self, r: &Request, s: &Sent) -> String {
        let key = std::ptr::from_ref(self) as usize;
        if let Some(v) = r.shared.geo.lock().unwrap().iter().find(|v| v.0 == key) { return v.1.clone() }
        let value = self.find(murmur2(self.source.render(r, s).as_bytes())).to_string();
        r.shared.geo.lock().unwrap().push((key, value.clone()));
        value
    }

    fn find(&self, hash: u32) -> &str {
        pick(&self.parts, hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splits(text: &str) -> Result<(), String> {
        let block = crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let mut names = crate::vars::Names::default();
        let declared = declare(&mut names, &block)?;
        define(&names, declared)
    }

    #[test]
    fn hashes_as_murmur2() {
        assert_eq!([murmur2(b""), murmur2(b"a"), murmur2(b"ab"), murmur2(b"abc"), murmur2(b"abcd"), murmur2(b"abcde")],
            [0, 0x9268_5f5e, 0x1aa1_4063, 0x1357_7c9b, 0x2687_3021, 0x5f09_a8de]);
    }

    #[test]
    fn percents() {
        assert_eq!(["51.2%", "10%", "0.015%", "100%", "1.%", ".5%"].map(percent), [Some(5120), Some(1000), Some(1), Some(10000), Some(100), Some(50)]);
        assert_eq!(["0%", "%", "5", "1.2.3%", "x%", "99999999999999999999%"].map(percent), [None; 6]);
    }

    #[test]
    fn splits_by_hash() {
        splits("split_clients $args $split_a { 50% one; 25% two; * three; } split_clients $args $split_b { 10% one; }").unwrap();
        let get = |name: &str, args: &str| {
            let mut r = crate::vars::tests::request();
            r.target = format!("/?{args}");
            find(name).unwrap().value(&r, &Sent::default()).unwrap()
        };
        let hashes = ["a", "b", "c", "d", "e", "f"].map(|a| murmur2(a.as_bytes()));
        let expected = hashes.map(|h| if h < 0x7fff_ffff { "one" } else if h < 0xbfff_fffe { "two" } else { "three" });
        assert_eq!(["a", "b", "c", "d", "e", "f"].map(|a| get("split_a", a)), expected);
        let expected = hashes.map(|h| if h < 0x1999_9999 { "one" } else { "" });
        assert_eq!(["a", "b", "c", "d", "e", "f"].map(|a| get("split_b", a)), expected);
    }

    #[test]
    fn refused() {
        assert_eq!(splits("split_clients $args split_x { * a; }").unwrap_err(), "invalid variable name \"split_x\" in t:1");
        assert_eq!(splits("split_clients $args $split_x { 10% a b; }").unwrap_err(), "invalid percent value \"10%\" in t:1");
        assert_eq!(splits("split_clients $args $split_x { 0% a; }").unwrap_err(), "invalid percent value \"0%\" in t:1");
        assert_eq!(splits("split_clients $args $split_x { 60% a; 50% b; }").unwrap_err(), "\"split_clients\" directive percent total is greater than 100% in t:1");
        assert!(splits("split_clients $split_unknown_var $split_x { * a; }").is_err());
    }
}
