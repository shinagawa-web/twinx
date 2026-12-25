pub use twinx_engine::split::*;
use crate::vars::{Render, Request, Sent};

pub fn value(slot: &Slot, r: &Request, s: &Sent) -> Option<String> {
    slot.0.get().map(|split| cached(split, r, s))
}

fn cached(split: &Split, r: &Request, s: &Sent) -> String {
    let key = std::ptr::from_ref(split) as usize;
    if let Some(v) = r.shared.geo.borrow().iter().find(|v| v.0 == key) { return v.1.clone() }
    r.shared.geo.borrow_mut().push((key, String::new()));
    let value = split.find(murmur2(&crate::vars::into_bytes(split.source.render(r, s)))).to_string();
    let mut kept = r.shared.geo.borrow_mut();
    if split.volatile { kept.retain(|v| v.0 != key) } else if let Some(v) = kept.iter_mut().find(|v| v.0 == key) { v.1.clone_from(&value) }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splits(text: &str) -> Result<(), String> {
        declared(text).map(drop)
    }

    fn declared(text: &str) -> Result<Names, String> {
        let block = crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let mut names = crate::vars::Names::default();
        let declared = declare(&mut names, &block)?;
        define(&names, declared)?;
        Ok(names.splits)
    }

    #[test]
    fn splits_by_hash() {
        let names = declared("split_clients $args $split_a { 50% one; 25% two; * three; } split_clients $args $split_b { 10% one; }").unwrap();
        let get = |name: &str, args: &str| {
            let mut r = crate::vars::tests::request();
            r.target = format!("/?{args}");
            value(&find_in(&names, name).unwrap(), &r, &Sent::default()).unwrap()
        };
        let hashes = ["a", "b", "c", "d", "e", "f"].map(|a| murmur2(a.as_bytes()));
        let expected = hashes.map(|h| if h < 0x7fff_ffff { "one" } else if h < 0xbfff_fffe { "two" } else { "three" });
        assert_eq!(["a", "b", "c", "d", "e", "f"].map(|a| get("split_a", a)), expected);
        let expected = hashes.map(|h| if h < 0x1999_9999 { "one" } else { "" });
        assert_eq!(["a", "b", "c", "d", "e", "f"].map(|a| get("split_b", a)), expected);
    }

    #[test]
    fn accepted() {
        for shares in ["", "* a;", "* a; * b;", "50% a; * b; * c;", "60% a; 40% b;", "60% a; 40% b; * c;", "50% a b; * c d;", "10%;", "10% a; *;"] {
            assert_eq!(splits(&format!("split_clients $args $split_x {{ {shares} }}")), Ok(()), "{shares}");
        }
    }

    #[test]
    fn refused() {
        assert_eq!(splits("split_clients $args split_x { * a; }").unwrap_err(), "invalid variable name \"split_x\" in t:1");
        assert_eq!(splits("split_clients $args $split_x { 1.234% a; }").unwrap_err(), "invalid percent value \"1.234%\" in t:1");
        assert_eq!(splits("split_clients $args $split_x { 0% a; }").unwrap_err(), "invalid percent value \"0%\" in t:1");
        assert_eq!(splits("split_clients $args $split_x {\n60% a;\n50% b;\n}").unwrap_err(), "percent total is greater than 100% in t:4");
        assert_eq!(splits("split_clients $args $split_x {\n* a;\n50% b;\n}").unwrap_err(), "percent total is greater than 100% in t:4");
        assert_eq!(splits("split_clients $args $split_x {\n20% a;\n* b;\n30% c;\n}").unwrap_err(), "percent total is greater than 100% in t:5");
        assert_eq!(splits("split_clients $args $split_x {\n60% a;\n50% b;\nx% c;\n}").unwrap_err(), "invalid percent value \"x%\" in t:4");
        assert_eq!(splits("split_clients $args $split_x {\n60% a;\n50% b;\n10% c { }\n}").unwrap_err(), "unexpected \"{\" in t:4");
        assert_eq!(splits("split_clients $split_unknown_var $split_x {\n60% a;\n50% b;\n}").unwrap_err(), "percent total is greater than 100% in t:4");
        assert!(splits("split_clients $split_unknown_var $split_x { * a; }").is_err());
    }
}
