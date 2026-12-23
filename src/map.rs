use std::cell::RefCell;

pub use twinx_engine::map::*;
use crate::vars::{Evaluate, Now, Render, Request, Sent, Var, bytes};
use twinx_engine::script::{Value, Values};

struct Sending<'a>(&'a Request, &'a Sent, Now);

impl Values for Sending<'_> {
    fn value(&self, var: &Var) -> Value {
        var.value(self.0, self.1, &self.2).map_or(Value::NotFound, Value::Known)
    }
}

thread_local! {
    static EVALUATING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

pub fn value(slot: &Slot, r: &Request, s: &Sent) -> Option<Vec<u8>> {
    slot.0.get().map(|m| cached(m, r, s))
}

fn cached(map: &Map, r: &Request, s: &Sent) -> Vec<u8> {
    let key = std::ptr::from_ref(map) as usize;
    if let Some(v) = r.shared.geo.borrow().iter().find(|v| v.0 == key && !map.volatile) { return bytes(&v.1) }
    if EVALUATING.with_borrow(|e| e.contains(&key)) { return Vec::new() }
    EVALUATING.with_borrow_mut(|e| e.push(key));
    let own = Default::default();
    let value = match pick(map, &Sending(r, s, Now::default()), if map.volatile { &own } else { &r.shared.steps }, &mut |failed| crate::vars::regex_failed(r, &failed)) {
        Picked::Found(Some(t), captures) => {
            if !captures.is_empty() { r.clear_captures() }
            captures.into_iter().for_each(|(name, value)| r.set_var(&name, value));
            t.render(r, s)
        }
        Picked::Found(None, _) | Picked::Unknown => String::new(),
    };
    EVALUATING.with_borrow_mut(|e| e.retain(|&k| k != key));
    let out = bytes(&value);
    if !map.volatile { r.shared.geo.borrow_mut().push((key, value)) }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps(text: &str) -> Result<(), String> {
        maps_with(&[], text).map(drop)
    }

    fn maps_with(user: &[&str], text: &str) -> Result<Declared, String> {
        let mut names = crate::vars::Names { user: user.iter().map(|u| u.to_string()).collect(), ..Default::default() };
        declare(&mut names, &crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap())?;
        Ok(names.maps)
    }

    fn get(maps: &Declared, name: &str, args: &str) -> String {
        let mut r = crate::vars::tests::request();
        r.target = format!("/?{args}");
        String::from_utf8(value(&find_in(maps, name).unwrap(), &r, &Sent::default()).unwrap()).unwrap()
    }

    #[test]
    fn values() {
        let maps = maps_with(&[], "map $args $map_a { default 0; foo bar; ~^RE$ re; ~*^ci$ ci; \\default d; v $map_b:$args; c $map_c; }
              map $args $map_b { hostnames; example.com e; example.* tail; *.example.com head; .dot.example.com dot; *.a.example.com longer; }
              map $map_c $map_c { }").unwrap();
        let got = ["x", "FOO", "RE", "re", "CI", "default", "v", "c"].map(|a| get(&maps, "map_a", a));
        assert_eq!(got, ["0", "bar", "re", "0", "ci", "d", ":v", ""]);
        let got = ["example.com.", "EXAMPLE.org", "x.example.com", "dot.example.com", "x.dot.example.com", "y.a.example.com", "a.example.com", "example."].map(|a| get(&maps, "map_b", a));
        assert_eq!(got, ["e", "tail", "head", "dot", "dot", "longer", "head", ""]);
    }

    #[test]
    fn a_regex_gives_its_captures_by_number_and_name() {
        let block = crate::config::parse("x exact; ~^(a)(?P<Rest>.*)$ re; default d;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let map = parse("$k", &block, &|v: &str| Ok(v.to_string())).unwrap();
        let pairs = |v: &[(&str, &str)]| v.iter().map(|(n, c)| (n.to_string(), c.to_string())).collect::<Vec<_>>();
        assert_eq!(map.lookup("abc", &Default::default(), &mut |_| {}), Some((&"re".to_string(), pairs(&[("0", "abc"), ("1", "a"), ("2", "bc"), ("rest", "bc")]))));
        assert_eq!(map.lookup("x", &Default::default(), &mut |_| {}), Some((&"exact".to_string(), Vec::new())));
        assert_eq!(map.lookup("z", &Default::default(), &mut |_| {}), Some((&"d".to_string(), Vec::new())));
    }

    #[test]
    fn a_matched_regex_sets_its_captures_for_the_value() {
        let maps = maps_with(&["map_tail"], r"map $args $map_captured { ~^(?P<map_tail>\w)(.*)$ $map_tail-$2; }").unwrap();
        let mut r = crate::vars::tests::request();
        r.target = "/?xyz".into();
        assert_eq!(value(&find_in(&maps, "map_captured").unwrap(), &r, &Sent::default()), Some("x-yz".into()));
    }

    #[test]
    fn cached_unless_volatile() {
        let maps = maps_with(&[], "map $args $map_cached { 1 one; } map $args $map_volatile { volatile; 1 one; }").unwrap();
        let mut r = crate::vars::tests::request();
        r.target = "/?1".into();
        let (cached, volatile) = (find_in(&maps, "map_cached").unwrap(), find_in(&maps, "map_volatile").unwrap());
        assert_eq!((value(&cached, &r, &Sent::default()), value(&volatile, &r, &Sent::default())), (Some("one".into()), Some("one".into())));
        r.target = "/?2".into();
        assert_eq!((value(&cached, &r, &Sent::default()), value(&volatile, &r, &Sent::default())), (Some("one".into()), Some(Vec::new())));
    }

    #[test]
    fn refused() {
        assert_eq!(maps("map $args map_x { }").unwrap_err(), "invalid variable name \"map_x\" in t:1");
        assert_eq!(maps("map $args $map_x { a b c; }").unwrap_err(), "invalid number of the map parameters in t:1");
        assert_eq!(maps("map $args $map_x { a b; A c; }").unwrap_err(), "conflicting parameter \"a\" in t:1");
        assert_eq!(maps("map $args $map_x { hostnames; *.a b; *.a c; }").unwrap_err(), "conflicting parameter \"*.a\" in t:1");
        assert_eq!(maps("map $args $map_x { default a;\ndefault b; }").unwrap_err(), "duplicate default map parameter in t:2");
        assert!(maps("map $args $map_x { ~( b; }").is_err());
        assert!(maps("map $args $map_x { a $map_unknown_var; }").is_err());
    }
}
