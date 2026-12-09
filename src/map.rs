use std::cell::RefCell;
use std::sync::{Arc, Mutex, OnceLock};

use crate::config::Directive;
use crate::vars::{Request, Sent, Template};

pub struct Map<T = Template> {
    pub source: T,
    pub volatile: bool,
    hostnames: bool,
    default: Option<T>,
    exact: Vec<(String, T)>,
    heads: Vec<(String, bool, T)>,
    tails: Vec<(String, T)>,
    regexes: Vec<(regex::Regex, T)>,
}

#[derive(Clone)]
pub struct Slot(Arc<OnceLock<Map>>);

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

pub type Declared = Vec<(String, Arc<OnceLock<Map>>)>;

static MAPS: Mutex<Declared> = Mutex::new(Vec::new());

thread_local! {
    static EVALUATING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static READ: RefCell<Declared> = const { RefCell::new(Vec::new()) };
}

pub fn find(name: &str) -> Option<Slot> {
    let read = READ.with_borrow(|read| read.iter().rfind(|m| m.0 == name).map(|m| m.1.clone()));
    read.or_else(|| MAPS.lock().unwrap().iter().rfind(|m| m.0 == name).map(|m| m.1.clone())).map(Slot)
}

pub fn find_in(declared: &Declared, name: &str) -> Option<Slot> {
    declared.iter().rfind(|m| m.0 == name).map(|m| Slot(m.1.clone())).or_else(|| find(name))
}

pub fn install(declared: Declared) {
    READ.with_borrow_mut(Vec::clear);
    MAPS.lock().unwrap().extend(declared);
}

pub fn declare(names: &mut crate::vars::Names, block: &[Directive]) -> Result<(), String> {
    let maps: Vec<&Directive> = block.iter().filter(|d| d.name == "map").collect();
    let mut slots = Vec::new();
    for d in &maps {
        let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
        let slot = Arc::new(OnceLock::new());
        names.maps.push((name.to_string(), slot.clone()));
        READ.with_borrow_mut(|read| read.push((name.to_string(), slot.clone())));
        slots.push(slot);
    }
    let names = &*names;
    for (d, slot) in maps.into_iter().zip(slots) {
        let _ = slot.set(parse(&d.args[0], d.block.as_deref().unwrap_or_default(), &|s: &str| Template::parse_in(names, s))?);
    }
    Ok(())
}

pub fn parse<T>(source: &str, block: &[Directive], template: &dyn Fn(&str) -> Result<T, String>) -> Result<Map<T>, String> {
    let source = template(source)?;
    let hostnames = block.iter().any(|d| d.name == "hostnames" && d.args.is_empty());
    let mut map = Map { source, volatile: false, hostnames, default: None, exact: Vec::new(), heads: Vec::new(), tails: Vec::new(), regexes: Vec::new() };
    for d in block {
        let at = &d.at;
        if d.args.is_empty() && matches!(d.name.as_str(), "hostnames" | "volatile") { map.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid number of the map parameters in {at}")) }
        let value = template(&d.args[0]).map_err(|e| format!("{e} in {at}"))?;
        let key = d.name.strip_prefix('\\').unwrap_or(&d.name);
        if d.name == "default" { map.default.get_or_insert(value); continue }
        if let Some(re) = key.strip_prefix('~') {
            let (caseless, re) = re.strip_prefix('*').map_or((false, re), |re| (true, re));
            let regex = regex::Regex::new(&format!("{}{}", if caseless { "(?i)" } else { "" }, crate::conf::pcre(re))).map_err(|e| format!("invalid regular expression \"{re}\": {e} in {at}"))?;
            map.regexes.push((regex, value));
            continue
        }
        let key = key.to_ascii_lowercase();
        let star = hostnames.then(|| key.strip_prefix("*.").map(|k| (k, false)).or_else(|| key.strip_prefix('.').map(|k| (k, true)))).flatten();
        let tail = hostnames.then(|| key.strip_suffix('*').filter(|k| k.ends_with('.'))).flatten();
        let taken = map.exact.iter().any(|e| e.0 == key) || map.heads.iter().any(|h| star.is_some_and(|s| s.0 == h.0)) || map.tails.iter().any(|t| tail == Some(t.0.as_str()));
        if taken { return Err(format!("conflicting parameter \"{key}\" in {at}")) }
        match (star, tail) {
            (Some((head, bare)), _) => map.heads.push((head.to_string(), bare, value)),
            (None, Some(tail)) => map.tails.push((tail.to_string(), value)),
            (None, None) => map.exact.push((key, value)),
        }
    }
    Ok(map)
}

impl Slot {
    pub fn value(&self, r: &Request, s: &Sent) -> Option<String> {
        self.0.get().map(|m| m.cached(r, s))
    }
}

impl Map {
    fn cached(&self, r: &Request, s: &Sent) -> String {
        let key = std::ptr::from_ref(self) as usize;
        if let Some(v) = r.shared.geo.lock().unwrap().iter().find(|v| v.0 == key && !self.volatile) { return v.1.clone() }
        if EVALUATING.with_borrow(|e| e.contains(&key)) { return String::new() }
        EVALUATING.with_borrow_mut(|e| e.push(key));
        let value = self.lookup(&self.source.render(r, s)).map(|(t, captures)| {
            if !captures.is_empty() { r.clear_captures() }
            captures.into_iter().for_each(|(name, value)| r.set_var(&name, value));
            t.render(r, s)
        }).unwrap_or_default();
        EVALUATING.with_borrow_mut(|e| e.retain(|&k| k != key));
        if !self.volatile { r.shared.geo.lock().unwrap().push((key, value.clone())) }
        value
    }
}

impl<T> Map<T> {
    pub fn lookup(&self, key: &str) -> Option<(&T, Vec<(String, String)>)> {
        let low = key.to_ascii_lowercase();
        let name = if self.hostnames { low.strip_suffix('.').unwrap_or(&low) } else { &low };
        let exact = self.exact.iter().find(|e| e.0 == name).map(|e| &e.1);
        let head = || self.heads.iter().filter(|h| name.strip_suffix(h.0.as_str()).is_some_and(|rest| rest.ends_with('.') || h.1 && rest.is_empty())).max_by_key(|h| h.0.len()).map(|h| &h.2);
        let tail = || self.tails.iter().filter(|t| name.len() > t.0.len() && name.starts_with(t.0.as_str())).max_by_key(|t| t.0.len()).map(|t| &t.1);
        let regex = || self.regexes.iter().find_map(|e| {
            let caps = e.0.captures(key)?;
            let text = |i: usize| caps.get(i).map_or("", |m| m.as_str()).to_string();
            let named = e.0.capture_names().enumerate().filter_map(|(i, n)| Some((n?.to_ascii_lowercase(), text(i))));
            Some((&e.1, (0..caps.len()).map(|i| (i.to_string(), text(i))).chain(named).collect()))
        });
        exact.or_else(head).or_else(tail).map(|v| (v, Vec::new())).or_else(regex).or_else(|| self.default.as_ref().map(|v| (v, Vec::new())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps(text: &str) -> Result<(), String> {
        declare(&mut crate::vars::Names::default(), &crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap())
    }

    fn get(name: &str, args: &str) -> String {
        let mut r = crate::vars::tests::request();
        r.target = format!("/?{args}");
        find(name).unwrap().value(&r, &Sent::default()).unwrap()
    }

    #[test]
    fn values() {
        maps("map $args $map_a { default 0; foo bar; ~^RE$ re; ~*^ci$ ci; \\default d; v $map_b:$args; c $map_c; }
              map $args $map_b { hostnames; example.com e; example.* tail; *.example.com head; .dot.example.com dot; *.a.example.com longer; }
              map $map_c $map_c { }").unwrap();
        let got = ["x", "FOO", "RE", "re", "CI", "default", "v", "c"].map(|a| get("map_a", a));
        assert_eq!(got, ["0", "bar", "re", "0", "ci", "d", ":v", ""]);
        let got = ["example.com.", "EXAMPLE.org", "x.example.com", "dot.example.com", "x.dot.example.com", "y.a.example.com", "a.example.com", "example."].map(|a| get("map_b", a));
        assert_eq!(got, ["e", "tail", "head", "dot", "dot", "longer", "head", ""]);
    }

    #[test]
    fn a_regex_gives_its_captures_by_number_and_name() {
        let block = crate::config::parse("x exact; ~^(a)(?P<Rest>.*)$ re; default d;", std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let map = parse("$k", &block, &|v: &str| Ok(v.to_string())).unwrap();
        let pairs = |v: &[(&str, &str)]| v.iter().map(|(n, c)| (n.to_string(), c.to_string())).collect::<Vec<_>>();
        assert_eq!(map.lookup("abc"), Some((&"re".to_string(), pairs(&[("0", "abc"), ("1", "a"), ("2", "bc"), ("rest", "bc")]))));
        assert_eq!(map.lookup("x"), Some((&"exact".to_string(), Vec::new())));
        assert_eq!(map.lookup("z"), Some((&"d".to_string(), Vec::new())));
    }

    #[test]
    fn a_matched_regex_sets_its_captures_for_the_value() {
        crate::vars::add_user("map_tail");
        maps(r"map $args $map_captured { ~^(?P<map_tail>\w)(.*)$ $map_tail-$2; }").unwrap();
        let mut r = crate::vars::tests::request();
        r.target = "/?xyz".into();
        assert_eq!(find("map_captured").unwrap().value(&r, &Sent::default()), Some("x-yz".into()));
    }

    #[test]
    fn cached_unless_volatile() {
        maps("map $args $map_cached { 1 one; } map $args $map_volatile { volatile; 1 one; }").unwrap();
        let mut r = crate::vars::tests::request();
        r.target = "/?1".into();
        let (cached, volatile) = (find("map_cached").unwrap(), find("map_volatile").unwrap());
        assert_eq!((cached.value(&r, &Sent::default()), volatile.value(&r, &Sent::default())), (Some("one".into()), Some("one".into())));
        r.target = "/?2".into();
        assert_eq!((cached.value(&r, &Sent::default()), volatile.value(&r, &Sent::default())), (Some("one".into()), Some(String::new())));
    }

    #[test]
    fn refused() {
        assert_eq!(maps("map $args map_x { }").unwrap_err(), "invalid variable name \"map_x\" in t:1");
        assert_eq!(maps("map $args $map_x { a b c; }").unwrap_err(), "invalid number of the map parameters in t:1");
        assert_eq!(maps("map $args $map_x { a b; A c; }").unwrap_err(), "conflicting parameter \"a\" in t:1");
        assert_eq!(maps("map $args $map_x { hostnames; *.a b; *.a c; }").unwrap_err(), "conflicting parameter \"*.a\" in t:1");
        assert!(maps("map $args $map_x { ~( b; }").is_err());
        assert!(maps("map $args $map_x { a $map_unknown_var; }").is_err());
    }
}
