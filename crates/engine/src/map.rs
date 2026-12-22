use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use crate::backtrack::Steps;
use crate::config::Directive;
use crate::pattern::{Failed, Regex};
use crate::script::{Value, Values, render};
use crate::vars::{Names, Template, Var, bytes};

pub struct Map<T = Template> {
    pub source: T,
    pub volatile: bool,
    hostnames: bool,
    default: Option<T>,
    exact: Vec<(String, T)>,
    heads: Vec<(String, bool, T)>,
    tails: Vec<(String, T)>,
    regexes: Vec<(Regex, T)>,
}

#[derive(Clone)]
pub struct Slot(pub Arc<OnceLock<Map>>);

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

pub fn find_in(declared: &Declared, name: &str) -> Option<Slot> {
    declared.iter().rfind(|m| m.0 == name).map(|m| Slot(m.1.clone()))
}

pub fn declare(names: &mut Names, block: &[Directive]) -> Result<(), String> {
    let maps: Vec<&Directive> = block.iter().filter(|d| d.name == "map").collect();
    let mut slots = Vec::new();
    for d in &maps {
        let name = d.args[1].strip_prefix('$').filter(|n| !n.is_empty()).ok_or_else(|| format!("invalid variable name \"{}\" in {}", d.args[1], d.at))?;
        let slot = Arc::new(OnceLock::new());
        names.maps.push((name.to_ascii_lowercase(), slot.clone()));
        slots.push(slot);
    }
    let names = &*names;
    for (d, slot) in maps.into_iter().zip(slots) {
        crate::vars::definable(&d.args[1][1..], "http").map_err(|e| crate::units::at(d, e))?;
        let mut map = parse(&d.args[0], d.block.as_deref().unwrap_or_default(), &|s: &str| Template::parse_in(names, s))?;
        map.volatile |= crate::vars::uncached(&d.args[1][1..]);
        let _ = slot.set(map);
    }
    Ok(())
}

fn hostname_or_wildcard(key: &str) -> bool {
    let stars = key.matches('*').count();
    let wildcard = key.len() > 1 && key.starts_with('.') || key.len() > 2 && (key.starts_with("*.") || key.ends_with(".*"));
    !key.contains("..") && (stars == 0 || stars == 1 && wildcard)
}

pub fn parse<T>(source: &str, block: &[Directive], template: &dyn Fn(&str) -> Result<T, String>) -> Result<Map<T>, String> {
    let source = template(source)?;
    let hostnames = block.iter().any(|d| d.name == "hostnames" && d.args.is_empty());
    let mut map = Map { source, volatile: false, hostnames, default: None, exact: Vec::new(), heads: Vec::new(), tails: Vec::new(), regexes: Vec::new() };
    let mut seen: [HashSet<String>; 3] = Default::default();
    let mut checked = false;
    for d in block {
        let at = &d.at;
        if d.block.is_some() { return Err(format!("unexpected \"{{\" in {at}")) }
        checked |= d.args.is_empty() && d.name == "hostnames";
        if d.args.is_empty() && matches!(d.name.as_str(), "hostnames" | "volatile") { map.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 { return Err(format!("invalid number of the map parameters in {at}")) }
        let value = template(&d.args[0]).map_err(|e| format!("{e} in {at}"))?;
        let key = d.name.strip_prefix('\\').unwrap_or(&d.name);
        if d.name == "default" {
            if map.default.is_some() { return Err(format!("duplicate default map parameter in {at}")) }
            map.default = Some(value);
            continue
        }
        if let Some(re) = key.strip_prefix('~') {
            let (caseless, re) = re.strip_prefix('*').map_or((false, re), |re| (true, re));
            let regex = Regex::new(re, caseless).map_err(|e| format!("{e} in {at}"))?;
            map.regexes.push((regex, value));
            continue
        }
        if checked && !hostname_or_wildcard(key) { return Err(format!("invalid hostname or wildcard \"{key}\" in {at}")) }
        let key = key.to_ascii_lowercase();
        let star = hostnames.then(|| key.strip_prefix("*.").map(|k| (k, false)).or_else(|| key.strip_prefix('.').map(|k| (k, true)))).flatten();
        let tail = hostnames.then(|| key.strip_suffix('*').filter(|k| k.ends_with('.'))).flatten();
        let taken = seen[0].contains(&key) || star.is_some_and(|s| seen[1].contains(s.0)) || tail.is_some_and(|t| seen[2].contains(t));
        if taken { return Err(format!("conflicting parameter \"{key}\" in {at}")) }
        match (star, tail) {
            (Some((head, bare)), _) => { seen[1].insert(head.to_string()); map.heads.push((head.to_string(), bare, value)) }
            (None, Some(tail)) => { seen[2].insert(tail.to_string()); map.tails.push((tail.to_string(), value)) }
            (None, None) => { seen[0].insert(key.clone()); map.exact.push((key, value)) }
        }
    }
    Ok(map)
}

impl<T> Map<T> {
    pub fn lookup(&self, key: &str, steps: &Steps, failed: &mut dyn FnMut(Failed)) -> Option<(&T, Vec<(String, String)>)> {
        let key = if self.hostnames { key.strip_suffix('.').unwrap_or(key) } else { key };
        let low = key.to_ascii_lowercase();
        let name = low.as_str();
        let exact = self.exact.iter().find(|e| e.0 == name).map(|e| &e.1);
        let head = || self.heads.iter().filter(|h| name.strip_suffix(h.0.as_str()).is_some_and(|rest| rest.ends_with('.') || h.1 && rest.is_empty())).max_by_key(|h| h.0.len()).map(|h| &h.2);
        let tail = || self.tails.iter().filter(|t| name.len() > t.0.len() && name.starts_with(t.0.as_str())).max_by_key(|t| t.0.len()).map(|t| &t.1);
        let regex = || {
            if name.is_empty() { return None }
            for (re, value) in &self.regexes {
                let caps = match re.captures(key, steps) { Ok(Some(caps)) => caps, Ok(None) => continue, Err(f) => { failed(f); return None } };
                let text = |i: usize| caps.get(i).into_owned();
                let named = re.names().enumerate().filter_map(|(i, n)| Some((n?.to_string(), text(i))));
                return Some((value, (0..caps.count()).map(|i| (i.to_string(), text(i))).chain(named).collect()));
            }
            None
        };
        exact.or_else(head).or_else(tail).map(|v| (v, Vec::new())).or_else(regex).or_else(|| self.default.as_ref().map(|v| (v, Vec::new())))
    }
}

pub enum Picked<'m> {
    Unknown,
    Found(Option<&'m Template>, Vec<(String, String)>),
}

pub fn pick<'m>(map: &'m Map, env: &impl Values, steps: &Steps, failed: &mut dyn FnMut(Failed)) -> Picked<'m> {
    let source = render(&map.source, env);
    let Some(key) = source.known() else { return Picked::Unknown };
    match map.lookup(key, steps, failed) {
        Some((t, captures)) => Picked::Found(Some(t), captures),
        None => Picked::Found(None, Vec::new()),
    }
}

thread_local! {
    static EVALUATING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

struct Captured<'a, E> {
    env: &'a E,
    captures: &'a [(String, String)],
}

impl<E: Values> Values for Captured<'_, E> {
    fn value(&self, var: &Var) -> Value {
        let own = |name: &str| self.captures.iter().rfind(|c| c.0 == name).map(|c| Value::Known(bytes(&c.1)));
        match var {
            Var::Capture(name) if !self.captures.is_empty() => own(name).unwrap_or(Value::NotFound),
            Var::User(name) | Var::Set(name, _) => own(name).unwrap_or_else(|| self.env.value(var)),
            _ => self.env.value(var),
        }
    }
}

pub fn evaluate(map: &Map, env: &impl Values, steps: &Steps) -> Value {
    evaluated(map, env, steps).0
}

pub fn evaluated(map: &Map, env: &impl Values, steps: &Steps) -> (Value, Vec<(String, String)>) {
    let key = std::ptr::from_ref(map) as usize;
    if EVALUATING.with_borrow(|e| e.contains(&key)) { return (Value::Known(Vec::new()), Vec::new()) }
    EVALUATING.with_borrow_mut(|e| e.push(key));
    let value = match pick(map, env, steps, &mut |_| {}) {
        Picked::Unknown => (Value::Unknown, Vec::new()),
        Picked::Found(None, _) => (Value::Known(Vec::new()), Vec::new()),
        Picked::Found(Some(t), captures) => {
            let rendered = render(t, &Captured { env, captures: &captures });
            (if rendered.unknown.is_empty() { Value::Known(bytes(&rendered.text)) } else { Value::Unknown }, captures)
        }
    };
    EVALUATING.with_borrow_mut(|e| e.retain(|&k| k != key));
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(text: &str) -> Vec<Directive> {
        crate::config::parse(text, std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap()
    }

    fn refused(text: &str) -> Option<String> {
        parse("a", &entries(text), &|s: &str| Ok(s.to_string())).err()
    }

    #[test]
    fn a_hostname_with_a_misplaced_wildcard_is_refused_after_hostnames() {
        for key in ["a.*.b", "*", "*.", "*.a.*", "a..b", "A*b"] {
            assert_eq!(refused(&format!("hostnames;\n{key} 1;")), Some(format!("invalid hostname or wildcard \"{key}\" in t:2")));
            assert_eq!(refused(&format!("{key} 1;\nhostnames;")), None, "{key}");
        }
        assert_eq!(refused("hostnames; *.a 1; .b 2; c.* 3; d 4; \\*.e 5; ~a.*b 6; default 7;"), None);
    }

    #[test]
    fn an_empty_source_value_skips_the_regexes() {
        let found = |text: &str, key: &str| {
            let map = parse("a", &entries(text), &|s: &str| Ok(s.to_string())).unwrap();
            map.lookup(key, &Steps::default(), &mut |_| {}).map(|(value, captures)| (value.clone(), captures.len()))
        };
        let some = |value: &str, captures| Some((value.to_string(), captures));
        assert_eq!(found("~^$ re;", ""), None);
        assert_eq!(found("~^$ re; default d;", ""), some("d", 0));
        assert_eq!(found("~^$ re; \"\" e;", ""), some("e", 0));
        assert_eq!(found("~^$ re; \"\" e; default d;", ""), some("e", 0));
        assert_eq!(found("~^(.*)$ re; default d;", "a"), some("re", 2));
        assert_eq!(found("~^ re; default d;", "."), some("re", 1));
        assert_eq!(found("hostnames; ~^ re; default d;", "."), some("d", 0));
        assert_eq!(found("hostnames; ~^ re; default d;", "a."), some("re", 1));
    }

    #[test]
    fn the_regexes_after_hostnames_match_without_the_final_dot() {
        let first = |text: &str, key: &str| {
            let map = parse("a", &entries(text), &|s: &str| Ok(s.to_string())).unwrap();
            map.lookup(key, &Steps::default(), &mut |_| {}).map(|(value, captures)| (value.clone(), captures.first().map(|c| c.1.clone())))
        };
        let some = |value: &str, capture: Option<&str>| Some((value.to_string(), capture.map(str::to_string)));
        for (key, hostnames, plain) in [("a", "a", "a"), ("a.", "a", "a."), ("Bc.D.", "Bc.D", "Bc.D."), ("a..", "a.", "a..")] {
            assert_eq!(first("hostnames; ~^.*$ re;", key), some("re", Some(hostnames)), "{key}");
            assert_eq!(first("~^.*$ re;", key), some("re", Some(plain)), "{key}");
        }
        assert_eq!(first("hostnames; ~\\.$ dot; default d;", "a."), some("d", None));
        assert_eq!(first("hostnames; ~\\.$ dot; default d;", "a.."), some("dot", Some(".")));
        assert_eq!(first("hostnames; a e; ~^.*$ re;", "A."), some("e", None));
    }

    #[test]
    fn a_block_in_a_map_is_unexpected() {
        for entry in ["a", "a b", "hostnames", "default"] {
            assert_eq!(refused(&format!("x 1;\n{entry} {{ }}")), Some("unexpected \"{\" in t:2".into()), "{entry}");
        }
        assert_eq!(refused("a;"), Some("invalid number of the map parameters in t:1".into()));
    }

    #[test]
    fn a_map_of_a_builtin_variable_is_refused() {
        let declared = |name: &str| declare(&mut Names::default(), &entries(&format!("map $uri $x {{ a b; }}\nmap $uri ${name} {{ a b c; }}")));
        for name in ["remote_addr", "Remote_Addr", "query_string", "upstream_addr"] {
            assert_eq!(declared(name), Err(format!("the duplicate \"{name}\" variable in t:2")));
        }
        for name in ["x", "arg_", "arg_a", "msie", "uid_reset", "args", "limit_rate", "ssl_protocol", "geoip_city"] {
            assert_eq!(declared(name), Err("invalid number of the map parameters in t:2".into()), "{name}");
        }
    }
}
