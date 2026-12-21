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
        let _ = slot.set(parse(&d.args[0], d.block.as_deref().unwrap_or_default(), &|s: &str| Template::parse_in(names, s))?);
    }
    Ok(())
}

pub fn parse<T>(source: &str, block: &[Directive], template: &dyn Fn(&str) -> Result<T, String>) -> Result<Map<T>, String> {
    let source = template(source)?;
    let hostnames = block.iter().any(|d| d.name == "hostnames" && d.args.is_empty());
    let mut map = Map { source, volatile: false, hostnames, default: None, exact: Vec::new(), heads: Vec::new(), tails: Vec::new(), regexes: Vec::new() };
    let mut seen: [HashSet<String>; 3] = Default::default();
    for d in block {
        let at = &d.at;
        if d.args.is_empty() && matches!(d.name.as_str(), "hostnames" | "volatile") { map.volatile |= d.name == "volatile"; continue }
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid number of the map parameters in {at}")) }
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
        let low = key.to_ascii_lowercase();
        let name = if self.hostnames { low.strip_suffix('.').unwrap_or(&low) } else { &low };
        let exact = self.exact.iter().find(|e| e.0 == name).map(|e| &e.1);
        let head = || self.heads.iter().filter(|h| name.strip_suffix(h.0.as_str()).is_some_and(|rest| rest.ends_with('.') || h.1 && rest.is_empty())).max_by_key(|h| h.0.len()).map(|h| &h.2);
        let tail = || self.tails.iter().filter(|t| name.len() > t.0.len() && name.starts_with(t.0.as_str())).max_by_key(|t| t.0.len()).map(|t| &t.1);
        let regex = || {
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
    Failed(Failed),
    Found(Option<&'m Template>, Vec<(String, String)>),
}

pub fn pick<'m>(map: &'m Map, env: &impl Values, steps: &Steps) -> Picked<'m> {
    let source = render(&map.source, env);
    let Some(key) = source.known() else { return Picked::Unknown };
    let mut failure = None;
    let found = map.lookup(key, steps, &mut |f| failure = Some(f));
    match (failure, found) {
        (Some(f), _) => Picked::Failed(f),
        (None, Some((t, captures))) => Picked::Found(Some(t), captures),
        (None, None) => Picked::Found(None, Vec::new()),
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
    let key = std::ptr::from_ref(map) as usize;
    if EVALUATING.with_borrow(|e| e.contains(&key)) { return Value::Known(Vec::new()) }
    EVALUATING.with_borrow_mut(|e| e.push(key));
    let value = match pick(map, env, steps) {
        Picked::Unknown | Picked::Failed(_) => Value::Unknown,
        Picked::Found(None, _) => Value::Known(Vec::new()),
        Picked::Found(Some(t), captures) => {
            let rendered = render(t, &Captured { env, captures: &captures });
            if rendered.unknown.is_empty() { Value::Known(bytes(&rendered.text)) } else { Value::Unknown }
        }
    };
    EVALUATING.with_borrow_mut(|e| e.retain(|&k| k != key));
    value
}
