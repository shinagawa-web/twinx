use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::OnceLock;

use crate::backtrack::Steps;
use crate::conf::ServerOf;
use crate::conf::kind::Kind;
use crate::first_look::FirstLook;
use crate::pattern::{Failed, Regex};
use crate::request::NameFlags;
use crate::route::Captures;
use crate::server_name::ServerName;
use crate::vars::raw;

type At = (usize, usize);

#[derive(Debug, Default)]
struct Wildcards {
    names: HashMap<Box<str>, At>,
    longest: usize,
    inner_ends: Vec<u8>,
}

impl Wildcards {
    fn add(&mut self, name: &str, inner_end: Option<u8>, at: At) {
        self.names.entry(name.into()).or_insert(at);
        self.longest = self.longest.max(name.len());
        self.inner_ends.extend(inner_end.filter(|end| !self.inner_ends.contains(end)));
    }
}

#[derive(Debug, Default)]
pub struct ByName {
    exact: HashMap<Box<str>, At>,
    leading: Wildcards,
    trailing: Wildcards,
    regexes: Vec<At>,
    first_look: FirstLook,
}

impl ByName {
    pub fn new<'a>(servers: impl Iterator<Item = (usize, &'a [ServerName])>) -> ByName {
        let (mut out, mut taken) = (ByName::default(), HashSet::new());
        let mut patterns = Vec::new();
        for (server, names) in servers {
            let mut names = names.iter().enumerate();
            while let Some((i, name)) = names.next() {
                let at = (server, i);
                match name {
                    ServerName::Exact(name) => if taken.insert(name.as_str()) { out.exact.insert(name.as_str().into(), at); },
                    ServerName::Bare(name) => {
                        if taken.insert(name) && !out.leading.names.contains_key(format!(".{name}").as_str()) {
                            out.exact.insert(name.as_str().into(), at);
                        } else {
                            names.next();
                        }
                    }
                    ServerName::Leading(suffix) => out.leading.add(suffix, suffix.bytes().next(), at),
                    ServerName::Trailing(prefix) => out.trailing.add(prefix, prefix.bytes().last(), at),
                    ServerName::Regex(re) => { out.regexes.push(at); patterns.push(re) }
                }
            }
        }
        out.first_look = FirstLook::new(patterns.into_iter().map(Regex::plain_pattern));
        out
    }

    fn without_regexes(&self, host: &str) -> Option<At> {
        if let Some(&at) = self.exact.get(host) { return Some(at) }
        let (bytes, leading, trailing) = (host.as_bytes(), &self.leading, &self.trailing);
        let suffixes = (host.len().saturating_sub(leading.longest)..host.len()).filter(|&i| leading.inner_ends.contains(&bytes[i]));
        if let Some(&at) = suffixes.filter_map(|i| host.get(i..)).find_map(|suffix| leading.names.get(suffix)) { return Some(at) }
        let prefixes = (1..host.len().min(trailing.longest + 1)).rev().filter(|&i| trailing.inner_ends.contains(&bytes[i - 1]));
        prefixes.filter_map(|i| host.get(..i)).find_map(|prefix| trailing.names.get(prefix)).copied()
    }

    pub fn search<'a>(&self, names: impl Fn(usize) -> &'a [ServerName], host: Option<&str>, steps: &Steps) -> Result<Option<(usize, &'a ServerName, Captures)>, Failed> {
        let host = host.unwrap_or_default();
        if let Some((server, i)) = self.without_regexes(host) { return Ok(Some((server, &names(server)[i], Vec::new()))) }
        if host.is_empty() || self.regexes.is_empty() { return Ok(None) }
        for at in self.first_look.left(&raw(host)) {
            let (server, i) = self.regexes[at];
            let name = &names(server)[i];
            let ServerName::Regex(re) = name else { continue };
            let Some(c) = re.captures(host, steps)? else { continue };
            let captures = re.names().enumerate().flat_map(|(i, name)| { let v = c.get(i); [Some(i.to_string()), name.map(String::from)].into_iter().flatten().map(move |n| (n, v.to_string())) }).collect();
            return Ok(Some((server, name, captures)));
        }
        Ok(None)
    }
}

static UNNAMED: [ServerName; 1] = [ServerName::Exact(String::new())];

pub fn names_of<K: Kind>(server: &ServerOf<K>) -> &[ServerName] {
    if server.names.is_empty() { &UNNAMED } else { &server.names }
}

#[derive(Debug)]
pub struct OnAddress {
    pub default: usize,
    pub ssl: bool,
    pub http2: bool,
    pub proxy_protocol: bool,
    pub name_flags: Option<NameFlags>,
    pub merge_slashes: Option<bool>,
    pub by_name: ByName,
}

type Table<A> = OnceLock<HashMap<A, OnAddress>>;

pub struct ByAddress<A> { tcp: Table<A>, quic: Table<A> }

impl<A> Default for ByAddress<A> {
    fn default() -> Self { ByAddress { tcp: OnceLock::new(), quic: OnceLock::new() } }
}

impl<A> std::fmt::Debug for ByAddress<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("ByAddress") }
}

impl<A: Clone + Eq + Hash> ByAddress<A> {
    pub fn find<K: Kind<Addr = A>>(&self, servers: &[ServerOf<K>], address: &A, quic: bool) -> Option<&OnAddress> {
        let all = if quic { self.quic(servers) } else { self.tcp(servers) };
        if all.len() > 4 { return all.get(address) }
        all.iter().find(|(a, _)| *a == address).map(|(_, on)| on)
    }

    pub fn fill<K: Kind<Addr = A>>(&self, servers: &[ServerOf<K>]) {
        self.tcp(servers);
        self.quic(servers);
    }

    fn tcp<K: Kind<Addr = A>>(&self, servers: &[ServerOf<K>]) -> &HashMap<A, OnAddress> {
        self.tcp.get_or_init(|| table(servers, false, ServerOf::tcp_default))
    }

    fn quic<K: Kind<Addr = A>>(&self, servers: &[ServerOf<K>]) -> &HashMap<A, OnAddress> {
        self.quic.get_or_init(|| table(servers, true, |s, address| s.quic_defaults.contains(address)))
    }
}

fn table<K: Kind<Addr = A>, A: Clone + Eq + Hash>(servers: &[ServerOf<K>], quic: bool, is_default: fn(&ServerOf<K>, &A) -> bool) -> HashMap<A, OnAddress> {
    let on = crate::conf::by_address(servers.iter().map(|s| &s.sockets[..])).into_iter().filter(|(socket, _)| socket.1 == quic);
    on.map(|((address, _), on)| {
        let default = on.iter().copied().find(|&i| is_default(&servers[i], address)).unwrap_or(on[0]);
        let by_name = ByName::new(on.iter().map(|&i| (i, names_of(&servers[i]))));
        let any = |marked: fn(&ServerOf<K>) -> &[A]| on.iter().any(|&i| marked(&servers[i]).contains(address));
        let flags = NameFlags::of(&servers[default].level);
        let name_flags = on.iter().all(|&i| NameFlags::of(&servers[i].level) == flags).then_some(flags);
        let merges = servers[default].level.merge_slashes;
        let merge_slashes = on.iter().all(|&i| servers[i].level.merge_slashes == merges).then_some(merges);
        (address.clone(), OnAddress { default, ssl: any(|s| &s.ssl), http2: any(|s| &s.http2), proxy_protocol: any(|s| &s.proxy_protocol), name_flags, merge_slashes, by_name })
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server_name::server_name;
    use std::cmp::Reverse;

    fn one_by_one(servers: &[Vec<ServerName>], host: &str) -> Option<At> {
        let all = || servers.iter().enumerate().flat_map(|(s, names)| names.iter().enumerate().map(move |(i, n)| ((s, i), n)));
        let (mut kept, mut taken) = (Vec::<(At, &ServerName)>::new(), Vec::<String>::new());
        for (at, n) in all() {
            let same = |suffix: &str| kept.iter().any(|(_, k)| matches!(k, ServerName::Leading(s) if s == suffix));
            match n {
                ServerName::Exact(name) if taken.contains(name) => continue,
                ServerName::Bare(name) if taken.contains(name) => continue,
                ServerName::Leading(suffix) if at.1 > 0 && matches!(&servers[at.0][at.1 - 1], ServerName::Bare(b) if suffix[1..] == *b) && !kept.last().is_some_and(|&(k, _)| k == (at.0, at.1 - 1)) => continue,
                ServerName::Bare(name) => { taken.push(name.clone()); if same(&format!(".{name}")) { continue } }
                ServerName::Exact(name) => taken.push(name.clone()),
                _ => {}
            }
            kept.push((at, n));
        }
        let mut best: Option<(u8, Reverse<usize>, At)> = None;
        for (at, n) in kept {
            let found = match n {
                ServerName::Exact(name) | ServerName::Bare(name) => (name == host).then_some((0, 0)),
                ServerName::Leading(suffix) => host.ends_with(suffix.as_str()).then_some((1, suffix.len())),
                ServerName::Trailing(prefix) => (host.len() > prefix.len() && host.starts_with(prefix.as_str())).then_some((2, prefix.len())),
                ServerName::Regex(_) => None,
            };
            if let Some((rank, len)) = found && best.is_none_or(|b| (rank, Reverse(len)) < (b.0, b.1)) { best = Some((rank, Reverse(len), at)) }
        }
        best.map(|b| b.2).or_else(|| all().filter(|_| !host.is_empty()).find(|(_, n)| matches!(n, ServerName::Regex(re) if re.is_match(host, &Default::default()).unwrap())).map(|(at, _)| at))
    }

    #[test]
    fn the_hashes_find_what_comparing_each_name_finds() {
        let given = [
            "a.test *.test", "A.test *.b.test b.*", ".c.test ~^c", "c.test *.c.test", "", "~^(?<n>x+)\\.r$ ~r$", "b.test.* *.b.test", "test. *.test. a.b.*", ".foo* .a*b .*", "*.é.test é.* *é", "*..t a..b.* ..d", "~. www.*", "\"\"",
        ];
        let servers: Vec<Vec<ServerName>> = given.iter().map(|names| match *names {
            "" => UNNAMED.to_vec(),
            names => names.split(' ').filter_map(|n| server_name(n.trim_matches('"')).ok()).flatten().collect(),
        }).collect();
        let labels = ["", "a", "b", "c", "d", "t", "test", "r", "xx", "foo", "foox", "é", "www"];
        let mut hosts: Vec<String> = labels.iter().map(|l| l.to_string()).collect();
        for a in labels { for b in labels { hosts.push(format!("{a}.{b}")); for c in labels { hosts.push(format!("{a}.{b}.{c}")); hosts.push(format!("{a}.{b}.{c}.test")) } } }
        for without in 0..=servers.len() {
            let servers: Vec<_> = servers.iter().enumerate().filter(|(i, _)| *i != without).map(|(_, s)| s.clone()).collect();
            let by_name = ByName::new(servers.iter().enumerate().map(|(i, names)| (i, &names[..])));
            for host in &hosts {
                let found = by_name.search(|i| &servers[i], Some(host), &Default::default()).unwrap();
                let at = found.map(|(s, name, _)| (s, servers[s].iter().position(|n| std::ptr::eq(n, name)).unwrap()));
                assert_eq!(at, one_by_one(&servers, host), "{host:?} without {without}");
            }
        }
    }

    #[test]
    fn a_long_host_and_no_host() {
        let names: Vec<ServerName> = ["*.a.test", "w.*", "~^(.)\\."].iter().flat_map(|n| server_name(n).unwrap()).collect();
        let by_name = ByName::new([(7, &names[..])].into_iter());
        let found = |host: Option<&str>| by_name.search(|_| &names, host, &Default::default()).unwrap().map(|(s, n, c)| (s, format!("{n:?}"), c.len()));
        let dots = "x.".repeat(5000);
        assert_eq!(found(Some(&format!("{dots}a.test"))), Some((7, "Leading(\".a.test\")".into(), 0)));
        assert_eq!(found(Some(&format!("w.{dots}"))), Some((7, "Trailing(\"w.\")".into(), 0)));
        assert_eq!(found(Some(&dots)).unwrap().2, 2);
        assert_eq!((found(None), found(Some("")), found(Some(".test"))), (None, None, None));
        assert_eq!(found(Some(".a.test")), Some((7, "Leading(\".a.test\")".into(), 0)));
    }
}
