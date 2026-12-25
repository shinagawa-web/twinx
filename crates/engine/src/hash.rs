use std::collections::HashSet;

use crate::host::Host;

pub fn hash_init(host: &dyn Host, name: &str, keys: &[Option<&str>], max: u64, bucket: u64) -> Result<Option<String>, String> {
    hash_init_dropped(host, name, keys, &[], max, bucket)
}

pub fn hash_init_dropped(host: &dyn Host, name: &str, keys: &[Option<&str>], dropped: &[&str], max: u64, bucket: u64) -> Result<Option<String>, String> {
    let mut warnings = Vec::new();
    build(host, name, keys, dropped, max, bucket, &mut warnings)?;
    Ok(warnings.pop())
}

pub fn hash_init_into(host: &dyn Host, name: &str, keys: &[Option<&str>], max: u64, bucket: u64, warnings: &mut Vec<String>) -> Result<(), String> {
    build(host, name, keys, &[], max, bucket, warnings)
}

fn build(host: &dyn Host, name: &str, keys: &[Option<&str>], dropped: &[&str], max: u64, bucket: u64, warnings: &mut Vec<String>) -> Result<(), String> {
    let line = host.cacheline();
    if max == 0 { return Err(format!("could not build {name}, you should increase {name}_max_size: 0")) }
    if bucket > 65536 - line { return Err(format!("could not build {name}, too large {name}_bucket_size: {bucket}")) }
    let elt = |len: usize| 8 + (len as u64 + 2).div_ceil(8) * 8;
    let hashed: Vec<(u64, u64)> = keys.iter().flatten()
        .map(|k| (k.bytes().fold(0u64, |h, c| h.wrapping_mul(31).wrapping_add(c.to_ascii_lowercase() as u64)), elt(k.len()))).collect();
    let dropped_too_long = crate::nginx_version::before("1.21") && dropped.iter().any(|k| bucket < elt(k.len()) + 8);
    if hashed.iter().any(|&(_, e)| bucket < e + 8) || dropped_too_long {
        return Err(format!("could not build {name}, you should increase {name}_bucket_size: {bucket}"));
    }
    let room = bucket.wrapping_sub(8);
    let nelts = keys.len() as u64;
    let mut start = (nelts / (room / 16).max(1)).max(1);
    if max > 10000 && nelts > 0 && max / nelts < 100 { start = max - 1000 }
    let fits = |size: u64| fill(&hashed, size, 0, room);
    let size = match (start..=max).find(|&s| fits(s)) {
        Some(size) => size,
        None => {
            warnings.push(format!("could not build optimal {name}, you should increase either {name}_max_size: {max} or {name}_bucket_size: {bucket}; ignoring {name}_bucket_size"));
            max
        }
    };
    if !fill(&hashed, size, 8, 65536 - line) { return Err(format!("could not build {name}, you should increase {name}_max_size: {max}")) }
    Ok(())
}

const DENSE: usize = 1 << 16;

fn fill(hashed: &[(u64, u64)], size: u64, first: u64, room: u64) -> bool {
    let add = |b: &mut u64, e: u64| { *b += e; *b <= room };
    match usize::try_from(size).ok().filter(|&n| n <= DENSE) {
        Some(n) => {
            let mut buckets = vec![first; n];
            hashed.iter().all(|&(k, e)| add(&mut buckets[(k % size) as usize], e))
        }
        None => {
            let mut buckets = std::collections::HashMap::new();
            hashed.iter().all(|&(k, e)| add(buckets.entry(k % size).or_insert(first), e))
        }
    }
}

fn wildcard_init(host: &dyn Host, name: &str, names: &[Vec<u8>], max: u64, bucket: u64, out: &mut Vec<String>) -> Result<(), String> {
    let mut curr: Vec<String> = Vec::new();
    let mut n = 0;
    while n < names.len() {
        let key = &names[n];
        let (label, dot) = match key.iter().position(|&c| c == b'.') { Some(p) => (p, true), None => (key.len(), false) };
        curr.push(String::from_utf8_lossy(&key[..label]).into_owned());
        let len = label + usize::from(dot);
        let mut next: Vec<Vec<u8>> = Vec::new();
        if key.len() != len { next.push(key[len..].to_vec()) }
        let mut i = n + 1;
        while i < names.len() {
            let other = &names[i];
            if other.len() < len || other[..len] != key[..len] { break }
            if !dot && other.len() > len && other[len] != b'.' { break }
            next.push(other.get(label + 1..).unwrap_or_default().to_vec());
            i += 1;
        }
        if !next.is_empty() { wildcard_init(host, name, &next, max, bucket, out)? }
        n = i;
    }
    let curr: Vec<Option<&str>> = curr.iter().map(|k| Some(k.as_str())).collect();
    out.extend(hash_init(host, name, &curr, max, bucket)?);
    Ok(())
}

#[derive(Default)]
pub struct HashKeys { pub exact: Vec<String>, pub head: Vec<Vec<u8>>, pub tail: Vec<Vec<u8>>, seen: [HashSet<String>; 3] }

impl HashKeys {
    pub fn add(&mut self, key: &str, wildcard: bool) {
        let key = key.to_ascii_lowercase();
        let reversed = |s: &str| s.split('.').rev().collect::<Vec<_>>().join(".");
        let (head, name, k) = if wildcard && key.len() > 1 && key.starts_with('.') {
            if !self.seen[0].insert(key[1..].to_string()) { return }
            (true, &key[1..], reversed(&key[1..]))
        } else if wildcard && key.len() > 2 && key.starts_with("*.") {
            (true, &key[2..], reversed(&key[2..]) + ".")
        } else if wildcard && key.len() > 2 && key.ends_with(".*") {
            (false, &key[..key.len() - 2], key[..key.len() - 2].to_string())
        } else {
            if self.seen[0].insert(key.clone()) { self.exact.push(key) }
            return
        };
        let (list, seen) = if head { (&mut self.head, 1) } else { (&mut self.tail, 2) };
        if self.seen[seen].insert(name.to_string()) { list.push(k.into_bytes()) }
    }

    pub fn is_empty(&self) -> bool { self.exact.is_empty() && self.head.is_empty() && self.tail.is_empty() }

    pub fn build(mut self, host: &dyn Host, name: &str, max: u64, bucket: u64) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        if !self.exact.is_empty() {
            let keys: Vec<Option<&str>> = self.exact.iter().map(|k| Some(k.as_str())).collect();
            out.extend(hash_init(host, name, &keys, max, bucket)?);
        }
        let dns = |k: &Vec<u8>| k.iter().map(|&c| if c == b'.' { b' ' } else { c }).collect::<Vec<u8>>();
        for list in [&mut self.head, &mut self.tail] {
            if list.is_empty() { continue }
            list.sort_by_key(dns);
            wildcard_init(host, name, list, max, bucket, &mut out)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_fill_alike_at_any_size() {
        let hashed = [(1, 40), (1 + (1 << 40), 40), (2, 24)];
        for (size, room) in [(16, 88), (DENSE as u64, 88), (DENSE as u64 + 1, 48), (1 << 40, 88), (i64::MAX as u64, 48)] {
            assert!(fill(&hashed, size, 8, room), "{size}");
        }
        for size in [16, DENSE as u64, 1 << 33, 1 << 40] { assert!(!fill(&hashed, size, 8, 87), "{size}") }
    }
}
