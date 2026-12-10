use crate::host::Host;

const DENSE_BUCKETS: u64 = 1 << 16;

enum Buckets {
    Dense(Vec<u64>),
    Sparse(std::collections::HashMap<u64, u64>, u64),
}

impl Buckets {
    fn new(size: u64, start: u64) -> Buckets {
        if size <= DENSE_BUCKETS { Buckets::Dense(vec![start; size as usize]) } else { Buckets::Sparse(Default::default(), start) }
    }

    fn at(&mut self, i: u64) -> &mut u64 {
        match self {
            Buckets::Dense(all) => &mut all[i as usize],
            Buckets::Sparse(used, start) => used.entry(i).or_insert(*start),
        }
    }
}

pub fn hash_init(host: &dyn Host, name: &str, keys: &[Option<&str>], max: u64, bucket: u64) -> Result<Option<String>, String> {
    let mut warnings = Vec::new();
    hash_init_into(host, name, keys, max, bucket, &mut warnings)?;
    Ok(warnings.pop())
}

pub fn hash_init_into(host: &dyn Host, name: &str, keys: &[Option<&str>], max: u64, bucket: u64, warnings: &mut Vec<String>) -> Result<(), String> {
    let line = host.cacheline();
    if max == 0 { return Err(format!("could not build {name}, you should increase {name}_max_size: 0")) }
    if bucket > 65536 - line { return Err(format!("could not build {name}, too large {name}_bucket_size: {bucket}")) }
    let elt = |len: usize| 8 + (len as u64 + 2).div_ceil(8) * 8;
    let hashed: Vec<(u64, u64)> = keys.iter().flatten()
        .map(|k| (k.bytes().fold(0u64, |h, c| h.wrapping_mul(31).wrapping_add(c.to_ascii_lowercase() as u64)), elt(k.len()))).collect();
    if hashed.iter().any(|&(_, e)| bucket < e + 8) {
        return Err(format!("could not build {name}, you should increase {name}_bucket_size: {bucket}"));
    }
    let room = bucket.wrapping_sub(8);
    let nelts = keys.len() as u64;
    let mut start = (nelts / (room / 16).max(1)).max(1);
    if max > 10000 && nelts > 0 && max / nelts < 100 { start = max - 1000 }
    let fits = |size: u64| {
        let mut test = Buckets::new(size, 0);
        hashed.iter().all(|&(k, e)| { let b = test.at(k % size); *b += e; *b <= room })
    };
    let size = match (start..=max).find(|&s| fits(s)) {
        Some(size) => size,
        None => {
            warnings.push(format!("could not build optimal {name}, you should increase either {name}_max_size: {max} or {name}_bucket_size: {bucket}; ignoring {name}_bucket_size"));
            max
        }
    };
    let mut test = Buckets::new(size, 8);
    for &(k, e) in &hashed {
        let b = test.at(k % size);
        *b += e;
        if *b > 65536 - line { return Err(format!("could not build {name}, you should increase {name}_max_size: {max}")) }
    }
    Ok(())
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
pub struct HashKeys { pub exact: Vec<String>, pub head: Vec<Vec<u8>>, pub tail: Vec<Vec<u8>> }

impl HashKeys {
    pub fn add(&mut self, key: &str, wildcard: bool) {
        let key = key.to_ascii_lowercase();
        let reversed = |s: &str| s.split('.').rev().collect::<Vec<_>>().join(".");
        let (head, k) = if wildcard && key.len() > 1 && key.starts_with('.') {
            if !self.exact.contains(&key[1..].to_string()) { self.exact.push(key[1..].to_string()) }
            (true, reversed(&key[1..]))
        } else if wildcard && key.len() > 2 && key.starts_with("*.") {
            (true, reversed(&key[2..]) + ".")
        } else if wildcard && key.len() > 2 && key.ends_with(".*") {
            (false, key[..key.len() - 2].to_string())
        } else {
            if !self.exact.contains(&key) { self.exact.push(key) }
            return
        };
        let list = if head { &mut self.head } else { &mut self.tail };
        if !list.contains(&k.as_bytes().to_vec()) { list.push(k.into_bytes()) }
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
