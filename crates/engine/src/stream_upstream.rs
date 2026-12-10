use core::net::SocketAddr;
use std::time::Duration;

use crate::piece::Piece;

pub struct Maps<G>(pub Vec<(String, crate::map::Map<Vec<Piece>>)>, pub Vec<(String, Option<Vec<Piece>>, crate::geo::Geo)>, pub Vec<(String, Vec<Piece>, Vec<(u32, String)>)>, pub Option<G>);

impl<G> Default for Maps<G> {
    fn default() -> Maps<G> {
        Maps(Vec::new(), Vec::new(), Vec::new(), None)
    }
}

impl<G> std::fmt::Debug for Maps<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.iter().map(|m| &m.0).chain(self.1.iter().map(|g| &g.0)).chain(self.2.iter().map(|g| &g.0))).finish()
    }
}

#[derive(Debug, Clone)]
pub struct Peer<A = SocketAddr> {
    pub name: String,
    pub addr: A,
    pub weight: u64,
    pub down: bool,
    pub backup: bool,
    pub max_fails: u64,
    pub fail_timeout: Duration,
    pub max_conns: u64,
}

#[derive(Debug, Clone)]
pub struct Resolving<A = SocketAddr> {
    pub peer: Peer<A>,
    pub host: String,
    pub port: u16,
    pub service: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub enum Balance {
    #[default]
    RoundRobin,
    LeastConn,
    Hash(Vec<Piece>),
    Consistent(Vec<Piece>, Vec<(u32, usize)>),
    Random(bool),
}

const POINTS: u64 = 160;

pub fn points<A>(peers: &[Peer<A>]) -> Result<Vec<(u32, usize)>, String> {
    chash_points(peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, p.name.as_str(), p.weight)))
}

fn total(weights: impl Iterator<Item = u64>) -> u64 {
    weights.fold(0, u64::wrapping_add)
}

fn unallocated(weight: u64) -> String {
    format!("malloc({}) failed (12: Cannot allocate memory)", weight.wrapping_mul(POINTS).wrapping_mul(16).wrapping_add(8))
}

pub fn missing_points(points: &[(u32, usize)], weights: impl Iterator<Item = u64>) -> Option<String> {
    if !points.is_empty() { return None }
    Some(total(weights)).filter(|w| w.wrapping_mul(POINTS) != 0).map(unallocated)
}

const ADDRESS_SPACE: u64 = 1 << 47;

pub fn points_fit(weights: impl Iterator<Item = u64>) -> Result<(), String> {
    let weights: Vec<u64> = weights.collect();
    let weight = total(weights.iter().copied());
    if weight.wrapping_mul(POINTS) == 0 { return Ok(()) }
    let bytes = weights.iter().try_fold(0u64, |sum, w| sum.checked_add(*w)).and_then(|w| w.checked_mul(POINTS * 16));
    bytes.filter(|b| *b < ADDRESS_SPACE).map(drop).ok_or_else(|| unallocated(weight))
}

pub fn chash_points<'a>(peers: impl Iterator<Item = (usize, &'a str, u64)>) -> Result<Vec<(u32, usize)>, String> {
    let peers: Vec<_> = peers.collect();
    let weight = total(peers.iter().map(|p| p.2));
    let mut points = Vec::new();
    if weight.wrapping_mul(POINTS) == 0 { return Ok(points) }
    let count = peers.iter().try_fold(0u64, |sum, p| sum.checked_add(p.2)).and_then(|w| w.checked_mul(POINTS)).and_then(|n| usize::try_from(n).ok());
    count.and_then(|n| points.try_reserve_exact(n).ok()).ok_or_else(|| unallocated(weight))?;
    for (i, name, weight) in peers {
        let name = name.as_bytes();
        let (host, port) = match name.get(..5).filter(|s| s.eq_ignore_ascii_case(b"unix:")) {
            Some(_) => (&name[5..], &b""[..]),
            None => {
                let digits = name.iter().rev().take_while(|c| c.is_ascii_digit()).count();
                match name.len().checked_sub(digits + 1).filter(|&colon| name[colon] == b':') {
                    Some(colon) => (&name[..colon], &name[colon + 1..]),
                    None => (name, &b""[..]),
                }
            }
        };
        let base = crc32(crc32(crc32(0, host), &[0]), port);
        let mut prev = 0u32;
        for _ in 0..weight * POINTS {
            prev = crc32(base, &prev.to_ne_bytes());
            points.push((prev, i));
        }
    }
    points.sort_unstable();
    points.dedup_by_key(|p| p.0);
    Ok(points)
}

static CRC32: [u32; 256] = {
    let (mut table, mut i) = ([0; 256], 0);
    while i < 256 {
        let (mut c, mut bit) = (i as u32, 0);
        while bit < 8 {
            c = if c & 1 == 1 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32(crc: u32, data: &[u8]) -> u32 {
    !data.iter().fold(!crc, |c, b| c >> 8 ^ CRC32[(c as u8 ^ b) as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_is_the_one_of_zlib_and_goes_on_from_an_earlier_value() {
        assert_eq!([crc32(0, b""), crc32(0, b"a"), crc32(0, b"123456789")], [0, 0xe8b7_be43, 0xcbf4_3926]);
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xcbf4_3926);
    }

    #[test]
    fn the_points_of_a_consistent_hash_are_the_ones_of_nginx() {
        let names = [("127.0.0.1:8081", 1), ("unix:/tmp/a.sock", 2), ("example.com", 1), ("[::1]:80", 1)];
        let points = chash_points(names.iter().enumerate().map(|(i, &(name, weight))| (i, name, weight))).unwrap();
        assert_eq!((points.len(), &points[..4]), (800, &[(0xd1815, 0), (0x3ffe29, 0), (0x85cec4, 0), (0x930c38, 1)][..]));
        assert!(points.windows(2).all(|w| w[0].0 < w[1].0));
        let all = points.iter().fold(0, |c, p| crc32(crc32(c, &p.0.to_le_bytes()), &(p.1 as u64).to_le_bytes()));
        assert_eq!(all, 0x97e0cf8f);
    }

    #[test]
    fn points_that_do_not_fit_into_memory_are_an_error() {
        let of = |weights: &[u64]| chash_points(weights.iter().map(|&w| (0, "a:1", w)));
        let failed = |size: u64| Err(format!("malloc({size}) failed (12: Cannot allocate memory)"));
        assert_eq!(of(&[100_000_000_000_000]), failed(256_000_000_000_000_008));
        assert_eq!(of(&[i64::MAX as u64]), failed(18_446_744_073_709_549_064));
        assert_eq!(of(&[1 << 59]), Ok(Vec::new()));
        assert_eq!(of(&[i64::MAX as u64, i64::MAX as u64, 3]), failed(2568));
        for weights in [&[100_000_000_000_000][..], &[i64::MAX as u64], &[1 << 59], &[i64::MAX as u64, i64::MAX as u64, 3], &[], &[1, 2]] {
            assert_eq!(points_fit(weights.iter().copied()), of(weights).map(drop), "{weights:?}");
        }
        assert_eq!(points_fit([100_000_000].into_iter()), Ok(()));
        assert_eq!(missing_points(&[], [100_000_000_000_000].into_iter()).map(Err), Some(failed(256_000_000_000_000_008)));
        assert_eq!((missing_points(&[], std::iter::empty()), missing_points(&[(1, 0)], [1].into_iter())), (None, None));
    }

    #[test]
    fn a_backup_has_no_points() {
        let peer = |name: &str, backup| Peer { name: name.into(), addr: (), weight: 1, down: false, backup, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let points = points(&[peer("a:1", true), peer("a:2", false)]).unwrap();
        assert!(points.len() == 160 && points.iter().all(|p| p.1 == 1));
    }
}
