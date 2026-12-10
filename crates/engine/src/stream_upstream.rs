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

pub fn points<A>(peers: &[Peer<A>]) -> Vec<(u32, usize)> {
    chash_points(peers.iter().enumerate().filter(|(_, p)| !p.backup).map(|(i, p)| (i, p.name.as_str(), p.weight)))
}

pub fn chash_points<'a>(peers: impl Iterator<Item = (usize, &'a str, u64)>) -> Vec<(u32, usize)> {
    let mut points = Vec::new();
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
        for _ in 0..weight.saturating_mul(160) {
            prev = crc32(base, &prev.to_ne_bytes());
            points.push((prev, i));
        }
    }
    points.sort_by_key(|p| p.0);
    points.dedup_by_key(|p| p.0);
    points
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
        let points = chash_points(names.iter().enumerate().map(|(i, &(name, weight))| (i, name, weight)));
        assert_eq!((points.len(), &points[..4]), (800, &[(0xd1815, 0), (0x3ffe29, 0), (0x85cec4, 0), (0x930c38, 1)][..]));
        assert!(points.windows(2).all(|w| w[0].0 < w[1].0));
        let all = points.iter().fold(0, |c, p| crc32(crc32(c, &p.0.to_le_bytes()), &(p.1 as u64).to_le_bytes()));
        assert_eq!(all, 0x97e0cf8f);
    }

    #[test]
    fn a_backup_has_no_points() {
        let peer = |name: &str, backup| Peer { name: name.into(), addr: (), weight: 1, down: false, backup, max_fails: 1, fail_timeout: Duration::from_secs(10), max_conns: 0 };
        let points = points(&[peer("a:1", true), peer("a:2", false)]);
        assert!(points.len() == 160 && points.iter().all(|p| p.1 == 1));
    }
}
