const DYNSYM: u32 = 11;
const RELA: u32 = 4;
const NOBITS: u32 = 8;
const VERSION_OFFSET: u64 = 40;

struct Section {
    kind: u32,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
}

struct Elf<'a> {
    bytes: &'a [u8],
    sections: Vec<Section>,
}

fn le<const N: usize>(bytes: &[u8], at: u64) -> Option<[u8; N]> {
    let at = usize::try_from(at).ok()?;
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn half(bytes: &[u8], at: u64) -> Option<u64> {
    le(bytes, at).map(|b| u64::from(u16::from_le_bytes(b)))
}

fn word(bytes: &[u8], at: u64) -> Option<u32> {
    le(bytes, at).map(u32::from_le_bytes)
}

fn long(bytes: &[u8], at: u64) -> Option<u64> {
    le(bytes, at).map(u64::from_le_bytes)
}

impl<'a> Elf<'a> {
    fn read(bytes: &'a [u8]) -> Option<Elf<'a>> {
        if !bytes.starts_with(b"\x7fELF\x02\x01") { return None }
        let (table, size, count) = (long(bytes, 40)?, half(bytes, 58)?, half(bytes, 60)?);
        let sections = (0..count).map(|i| {
            let at = table.checked_add(i * size)?;
            let field = |n: u64| at.checked_add(n);
            Some(Section { kind: word(bytes, field(4)?)?, addr: long(bytes, field(16)?)?, offset: long(bytes, field(24)?)?, size: long(bytes, field(32)?)?, link: word(bytes, field(40)?)? })
        }).collect::<Option<_>>()?;
        Some(Elf { bytes, sections })
    }

    fn records(&self, kind: u32) -> impl Iterator<Item = u64> + '_ {
        let end = self.bytes.len() as u64;
        self.sections.iter().filter(move |s| s.kind == kind).flat_map(move |s| (s.offset..s.offset.saturating_add(s.size).min(end)).step_by(24))
    }

    fn symbol(&self, name: &str) -> Option<u64> {
        let dynsym = self.sections.iter().find(|s| s.kind == DYNSYM)?;
        let names = self.sections.get(dynsym.link as usize)?.offset;
        self.records(DYNSYM).find_map(|at| {
            let from = usize::try_from(names.checked_add(u64::from(word(self.bytes, at)?))?).ok()?;
            let found = self.bytes.get(from..)?.strip_prefix(name.as_bytes())?.first() == Some(&0);
            found.then(|| long(self.bytes, at + 8)).flatten()
        })
    }

    fn pointer(&self, addr: u64) -> Option<u64> {
        let at = self.records(RELA).find(|at| long(self.bytes, *at) == Some(addr))?;
        let (symbol, addend) = (word(self.bytes, at + 12)?, long(self.bytes, at + 16)?);
        let base = if symbol == 0 { 0 } else {
            let dynsym = self.sections.iter().find(|s| s.kind == DYNSYM)?;
            long(self.bytes, dynsym.offset.checked_add(u64::from(symbol) * 24 + 8)?)?
        };
        Some(base.wrapping_add(addend))
    }

    fn number(&self, addr: u64) -> Option<u64> {
        let s = self.sections.iter().find(|s| s.addr != 0 && s.kind != NOBITS && addr.checked_sub(s.addr).is_some_and(|n| n < s.size))?;
        long(self.bytes, s.offset.checked_add(addr - s.addr)?)
    }
}

pub fn version(bytes: &[u8]) -> Option<u64> {
    let elf = Elf::read(bytes)?;
    let first = elf.pointer(elf.symbol("ngx_modules")?)?;
    elf.number(first.checked_add(VERSION_OFFSET)?)
}

pub fn other_version(bytes: &[u8]) -> Option<(u64, u64)> {
    let mut parts = crate::nginx_version::chosen().tag.trim_start_matches("release-").split('.').map(|p| p.parse::<u64>().ok());
    let nginx = parts.next()?? * 1_000_000 + parts.next()?? * 1000 + parts.next()??;
    version(bytes).filter(|v| v / 1000 != nginx / 1000).map(|v| (v, nginx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx_version::{NginxVersion, with};

    fn module(version: u64, symbol: u32) -> Vec<u8> {
        let longs = |v: &[u64]| v.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<u8>>();
        let mut elf = [b"\x7fELF\x02\x01".as_slice(), &[0; 58]].concat();
        elf[40..48].copy_from_slice(&256u64.to_le_bytes());
        elf[58..62].copy_from_slice(&[64, 0, 5, 0]);
        let base = if symbol == 0 { 0x1000 } else { 0 };
        elf.extend(longs(&[0, 0, 0, 1, 0x1030, 8, 2, 0x1000, 48]));
        elf.extend(longs(&[0x1030, u64::from(symbol) << 32 | 1, base]));
        elf.extend(longs(&[0, 0, 0, 0, 0, version, 0]));
        elf.extend(b"\0ngx_modules\0m\0\0");
        elf.resize(256, 0);
        for (kind, addr, offset, size, link) in [(0u32, 0u64, 0u64, 0u64, 0u32), (DYNSYM, 0, 64, 72, 2), (3, 0, 216, 15, 0), (RELA, 0, 136, 24, 1), (1, 0x1000, 160, 56, 0)] {
            elf.extend([0u32.to_le_bytes(), kind.to_le_bytes()].concat());
            elf.extend(longs(&[0, addr, offset, size]));
            elf.extend([link.to_le_bytes(), [0; 4]].concat());
            elf.extend([0; 16]);
        }
        elf
    }

    #[test]
    fn the_version_of_a_module_is_read_through_its_relocation() {
        for symbol in [0, 2] {
            let elf = module(1_018_000, symbol);
            assert_eq!(version(&elf), Some(1_018_000), "{symbol}");
            for cut in 0..elf.len() - 20 { assert_eq!(version(&elf[..cut]), None, "{cut}") }
        }
        assert_eq!(version(&[b"\x7fELF".as_slice(), &[0; 60]].concat()), None);
    }

    #[test]
    fn a_module_of_another_minor_is_told_apart() {
        let at = |minor: &str, v: u64| with(NginxVersion::find(minor).ok(), || other_version(&module(v, 0)));
        assert_eq!(at("1.18", 1_018_000), None);
        assert_eq!(at("1.30", 1_030_002), None);
        assert_eq!(at("1.30", 1_018_000), Some((1_018_000, 1_030_006)));
    }

    #[test]
    fn damaged_offsets_are_not_followed() {
        let elf = module(1_018_000, 2);
        for at in 0..elf.len() {
            let mut bad = elf.clone();
            bad[at] = 0xff;
            version(&bad);
        }
        let mut far = elf;
        far[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(version(&far), None);
    }
}
