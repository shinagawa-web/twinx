use std::fs::File;
use std::os::unix::fs::FileExt;

const TRAK: usize = 0;
const TKHD: usize = 1;
const EDTS: usize = 2;
const ELST: usize = 3;
const MDIA: usize = 4;
const MDHD: usize = 5;
const HDLR: usize = 6;
const MINF: usize = 7;
const VMHD: usize = 8;
const SMHD: usize = 9;
const DINF: usize = 10;
const STBL: usize = 11;
const STSD: usize = 12;
const STTS: usize = 13;
const STTS_DATA: usize = 14;
const STSS: usize = 15;
const STSS_DATA: usize = 16;
const CTTS: usize = 17;
const CTTS_DATA: usize = 18;
const STSC: usize = 19;
const STSC_START: usize = 20;
const STSC_DATA: usize = 21;
const STSC_END: usize = 22;
const STSZ: usize = 23;
const STSZ_DATA: usize = 24;
const STCO: usize = 25;
const STCO_DATA: usize = 26;
const CO64: usize = 27;
const CO64_DATA: usize = 28;
const EXCESS: usize = 4096;

#[derive(Debug, PartialEq)]
pub struct Cut {
    pub head: Vec<u8>,
    pub data: (u64, u64),
}

pub struct Asked {
    pub start: u64,
    pub length: u64,
    pub buffer_size: u64,
    pub max_buffer_size: u64,
    pub start_key_frame: bool,
}

pub fn atofp(s: &str, point: usize) -> Option<i64> {
    if s.is_empty() { return None }
    let (cutoff, cutlim) = (i64::MAX / 10, i64::MAX % 10);
    let (mut value, mut dot, mut point) = (0i64, false, point);
    for c in s.bytes() {
        if c == b'.' {
            if dot { return None }
            dot = true;
            continue;
        }
        if !c.is_ascii_digit() { return None }
        if point == 0 { continue }
        let d = i64::from(c - b'0');
        if value >= cutoff && (value > cutoff || d > cutlim) { return None }
        value = value * 10 + d;
        point -= usize::from(dot);
    }
    for _ in 0..point {
        if value > cutoff { return None }
        value *= 10;
    }
    Some(value)
}

fn g32(b: &[u8], at: usize) -> u32 { b.get(at..at.saturating_add(4)).and_then(|s| s.try_into().ok()).map_or(0, u32::from_be_bytes) }
fn g64(b: &[u8], at: usize) -> u64 { b.get(at..at.saturating_add(8)).and_then(|s| s.try_into().ok()).map_or(0, u64::from_be_bytes) }
fn s32(b: &mut [u8], at: usize, v: u32) { if let Some(s) = b.get_mut(at..at.saturating_add(4)) { s.copy_from_slice(&v.to_be_bytes()) } }
fn s64(b: &mut [u8], at: usize, v: u64) { if let Some(s) = b.get_mut(at..at.saturating_add(8)) { s.copy_from_slice(&v.to_be_bytes()) } }

fn atom(name: &[u8; 4], size: u64, data: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(8 + data.len());
    a.extend_from_slice(&(size as u32).to_be_bytes());
    a.extend_from_slice(name);
    a.extend_from_slice(data);
    a
}

#[derive(Default)]
struct Part { b: Vec<u8>, pos: usize, last: usize }

impl Part {
    fn new(b: Vec<u8>) -> Part { Part { last: b.len(), b, pos: 0 } }
    fn len(&self) -> u64 { self.last.saturating_sub(self.pos) as u64 }
}

#[derive(Default)]
struct Trak {
    timescale: u32,
    stts_n: u32,
    stsc_n: u32,
    stss_n: u32,
    ctts_n: u32,
    stsz_n: u32,
    chunks: u32,
    start_sample: u64,
    end_sample: u64,
    start_chunk: u64,
    end_chunk: u64,
    start_chunk_samples: u64,
    end_chunk_samples: u64,
    start_chunk_samples_size: u64,
    end_chunk_samples_size: u64,
    duration: u64,
    prefix: u64,
    movie_duration: u64,
    start_offset: u64,
    end_offset: u64,
    tkhd_size: u64,
    mdhd_size: u64,
    hdlr_size: u64,
    vmhd_size: u64,
    smhd_size: u64,
    dinf_size: u64,
    size: u64,
    out: [Option<Part>; 29],
}

enum Flow { Done, Declined }

type Step = Result<Flow, String>;

#[derive(Clone, Copy)]
enum Level { Top, Moov, Trak, Mdia, Minf, Stbl }

struct Mp4<'a> {
    file: &'a File,
    name: &'a str,
    asked: &'a Asked,
    buf: Vec<u8>,
    pos: usize,
    buffer_size: u64,
    offset: u64,
    end: u64,
    timescale: u32,
    ftyp: Option<Vec<u8>>,
    moov: bool,
    mvhd: Option<Vec<u8>>,
    mdat: Option<u64>,
    traks: Vec<Trak>,
}

pub fn cut(file: &File, size: u64, name: &str, asked: &Asked) -> Result<Option<Cut>, String> {
    let mut mp4 = Mp4 { file, name, asked, buf: Vec::new(), pos: 0, buffer_size: asked.buffer_size, offset: 0, end: size, timescale: 0, ftyp: None, moov: false, mvhd: None, mdat: None, traks: Vec::new() };
    mp4.process()
}

impl Mp4<'_> {
    fn err(&self, msg: &str) -> String { format!("\"{}\" {msg}", self.name) }

    fn in_name(&self, msg: &str) -> String { format!("{msg} in \"{}\"", self.name) }

    fn read(&mut self, size: usize) -> Result<(), String> {
        if self.pos + size <= self.buf.len() { return Ok(()) }
        if self.offset + self.buffer_size > self.end { self.buffer_size = self.end - self.offset }
        if self.buffer_size < size as u64 { return Err(self.err("mp4 file truncated")) }
        let mut b = vec![0; self.buffer_size as usize];
        let mut got = 0;
        while got < b.len() {
            match self.file.read_at(&mut b[got..], self.offset + got as u64) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => return Err(format!("pread() \"{}\" failed ({}: {e})", self.name, e.raw_os_error().unwrap_or(0))),
            }
        }
        if got != b.len() { return Err(format!("pread() read only {got} of {} from \"{}\"", b.len(), self.name)) }
        (self.buf, self.pos) = (b, 0);
        Ok(())
    }

    fn next(&mut self, n: u64) {
        let left = (self.buf.len() - self.pos) as u64;
        self.pos = if n > left { self.buf.len() } else { self.pos + n as usize };
        self.offset += n;
    }

    fn data(&self, n: u64) -> Result<Vec<u8>, String> {
        self.buf.get(self.pos..self.pos.saturating_add(n as usize)).map(<[u8]>::to_vec).ok_or_else(|| self.err("mp4 file truncated"))
    }

    fn trak(&mut self) -> &mut Trak { self.traks.last_mut().expect("in a trak") }

    fn read_atom(&mut self, level: Level, data_size: u64) -> Step {
        let end = self.offset + data_size;
        while self.offset < end {
            if end - self.offset < 4 { return Err(self.err("mp4 atom is truncated")) }
            self.read(4)?;
            let (mut size, mut header) = (u64::from(g32(&self.buf, self.pos)), 8);
            if size == 0 { return Ok(Flow::Done) }
            if size < 8 {
                if size != 1 { return Err(self.err(&format!("mp4 atom is too small:{size}"))) }
                if end - self.offset < 16 { return Err(self.err("mp4 atom is truncated")) }
                self.read(16)?;
                (size, header) = (g64(&self.buf, self.pos + 8), 16);
                if size < 16 { return Err(self.err(&format!("mp4 atom is too small:{size}"))) }
            }
            if size > i64::MAX as u64 - self.offset || self.offset + size > end { return Err(self.err(&format!("mp4 atom too large:{size}"))) }
            self.read(8)?;
            let name: [u8; 4] = self.buf.get(self.pos + 4..self.pos + 8).and_then(|s| s.try_into().ok()).unwrap_or_default();
            let data = size - header;
            let handled = match (level, &name) {
                (Level::Top, b"ftyp" | b"moov" | b"mdat") | (Level::Moov, b"mvhd" | b"trak" | b"cmov") | (Level::Trak, b"tkhd" | b"mdia") | (Level::Mdia, b"mdhd" | b"hdlr" | b"minf") => true,
                (Level::Minf, b"vmhd" | b"smhd" | b"dinf" | b"stbl") | (Level::Stbl, b"stsd" | b"stts" | b"stss" | b"ctts" | b"stsc" | b"stsz" | b"stco" | b"co64") => true,
                _ => false,
            };
            if !handled { self.next(size); continue }
            self.next(header);
            if let Flow::Declined = self.handle(&name, data)? { return Ok(Flow::Declined) }
        }
        Ok(Flow::Done)
    }

    fn handle(&mut self, name: &[u8; 4], size: u64) -> Step {
        match name {
            b"ftyp" => self.ftyp(size),
            b"moov" => self.moov(size),
            b"mdat" => self.mdat(size),
            b"mvhd" => self.mvhd(size),
            b"trak" => self.read_trak(size),
            b"cmov" => Err(self.err("mp4 compressed moov atom (cmov) is not supported")),
            b"tkhd" => self.tkhd(size),
            b"mdhd" => self.mdhd(size),
            b"mdia" | b"minf" | b"stbl" => {
                let (slot, level) = match name { b"mdia" => (MDIA, Level::Mdia), b"minf" => (MINF, Level::Minf), _ => (STBL, Level::Stbl) };
                if self.trak().out[slot].is_some() { return Err(self.in_name(&format!("duplicate mp4 {} atom", String::from_utf8_lossy(name)))) }
                self.trak().out[slot] = Some(Part::new(atom(name, 0, &[])));
                self.read_atom(level, size)
            }
            b"hdlr" | b"dinf" | b"vmhd" | b"smhd" => self.whole(name, size),
            _ => self.table(name, size),
        }
    }

    fn ftyp(&mut self, size: u64) -> Step {
        if size > 1024 || self.pos as u64 + size > self.buf.len() as u64 { return Err(self.err(&format!("mp4 ftyp atom is too large:{size}"))) }
        if self.ftyp.is_some() { return Err(self.in_name("duplicate mp4 ftyp atom")) }
        self.ftyp = Some(atom(b"ftyp", 8 + size, &self.data(size)?));
        self.next(size);
        Ok(Flow::Done)
    }

    fn moov(&mut self, size: u64) -> Step {
        let no_mdat = self.mdat.is_none();
        if no_mdat && self.asked.start == 0 && self.asked.length == 0 { return Ok(Flow::Declined) }
        if self.moov { return Err(self.in_name("duplicate mp4 moov atom")) }
        if size > self.buffer_size {
            if size > self.asked.max_buffer_size { return Err(self.err(&format!("mp4 moov atom is too large:{size}, you may want to increase mp4_max_buffer_size"))) }
            (self.buf, self.pos) = (Vec::new(), 0);
            self.buffer_size = size + if no_mdat { EXCESS as u64 } else { 0 };
        }
        self.read(size as usize)?;
        self.moov = true;
        let step = self.read_atom(Level::Moov, size);
        if no_mdat {
            self.buffer_size = EXCESS as u64;
            if self.pos + EXCESS > self.buf.len() { (self.buf, self.pos) = (Vec::new(), 0) } else { self.buf.drain(..self.pos); self.pos = 0 }
        } else {
            self.offset = self.end;
        }
        step
    }

    fn mdat(&mut self, size: u64) -> Step {
        if self.mdat.is_some() { return Err(self.in_name("duplicate mp4 mdat atom")) }
        self.mdat = Some(self.offset + size);
        if self.traks.is_empty() { self.next(size) } else { self.offset = self.end }
        Ok(Flow::Done)
    }

    fn mvhd(&mut self, size: u64) -> Step {
        if self.mvhd.is_some() { return Err(self.in_name("duplicate mp4 mvhd atom")) }
        if size < 100 { return Err(self.err("mp4 mvhd atom too small")) }
        let mut d = self.data(size)?;
        let v1 = d[0] != 0;
        if v1 && size < 112 { return Err(self.err("mp4 mvhd atom too small")) }
        let (timescale, mut duration) = if v1 { (g32(&d, 20), g64(&d, 24)) } else { (g32(&d, 12), u64::from(g32(&d, 16))) };
        self.timescale = timescale;
        let start = self.asked.start.wrapping_mul(u64::from(timescale)) / 1000;
        if duration < start { return Err(self.err("mp4 start time exceeds file duration")) }
        duration -= start;
        if self.asked.length > 0 { duration = duration.min(self.asked.length.wrapping_mul(u64::from(timescale)) / 1000) }
        if v1 { s64(&mut d, 24, duration) } else { s32(&mut d, 16, duration as u32) }
        self.mvhd = Some(atom(b"mvhd", 8 + size, &d));
        self.next(size);
        Ok(Flow::Done)
    }

    fn read_trak(&mut self, size: u64) -> Step {
        let mut trak = Trak::default();
        trak.out[TRAK] = Some(Part::new(atom(b"trak", 0, &[])));
        self.traks.push(trak);
        let (pos, offset) = (self.pos, self.offset + size);
        let step = self.read_atom(Level::Trak, size)?;
        if let Flow::Declined = step {
            self.traks.pop();
            self.pos = (pos + size as usize).min(self.buf.len());
            self.offset = offset;
        }
        Ok(Flow::Done)
    }

    fn crop(&self, mut duration: u64, timescale: u32) -> Option<u64> {
        let start = self.asked.start.wrapping_mul(u64::from(timescale)) / 1000;
        if duration <= start { return None }
        duration -= start;
        if self.asked.length > 0 { duration = duration.min(self.asked.length.wrapping_mul(u64::from(timescale)) / 1000) }
        Some(duration)
    }

    fn tkhd(&mut self, size: u64) -> Step {
        if size < 84 { return Err(self.err("mp4 tkhd atom too small")) }
        let mut d = self.data(size)?;
        let v1 = d[0] != 0;
        if v1 && size < 96 { return Err(self.err("mp4 tkhd atom too small")) }
        let duration = if v1 { g64(&d, 28) } else { u64::from(g32(&d, 20)) };
        let Some(duration) = self.crop(duration, self.timescale) else { return Ok(Flow::Declined) };
        if self.trak().out[TKHD].is_some() { return Err(self.in_name("duplicate mp4 tkhd atom")) }
        if v1 { s64(&mut d, 28, duration) } else { s32(&mut d, 20, duration as u32) }
        let trak = self.trak();
        (trak.tkhd_size, trak.movie_duration) = (8 + size, duration);
        trak.out[TKHD] = Some(Part::new(atom(b"tkhd", 8 + size, &d)));
        self.next(size);
        Ok(Flow::Done)
    }

    fn mdhd(&mut self, size: u64) -> Step {
        if size < 24 { return Err(self.err("mp4 mdhd atom too small")) }
        let d = self.data(size)?;
        let v1 = d[0] != 0;
        if v1 && size < 36 { return Err(self.err("mp4 mdhd atom too small")) }
        let (timescale, duration) = if v1 { (g32(&d, 20), g64(&d, 24)) } else { (g32(&d, 12), u64::from(g32(&d, 16))) };
        let Some(duration) = self.crop(duration, timescale) else { return Ok(Flow::Declined) };
        if self.trak().out[MDHD].is_some() { return Err(self.in_name("duplicate mp4 mdhd atom")) }
        let trak = self.trak();
        (trak.mdhd_size, trak.timescale, trak.duration) = (8 + size, timescale, duration);
        trak.out[MDHD] = Some(Part::new(atom(b"mdhd", 8 + size, &d)));
        self.next(size);
        Ok(Flow::Done)
    }

    fn whole(&mut self, name: &[u8; 4], size: u64) -> Step {
        let d = self.data(size)?;
        let slot = match name { b"hdlr" => HDLR, b"dinf" => DINF, b"vmhd" => VMHD, _ => SMHD };
        let taken = if slot == VMHD || slot == SMHD { self.trak().out[VMHD].is_some() || self.trak().out[SMHD].is_some() } else { self.trak().out[slot].is_some() };
        if taken {
            let name = if slot == VMHD || slot == SMHD { "vmhd/smhd".into() } else { String::from_utf8_lossy(name).into_owned() };
            return Err(self.in_name(&format!("duplicate mp4 {name} atom")));
        }
        let trak = self.trak();
        let atom_size = 8 + size;
        match slot { HDLR => trak.hdlr_size = atom_size, DINF => trak.dinf_size += atom_size, VMHD => trak.vmhd_size += atom_size, _ => trak.smhd_size += atom_size }
        trak.out[slot] = Some(Part::new(atom(name, atom_size, &d)));
        self.next(size);
        Ok(Flow::Done)
    }

    fn table(&mut self, name: &[u8; 4], size: u64) -> Step {
        let label = String::from_utf8_lossy(name).into_owned();
        let small = self.err(&format!("mp4 {label} atom too small"));
        let head = if name == b"stsz" { 12 } else { 8 };
        if size < if name == b"stsd" { 16 } else { head } { return Err(small) }
        let d = self.data(size)?;
        if name == b"stsd" {
            if self.trak().out[STSD].is_some() { return Err(self.in_name("duplicate mp4 stsd atom")) }
            let trak = self.trak();
            trak.out[STSD] = Some(Part::new(atom(b"stsd", 8 + size, &d)));
            trak.size += 8 + size;
            self.next(size);
            return Ok(Flow::Done);
        }
        let entries = g32(&d, head as usize - 4);
        let (slot, width) = match name { b"stts" => (STTS, 8), b"stss" => (STSS, 4), b"ctts" => (CTTS, 8), b"stsc" => (STSC, 12), b"stsz" => (STSZ, 4), b"stco" => (STCO, 4), _ => (CO64, 8) };
        let fits = head + u64::from(entries) * width <= size;
        let early = matches!(slot, STTS | STSC | STCO | CO64);
        if early && !fits { return Err(small) }
        let out = &self.traks.last().expect("in a trak").out;
        let taken = if slot == STCO || slot == CO64 { out[STCO].is_some() || out[CO64].is_some() } else { out[slot].is_some() };
        if taken {
            let name = if slot == STCO || slot == CO64 { "stco/co64".into() } else { label.clone() };
            return Err(self.in_name(&format!("duplicate mp4 {name} atom")));
        }
        let uniform = slot == STSZ && g32(&d, 4) != 0;
        if !early && !fits && !uniform { return Err(small) }
        let trak = self.traks.last_mut().expect("in a trak");
        match slot { STTS => trak.stts_n = entries, STSS => trak.stss_n = entries, CTTS => trak.ctts_n = entries, STSC => trak.stsc_n = entries, STSZ => trak.stsz_n = entries, _ => trak.chunks = entries }
        let mut header = atom(name, 8 + size, &d[..head as usize]);
        if uniform {
            trak.size += 8 + size;
        } else {
            let table = d[head as usize..(head + u64::from(entries) * width) as usize].to_vec();
            trak.out[if slot == STSC { STSC_DATA } else { slot + 1 }] = Some(Part::new(table));
            s32(&mut header, 0, 0);
        }
        trak.out[slot] = Some(Part::new(header));
        self.next(size);
        Ok(Flow::Done)
    }

    fn process(&mut self) -> Result<Option<Cut>, String> {
        let end = self.end;
        if let Flow::Declined = self.read_atom(Level::Top, end)? { return Ok(None) }
        if self.traks.is_empty() { return Err(self.in_name("no mp4 trak atoms were found")) }
        let Some(mdat_last) = self.mdat else { return Err(self.in_name("no mp4 mdat atom was found")) };
        let ctx = Ctx { name: self.name, start: self.asked.start, length: self.asked.length, end, mdat_last, key_frame: self.asked.start_key_frame };
        let mut moov_size = self.mvhd.as_ref().map_or(0, |m| m.len() as u64);
        let (mut start_offset, mut end_offset) = (end, 0);
        for trak in &mut self.traks {
            ctx.update(trak)?;
            moov_size += trak.size;
            start_offset = start_offset.min(trak.start_offset);
            end_offset = end_offset.max(trak.end_offset);
        }
        if end_offset <= start_offset { return Err(self.in_name("no data between start time and end time")) }
        moov_size += 8;
        if start_offset >= mdat_last { return Err(self.in_name("start time is out mp4 mdat atom")) }
        let data = end_offset - start_offset;
        let mut mdat = Vec::with_capacity(16);
        if data > u64::from(u32::MAX) - 8 {
            mdat.extend_from_slice(&1u32.to_be_bytes());
            mdat.extend_from_slice(b"mdat");
            mdat.extend_from_slice(&(16 + data).to_be_bytes());
        } else {
            mdat = atom(b"mdat", 8 + data, &[]);
        }
        let ftyp_size = self.ftyp.as_ref().map_or(0, |f| f.len() as u64);
        let adjustment = (ftyp_size + moov_size + mdat.len() as u64).wrapping_sub(start_offset);
        let mut head = self.ftyp.take().unwrap_or_default();
        head.extend_from_slice(&atom(b"moov", moov_size, &[]));
        head.extend(self.mvhd.take().unwrap_or_default());
        for trak in &mut self.traks {
            if let Some(co64) = &mut trak.out[CO64_DATA] {
                for at in (co64.pos..co64.last).step_by(8) { let v = g64(&co64.b, at); s64(&mut co64.b, at, v.wrapping_add(adjustment)) }
            } else if let Some(stco) = &mut trak.out[STCO_DATA] {
                for at in (stco.pos..stco.last).step_by(4) { let v = g32(&stco.b, at); s32(&mut stco.b, at, v.wrapping_add(adjustment as u32)) }
            }
            for part in trak.out.iter().flatten() { head.extend_from_slice(&part.b[part.pos..part.last]) }
        }
        head.extend_from_slice(&mdat);
        Ok(Some(Cut { head, data: (start_offset, end_offset) }))
    }
}

struct Ctx<'a> {
    name: &'a str,
    start: u64,
    length: u64,
    end: u64,
    mdat_last: u64,
    key_frame: bool,
}

fn size_header(trak: &mut Trak, slot: usize, size: u64) {
    if let Some(p) = &mut trak.out[slot] { s32(&mut p.b, 0, size as u32) }
}

fn entries_header(trak: &mut Trak, slot: usize, at: usize, size: u64, entries: u32) {
    if let Some(p) = &mut trak.out[slot] { s32(&mut p.b, 0, size as u32); s32(&mut p.b, at, entries) }
}

impl Ctx<'_> {
    fn in_name(&self, msg: &str) -> String { format!("{msg} in \"{}\"", self.name) }

    fn update(&self, trak: &mut Trak) -> Result<(), String> {
        self.stts(trak)?;
        self.stss(trak)?;
        self.ctts(trak);
        self.stsc(trak)?;
        self.stsz(trak)?;
        if trak.out[CO64_DATA].is_some() { self.chunks(trak, true)? } else { self.chunks(trak, false)? }
        trak.size += 8;
        size_header(trak, STBL, trak.size);
        trak.size += 8 + trak.vmhd_size + trak.smhd_size + trak.dinf_size;
        size_header(trak, MINF, trak.size);
        let duration = trak.duration;
        if let Some(mdhd) = &mut trak.out[MDHD] {
            if mdhd.b[8] == 0 { s32(&mut mdhd.b, 24, duration as u32) } else { s64(&mut mdhd.b, 32, duration) }
            trak.size += trak.mdhd_size;
        }
        trak.size += trak.hdlr_size;
        trak.size += 8;
        size_header(trak, MDIA, trak.size);
        trak.size += trak.tkhd_size;
        if trak.prefix != 0 {
            trak.out[EDTS] = Some(Part::new(atom(b"edts", 44, &[])));
            let mut elst = atom(b"elst", 36, &[1, 0, 0, 0, 0, 0, 0, 1]);
            elst.extend_from_slice(&trak.movie_duration.to_be_bytes());
            elst.extend_from_slice(&trak.prefix.to_be_bytes());
            elst.extend_from_slice(&[0, 1, 0, 0]);
            trak.out[ELST] = Some(Part::new(elst));
            trak.size += 44;
        }
        trak.size += 8;
        size_header(trak, TRAK, trak.size);
        Ok(())
    }

    fn stts(&self, trak: &mut Trak) -> Result<(), String> {
        if trak.out[STTS_DATA].is_none() { return Err(self.in_name("no mp4 stts atoms were found")) }
        self.crop_stts(trak, true)?;
        self.crop_stts(trak, false)?;
        let size = 16 + trak.out[STTS_DATA].as_ref().map_or(0, Part::len);
        trak.size += size;
        entries_header(trak, STTS, 12, size, trak.stts_n);
        Ok(())
    }

    fn crop_stts(&self, trak: &mut Trak, start: bool) -> Result<(), String> {
        let sec = if start { self.start } else if self.length > 0 { self.length } else { return Ok(()) };
        let mut time = sec.wrapping_mul(u64::from(trak.timescale)) / 1000 + trak.prefix;
        let mut entries = trak.stts_n;
        let mut sample = 0u64;
        let (from, last) = trak.out[STTS_DATA].as_ref().map(|d| (d.pos, d.last)).unwrap_or_default();
        let mut at = from;
        let (mut count, mut duration, mut rest) = (0u32, 0u32, 0u32);
        let mut found = false;
        while at < last {
            let d = &trak.out[STTS_DATA].as_ref().expect("stts").b;
            (count, duration) = (g32(d, at), g32(d, at + 4));
            if time < u64::from(count) * u64::from(duration) {
                sample += time / u64::from(duration);
                rest = (time / u64::from(duration)) as u32;
                found = true;
                break;
            }
            sample += u64::from(count);
            time -= u64::from(count) * u64::from(duration);
            entries = entries.wrapping_sub(1);
            at += 8;
        }
        if !found {
            if start { return Err(self.in_name("start time is out mp4 stts samples")) }
            trak.end_sample = trak.start_sample + sample;
            return Ok(());
        }
        if start {
            let mut key_prefix = self.key_frame(trak, sample as u32)?;
            sample -= u64::from(key_prefix);
            let d = &mut trak.out[STTS_DATA].as_mut().expect("stts").b;
            while rest < key_prefix {
                trak.prefix += u64::from(rest.wrapping_mul(duration));
                key_prefix -= rest;
                at -= 8;
                entries = entries.wrapping_add(1);
                (count, duration) = (g32(d, at), g32(d, at + 4));
                rest = count;
            }
            trak.prefix += u64::from(key_prefix.wrapping_mul(duration));
            trak.duration += trak.prefix;
            rest -= key_prefix;
            s32(d, at, count.wrapping_sub(rest));
            trak.out[STTS_DATA].as_mut().expect("stts").pos = at;
            trak.stts_n = entries;
            trak.start_sample = sample;
        } else {
            let d = trak.out[STTS_DATA].as_mut().expect("stts");
            s32(&mut d.b, at, rest);
            d.last = at + 8;
            trak.stts_n = trak.stts_n.wrapping_sub(entries.wrapping_sub(1));
            trak.end_sample = trak.start_sample + sample;
        }
        Ok(())
    }

    fn key_frame(&self, trak: &Trak, sample: u32) -> Result<u32, String> {
        let Some(d) = trak.out[STSS_DATA].as_ref().filter(|_| self.key_frame) else { return Ok(0) };
        let sample = sample.wrapping_add(1);
        let mut prefix = 0;
        for at in (d.pos..d.last).step_by(4) {
            let s = g32(&d.b, at);
            if s == 0 { return Err(self.in_name("zero sync sample")) }
            if s > sample { break }
            prefix = sample - s;
        }
        Ok(prefix)
    }

    fn stss(&self, trak: &mut Trak) -> Result<(), String> {
        if trak.out[STSS_DATA].is_none() { return Ok(()) }
        Self::crop_stss(trak, true, self.length);
        Self::crop_stss(trak, false, self.length);
        let first = trak.start_sample as u32;
        let size = 16 + trak.out[STSS_DATA].as_ref().map_or(0, Part::len);
        if trak.stss_n != 0 {
            let d = trak.out[STSS_DATA].as_mut().expect("stss");
            for at in (d.pos..d.last).step_by(4) { let v = g32(&d.b, at); s32(&mut d.b, at, v.wrapping_sub(first)) }
        } else {
            trak.out[STSS_DATA] = None;
        }
        trak.size += size;
        entries_header(trak, STSS, 12, size, trak.stss_n);
        Ok(())
    }

    fn crop_stss(trak: &mut Trak, start: bool, length: u64) {
        let first = if start { trak.start_sample + 1 } else if length > 0 { trak.end_sample + 1 } else { return } as u32;
        let mut entries = trak.stss_n;
        let d = trak.out[STSS_DATA].as_mut().expect("stss");
        let mut at = d.pos;
        while at < d.last && g32(&d.b, at) < first {
            entries = entries.wrapping_sub(1);
            at += 4;
        }
        if start { d.pos = at; trak.stss_n = entries } else { d.last = at; trak.stss_n = trak.stss_n.wrapping_sub(entries) }
    }

    fn ctts(&self, trak: &mut Trak) {
        if trak.out[CTTS_DATA].is_none() { return }
        self.crop_ctts(trak, true);
        self.crop_ctts(trak, false);
        if trak.ctts_n == 0 {
            (trak.out[CTTS], trak.out[CTTS_DATA]) = (None, None);
            return;
        }
        let size = 16 + trak.out[CTTS_DATA].as_ref().map_or(0, Part::len);
        trak.size += size;
        entries_header(trak, CTTS, 12, size, trak.ctts_n);
    }

    fn crop_ctts(&self, trak: &mut Trak, start: bool) {
        let mut sample = if start { trak.start_sample + 1 } else if self.length > 0 { trak.end_sample.wrapping_sub(trak.start_sample).wrapping_add(1) } else { return } as u32;
        let mut entries = trak.ctts_n;
        let d = trak.out[CTTS_DATA].as_mut().expect("ctts");
        let mut at = d.pos;
        while at < d.last {
            let count = g32(&d.b, at);
            if sample <= count {
                let rest = sample - 1;
                if start {
                    s32(&mut d.b, at, count - rest);
                    d.pos = at;
                    trak.ctts_n = entries;
                } else {
                    s32(&mut d.b, at, rest);
                    d.last = at + 8;
                    trak.ctts_n = trak.ctts_n.wrapping_sub(entries.wrapping_sub(1));
                }
                return;
            }
            sample -= count;
            entries = entries.wrapping_sub(1);
            at += 8;
        }
        if start { d.pos = d.last; trak.ctts_n = 0 }
    }

    fn stsc(&self, trak: &mut Trak) -> Result<(), String> {
        if trak.out[STSC_DATA].is_none() { return Err(self.in_name("no mp4 stsc atoms were found")) }
        if trak.stsc_n == 0 { return Err(self.in_name("zero number of entries in stsc atom")) }
        self.crop_stsc(trak, true)?;
        self.crop_stsc(trak, false)?;
        let first = trak.start_chunk as u32;
        let d = trak.out[STSC_DATA].as_mut().expect("stsc");
        for at in (d.pos..d.last).step_by(12) { let v = g32(&d.b, at); s32(&mut d.b, at, v.wrapping_sub(first)) }
        let size = 16 + u64::from(trak.stsc_n) * 12;
        trak.size += size;
        entries_header(trak, STSC, 12, size, trak.stsc_n);
        Ok(())
    }

    fn crop_stsc(&self, trak: &mut Trak, start: bool) -> Result<(), String> {
        let mut entries = u64::from(trak.stsc_n.wrapping_sub(1));
        let mut sample: u32;
        if start {
            sample = trak.start_sample as u32;
        } else if self.length > 0 {
            sample = trak.end_sample.wrapping_sub(trak.start_sample) as u32;
            if let Some(first) = &mut trak.out[STSC_START] {
                let mut samples = g32(&first.b, 4);
                entries = entries.wrapping_sub(1);
                if samples > sample {
                    samples = sample;
                    s32(&mut first.b, 4, samples);
                }
                sample -= samples;
            }
        } else {
            return Ok(());
        }
        let chunks = trak.chunks;
        let d = trak.out[STSC_DATA].as_mut().expect("stsc");
        let mut at = d.pos;
        let (mut chunk, mut samples, mut id) = (g32(&d.b, at), g32(&d.b, at + 4), g32(&d.b, at + 8));
        let mut prev_samples = 0;
        at += 12;
        let mut next_chunk;
        let mut found = false;
        while at < d.last {
            next_chunk = g32(&d.b, at);
            if next_chunk < chunk { return Err(self.in_name("unordered mp4 stsc chunks")) }
            let n = u64::from(next_chunk - chunk) * u64::from(samples);
            if u64::from(sample) < n { found = true; break }
            sample -= n as u32;
            if next_chunk > chunk { prev_samples = samples }
            (chunk, samples, id) = (next_chunk, g32(&d.b, at + 4), g32(&d.b, at + 8));
            entries = entries.wrapping_sub(1);
            at += 12;
        }
        if found {
            next_chunk = g32(&d.b, at);
        } else {
            next_chunk = chunks.wrapping_add(1);
            if next_chunk < chunk { return Err(self.in_name("unordered mp4 stsc chunks")) }
            let n = u64::from(next_chunk - chunk) * u64::from(samples);
            if u64::from(sample) > n { return Err(self.in_name(&format!("{} time is out mp4 stsc chunks", if start { "start" } else { "end" }))) }
        }
        entries = entries.wrapping_add(1);
        at -= 12;
        if samples == 0 { return Err(self.in_name("zero number of samples")) }
        if chunk == 0 { return Err(self.in_name("zero chunk")) }
        let target_chunk = u64::from(chunk - 1) + u64::from(sample / samples);
        let chunk_samples = u64::from(sample % samples);
        if start {
            d.pos = at;
            trak.stsc_n = entries as u32;
            trak.start_chunk = target_chunk;
            trak.start_chunk_samples = chunk_samples;
            s32(&mut d.b, at, (target_chunk + 1) as u32);
            samples -= chunk_samples as u32;
        } else {
            if sample != 0 {
                d.last = at + 12;
                trak.stsc_n = trak.stsc_n.wrapping_sub(entries.wrapping_sub(1) as u32);
                trak.end_chunk_samples = u64::from(samples);
            } else {
                d.last = at;
                trak.stsc_n = trak.stsc_n.wrapping_sub(entries as u32);
                trak.end_chunk_samples = u64::from(prev_samples);
            }
            if chunk_samples != 0 {
                trak.end_chunk = target_chunk + 1;
                trak.end_chunk_samples = chunk_samples;
            } else {
                trak.end_chunk = target_chunk;
            }
            samples = chunk_samples as u32;
            next_chunk = chunk.wrapping_add(1);
        }
        if chunk_samples != 0 && u64::from(next_chunk).wrapping_sub(target_chunk) == 2 {
            s32(&mut d.b, at + 4, samples);
        } else if chunk_samples != 0 && start {
            let mut first = 1u32.to_be_bytes().to_vec();
            first.extend_from_slice(&samples.to_be_bytes());
            first.extend_from_slice(&id.to_be_bytes());
            s32(&mut d.b, at, (trak.start_chunk + 2) as u32);
            trak.out[STSC_START] = Some(Part::new(first));
            trak.stsc_n = trak.stsc_n.wrapping_add(1);
        } else if chunk_samples != 0 {
            let mut last = (trak.end_chunk.wrapping_sub(trak.start_chunk) as u32).to_be_bytes().to_vec();
            last.extend_from_slice(&samples.to_be_bytes());
            last.extend_from_slice(&id.to_be_bytes());
            trak.out[STSC_END] = Some(Part::new(last));
            trak.stsc_n = trak.stsc_n.wrapping_add(1);
        }
        Ok(())
    }

    fn stsz(&self, trak: &mut Trak) -> Result<(), String> {
        let Some(d) = trak.out[STSZ_DATA].as_mut() else { return Ok(()) };
        let mut entries = u64::from(trak.stsz_n);
        if trak.start_sample >= entries { return Err(self.in_name("start time is out mp4 stsz samples")) }
        entries -= trak.start_sample;
        d.pos += trak.start_sample as usize * 4;
        let from = d.pos.saturating_sub(trak.start_chunk_samples as usize * 4);
        trak.start_chunk_samples_size += (from..d.pos).step_by(4).map(|at| u64::from(g32(&d.b, at))).sum::<u64>();
        if trak.start_chunk_samples_size > self.end { return Err(self.in_name("too large mp4 start samples size")) }
        if self.length > 0 {
            if trak.end_sample.wrapping_sub(trak.start_sample) > entries { return Err(self.in_name("end time is out mp4 stsz samples")) }
            entries = trak.end_sample - trak.start_sample;
            d.last = d.pos + entries as usize * 4;
            let from = d.last.saturating_sub(trak.end_chunk_samples as usize * 4);
            trak.end_chunk_samples_size += (from..d.last).step_by(4).map(|at| u64::from(g32(&d.b, at))).sum::<u64>();
            if trak.end_chunk_samples_size > self.end { return Err(self.in_name("too large mp4 end samples size")) }
        }
        let size = 20 + d.len();
        trak.size += size;
        entries_header(trak, STSZ, 16, size, entries as u32);
        Ok(())
    }

    fn chunks(&self, trak: &mut Trak, wide: bool) -> Result<(), String> {
        let (slot, width, label) = if wide { (CO64, 8, "co64") } else { (STCO, 4, "stco") };
        let Some(d) = trak.out[slot + 1].as_mut() else { return Err(self.in_name(&format!("no mp4 {label} atoms were found"))) };
        if trak.start_chunk >= u64::from(trak.chunks) { return Err(self.in_name(&format!("start time is out mp4 {label} chunks"))) }
        let get = |b: &[u8], at: usize| if wide { g64(b, at) } else { u64::from(g32(b, at)) };
        let too_large = |offset: u64, size: u64| offset > self.end.wrapping_sub(size) || !wide && offset + size > u64::from(u32::MAX);
        d.pos += trak.start_chunk as usize * width;
        let (offset, size) = (get(&d.b, d.pos), trak.start_chunk_samples_size);
        if too_large(offset, size) { return Err(self.in_name("too large chunk offset")) }
        trak.start_offset = offset + size;
        if wide { s64(&mut d.b, d.pos, trak.start_offset) } else { s32(&mut d.b, d.pos, trak.start_offset as u32) }
        let entries;
        if self.length > 0 {
            if trak.end_chunk > u64::from(trak.chunks) { return Err(self.in_name(&format!("end time is out mp4 {label} chunks"))) }
            entries = trak.end_chunk.wrapping_sub(trak.start_chunk) as u32;
            d.last = d.pos + entries as usize * width;
            if d.last > d.b.len() { return Err(self.in_name(&format!("end time is out mp4 {label} chunks"))) }
            if entries != 0 {
                let (offset, size) = (get(&d.b, d.last - width), trak.end_chunk_samples_size);
                if too_large(offset, size) { return Err(self.in_name("too large chunk offset")) }
                trak.end_offset = offset + size;
            }
        } else {
            entries = trak.chunks - trak.start_chunk as u32;
            trak.end_offset = self.mdat_last;
        }
        if entries == 0 { (trak.start_offset, trak.end_offset) = (self.end, 0) }
        let size = 16 + d.len();
        trak.size += size;
        entries_header(trak, slot, 12, size, entries);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(name: &[u8; 4], body: &[u8]) -> Vec<u8> { atom(name, 8 + body.len() as u64, body) }

    fn table(name: &[u8; 4], extra: &[u32], entries: &[u32], per: usize) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0];
        extra.iter().for_each(|e| b.extend_from_slice(&e.to_be_bytes()));
        b.extend_from_slice(&((entries.len() / per) as u32).to_be_bytes());
        entries.iter().for_each(|e| b.extend_from_slice(&e.to_be_bytes()));
        full(name, &b)
    }

    fn movie(samples: u32) -> Vec<u8> { movie_with(samples, &[], &[]) }

    fn movie_with(samples: u32, stbl_tail: &[u8], moov_tail: &[u8]) -> Vec<u8> {
        let ftyp = full(b"ftyp", b"isom\0\0\0\0");
        let mdat_at = ftyp.len() as u32 + 8;
        let mut mvhd = vec![0u8; 100];
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&(samples * 1000).to_be_bytes());
        let mut tkhd = vec![0u8; 84];
        tkhd[20..24].copy_from_slice(&(samples * 1000).to_be_bytes());
        let mut mdhd = vec![0u8; 24];
        mdhd[12..16].copy_from_slice(&10u32.to_be_bytes());
        mdhd[16..20].copy_from_slice(&(samples * 10).to_be_bytes());
        let chunks = samples.div_ceil(2);
        let stbl = [
            table(b"stsd", &[], &[0, 0], 1),
            table(b"stts", &[], &[samples, 10], 2),
            table(b"stss", &[], &(1..=samples).step_by(3).collect::<Vec<_>>(), 1),
            table(b"stsc", &[], &[1, 2, 1], 3),
            table(b"stsz", &[0], &vec![10; samples as usize], 1),
            table(b"stco", &[], &(0..chunks).map(|c| mdat_at + c * 20).collect::<Vec<_>>(), 1),
            stbl_tail.to_vec(),
        ].concat();
        let minf = [full(b"vmhd", &[0; 12]), full(b"stbl", &stbl)].concat();
        let mdia = [full(b"mdhd", &mdhd), full(b"hdlr", &[0; 25]), full(b"minf", &minf)].concat();
        let trak = [full(b"tkhd", &tkhd), full(b"mdia", &mdia)].concat();
        let moov = [full(b"mvhd", &mvhd), full(b"trak", &trak), moov_tail.to_vec()].concat();
        let data: Vec<u8> = (0..samples * 10).map(|i| (i / 10) as u8).collect();
        [ftyp, full(b"mdat", &data), full(b"moov", &moov)].concat()
    }

    fn cut_of(bytes: &[u8], start: u64, length: u64) -> Result<Option<Cut>, String> {
        let path = std::env::temp_dir().join(format!("twinx-mp4-{}-{start}-{length}-{}", std::process::id(), bytes.len()));
        std::fs::write(&path, bytes).unwrap();
        let file = File::open(&path).unwrap();
        let asked = Asked { start, length, buffer_size: 512 << 10, max_buffer_size: 10 << 20, start_key_frame: false };
        let got = cut(&file, bytes.len() as u64, "t.mp4", &asked);
        std::fs::remove_file(&path).unwrap();
        got
    }

    fn find(b: &[u8], name: &[u8; 4]) -> usize { b.windows(4).position(|w| w == name).unwrap() - 4 }

    #[test]
    fn atofp_takes_milliseconds_and_ignores_further_digits() {
        assert_eq!(atofp("7.1", 3), Some(7100));
        assert_eq!(atofp("2", 3), Some(2000));
        assert_eq!(atofp("0.12345", 3), Some(123));
        assert_eq!(atofp("", 3), None);
        assert_eq!(atofp("1.2.3", 3), None);
        assert_eq!(atofp("1a", 3), None);
        assert_eq!(atofp("99999999999999999999", 3), None);
    }

    #[test]
    fn a_start_and_end_cut_the_samples_and_offsets() {
        let file = movie(10);
        let cut = cut_of(&file, 3000, 4000).unwrap().unwrap();
        let first = 16 + 8 + 30;
        assert_eq!(cut.data, (first as u64, first as u64 + 40));
        let head = &cut.head;
        let moov = find(head, b"moov");
        assert_eq!(g32(head, moov) as usize, head.len() - moov - 8);
        let mvhd = find(head, b"mvhd");
        assert_eq!(g32(head, mvhd + 8 + 16), 4000);
        let stts = find(head, b"stts");
        assert_eq!((g32(head, stts + 12), g32(head, stts + 16), g32(head, stts + 20)), (1, 4, 10));
        let stsz = find(head, b"stsz");
        assert_eq!(g32(head, stsz + 16), 4);
        let stco = find(head, b"stco");
        assert_eq!(g32(head, stco + 12), 3);
        assert_eq!(g32(head, stco + 16) as usize, head.len());
        let stss = find(head, b"stss");
        assert_eq!((g32(head, stss + 12), g32(head, stss + 16), g32(head, stss + 20)), (2, 1, 4));
        let stsc = find(head, b"stsc");
        assert_eq!(g32(head, stsc + 12), 3);
        assert_eq!(&head[head.len() - 8..], &[&48u32.to_be_bytes()[..], b"mdat"].concat()[..]);
    }

    #[test]
    fn moov_before_mdat_or_no_cut_sends_the_whole_file() {
        let file = movie(4);
        let mdat = find(&file, b"mdat");
        let moov = find(&file, b"moov");
        let ftyp = &file[..mdat];
        let swapped = [ftyp, &file[moov..], &file[mdat..moov]].concat();
        assert_eq!(cut_of(&swapped, 0, 0), Ok(None));
        assert!(cut_of(&file, 0, 0).unwrap().is_some());
    }

    #[test]
    fn a_start_beyond_the_file_is_refused() {
        assert_eq!(cut_of(&movie(4), 5000, 0), Err("\"t.mp4\" mp4 start time exceeds file duration".into()));
        assert_eq!(cut_of(b"\0\0\0\x04mdat", 1000, 0), Err("\"t.mp4\" mp4 atom is too small:4".into()));
    }

    #[test]
    fn an_atom_header_cut_by_its_parent_end_is_refused() {
        let truncated = Err("\"t.mp4\" mp4 atom is truncated".to_string());
        for tail in [&b"\0"[..], b"\0\0", b"\0\0\0"] {
            assert_eq!(cut_of(&movie_with(4, tail, &[]), 1000, 0), truncated);
            assert_eq!(cut_of(&movie_with(4, &[], tail), 1000, 1000), truncated);
            assert_eq!(cut_of(&movie_with(4, tail, &[]), 0, 1000), truncated);
        }
        assert_eq!(cut_of(&movie_with(4, &[], b"\0\0\0\x01mdat\0\0\0\0"), 1000, 0), truncated);
        assert_eq!(cut_of(&movie_with(4, &[], b"\0\0\0\x10free\0\0\0\0"), 1000, 0), Err("\"t.mp4\" mp4 atom too large:16".into()));
        assert!(cut_of(&movie_with(4, &[], b"\0\0\0\x08free"), 1000, 0).unwrap().is_some());
    }
}
