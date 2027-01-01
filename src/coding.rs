use flate2::{Crc, Decompress, FlushDecompress, Status};
use libz_sys::{Z_FINISH as FINISH, Z_NO_FLUSH as NO_FLUSH, Z_SYNC_FLUSH as SYNC};

const BUFFER: usize = 4096;
const ALL: usize = 32 * BUFFER;
const NGINX_STATE: usize = 8192 + 16 + (1 << 17) + 131072 + (5 << 14);

#[derive(Debug)]
pub struct Coder { coding: Coding, out: Vec<u8>, ready: usize, taken: usize, begun: bool, flush: bool, to: Option<std::rc::Rc<crate::vars::Shared>> }

#[derive(Debug)]
enum Coding { Gzip(Gzip), Gunzip(Gunzip), Recode(Box<[u8; 256]>), Sub(Box<crate::sub::Streaming>), Chain(Box<Chain>) }

#[derive(Debug)]
struct Chain { first: Coder, second: Coder, all: Option<bool> }

struct Gzip { deflate: Deflate, crc: Crc, held: bool, filled: bool, postpone: usize, waiting: Option<Vec<u8>>, from: usize, no_buffer: bool, size: usize, number: usize }

impl std::fmt::Debug for Gzip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gzip").field("total_in", &self.deflate.total_in()).field("held", &self.held).finish()
    }
}

struct Deflate(Box<libz_sys::z_stream>);

unsafe impl Send for Deflate {}

unsafe extern "C" fn zalloc(_: libz_sys::voidpf, items: libz_sys::uInt, size: libz_sys::uInt) -> libz_sys::voidpf {
    unsafe { libc::calloc(items as usize, size as usize) }
}

unsafe extern "C" fn zfree(_: libz_sys::voidpf, address: libz_sys::voidpf) {
    unsafe { libc::free(address) }
}

fn keep_freed_memory() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| drop(std::hint::black_box(Vec::<u8>::with_capacity(NGINX_STATE))));
}

impl Deflate {
    fn new(level: i32, window: u8, memory: u8) -> Deflate {
        keep_freed_memory();
        let null: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut stream = Box::new(libz_sys::z_stream { next_in: null.cast(), avail_in: 0, total_in: 0, next_out: null.cast(), avail_out: 0, total_out: 0, msg: null.cast(), state: null.cast(), zalloc, zfree, opaque: null, data_type: 0, adler: 0, reserved: 0 });
        let size = std::mem::size_of::<libz_sys::z_stream>() as i32;
        let rc = unsafe { libz_sys::deflateInit2_(&mut *stream, level, libz_sys::Z_DEFLATED, -i32::from(window), i32::from(memory), libz_sys::Z_DEFAULT_STRATEGY, libz_sys::zlibVersion(), size) };
        assert_eq!(rc, libz_sys::Z_OK, "deflateInit2() failed: {rc}");
        Deflate(stream)
    }

    fn total_in(&self) -> u64 {
        self.0.total_in as u64
    }

    fn total_out(&self) -> u64 {
        self.0.total_out as u64
    }

    fn compress(&mut self, data: &[u8], out: &mut Vec<u8>, flush: i32, top: usize) -> Result<(i32, bool), String> {
        let len = out.len();
        out.resize(out.capacity().min(top).max(len), 0);
        let (stream, room) = (&mut *self.0, out.len() - len);
        (stream.next_in, stream.avail_in) = (data.as_ptr().cast_mut(), data.len().min(u32::MAX as usize) as u32);
        (stream.next_out, stream.avail_out) = (out[len..].as_mut_ptr(), room.min(u32::MAX as usize) as u32);
        let rc = unsafe { libz_sys::deflate(stream, flush) };
        let full = stream.avail_out == 0;
        out.truncate(len + room - stream.avail_out as usize);
        (stream.next_in, stream.avail_in, stream.next_out, stream.avail_out) = (std::ptr::null_mut(), 0, std::ptr::null_mut(), 0);
        match rc {
            libz_sys::Z_OK | libz_sys::Z_STREAM_END | libz_sys::Z_BUF_ERROR => Ok((rc, full)),
            _ => Err(format!("deflate() failed: {flush}, {rc}")),
        }
    }
}

impl Drop for Deflate {
    fn drop(&mut self) {
        unsafe { libz_sys::deflateEnd(&mut *self.0) };
    }
}

#[derive(Debug)]
struct Gunzip { inflate: Decompress, at: At, came: u32, flags: u8, extra: u32, last: u32, head: Crc, crc: Crc }

#[derive(Clone, Copy, Debug, PartialEq)]
enum At { Head, ExtraLength, Extra, Name, Comment, HeadSum, Data, Trailer, End }

impl Coder {
    #[cfg(test)]
    pub fn gzip(to: Option<std::rc::Rc<crate::vars::Shared>>) -> Coder {
        Coder::gzip_at(to, (1, 15, 8), None)
    }

    pub fn gzip_at(to: Option<std::rc::Rc<crate::vars::Shared>>, (level, mut window, mut memory): (u32, u8, u8), length: Option<u64>) -> Coder {
        if let Some(length) = length.filter(|n| *n > 0) {
            while (length as i64) < (1i64 << (window - 1)) - 262 { (window, memory) = (window - 1, memory.saturating_sub(1)); }
        }
        let out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 3];
        Coder { to, ..Coder::new(Coding::Gzip(Gzip { deflate: Deflate::new(level as i32, window, memory.max(1)), crc: Crc::new(), held: true, filled: false, postpone: 0, waiting: None, from: 0, no_buffer: false, size: BUFFER, number: ALL / BUFFER }), out) }
    }

    pub fn shaped(mut self, (postpone, no_buffer, (number, size)): (usize, bool, (usize, usize))) -> Coder {
        if let Coding::Gzip(gzip) = &mut self.coding {
            (gzip.postpone, gzip.no_buffer) = (postpone, no_buffer);
            if number > 0 && size > 0 { (gzip.number, gzip.size) = (number, size); }
            if postpone > 0 { gzip.waiting = Some(Vec::new()); }
        }
        self
    }

    pub fn gunzip() -> Coder {
        let gunzip = Gunzip { inflate: Decompress::new(false), at: At::Head, came: 0, flags: 0, extra: 0, last: 0, head: Crc::new(), crc: Crc::new() };
        Coder::new(Coding::Gunzip(gunzip), Vec::new())
    }

    pub fn recode(table: &[u8; 256]) -> Coder {
        Coder::new(Coding::Recode(Box::new(*table)), Vec::new())
    }

    pub fn sub(streaming: crate::sub::Streaming) -> Coder {
        Coder::new(Coding::Sub(Box::new(streaming)), Vec::new())
    }

    pub fn then(self, second: Coder) -> Coder {
        Coder::new(Coding::Chain(Box::new(Chain { first: self, second, all: None })), Vec::new())
    }

    fn new(coding: Coding, out: Vec<u8>) -> Coder {
        Coder { coding, out, ready: 0, taken: 0, begun: false, flush: false, to: None }
    }

    pub fn code(&mut self, data: &[u8], flush: bool, cut: bool) -> Result<bool, String> {
        if !self.begun { (self.begun, self.flush) = (true, flush); }
        let all = match &mut self.coding {
            Coding::Gzip(gzip) => {
                let flush = flush || cut;
                if let Some(waiting) = gzip.waiting.as_mut() {
                    if gzip.postpone > 0 && !flush && waiting.len() + data.len() <= gzip.postpone {
                        waiting.extend_from_slice(data);
                        (self.taken, self.begun, self.ready) = (0, false, 0);
                        return Ok(true)
                    }
                }
                if !gzip.started(&mut self.out)? {
                    self.ready = self.out.len() / gzip.size * gzip.size;
                    return Ok(false)
                }
                let sync = if flush && (gzip.held || !data.is_empty()) { SYNC } else { NO_FLUSH };
                let all = gzip.code(&mut self.out, data, &mut self.taken, sync)?;
                self.ready = if all && (flush || gzip.no_buffer) { self.out.len() } else { self.out.len() / gzip.size * gzip.size };
                all
            }
            Coding::Gunzip(gunzip) => {
                let all = gunzip.code(&mut self.out, data, &mut self.taken, &mut self.flush)?;
                self.ready = self.out.len();
                all
            }
            Coding::Recode(table) => {
                self.out.extend(data.iter().map(|&c| table[usize::from(c)]));
                self.ready = self.out.len();
                true
            }
            Coding::Sub(streaming) => {
                streaming.push(data, &mut self.out);
                self.ready = self.out.len();
                true
            }
            Coding::Chain(chain) => {
                let all = chain.code(&mut self.out, data, flush, cut)?;
                self.ready = self.out.len();
                all
            }
        };
        if all { (self.taken, self.begun) = (0, false); }
        Ok(all)
    }

    pub fn end(&mut self) -> Result<(), String> {
        match &mut self.coding {
            Coding::Gzip(gzip) => {
                let waiting = gzip.waiting.take().unwrap_or_default();
                gzip.code(&mut self.out, waiting.get(gzip.from..).unwrap_or_default(), &mut 0, FINISH)?;
                self.out.extend(gzip.crc.sum().to_le_bytes());
                self.out.extend(gzip.crc.amount().to_le_bytes());
                if let Some(to) = &self.to { *to.gzip.borrow_mut() = Some((gzip.deflate.total_in(), 10 + gzip.deflate.total_out() + 8)); }
            }
            Coding::Gunzip(gunzip) => if gunzip.at != At::End { return Err("inflate() returned -5 on response end".to_string()) },
            Coding::Recode(_) => {}
            Coding::Sub(streaming) => streaming.end(&mut self.out),
            Coding::Chain(chain) => chain.end(&mut self.out)?,
        }
        self.ready = self.out.len();
        Ok(())
    }

    pub fn ready(&self) -> &[u8] {
        &self.out[..self.ready]
    }

    pub fn let_go(&mut self) {
        if self.out.is_empty() { self.out = Vec::new(); }
        if let Coding::Chain(chain) = &mut self.coding {
            chain.first.let_go();
            chain.second.let_go();
        }
    }

    pub fn written(&mut self) {
        self.out.drain(..self.ready);
        self.ready = 0;
    }
}

impl Chain {
    fn code(&mut self, out: &mut Vec<u8>, data: &[u8], flush: bool, cut: bool) -> Result<bool, String> {
        loop {
            let first = match self.all { Some(all) => all, None => self.first.code(data, flush, cut)? };
            self.all = Some(first);
            let second = self.second.code(self.first.ready(), flush && first, cut && first)?;
            out.extend_from_slice(self.second.ready());
            self.second.written();
            if second {
                self.first.written();
                self.all = None;
                if first { return Ok(true) }
            }
            if !out.is_empty() { return Ok(false) }
        }
    }

    fn end(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        self.first.end()?;
        while !self.first.ready().is_empty() {
            let all = self.second.code(self.first.ready(), false, false)?;
            out.extend_from_slice(self.second.ready());
            self.second.written();
            if all { self.first.written(); }
        }
        self.second.end()?;
        out.extend_from_slice(self.second.ready());
        self.second.written();
        Ok(())
    }
}

pub fn member(data: &[u8], level: u32) -> Result<Vec<u8>, String> {
    let mut coder = Coder::gzip_at(None, (level, 15, 8), Some(data.len() as u64));
    coder.out[8] = match level { 1 => 4, 9 => 2, _ => 0 };
    if let Coding::Gzip(gzip) = &mut coder.coding { gzip.waiting = Some(data.to_vec()); }
    coder.end()?;
    Ok(coder.out)
}

fn grow(out: &mut Vec<u8>) {
    if out.len() == out.capacity() { out.reserve_exact(out.len().next_power_of_two().max(BUFFER / 2) * 2 - out.len()); }
}

impl Gzip {
    fn started(&mut self, out: &mut Vec<u8>) -> Result<bool, String> {
        let Some(waiting) = self.waiting.take() else { return Ok(true) };
        self.postpone = 0;
        let mut from = self.from;
        let all = self.code(out, &waiting, &mut from, NO_FLUSH)?;
        if all { self.from = 0; } else { (self.waiting, self.from) = (Some(waiting), from); }
        Ok(all)
    }

    fn code(&mut self, out: &mut Vec<u8>, data: &[u8], taken: &mut usize, flush: i32) -> Result<bool, String> {
        let end = flush == FINISH;
        let top = if end { usize::MAX } else { self.number.saturating_mul(self.size) };
        loop {
            if out.len() >= top { return Ok(false) }
            grow(out);
            let before = self.deflate.total_in();
            let (status, full) = self.deflate.compress(&data[*taken..], out, flush, top)?;
            let used = (self.deflate.total_in() - before) as usize;
            self.crc.update(&data[*taken..*taken + used]);
            *taken += used;
            self.held |= used > 0;
            let filled = std::mem::replace(&mut self.filled, full);
            let all = !self.filled && *taken == data.len() && (!filled || flush == NO_FLUSH);
            if all && flush == SYNC { self.held = false; }
            if status == libz_sys::Z_STREAM_END || all && !end { return Ok(true) }
        }
    }
}

impl Gunzip {
    fn code(&mut self, out: &mut Vec<u8>, data: &[u8], taken: &mut usize, flush: &mut bool) -> Result<bool, String> {
        let malformed = |flush: bool| format!("inflate() failed: {}, -3", if flush { 2 } else { 0 });
        loop {
            if out.len() >= ALL { return Ok(false) }
            if self.at == At::Data {
                grow(out);
                let (before, made) = (self.inflate.total_in(), out.len());
                let status = self.inflate.decompress_vec(&data[*taken..], out, FlushDecompress::None).map_err(|_| malformed(*flush))?;
                let used = (self.inflate.total_in() - before) as usize;
                self.crc.update(&out[made..]);
                *taken += used;
                if status == Status::StreamEnd { self.next(At::Trailer); } else if used == 0 && out.len() == made { return Ok(true) }
                continue;
            }
            let Some(&c) = data.get(*taken) else { return Ok(true) };
            if self.at == At::End {
                if std::mem::take(flush) { return Ok(false) }
                self.inflate.reset(false);
                (self.at, self.came) = (At::Head, 0);
                self.head.reset();
                self.crc.reset();
            }
            *taken += 1;
            if !self.byte(c) { return Err(malformed(*flush)) }
        }
    }

    fn byte(&mut self, c: u8) -> bool {
        use At::*;
        if ![HeadSum, Trailer].contains(&self.at) { self.head.update(&[c]); }
        self.last = self.last >> 8 | u32::from(c) << 24;
        self.came = self.came.wrapping_add(1);
        match (self.at, self.came) {
            (Head, 2) => self.last >> 16 == 0x8b1f,
            (Head, 4) => {
                self.flags = c;
                self.last >> 16 & 0xe0ff == 8
            }
            (Head, 10) => self.next(ExtraLength),
            (ExtraLength, 2) => {
                self.extra = self.last >> 16;
                self.next(if self.extra == 0 { Name } else { Extra })
            }
            (Extra, n) if n == self.extra => self.next(Name),
            (Name, _) if c == 0 => self.next(Comment),
            (Comment, _) if c == 0 => self.next(HeadSum),
            (HeadSum, 2) => self.last >> 16 == self.head.sum() & 0xffff && self.next(Data),
            (Trailer, 4) => self.last == self.crc.sum(),
            (Trailer, 8) => self.last == self.crc.amount() && self.next(End),
            _ => true,
        }
    }

    fn next(&mut self, at: At) -> bool {
        let (flag, after) = match at { At::ExtraLength => (4, At::Name), At::Name => (8, At::Comment), At::Comment => (16, At::HeadSum), At::HeadSum => (2, At::Data), _ => (0, at) };
        if flag > 0 && self.flags & flag == 0 { return self.next(after) }
        (self.at, self.came) = (at, 0);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        (0..n).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        }).collect()
    }

    fn text(n: usize) -> Vec<u8> {
        let mut text = Vec::new();
        for c in noise(n / 8 + 1) { let _ = writeln!(text, "line {:>3}", c); }
        text.truncate(n);
        text
    }

    fn gzipped(data: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    }

    fn coded(coder: &mut Coder, data: &[u8], flush: bool) -> Result<Vec<Vec<u8>>, String> {
        let mut parts = Vec::new();
        loop {
            let all = coder.code(data, flush, false)?;
            assert!(coder.ready().len() <= ALL && coder.out.capacity() <= ALL);
            if !coder.ready().is_empty() { parts.push(coder.ready().to_vec()); }
            coder.written();
            if all { return Ok(parts) }
        }
    }

    #[test]
    fn coders_follow_each_other() {
        let mut table: [u8; 256] = std::array::from_fn(|n| n as u8);
        table[usize::from(b'l')] = b'L';
        let plain = text(600_000);
        let wanted: Vec<u8> = plain.iter().map(|&c| table[usize::from(c)]).collect();
        for (postpone, flush) in [(0, false), (0, true), (1 << 20, false)] {
            let mut coder = Coder::recode(&table).then(Coder::gzip(None).shaped((postpone, false, (0, 0))));
            let mut out: Vec<u8> = plain.chunks(200_000).flat_map(|c| coded(&mut coder, c, flush).unwrap().concat()).collect();
            out.extend(ended(&mut coder));
            let mut got = Vec::new();
            flate2::read::GzDecoder::new(&out[..]).read_to_end(&mut got).unwrap();
            assert!(got == wanted);
        }
        let mut coder = Coder::gunzip().then(Coder::recode(&table));
        let mut out = coded(&mut coder, &gzipped(&plain), false).unwrap().concat();
        out.extend(ended(&mut coder));
        assert!(out == wanted);
        let mut coder = Coder::gunzip().then(Coder::recode(&table));
        coded(&mut coder, &gzipped(&plain)[..1000], false).unwrap();
        assert!(coder.end().is_err());
    }

    fn ended(coder: &mut Coder) -> Vec<u8> {
        coder.end().unwrap();
        coder.ready().to_vec()
    }

    fn so_far(gz: &[u8]) -> Vec<u8> {
        let (mut plain, mut inflate) = (Vec::with_capacity(1 << 20), Decompress::new(false));
        inflate.decompress_vec(&gz[10..], &mut plain, FlushDecompress::None).unwrap();
        plain
    }

    #[test]
    fn gzip_window_and_hash_set_how_far_repeats_are_found() {
        let block: Vec<u8> = noise(2000).iter().map(|b| b'a' + b % 26).collect();
        let data = block.repeat(10);
        let size = |deflate: (u32, u8, u8), length: Option<u64>| {
            let mut coder = Coder::gzip_at(None, deflate, length);
            let mut all = coded(&mut coder, &data, false).unwrap().concat();
            all.extend(ended(&mut coder));
            let mut got = Vec::new();
            flate2::read::GzDecoder::new(&all[..]).read_to_end(&mut got).unwrap();
            assert_eq!(got, data);
            all.len()
        };
        let default = size((1, 15, 8), None);
        assert!(default < 4000, "{default}");
        assert!(size((1, 9, 8), None) > 8000);
        assert!(size((1, 15, 8), Some(data.len() as u64)) == default);
        assert!(size((1, 15, 8), Some(100)) > 8000);
        assert!(size((1, 15, 1), None) > default);
    }

    #[test]
    fn gzip_takes_no_new_memory_from_the_kernel_for_each_answer() {
        let faults = || {
            let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
            stat.rsplit(')').next().unwrap().split_whitespace().nth(7).unwrap().parse::<usize>().unwrap()
        };
        let data = text(65536);
        let answer = || {
            let mut coder = Coder::gzip_at(None, (1, 15, 8), Some(data.len() as u64));
            coder.code(&data, false, false).unwrap();
            coder.end().unwrap();
        };
        for _ in 0..5 { answer(); }
        let before = faults();
        for _ in 0..50 { answer(); }
        let came = faults() - before;
        assert!(came < 500, "{came}");
    }

    #[test]
    fn gzip_goes_on_when_a_buffer_is_full_or_flushed() {
        let mut coder = Coder::gzip(None);
        let mut all = coded(&mut coder, b"", true).unwrap().concat();
        assert_eq!(all, [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 3, 0, 0, 0, 0xff, 0xff]);
        assert!(coded(&mut coder, b"", true).unwrap().is_empty());
        let mut plain = Vec::new();
        for part in [&b"data: 1\n\n"[..], b"data: 2\n\n", &text(3000), &noise(3000), &text(50000), &noise(50000)] {
            let came = coded(&mut coder, part, true).unwrap().concat();
            assert!(came.ends_with(&[0, 0, 0xff, 0xff]), "{came:?}");
            all.extend(came);
            plain.extend(part);
            assert_eq!(so_far(&all), plain);
            assert!(coded(&mut coder, b"", true).unwrap().is_empty());
        }
        all.extend(ended(&mut coder));
        let mut got = Vec::new();
        flate2::read::GzDecoder::new(&all[..]).read_to_end(&mut got).unwrap();
        assert_eq!(got, plain);

        for data in [Vec::new(), text(90), text(400_000), noise(400_000)] {
            for size in [1000, 20000, 400_000] {
                let (mut coder, mut all) = (Coder::gzip(None), Vec::new());
                for part in data.chunks(size) {
                    for part in coded(&mut coder, part, false).unwrap() {
                        assert_eq!(part.len() % BUFFER, 0);
                        all.extend(part);
                    }
                }
                assert_eq!(all.is_empty(), data.len() < 1000, "{}", data.len());
                all.extend(ended(&mut coder));
                let mut got = Vec::new();
                flate2::read::GzDecoder::new(&all[..]).read_to_end(&mut got).unwrap();
                assert!(got == data, "{size}");
            }
        }
        assert_eq!(ended(&mut Coder::gzip(None)), [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut coder = Coder::gzip(None);
        assert!(coded(&mut coder, &text(90), false).unwrap().is_empty());
        assert_eq!(coder.code(&text(90), false, true), Ok(true));
        assert_eq!(so_far(coder.ready()), [text(90), text(90)].concat());
    }

    #[test]
    fn gzip_buffers_cut_what_goes_on() {
        let data = noise(400_000);
        for (number, size) in [(0, 0), (32, 4096), (1, 65536), (2, 4096), (3, 5000), (4, 1024)] {
            let (one, whole) = if number == 0 { (BUFFER, ALL) } else { (size, number * size) };
            for piece in [1000, 400_000] {
                let (mut coder, mut all) = (Coder::gzip(None).shaped((0, false, (number, size))), Vec::new());
                for part in data.chunks(piece) {
                    let parts = coded(&mut coder, part, false).unwrap();
                    if piece == data.len() { assert_eq!(parts[0].len(), whole, "{number} {size}"); }
                    for part in parts {
                        assert!(part.len() % one == 0 && part.len() <= whole, "{number} {size} {piece} {}", part.len());
                        all.extend(part);
                    }
                }
                assert!(all.len() > 300_000, "{number} {size} {piece}");
                all.extend(ended(&mut coder));
                let mut got = Vec::new();
                flate2::read::GzDecoder::new(&all[..]).read_to_end(&mut got).unwrap();
                assert!(got == data, "{number} {size} {piece}");
            }
        }
        let mut coder = Coder::gzip(None).shaped((0, false, (1, 65536)));
        assert_eq!(coded(&mut coder, &noise(30000), false).unwrap(), Vec::<Vec<u8>>::new());
        let parts = coded(&mut coder, &noise(1000), true).unwrap();
        assert!(parts.len() == 1 && parts[0].len() > 30000 && parts[0].len() < 65536);
    }

    #[test]
    fn gunzip_goes_on_at_once() {
        let mut coder = Coder::gunzip();
        let (one, two) = (gzipped(&text(90)), gzipped(&noise(20000)));
        let mut got = Vec::new();
        for c in &one[..40] { got.extend(coded(&mut coder, &[*c], false).unwrap().concat()); }
        assert!(!got.is_empty() && text(90).starts_with(&got));
        assert_eq!(coder.end().unwrap_err(), "inflate() returned -5 on response end");
        got.extend(coded(&mut coder, &[&one[40..], &two, &gzipped(b"")].concat(), false).unwrap().concat());
        assert!(got == [text(90), noise(20000)].concat());
        assert!(ended(&mut coder).is_empty());
        let mut coder = Coder::gunzip();
        let parts = coded(&mut coder, &[&one[..], &one, &one].concat(), true).unwrap();
        assert_eq!(parts, [text(90), [text(90), text(90)].concat()]);
        let mut coder = Coder::gunzip();
        assert_eq!((coder.code(&[&one[..], &one].concat(), false, true), coder.ready().len()), (Ok(true), 180));
        assert_eq!(Coder::gunzip().code(b"no", false, true).unwrap_err(), "inflate() failed: 0, -3");
        for flush in [false, true] {
            let mut coder = Coder::gunzip();
            let parts = coded(&mut coder, &gzipped(&vec![0; 10 << 20]), flush).unwrap();
            assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), vec![ALL; 80]);
            assert!(ended(&mut coder).is_empty());
        }
    }

    #[test]
    fn gunzip_takes_any_pieces() {
        let plain = [text(70000), noise(70000), vec![7; 70000]].concat();
        let gz = gzipped(&plain);
        let mut head = [&gz[..3], &[0x1f], &gz[4..10], b"\x03\0abc", b"name\0", b"comment\0"].concat();
        let mut sum = Crc::new();
        sum.update(&head);
        let sum = (sum.sum() as u16).to_le_bytes();
        head.extend(sum);
        let long = [&head[..], &gz[10..]].concat();
        for gz in [&gz, &long, &[&long[..], &gz].concat()] {
            let want = if gz.len() > long.len() { [&plain[..], &plain].concat() } else { plain.clone() };
            for size in [1, 7, 100, 4096, 65536, gz.len()] {
                let (mut coder, mut got) = (Coder::gunzip(), Vec::new());
                for part in gz.chunks(size) { got.extend(coded(&mut coder, part, size % 2 == 0).unwrap().concat()); }
                assert!(got == want, "{size}");
                assert!(ended(&mut coder).is_empty());
            }
            for n in [0, 1, 9, 10, 20, 30, 5000, gz.len() - 9, gz.len() - 1] {
                let mut coder = Coder::gunzip();
                coded(&mut coder, &gz[..n], false).unwrap();
                assert!(coder.end().is_err(), "{n}");
            }
        }
        let mut wrong = long.clone();
        wrong[head.len() - 1] ^= 1;
        assert_eq!(coded(&mut Coder::gunzip(), &wrong, false).unwrap_err(), "inflate() failed: 0, -3");
    }

    #[test]
    fn gunzip_fails_where_it_is_malformed() {
        let gz = gzipped(&text(90));
        let n = gz.len();
        let changed = |at: usize| { let mut gz = gz.clone(); gz[at] ^= 0xe0; gz };
        for (data, at) in [
            (b"this is not".to_vec(), 2), (changed(0), 2), (changed(1), 2), (changed(2), 4), (changed(3), 4),
            (changed(n - 8), n - 4), (changed(n - 5), n - 4), (changed(n - 4), n), (changed(n - 1), n),
            ([&gz[..], b"\0\0"].concat(), n + 2), ([&gz[..], b"more"].concat(), n + 2), ([&gz[..], &changed(2)].concat(), n + 4),
        ] {
            let mut coder = Coder::gunzip();
            let taken = data.iter().take_while(|c| coded(&mut coder, &[**c], false).is_ok()).count();
            assert_eq!(taken + 1, at, "{data:?}");
            let mut coder = Coder::gunzip();
            assert_eq!(coder.code(&data, false, false).unwrap_err(), "inflate() failed: 0, -3");
            assert!(coder.ready().is_empty());
            let mut coder = Coder::gunzip();
            let flushed = coder.code(&data, true, false);
            assert_eq!(flushed, if at > n { Ok(false) } else { Err("inflate() failed: 2, -3".to_string()) });
            assert_eq!(coder.ready(), if at > n { text(90) } else { Vec::new() });
            if at > n {
                coder.written();
                assert_eq!(coder.code(&data, true, false).unwrap_err(), "inflate() failed: 0, -3");
            }
        }
        let mut coder = Coder::gunzip();
        assert_eq!(coded(&mut coder, &[&gz[..], b"\0"].concat(), false).unwrap(), [text(90)]);
        assert!(coder.end().is_err());
        let mut coder = Coder::gunzip();
        let bomb = [gzipped(&vec![0; 300_000]), b"junk".to_vec()].concat();
        for _ in 0..2 {
            assert_eq!((coder.code(&bomb, false, false), coder.ready().len()), (Ok(false), ALL));
            coder.written();
        }
        assert!(coder.code(&bomb, false, false).is_err());
    }

    #[test]
    fn gunzip_fails_in_broken_data() {
        let head = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        let good = gzipped(&text(90));
        let block_type: &[u8] = &[7];
        let stored_length: &[u8] = &[1, 5, 0, 0, 0];
        let distance: &[u8] = &[3, 2, 0];
        for data in [block_type, stored_length, distance] {
            let broken = [&head[..], data].concat();
            for (data, before) in [(broken.clone(), Vec::new()), ([&good[..], &broken].concat(), text(90))] {
                for size in [1, data.len()] {
                    let (mut coder, mut got) = (Coder::gunzip(), Vec::new());
                    let failed = data.chunks(size).find_map(|part| match coded(&mut coder, part, false) {
                        Ok(parts) => { got.extend(parts.concat()); None }
                        Err(why) => Some(why),
                    });
                    assert_eq!(failed.as_deref(), Some("inflate() failed: 0, -3"), "{data:?}");
                    assert_eq!(got, if size == 1 { before.clone() } else { Vec::new() });
                }
            }
        }
    }

    #[test]
    fn gunzip_gives_what_came_before_the_end_of_a_truncated_answer() {
        let plain = text(5000);
        let gz = gzipped(&plain);
        for n in 1..gz.len() {
            let mut coder = Coder::gunzip();
            let got = coded(&mut coder, &gz[..n], false).unwrap().concat();
            assert!(plain.starts_with(&got) && (n < gz.len() - 8 || got == plain), "{n}");
            assert_eq!(coder.end().unwrap_err(), "inflate() returned -5 on response end", "{n}");
        }
    }
}
