use std::collections::VecDeque;

use crate::answer::{Answers, Reply};
use crate::hpack::Table;

pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

pub const END_STREAM: u8 = 1;
const ACK: u8 = 1;
pub const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const WITH_PRIORITY: u8 = 0x20;

const PROTOCOL_ERROR: u32 = 1;
const FLOW_CONTROL_ERROR: u32 = 3;
const FRAME_SIZE_ERROR: u32 = 6;
const COMPRESSION_ERROR: u32 = 9;
const ENHANCE_YOUR_CALM: u32 = 11;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_FRAME: usize = 16384;
const MAX_BLOCK: usize = 32 << 10;
const MAX_WAITING: usize = 128;
const MAX_WINDOW: i64 = (1 << 31) - 1;

pub fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, sid: u32, payload: &[u8]) {
    let mut head = [0; 9];
    head[..4].copy_from_slice(&((payload.len() as u32) << 8 | u32::from(kind)).to_be_bytes());
    head[4] = flags;
    head[5..].copy_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(payload);
}

fn number(p: &[u8]) -> u32 {
    p.iter().take(4).fold(0, |n, &b| n << 8 | u32::from(b))
}

pub struct Session {
    input: Vec<u8>,
    table: Table,
    begun: bool,
    last_sid: u32,
    window: i64,
    initial: i64,
    block: Option<(u32, Vec<u8>)>,
    waiting: VecDeque<(u32, Reply)>,
}

impl Session {
    pub fn new() -> Self {
        Session {
            input: Vec::new(),
            table: Table::new(),
            begun: false,
            last_sid: 0,
            window: 65535,
            initial: 65535,
            block: None,
            waiting: VecDeque::new(),
        }
    }

    pub fn read(&mut self, data: &[u8], out: &mut Vec<u8>, answers: &Answers) -> bool {
        let done = if self.input.is_empty() {
            self.frames(data, out, answers).map(|used| self.input.extend_from_slice(&data[used..]))
        } else {
            let mut input = std::mem::take(&mut self.input);
            input.extend_from_slice(data);
            self.frames(&input, out, answers).map(|used| {
                input.drain(..used);
                self.input = input;
            })
        };
        if let Err(code) = done {
            let payload = (u64::from(self.last_sid) << 32 | u64::from(code)).to_be_bytes();
            frame(out, GOAWAY, 0, 0, &payload);
        }
        done.is_ok()
    }

    fn frames(&mut self, data: &[u8], out: &mut Vec<u8>, answers: &Answers) -> Result<usize, u32> {
        let mut at = 0;
        if !self.begun {
            if data.len() < PREFACE.len() {
                return Ok(0);
            }
            if !data.starts_with(PREFACE) {
                return Err(PROTOCOL_ERROR);
            }
            at = PREFACE.len();
            self.begun = true;
            frame(out, SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 128, 0, 4, 0, 1, 0, 0, 0, 5, 0, 0xff, 0xff, 0xff]);
            frame(out, WINDOW_UPDATE, 0, 0, &((MAX_WINDOW - 65535) as u32).to_be_bytes());
        }
        while let Some(head) = data[at..].first_chunk::<9>() {
            let len = (number(head) >> 8) as usize;
            if len > MAX_FRAME {
                return Err(FRAME_SIZE_ERROR);
            }
            let Some(payload) = data[at + 9..].get(..len) else { break };
            self.frame(head[3], head[4], number(&head[5..]) & 0x7fff_ffff, payload, out, answers)?;
            at += 9 + len;
        }
        Ok(at)
    }

    fn frame(&mut self, kind: u8, flags: u8, sid: u32, p: &[u8], out: &mut Vec<u8>, answers: &Answers) -> Result<(), u32> {
        if let Some((asked, block)) = &mut self.block {
            if kind != CONTINUATION || sid != *asked {
                return Err(PROTOCOL_ERROR);
            }
            if block.len() + p.len() > MAX_BLOCK {
                return Err(ENHANCE_YOUR_CALM);
            }
            block.extend_from_slice(p);
            if flags & END_HEADERS == 0 {
                return Ok(());
            }
            let block = std::mem::take(block);
            self.block = None;
            return self.request(sid, &block, out, answers);
        }
        match kind {
            HEADERS => {
                if sid % 2 == 0 || sid <= self.last_sid || flags & END_STREAM == 0 {
                    return Err(PROTOCOL_ERROR);
                }
                self.last_sid = sid;
                let mut block = p;
                if flags & PADDED != 0 {
                    let (&pad, rest) = block.split_first().ok_or(FRAME_SIZE_ERROR)?;
                    block = rest.get(..rest.len().wrapping_sub(usize::from(pad))).ok_or(PROTOCOL_ERROR)?;
                }
                if flags & WITH_PRIORITY != 0 {
                    block = block.get(5..).ok_or(FRAME_SIZE_ERROR)?;
                }
                if flags & END_HEADERS == 0 {
                    self.block = Some((sid, block.to_vec()));
                    return Ok(());
                }
                self.request(sid, block, out, answers)
            }
            WINDOW_UPDATE => {
                if p.len() != 4 {
                    return Err(FRAME_SIZE_ERROR);
                }
                let more = i64::from(number(p) & 0x7fff_ffff);
                if more == 0 {
                    return Err(PROTOCOL_ERROR);
                }
                if sid == 0 {
                    self.window += more;
                    if self.window > MAX_WINDOW {
                        return Err(FLOW_CONTROL_ERROR);
                    }
                    self.bodies(out, answers);
                }
                Ok(())
            }
            SETTINGS => {
                if sid != 0 {
                    return Err(PROTOCOL_ERROR);
                }
                if p.len() % 6 != 0 || flags & ACK != 0 && !p.is_empty() {
                    return Err(FRAME_SIZE_ERROR);
                }
                if flags & ACK != 0 {
                    return Ok(());
                }
                for setting in p.chunks_exact(6) {
                    if setting[..2] == [0, 4] {
                        self.initial = i64::from(number(&setting[2..]));
                        if self.initial > MAX_WINDOW {
                            return Err(FLOW_CONTROL_ERROR);
                        }
                    }
                }
                frame(out, SETTINGS, ACK, 0, &[]);
                Ok(())
            }
            PING => {
                if p.len() != 8 {
                    return Err(FRAME_SIZE_ERROR);
                }
                if flags & ACK == 0 {
                    frame(out, PING, ACK, 0, p);
                }
                Ok(())
            }
            RST_STREAM => {
                self.waiting.retain(|w| w.0 != sid);
                Ok(())
            }
            DATA | PUSH_PROMISE | CONTINUATION => Err(PROTOCOL_ERROR),
            PRIORITY | GOAWAY => Ok(()),
            _ => Ok(()),
        }
    }

    fn request(&mut self, sid: u32, block: &[u8], out: &mut Vec<u8>, answers: &Answers) -> Result<(), u32> {
        let (mut reply, mut method, mut head) = (None, false, false);
        let decoded = self.table.decode(block, |name, value| match name {
            b":path" => {
                let path = value.split(|&b| b == b'?').next().unwrap_or_default();
                reply = Some(if path == b"/return" { Reply::Ok } else { Reply::NotFound });
            }
            b":method" => (method, head) = (true, value == b"HEAD"),
            _ => {}
        });
        decoded.map_err(|_| COMPRESSION_ERROR)?;
        let (Some(reply), true) = (reply, method) else { return Err(PROTOCOL_ERROR) };
        answers.head(out, sid, reply, head);
        if head {
            return Ok(());
        }
        if answers.length(reply) > self.initial {
            return Err(FLOW_CONTROL_ERROR);
        }
        if self.waiting.len() == MAX_WAITING {
            return Err(ENHANCE_YOUR_CALM);
        }
        if self.waiting.is_empty() && self.window >= answers.length(reply) {
            self.window -= answers.length(reply);
            answers.body(out, sid, reply);
        } else {
            self.waiting.push_back((sid, reply));
        }
        Ok(())
    }

    fn bodies(&mut self, out: &mut Vec<u8>, answers: &Answers) {
        while let Some(&(sid, reply)) = self.waiting.front() {
            let length = answers.length(reply);
            if length > self.window {
                return;
            }
            self.window -= length;
            self.waiting.pop_front();
            answers.body(out, sid, reply);
        }
    }
}
