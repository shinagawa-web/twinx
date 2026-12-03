use std::cell::Cell;
use std::net::{SocketAddr, UdpSocket};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::{Notify, mpsc, watch};

use crate::conf::Config;
use crate::h2::{Ended, Fields, Part, integer, unhuffman, write_integer};
use crate::http::{Busy, Origin};

const DATA: u64 = 0;
const HEADERS: u64 = 1;
const SETTINGS: u64 = 4;
const GOAWAY: u64 = 7;
const CONTROL: u8 = 0;
const NO_ERROR: u32 = 0x100;
const INTERNAL_ERROR: u32 = 0x102;
const FRAME_UNEXPECTED: u32 = 0x105;
const DECOMPRESSION_FAILED: u32 = 0x200;

static SOCKETS: Mutex<Vec<(UdpSocket, SocketAddr)>> = Mutex::new(Vec::new());

static STATIC: [(&str, &str); 99] = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"),
    ("cookie", ""), ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""),
    ("last-modified", ""), ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""),
    (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"), (":method", "OPTIONS"),
    (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"), (":status", "103"),
    (":status", "200"), (":status", "304"), (":status", "404"), (":status", "503"), ("accept", "*/*"),
    ("accept", "application/dns-message"), ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"), ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"), ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"), ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"), ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"), ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"), ("content-type", "image/gif"), ("content-type", "image/jpeg"),
    ("content-type", "image/png"), ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"), ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"), ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"), ("vary", "accept-encoding"), ("vary", "origin"),
    ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"),
    (":status", "206"), (":status", "302"), (":status", "400"), (":status", "403"), (":status", "421"),
    (":status", "425"), (":status", "500"), ("accept-language", ""), ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"), ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"), ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"), ("access-control-request-method", "post"), ("alt-svc", "clear"),
    ("authorization", ""), ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""), ("origin", ""), ("purpose", "prefetch"),
    ("server", ""), ("timing-allow-origin", "*"), ("upgrade-insecure-requests", "1"), ("user-agent", ""),
    ("x-forwarded-for", ""), ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
];

pub fn bind(config: &Config) -> Result<(), String> {
    let mut addrs = Vec::new();
    for (addr, _) in config.servers.iter().flat_map(|s| &s.sockets).filter(|a| a.1) { if !addrs.contains(addr) { addrs.push(*addr) } }
    let mut sockets = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let get = |addr: SocketAddr| sockets.iter().find(|o| o.1 == addr).map_or_else(|| udp(addr), |o| o.0.try_clone());
    let bound = addrs.into_iter().map(|addr| get(addr).map(|s| (s, addr)).map_err(|e| format!("bind() to {addr} failed ({e})"))).collect::<Result<Vec<_>, _>>()?;
    *sockets = bound;
    Ok(())
}

fn udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() { socket.set_only_v6(true)?; }
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

pub fn serve(config: &Arc<Config>) -> Vec<tokio::task::JoinHandle<()>> {
    let sockets: Vec<_> = SOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().filter_map(|(s, a)| Some((s.try_clone().ok()?, *a))).collect();
    sockets.into_iter().filter_map(|(socket, addr)| {
        let endpoint = endpoint(config, socket, addr)?;
        Some(tokio::task::spawn_local(accept(config.clone(), endpoint, addr)))
    }).collect()
}

fn endpoint(config: &Config, socket: UdpSocket, addr: SocketAddr) -> Option<quinn::Endpoint> {
    let tls = config.servers.iter().filter(|s| s.sockets.contains(&(addr, true))).find_map(|s| s.tls.as_ref()?.quic())?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).ok()?;
    let server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    socket.set_nonblocking(true).ok()?;
    quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(server), socket, Arc::new(quinn::TokioRuntime)).ok()
}

async fn accept(config: Arc<Config>, endpoint: quinn::Endpoint, addr: SocketAddr) {
    while let Some(incoming) = endpoint.accept().await {
        crate::shm::count(crate::shm::Stat::Accepted);
        crate::shm::count(crate::shm::Stat::Handled);
        tokio::task::spawn_local(connection(config.clone(), incoming, addr, Busy::new()));
    }
}

struct Active { count: Cell<usize>, done: Notify }

async fn connection(config: Arc<Config>, incoming: quinn::Incoming, listen: SocketAddr, _busy: Busy) {
    let Ok(conn) = incoming.await else { return };
    let peer = conn.remote_address();
    let local = conn.local_ip().filter(|_| listen.ip().is_unspecified()).map_or(listen, |ip| SocketAddr::new(ip, listen.port()));
    let server_name = conn.handshake_data().and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok()).and_then(|d| d.server_name).unwrap_or_default();
    let session = crate::tls::Session { protocol: "TLSv1.3".into(), server_name, alpn: "h3".into(), ..crate::tls::Session::default() };
    let addrs: crate::h2::Addrs = (listen, local, (peer, crate::shm::connection_number()), Some(Arc::new(session)));
    let Ok(mut control) = conn.open_uni().await else { return };
    let mut settings = vec![CONTROL];
    frame(&mut settings, SETTINGS, &[]);
    if control.write_all(&settings).await.is_err() { return }
    let peers = conn.clone();
    tokio::task::spawn_local(async move {
        while let Ok(mut uni) = peers.accept_uni().await {
            tokio::task::spawn_local(async move { while let Ok(Some(_)) = uni.read_chunk(usize::MAX, true).await {} });
        }
    });
    let (connected, active) = (Instant::now(), Rc::new(Active { count: Cell::new(0), done: Notify::new() }));
    let mut number = 0;
    loop {
        let accepted = tokio::select! {
            s = conn.accept_bi(), if !crate::http::shutting() => s,
            () = crate::http::SHUTDOWN.notified(), if !crate::http::shutting() => continue,
            () = std::future::ready(()), if crate::http::shutting() => break,
        };
        let Ok((send, recv)) = accepted else { return };
        number += 1;
        active.count.set(active.count.get() + 1);
        let (config, addrs, conn, active) = (config.clone(), addrs.clone(), conn.clone(), active.clone());
        tokio::task::spawn_local(async move {
            request(config, (send, recv), addrs, &conn, (connected, number)).await;
            active.count.set(active.count.get() - 1);
            active.done.notify_one();
        });
    }
    let mut goaway = Vec::new();
    let mut id = Vec::new();
    varint(&mut id, number * 4);
    frame(&mut goaway, GOAWAY, &id);
    let _ = control.write_all(&goaway).await;
    while active.count.get() > 0 { active.done.notified().await; }
    conn.close(NO_ERROR.into(), b"");
}

async fn request(config: Arc<Config>, (mut send, mut recv): (SendStream, RecvStream), addrs: crate::h2::Addrs, conn: &Connection, (connected, number): (Instant, u64)) {
    let mut buf = Vec::new();
    let block = loop {
        match read_frame(&mut recv, &mut buf).await {
            Some(Ok((HEADERS, block))) => break block,
            Some(Ok((DATA, _))) => return conn.close(FRAME_UNEXPECTED.into(), b""),
            Some(Ok(_)) => {}
            Some(Err(())) => return conn.close(FRAME_UNEXPECTED.into(), b""),
            None => return,
        }
    };
    let Ok(fields) = decode(&block) else { return conn.close(DECOMPRESSION_FAILED.into(), b"") };
    let ended = buf.is_empty() && finished(&mut recv, &mut buf).await;
    let head = crate::h2::request(fields.iter().map(|(n, v)| (&n[..], &v[..])), ended, b"HTTP/3.0");
    let (request, made, chunked) = match head {
        Some((mut head, length, made)) => {
            let chunked = !length && !ended;
            if chunked { head.extend_from_slice(b"transfer-encoding: chunked\r\n"); }
            head.extend_from_slice(b"\r\n");
            (head, made + usize::from(chunked), chunked)
        }
        None => (b"-\r\n\r\n".to_vec(), 0, false),
    };
    let (body, taker) = if ended { (None, None) } else { let (tx, rx) = mpsc::unbounded_channel(); (Some(tx), Some(rx)) };
    let origin = Origin { connected, number, made, length: block.len(), reading: None, held: Arc::default() };
    let (tx, mut rx) = mpsc::unbounded_channel::<Part>();
    let (taken, sent) = watch::channel(0);
    let exchanging = crate::h2::exchange(config, (request, encode), taker, addrs, origin, move |part| { let _ = tx.send(part); }, sent);
    let reading = async move {
        let Some(body) = body else { return };
        loop {
            match read_frame(&mut recv, &mut buf).await {
                Some(Ok((DATA, data))) if chunked && !data.is_empty() => { let _ = body.send([format!("{:x}\r\n", data.len()).as_bytes(), &data, b"\r\n"].concat()); }
                Some(Ok((DATA, data))) => { let _ = body.send(data); }
                Some(Ok(_)) => {}
                Some(Err(())) => return,
                None => break,
            }
        }
        if chunked { let _ = body.send(b"0\r\n\r\n".to_vec()); }
    };
    let writing = async move {
        while let Some(part) = rx.recv().await {
            let mut out = Vec::new();
            part.hints.iter().for_each(|hint| frame(&mut out, HEADERS, hint));
            if let Some((block, _)) = &part.head { frame(&mut out, HEADERS, block); }
            if !part.data.is_empty() { frame(&mut out, DATA, &part.data); }
            if let Some(Ended::Whole(trailers)) = part.ended.as_ref().filter(|e| matches!(e, Ended::Whole(t) if !t.is_empty())) {
                let mut block = vec![0, 0];
                trailers.iter().for_each(|(n, v)| literal(&mut block, n, v));
                frame(&mut out, HEADERS, &block);
            }
            if send.write_all(&out).await.is_err() { return }
            taken.send_modify(|t| *t += part.data.len());
            match part.ended {
                Some(Ended::Whole(_)) => { let _ = send.finish(); return }
                Some(Ended::Cut) => { let _ = send.reset(INTERNAL_ERROR.into()); return }
                None => {}
            }
        }
    };
    tokio::join!(exchanging, reading, writing);
}

async fn finished(recv: &mut RecvStream, buf: &mut Vec<u8>) -> bool {
    tokio::select! {
        biased;
        chunk = recv.read_chunk(usize::MAX, true) => match chunk {
            Ok(Some(chunk)) => { buf.extend_from_slice(&chunk.bytes); false }
            Ok(None) => true,
            Err(_) => false,
        },
        () = std::future::ready(()) => false,
    }
}

async fn read_frame(recv: &mut RecvStream, buf: &mut Vec<u8>) -> Option<Result<(u64, Vec<u8>), ()>> {
    loop {
        let mut at = 0;
        if let Some((kind, len)) = read_varint(buf, &mut at).zip(read_varint(buf, &mut at)) {
            let len = usize::try_from(len).map_err(|_| ()).ok()?;
            if buf.len() >= at + len {
                let payload = buf[at..at + len].to_vec();
                buf.drain(..at + len);
                return Some(Ok((kind, payload)));
            }
        }
        match recv.read_chunk(usize::MAX, true).await {
            Ok(Some(chunk)) => buf.extend_from_slice(&chunk.bytes),
            Ok(None) if buf.is_empty() => return None,
            _ => return Some(Err(())),
        }
    }
}

fn read_varint(buf: &[u8], at: &mut usize) -> Option<u64> {
    let first = *buf.get(*at)?;
    let len = 1 << (first >> 6);
    let bytes = buf.get(*at..*at + len)?;
    *at += len;
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |v, &b| v << 8 | u64::from(b)))
}

fn varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..64 => out.push(v as u8),
        64..16384 => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        16384..1_073_741_824 => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn frame(out: &mut Vec<u8>, kind: u64, payload: &[u8]) {
    varint(out, kind);
    varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn decode(block: &[u8]) -> Result<Fields, ()> {
    let length = block.len();
    let int = |at: &mut usize, bits: u8| if *at < length { integer(block, at, bits, length).map_err(|_| ()) } else { Err(()) };
    let string = |at: &mut usize, bits: u8, to: &mut Vec<u8>| -> Result<(), ()> {
        let huff = *block.get(*at).ok_or(())? & (1 << bits) != 0;
        let len = int(at, bits)?;
        let raw = block.get(*at..*at + len).ok_or(())?;
        *at += len;
        if !huff { to.extend_from_slice(raw); Ok(()) } else if unhuffman(raw, to) { Ok(()) } else { Err(()) }
    };
    let mut at = 0;
    if int(&mut at, 8)? != 0 { return Err(()) }
    int(&mut at, 7)?;
    let mut fields = Vec::new();
    while at < length {
        let first = block[at];
        let (mut name, mut value) = (Vec::new(), Vec::new());
        if first & 0xc0 == 0xc0 {
            let (n, v) = STATIC.get(int(&mut at, 6)?).ok_or(())?;
            (name, value) = (n.as_bytes().to_vec(), v.as_bytes().to_vec());
        } else if first & 0xd0 == 0x50 {
            name = STATIC.get(int(&mut at, 4)?).ok_or(())?.0.as_bytes().to_vec();
            string(&mut at, 7, &mut value)?;
        } else if first & 0xe0 == 0x20 {
            string(&mut at, 3, &mut name)?;
            string(&mut at, 7, &mut value)?;
        } else {
            return Err(());
        }
        fields.push((name, value));
    }
    Ok(fields)
}

fn encode(status: u16, headers: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = vec![0, 0, 0x5f, 0x09, 0x03];
    out.extend_from_slice(format!("{status:03}").as_bytes());
    headers.iter().for_each(|(n, v)| literal(&mut out, n, v));
    out
}

fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    write_integer(out, 0x20, 3, name.len());
    out.extend(name.iter().map(u8::to_ascii_lowercase));
    write_integer(out, 0, 7, value.len());
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for v in [0, 63, 64, 16383, 16384, 1 << 30, (1 << 62) - 1] {
            let mut out = Vec::new();
            varint(&mut out, v);
            assert_eq!(read_varint(&out, &mut 0), Some(v));
        }
        let mut out = Vec::new();
        varint(&mut out, 494_878_333);
        assert_eq!(out, [0x9d, 0x7f, 0x3e, 0x7d]);
        assert_eq!(read_varint(&[0x40], &mut 0), None);
    }

    #[test]
    fn field_sections() {
        let block = [&[0x00, 0x00, 0xd1, 0xd7, 0x51, 0x02, b'/', b'a', 0x50, 0x01, b'h'][..], &[0x23, b'x', b'-', b'a', 0x01, b'b'], &[0x2f, 0x05, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff, 0x01, b'1']].concat();
        let fields = decode(&block).unwrap();
        let text: Vec<String> = fields.iter().map(|(n, v)| format!("{}: {}", String::from_utf8_lossy(n), String::from_utf8_lossy(v))).collect();
        assert_eq!(text, [":method: GET", ":scheme: https", ":path: /a", ":authority: h", "x-a: b", "www.example.com: 1"]);
        assert!(decode(&[0x01, 0x00]).is_err());
        assert!(decode(&[0x00, 0x00, 0xff, 0x7f]).is_err());
        assert!(decode(&[0x00, 0x00, 0x10]).is_err());
        assert!(decode(&[0x00, 0x00, 0x51, 0x05, b'/']).is_err());
        let answer = encode(103, &[(b"Link", b"</a>")]);
        assert_eq!(decode(&answer).unwrap(), [(b":status".to_vec(), b"103".to_vec()), (b"link".to_vec(), b"</a>".to_vec())]);
        let long = encode(200, &[(b"x-a-long-name", &[b'v'; 200])]);
        assert_eq!(decode(&long).unwrap()[1], (b"x-a-long-name".to_vec(), vec![b'v'; 200]));
    }

    #[test]
    fn frames() {
        let mut out = Vec::new();
        frame(&mut out, HEADERS, b"abc");
        frame(&mut out, 0x21, &[0; 100]);
        assert_eq!(out[..5], [0x01, 0x03, b'a', b'b', b'c']);
        let mut at = 5;
        assert_eq!((read_varint(&out, &mut at), read_varint(&out, &mut at)), (Some(0x21), Some(100)));
    }
}
