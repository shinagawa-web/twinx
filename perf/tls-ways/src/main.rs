use std::fs::File;
use std::io::{ErrorKind, IoSliceMut, Read, Result, Seek, Write};
use std::sync::Arc;

use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rustls::crypto::ring as provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::ConnectionState;
use rustls::{CipherSuite, ConnectionTrafficSecrets, ServerConfig, ServerConnection};

const RECORD: usize = 16384;
const WIRE: usize = 5 + RECORD + 17;
const BODY: usize = 1 << 20;

struct Keys { key: LessSafeKey, iv: [u8; 12], seq: u64 }

impl Keys {
    fn new((seq, secrets): (u64, ConnectionTrafficSecrets)) -> Keys {
        let (alg, key, iv) = match &secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (&AES_128_GCM, key, iv),
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (&AES_256_GCM, key, iv),
            _ => panic!("another cipher"),
        };
        Keys { key: LessSafeKey::new(UnboundKey::new(alg, key.as_ref()).unwrap()), iv: iv.as_ref().try_into().unwrap(), seq }
    }

    fn nonce(&mut self) -> Nonce {
        let mut nonce = self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) { *n ^= s }
        self.seq += 1;
        Nonce::assume_unique_for_key(nonce)
    }

    fn seal(&mut self, record: &mut [u8]) {
        let inner = record.len() - 22;
        let head = [23, 3, 3, ((inner + 17) >> 8) as u8, (inner + 17) as u8];
        record[..5].copy_from_slice(&head);
        record[5 + inner] = 23;
        let nonce = self.nonce();
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::from(head), &mut record[5..6 + inner]).unwrap();
        record[6 + inner..].copy_from_slice(tag.as_ref());
    }

    fn open(&mut self, record: &mut [u8]) -> Vec<u8> {
        let head: [u8; 5] = record[..5].try_into().unwrap();
        let nonce = self.nonce();
        let plain = self.key.open_in_place(nonce, Aad::from(head), &mut record[5..]).unwrap();
        match plain.split_last() { Some((23, data)) => data.to_vec(), _ => Vec::new() }
    }
}

enum Tls {
    Buffered(ServerConnection),
    Unbuffered(UnbufferedServerConnection),
    InPlace(Keys, Keys),
}

struct Conn { tcp: TcpStream, tls: Option<Tls>, file: File, left: usize, head: bool, input: Vec<u8>, request: Vec<u8>, out: Vec<u8>, from: usize, to: usize }

struct Server { way: String, records: usize, plain: Vec<u8>, head: Vec<u8>, config: Arc<ServerConfig> }

fn blocked(e: &std::io::Error) -> bool { e.kind() == ErrorKind::WouldBlock }

impl Conn {
    fn flush(&mut self) -> Result<bool> {
        if let Some(Tls::Buffered(s)) = &mut self.tls {
            while s.wants_write() {
                match s.write_tls(&mut self.tcp) { Err(e) if blocked(&e) => return Ok(false), r => r? };
            }
        }
        while self.from < self.to {
            match self.tcp.write(&self.out[self.from..self.to]) { Err(e) if blocked(&e) => return Ok(false), r => self.from += r? }
        }
        (self.from, self.to) = (0, 0);
        Ok(true)
    }

    fn unbuffered(&mut self) -> Result<()> {
        let Some(Tls::Unbuffered(s)) = &mut self.tls else { return Ok(()) };
        loop {
            let status = s.process_tls_records(&mut self.input);
            let mut discard = status.discard;
            let more = match status.state.map_err(std::io::Error::other)? {
                ConnectionState::EncodeTlsData(mut e) => { self.to += e.encode(&mut self.out[self.to..]).map_err(std::io::Error::other)?; true }
                ConnectionState::TransmitTlsData(t) => { t.done(); true }
                ConnectionState::ReadTraffic(mut r) => {
                    while let Some(record) = r.next_record() {
                        let record = record.map_err(std::io::Error::other)?;
                        discard += record.discard;
                        self.request.extend_from_slice(record.payload);
                    }
                    true
                }
                _ => false,
            };
            self.input.drain(..discard);
            if !more { return Ok(()) }
        }
    }

    fn receive(&mut self) -> Result<bool> {
        let mut block = [0; 4096];
        loop {
            let got = match &mut self.tls {
                Some(Tls::Buffered(s)) => {
                    let got = match s.read_tls(&mut self.tcp) { Err(e) if blocked(&e) => return Ok(true), r => r? };
                    s.process_new_packets().map_err(std::io::Error::other)?;
                    while let Ok(n @ 1..) = s.reader().read(&mut block) { self.request.extend_from_slice(&block[..n]) }
                    got
                }
                _ => {
                    let got = match self.tcp.read(&mut block) { Err(e) if blocked(&e) => return Ok(true), r => r? };
                    self.input.extend_from_slice(&block[..got]);
                    got
                }
            };
            if got == 0 { return Ok(false) }
            self.unbuffered()?;
            if let Some(Tls::InPlace(_, open)) = &mut self.tls {
                while self.input.len() >= 5 {
                    let len = 5 + u16::from_be_bytes([self.input[3], self.input[4]]) as usize;
                    if self.input.len() < len { break }
                    let mut record: Vec<u8> = self.input.drain(..len).collect();
                    self.request.extend(open.open(&mut record));
                }
            }
            if !self.flush()? { return Ok(true) }
        }
    }

    fn send(&mut self, server: &mut Server) -> Result<()> {
        while self.flush()? {
            if self.left == 0 {
                if !self.request.ends_with(b"\r\n\r\n") { return Ok(()) }
                self.request.clear();
                self.file.rewind()?;
                (self.left, self.head) = (BODY, true);
                if server.way == "inplace" && let Some(Tls::Buffered(_)) = &self.tls {
                    let Some(Tls::Buffered(s)) = self.tls.take() else { unreachable!() };
                    let secrets = s.dangerous_extract_secrets().unwrap();
                    self.tls = Some(Tls::InPlace(Keys::new(secrets.tx), Keys::new(secrets.rx)));
                }
            }
            let size = self.left.min(server.records * RECORD);
            let head = std::mem::take(&mut self.head);
            match self.tls.as_mut().unwrap() {
                Tls::Buffered(s) => {
                    if head { s.writer().write_all(&server.head)? }
                    self.file.read_exact(&mut server.plain[..size])?;
                    s.writer().write_all(&server.plain[..size])?;
                }
                Tls::Unbuffered(s) => {
                    self.file.read_exact(&mut server.plain[..size])?;
                    let status = s.process_tls_records(&mut []);
                    let Ok(ConnectionState::WriteTraffic(mut w)) = status.state else { panic!("not ready to write") };
                    if head { self.to += w.encrypt(&server.head, &mut self.out[self.to..]).unwrap() }
                    self.to += w.encrypt(&server.plain[..size], &mut self.out[self.to..]).unwrap();
                }
                Tls::InPlace(seal, _) => {
                    if head {
                        self.to = server.head.len() + 22;
                        self.out[5..self.to - 17].copy_from_slice(&server.head);
                        seal.seal(&mut self.out[..self.to]);
                    }
                    let end = self.to + size / RECORD * WIRE;
                    let mut parts: Vec<_> = self.out[self.to..end].chunks_mut(WIRE).map(|r| IoSliceMut::new(&mut r[5..5 + RECORD])).collect();
                    assert_eq!(self.file.read_vectored(&mut parts)?, size);
                    for record in self.out[self.to..end].chunks_mut(WIRE) { seal.seal(record) }
                    self.to = end;
                }
            }
            self.left -= size;
        }
        Ok(())
    }

    fn step(&mut self, server: &mut Server) -> bool {
        self.flush().is_ok() && self.receive().is_ok_and(|open| open) && self.send(server).is_ok()
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let prefix = args.iter().skip_while(|a| *a != "-p").nth(1).expect("-p").clone();
    let conf = std::fs::read_to_string(format!("{prefix}conf/nginx.conf"))?;
    let after = |word: &str| conf.split_once(word).unwrap().1.split([' ', ';', '\n']).next().unwrap().to_string();
    let way = after(if prefix.ends_with("/base/") { "# base=" } else { "# twinx=" });
    let mut way = way.split('-');
    let (name, records, bits) = (way.next().unwrap(), way.next().unwrap().parse().unwrap(), way.next().unwrap());
    let mut p = provider::default_provider();
    let suite = if bits == "128" { CipherSuite::TLS13_AES_128_GCM_SHA256 } else { CipherSuite::TLS13_AES_256_GCM_SHA384 };
    p.cipher_suites.retain(|s| s.suite() == suite);
    let mut config = ServerConfig::builder_with_provider(Arc::new(p)).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from_pem_file(after("ssl_certificate ")).unwrap()], PrivateKeyDer::from_pem_file(after("ssl_certificate_key ")).unwrap()).unwrap();
    config.enable_secret_extraction = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {BODY}\r\nConnection: keep-alive\r\nAccept-Ranges: bytes\r\n\r\n");
    let mut server = Server { way: name.into(), records, plain: vec![0; records * RECORD], head: head.into(), config: Arc::new(config) };
    let mut listener = TcpListener::bind(after("listen ").parse().unwrap())?;
    let mut poll = Poll::new()?;
    poll.registry().register(&mut listener, Token(0), Interest::READABLE)?;
    let (mut conns, mut events): (Vec<Option<Conn>>, _) = (vec![None], Events::with_capacity(1024));
    loop {
        if let Err(e) = poll.poll(&mut events, None) && e.kind() != ErrorKind::Interrupted { return Err(e) }
        for event in &events {
            let at = event.token().0;
            if at > 0 {
                if conns[at].as_mut().is_some_and(|c| !c.step(&mut server)) { conns[at] = None }
                continue;
            }
            while let Ok((mut tcp, _)) = listener.accept() {
                tcp.set_nodelay(true)?;
                poll.registry().register(&mut tcp, Token(conns.len()), Interest::READABLE | Interest::WRITABLE)?;
                let tls = if name == "unbuffered" { Tls::Unbuffered(UnbufferedServerConnection::new(server.config.clone()).unwrap()) } else {
                    let mut s = ServerConnection::new(server.config.clone()).unwrap();
                    s.set_buffer_limit(None);
                    Tls::Buffered(s)
                };
                let file = File::open(format!("{prefix}html/static/1m.bin"))?;
                conns.push(Some(Conn { tcp, tls: Some(tls), file, left: 0, head: false, input: Vec::new(), request: Vec::new(), out: vec![0; records * WIRE + 8192], from: 0, to: 0 }));
            }
        }
    }
}
