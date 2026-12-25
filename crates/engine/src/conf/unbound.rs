use super::*;
use crate::addr::name_stand_in;

const TRIES: usize = 5;
const MAX_CLONES: usize = 1023;

#[derive(Debug, Clone, PartialEq)]
struct Bound {
    addr: Socket,
    udp: bool,
    bind: bool,
    ipv6only: bool,
    reuseport: bool,
}

impl Bound {
    fn wildcard(&self) -> bool {
        matches!(self.addr, Socket::Inet(a) if a.ip().is_unspecified())
    }

    fn port(&self) -> (u16, u8, bool) {
        match self.addr {
            Socket::Inet(a) => (a.port(), u8::from(a.is_ipv6()), self.udp),
            Socket::Unix(_) => (0, 2, self.udp),
        }
    }

    fn overlaps(&self, other: &Bound) -> bool {
        let (Socket::Inet(a), Socket::Inet(b)) = (&self.addr, &other.addr) else { return self.addr == other.addr };
        if self.udp || other.udp || a.port() != b.port() || self.reuseport && other.reuseport { return false }
        let covers = |wild: &Bound, a: &SocketAddr, b: &SocketAddr| wild.wildcard() && (a.is_ipv6() == b.is_ipv6() || a.is_ipv6() && !wild.ipv6only);
        a.ip().to_canonical() == b.ip().to_canonical() || covers(self, a, b) || covers(other, b, a)
    }
}

fn known(addr: &Socket) -> Option<Socket> {
    match addr {
        Socket::Inet(a) if addr.is_stand_in() => (Some(a.ip()) == name_stand_in("localhost")).then(|| Socket::from(SocketAddr::from(([127, 0, 0, 1], a.port())))),
        _ => Some(addr.clone()),
    }
}

fn own_sockets(listens: impl Iterator<Item = Bound>) -> Vec<Bound> {
    let mut ports: Vec<Vec<Bound>> = Vec::new();
    let mut places = HashMap::new();
    for mut l in listens {
        let Some(addr) = known(&l.addr) else { continue };
        l.addr = addr;
        let place = *places.entry(l.port()).or_insert(ports.len());
        if place == ports.len() { ports.push(Vec::new()) }
        match ports[place].iter_mut().find(|b| b.addr == l.addr) {
            None => ports[place].push(l),
            Some(b) => (b.bind, b.ipv6only, b.reuseport) = (b.bind || l.bind, b.ipv6only && l.ipv6only, b.reuseport || l.reuseport),
        }
    }
    for port in &mut ports {
        port.sort_by_key(|b| if b.wildcard() { 2 } else { u8::from(!b.bind) });
        if port.iter().any(Bound::wildcard) { port.retain(|b| b.bind || b.wildcard()) }
    }
    ports.into_iter().flatten().collect()
}

fn listened(addr: Socket, udp: bool, bind: bool, given: Option<&Listening>) -> Bound {
    let given = given.copied().unwrap_or_default();
    Bound { reuseport: given.reuseport && matches!(addr, Socket::Inet(_)), addr, udp, bind, ipv6only: !given.ipv6only_off }
}

pub fn bind_failures(main: &[Directive], Accepted { config, stream, mail, .. }: &Accepted, taken: &[u16]) -> Vec<String> {
    let mut sockets: Vec<Bound> = Vec::new();
    for d in main {
        match d.name.as_str() {
            "http" => sockets.extend(own_sockets(config.servers.iter().flat_map(|s| s.sockets.iter().filter(|(_, quic)| !quic).map(|(a, _)| {
                let given = Listening { ipv6only_off: s.ipv6only_off.contains(&(a.clone(), false)), reuseport: s.reuseport.contains(&(a.clone(), false)), ..Listening::default() };
                listened(a.clone(), false, s.binds.contains(a), Some(&given))
            })))),
            "stream" => sockets.extend(own_sockets(stream.iter().map(|s| &s.server).flat_map(|s| {
                let of = |udp: bool, listen: &[Socket], given: &[(Socket, Listening)]| listen.iter()
                    .map(|a| listened(a.clone(), udp, s.binds.contains(&(a.clone(), udp)), given.iter().find(|g| g.0 == *a).map(|g| &g.1))).collect::<Vec<_>>();
                of(false, &s.listen, &s.sockets).into_iter().chain(of(true, &s.udp_listen, &s.udp_sockets))
            }))),
            "mail" => sockets.extend(own_sockets(mail.iter().map(|s| &s.server).flat_map(|s| {
                s.listen.iter().map(|a| listened(Socket::from(*a), false, s.binds.contains(a), s.sockets.iter().find(|g| g.0 == *a).map(|g| &g.1)))
            }))),
            _ => {}
        }
    }
    let clones = if config.master_process { config.workers.saturating_sub(1).min(MAX_CLONES) } else { 0 };
    let cloned: Vec<Bound> = sockets.iter().filter(|b| b.reuseport && !b.udp).flat_map(|b| std::iter::repeat_n(b.clone(), clones)).collect();
    let (mut open, mut failed): (HashMap<u16, Vec<Bound>>, Vec<String>) = Default::default();
    for &port in taken {
        open.entry(port).or_default().push(Bound { addr: Socket::from(SocketAddr::from(([0, 0, 0, 0], port))), udp: false, bind: true, ipv6only: true, reuseport: false });
    }
    for b in sockets.into_iter().chain(cloned) {
        let open = open.entry(b.port().0).or_default();
        if open.iter().any(|o| o.overlaps(&b)) { failed.push(format!("bind() to {} failed (98: Address already in use)", b.addr)) } else { open.push(b) }
    }
    if failed.is_empty() { return failed }
    failed.push("try again to bind() after 500ms".to_string());
    let mut lines = vec![failed; TRIES].concat();
    lines.push("still could not bind()".to_string());
    lines
}
