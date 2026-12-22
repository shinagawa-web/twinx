use crate::addr::Socket;
use crate::conf::stream::StreamLevel;
use crate::piece::Piece;
use crate::stream_upstream::Maps;

pub struct Connection<'a, G> {
    pub maps: &'a Maps<G>,
    pub level: &'a StreamLevel,
    pub local: Option<&'a Socket>,
    pub udp: bool,
}

impl<G> Connection<'_, G> {
    pub fn text(&self, pieces: &[Piece]) -> Option<String> {
        self.eval(pieces, &[], &mut Vec::new())
    }

    fn table(&self, name: &str) -> bool {
        self.maps.0.iter().any(|m| m.0 == name) || self.maps.1.iter().any(|g| g.0 == name) || self.maps.2.iter().any(|s| s.0 == name)
    }

    fn eval(&self, pieces: &[Piece], captures: &[(String, String)], evaluating: &mut Vec<String>) -> Option<String> {
        let vars = || pieces.iter().filter_map(|p| match p { Piece::Var(v) => Some(v.as_str()), Piece::Text(_) => None });
        let captured = |name: &str| captures.iter().rfind(|c| c.0 == name).map(|c| c.1.clone());
        if vars().any(|v| captured(v).is_some()) && vars().any(|v| self.table(v)) { return None }
        pieces.iter().map(|p| match p {
            Piece::Text(t) => Some(t.clone()),
            Piece::Var(v) => captured(v).or_else(|| self.value(v, evaluating)),
        }).collect()
    }

    fn value(&self, name: &str, evaluating: &mut Vec<String>) -> Option<String> {
        if self.level.sets.iter().any(|s| s.0 == name) || evaluating.iter().any(|n| n == name) { return None }
        if !self.table(name) { return self.builtin(name) }
        evaluating.push(name.into());
        let value = self.looked_up(name, evaluating);
        evaluating.pop();
        value
    }

    fn looked_up(&self, name: &str, evaluating: &mut Vec<String>) -> Option<String> {
        if let Some((_, source, parts)) = self.maps.2.iter().rfind(|s| s.0 == name) {
            let key = self.eval(source, &[], evaluating)?;
            return Some(crate::split::pick(parts, crate::split::murmur2(key.as_bytes())).into())
        }
        if let Some((_, map)) = self.maps.0.iter().rfind(|m| m.0 == name) {
            let key = self.eval(&map.source, &[], evaluating)?;
            let mut failed = false;
            let found = map.lookup(&key, &Default::default(), &mut |_| failed = true);
            if failed { return None }
            let Some((value, captures)) = found else { return Some(String::new()) };
            if captures.iter().any(|c| self.table(&c.0)) { return None }
            return self.eval(value, &captures, evaluating)
        }
        let (_, source, geo) = self.maps.1.iter().rfind(|g| g.0 == name)?;
        let key = self.eval(source.as_deref()?, &[], evaluating)?;
        Some(geo.lookup(crate::geo::addr(&key)))
    }

    fn builtin(&self, name: &str) -> Option<String> {
        Some(match name {
            "protocol" => if self.udp { "UDP" } else { "TCP" }.into(),
            "nginx_version" => crate::nginx_version::chosen().tag.trim_start_matches("release-").into(),
            "server_name" => Some(&self.level.server_name).filter(|n| !n.contains(|c: char| c.is_ascii_uppercase() || "~$*".contains(c)))?.clone(),
            "server_addr" => match self.local? { Socket::Inet(a) => a.ip().to_string(), unix @ Socket::Unix(_) => unix.to_string() },
            "server_port" => match self.local? { Socket::Inet(a) => a.port().to_string(), Socket::Unix(_) => String::new() },
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::explain::{Connect, Taken, choose_stream, follow_pass};
    use crate::nginx_version::{NginxVersion, with};

    fn to(host: &str, port: u16) -> Connect {
        Connect { host: host.into(), port, unix: None, udp: false, sni: None }
    }

    fn text_at(minor: &str, stream: &str, to: &Connect) -> Option<String> {
        let main = crate::config::parse(&format!("events {{ }}\nstream {{\n{stream}\n}}"), std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
        with(Some(NginxVersion::find(minor).unwrap()), || {
            let a = crate::conf::accept(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap();
            let last = follow_pass(&a, choose_stream(&a.stream, to).unwrap(), to).unwrap().last;
            let Taken::Stream(c) = last else { panic!("not a stream server") };
            let text = c.text(&a.stream_maps);
            assert_eq!(c.not_evaluated(&a, to).iter().any(|s| s.name == "return"), text.is_none());
            text
        })
    }

    fn returned(tables: &str, value: &str) -> Option<String> {
        text_at("1.31", &format!("{tables}\nserver {{ listen 9000; return \"{value}\"; }}"), &to("10.0.0.7", 9000))
    }

    fn some(s: &str) -> Option<String> {
        Some(s.into())
    }

    #[test]
    fn the_connection_gives_its_address_port_and_protocol() {
        assert_eq!(returned("", "$server_addr:$server_port $protocol $nginx_version"), some(&format!("10.0.0.7:9000 TCP {}", NginxVersion::find("1.31").unwrap().tag.trim_start_matches("release-"))));
        let udp = Connect { udp: true, ..to("10.0.0.7", 9000) };
        assert_eq!(text_at("1.31", "server { listen 9000 udp; return $protocol; }", &udp), some("UDP"));
        let unix = Connect { unix: Some("/s".into()), ..to("", 0) };
        assert_eq!(text_at("1.31", "server { listen unix:/s; return \"$server_addr,$server_port\"; }", &unix), some("unix:/s,"));
        assert_eq!(text_at("1.31", "server { listen [::1]:9000; return $server_addr; }", &to("[::1]", 9000)), some("::1"));
    }

    #[test]
    fn an_address_that_is_not_known_gives_no_text() {
        let server = "server { listen 9000; return $server_addr; }";
        for host in ["a.example", "0.0.0.0", "[::1]"] { assert_eq!(text_at("1.31", server, &to(host, 9000)), None, "{host}") }
        assert_eq!(text_at("1.31", "server { listen 127.0.0.1:9000; return $server_addr; }", &to("10.0.0.7", 9000)), None);
        assert_eq!(text_at("1.31", "server { listen [::]:9000 ipv6only=off; return $server_addr; }", &to("10.0.0.7", 9000)), None);
    }

    #[test]
    fn a_passed_connection_has_the_address_of_the_pass() {
        let shown = "return \"$server_addr:$server_port\";";
        assert_eq!(text_at("1.31", &format!("server {{ listen 9000; pass 127.0.0.1:9001; }}\nserver {{ listen 9001; {shown} }}"), &to("10.0.0.7", 9000)), some("127.0.0.1:9001"));
        assert_eq!(text_at("1.31", &format!("server {{ listen 9000; pass 0.0.0.0:9001; }}\nserver {{ listen 9001; {shown} }}"), &to("10.0.0.7", 9000)), some("10.0.0.7:9000"));
    }

    #[test]
    fn a_map_gives_its_value_with_its_own_captures() {
        let map = "map $server_addr $m { 10.0.0.7 exact; default other; }";
        assert_eq!(returned(map, "<$m>"), some("<exact>"));
        assert_eq!(returned("map $server_port $m { 80 a; }", "<$m>"), some("<>"));
        assert_eq!(returned("map $server_addr $m { ~^(\\d+)\\.(?<rest>.*)$ $1/$rest/$protocol; }", "$m"), some("10/0.0.7/TCP"));
        assert_eq!(returned("map $n $m { x y; }\nmap $server_port $n { 9000 x; }", "$m"), some("y"));
    }

    #[test]
    fn a_geo_and_a_split_clients_of_a_known_value_are_evaluated() {
        assert_eq!(returned("geo $server_addr $g { default none; 10.0.0.0/8 ten; 10.0.0.0/24 near; }", "$g"), some("near"));
        assert_eq!(returned("geo $server_addr $g { ranges; default none; 10.0.1.0-10.0.1.9 a; }", "$g"), some("none"));
        assert_eq!(returned("geo $protocol $g { default none; 255.255.255.255 bad; }", "$g"), some("bad"));
        assert_eq!(returned("split_clients $protocol $s { 100% all; }", "$s"), some("all"));
        let key = crate::split::murmur2(b"TCP") < u32::MAX / 2;
        assert_eq!(returned("split_clients $protocol $s { 50% low; * high; }", "$s"), some(if key { "low" } else { "high" }));
    }

    #[test]
    fn a_value_that_is_not_known_gives_no_text() {
        for (tables, value) in [
            ("", "$remote_addr"), ("", "$msec"), ("", "$server_port $connection"),
            ("geo $g { default a; }", "$g"), ("geo $remote_addr $g { default a; }", "$g"),
            ("map $remote_addr $m { default a; }", "$m"), ("map $protocol $m { TCP $remote_port; }", "$m"),
            ("split_clients $remote_addr $s { * a; }", "$s"),
            ("map $m $m { default a; }", "$m"),
            ("map $protocol $m { ~(?<c>T) x; }", "$m$c"), ("map $protocol $m { ~(T) x; }", "$m$1"),
            ("map $protocol $m { ~(T) $n$1; }\nmap $server_port $n { ~(9) y; }", "$m"),
        ] {
            assert_eq!(returned(tables, value), None, "{tables} {value}");
        }
        assert_eq!(returned("map $protocol $m { UDP $remote_port; default a; }", "$m"), some("a"));
        assert_eq!(text_at("1.31", "map $protocol $m { default a; }\nserver { listen 9000; set $m b; return $m; }", &to("10.0.0.7", 9000)), None);
    }

    #[test]
    fn the_server_name_is_the_first_one_written() {
        let named = |names: &str| text_at("1.31", &format!("server {{ listen 9000; server_name {names}; return $server_name; }}"), &to("10.0.0.7", 9000));
        assert_eq!((named("a.b c"), named("A.b"), named("~^x"), named("*.b")), (some("a.b"), None, None, None));
    }
}
