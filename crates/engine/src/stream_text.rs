use core::net::IpAddr;

use crate::addr::Socket;
use crate::conf::stream::{StreamLevel, StreamRead};
use crate::piece::Piece;
use crate::server_name::ServerName;
use crate::stream_upstream::Maps;

pub struct Connection<'a, G> {
    pub maps: &'a Maps<G>,
    pub level: &'a StreamLevel,
    pub default: &'a StreamLevel,
    pub servers: &'a [StreamRead],
    pub named: Option<&'a ServerName>,
    pub local: Option<&'a Socket>,
    pub client: Option<IpAddr>,
    pub udp: bool,
}

struct State<'a> {
    level: &'a StreamLevel,
    values: Vec<(String, Option<String>)>,
    evaluating: Vec<String>,
}

impl<G> Connection<'_, G> {
    pub fn text(&self, pieces: &[Piece]) -> Option<String> {
        let mut state = State { level: self.default, values: Vec::new(), evaluating: Vec::new() };
        for (name, value) in &self.default.sets {
            let value = self.eval(value, &[], &mut state);
            state.values.push((name.clone(), value));
        }
        state.level = self.level;
        if let Some(ServerName::Regex(re)) = self.named {
            state.values.extend(re.names().flatten().map(|name| (name.to_ascii_lowercase(), None)));
        }
        self.eval(pieces, &[], &mut state)
    }

    fn is_set(&self, name: &str) -> bool {
        self.default.sets.iter().any(|s| s.0 == name)
    }

    fn empty_until_set(&self, name: &str) -> bool {
        self.servers.iter().flat_map(|s| &s.level.sets).any(|s| s.0 == name) && !crate::nginx_version::chosen().variables.iter().any(|v| v.protocol == "stream" && v.name.eq_ignore_ascii_case(name))
    }

    fn table(&self, name: &str) -> bool {
        self.maps.0.iter().any(|m| m.0 == name) || self.maps.1.iter().any(|g| g.0 == name) || self.maps.2.iter().any(|s| s.0 == name)
    }

    fn eval(&self, pieces: &[Piece], captures: &[(String, String)], state: &mut State) -> Option<String> {
        let vars = || pieces.iter().filter_map(|p| match p { Piece::Var(v) => Some(v.as_str()), Piece::Text(_) => None });
        let captured = |name: &str| captures.iter().rfind(|c| c.0 == name).map(|c| c.1.clone());
        if vars().any(|v| captured(v).is_some()) && vars().any(|v| self.table(v) || self.is_set(v)) { return None }
        pieces.iter().map(|p| match p {
            Piece::Text(t) => Some(t.clone()),
            Piece::Var(v) => captured(v).or_else(|| self.value(v, state)),
        }).collect()
    }

    fn value(&self, name: &str, state: &mut State) -> Option<String> {
        if state.evaluating.iter().any(|n| n == name) { return None }
        if let Some((_, value)) = state.values.iter().rfind(|v| v.0 == name) { return value.clone() }
        if !self.table(name) {
            let value = if self.empty_until_set(name) { Some(String::new()) } else { self.builtin(name, state.level) };
            state.values.push((name.into(), value.clone()));
            return value
        }
        state.evaluating.push(name.into());
        let value = self.looked_up(name, state);
        state.evaluating.pop();
        let volatile = self.maps.0.iter().rfind(|m| m.0 == name).is_some_and(|m| m.1.volatile);
        if !volatile { state.values.push((name.into(), value.clone())) }
        value
    }

    fn looked_up(&self, name: &str, state: &mut State) -> Option<String> {
        if let Some((_, source, parts)) = self.maps.2.iter().rfind(|s| s.0 == name) {
            let key = self.eval(source, &[], state)?;
            return Some(crate::split::pick(parts, crate::split::murmur2(&crate::vars::raw(&key))).into())
        }
        if let Some((_, map)) = self.maps.0.iter().rfind(|m| m.0 == name) {
            let key = self.eval(&map.source, &[], state)?;
            let mut failed = false;
            let found = map.lookup(&key, &Default::default(), &mut |_| failed = true);
            if failed { return None }
            let Some((value, captures)) = found else { return Some(String::new()) };
            if captures.iter().any(|c| self.table(&c.0) || self.is_set(&c.0)) { return None }
            return self.eval(value, &captures, state)
        }
        let (_, source, geo) = self.maps.1.iter().rfind(|g| g.0 == name)?;
        Some(geo.lookup(match source {
            Some(source) => crate::geo::addr(&self.eval(source, &[], state)?),
            None => crate::geo::mapped(self.client?),
        }).to_string())
    }

    fn builtin(&self, name: &str, level: &StreamLevel) -> Option<String> {
        Some(match name {
            "protocol" => if self.udp { "UDP" } else { "TCP" }.into(),
            "nginx_version" => crate::nginx_version::chosen().tag.trim_start_matches("release-").into(),
            "server_name" => Some(&level.server_name).filter(|n| !n.contains(|c: char| c.is_ascii_uppercase() || "~$*".contains(c)))?.clone(),
            "remote_addr" => self.client?.to_string(),
            "binary_remote_addr" => crate::vars::text(&crate::geo::octets(self.client?)),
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
        Connect { host: host.into(), port, unix: None, udp: false, sni: None, client: None }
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
        assert_eq!(text_at("1.31", "map $protocol $m { default a; }\nserver { listen 9000; set $m $msec; return $m; }", &to("10.0.0.7", 9000)), None);
    }

    #[test]
    fn a_set_variable_has_the_value_of_the_last_set() {
        let tables = "map $v $m { a A; b B; default none; }\nmap $v $now { volatile; a A; b B; default none; }";
        let shown = |minor: &str, sets: &str, value: &str| text_at(minor, &format!("{tables}\nserver {{ listen 9000; return \"{value}\"; {sets} }}"), &to("10.0.0.7", 9000));
        for minor in ["1.24", "1.31"] {
            for name in ["ssl_cipher", "ssl_server_name", "geoip_city", "own"] {
                assert_eq!(shown(minor, &format!("set $v a; set ${name} x$protocol;"), &format!("[${name}]")), some("[xTCP]"), "{minor} {name}");
            }
            assert_eq!(shown(minor, "set $v a;", "$m"), some("A"));
            assert_eq!(shown(minor, "set $v a; set $v b;", "$v$m"), some("bB"));
            assert_eq!(shown(minor, "set $v a; set $w $m$now; set $v b;", "$w$m$now"), some("AAAB"));
            assert_eq!(shown(minor, "set $v a; set $w $m; set $m new;", "$w $m"), some("A new"));
            assert_eq!(shown(minor, "set $v a; set $ssl_cipher $ssl_cipher;", "$ssl_cipher"), None);
        }
        assert_eq!(shown("1.24", "set $v a; set $server_name x;", "$server_name"), some("x"));
    }

    #[test]
    fn the_sets_of_the_default_server_run_before_a_server_is_named() {
        let named = |default: &str, own: &str| {
            let servers = format!("server {{ listen 9000; ssl_preread on; set $v {default}; return d$v; }}\nserver {{ listen 9000; server_name a; {own} return a$v; }}");
            [Some("a"), None].map(|sni| text_at("1.31", &servers, &Connect { sni: sni.map(String::from), ..to("10.0.0.7", 9000) }))
        };
        assert_eq!(named("x", "set $v y;"), [some("ax"), some("dx")]);
        assert_eq!(named("x", ""), [some("ax"), some("dx")]);
        assert_eq!(named("x", "set $v x;"), [some("ax"), some("dx")]);
    }

    #[test]
    fn a_proxy_pass_has_the_values_a_return_has() {
        let proxied = |minor: &str, stream: &str, to: &Connect| {
            let main = crate::config::parse(&format!("events {{ }}\nstream {{\n{stream}\n}}"), std::path::Path::new("t"), &crate::config::tests::Mem(Vec::new())).unwrap();
            with(Some(NginxVersion::find(minor).unwrap()), || {
                let a = crate::conf::accept(&main, std::path::Path::new("/p"), &crate::conf::tests::Literals, Vec::new()).0.unwrap();
                let c = choose_stream(&a.stream, to).unwrap();
                let value = c.settings_with(&a.stream_maps).into_iter().find(|s| s.name == "proxy_pass").unwrap().value;
                (value, c.not_evaluated(&a, to).iter().any(|s| s.name == "proxy_pass"))
            })
        };
        let known = |s: &str| (s.to_string(), false);
        let at = to("10.0.0.7", 9000);
        for minor in ["1.18", "1.31"] {
            assert_eq!(proxied(minor, "server { listen 9000; proxy_pass 127.0.0.1:81; }", &at), known("127.0.0.1:81"));
            assert_eq!(proxied(minor, "map $server_port $m { 9000 127.0.0.1:82; }\nserver { listen 9000; proxy_pass $m; }", &at), known("127.0.0.1:82"));
            assert_eq!(proxied(minor, "server { listen 9000; proxy_pass 127.0.0.1:$remote_port; }", &at), ("127.0.0.1:$remote_port".into(), true));
        }
        let servers = "server { listen 9000; ssl_preread on; set $v 81; proxy_pass 127.0.0.1:$v; }\nserver { listen 9000; server_name a; set $v 82; proxy_pass 127.0.0.2:$v; }";
        assert_eq!(proxied("1.31", servers, &Connect { sni: some("a"), ..at }), known("127.0.0.2:81"));
    }

    #[test]
    fn a_variable_set_only_in_another_server_is_empty() {
        for minor in ["1.24", "1.31"] {
            let shown = |value: &str| text_at(minor, &format!("server {{ listen 9000; return \"[{value}]\"; }}\nserver {{ listen 9001; set $v x; set $ssl_cipher x; return x; }}"), &to("10.0.0.7", 9000));
            assert_eq!((shown("$v"), shown("$ssl_cipher")), (some("[]"), None));
        }
    }

    #[test]
    fn a_server_named_by_sni_keeps_what_the_default_server_evaluated() {
        let tables = "map $v $m { x X; y Y; default none; }\nmap $v $now { volatile; x X; y Y; default none; }";
        let shown = |minor: &str, sni: &str, tls: bool, default: &str, own: &str, value: &str| {
            let (listen, more) = if tls { ("9000 ssl", "ssl_certificate c; ssl_certificate_key k;") } else { ("9000", "ssl_preread on;") };
            let servers = format!("{tables}\nserver {{ listen {listen}; server_name d; {more} {default} return d; }}\nserver {{ listen {listen}; server_name a ~^(?<R>r.*); {more} {own} return \"{value}\"; }}");
            text_at(minor, &servers, &Connect { sni: Some(sni.into()), ..to("10.0.0.7", 9000) })
        };
        for (minor, tls) in [("1.25", true), ("1.25", false), ("1.31", true), ("1.31", false)] {
            let named = |default: &str, own: &str, value: &str| shown(minor, "a", tls, default, own, value);
            assert_eq!(named("set $v x;", "set $v y;", "$v$m$now"), some("xXX"));
            assert_eq!(named("", "set $v y;", "<$v>"), some("<>"));
            assert_eq!(named("set $w $m;", "set $v y;", "$w$m"), some("nonenone"));
            assert_eq!(named("set $w <$v>; set $v x;", "", "$w$v"), some("<>x"));
            assert_eq!(named("", "set $v y; set $ssl_cipher y;", "$ssl_cipher"), None);
            assert_eq!(named("set $v $server_name;", "", "$v $server_name"), some("d d"));
            assert_eq!(named("", "set $v $server_name;", "$server_name"), some("a"));
            assert_eq!(shown(minor, "r1", tls, "set $r x; set $v x;", "", "$r"), None);
            assert_eq!(shown(minor, "r1", tls, "set $r x; set $v x;", "", "$v"), some("x"));
        }
    }

    #[test]
    fn the_default_server_replaces_the_client_address_before_a_server_is_named() {
        let named = |default: &str, own: &str| {
            let servers = format!("server {{ listen 9000; ssl_preread on; {default} return d; }}\nserver {{ listen 9000; server_name a; {own} return $remote_addr; }}");
            text_at("1.31", &servers, &Connect { sni: Some("a".into()), client: Some([192, 0, 2, 7].into()), ..to("10.0.0.7", 9000) })
        };
        assert_eq!(named("set_real_ip_from 192.0.2.7;", ""), None);
        assert_eq!(named("", "set_real_ip_from 192.0.2.7;"), some("192.0.2.7"));
    }

    #[test]
    fn a_given_client_address_is_known_unless_the_server_may_replace_it() {
        let from = |ip: &str, host: &str, stream: &str| text_at("1.31", stream, &Connect { client: Some(ip.parse().unwrap()), ..to(host, 9000) });
        let tables = "geo $g { default none; 192.0.2.0/24 near; 2001:db8::/32 six; }\ngeo $r { ranges; default none; 192.0.2.0-192.0.2.9 a; }\nmap $remote_addr $m { 192.0.2.7 me; default other; }";
        let shown = |ip: &str, more: &str| from(ip, "10.0.0.7", &format!("{tables}\nserver {{ listen 9000; {more} return \"$remote_addr $g $r $m\"; }}"));
        assert_eq!(shown("192.0.2.7", ""), some("192.0.2.7 near a me"));
        assert_eq!(shown("192.0.2.10", ""), some("192.0.2.10 near none other"));
        assert_eq!(shown("198.51.100.1", ""), some("198.51.100.1 none none other"));
        assert_eq!(shown("192.0.2.7", "set_real_ip_from 192.0.2.0/24;"), None);
        assert_eq!(shown("192.0.2.7", "set_real_ip_from 10.0.0.0/8;"), some("192.0.2.7 near a me"));
        assert_eq!(shown("2001:db8::1", ""), None);
        assert_eq!(from("2001:db8::1", "[::1]", &format!("{tables}\nserver {{ listen [::]:9000; return \"$remote_addr $g $r\"; }}")), some("2001:db8::1 six none"));
        assert_eq!(from("65.66.67.200", "10.0.0.7", "server { listen 9000; return $binary_remote_addr; }"), some(&crate::vars::text(&[65, 66, 67, 200])));
    }

    #[test]
    fn a_pass_keeps_the_client_address() {
        let to = Connect { client: Some([192, 0, 2, 7].into()), ..to("10.0.0.7", 9000) };
        let passed = |first: &str, second: &str| text_at("1.31", &format!("server {{ listen 9000; {first} pass 127.0.0.1:9001; }}\nserver {{ listen 9001; {second} return $remote_addr; }}"), &to);
        assert_eq!(passed("", ""), some("192.0.2.7"));
        assert_eq!(passed("set_real_ip_from 192.0.2.7;", ""), None);
        assert_eq!(passed("", "set_real_ip_from 192.0.2.7;"), None);
    }

    #[test]
    fn the_server_name_is_the_first_one_written() {
        let named = |names: &str| text_at("1.31", &format!("server {{ listen 9000; server_name {names}; return $server_name; }}"), &to("10.0.0.7", 9000));
        assert_eq!((named("a.b c"), named("A.b"), named("~^x"), named("*.b")), (some("a.b"), None, None, None));
    }
}
