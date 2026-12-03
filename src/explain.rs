//! `twinx explain`: says what twinx, as nginx, does with a request under a configuration. It
//! chooses the server and the location with the code serving uses, `http::route`.

use std::net::{IpAddr, SocketAddr};

use crate::conf::{Config, Server, ServerName};

pub const USAGE: &str = "usage: twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]

Reads <config> as `twinx check` does and says which server and which location
a request goes to, one line each:

  server FILE:LINE listen ADDR[ default_server] ... server_name NAME ...
  location FILE:LINE MATCH

ADDR is each address the server listens on, with default_server when it is the
default server there. NAME is each server name; \"\" is the empty name. MATCH is
the location's arguments as written, such as \"= /a\", \"^~ /b/\", \"~* \\.php$\" or
\"/c/\". When no location takes the request, the line is \"location none\".

The server is chosen by the port of <URL> and by its host, or by a Host header
given with -H. The address is the host of <URL> when it is an IP address a
server listens on, else the wildcard address on that port, else the first
address on that port.";

/// The parts of a `twinx explain` command line after the configuration file.
#[derive(Debug, PartialEq)]
pub struct Ask {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

pub fn ask(list: &[String]) -> Result<Ask, String> {
    let [method, url, rest @ ..] = list else { return Err(USAGE.into()) };
    let mut headers = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let h = match a.as_str() { "-H" => it.next().ok_or("option \"-H\" requires an argument")?, _ => return Err(format!("invalid option: \"{a}\"")) };
        let (name, value) = h.split_once(':').ok_or_else(|| format!("invalid header \"{h}\""))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(Ask { method: method.clone(), url: url.clone(), headers })
}

/// Splits an http or https URL into its authority, host, port and target.
fn url(u: &str) -> Result<(&str, &str, u16, String), String> {
    let invalid = || format!("invalid URL \"{u}\"");
    let (scheme, rest) = u.split_once("://").ok_or_else(invalid)?;
    let port = match scheme.to_ascii_lowercase().as_str() { "http" => 80, "https" => 443, _ => return Err(invalid()) };
    let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let (host, port) = match authority.rsplit_once(':').filter(|(h, p)| !p.contains(']') && (!h.contains(':') || h.ends_with(']'))) {
        Some((h, p)) => (h, p.parse().map_err(|_| invalid())?),
        None => (authority, port),
    };
    if host.is_empty() { return Err(invalid()) }
    let target = if target.starts_with('/') { target.to_string() } else { format!("/{target}") };
    Ok((authority, host, port, target))
}

/// The address a request to `host` on `port` comes in on.
fn listen(config: &Config, host: &str, port: u16) -> Result<SocketAddr, String> {
    let on: Vec<SocketAddr> = config.servers.iter().flat_map(|s| s.listen.iter().copied()).filter(|a| a.port() == port).collect();
    let ip = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
    let exact = ip.and_then(|ip| on.iter().find(|a| a.ip() == ip));
    exact.or_else(|| on.iter().find(|a| a.ip().is_unspecified())).or_else(|| on.first()).copied().ok_or_else(|| format!("no server listens on port {port}"))
}

/// Says which server and location `ask` goes to, as the lines the usage describes.
pub fn explain(config: &Config, ask: &Ask) -> Result<Vec<String>, String> {
    let (authority, host, port, target) = url(&ask.url)?;
    let listen = listen(config, host, port)?;
    let given_host = ask.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host"));
    let mut head = format!("{} {target} HTTP/1.1\r\n", ask.method);
    if !given_host { head += &format!("Host: {authority}\r\n") }
    ask.headers.iter().for_each(|(n, v)| head += &format!("{n}: {v}\r\n"));
    head += "\r\n";
    let (server, location) = crate::http::route(config, listen, &head).map_err(|status| format!("the request is answered with status {status}"))?;
    let location = location.map(|i| &server.locations[i]);
    Ok(vec![
        server_line(server),
        location.map_or_else(|| "location none".to_string(), |l| format!("location {} {}", l.at, l.args.join(" "))),
    ])
}

fn server_line(s: &Server) -> String {
    let listen: Vec<String> = s.listen.iter().map(|a| if s.defaults.contains(a) { format!("{a} default_server") } else { a.to_string() }).collect();
    let mut names: Vec<String> = s.names.iter().map(|n| match n {
        ServerName::Exact(n) if n.is_empty() => "\"\"".to_string(),
        ServerName::Exact(n) => n.clone(),
        ServerName::Leading(suffix) => format!("*{suffix}"),
        ServerName::Trailing(prefix) => format!("{prefix}*"),
        ServerName::Regex(re) => format!("~{}", re.as_str().strip_prefix("(?i)").unwrap_or(re.as_str())),
    }).collect();
    if names.is_empty() { names.push("\"\"".into()) }
    format!("server {} listen {} server_name {}", s.at, listen.join(" "), names.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn explained(conf: &str, method: &str, url: &str, headers: &[&str]) -> Vec<String> {
        let config = crate::conf::build(&crate::config::parse(&format!("events {{ }}\nhttp {{\n{conf}\n}}"), std::path::Path::new("t")).unwrap(), &std::env::temp_dir()).unwrap();
        let mut list = vec![method.to_string(), url.to_string()];
        headers.iter().for_each(|h| list.extend(["-H".to_string(), h.to_string()]));
        explain(&config, &ask(&list).unwrap()).unwrap()
    }

    fn server_at(conf: &str, url: &str, headers: &[&str]) -> String {
        explained(conf, "GET", url, headers)[0].split(' ').nth(1).unwrap().to_string()
    }

    fn location_of(conf: &str, url: &str) -> String {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, &[])[1].clone()
    }

    #[test]
    fn reads_the_command_line() {
        let list: Vec<String> = ["GET", "http://a/", "-H", "Host: b", "-H", "X-A:1"].map(String::from).to_vec();
        assert_eq!(ask(&list).unwrap(), Ask { method: "GET".into(), url: "http://a/".into(), headers: vec![("Host".into(), "b".into()), ("X-A".into(), "1".into())] });
        assert!(ask(&["GET".to_string()]).is_err());
        assert!(ask(&["GET", "http://a/", "-X"].map(String::from)).is_err());
        assert_eq!(url("http://a.b:8080/x?y").unwrap(), ("a.b:8080", "a.b", 8080, "/x?y".to_string()));
        assert_eq!(url("https://[::1]?y").unwrap(), ("[::1]", "[::1]", 443, "/?y".to_string()));
        assert!(url("ftp://a/").is_err());
    }

    #[test]
    fn says_the_server_and_location_on_their_lines() {
        let conf = "server { listen 127.0.0.1:8080 default_server; listen 127.0.0.1:8081; server_name a.example *.b.example www.*;\nlocation = /x { }\n}";
        assert_eq!(explained(conf, "GET", "http://a.example:8080/x", &[]), [
            "server t:3 listen 127.0.0.1:8080 default_server 127.0.0.1:8081 server_name a.example *.b.example www.*",
            "location t:4 = /x",
        ]);
        assert_eq!(explained("server { listen 127.0.0.1:8080; }", "GET", "http://a:8080/", &[]), ["server t:3 listen 127.0.0.1:8080 server_name \"\"", "location none"]);
    }

    #[test]
    fn chooses_the_server_by_host_and_port() {
        let conf = "server { listen 127.0.0.1:8080; server_name a; }\nserver { listen 127.0.0.1:8080; server_name b *.c ~^d\\d$; }\nserver { listen 127.0.0.1:8081; server_name a; }";
        assert_eq!(server_at(conf, "http://a:8080/", &[]), "t:3");
        assert_eq!(server_at(conf, "http://b:8080/", &[]), "t:4");
        assert_eq!(server_at(conf, "http://x.c:8080/", &[]), "t:4");
        assert_eq!(server_at(conf, "http://d7:8080/", &[]), "t:4");
        assert_eq!(server_at(conf, "http://a:8081/", &[]), "t:5");
        assert_eq!(server_at(conf, "http://127.0.0.1:8080/", &["Host: B"]), "t:4");
        assert_eq!(server_at(conf, "http://other:8080/", &[]), "t:3");
    }

    #[test]
    fn chooses_the_default_server_when_no_name_matches() {
        let conf = "server { listen 127.0.0.1:8080; server_name a; }\nserver { listen 127.0.0.1:8080 default_server; server_name b; }";
        assert_eq!(server_at(conf, "http://other:8080/", &[]), "t:4");
        assert_eq!(server_at(conf, "http://a:8080/", &[]), "t:3");
    }

    #[test]
    fn chooses_the_address_by_the_host_when_it_is_an_ip() {
        let conf = "server { listen 8080; server_name a; }\nserver { listen 127.0.0.2:8080; server_name a; }";
        assert_eq!(server_at(conf, "http://127.0.0.2:8080/", &["Host: a"]), "t:4");
        assert_eq!(server_at(conf, "http://a:8080/", &[]), "t:3");
    }

    #[test]
    fn chooses_the_location_by_each_match_kind() {
        let conf = "location / { }\nlocation = /x { }\nlocation /p/ { }\nlocation /p/q/ { }\nlocation ^~ /n/ { }\nlocation ~* \\.PHP$ { }\nlocation /o/ { location ~ \\.txt$ { } }";
        assert_eq!(location_of(conf, "http://a:8080/x"), "location t:5 = /x");
        assert_eq!(location_of(conf, "http://a:8080/x/"), "location t:4 /");
        assert_eq!(location_of(conf, "http://a:8080/p/a"), "location t:6 /p/");
        assert_eq!(location_of(conf, "http://a:8080/p/q/a"), "location t:7 /p/q/");
        assert_eq!(location_of(conf, "http://a:8080/p/a.php"), "location t:9 ~* \\.PHP$");
        assert_eq!(location_of(conf, "http://a:8080/n/a.php"), "location t:8 ^~ /n/");
        assert_eq!(location_of(conf, "http://a:8080/o/a.txt"), "location t:10 ~ \\.txt$");
        assert_eq!(location_of(conf, "http://a:8080/o/a"), "location t:10 /o/");
        assert_eq!(location_of(conf, "http://a:8080/%70/./q//a"), "location t:7 /p/q/");
        assert_eq!(location_of("location = /x { }", "http://a:8080/y"), "location none");
    }
}
