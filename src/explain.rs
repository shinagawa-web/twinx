use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::conf::LevelMethods;
use crate::http::{Pass, Run};
use crate::vars::{Part, ProxyHost, Render, Sent, Var};
use twinx_engine::addr::Socket;
use twinx_engine::conf::{Accepted, ReadConfig, ReadLevel, ReadLocation, ReadServer};
use twinx_engine::conf::kind::Plain;
use twinx_engine::explain::{Chosen, Connect, Setting};
use twinx_engine::follow::{self, Answer, Step};
use twinx_engine::script::{At, Env, Value, Values};
use twinx_engine::pass::PlainPass;
use twinx_engine::written::Written;

pub const USAGE: &str = "usage: twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...] [-s NAME] [--http VERSION] [--unix PATH] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]
       twinx explain <config> stream|mail HOST:PORT [-s NAME] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]

Reads <config> as `twinx check` does and says which server and which location
a request goes to, one line each, as below. The options are:

  -H 'Name: value'  a request header; may be given more than once
  -s NAME           the server name (SNI) the client sends in its TLS
                    ClientHello
  --http VERSION    the HTTP version of the request: 1.0, 1.1 (the default),
                    2 or 3
  --unix PATH       the request comes in on listen unix:PATH, not on the
                    address and port of <URL>
  --client ADDRESS  the IPv4 or IPv6 address the request comes from, without a
                    port; not with --unix
  -g DIRECTIVES     global directives out of the configuration file, as
                    nginx -g takes them
  --nginx VERSION   the nginx version to answer for, from 1.18 to 1.31; only
                    the minor of a full version such as 1.24.0 counts (the
                    default is 1.30)
  -p PREFIX         the prefix nginx is started with, which a relative
                    root, alias, load_module, xslt_stylesheet, *_cache_path,
                    *_temp_path and (from 1.31) working_directory are resolved
                    against (default: /etc/nginx, as in nginx.org's packages and
                    images, also when <config> is elsewhere); other relative
                    paths are resolved against the directory of <config>

-s is read on an address with listen ... ssl, and with --http 3; elsewhere the
client speaks no TLS and it has no effect. When nginx ends the handshake with
an alert, that is the only line:

  handshake unrecognized_name|no_application_protocol

Without -s, HTTP/1 and HTTP/2 requests are taken as if the handshake
succeeded. When NAME chooses a server and the host is another name, a server
with ssl_verify_client answers 421. --http 2 is answered with 400 on an address
without http2, and --http 3 needs a listen ... quic address.

With --client, allow, deny, $remote_addr and a geo without a source variable
answer for that address. Without it, $remote_addr is 127.0.0.1 and allow and
deny by address are \"unevaluated\". When a set_real_ip_from of the server or of
one of its locations holds the address, nginx may replace it; then, or when it
is not of the family of the address the request comes in on, what uses it is
\"unevaluated\", and so is each map, geo, split_clients and geoip variable.

The lines are:

  server FILE:LINE listen ADDR[ default_server] ... server_name NAME ...
  location FILE:LINE MATCH

with, between them when no server name matches the host, a line that says the
server is the default for the address the request comes in on, by the listen
... default_server directive at FILE:LINE, or as the first server there:

  default_server FILE:LINE ADDR: no server_name matched \"HOST\"
  default_server implicit ADDR (the first server there): no server_name matched \"HOST\"

then the lines of the rewrite module's script of the server, then of the
location: one for each if block whose condition holds, or that explain cannot
evaluate, each rewrite that matches, and the return that ends the run, with a
new location line when a rewrite searches the location again:

  if FILE:LINE[ unevaluated] (CONDITION)
  rewrite FILE:LINE URI -> NEWURI (last|break|redirect|permanent|no flag)
  return FILE:LINE STATUS[ TEXT]

A rewrite or return whose value explain cannot know is \"FILE:LINE
unevaluated\" and its arguments as written.

When the location has internal and the client's request was not rewritten,
nginx answers 404 there:

  internal status=404

then, when the location has try_files, what it does: the URI of the first
file that exists, with its path, or its last argument, the fallback, a URI
searched as a new location line says, or a status. Files are looked for under
the root or alias on the machine explain runs on, as serving does; when that
directory is not there, or an argument it comes to has a variable whose value
is not known, the line says \"unevaluated\":

  try_files FILE:LINE ARGS -> URI (file PATH)
  try_files FILE:LINE ARGS -> URI|=STATUS (fallback)
  try_files FILE:LINE unevaluated ARGS

and, when the file is a directory and the location passes nowhere, the URI
the index module sends the request to when one of the index files is there:

  index -> URI

then, when the location has limit_except, whether its level applies to the
request, and whether allow and deny answer 403, auth_basic asks for a
password and auth_request asks another URI, said before try_files:

  limit_except FILE:LINE (METHODS) applies|not applied
  access status=403|unevaluated
  auth_basic FILE:LINE unevaluated
  auth_request FILE:LINE URI unevaluated

then, when the location has proxy_pass, where it sends the request and the
request line URI it sends there:

  upstream FILE:LINE URL
  uri FILE:LINE URI
  proxy_header FILE:LINE[ unevaluated] NAME: VALUE

then, when the location has fastcgi_pass, where it sends the request and the
FastCGI parameters it sends there:

  fastcgi FILE:LINE ADDRESS
  fastcgi_param FILE:LINE[ unevaluated] NAME: VALUE

then, when the location has grpc_pass, uwsgi_pass or scgi_pass, where it sends
the request:

  grpc|uwsgi|scgi FILE:LINE[ unevaluated] ADDRESS

then, when the location has stub_status or empty_gif, which answer with the
status page or a picture and read no file, the directive and the status, 200
for GET and HEAD and 405 for another method (an If-Modified-Since can turn the
200 of empty_gif into 304), or \"unevaluated\" when try_files is:

  stub_status|empty_gif FILE:LINE status=200|status=405|unevaluated

then, when the location serves files (no proxy_pass, fastcgi_pass, grpc_pass,
uwsgi_pass, scgi_pass, stub_status, empty_gif, return or try_files), the root or alias in effect, inherited as nginx inherits it, with
FILE:LINE the directive (\"root default PATH\" for nginx's default), and the
file the URI maps to: root and the URI, or alias in place of the part the
location matched, or for a regex location the alias with its captures, with
serving's own code. For a URI that ends in \"/\", the index in effect
(\"index default index.html\" for nginx's default) and one file line for each
name it tries; a name that starts with \"/\" is an internal redirect to that
URI. A method that dav_methods of the location allows says \"dav unevaluated\"
in place of the file: its status depends on the files there. POST says
\"file PATH status=405 when it exists\", for each name of the index too: the
server refuses it once it has opened the file. Another method
but GET, HEAD and POST says \"file status=405\"; alias after a
rewrite \"file status=500\"; a root with a variable known only later \"file
unevaluated\":

  root|alias FILE:LINE PATH
  index FILE:LINE NAME ...
  file PATH[ status=405 when it exists]
  internal FILE:LINE URI
  dav unevaluated

then one line for each response header that add_header adds:

  header FILE:LINE WHEN[ unevaluated] NAME: VALUE

ADDR is each address the server listens on, with default_server when it is the
default server there. NAME is each server name; \"\" is the empty name. MATCH is
the location's arguments as written, such as \"= /a\", \"^~ /b/\", \"~* \\.php$\" or
\"/c/\". When no location takes the request, the line is \"location none\".

The if conditions are run in order, as serving runs them, and the request
takes the level of the last one that holds: the lines below say that level's
proxy_pass, fastcgi_pass and add_header, inherited from the location as nginx
inherits them. FILE:LINE is the if directive and CONDITION its arguments as
written. set, rewrite, return and break run as serving runs them, with
serving's own code: set gives its variable to the lines after it, a rewrite
changes the URI, and break, a return or a rewrite with a flag ends the run. A
rewrite in the server, or one with last, searches the location again, up to
nginx's 10 cycles (\"rewrite cycles status=500\" after). A return, or a
rewrite with redirect or permanent, answers the request: no upstream or
fastcgi lines follow. -f, -d, -e and -x, which ask the filesystem, and a
condition with a variable known only later are \"unevaluated\"; the level is
then the one of the conditions before.

The limit_except level applies when the method is not one of METHODS, as
written; GET lists HEAD too. Its level then replaces the location's, with its
own proxy_pass, add_header, allow and deny, and the location's if blocks are
not run. The access line is there when allow and deny of the level taken deny
every client, or the one of --client: the request is then answered with 403
and not passed on, so no upstream or fastcgi lines follow. When satisfy is
any, or the first rule names addresses and --client is not given, the line
says \"unevaluated\": another check or the client's address decides.

The auth_basic line is there when auth_basic and auth_basic_user_file are in
effect: the server answers 401 without a right password, and the lines below
hold with one. explain reads no password file, so the line always says
\"unevaluated\". There is no line with auth_basic off, after access
status=403, or when satisfy is any and allow lets the client in.

The auth_request line is there when auth_request is in effect, with its URI as
written: the server answers 401 or 403 when a subrequest to the URI does, and
the lines below hold when it answers 2xx. explain does not follow the
subrequest, so the line always says \"unevaluated\". There is no line with
auth_request off, after access status=403, or when satisfy is any and allow
lets the client in.

The server is chosen by the port of <URL> and by its host, or by a Host header
given with -H. The address is the host of <URL> when it is an IP address a
server listens on, else the wildcard address on that port, else the first
address on that port. The configuration is read as nginx run as root reads
it, whoever runs twinx explain: a server without listen listens on *:80,
where nginx run by another user takes *:8000.

FILE:LINE is the proxy_pass directive. URL is its scheme and host, with the
name of an upstream block or the address as written, or as its variables give
them. URI is the path and the query string, as serving sends them: the URI as
received when proxy_pass has no URI part, else its URI part in place of the
part the location matched. When proxy_pass uses a variable that request
processing gives later, both lines say \"unevaluated\" and the upstream line
gives the URL as written. After a rewrite, the URI is the rewritten one, sent
whole as serving sends it. When try_files is \"unevaluated\", the URI is too;
when it falls back to a URI, the URI is that one, and when it finds a file or
falls back to a named location, proxy_pass without a URI part still sends the
URI as received.
When the URL is invalid, the upstream line says \"status=500\" and why.

The proxy_header lines are the request headers sent upstream, in order: one
for each proxy_set_header of the location, or the ones it inherits when it has
none, with FILE:LINE the directive; an empty VALUE means the header is not
sent, nor the request's own of that name. Then, unless proxy_set_header sets
Host, \"proxy_header default Host: \" and the host of the upstream, or before
nginx 1.29 the value a map, geo or split_clients gives $proxy_host. Then, when
proxy_pass_request_headers is on, \"proxy_header default *:\" and the request's
headers that are not passed on, besides those set above. VALUE is the value
for this request, or as written with \"unevaluated\", as for add_header.
Content-Length, Transfer-Encoding and the conditions of cache revalidation,
which depend on the body and the cache, are not said.

FILE:LINE of the fastcgi line is the fastcgi_pass directive and ADDRESS its
address as written; twinx sends the request there as nginx does. There is one
fastcgi_param line for each fastcgi_param of the location, or the ones it
inherits when it has none, those of included files such as fastcgi.conf too,
with FILE:LINE the directive. VALUE is the value for this
request: $document_root is the root or the alias; $fastcgi_script_name and
$fastcgi_path_info come from the URI as fastcgi_split_path_info splits it, with
fastcgi_index added to a script name that ends in \"/\"; $request_method,
$query_string, $args, $uri, $document_uri, $request_uri, $host, $content_type,
$content_length, $server_*, $scheme and $https are the request's, https on a
listen ... ssl address, and $remote_addr is the address of --client, or
127.0.0.1 without it, as for proxy_header; a variable set gives a value to has that value. When the value uses another
variable, the line says \"unevaluated\" and VALUE is the value as written. A
parameter with if_not_empty whose value is empty is not sent and has no line.
The request's headers, which nginx also sends as HTTP_* parameters, are not
said.

FILE:LINE of the grpc, uwsgi or scgi line is the grpc_pass, uwsgi_pass or
scgi_pass directive and ADDRESS its address as written, or as its variables
give it. When it uses a variable that request processing gives later, the line
says \"unevaluated\" and gives the address as written; when the address is
invalid, it says \"status=500\" and why. The parameters and headers sent are
not said.

The headers are those of the location, or of the server when no location
takes the request, as add_header and add_header_inherit give them, in the
order they are added. FILE:LINE is the add_header directive. WHEN is
\"always\" for add_header ... always, else
\"status=200,201,204,206,301,302,303,304,307,308\": the header is added only
when the response has one of these statuses, which explain does not know.
VALUE is the value for this request; a header with an empty value is not
added. When the value uses a variable known only once the response is made,
such as $status, $upstream_* or $sent_http_*, one that differs from one
request to the next, such as $request_id, $msec or $remote_port, or one that
other request processing gives, the line says \"unevaluated\" and VALUE is
the value as written. So do the $ssl_* variables for an https URL, but
$ssl_server_name, which is NAME of -s or else the host of <URL> when it is a
name, and $ssl_client_verify, which is NONE without ssl_verify_client.
$server_addr is the address of the listen, or that of <URL> when the listen is
a wildcard of its family, and \"unevaluated\" when neither names one.

With stream or mail in place of <METHOD>, it says which server of the stream
or mail block takes a TCP connection to HOST:PORT, chosen by address as above,
with a line for each of its settings, as written, but return with the text the
client gets and proxy_pass with the values of its variables:

  server FILE:LINE listen ADDR[ default_server][ udp] ... server_name NAME ...
  default_server FILE:LINE ADDR[: no server_name matched \"NAME\"]
  default_server implicit ADDR (the first server there)[: no server_name ...]
  access status=403|unevaluated
  handshake unrecognized_name
  SETTING FILE:LINE[ unevaluated] VALUE

NAME of -s is the server name the client sends in its TLS ClientHello, for
stream only. It chooses the server on an address with listen ... ssl, or
where the default server of the address has ssl_preread on. The
default_server line is there when no name chose the stream server. The
handshake line is there, in place of the settings, when that server has
ssl_reject_handshake on. The access line is there, before the handshake, when
allow and deny of the stream server refuse the client (nginx closes the
connection, so no other line follows) or are not known without --client. From
nginx 1.25 they are those of the default server of the address, whatever NAME
is. --client, for stream only too, is the address the
connection comes from, which $remote_addr and a geo without a source variable
in return and proxy_pass then use. A mail server is chosen by address alone, and its
server line has no server_name.

SETTING is listen, ssl_preread, proxy_pass, pass or return in stream, and
listen, protocol, starttls, ssl or auth_http in mail; \"protocol default
NAME\" is the protocol nginx takes from the port of listen. pass, a return or proxy_pass
with a variable whose value is not known, such as $remote_addr without --client, and
ssl_preread where TLS ends on the address and another server there has a name
are \"unevaluated\".";

const ADDED_FOR: &str = "status=200,201,204,206,301,302,303,304,307,308";

#[derive(Debug, PartialEq)]
pub struct Ask {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub sni: Option<String>,
    pub version: &'static str,
    pub unix: Option<String>,
    pub client: Option<IpAddr>,
}

const UNEVALUATED: &str = "\0unevaluated";

const UNKNOWN_CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

fn client(given: &str) -> Result<IpAddr, String> {
    given.parse().map_err(|_| format!("invalid client address \"{given}\": give an IPv4 or IPv6 address without a port such as 192.0.2.7"))
}

fn version(given: &str) -> Result<&'static str, String> {
    match given {
        "1.0" => Ok("HTTP/1.0"),
        "1.1" => Ok("HTTP/1.1"),
        "2" | "2.0" => Ok("HTTP/2.0"),
        "3" | "3.0" => Ok("HTTP/3.0"),
        _ => Err(format!("invalid HTTP version \"{given}\": give 1.0, 1.1, 2 or 3")),
    }
}

pub fn take(list: &[String], wanted: &str) -> Result<(Option<String>, Vec<String>), String> {
    let (first, options) = list.split_at(list.len().min(2));
    let (mut taken, mut rest) = (None, first.to_vec());
    for option in options.chunks(2) {
        match option {
            [name, value] if name == wanted => taken = Some(value.clone()),
            [name] if name == wanted => return Err(format!("option \"{name}\" requires an argument")),
            _ => rest.extend_from_slice(option),
        }
    }
    Ok((taken, rest))
}

pub fn missing() -> String {
    format!("{}\nrun \"twinx explain -h\" for more", USAGE.lines().next().unwrap_or_default())
}

pub fn ask(list: &[String]) -> Result<Ask, String> {
    let [method, url, rest @ ..] = list else { return Err(missing()) };
    let mut ask = Ask { method: method.clone(), url: url.clone(), headers: Vec::new(), sni: None, version: "HTTP/1.1", unix: None, client: None };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if !["-H", "-s", "--http", "--unix", "--client"].contains(&a.as_str()) { return Err(format!("invalid option: \"{a}\"")) }
        let given = it.next().ok_or_else(|| format!("option \"{a}\" requires an argument"))?;
        match a.as_str() {
            "-s" => ask.sni = Some(given.clone()),
            "--client" => ask.client = Some(client(given)?),
            "--http" => ask.version = version(given)?,
            "--unix" => ask.unix = Some(given.strip_prefix("unix:").unwrap_or(given).to_string()),
            _ => {
                let (name, value) = given.split_once(':').ok_or_else(|| format!("invalid header \"{given}\""))?;
                ask.headers.push((name.trim().to_string(), value.trim().to_string()));
            }
        }
    }
    if ask.unix.is_some() && ask.version == "HTTP/3.0" { return Err("--http 3 cannot be used with --unix: QUIC runs over UDP".into()) }
    if ask.unix.is_some() && ask.client.is_some() { return Err("--client cannot be used with --unix: the client of a unix socket has no address".into()) }
    Ok(ask)
}

#[derive(Debug, PartialEq)]
pub enum Asked {
    Http(Ask),
    Stream { host: String, port: u16, sni: Option<String>, client: Option<IpAddr> },
    Mail { host: String, port: u16 },
}

pub fn asked(list: &[String]) -> Result<Asked, String> {
    let [kind, address, rest @ ..] = list else { return Err(missing()) };
    if kind != "stream" && kind != "mail" { return ask(list).map(Asked::Http) }
    let (mut sni, mut from) = (None, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if !["-s", "--client"].contains(&a.as_str()) || kind == "mail" { return Err(format!("invalid option: \"{a}\"")) }
        let given = it.next().ok_or_else(|| format!("option \"{a}\" requires an argument"))?;
        if a == "-s" { sni = Some(given.clone()) } else { from = Some(client(given)?) }
    }
    let (host, port) = host_port(address).ok_or_else(|| format!("invalid address \"{address}\": give HOST:PORT such as 127.0.0.1:9000"))?;
    Ok(if kind == "mail" { Asked::Mail { host, port } } else { Asked::Stream { host, port, sni, client: from } })
}

fn host_port(address: &str) -> Option<(String, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let bracketed = host.starts_with('[') && host.ends_with(']');
    if host.is_empty() || host.contains('/') || host.contains(':') && !bracketed { return None }
    Some((host.into(), port.parse().ok()?))
}

pub fn answer(accepted: &Accepted, asked: &Asked) -> Result<Vec<String>, String> {
    match asked {
        Asked::Http(ask) => explain(accepted, ask),
        Asked::Stream { host, port, sni, client } => stream_lines(accepted, &Connect { host: host.clone(), port: *port, unix: None, udp: false, sni: sni.clone(), client: *client }),
        Asked::Mail { host, port } => mail_lines(accepted, &Connect { host: host.clone(), port: *port, unix: None, udp: false, sni: None, client: None }),
    }
}

fn stream_lines(accepted: &Accepted, to: &Connect) -> Result<Vec<String>, String> {
    let c = twinx_engine::explain::choose_stream(&accepted.stream, to)?;
    let s = &c.server.server;
    let shown = |a: &Socket, defaults: &[Socket], udp: &str| format!("{a}{}{udp}", if defaults.contains(a) { " default_server" } else { "" });
    let listen: Vec<String> = s.listen.iter().map(|a| shown(a, &s.defaults, "")).chain(s.udp_listen.iter().map(|a| shown(a, &s.udp_defaults, " udp"))).collect();
    let mut lines = vec![format!("server {} listen {} server_name {}", c.server.at, listen.join(" "), names(&c.server.names))];
    if c.named.is_none() {
        let by = c.default_at.map_or_else(|| format!("implicit {} (the first server there)", c.on), |at| format!("{at} {}", c.on));
        let unmatched = to.sni.as_ref().filter(|_| c.by_name).map_or_else(String::new, |n| format!(": no server_name matched \"{n}\""));
        lines.push(format!("default_server {by}{unmatched}"));
    }
    lines.extend(c.access.line().map(String::from));
    if c.access == twinx_engine::explain::Access::Denied { return Ok(lines) }
    if c.rejects { lines.push("handshake unrecognized_name".into()); return Ok(lines) }
    let mut settings = c.settings_with(&accepted.stream_maps);
    if let Some(text) = c.text(&accepted.stream_maps) { settings.iter_mut().filter(|s| s.name == "return").for_each(|s| s.value.clone_from(&text)) }
    lines.extend(setting_lines(&settings, &c.not_evaluated(accepted, to)));
    Ok(lines)
}

fn mail_lines(accepted: &Accepted, to: &Connect) -> Result<Vec<String>, String> {
    let c = twinx_engine::explain::choose_mail(&accepted.mail, to)?;
    let listen: Vec<String> = c.server.server.listen.iter().map(ToString::to_string).collect();
    let mut lines = vec![format!("server {} listen {}", c.server.at, listen.join(" "))];
    lines.extend(setting_lines(&c.settings(), &[]));
    Ok(lines)
}

fn setting_lines(settings: &[Setting], open: &[Setting]) -> Vec<String> {
    settings.iter().map(|s| {
        let unevaluated = if open.iter().any(|o| o.name == s.name) { " unevaluated" } else { "" };
        format!("{} {}{unevaluated} {}", s.name, s.at.as_deref().unwrap_or("default"), s.value)
    }).collect()
}

fn url(u: &str) -> Result<(&str, &str, u16, String), String> {
    let example = if u.starts_with('/') { format!("http://example.com{u}") } else if !u.contains("://") { format!("http://{u}") } else { "http://example.com/".into() };
    let invalid = || format!("invalid URL \"{u}\": give an absolute URL such as {example}");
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

pub fn explain(Accepted { config, passes, .. }: &Accepted, ask: &Ask) -> Result<Vec<String>, String> {
    let (authority, host, port, target) = url(&ask.url)?;
    let names = crate::vars::Names { user: config.user_variables.clone(), captures: config.capture_variables.clone(), ..Default::default() };
    let h3 = ask.version == "HTTP/3.0";
    let tls = h3 || {
        let on = twinx_engine::explain::listen(config, host, port, ask.unix.as_deref(), ask.client)?;
        config.servers.iter().any(|s| s.ssl.contains(on))
    };
    let sni = ask.sni.clone().filter(|_| tls);
    let sent = twinx_engine::explain::Ask {
        method: ask.method.clone(), host: host.into(), authority: authority.into(), port, target, headers: ask.headers.clone(), bare: Vec::new(), version: ask.version.into(), host_header: true, unix: ask.unix.clone(), files: None, sni: sni.clone(), resumed_hostname: None, client: ask.client,
    };
    if let Some(alert) = twinx_engine::explain::handshake(config, &sent)? { return Ok(vec![format!("handshake {alert}")]) }
    let refused = |status: u16| format!("the request is answered with status {status}");
    let chosen = twinx_engine::explain::choose(config, &sent)?.map_err(refused)?;
    let head = twinx_engine::explain::head(&sent);
    let (server, location, mut r) = if ask.version.starts_with("HTTP/1.") {
        crate::http::route(config, chosen.on, crate::unix::of(chosen.on), &head)
    } else {
        multiplexed(&chosen, head.len())
    }.map_err(refused)?;
    if tls {
        r.ssl = Some(std::sync::Arc::new(session(config, &chosen, ask, host, r.host.as_deref())));
    }
    if let Some(ip) = connected_to(chosen.on, host) { r.local.set_ip(ip) }
    let client = chosen.asked.client;
    if ask.client.is_some() { r.peer = std::cell::Cell::new(client.map_or(UNKNOWN_CLIENT, |ip| SocketAddr::new(ip, r.peer.get().port()))) }
    let mut lines = vec![server_line(server)];
    lines.extend(default_line(&chosen, r.host.as_deref()));
    let mut to: std::borrow::Cow<'_, crate::vars::Request> = std::borrow::Cow::Owned(r);
    let shared = to.shared.clone();
    let (mut followed, going) = follow::explained(server, &mut Explained(crate::http::Scope { to: &mut to, level: &server.level, now: crate::vars::Now::default(), held: None }, client), &shared.steps);
    let first = followed.steps.iter().position(|s| matches!(s, Step::Location(_))).filter(|_| !going.server_moved).map(|i| followed.steps.remove(i));
    lines.push(location_line(server, if let Some(Step::Location(found)) = first { found } else { location }));
    lines.extend(followed.steps.into_iter().map(|s| match s { Step::Location(found) => location_line(server, found), Step::Said(line) => line }));
    to.shared.rewritten.set(!going.valid);
    let (location, ended) = match followed.answer {
        Answer::Location(found) => (found.map(|i| &server.locations[i]), false),
        _ => (None, true),
    };
    let level = location.map(|_| followed.level);
    let r = &*to;
    let access = level.filter(|_| !ended).map_or_else(Vec::new, |level| access_lines(level, r, client));
    let denied = ended || access.first().is_some_and(|a| a.ends_with("status=403"));
    if !going.accessed { lines.extend(access) }
    if !denied {
        lines.extend(location.zip(level).map_or_else(Vec::new, |(l, level)| proxy_lines(passes, l, level, r, !going.valid, going.tried || going.limited)));
        lines.extend(level.map_or_else(Vec::new, |level| fastcgi_lines(&names, level, r)));
        lines.extend(location.zip(level).map_or_else(Vec::new, |(l, level)| file_lines(l, level, r, going.limited, going.tried)));
    }
    lines.extend(header_lines(followed.level, r));
    Ok(lines)
}

fn connected_to(on: &Socket, host: &str) -> Option<IpAddr> {
    let Socket::Inet(on) = on else { return None };
    let ip = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok()?;
    let mapped = matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some());
    (on.ip().is_unspecified() && on.is_ipv4() == ip.is_ipv4() && !mapped).then_some(ip)
}

fn session(config: &ReadConfig, chosen: &Chosen, ask: &Ask, host: &str, asked: Option<&str>) -> crate::tls::Session {
    let alpn = match ask.version { "HTTP/2.0" => "h2", "HTTP/3.0" => "h3", _ => "" };
    let h3 = ask.version == "HTTP/3.0";
    let https = ask.url.split_once("://").is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"));
    if !https && !h3 && ask.sni.is_none() { return crate::tls::Session { alpn: alpn.into(), ..Default::default() } }
    let address = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().is_ok();
    let server_name = ask.sni.clone().unwrap_or_else(|| if address { String::new() } else { host.into() });
    let on_address = |off: fn(&ReadLevel) -> bool| config.servers.iter().filter(|s| s.sockets.iter().any(|(a, quic)| (h3 || !quic) && a == chosen.on)).all(|s| off(&s.level));
    let same = asked.is_some_and(|a| a.eq_ignore_ascii_case(&server_name));
    let unverified = same && chosen.server.level.ssl_verify_client == 0 || on_address(|l| l.ssl_verify_client == 0);
    crate::tls::Session {
        protocol: if h3 { "TLSv1.3" } else { UNEVALUATED }.into(),
        verify: if unverified { "NONE" } else { UNEVALUATED }.into(),
        early: !on_address(|l| !l.ssl_sessions.early_data),
        server_name, alpn: alpn.into(), ..Default::default()
    }
}

fn unknown_of_tls(v: &Var, s: &crate::tls::Session) -> bool {
    if s.protocol.is_empty() { return false }
    match v {
        Var::SslProtocol => s.protocol == UNEVALUATED,
        Var::SslAlpnProtocol => s.alpn.is_empty(),
        Var::SslClientVerify | Var::SslClientSDn | Var::SslClientSigalg | Var::SslClient(_) => s.verify == UNEVALUATED,
        Var::SslEarlyData => s.early,
        _ => matches!(v, Var::SslSessionReused | Var::SslSessionId | Var::SslCipher | Var::SslCiphers | Var::SslCurve | Var::SslCurves | Var::SslSigalg | Var::SslNone),
    }
}

fn multiplexed<'a>(chosen: &Chosen<'a>, length: usize) -> Result<(&'a ReadServer, Option<usize>, crate::vars::Request), u16> {
    let (server, asked) = (chosen.server, chosen.asked.clone());
    let mut r = crate::http::unread(server.name.clone(), crate::unix::of(chosen.on), length);
    (r.method, r.uri, r.target, r.line, r.headers, r.host) = (asked.method, asked.uri, asked.target, asked.line, asked.headers.into(), asked.host);
    let captures = asked.vars.into_inner().into_iter().filter_map(|(n, v)| match v { Value::Known(v) => Some((n, crate::vars::text(&v))), _ => None });
    crate::http::name_captures(&mut r, captures.collect());
    let found = crate::http::relocated(server, &r).map_err(|_| 500u16)?;
    Ok((server, found, r))
}

fn location_line(server: &ReadServer, location: Option<usize>) -> String {
    location.map(|i| &server.locations[i]).map_or_else(|| "location none".to_string(), |l| format!("location {} {}", l.at, l.args.join(" ")))
}

struct Explained<'l, 'a, 'b>(crate::http::Scope<'l, 'a, 'b, Plain>, Option<IpAddr>);

impl<'l> At<'l, Plain> for Explained<'l, '_, '_> {
    fn enter(&mut self, level: &'l ReadLevel) {
        *self.0.to.shared.files.borrow_mut() = Some(crate::vars::Files::of(level, ""));
        self.0.to.shared.browser.set(level.browser.as_ref());
        self.0.to.shared.userid.set(Some(&level.userid));
        self.0.to.shared.referers.set(level.referers.as_ref());
        self.0.to.shared.secure_link.set(level.secure_link.as_ref());
        self.0.enter(level)
    }
}

impl Values for Explained<'_, '_, '_> {
    fn value(&self, var: &Var) -> Value { if later(var, self.0.to) { Value::Unknown } else { self.0.value(var) } }
}

impl Env for Explained<'_, '_, '_> {
    fn searching(&mut self) { *self.0.to.shared.files.borrow_mut() = None }
    fn set_var(&mut self, name: &str, value: Value) {
        if value == Value::Unknown && name != "limit_rate" { return self.0.to.set_var(name, UNEVALUATED.into()) }
        self.0.set_var(name, value)
    }
    fn set_captures(&mut self, captures: Vec<(String, Vec<u8>)>) { self.0.set_captures(captures) }
    fn clear_captures(&mut self) { self.0.clear_captures() }
    fn redirect(&mut self, uri: String, target: String) { self.0.redirect(uri, target) }
    fn set_method(&mut self, method: &str) { self.0.set_method(method) }
    fn set_internal(&mut self) { self.0.set_internal() }
    fn internal(&self) -> bool { self.0.internal() }
    fn file(&self, _: &str, _: char) -> Option<bool> { None }
    fn tested(&self, path: &str, op: char) -> Option<bool> {
        match Plain::tested(self.0.level, self.0.to, &twinx_engine::try_files::os_path(path)) {
            Ok(meta) => Some(op != 'd' || meta.is_dir()),
            Err(e) => (e.kind() == std::io::ErrorKind::NotFound).then_some(false),
        }
    }
    fn searched(&self, dir: &std::path::Path) -> bool { dir.is_dir() }
    fn picked(&mut self, uri: String, _: String) { self.0.to.to_mut().uri = uri }
    fn denied(&self) -> bool { access_line(self.0.level, self.1).is_some_and(|a| a.ends_with("status=403")) }
    fn access(&self) -> Vec<String> { access_lines(self.0.level, self.0.to, self.1) }
    fn log(&mut self, severity: &str, message: &str) { self.0.log(severity, message) }
    fn uri(&self) -> std::borrow::Cow<'_, str> { self.0.uri() }
    fn request_uri(&self) -> std::borrow::Cow<'_, str> { self.0.request_uri() }
    fn args(&self) -> std::borrow::Cow<'_, str> { self.0.args() }
}

fn access_line(level: &ReadLevel, client: Option<IpAddr>) -> Option<String> {
    let (net, _) = level.access.first()?;
    if net.is_some() && client.is_none() || level.satisfy_any { return Some("access unevaluated".into()) }
    crate::http::denied(level, client.unwrap_or(Ipv4Addr::LOCALHOST.into())).then(|| "access status=403".into())
}

fn access_lines(level: &ReadLevel, r: &crate::vars::Request, client: Option<IpAddr>) -> Vec<String> {
    let access = access_line(level, client);
    if access.as_ref().is_some_and(|a| a.ends_with("status=403")) || level.satisfy_any && allowed(level, client) { return access.into_iter().collect() }
    let request = level.auth_request.as_ref().map(|uri| format!("auth_request {} {uri} unevaluated", level.auth_request_at));
    access.into_iter().chain(auth_basic_line(level, r)).chain(request).collect()
}

fn allowed(level: &ReadLevel, client: Option<IpAddr>) -> bool {
    let ruled = client.is_some() || level.access.first().is_some_and(|(net, _)| net.is_none());
    ruled && crate::geo::verdict(&level.access, client.unwrap_or(Ipv4Addr::LOCALHOST.into())) == Some(true)
}

fn auth_basic_line(level: &ReadLevel, r: &crate::vars::Request) -> Option<String> {
    let realm = level.auth_basic.as_ref().filter(|_| level.auth_basic_user_file.is_some())?;
    let known = !realm.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r)));
    (!known || realm.render(r, &Sent::default()) != "off").then(|| format!("auth_basic {} unevaluated", level.auth_basic_at))
}

fn proxy_lines(passes: &HashMap<usize, PlainPass>, l: &ReadLocation, level: &ReadLevel, r: &crate::vars::Request, moved: bool, tried: bool) -> Vec<String> {
    let (Some(p), Some(w)) = (level.proxy_id.and_then(|id| passes.get(&id)), &level.proxy_pass) else { return Vec::new() };
    let p = Pass::from(p);
    if level.grpc || level.uwsgi || level.scgi { return vec![backend_line(p, w, level, r)] }
    let p = Pass { args: true, ..p };
    if p.url.is_some_and(|u| u.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r)))) {
        let mut lines = vec![format!("upstream {} unevaluated {}", w.at, w.value), format!("uri {} unevaluated", w.at)];
        lines.extend(proxy_header_lines(level, r, None));
        return lines;
    }
    let sent = if moved && p.uri.is_some() { Pass { uri: None, ..p } } else { p };
    let (host, uri, ssl) = match crate::http::upstream_uri(sent, r, &l.path) {
        Ok(t) => t,
        Err(e) => return vec![format!("upstream {} status=500 {e}", w.at)],
    };
    let upstream = match p.url {
        None => w.value.strip_suffix(p.uri.unwrap_or_default()).unwrap_or(&w.value).to_string(),
        Some(_) => format!("{}://{host}", if ssl { "https" } else { "http" }),
    };
    let uri = if level.try_files.is_some() && !tried || later(&Var::Args, r) { "unevaluated".to_string() } else { uri };
    let mut lines = vec![format!("upstream {} {upstream}", w.at), format!("uri {} {uri}", w.at)];
    let unix = p.unix || host.starts_with("unix:");
    lines.extend(proxy_header_lines(level, r, Some(ProxyHost::new(host, ssl, unix))));
    lines
}

fn backend_line(p: Pass<'_>, w: &Written, level: &ReadLevel, r: &crate::vars::Request) -> String {
    let name = if level.grpc { "grpc" } else if level.uwsgi { "uwsgi" } else { "scgi" };
    let Some(url) = p.url else { return format!("{name} {} {}", w.at, w.value) };
    if url.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r))) { return format!("{name} {} unevaluated {}", w.at, w.value) }
    if let Err(e) = crate::http::upstream_uri(p, r, "") { return format!("{name} {} status=500 {e}", w.at) }
    let address = url.render(r, &Sent::default());
    if level.grpc { return format!("{name} {} {address}", w.at) }
    let scheme = ["uwsgi://", "suwsgi://"].into_iter().filter(|_| level.uwsgi).find_map(|s| w.value.get(..s.len()).filter(|v| v.eq_ignore_ascii_case(s))).unwrap_or_default();
    let address = address.strip_prefix("http://").or_else(|| address.strip_prefix("https://")).unwrap_or(&address);
    format!("{name} {} {scheme}{address}", w.at)
}

fn file_lines(l: &ReadLocation, level: &ReadLevel, r: &crate::vars::Request, limited: bool, tried: bool) -> Vec<String> {
    if level.proxy_id.is_some() || level.fastcgi_id.is_some() || level.memcached_id.is_some() { return Vec::new() }
    let untried = level.try_files.is_some() && !limited;
    if let Some((name, at)) = [("stub_status", level.stub_status, &level.stub_status_at), ("empty_gif", level.empty_gif, &level.empty_gif_at)].into_iter().find(|(_, on, _)| *on).map(|(name, _, at)| (name, at)) {
        let status = if untried && !tried { "unevaluated" } else if matches!(r.method.as_str(), "GET" | "HEAD") { "status=200" } else { "status=405" };
        return vec![format!("{name} {at} {status}")];
    }
    if untried { return Vec::new() }
    let mut lines = vec![match &level.root_written {
        Some((name, w)) => format!("{name} {} {}", w.at, w.value),
        None => format!("root default {}", level.root.display()),
    }];
    if crate::dav::method(&r.method).is_some_and(|m| level.dav_methods & m != 0) { lines.push("dav unevaluated".into()); return lines }
    let vars = if level.alias.is_some() { &level.alias_vars } else { &level.root_vars };
    if vars.as_ref().is_some_and(|t| t.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r)))) {
        lines.push("file unevaluated".into());
        return lines;
    }
    if !matches!(r.method.as_str(), "GET" | "HEAD" | "POST") { lines.push("file status=405".into()); return lines }
    if level.alias.is_some() && r.rewritten() { lines.push("file status=500 alias where the URI was rewritten".into()); return lines }
    let path = crate::http::file_path(level, r, &l.path);
    let refused = if r.method == "POST" { " status=405 when it exists" } else { "" };
    if !r.uri.ends_with('/') { lines.push(format!("file {}{refused}", path.display())); return lines }
    let at = level.index_written.as_ref().map_or("default", |w| &w.at);
    lines.push(format!("index {at} {}", level.index_written.as_ref().map_or("index.html", |w| &w.value)));
    for t in &level.index {
        if t.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r))) { lines.push("file unevaluated".into()); continue }
        let name = t.render(r, &Sent::default());
        if name.starts_with('/') { lines.push(format!("internal {at} {name}")); break }
        lines.push(format!("file {}{refused}", path.join(&name).display()));
    }
    lines
}

fn proxy_header_lines(level: &ReadLevel, r: &crate::vars::Request, host: Option<ProxyHost>) -> Vec<String> {
    let known = host.is_some();
    let sent = Sent { proxy_host: host.clone(), ..Sent::default() };
    let values = crate::http::proxy_set_headers(level, r, &sent);
    let mut lines: Vec<String> = level.proxy_set_header.iter().zip(values).map(|((name, value, written), (_, rendered))| {
        let unknown = value.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r) && !(known && matches!(v, Var::ProxyHost | Var::ProxyPort))));
        match unknown {
            true => format!("proxy_header {} unevaluated {name}: {}", written.at, written.value),
            false => format!("proxy_header {} {name}: {rendered}", written.at),
        }
    }).collect();
    if !level.proxy_set_header.iter().any(|h| h.0.eq_ignore_ascii_case("host")) {
        let host = match &level.proxy_default_host {
            Some(own) => Some(own).filter(|t| !t.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r)))).map(|t| t.render(r, &sent)),
            None => host.map(|h| h.host.into_string()),
        };
        lines.push(host.map_or_else(|| "proxy_header default unevaluated Host: $proxy_host".to_string(), |h| format!("proxy_header default Host: {h}")));
    }
    if level.proxy_pass_request_headers {
        lines.push(format!("proxy_header default *: the request's other headers but {}", crate::http::PROXY_DROPPED.join(", ")));
    }
    lines
}

fn fastcgi_lines(names: &crate::vars::Names, level: &ReadLevel, r: &crate::vars::Request) -> Vec<String> {
    let Some(pass) = level.skipped_inherited("fastcgi_pass").last().filter(|_| level.fastcgi_id.is_some()) else { return Vec::new() };
    let mut lines = vec![format!("fastcgi {}:{} {}", pass.file, pass.line, pass.args.join(" "))];
    let split = level.skipped_inherited("fastcgi_split_path_info").last().and_then(|s| twinx_engine::pattern::Regex::new(s.args.first()?, false).ok());
    let (mut script, path_info) = match split.as_ref().and_then(|re| re.captures(&r.uri, &Default::default()).unwrap_or_default()) {
        Some(c) if c.count() >= 3 => (c.get(1).into_owned(), c.get(2).into_owned()),
        _ => (r.uri.clone(), String::new()),
    };
    if script.ends_with('/') && let Some(index) = level.skipped_inherited("fastcgi_index").last().and_then(|s| s.args.first()) {
        script += index;
    }
    let document_root = twinx_engine::try_files::dir(level, |t| t.render(r, &Sent::default())).display().to_string();
    let known = |name: &str| -> Option<String> {
        match name {
            "fastcgi_script_name" => return Some(script.clone()),
            "fastcgi_path_info" => return Some(path_info.clone()),
            "document_root" => return Some(document_root.clone()).filter(|_| !later(&Var::DocumentRoot, r)),
            _ => {}
        }
        let Ok(t) = crate::vars::Template::parse_in(names, &format!("${{{name}}}")) else { return None };
        let [Part::Var(v)] = &t.0[..] else { return None };
        let request = matches!(v, Var::Uri | Var::RequestMethod | Var::Args | Var::IsArgs | Var::RequestUri | Var::Host | Var::Arg(_)
            | Var::ServerName | Var::ServerAddr | Var::ServerPort | Var::ServerProtocol | Var::Capture(_)
            | Var::Scheme | Var::Https | Var::ContentLength) && !later(v, r)
            || matches!(v, Var::RemoteAddr) && !later(v, r)
            || matches!(v, Var::Http(h) if h == "content-type" || h == "content-length")
            || matches!(v, Var::User(_)) && !later(v, r);
        request.then(|| t.render(r, &Sent::default()))
    };
    for p in level.skipped_inherited("fastcgi_param") {
        let (Some(name), Some(value)) = (p.args.first(), p.args.get(1)) else { continue };
        let at = format!("{}:{}", p.file, p.line);
        match evaluate(value, &known) {
            None => lines.push(format!("fastcgi_param {at} unevaluated {name}: {value}")),
            Some(v) if v.is_empty() && p.args.get(2).is_some_and(|a| a == "if_not_empty") => {}
            Some(v) => lines.push(format!("fastcgi_param {at} {name}: {v}")),
        }
    }
    lines
}

fn evaluate(value: &str, known: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let (mut out, mut rest) = (String::new(), value);
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let braced = after.starts_with('{');
        let body = if braced { &after[1..] } else { after };
        let len = if body.starts_with(|c: char| c.is_ascii_digit()) { 1 } else { body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(body.len()) };
        if len == 0 || (braced && !body[len..].starts_with('}')) { return None }
        out.push_str(&known(&twinx_engine::template::lowered(&body[..len]))?);
        rest = &body[len + braced as usize..];
    }
    out.push_str(rest);
    Some(out)
}

fn header_lines(level: &ReadLevel, r: &crate::vars::Request) -> Vec<String> {
    level.add_header.iter().map(|(name, value, always, written)| {
        let when = if *always { "always" } else { ADDED_FOR };
        match value.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r))) {
            true => format!("header {} {when} unevaluated {name}: {}", written.at, written.value),
            false => format!("header {} {when} {name}: {}", written.at, value.render(r, &Sent::default())),
        }
    }).collect()
}

fn later(v: &Var, r: &crate::vars::Request) -> bool {
    if let Var::User(name) = v { return r.shared.vars.borrow().get(name).is_none_or(|v| v == UNEVALUATED) }
    if varies(v, r, 0) { return true }
    if let Var::SecureLink | Var::SecureLinkExpires = v {
        let Some(link) = r.shared.secure_link.get().filter(|l| l.secret.is_none()) else { return false };
        if *v == Var::SecureLinkExpires { return r.shared.secure_link_expires.borrow().is_none() }
        return [&link.variable, &link.md5].into_iter().flatten().flat_map(|t| &t.0)
            .any(|p| matches!(p, Part::Var(v) if !matches!(v, Var::SecureLink | Var::SecureLinkExpires) && later(v, r)))
    }
    if let Var::DocumentRoot = v {
        let files = r.shared.files.borrow();
        let Some(files) = files.as_ref() else { return true };
        let vars = if files.alias.is_some() { &files.alias_vars } else { &files.root_vars };
        return vars.iter().flat_map(|t| &t.0).any(|p| matches!(p, Part::Var(v) if later(v, r)))
    }
    if let Var::UidSet = v { return r.shared.userid.get().is_some_and(|u| u.enable >= twinx_engine::userid::Enable::V1) }
    if let Var::FastcgiScriptName | Var::FastcgiPathInfo = v { return r.shared.files.borrow().is_none() }
    if let Var::ContentLength = v { return crate::vars::header(r, "transfer-encoding").is_some() }
    let of_client = matches!(v, Var::RemoteAddr | Var::BinaryRemoteAddr | Var::RealipRemote(_) | Var::ProxyAddXForwardedFor | Var::Geo(_) | Var::Map(_) | Var::Split(_));
    of_client && r.peer.get() == UNKNOWN_CLIENT || matches!(v,
        Var::LimitReq | Var::LimitConn | Var::LimitRate | Var::ProxyHost | Var::ProxyPort | Var::RequestFilename | Var::RealpathRoot | Var::Set(..)
        | Var::Geoip(_) | Var::SliceRange | Var::RequestBody | Var::RequestBodyFile | Var::TcpInfo(_) | Var::ProxyProtocol(..) | Var::ProxyProtocolTlv(_))
}

const NESTED: usize = 20;

fn varies(v: &Var, r: &crate::vars::Request, depth: usize) -> bool {
    if depth == NESTED { return false }
    let any = |t: &crate::vars::Template| t.0.iter().any(|p| matches!(p, Part::Var(v) if varies(v, r, depth + 1)));
    match v {
        Var::RequestId | Var::Pid | Var::Connection | Var::ConnectionRequests | Var::ConnectionTime | Var::Pipe | Var::Stat(_)
        | Var::RemotePort | Var::RealipRemote(true) | Var::Msec | Var::TimeIso8601 | Var::TimeLocal | Var::Date(_) | Var::RequestTime | Var::RequestLength
        | Var::Status | Var::BytesSent | Var::BodyBytesSent | Var::RequestCompletion | Var::GzipRatio
        | Var::UpstreamAddr | Var::UpstreamStatus | Var::UpstreamCacheStatus | Var::UpstreamTime(_) | Var::UpstreamBytes(_)
        | Var::UpstreamHttp(_) | Var::UpstreamCookie(_) | Var::UpstreamTrailer(_) | Var::SentHttp(_) | Var::SentTrailer(_) => true,
        Var::ServerAddr => r.local.ip().is_unspecified(),
        Var::User(name) => r.shared.vars.borrow().get(name).is_some_and(|v| v == UNEVALUATED),
        Var::Args | Var::IsArgs | Var::Arg(_) => r.shared.vars.borrow().get("args").is_some_and(|v| v == UNEVALUATED),
        Var::Set(name, var) => {
            let set = r.shared.vars.borrow().get(name).map(|v| v == UNEVALUATED);
            set.unwrap_or_else(|| varies(var, r, depth + 1))
        }
        Var::Split(slot) => slot.0.get().is_some_and(|s| any(&s.source)),
        Var::Geo(geo) => geo.source().is_some_and(any),
        Var::Map(slot) => slot.0.get().is_some_and(|map| {
            any(&map.source) || map.lookup(&map.source.render(r, &Sent::default()), &r.shared.steps, &mut |_| {}).is_some_and(|(value, captures)| {
                value.0.iter().any(|p| matches!(p, Part::Var(v) if !matches!(v, Var::User(n) | Var::Set(n, _) if captures.iter().any(|c| c.0 == *n)) && varies(v, r, depth + 1)))
            })
        }),
        _ => r.ssl.as_ref().is_some_and(|s| unknown_of_tls(v, s)),
    }
}

fn default_line(chosen: &Chosen, host: Option<&str>) -> Option<String> {
    if chosen.named.is_some() { return None }
    let on = chosen.on;
    let by = chosen.default_at().map_or_else(|| format!("implicit {on} (the first server there)"), |at| format!("{at} {on}"));
    Some(format!("default_server {by}: no server_name matched \"{}\"", host.unwrap_or_default()))
}

fn server_line(s: &ReadServer) -> String {
    let listen: Vec<String> = s.listen.iter().map(|a| format!("{a}{}", if s.defaults.contains(a) { " default_server" } else { "" })).collect();
    format!("server {} listen {} server_name {}", s.at, listen.join(" "), names(&s.names))
}

fn names(names: &[twinx_engine::server_name::ServerName]) -> String {
    if names.is_empty() { return "\"\"".into() }
    names.iter().map(twinx_engine::explain::name).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted(text: &str) -> Result<Accepted, String> {
        let main = crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let dir = std::env::temp_dir();
        let built = crate::conf::analyze(&main, &dir, &crate::host::AsRoot, Vec::new()).0.map_err(|r| r.error);
        let accepted = twinx_engine::conf::accept(&main, &dir, &crate::host::AsRoot, Vec::new()).0.map_err(|r| r.error);
        assert_eq!(accepted.as_ref().err(), built.as_ref().err());
        accepted
    }

    fn explained(conf: &str, method: &str, url: &str, headers: &[&str]) -> Vec<String> {
        explained_all(conf, method, url, headers).into_iter().filter(|l| !l.starts_with("default_server ")).collect()
    }

    fn explained_all(conf: &str, method: &str, url: &str, headers: &[&str]) -> Vec<String> {
        let config = accepted(&format!("events {{ }}\nhttp {{\n{conf}\n}}")).unwrap();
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
        assert_eq!(ask(&list).unwrap(), Ask { method: "GET".into(), url: "http://a/".into(), headers: vec![("Host".into(), "b".into()), ("X-A".into(), "1".into())], sni: None, version: "HTTP/1.1", unix: None, client: None });
        assert_eq!(ask(&["GET".to_string()]).unwrap_err(), missing());
        assert_eq!(missing(), "usage: twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...] [-s NAME] [--http VERSION] [--unix PATH] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]\nrun \"twinx explain -h\" for more");
        assert!(ask(&["GET", "http://a/", "-X"].map(String::from)).is_err());
        assert_eq!(url("http://a.b:8080/x?y").unwrap(), ("a.b:8080", "a.b", 8080, "/x?y".to_string()));
        assert_eq!(url("https://[::1]?y").unwrap(), ("[::1]", "[::1]", 443, "/?y".to_string()));
        assert_eq!(url("ftp://a/").unwrap_err(), "invalid URL \"ftp://a/\": give an absolute URL such as http://example.com/");
        assert_eq!(url("/api/users").unwrap_err(), "invalid URL \"/api/users\": give an absolute URL such as http://example.com/api/users");
        assert_eq!(url("a.b/x").unwrap_err(), "invalid URL \"a.b/x\": give an absolute URL such as http://a.b/x");
    }

    fn connected(conf: &str, list: &[&str]) -> Result<Vec<String>, String> {
        let list: Vec<String> = list.iter().map(|a| a.to_string()).collect();
        answer(&accepted(&format!("events {{ }}\n{conf}")).unwrap(), &asked(&list)?)
    }

    fn asked_with(conf: &str, url: &str, options: &[&str]) -> Result<Vec<String>, String> {
        connected(&format!("http {{\n{conf}\n}}"), &[&["GET", url], options].concat())
    }

    #[test]
    fn reads_the_options_of_a_request() {
        let read = |options: &[&str]| ask(&[&["GET", "http://a/"], options].concat().iter().map(|a| a.to_string()).collect::<Vec<_>>());
        let got = read(&["-s", "b", "--http", "2", "--unix", "unix:/s", "-H", "A: -g"]).unwrap();
        assert_eq!((got.sni.as_deref(), got.version, got.unix.as_deref()), (Some("b"), "HTTP/2.0", Some("/s")));
        assert_eq!(read(&["--http", "1.0"]).unwrap().version, "HTTP/1.0");
        assert_eq!(read(&["--http", "4"]).unwrap_err(), "invalid HTTP version \"4\": give 1.0, 1.1, 2 or 3");
        for option in ["-H", "-s", "--http", "--unix", "--client"] {
            assert_eq!(read(&[option]).unwrap_err(), format!("option \"{option}\" requires an argument"));
            assert!(USAGE.contains(&format!("\n  {option} ")), "{option}");
        }
        assert!(read(&["--http", "3", "--unix", "/s"]).is_err());
        assert_eq!(read(&["--client", "2001:db8::1"]).unwrap().client, Some("2001:db8::1".parse().unwrap()));
        for bad in ["a", "", "192.0.2.7:80", "[::1]", "unix:"] {
            assert_eq!(read(&["--client", bad]).unwrap_err(), format!("invalid client address \"{bad}\": give an IPv4 or IPv6 address without a port such as 192.0.2.7"));
        }
        for both in [["--unix", "/s", "--client", "192.0.2.7"], ["--client", "192.0.2.7", "--unix", "/s"]] {
            assert!(read(&both).unwrap_err().starts_with("--client cannot be used with --unix"));
        }
    }

    fn from_client(conf: &str, url: &str, options: &[&str]) -> Vec<String> {
        let wanted = ["server ", "default_server ", "location ", "root ", "index ", "file "];
        asked_with(conf, url, options).unwrap().into_iter().filter(|l| !wanted.iter().any(|w| l.starts_with(w))).collect()
    }

    #[test]
    fn answers_an_allow_by_the_address_of_the_client() {
        let conf = "server { listen 80; listen [::]:80 ipv6only=on;\nlocation / {\nallow 192.0.2.0/24;\nallow 2001:db8::/32;\ndeny all;\n}\n}";
        let access = |url: &str, options: &[&str]| from_client(conf, url, options);
        assert_eq!(access("http://a/", &[]), ["access unevaluated"]);
        for http in ["1.0", "1.1"] {
            assert_eq!(access("http://a/", &["--http", http, "--client", "192.0.2.7"]), Vec::<String>::new());
            assert_eq!(access("http://a/", &["--http", http, "--client", "198.51.100.1"]), ["access status=403"]);
        }
        assert_eq!(access("http://[::]/", &["-H", "Host: a", "--client", "2001:db8::1"]), Vec::<String>::new());
        assert_eq!(access("http://[::]/", &["-H", "Host: a", "--client", "2001:db9::1"]), ["access status=403"]);
        for url in ["http://a/", "http://[::1]/"] {
            assert_eq!(access(url, &["--client", "2001:db8::1"]), Vec::<String>::new(), "{url}");
            assert_eq!(access(url, &["--client", "2001:db9::1"]), ["access status=403"], "{url}");
        }
        assert_eq!(access("http://127.0.0.1/", &["--client", "2001:db8::1"]), ["access unevaluated"]);
        assert_eq!(from_client("server { listen 80;\nlocation / {\nsatisfy any;\nallow 192.0.2.0/24;\ndeny all;\n}\n}", "http://a/", &["--client", "192.0.2.7"]), ["access unevaluated"]);
    }

    #[test]
    fn answers_a_geo_by_the_address_of_the_client() {
        let conf = "geo $g { default out; 192.0.2.0/24 in; }\nmap $g $m { in yes; default no; }\nserver { listen 80; listen 81 http2;\nif ($g = in) {\nreturn 200 \"$remote_addr $m\";\n}\nreturn 403 \"$remote_addr $m\";\n}";
        for options in [&["--http", "1.1"][..], &["--http", "2"]] {
            let url = if options[1] == "2" { "http://a:81/" } else { "http://a/" };
            let text = |client: &str| from_client(conf, url, &[options, &["--client", client]].concat());
            assert_eq!(text("192.0.2.7"), ["if t:6 ($g = in)", "return t:7 200 192.0.2.7 yes"]);
            assert_eq!(text("198.51.100.1"), ["return t:9 403 198.51.100.1 no"]);
        }
        assert_eq!(from_client(conf, "http://a/", &[]), ["return t:9 403 127.0.0.1 no"]);
    }

    #[test]
    fn answers_an_https_request_by_the_address_of_the_client() {
        let conf = "server { listen 443 ssl;\nssl_reject_handshake off;\nssl_certificate $ssl_server_name.crt;\nssl_certificate_key $ssl_server_name.key;\nlocation / {\nallow 192.0.2.0/24;\ndeny all;\n}\n}";
        assert_eq!(from_client(conf, "https://a/", &["-s", "a", "--client", "192.0.2.7"]), Vec::<String>::new());
        assert_eq!(from_client(conf, "https://a/", &["-s", "a", "--client", "198.51.100.1"]), ["access status=403"]);
    }

    #[test]
    fn leaves_a_client_address_nginx_may_replace_unevaluated() {
        let conf = "geo $g { default out; 192.0.2.0/24 in; }\nmap $g $m { in yes; default no; }\nserver { listen 80;\nset_real_ip_from 192.0.2.0/24;\nset $a 1;\nset $a $remote_addr;\nlocation / {\nallow 192.0.2.0/24;\ndeny all;\nadd_header X-A $a;\nadd_header X-R $remote_addr;\nadd_header X-G $g;\nadd_header X-M $m;\nadd_header X-U $uri;\n}\n}";
        let said = |client: &str| from_client(conf, "http://a/", &["--client", client]).into_iter().map(|l| l.replace(&format!("{ADDED_FOR} "), "")).collect::<Vec<_>>();
        assert_eq!(said("192.0.2.7"), [
            "access unevaluated", "header t:12 unevaluated X-A: $a", "header t:13 unevaluated X-R: $remote_addr",
            "header t:14 unevaluated X-G: $g", "header t:15 unevaluated X-M: $m", "header t:16 X-U: /",
        ]);
        assert_eq!(said("198.51.100.1"), [
            "access status=403", "header t:12 X-A: 198.51.100.1", "header t:13 X-R: 198.51.100.1", "header t:14 X-G: out", "header t:15 X-M: no", "header t:16 X-U: /",
        ]);
    }

    #[test]
    fn sends_the_address_of_the_client_upstream() {
        let conf = "server { listen 80;\nlocation / {\nproxy_set_header Host a;\nproxy_set_header X-F $proxy_add_x_forwarded_for;\nproxy_pass http://127.0.0.1:9000;\n}\nlocation /f {\nfastcgi_param REMOTE_ADDR $remote_addr;\nfastcgi_pass 127.0.0.1:9000;\n}\n}";
        let said = |conf: &str, url: &str, line: &str| from_client(conf, url, &["--client", "192.0.2.7"]).into_iter().find(|l| l.contains(line)).unwrap();
        assert_eq!(said(conf, "http://a/", " X-F: "), "proxy_header t:6 X-F: 192.0.2.7");
        assert_eq!(said(conf, "http://a/f", "fastcgi_param "), "fastcgi_param t:10 REMOTE_ADDR: 192.0.2.7");
        let trusting = conf.replace("listen 80;", "listen 80; set_real_ip_from 192.0.2.7;");
        assert_eq!(said(&trusting, "http://a/f", "fastcgi_param "), "fastcgi_param t:10 unevaluated REMOTE_ADDR: $remote_addr");
    }

    #[test]
    fn answers_a_stream_return_by_the_address_of_the_client() {
        let conf = "stream {\ngeo $g { default out; 192.0.2.0/24 in; }\nserver { listen 9000;\nreturn \"$remote_addr $g\"; }\nserver { listen 9001;\nset_real_ip_from 192.0.2.0/24;\nreturn $remote_addr; }\n}";
        let text = |to: &str, options: &[&str]| connected(conf, &[&["stream", to], options].concat()).unwrap().pop().unwrap();
        assert_eq!(text("127.0.0.1:9000", &["--client", "192.0.2.7"]), "return t:5 192.0.2.7 in");
        assert_eq!(text("127.0.0.1:9000", &["--client", "198.51.100.1"]), "return t:5 198.51.100.1 out");
        assert_eq!(text("127.0.0.1:9000", &[]), "return t:5 unevaluated $remote_addr $g");
        assert_eq!(text("127.0.0.1:9001", &["--client", "192.0.2.7"]), "return t:8 unevaluated $remote_addr");
    }

    #[test]
    fn gives_a_stream_proxy_pass_the_values_of_its_variables() {
        let conf = "stream {\nmap $server_port $to { 9000 127.0.0.1:9100; default u; }\nupstream u { server 127.0.0.1:9101; }\nserver { listen 9000; listen 9001;\nproxy_pass $to; }\nserver { listen 9002;\nproxy_pass $remote_addr:9100; }\n}";
        let to = |to: &str, options: &[&str]| connected(conf, &[&["stream", to], options].concat()).unwrap().pop().unwrap();
        assert_eq!(to("127.0.0.1:9000", &[]), "proxy_pass t:6 127.0.0.1:9100");
        assert_eq!(to("127.0.0.1:9001", &[]), "proxy_pass t:6 u");
        assert_eq!(to("127.0.0.1:9002", &[]), "proxy_pass t:8 unevaluated $remote_addr:9100");
        assert_eq!(to("127.0.0.1:9002", &["--client", "192.0.2.7"]), "proxy_pass t:8 192.0.2.7:9100");
    }

    #[test]
    fn takes_the_global_directives_out_of_the_options() {
        let list = |l: &[&str]| l.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(take(&list(&["GET", "u", "-H", "-g", "-g", "user a;", "-s", "b"]), "-g"), Ok((Some("user a;".into()), list(&["GET", "u", "-H", "-g", "-s", "b"]))));
        assert_eq!(take(&list(&["mail", "a:25"]), "-g"), Ok((None, list(&["mail", "a:25"]))));
        assert_eq!(take(&list(&["GET", "u", "-g"]), "-g"), Err("option \"-g\" requires an argument".into()));
    }

    #[test]
    fn takes_the_request_on_a_unix_socket() {
        let conf = "server { listen 80; server_name a; }\nserver { listen unix:/s;\nlocation / { add_header X $server_protocol; } }";
        assert_eq!(asked_with(conf, "http://a/", &["--unix", "/s"]).unwrap()[..3], [
            "server t:4 listen unix:/s server_name \"\"", "default_server implicit unix:/s (the first server there): no server_name matched \"a\"", "location t:5 /",
        ]);
        assert_eq!(asked_with(conf, "http://a/", &["--unix", "/t"]), Err("no server listens on unix:/t".into()));
    }

    #[test]
    fn says_what_the_server_name_of_the_handshake_changes() {
        let conf = "server { listen 443 ssl; ssl_reject_handshake on; }\nserver { listen 443 ssl; server_name a; ssl_certificate c; ssl_certificate_key k; add_header X $ssl_server_name always; }\nserver { listen 443 ssl; server_name v; ssl_certificate c; ssl_certificate_key k; ssl_client_certificate c; ssl_verify_client on; }\nserver { listen 80; server_name a; }";
        assert_eq!(asked_with(conf, "https://a/", &["-s", "x"]).unwrap(), ["handshake unrecognized_name"]);
        let said = asked_with(conf, "https://a/", &["-s", "a"]).unwrap();
        assert!(said[0].starts_with("server t:4 ") && said.contains(&"header t:4 always X: a".to_string()), "{said:?}");
        assert_eq!(asked_with(conf, "https://v/", &["-s", "a"]), Err("the request is answered with status 421".into()));
        assert!(asked_with(conf, "https://v/", &["-s", "v"]).unwrap()[0].starts_with("server t:5 "));
        assert!(asked_with(conf, "http://a/", &["-s", "x"]).unwrap()[0].starts_with("server t:6 "));
    }

    fn tls_values(conf: &str, url: &str, options: &[&str]) -> Vec<String> {
        asked_with(conf, url, options).unwrap().into_iter().filter_map(|l| l.split_once(" always").map(|(_, v)| v.trim_start().to_string())).collect()
    }

    const TLS_NAMES: [&str; 18] = [
        "ssl_protocol", "ssl_cipher", "ssl_ciphers", "ssl_curve", "ssl_curves", "ssl_sigalg", "ssl_session_id", "ssl_session_reused", "ssl_alpn_protocol",
        "ssl_ech_status", "ssl_client_verify", "ssl_client_s_dn", "ssl_client_i_dn", "ssl_client_serial", "ssl_client_cert", "ssl_client_sigalg", "ssl_early_data", "ssl_server_name",
    ];

    #[test]
    fn leaves_what_the_handshake_gives_unevaluated() {
        let headers: String = TLS_NAMES.iter().map(|n| format!("add_header {n} ${n} always;\n")).collect();
        let server = |more: &str| format!("server {{ listen 443 ssl; listen 443 quic; listen 80; server_name a; http2 on; ssl_certificate c; ssl_certificate_key k; {more}\n{headers}}}");
        let known = |more: &str, url: &str, options: &[&str]| tls_values(&server(more), url, options).into_iter().filter(|l| !l.starts_with("unevaluated ")).collect::<Vec<_>>();
        let sure = ["ssl_client_verify: NONE", "ssl_client_s_dn: ", "ssl_client_i_dn: ", "ssl_client_serial: ", "ssl_client_cert: ", "ssl_client_sigalg: ", "ssl_early_data: ", "ssl_server_name: a"];
        assert_eq!(known("", "https://a/", &[]), sure);
        assert_eq!(known("", "https://a/", &["-s", "a"]), sure);
        assert_eq!(known("", "https://a/", &["--http", "2"]), [&["ssl_alpn_protocol: h2"], &sure[..]].concat());
        assert_eq!(known("", "https://a/", &["--http", "3"]), [&["ssl_protocol: TLSv1.3", "ssl_alpn_protocol: h3"], &sure[..]].concat());
        assert_eq!(known("ssl_verify_client optional; ssl_client_certificate ca; ssl_early_data on;", "https://a/", &[]), ["ssl_server_name: a"]);
        assert_eq!(known("", "http://a/", &[]), TLS_NAMES.map(|n| format!("{n}: ")));
    }

    #[test]
    fn leaves_a_rule_for_client_certificates_unevaluated() {
        let keys = "ssl_certificate c; ssl_certificate_key k;";
        let conf = format!("map $ssl_client_verify $ok {{ SUCCESS yes; default no; }}\nserver {{ listen 443 ssl; listen 80; server_name v; {keys} ssl_verify_client optional; ssl_client_certificate ca;\nif ($ssl_client_verify != SUCCESS) {{\nreturn 403;\n}}\nadd_header X $ok always;\n}}");
        let said = from_client(&conf, "https://v/", &[]);
        assert_eq!(said, ["if t:5 unevaluated ($ssl_client_verify != SUCCESS)", "header t:8 always unevaluated X: $ok"]);
        assert_eq!(from_client(&conf, "http://v/", &[])[..2], ["if t:5 ($ssl_client_verify != SUCCESS)", "return t:6 403"]);
        let off = conf.replace("ssl_verify_client optional; ssl_client_certificate ca;", "");
        assert_eq!(from_client(&off, "https://v/", &[])[..2], ["if t:5 ($ssl_client_verify != SUCCESS)", "return t:6 403"]);
    }

    #[test]
    fn answers_ssl_client_verify_by_the_server_of_the_handshake() {
        let keys = "ssl_certificate c; ssl_certificate_key k;";
        let header = "add_header X \"$ssl_client_verify $ssl_server_name\" always;";
        let conf = format!("server {{ listen 443 ssl; server_name v; {keys} ssl_verify_client optional; ssl_client_certificate ca; {header} }}\nserver {{ listen 443 ssl; listen 444 ssl; server_name o; {keys} {header} }}");
        let value = |url: &str, options: &[&str]| tls_values(&conf, url, options).remove(0);
        let unknown = "unevaluated X: $ssl_client_verify $ssl_server_name";
        assert_eq!(value("https://o/", &[]), "X: NONE o");
        assert_eq!(value("https://v/", &[]), unknown);
        assert_eq!(value("https://v/", &["-H", "Host: o"]), unknown);
        assert_eq!(value("https://127.0.0.1/", &["-H", "Host: o"]), unknown);
        assert_eq!(value("https://127.0.0.1:444/", &[]), "X: NONE ");
        assert_eq!(value("https://[::1]:444/", &["-s", "n"]), "X: NONE n");
        assert_eq!(value("http://o:444/", &[]), "X:  ");
    }

    #[test]
    fn says_what_the_http_version_changes() {
        let conf = "server { listen 80; server_name ~^(?<n>b)(.)$; http2 on;\nlocation / { add_header X \"$server_protocol $http2 $n $2 $http_x_a $host $request_uri\" always; } }\nserver { listen 81; }";
        let header = |options: &[&str]| asked_with(conf, "http://b1/p?q", options).unwrap().last().unwrap().clone();
        assert_eq!(header(&["-H", "X-A: v"]), "header t:4 always X: HTTP/1.1  b 1 v b1 /p?q");
        assert_eq!(header(&["--http", "1.0"]), "header t:4 always X: HTTP/1.0  b 1  b1 /p?q");
        assert_eq!(header(&["--http", "2", "-H", "X-A: v"]), "header t:4 always X: HTTP/2.0 h2c b 1 v b1 /p?q");
        assert_eq!(asked_with(conf, "http://a:81/", &["--http", "2"]), Err("the request is answered with status 400".into()));
        assert_eq!(asked_with(conf, "http://a/", &["--http", "3"]), Err("no server listens on port 80 with quic".into()));
    }

    #[test]
    fn takes_an_http3_request_on_a_quic_address() {
        let keys = "ssl_certificate c; ssl_certificate_key k;";
        let conf = format!("server {{ listen 443 ssl; server_name a; {keys} }}\nserver {{ listen 443 quic; server_name b; {keys}\nlocation / {{ add_header X \"$server_protocol $https\" always; }} }}");
        let said = asked_with(&conf, "https://a/", &["--http", "3"]).unwrap();
        assert!(said[0].starts_with("server t:4 "), "{said:?}");
        assert_eq!(said[1..3], ["default_server implicit 0.0.0.0:443 (the first server there): no server_name matched \"a\"", "location t:5 /"]);
        assert_eq!(said.last().unwrap(), "header t:5 always X: HTTP/3.0 on");
    }

    #[test]
    fn reads_the_command_line_of_a_connection() {
        let read = |list: &[&str]| asked(&list.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        assert_eq!(read(&["stream", "a:90", "-s", "b"]), Ok(Asked::Stream { host: "a".into(), port: 90, sni: Some("b".into()), client: None }));
        assert_eq!(read(&["mail", "[::1]:25"]), Ok(Asked::Mail { host: "[::1]".into(), port: 25 }));
        assert_eq!(read(&["GET", "http://a/"]), Ok(Asked::Http(Ask { method: "GET".into(), url: "http://a/".into(), headers: Vec::new(), sni: None, version: "HTTP/1.1", unix: None, client: None })));
        assert_eq!(read(&["stream", "a:90", "--client", "::1"]), Ok(Asked::Stream { host: "a".into(), port: 90, sni: None, client: Some("::1".parse().unwrap()) }));
        assert_eq!(read(&["mail", "a:25", "--client", "::1"]), Err("invalid option: \"--client\"".into()));
        assert_eq!(read(&["stream", "a:90", "--client"]), Err("option \"--client\" requires an argument".into()));
        assert!(read(&["stream", "a:90", "--client", "a"]).unwrap_err().starts_with("invalid client address \"a\""));
        assert_eq!(read(&["stream"]), Err(missing()));
        assert_eq!(read(&["mail", "a:25", "-s", "b"]), Err("invalid option: \"-s\"".into()));
        assert_eq!(read(&["stream", "a:90", "-H", "A: b"]), Err("invalid option: \"-H\"".into()));
        assert_eq!(read(&["stream", "a:90", "-s"]), Err("option \"-s\" requires an argument".into()));
        for bad in ["a", ":90", "a:", "a:99999", "::1:90", "http://a:90"] {
            assert_eq!(read(&["stream", bad]), Err(format!("invalid address \"{bad}\": give HOST:PORT such as 127.0.0.1:9000")));
        }
        assert!(USAGE.contains("\n       twinx explain <config> stream|mail HOST:PORT [-s NAME] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]\n"));
    }

    #[test]
    fn says_the_stream_server_and_its_settings() {
        let conf = "stream {\nserver { listen 127.0.0.1:9000; listen 127.0.0.1:9000 udp;\nproxy_pass 127.0.0.1:9001; }\nserver {\nlisten 127.0.0.1:9000 default_server;\nserver_name b;\nreturn $remote_addr; }\nserver { listen 9002;\npass 127.0.0.1:9000; }\n}";
        assert_eq!(connected(conf, &["stream", "127.0.0.1:9000", "-s", "x"]).unwrap(), [
            "server t:5 listen 127.0.0.1:9000 default_server server_name b",
            "default_server t:6 127.0.0.1:9000",
            "listen t:6 127.0.0.1:9000 default_server",
            "return t:8 unevaluated $remote_addr",
        ]);
        assert_eq!(connected(conf, &["stream", "a:9002"]).unwrap(), [
            "server t:9 listen 0.0.0.0:9002 server_name \"\"",
            "default_server implicit 0.0.0.0:9002 (the first server there)",
            "listen t:9 9002",
            "pass t:10 unevaluated 127.0.0.1:9000",
        ]);
        assert_eq!(connected(conf, &["stream", "a:9003"]), Err("no server listens on port 9003".into()));
        assert_eq!(connected(conf, &["mail", "a:9000"]), Err("no server listens on port 9000".into()));
        let mapped = "stream {\nmap $server_port $m { 9000 \"on $server_addr\"; }\nserver { listen 9000;\nreturn \"$m $protocol\"; }\n}";
        assert_eq!(connected(mapped, &["stream", "127.0.0.1:9000"]).unwrap().last().unwrap(), "return t:5 on 127.0.0.1 TCP");
        let both = "stream {\nserver { listen 127.0.0.1:9000; listen 127.0.0.1:9000 udp;\nproxy_pass 127.0.0.1:9001; }\n}";
        assert_eq!(connected(both, &["stream", "127.0.0.1:9000"]).unwrap(), [
            "server t:3 listen 127.0.0.1:9000 127.0.0.1:9000 udp server_name \"\"",
            "default_server implicit 127.0.0.1:9000 (the first server there)",
            "listen t:3 127.0.0.1:9000",
            "listen t:3 127.0.0.1:9000 udp",
            "proxy_pass t:4 127.0.0.1:9001",
        ]);
    }

    #[test]
    fn says_when_the_stream_server_refuses_the_client() {
        let conf = "stream {\ndeny 192.0.2.0/24;\nserver { listen 9000;\nproxy_pass 127.0.0.1:9001; }\n}";
        let asked = |options: &[&str]| connected(conf, &[&["stream", "127.0.0.1:9000"], options].concat()).unwrap().split_off(2);
        assert_eq!(asked(&["--client", "192.0.2.7"]), ["access status=403"]);
        assert_eq!(asked(&["--client", "198.51.100.1"]), ["listen t:4 9000", "proxy_pass t:5 127.0.0.1:9001"]);
        assert_eq!(asked(&[]), ["access unevaluated", "listen t:4 9000", "proxy_pass t:5 127.0.0.1:9001"]);
    }

    #[test]
    fn chooses_the_stream_server_by_the_name_the_client_sends() {
        let conf = "stream {\nserver { listen 9000;\nssl_preread on;\nreturn a; }\nserver { listen 9000;\nserver_name *.b;\nreturn b; }\n}";
        assert_eq!(connected(conf, &["stream", "127.0.0.1:9000", "-s", "x.b"]).unwrap(), ["server t:6 listen 0.0.0.0:9000 server_name *.b", "listen t:6 9000", "return t:8 b"]);
        assert_eq!(connected(conf, &["stream", "127.0.0.1:9000", "-s", "c"]).unwrap(), [
            "server t:3 listen 0.0.0.0:9000 server_name \"\"",
            "default_server implicit 0.0.0.0:9000 (the first server there): no server_name matched \"c\"",
            "listen t:3 9000",
            "ssl_preread t:4 on",
            "return t:5 a",
        ]);
        let rejecting = "stream {\nserver { listen 9000 ssl;\nssl_reject_handshake on;\nreturn a; }\n}";
        assert_eq!(connected(rejecting, &["stream", "127.0.0.1:9000"]).unwrap(), [
            "server t:3 listen 0.0.0.0:9000 server_name \"\"",
            "default_server implicit 0.0.0.0:9000 (the first server there)",
            "handshake unrecognized_name",
        ]);
    }

    #[test]
    fn says_the_mail_server_and_its_settings() {
        let conf = "mail {\nauth_http 127.0.0.1:9;\nserver { listen 143; }\nserver { listen 127.0.0.2:143;\nprotocol pop3; }\n}";
        assert_eq!(connected(conf, &["mail", "127.0.0.1:143"]).unwrap(), ["server t:4 listen 0.0.0.0:143", "listen t:4 143", "protocol default imap", "auth_http t:3 127.0.0.1:9"]);
        assert_eq!(connected(conf, &["mail", "127.0.0.2:143"]).unwrap(), ["server t:5 listen 127.0.0.2:143", "listen t:5 127.0.0.2:143", "protocol t:6 pop3", "auth_http t:3 127.0.0.1:9"]);
        assert_eq!(connected(conf, &["mail", "127.0.0.1:25"]), Err("no server listens on port 25".into()));
    }

    #[test]
    fn says_the_server_and_location_on_their_lines() {
        let conf = "server { listen 127.0.0.1:8080 default_server; listen 127.0.0.1:8081; server_name a.example *.b.example www.*;\nlocation = /x { }\n}";
        assert_eq!(explained(conf, "GET", "http://a.example:8080/x", &[])[..2], [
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
    fn reads_a_server_without_listen_as_nginx_run_as_root() {
        assert_eq!(explained("server { server_name a.example; return 200; }", "GET", "http://a.example/", &[])[0], "server t:3 listen 0.0.0.0:80 server_name a.example");
    }

    #[test]
    fn chooses_the_default_server_when_no_name_matches() {
        let conf = "server { listen 127.0.0.1:8080; server_name a; }\nserver { listen 127.0.0.1:8080 default_server; server_name b; }";
        assert_eq!(server_at(conf, "http://other:8080/", &[]), "t:4");
        assert_eq!(server_at(conf, "http://a:8080/", &[]), "t:3");
    }

    #[test]
    fn says_when_the_server_is_the_default_because_no_name_matches() {
        let explicit = "server { listen 127.0.0.1:8080; server_name a; }\nserver {\nlisten 127.0.0.1:8080 default_server;\nserver_name _; }";
        assert_eq!(explained_all(explicit, "GET", "http://other:8080/", &[])[..2], [
            "server t:4 listen 127.0.0.1:8080 default_server server_name _",
            "default_server t:5 127.0.0.1:8080: no server_name matched \"other\"",
        ]);
        let implicit = "server { listen 127.0.0.1:8080; server_name a; }\nserver { listen 127.0.0.1:8080; server_name b; }";
        assert_eq!(explained_all(implicit, "GET", "http://other:8080/", &[])[..2], [
            "server t:3 listen 127.0.0.1:8080 server_name a",
            "default_server implicit 127.0.0.1:8080 (the first server there): no server_name matched \"other\"",
        ]);
        assert_eq!(explained_all(implicit, "GET", "http://127.0.0.1:8080/", &["Host: Other:80"])[1], "default_server implicit 127.0.0.1:8080 (the first server there): no server_name matched \"other\"");
        for (conf, host) in [(explicit, "a"), (explicit, "_"), (implicit, "a"), (implicit, "b")] {
            assert_eq!(explained_all(conf, "GET", &format!("http://{host}:8080/"), &[])[1], "location none");
        }
    }

    #[test]
    fn chooses_the_address_by_the_host_when_it_is_an_ip() {
        let conf = "server { listen 8080; server_name a; }\nserver { listen 127.0.0.2:8080; server_name a; }";
        assert_eq!(server_at(conf, "http://127.0.0.2:8080/", &["Host: a"]), "t:4");
        assert_eq!(server_at(conf, "http://a:8080/", &[]), "t:3");
    }

    #[test]
    fn says_the_path_of_a_unix_socket() {
        let conf = "server { listen unix:/tmp/a.sock default_server; listen 127.0.0.1:8080; server_name a; }";
        assert_eq!(explained_all(conf, "GET", "http://a:8080/", &[])[0], "server t:3 listen unix:/tmp/a.sock default_server 127.0.0.1:8080 server_name a");
        assert_eq!(explained_all(conf, "GET", "http://b:0/", &[])[1], "default_server t:3 unix:/tmp/a.sock: no server_name matched \"b\"");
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

    #[test]
    fn routes_what_was_read_as_what_was_built() {
        let text = "events { }\nhttp {\nserver { listen 127.0.0.1:8080; server_name a; location / { } location ~ ^/(?<x>r)(.) { } }\nserver { listen 127.0.0.1:8080; server_name ~^(?<n>b)\\d$; merge_slashes off; location = /x { } location /p/ { } }\n}";
        let main = crate::config::parse(text, std::path::Path::new("t"), &crate::disk::Disk).unwrap();
        let read = twinx_engine::conf::read(&main, &std::env::temp_dir(), &crate::host::Os, None).unwrap_or_else(|r| panic!("{}", r.error)).config;
        let built = crate::conf::build(&main, &std::env::temp_dir()).unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        for (host, uri) in [("a", "/rs"), ("a", "//rs"), ("a", "/"), ("b1", "/x"), ("b1", "//p/"), ("b1", "/p"), ("other", "/rs?q"), ("other", "/../x")] {
            let head = format!("GET {uri} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let seen = |at: &str, found: Option<usize>, r: crate::vars::Request| (at.to_string(), found, r.uri.clone(), r.captures.clone(), r.shared.vars.borrow().clone());
            let plain = crate::http::route(&read, &local.into(), local, &head).map(|(s, i, r)| seen(&s.at, i, r));
            assert_eq!(plain, crate::http::route(&built, &local, local, &head).map(|(s, i, r)| seen(&s.at, i, r)), "{host} {uri}");
        }
    }

    fn proxied(conf: &str, url: &str) -> Vec<String> {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, &[])[2..].iter().filter(|l| !l.starts_with("proxy_header ")).cloned().collect()
    }

    #[test]
    fn says_the_uri_proxy_pass_sends_without_a_uri_part() {
        assert_eq!(proxied("location /a/ { proxy_pass http://127.0.0.1:9000; }", "http://127.0.0.1:8080/a/b%20c?x=1"), ["upstream t:4 http://127.0.0.1:9000", "uri t:4 /a/b%20c?x=1"]);
        for (path, uri) in [("{x}", "{x}"), ("%7Bx%7D", "%7Bx%7D"), ("%41{x}", "A%7Bx%7D")] {
            assert_eq!(proxied("location /a/ { proxy_pass http://127.0.0.1:9000/c/; }", &format!("http://127.0.0.1:8080/a/{path}"))[1], format!("uri t:4 /c/{uri}"));
        }
        let conf = "upstream u { server 127.0.0.1:9000; }\nserver { listen 127.0.0.1:8080;\nlocation /a/ { proxy_pass http://u; }\n}";
        assert_eq!(explained(conf, "GET", "http://127.0.0.1:8080/x/../a/b", &[])[2..4], ["upstream t:5 http://u", "uri t:5 /x/../a/b"]);
    }

    #[test]
    fn says_the_uri_part_in_place_of_the_matched_prefix() {
        assert_eq!(proxied("location /api/ { proxy_pass http://127.0.0.1:9000/v1/; }", "http://127.0.0.1:8080/api/x/y?q=2"), ["upstream t:4 http://127.0.0.1:9000", "uri t:4 /v1/x/y?q=2"]);
        assert_eq!(proxied("location /apix { proxy_pass http://127.0.0.1:9000/x; }", "http://127.0.0.1:8080/apix"), ["upstream t:4 http://127.0.0.1:9000", "uri t:4 /x"]);
        assert_eq!(proxied("location /apix { proxy_pass http://127.0.0.1:9000/x; }", "http://127.0.0.1:8080/apixyz?a=b"), ["upstream t:4 http://127.0.0.1:9000", "uri t:4 /xyz?a=b"]);
    }

    #[test]
    fn says_the_uri_of_a_proxy_pass_with_variables() {
        let conf = "location ~ ^/r/(.*)$ { proxy_pass http://$host:9000/s/$1$is_args$args; }";
        assert_eq!(proxied(conf, "http://a:8080/r/z?k=v"), ["upstream t:4 http://a:9000", "uri t:4 /s/z?k=v"]);
        assert_eq!(proxied("location / { proxy_pass http://$arg_h; }", "http://a:8080/p?h=u"), ["upstream t:4 http://u", "uri t:4 /p?h=u"]);
        assert_eq!(proxied("location / { set $b u; proxy_pass http://$b; }", "http://a:8080/p"), ["upstream t:4 http://u", "uri t:4 /p"]);
        assert_eq!(proxied("location / { proxy_pass http://$status; }", "http://a:8080/p"), ["upstream t:4 unevaluated http://$status", "uri t:4 unevaluated"]);
    }

    #[test]
    fn says_the_uri_a_rewrite_changes() {
        let conf = "location / { rewrite ^/a(.*)$ /b$1 break; proxy_pass http://127.0.0.1:9000/x/; }";
        assert_eq!(explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", "http://a:8080/a1?k", &[])[2..5], ["rewrite t:4 /a1 -> /b1?k (break)", "upstream t:4 http://127.0.0.1:9000", "uri t:4 /b1?k"]);
    }

    #[test]
    fn says_whether_the_prefix_is_replaced_after_a_rewrite() {
        let conf = "server { listen 127.0.0.1:8080;\nrewrite ^/a/(.*)$ /i/$1 break;\nrewrite ^/d/(.*)$ /i/$1;\nbreak;\nlocation /i/ {\nrewrite ^/i/l/(.*)$ /i/$1 last;\nproxy_pass http://127.0.0.1:9000/c/;\n}\nlocation /o/ {\nrewrite ^/o/(.*)$ /i/$1 last;\n}\n}";
        for (path, uri) in [("/i/x", "/c/x"), ("/o/x", "/c/x"), ("/i/l/x", "/c/x"), ("/a/x", "/i/x"), ("/a/l/x", "/i/x"), ("/d/x", "/i/x"), ("/d/l/x", "/i/x")] {
            assert_eq!(script_of(conf, &format!("http://a:8080{path}")).last().unwrap(), &format!("uri t:9 {uri}"), "{path}");
        }
    }

    fn script_of(conf: &str, url: &str) -> Vec<String> {
        let wanted = ["location ", "rewrite ", "return ", "if ", "upstream ", "uri "];
        explained(conf, "GET", url, &[]).into_iter().skip(1).filter(|l| wanted.iter().any(|w| l.starts_with(w))).collect()
    }

    #[test]
    fn runs_rewrite_last_and_searches_the_location_again() {
        let conf = "server { listen 127.0.0.1:8080;\nlocation /a/ {\nrewrite ^/a/(.*)$ /b/$1 last;\n}\nlocation /b/ {\nproxy_pass http://127.0.0.1:9000;\n}\n}";
        assert_eq!(script_of(conf, "http://a:8080/a/z"), ["location t:4 /a/", "rewrite t:5 /a/z -> /b/z (last)", "location t:7 /b/", "upstream t:8 http://127.0.0.1:9000", "uri t:8 /b/z"]);
        let looped = "server { listen 127.0.0.1:8080;\nlocation / {\nrewrite ^ /x last;\n}\n}";
        assert_eq!(explained(looped, "GET", "http://a:8080/", &[]).last().unwrap(), "rewrite cycles status=500");
        let limited = "server { listen 127.0.0.1:8080;\nlocation /a/ {\nrewrite ^/a/(.*)$ /b/$1 last;\n}\nlocation /b/ {\n}\nlocation ~ ^/b/(a+)+\\1$ {\n}\n}";
        let bad = format!("{}!", "a".repeat(60));
        assert_eq!(explained(limited, "GET", &format!("http://a:8080/a/{bad}"), &[]).last().unwrap(), &format!("pcre2_match() failed: -47 on \"/b/{bad}\" using \"^/b/(a+)+\\1$\" status=500"));
    }

    #[test]
    fn answers_404_when_a_client_request_reaches_an_internal_location() {
        let conf = "server { listen 127.0.0.1:8080;\nlocation /i/ {\ninternal;\nproxy_pass http://127.0.0.1:9000;\n}\nlocation /a/ {\nrewrite ^/a/(.*)$ /i/$1 last;\n}\n}";
        assert_eq!(script_of(conf, "http://a:8080/i/z"), ["location t:4 /i/"]);
        assert!(explained(conf, "GET", "http://a:8080/i/z", &[]).contains(&"internal status=404".to_string()));
        assert_eq!(script_of(conf, "http://a:8080/a/z"), ["location t:8 /a/", "rewrite t:9 /a/z -> /i/z (last)", "location t:4 /i/", "upstream t:6 http://127.0.0.1:9000", "uri t:6 /i/z"]);
    }

    #[test]
    fn runs_the_server_script_first_and_ends_at_return_or_redirect() {
        let conf = "server { listen 127.0.0.1:8080;\nrewrite ^/old/(.*)$ /new/$1;\nlocation /new/ {\nreturn 302 /n$uri;\n}\nlocation /p {\nrewrite ^ http://e.example/p permanent;\n}\nlocation /t {\nreturn 200 \"t $uri\";\n}\n}";
        assert_eq!(script_of(conf, "http://a:8080/old/z"), ["location none", "rewrite t:4 /old/z -> /new/z (no flag)", "location t:5 /new/", "return t:6 302 /n/new/z"]);
        assert_eq!(script_of(conf, "http://a:8080/p"), ["location t:8 /p", "rewrite t:9 /p -> http://e.example/p (permanent)"]);
        assert_eq!(script_of(conf, "http://a:8080/t"), ["location t:11 /t", "return t:12 200 t /t"]);
    }

    #[test]
    fn gives_the_root_of_the_server_to_its_script() {
        let conf = "root /h;\nserver { listen 127.0.0.1:8080;\nset $d $document_root;\nif ($arg_r) {\nreturn 200 $document_root$uri;\n}\nlocation / {\nroot /l;\nreturn 200 $d;\n}\n}";
        assert_eq!(script_of(conf, "http://a:8080/f?r=1").last().unwrap(), "return t:7 200 /h/f");
        assert_eq!(script_of(conf, "http://a:8080/f").last().unwrap(), "return t:11 200 /h");
        let varied = "server { listen 127.0.0.1:8080;\nroot /v/$arg_d;\nreturn 200 $document_root;\n}";
        assert_eq!(script_of(varied, "http://a:8080/f?d=x").last().unwrap(), "return t:5 200 /v/x");
    }

    #[test]
    fn runs_the_server_script_again_after_try_files() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-server-script-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = format!("server {{ listen 127.0.0.1:8080; root {};\nset $x 1;\nrewrite ^/f$ /g;\nif ($uri = /r) {{\nreturn 403 no;\n}}\nlocation / {{\ntry_files /none /f;\n}}\nlocation /q {{\ntry_files /none /r;\n}}\nlocation /n {{\ntry_files /none @n;\n}}\nlocation @n {{\nreturn 200 $uri;\n}}\nlocation /g {{\nreturn 200 $x$uri;\n}}\n}}", dir.display());
        let run = |url: &str| explained(&conf, "GET", url, &[])[1..].to_vec();
        let (moved, ended, named) = (run("http://a:8080/a"), run("http://a:8080/q"), run("http://a:8080/n"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(moved, ["location t:9 /", "try_files t:10 /none /f -> /f (fallback)", "rewrite t:5 /f -> /g (no flag)", "location t:21 /g", "return t:22 200 1/g"]);
        assert_eq!(ended, ["location t:12 /q", "try_files t:13 /none /r -> /r (fallback)", "if t:6 ($uri = /r)", "return t:7 403 no"]);
        assert_eq!(named, ["location t:15 /n", "try_files t:16 /none @n -> @n (fallback)", "location t:18 @n", "return t:19 200 /n"]);
    }

    #[test]
    fn says_the_headers_of_an_internal_location_that_answers_404() {
        let conf = "add_header X-S s always;\nlocation /i/ {\ninternal;\nadd_header X-I i always;\n}";
        assert_eq!(headers_of(conf, "http://a:8080/i/z"), ["header t:7 always X-I: i"]);
    }

    fn proxy_headers_of(conf: &str, url: &str) -> Vec<String> {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, &[]).into_iter().filter(|l| l.starts_with("proxy_header ")).collect()
    }

    const PASSED: &str = "proxy_header default *: the request's other headers but host, connection, content-length, transfer-encoding, keep-alive, te, expect, upgrade";

    #[test]
    fn says_the_default_host_and_the_passed_headers() {
        assert_eq!(proxy_headers_of("location / { proxy_pass http://127.0.0.1:9000; }", "http://a:8080/"), ["proxy_header default Host: 127.0.0.1:9000", PASSED]);
        let conf = "upstream u { server 127.0.0.1:9000; }\nserver { listen 127.0.0.1:8080;\nlocation / { proxy_pass http://u; proxy_pass_request_headers off; }\n}";
        let lines: Vec<String> = explained(conf, "GET", "http://a:8080/", &[])[4..].to_vec();
        assert_eq!(lines, ["proxy_header default Host: u"]);
        assert_eq!(proxy_headers_of("location / { proxy_pass http://$status; }", "http://a:8080/"), ["proxy_header default unevaluated Host: $proxy_host", PASSED]);
    }

    #[test]
    fn says_the_host_a_map_of_proxy_host_gives_before_1_29() {
        let locations = "upstream u { server 127.0.0.1:9000; }\nserver { listen 127.0.0.1:8080;\nlocation /plain { proxy_pass http://127.0.0.1:9000; }\nlocation /named { proxy_pass http://u; }\nlocation /var { proxy_pass http://$arg_h; }\nlocation /later { proxy_pass http://$status; }\nlocation /written { proxy_set_header Host $proxy_host; proxy_pass http://u; }\nlocation /moved { rewrite ^ /to break; proxy_pass http://u; }\n}";
        let map = "map $uri $proxy_host { default other; /plain plain.map; /named named.map; /var var.map; /later later.map; /written written.map; /to to.map; }";
        for version in twinx_engine::nginx_version::VERSIONS {
            let host = |own: &str, url: &str| twinx_engine::nginx_version::with(Some(version), || {
                let lines = explained(&format!("{own}\n{locations}"), "GET", &format!("http://a:8080{url}"), &[]);
                lines.into_iter().find(|l| l.starts_with("proxy_header ") && l.contains("Host: ")).unwrap()
            });
            let mapped = twinx_engine::nginx_version::with(Some(version), || twinx_engine::nginx_version::before("1.29"));
            for (url, value, upstream) in [("/plain", "plain.map", "127.0.0.1:9000"), ("/named", "named.map", "u"), ("/var?h=v", "var.map", "v"), ("/moved", "to.map", "u")] {
                assert_eq!(host(map, url), format!("proxy_header default Host: {}", if mapped { value } else { upstream }), "{} {url}", version.minor);
                assert_eq!(host("", url), format!("proxy_header default Host: {upstream}"), "{} {url}", version.minor);
                assert_eq!(host("split_clients $uri $proxy_host { * split; }", url), format!("proxy_header default Host: {}", if mapped { "split" } else { upstream }), "{} {url}", version.minor);
                assert_eq!(host("geo $arg_ip $proxy_host { default geo; }", url), format!("proxy_header default Host: {}", if mapped { "geo" } else { upstream }), "{} {url}", version.minor);
            }
            assert_eq!(host(map, "/later"), if mapped { "proxy_header default Host: later.map" } else { "proxy_header default unevaluated Host: $proxy_host" }, "{}", version.minor);
            assert_eq!(host(map, "/written"), "proxy_header t:10 Host: written.map", "{}", version.minor);
        }
    }

    #[test]
    fn says_a_host_proxy_set_header_sets_in_place_of_the_default() {
        let conf = "location / {\nproxy_set_header Host $host;\nproxy_set_header X-P $proxy_host:$proxy_port;\nproxy_pass http://127.0.0.1:9000;\n}";
        assert_eq!(proxy_headers_of(conf, "http://A.example:8080/"), ["proxy_header t:5 Host: a.example", "proxy_header t:6 X-P: 127.0.0.1:9000:9000", PASSED]);
    }

    #[test]
    fn says_the_proxy_set_headers_a_location_inherits_from_its_server() {
        let conf = "proxy_set_header X-A \"$uri $arg_a\";\nlocation / {\nproxy_pass http://127.0.0.1:9000;\n}";
        assert_eq!(proxy_headers_of(conf, "http://a:8080/x?a=1"), ["proxy_header t:4 X-A: /x 1", "proxy_header default Host: 127.0.0.1:9000", PASSED]);
    }

    #[test]
    fn says_only_the_proxy_set_headers_of_a_location_with_its_own() {
        let conf = "proxy_set_header X-A a;\nlocation / {\nproxy_set_header X-B b;\nproxy_pass http://127.0.0.1:9000;\n}";
        assert_eq!(proxy_headers_of(conf, "http://a:8080/"), ["proxy_header t:6 X-B: b", "proxy_header default Host: 127.0.0.1:9000", PASSED]);
    }

    #[test]
    fn says_a_header_an_empty_value_removes() {
        let conf = "location / {\nproxy_set_header Accept \"\";\nproxy_set_header X-S $status;\nproxy_pass http://127.0.0.1:9000;\n}";
        assert_eq!(proxy_headers_of(conf, "http://a:8080/"), ["proxy_header t:5 Accept: ", "proxy_header t:6 unevaluated X-S: $status", "proxy_header default Host: 127.0.0.1:9000", PASSED]);
    }

    fn backend_of(name: &str, conf: &str, url: &str) -> Vec<String> {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, &[]).into_iter().filter(|l| ["upstream ", "uri ", "proxy_header ", "file ", "root ", name].iter().any(|n| l.starts_with(n))).collect()
    }

    #[test]
    fn says_where_grpc_pass_sends_the_request() {
        let conf = "location / {\ngrpc_pass grpcs://127.0.0.1:9000;\ngrpc_set_header X a;\n}\nlocation /v {\ngrpc_pass grpc://$arg_b;\n}\nlocation /u {\ngrpc_pass $upstream_addr;\n}\nlocation /p {\nproxy_pass http://127.0.0.1:9001;\nlocation /p/g {\ngrpc_pass 127.0.0.1:9002;\n}\n}";
        assert_eq!(backend_of("grpc", conf, "http://a:8080/x"), ["grpc t:5 grpcs://127.0.0.1:9000"]);
        assert_eq!(backend_of("grpc", conf, "http://a:8080/v?b=127.0.0.1:9003"), ["grpc t:9 grpc://127.0.0.1:9003"]);
        assert_eq!(backend_of("grpc", conf, "http://a:8080/v"), ["grpc t:9 status=500 no host in upstream \"\""]);
        assert_eq!(backend_of("grpc", conf, "http://a:8080/u"), ["grpc t:12 unevaluated $upstream_addr"]);
        assert_eq!(backend_of("grpc", conf, "http://a:8080/p/g"), ["grpc t:17 127.0.0.1:9002"]);
    }

    #[test]
    fn says_where_uwsgi_pass_sends_the_request() {
        let conf = "location / {\nuwsgi_pass 127.0.0.1:9000;\nuwsgi_param X a;\n}\nlocation /v {\nuwsgi_pass suwsgi://$arg_b;\n}\nlocation /w {\nuwsgi_pass $arg_b;\n}\nlocation /u {\nuwsgi_pass uwsgi://$upstream_addr;\n}";
        assert_eq!(backend_of("uwsgi", conf, "http://a:8080/x"), ["uwsgi t:5 127.0.0.1:9000"]);
        assert_eq!(backend_of("uwsgi", conf, "http://a:8080/v?b=127.0.0.1:9003"), ["uwsgi t:9 suwsgi://127.0.0.1:9003"]);
        assert_eq!(backend_of("uwsgi", conf, "http://a:8080/w?b=127.0.0.1:9003"), ["uwsgi t:12 127.0.0.1:9003"]);
        assert_eq!(backend_of("uwsgi", conf, "http://a:8080/u"), ["uwsgi t:15 unevaluated uwsgi://$upstream_addr"]);
    }

    #[test]
    fn says_where_scgi_pass_sends_the_request() {
        let conf = "location / {\nscgi_pass unix:/run/scgi.sock;\nscgi_param X a;\n}\nlocation /v {\nscgi_pass $arg_b;\n}\nlocation /u {\nscgi_pass $upstream_addr;\n}\nlocation /i {\nscgi_pass 127.0.0.1:9000;\nif ($arg_c) {\nscgi_pass 127.0.0.1:9001;\n}\n}";
        assert_eq!(backend_of("scgi", conf, "http://a:8080/x"), ["scgi t:5 unix:/run/scgi.sock"]);
        assert_eq!(backend_of("scgi", conf, "http://a:8080/v?b=127.0.0.1:9003"), ["scgi t:9 127.0.0.1:9003"]);
        assert_eq!(backend_of("scgi", conf, "http://a:8080/u"), ["scgi t:12 unevaluated $upstream_addr"]);
        assert_eq!(backend_of("scgi", conf, "http://a:8080/i"), ["scgi t:15 127.0.0.1:9000"]);
        assert_eq!(backend_of("scgi", conf, "http://a:8080/i?c=1"), ["scgi t:17 127.0.0.1:9001"]);
    }

    fn fastcgi_of(conf: &str, url: &str, headers: &[&str]) -> Vec<String> {
        let text = format!("events {{ }}\nhttp {{\nserver {{ listen 127.0.0.1:8080;\n{conf}\n}}\n}}");
        let config = accepted(&text);
        let mut list = vec!["GET".to_string(), url.to_string()];
        headers.iter().for_each(|h| list.extend(["-H".to_string(), h.to_string()]));
        explain(&config.unwrap(), &ask(&list).unwrap()).unwrap().into_iter().filter(|l| l.starts_with("fastcgi")).collect()
    }

    #[test]
    fn says_the_fastcgi_params_of_an_included_file() {
        let file = std::env::temp_dir().join(format!("twinx-explain-fastcgi-{}.conf", std::process::id()));
        std::fs::write(&file, "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\nfastcgi_param QUERY_STRING $query_string;\nfastcgi_param REQUEST_METHOD $request_method;\nfastcgi_param REMOTE_ADDR $remote_addr;\n").unwrap();
        let conf = format!("root /srv/www;\nlocation ~ \\.php$ {{\ninclude {};\nfastcgi_pass 127.0.0.1:9000;\n}}", file.display());
        let lines = fastcgi_of(&conf, "http://a:8080/x/i.php?a=1", &[]);
        std::fs::remove_file(&file).ok();
        let f = file.display();
        assert_eq!(lines, [
            "fastcgi t:7 127.0.0.1:9000".to_string(),
            format!("fastcgi_param {f}:1 SCRIPT_FILENAME: /srv/www/x/i.php"),
            format!("fastcgi_param {f}:2 QUERY_STRING: a=1"),
            format!("fastcgi_param {f}:3 REQUEST_METHOD: GET"),
            format!("fastcgi_param {f}:4 REMOTE_ADDR: 127.0.0.1"),
        ]);
    }

    #[test]
    fn runs_try_files_against_the_filesystem() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-try-files-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("x.html"), "x").unwrap();
        std::fs::write(dir.join("index.html"), "i").unwrap();
        let conf = format!("root {};\nlocation / {{\ntry_files $uri $uri/ /index.php?$args;\n}}\nlocation ~ \\.php$ {{\nfastcgi_param Q $query_string;\nfastcgi_param U $uri;\nfastcgi_pass 127.0.0.1:9000;\n}}\nlocation /s/ {{\ntry_files $uri =404;\n}}", dir.display());
        let run = |conf: &str, url: &str| {
            let text = format!("events {{ }}\nhttp {{\nserver {{ listen 127.0.0.1:8080;\n{conf}\n}}\n}}");
            let config = accepted(&text);
            explain(&config.unwrap(), &ask(&["GET".to_string(), url.to_string()]).unwrap()).unwrap()[1..].iter().filter(|l| !l.starts_with("default_server ")).cloned().collect::<Vec<_>>()
        };
        let tf = "try_files t:6 $uri $uri/ /index.php?$args ->";
        let fallback = run(&conf, "http://a:8080/blog/post?x=1");
        let file = run(&conf, "http://a:8080/x.html");
        let directory = run(&conf, "http://a:8080/d");
        let index = run(&conf, "http://a:8080/");
        let status = run(&conf, "http://a:8080/s/none");
        let away = run(&conf.replace(&dir.display().to_string(), "/twinx-no-such-dir"), "http://a:8080/x.html");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(fallback, ["location t:5 /".to_string(), format!("{tf} /index.php?x=1 (fallback)"), "location t:8 ~ \\.php$".into(),
            "fastcgi t:11 127.0.0.1:9000".into(), "fastcgi_param t:9 Q: x=1".into(), "fastcgi_param t:10 U: /index.php".into()]);
        assert_eq!(file, ["location t:5 /".to_string(), format!("{tf} /x.html (file {}/x.html)", dir.display())]);
        assert_eq!(directory, ["location t:5 /".to_string(), format!("{tf} /d (file {}/d)", dir.display())]);
        assert_eq!(index, ["location t:5 /".to_string(), format!("{tf} / (file {}/)", dir.display()), "index -> /index.html".into(),
            "location t:5 /".into(), format!("{tf} /index.html (file {}/index.html)", dir.display())]);
        assert_eq!(status, ["location t:13 /s/", "try_files t:14 $uri =404 -> =404 (fallback)"]);
        assert_eq!(away, ["location t:5 /", "try_files t:6 unevaluated $uri $uri/ /index.php?$args"]);
    }

    #[test]
    fn says_access_before_try_files() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-access-try-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "f").unwrap();
        let d = dir.display();
        let conf = format!("server {{ listen 80; root {d};\nlocation / {{ allow 10.0.0.0/8; deny all; try_files $uri @app; }}\nlocation /u {{ allow 10.0.0.0/8; deny all; try_files /f$pid @app; }}\nlocation /any {{ satisfy any; deny all; try_files $uri @app; }}\nlocation /deny {{ deny all; try_files $uri @app; }}\nlocation /allow {{ allow all; try_files $uri @app; }}\nlocation @app {{ return 200; }}\n}}");
        let run = |path: &str, options: &[&str]| from_client(&conf, &format!("http://a{path}"), options);
        let fallback = run("/none", &[]);
        let file = run("/f", &[]);
        let unknown = run("/u", &[]);
        let any = run("/any", &["--client", "10.0.0.1"]);
        let deny = run("/deny", &[]);
        let allow = run("/allow", &[]);
        let inside = run("/none", &["--client", "10.0.0.1"]);
        let outside = run("/none", &["--client", "192.0.2.7"]);
        std::fs::remove_dir_all(&dir).ok();
        let moved = |at: usize| format!("try_files t:{at} $uri @app -> @app (fallback)");
        assert_eq!(fallback, ["access unevaluated", &moved(4), "return t:9 200"]);
        assert_eq!(file, ["access unevaluated", &format!("try_files t:4 $uri @app -> /f (file {d}/f)")]);
        assert_eq!(unknown, ["access unevaluated", "try_files t:5 unevaluated /f$pid @app"]);
        assert_eq!(any, ["access unevaluated", &moved(6), "return t:9 200"]);
        assert_eq!(deny, ["access status=403"]);
        assert_eq!(allow, [&moved(8), "return t:9 200"]);
        assert_eq!(inside, [&moved(4), "return t:9 200"]);
        assert_eq!(outside, ["access status=403"]);
    }

    #[test]
    fn says_auth_basic_where_the_server_asks_for_the_password() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-auth-basic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display();
        let conf = format!("map $http_x $realm {{ default off; b r; }}\nserver {{ listen 80; root {d};\nauth_basic r; auth_basic_user_file /none/users;\nlocation / {{ }}\nlocation /own {{\nauth_basic $realm;\nproxy_pass http://127.0.0.1:81; }}\nlocation /off {{ auth_basic off; try_files $uri @app; }}\nlocation /try {{ try_files $uri @app; }}\nlocation /return {{ return 204; }}\nlocation /deny {{ deny all; try_files $uri @app; }}\nlocation /all {{ allow 192.0.2.0/24; deny all; }}\nlocation /any {{ satisfy any; allow 192.0.2.0/24; deny all; try_files $uri @app; }}\nlocation /open {{ satisfy any; allow all; }}\nlocation /unruled {{ satisfy any; allow 192.0.2.0/24; }}\nlocation /except {{ limit_except GET {{\nauth_basic w; }} }}\nlocation /unknown {{\nauth_basic $request_id; }}\nlocation @app {{ auth_basic off; return 200; }}\n}}\nserver {{ listen 81; location / {{ auth_basic r; }} }}");
        let run = |path: &str, options: &[&str]| from_client(&conf, &format!("http://a{path}"), options);
        let (inside, outside) = (["--client", "192.0.2.7"], ["--client", "198.51.100.1"]);
        let (off, tried, any_in, any_out, any) = (run("/off", &[]), run("/try", &[]), run("/any", &inside), run("/any", &outside), run("/any", &[]));
        let (deny, returned) = (run("/deny", &[]), run("/return", &[]));
        std::fs::remove_dir_all(&dir).ok();
        let moved = |at: usize| format!("try_files t:{at} $uri @app -> @app (fallback)");
        let (asks, answered) = ("auth_basic t:5 unevaluated", "return t:22 200");
        assert_eq!(run("/", &[]), [asks]);
        assert_eq!(run("/", &["-H", "Authorization: Basic YTpi"]), [asks]);
        assert_eq!(off, [&moved(10), answered]);
        assert_eq!(tried, [asks, &moved(11), answered]);
        assert_eq!(returned, ["return t:12 204"]);
        assert_eq!(deny, ["access status=403"]);
        assert_eq!(any_in, ["access unevaluated", &moved(15), answered]);
        assert_eq!(any_out, ["access unevaluated", asks, &moved(15), answered]);
        assert_eq!(any, any_out);
        assert_eq!(run("/all", &inside), [asks]);
        assert_eq!(run("/all", &outside), ["access status=403"]);
        assert_eq!(run("/all", &[]), ["access unevaluated", asks]);
        assert_eq!(run("/open", &[]), ["access unevaluated"]);
        assert_eq!(run("/unruled", &outside), ["access unevaluated", asks]);
        assert_eq!(run("/own", &[])[0], "upstream t:9 http://127.0.0.1:81");
        assert_eq!(run("/own", &["-H", "X: b"])[..2], ["auth_basic t:8 unevaluated", "upstream t:9 http://127.0.0.1:81"]);
        assert_eq!(run("/unknown", &[]), ["auth_basic t:21 unevaluated"]);
        let written = |method: &str| connected(&format!("http {{\n{conf}\n}}"), &[method, "http://a/except"]).unwrap();
        assert!(written("GET").contains(&asks.to_string()));
        assert!(written("DELETE").contains(&"auth_basic t:19 unevaluated".to_string()));
        assert_eq!(from_client(&conf, "http://a:81/", &[]), [""; 0]);
    }

    #[test]
    fn says_auth_request_where_the_server_sends_the_subrequest() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-auth-request-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display();
        let conf = format!("server {{ listen 80; root {d}; auth_basic_user_file /none/users;\nauth_request /auth;\nlocation / {{ }}\nlocation /own {{\nauth_request /own?a=$uri;\nproxy_pass http://127.0.0.1:81; }}\nlocation /off {{ auth_request off; try_files $uri @app; }}\nlocation /try {{ try_files $uri @app; }}\nlocation /both {{\nauth_basic r;\ntry_files $uri @app; }}\nlocation /return {{ return 204; }}\nlocation /deny {{ deny all; try_files $uri @app; }}\nlocation /all {{ allow 192.0.2.0/24; deny all; }}\nlocation /any {{ satisfy any; allow 192.0.2.0/24; deny all; try_files $uri @app; }}\nlocation /open {{ satisfy any; allow all; }}\nlocation /unruled {{ satisfy any; }}\nlocation @app {{ auth_request off; return 200; }}\n}}");
        let run = |path: &str, options: &[&str]| from_client(&conf, &format!("http://a{path}"), options);
        let (inside, outside) = (["--client", "192.0.2.7"], ["--client", "198.51.100.1"]);
        let (off, tried, both) = (run("/off", &[]), run("/try", &[]), run("/both", &[]));
        let (any_in, any_out, any) = (run("/any", &inside), run("/any", &outside), run("/any", &[]));
        let (deny, returned) = (run("/deny", &[]), run("/return", &[]));
        std::fs::remove_dir_all(&dir).ok();
        let moved = |at: usize| format!("try_files t:{at} $uri @app -> @app (fallback)");
        let (asks, answered) = ("auth_request t:4 /auth unevaluated", "return t:20 200");
        assert_eq!(run("/", &[]), [asks]);
        assert_eq!(run("/own", &[])[..2], ["auth_request t:7 /own?a=$uri unevaluated", "upstream t:8 http://127.0.0.1:81"]);
        assert_eq!(off, [&moved(9), answered]);
        assert_eq!(tried, [asks, &moved(10), answered]);
        assert_eq!(both, ["auth_basic t:12 unevaluated", asks, &moved(13), answered]);
        assert_eq!(returned, ["return t:14 204"]);
        assert_eq!(deny, ["access status=403"]);
        assert_eq!(run("/all", &inside), [asks]);
        assert_eq!(run("/all", &outside), ["access status=403"]);
        assert_eq!(run("/all", &[]), ["access unevaluated", asks]);
        assert_eq!(any_in, ["access unevaluated", &moved(17), answered]);
        assert_eq!(any_out, ["access unevaluated", asks, &moved(17), answered]);
        assert_eq!(any, any_out);
        assert_eq!(run("/open", &[]), ["access unevaluated"]);
        assert_eq!(run("/unruled", &inside), [asks]);
    }

    #[test]
    fn leaves_try_files_with_an_unknown_variable_unevaluated() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "f").unwrap();
        let d = dir.display().to_string();
        let conf = format!("server {{ listen 127.0.0.1:8080; root {d};\nlocation / {{ try_files $uri /f$request_id =404; }}\nlocation /l {{ try_files /none /f$pid; }}\nlocation /n {{ try_files /none @n$pid; }}\nlocation /p {{ try_files /f$pid /f; proxy_pass http://127.0.0.1:81; }}\nlocation @n {{ return 200 n; }}\n}}");
        let run = |path: &str| explained(&conf, "GET", &format!("http://a:8080{path}"), &[])[2..].to_vec();
        let (known, unknown, last, named, passed) = (run("/f"), run("/x"), run("/l"), run("/n"), run("/p"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(known, [format!("try_files t:4 $uri /f$request_id =404 -> /f (file {d}/f)")]);
        assert_eq!(unknown, ["try_files t:4 unevaluated $uri /f$request_id =404"]);
        assert_eq!(last, ["try_files t:5 unevaluated /none /f$pid"]);
        assert_eq!(named, ["try_files t:6 unevaluated /none @n$pid"]);
        assert_eq!(passed[..3], ["try_files t:7 unevaluated /f$pid /f", "upstream t:7 http://127.0.0.1:81", "uri t:7 unevaluated"]);
    }

    #[test]
    fn leaves_try_files_and_alias_to_the_rules_of_the_engine() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-steps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "f").unwrap();
        std::fs::write(dir.join("index.html"), "i").unwrap();
        let d = dir.display().to_string();
        let conf = format!("server {{ listen 127.0.0.1:8080; root {d};\nlocation /a/ {{ alias {d}/; }}\nlocation /l/ {{ rewrite ^/l/(.*)$ /a/$1 last; }}\nlocation /b/ {{ alias {d}/; rewrite ^ /b/f break; try_files $uri =404; }}\nlocation /e/ {{ try_files /none /f; limit_except GET {{ }} }}\nlocation /n/ {{ try_files /none @no; }}\nlocation / {{ try_files $uri $uri/ =404; }}\n}}");
        let run = |method: &str, path: &str| explained(&conf, method, &format!("http://a:8080{path}"), &[])[2..].to_vec();
        let (last, broken, limited, unnamed, put) = (run("GET", "/l/f"), run("GET", "/b/f"), run("POST", "/e/x"), run("GET", "/n/x"), run("PUT", "/"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(last, ["rewrite t:5 /l/f -> /a/f (last)".to_string(), "location t:4 /a/".into(), format!("alias t:4 {d}/"), format!("file {d}/f")]);
        assert_eq!(broken, ["rewrite t:6 /b/f -> /b/f (break)", "try_files t:6 status=500 alias where the URI was rewritten"]);
        assert_eq!(limited, ["limit_except t:7 (GET) applies".to_string(), format!("root t:3 {d}"), format!("file {d}/e/x status=405 when it exists")]);
        assert_eq!(unnamed, ["try_files t:8 /none @no -> @no (fallback)"]);
        assert_eq!(put, [format!("try_files t:9 $uri $uri/ =404 -> / (file {d}/)")]);
    }

    #[test]
    fn a_true_if_leaves_the_try_files_of_its_location() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-if-try-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display().to_string();
        let conf = format!("server {{ listen 127.0.0.1:8080; root {d};\nlocation /s/ {{ if ($arg_q) {{ }} try_files /none =418; }}\nlocation /p/ {{ if ($arg_q) {{ proxy_pass http://127.0.0.1:81; }} try_files /none =418; }}\n}}");
        let run = |path: &str| explained(&conf, "GET", &format!("http://a:8080{path}"), &[])[2..].to_vec();
        let (file, passed, not) = (run("/s/x?q=1"), run("/p/x?q=1"), run("/p/x"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(file, ["if t:4 ($arg_q)".to_string(), format!("root t:3 {d}"), format!("file {d}/s/x")]);
        assert_eq!(passed[..3], ["if t:5 ($arg_q)", "upstream t:5 http://127.0.0.1:81", "uri t:5 /p/x?q=1"]);
        assert_eq!(not, ["try_files t:5 /none =418 -> =418 (fallback)"]);
    }

    #[test]
    fn looks_for_a_file_as_serving_does_with_and_without_open_file_cache() {
        let dir = std::env::temp_dir().join(format!("twinx-explain-ofc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), "a").unwrap();
        for cache in ["", "open_file_cache max=10;"] {
            let conf = format!("server {{ listen 127.0.0.1:8080; root {}; {cache}\nlocation / {{\ntry_files $uri =404;\n}}\n}}", dir.display());
            let tried = |url: &str| explained(&conf, "GET", url, &[])[2].clone();
            assert_eq!(tried("http://a:8080/a"), format!("try_files t:5 $uri =404 -> /a (file {}/a)", dir.display()));
            assert_eq!(tried("http://a:8080/b"), "try_files t:5 $uri =404 -> =404 (fallback)");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn adds_fastcgi_index_to_a_directory_uri() {
        let conf = "location / {\nfastcgi_index index.php;\nfastcgi_param SCRIPT_NAME $fastcgi_script_name;\nfastcgi_pass unix:/run/php.sock;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/d/", &[]), ["fastcgi t:7 unix:/run/php.sock", "fastcgi_param t:6 SCRIPT_NAME: /d/index.php"]);
        assert_eq!(fastcgi_of(conf, "http://a:8080/d/a", &[]), ["fastcgi t:7 unix:/run/php.sock", "fastcgi_param t:6 SCRIPT_NAME: /d/a"]);
    }

    #[test]
    fn says_a_variable_set_gives_a_value_to() {
        let conf = "location / {\nset $x \"v-$arg_a\";\nfastcgi_param X $x;\nfastcgi_pass 127.0.0.1:9000;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/?a=1", &[]), ["fastcgi t:7 127.0.0.1:9000", "fastcgi_param t:6 X: v-1"]);
    }

    #[test]
    fn refuses_a_variable_nothing_declares_as_nginx_does() {
        let refused = |conf: &str| {
            let text = format!("events {{ }}\nhttp {{\nserver {{ listen 127.0.0.1:8080;\n{conf}\n}}\n}}");
            accepted(&text).unwrap_err()
        };
        assert_eq!(refused("location / {\nfastcgi_param X $nope;\nfastcgi_pass 127.0.0.1:9000;\n}"), "unknown \"nope\" variable");
        assert!(refused("location / {\nadd_header X $nope;\n}").starts_with("unknown \"nope\" variable"));
    }

    #[test]
    fn splits_the_path_info_off_the_script_name() {
        let conf = "location ~ \\.php(/|$) {\nfastcgi_split_path_info ^(.+\\.php)(/.*)$;\nfastcgi_param SCRIPT_NAME $fastcgi_script_name;\nfastcgi_param PATH_INFO $fastcgi_path_info;\nfastcgi_pass 127.0.0.1:9000;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/a.php/b/c?q", &[]), ["fastcgi t:8 127.0.0.1:9000", "fastcgi_param t:6 SCRIPT_NAME: /a.php", "fastcgi_param t:7 PATH_INFO: /b/c"]);
        assert_eq!(fastcgi_of(conf, "http://a:8080/a.php", &[]), ["fastcgi t:8 127.0.0.1:9000", "fastcgi_param t:6 SCRIPT_NAME: /a.php", "fastcgi_param t:7 PATH_INFO: "]);
    }

    #[test]
    fn says_the_fastcgi_lines_of_an_if_that_applies() {
        let conf = "root /srv;\nfastcgi_param S server;\nlocation /own/ {\nfastcgi_param D $document_root$fastcgi_script_name;\nfastcgi_index i.php;\nfastcgi_pass 127.0.0.1:9000;\nif ($arg_a) { root /other; }\nif ($arg_b) { fastcgi_pass 127.0.0.1:9001; }\nif ($arg_c) { proxy_pass http://127.0.0.1:9002; }\n}\nlocation /inh/ {\nfastcgi_pass 127.0.0.1:9000;\nif ($arg_a) { }\nlocation /inh/in/ { if ($arg_a) { } }\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/own/?a=1", &[]), ["fastcgi t:9 127.0.0.1:9000", "fastcgi_param t:7 D: /other/own/i.php"]);
        assert_eq!(fastcgi_of(conf, "http://a:8080/own/x?b=1", &[]), ["fastcgi t:11 127.0.0.1:9001", "fastcgi_param t:7 D: /srv/own/x"]);
        assert!(fastcgi_of(conf, "http://a:8080/own/x?c=1", &[]).is_empty());
        assert_eq!(fastcgi_of(conf, "http://a:8080/inh/x?a=1", &[]), ["fastcgi t:15 127.0.0.1:9000", "fastcgi_param t:5 S: server"]);
        assert!(fastcgi_of(conf, "http://a:8080/inh/in/x?a=1", &[]).is_empty());
    }

    #[test]
    fn says_the_fastcgi_lines_of_a_limit_except_that_applies() {
        let conf = "location / {\nfastcgi_param M $request_method;\nfastcgi_pass 127.0.0.1:9000;\nif ($arg_b) { fastcgi_pass 127.0.0.1:9001; }\nlimit_except GET { allow all; }\n}\nlocation /p/ {\nfastcgi_pass 127.0.0.1:9000;\nlimit_except GET { proxy_pass http://127.0.0.1:9002; }\nlocation /p/in/ { limit_except GET { allow all; } }\n}";
        let posted = |path: &str| explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "POST", &format!("http://a:8080{path}"), &[]).into_iter().filter(|l| l.starts_with("fastcgi")).collect::<Vec<_>>();
        assert_eq!(posted("/x?b=1"), ["fastcgi t:6 127.0.0.1:9000", "fastcgi_param t:5 M: POST"]);
        assert!(posted("/p/x").is_empty());
        assert!(posted("/p/in/x").is_empty());
    }

    #[test]
    fn says_only_the_fastcgi_params_of_a_location_with_its_own() {
        let conf = "fastcgi_param A a;\nfastcgi_param B $server_port;\nlocation / {\nfastcgi_param C $uri;\nfastcgi_pass 127.0.0.1:9000;\n}\nlocation /i/ {\nfastcgi_pass 127.0.0.1:9000;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/x", &[]), ["fastcgi t:8 127.0.0.1:9000", "fastcgi_param t:7 C: /x"]);
        assert_eq!(fastcgi_of(conf, "http://a:8080/i/", &[]), ["fastcgi t:11 127.0.0.1:9000", "fastcgi_param t:4 A: a", "fastcgi_param t:5 B: 8080"]);
        assert!(fastcgi_of("fastcgi_param A a;\nlocation / { }", "http://a:8080/", &[]).is_empty());
    }

    #[test]
    fn leaves_out_an_empty_param_with_if_not_empty() {
        let conf = "location / {\nfastcgi_param CONTENT_TYPE $content_type if_not_empty;\nfastcgi_param CONTENT_LENGTH $content_length;\nfastcgi_pass 127.0.0.1:9000;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/", &[]), ["fastcgi t:7 127.0.0.1:9000", "fastcgi_param t:6 CONTENT_LENGTH: "]);
        assert_eq!(fastcgi_of(conf, "http://a:8080/", &["Content-Type: text/plain"]), ["fastcgi t:7 127.0.0.1:9000", "fastcgi_param t:5 CONTENT_TYPE: text/plain", "fastcgi_param t:6 CONTENT_LENGTH: "]);
    }

    fn limits_of(conf: &str, method: &str) -> Vec<String> {
        let wanted = ["limit_except ", "if ", "access ", "upstream "];
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), method, "http://a:8080/", &[]).into_iter().filter(|l| wanted.iter().any(|w| l.starts_with(w))).collect()
    }

    #[test]
    fn says_whether_limit_except_applies() {
        let conf = "location / {\nproxy_pass http://127.0.0.1:9000;\nif ($request_method) { }\nlimit_except GET {\nproxy_pass http://127.0.0.1:9001;\n}\n}";
        assert_eq!(limits_of(conf, "GET"), ["limit_except t:7 (GET) not applied", "if t:6 ($request_method)", "upstream t:5 http://127.0.0.1:9000"]);
        assert_eq!(limits_of(conf, "HEAD"), ["limit_except t:7 (GET) not applied", "if t:6 ($request_method)", "upstream t:5 http://127.0.0.1:9000"]);
        assert_eq!(limits_of(conf, "POST"), ["limit_except t:7 (GET) applies", "upstream t:8 http://127.0.0.1:9001"]);
        let conf = "location / {\nproxy_pass http://127.0.0.1:9000;\nlimit_except GET POST {\ndeny all;\n}\n}";
        assert_eq!(limits_of(conf, "POST"), ["limit_except t:6 (GET POST) not applied", "upstream t:5 http://127.0.0.1:9000"]);
        assert_eq!(limits_of(conf, "PUT"), ["limit_except t:6 (GET POST) applies", "access status=403"]);
        assert_eq!(limits_of("location / {\nallow 127.0.0.1;\ndeny all;\n}", "GET"), ["access unevaluated"]);
        assert_eq!(limits_of("location / {\nallow all;\ndeny 127.0.0.1;\n}", "GET"), Vec::<String>::new());
    }

    fn ifs_of(conf: &str, url: &str, headers: &[&str]) -> Vec<String> {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, headers).into_iter().filter(|l| l.starts_with("if ") || l.starts_with("upstream ") || l.starts_with("header ")).collect()
    }

    #[test]
    fn takes_the_level_of_the_if_that_holds() {
        let conf = "location / {\nproxy_pass http://127.0.0.1:9000;\nif ($arg_x = 1) {\nproxy_pass http://127.0.0.1:9001;\n}\nif ($http_x_y ~* ^a\\d+$) {\nadd_header X-I i;\n}\n}";
        assert_eq!(ifs_of(conf, "http://a:8080/?x=1", &[]), ["if t:6 ($arg_x = 1)", "upstream t:7 http://127.0.0.1:9001"]);
        assert_eq!(ifs_of(conf, "http://a:8080/?x=2", &[]), ["upstream t:5 http://127.0.0.1:9000"]);
        assert_eq!(ifs_of(conf, "http://a:8080/?x=1", &["X-Y: A12"]), [
            "if t:6 ($arg_x = 1)".to_string(), "if t:9 ($http_x_y ~* ^a\\d+$)".into(), "upstream t:5 http://127.0.0.1:9000".into(), format!("header t:10 {ADDED_FOR} X-I: i"),
        ]);
        assert_eq!(ifs_of("location / {\nif ($request_method = GET) {\nreturn 204;\n}\nif ($request_method = GET) { }\n}", "http://a:8080/", &[]), ["if t:5 ($request_method = GET)"]);
    }

    #[test]
    fn leaves_a_condition_on_files_unevaluated_and_runs_set() {
        let conf = "location / {\nif (!-f $request_filename) {\nadd_header X-F f;\n}\nif ($uri) { }\nset $a 1;\nif ($a) { }\n}";
        assert_eq!(ifs_of(conf, "http://a:8080/", &[]), ["if t:5 unevaluated (!-f $request_filename)", "if t:8 ($uri)", "if t:10 ($a)"]);
    }

    #[test]
    fn evaluates_invalid_referer_with_the_referer_given() {
        let conf = "location / {\nvalid_referers a.example;\nif ($invalid_referer) {\nreturn 403;\n}\n}\nlocation /none {\nvalid_referers none a.example;\nif ($invalid_referer) { }\n}\nlocation /no {\nif ($invalid_referer) { }\n}";
        let refused = ["if t:6 ($invalid_referer)"];
        assert_eq!(ifs_of(conf, "http://a:8080/", &[]), refused);
        assert_eq!(ifs_of(conf, "http://a:8080/", &["Referer: http://b.example/"]), refused);
        assert_eq!(ifs_of(conf, "http://a:8080/", &["Referer: http://a.example/x"]), Vec::<String>::new());
        assert_eq!(ifs_of(conf, "http://a:8080/none", &[]), Vec::<String>::new());
        assert_eq!(ifs_of(conf, "http://a:8080/none", &["Referer: http://b.example/"]), ["if t:12 ($invalid_referer)"]);
        assert_eq!(ifs_of(conf, "http://a:8080/no", &["Referer: http://b.example/"]), Vec::<String>::new());
    }

    #[test]
    fn evaluates_secure_link_with_the_arguments_given() {
        let conf = "secure_link $arg_h,$arg_e;\nsecure_link_md5 $secure_link_expires$uri;\nlocation / {\nif ($secure_link = \"\") { }\nif ($secure_link = 0) { }\nif ($secure_link = 1) { }\nadd_header X-E $secure_link_expires;\n}\nlocation /plain {\nsecure_link $arg_h;\nif ($secure_link) { }\n}\nlocation /p/ {\nsecure_link_secret s;\nif ($secure_link = f) { }\n}";
        let header = |e: &str| format!("header t:10 {ADDED_FOR} X-E: {e}");
        assert_eq!(ifs_of(conf, "http://a:8080/s?h=FwdS0zTgMi_TMug79DkVQw&e=4102444800", &[]), ["if t:9 ($secure_link = 1)".to_string(), header("4102444800")]);
        assert_eq!(ifs_of(conf, "http://a:8080/s?h=YQq7jP8xWwYXipLKVtNf_Q&e=1", &[]), ["if t:8 ($secure_link = 0)".to_string(), header("1")]);
        assert_eq!(ifs_of(conf, "http://a:8080/s?h=YQq7jP8xWwYXipLKVtNf_Q&e=2", &[]), ["if t:7 ($secure_link =  )".to_string(), header("2")]);
        assert_eq!(ifs_of(conf, "http://a:8080/plain?h=TwLZ7zzJ00uu4jsbjzK9lg", &[]), ["if t:14 ($secure_link)"]);
        assert_eq!(ifs_of(conf, "http://a:8080/plain?h=x", &[]), Vec::<String>::new());
        assert_eq!(ifs_of(conf, "http://a:8080/p/bc7b36fe4d2924e49800d9b3dc4a325c/f", &[]), ["if t:18 ($secure_link = f)"]);
    }

    #[test]
    fn leaves_a_secure_link_of_an_unknown_value_unevaluated() {
        let conf = "location / {\nsecure_link $arg_h;\nsecure_link_md5 $uri$status;\nif ($secure_link = \"\") {\nreturn 403;\n}\nadd_header X-E $secure_link_expires;\n}\nlocation /none {\nif ($secure_link = \"\") { }\n}";
        assert_eq!(ifs_of(conf, "http://a:8080/s?h=x", &[]), ["if t:7 unevaluated ($secure_link =  )".to_string(), format!("header t:10 {ADDED_FOR} unevaluated X-E: $secure_link_expires")]);
        assert_eq!(ifs_of(conf, "http://a:8080/none", &[]), ["if t:13 ($secure_link =  )"]);
    }

    #[test]
    fn evaluates_the_browser_variables_with_the_user_agent_given() {
        let conf = "modern_browser gecko 1.0;\nmodern_browser msie 5.0;\nancient_browser Lynx;\nlocation / {\nif ($modern_browser) { }\nif ($ancient_browser) { }\nif ($msie) { }\n}\nlocation /v {\nmodern_browser_value new;\nif ($modern_browser = new) { }\n}";
        let (modern, ancient, msie) = ("if t:8 ($modern_browser)", "if t:9 ($ancient_browser)", "if t:10 ($msie)");
        assert_eq!(ifs_of(conf, "http://a:8080/", &["User-Agent: Mozilla/5.0 (X11; rv:109.0) Gecko"]), [modern]);
        assert_eq!(ifs_of(conf, "http://a:8080/", &["User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows)"]), [modern, msie]);
        assert_eq!(ifs_of(conf, "http://a:8080/", &["User-Agent: Lynx/2"]), [ancient]);
        assert_eq!(ifs_of(conf, "http://a:8080/", &[]), [ancient]);
        assert_eq!(ifs_of(conf, "http://a:8080/v", &["User-Agent: Mozilla/5.0 (X11; rv:109.0) Gecko"]), ["if t:14 ($modern_browser = new)"]);
    }

    #[test]
    fn evaluates_uid_got_with_the_cookie_given() {
        let conf = "userid on;\nuserid_name u;\nlocation / {\nif ($uid_got) { }\nif ($uid_set) { }\nif ($uid_reset) { }\n}\nlocation /off {\nuserid off;\nif ($uid_got) { }\nif ($uid_set) { }\n}";
        let cookie = "Cookie: u=fwAAAWH9mGQAAAAAAwMDAg==";
        assert_eq!(ifs_of(conf, "http://a:8080/", &[cookie]), ["if t:7 ($uid_got)", "if t:8 unevaluated ($uid_set)"]);
        assert_eq!(ifs_of(conf, "http://a:8080/", &[]), ["if t:8 unevaluated ($uid_set)"]);
        assert_eq!(ifs_of(conf, "http://a:8080/off", &[cookie]), Vec::<String>::new());
    }

    #[test]
    fn evaluates_the_document_root_of_the_level() {
        let conf = "root /h;\nlocation / {\nroot /l;\nadd_header X-D $document_root;\nadd_header X-S $fastcgi_script_name;\n}\nlocation /h {\nadd_header X-D $document_root;\n}\nlocation ~ ^/a/(.*)$ {\nalias /al/$1/$arg_d;\nadd_header X-D $document_root;\n}\nlocation /if {\nif ($uri) {\nroot /i;\nadd_header X-D $document_root;\n}\n}";
        let said = |url: &str| headers_of(conf, url).iter().map(|l| l.split_once(ADDED_FOR).unwrap().1.to_string()).collect::<Vec<_>>();
        assert_eq!(said("http://a:8080/f"), [" X-D: /l", " X-S: /f"]);
        assert_eq!(said("http://a:8080/h"), [" X-D: /h"]);
        assert_eq!(said("http://a:8080/a/q?d=z"), [" X-D: /al/q/z"]);
        assert_eq!(said("http://a:8080/if"), [" X-D: /i"]);
    }

    #[test]
    fn leaves_what_the_options_do_not_give_unevaluated() {
        let conf = "location / {\nroot /x/$status;\nadd_header A $document_root;\nadd_header B $realpath_root;\nadd_header C $slice_range;\nadd_header D $request_body;\nadd_header E $request_body_file;\nadd_header F $tcpinfo_rtt;\nadd_header G $proxy_protocol_addr;\nadd_header H $geoip_country_code;\nfastcgi_param R $document_root;\nfastcgi_pass 127.0.0.1:9000;\n}";
        let headers = headers_of(conf, "http://a:8080/");
        assert_eq!((headers.len(), headers.iter().filter(|l| l.contains(" unevaluated ")).count()), (8, 8), "{headers:?}");
        assert_eq!(fastcgi_of(conf, "http://a:8080/", &[])[1], "fastcgi_param t:14 unevaluated R: $document_root");
        let length = "location / {\nif ($content_length = \"\") { }\n}";
        assert_eq!(ifs_of(length, "http://a:8080/", &[]), ["if t:5 ($content_length =  )"]);
        assert_eq!(ifs_of(length, "http://a:8080/", &["Transfer-Encoding: chunked"]), ["if t:5 unevaluated ($content_length =  )"]);
    }

    const OWN: [&str; 17] = [
        "request_id", "remote_port", "realip_remote_port", "pid", "connection", "connection_requests", "connection_time", "pipe", "connections_active",
        "msec", "time_iso8601", "time_local", "date_gmt", "date_local", "request_time", "request_length", "connections_waiting",
    ];

    #[test]
    fn leaves_what_differs_between_requests_unevaluated() {
        for name in OWN {
            let conf = format!("location / {{\nadd_header X ${name};\n}}\nlocation /if {{\nif (${name} = 1) {{ }}\n}}\nlocation /p {{\nproxy_set_header X a${name};\nproxy_pass http://127.0.0.1:9000;\n}}\nlocation /set {{\nset $a ${name};\nadd_header X $a;\n}}");
            assert_eq!(headers_of(&conf, "http://a:8080/"), [format!("header t:5 {ADDED_FOR} unevaluated X: ${name}")]);
            assert_eq!(ifs_of(&conf, "http://a:8080/if", &[]), [format!("if t:8 unevaluated (${name} = 1)")]);
            assert_eq!(proxy_headers_of(&conf, "http://a:8080/p")[0], format!("proxy_header t:11 unevaluated X: a${name}"));
            assert_eq!(headers_of(&conf, "http://a:8080/set"), [format!("header t:16 {ADDED_FOR} unevaluated X: $a")]);
        }
    }

    #[test]
    fn leaves_a_variable_set_from_an_unknown_value_unevaluated() {
        let said = |body: &str| explained(&format!("server {{ listen 80;\nlocation / {{\nset $f $request_filename;\n{body}\n}}\n}}"), "GET", "http://a/u", &[])[2..].to_vec();
        assert_eq!(said("if ($f = \"\") {\nreturn 403;\n}\nreturn 204;"), ["if t:6 unevaluated ($f =  )", "return t:9 204"]);
        assert_eq!(said("add_header X $f;\nreturn 204;"), ["return t:7 204".to_string(), format!("header t:6 {ADDED_FOR} unevaluated X: $f")]);
        assert_eq!(said("return 200 $f;"), ["return t:6 unevaluated 200 $f"]);
        assert_eq!(said("proxy_pass http://127.0.0.1:9000/$f;")[..2], ["upstream t:6 unevaluated http://127.0.0.1:9000/$f", "uri t:6 unevaluated"]);
        assert_eq!(said("set $g x$f;\nif ($g = x) {\nreturn 403;\n}\nadd_header X $g;\nreturn 200 $g;"), [
            "if t:7 unevaluated ($g = x)".to_string(), "return t:11 unevaluated 200 $g".into(), format!("header t:10 {ADDED_FOR} unevaluated X: $g"),
        ]);
    }

    #[test]
    fn knows_a_variable_set_again_from_a_known_value() {
        let said = |body: &str| explained(&format!("server {{ listen 80;\nlocation / {{\nset $f $request_filename;\nset $g x$f;\nset $f $uri;\nset $g y$f;\n{body}\n}}\n}}"), "GET", "http://a/u", &[])[2..].to_vec();
        assert_eq!(said("if ($f = \"\") {\nreturn 403;\n}\nif ($f = /u) {\nreturn 204;\n}"), ["if t:12 ($f = /u)", "return t:13 204"]);
        assert_eq!(said("add_header X $f;\nadd_header Y $g;\nreturn 200 $f;"), ["return t:11 200 /u".to_string(), format!("header t:9 {ADDED_FOR} X: /u"), format!("header t:10 {ADDED_FOR} Y: y/u")]);
        assert_eq!(said("proxy_pass http://127.0.0.1:9000$f;")[..2], ["upstream t:9 http://127.0.0.1:9000", "uri t:9 /u"]);
    }

    #[test]
    fn leaves_a_table_of_what_differs_between_requests_unevaluated() {
        let conf = "map $request_id $by { default d; }\nmap $by $twice { default d; }\nmap $uri $of { default $msec; /k known; ~^/c/(?<c>.*)$ $c; }\nmap $a $set { \"\" none; default some; }\nsplit_clients $request_id $half { 50% a; * b; }\ngeo $remote_port $g { default d; }\nserver { listen 80;\nif ($uri = /s) {\nset $a $pid;\n}\nadd_header A $by;\nadd_header B $twice;\nadd_header C $of;\nadd_header D $set;\nadd_header E $half;\nadd_header F $g;\n}";
        let known = |url: &str| explained(conf, "GET", url, &[]).into_iter().filter_map(|l| l.split_once(ADDED_FOR).filter(|(_, v)| !v.starts_with(" unevaluated")).map(|(_, v)| v.to_string())).collect::<Vec<_>>();
        assert_eq!(known("http://a/"), [" D: none"]);
        assert_eq!(known("http://a/k"), [" C: known", " D: none"]);
        assert_eq!(known("http://a/c/v"), [" C: v", " D: none"]);
        assert_eq!(known("http://a/s"), Vec::<String>::new());
    }

    #[test]
    fn leaves_a_table_of_the_response_unevaluated() {
        for name in ["status", "bytes_sent", "body_bytes_sent", "upstream_addr", "upstream_status", "upstream_cache_status", "upstream_response_time", "upstream_response_length", "upstream_http_x", "upstream_cookie_x", "upstream_trailer_x", "sent_http_x", "sent_trailer_x"] {
            let conf = format!("map ${name} $by {{ default d; }}\nmap $by $twice {{ default d; }}\nmap $uri $of {{ default ${name}; /k known; }}\nmap $of $deep {{ default d; known k; }}\nsplit_clients ${name} $half {{ 50% a; * b; }}\ngeo ${name} $g {{ default d; }}\nmap $uri $sure {{ default yes; }}\nmap $sure $both {{ yes y; }}\nserver {{ listen 80;\nadd_header A $by;\nadd_header B $twice;\nadd_header C $of;\nadd_header D $deep;\nadd_header E $half;\nadd_header F $g;\nadd_header G $sure;\nadd_header H $both;\n}}");
            let said = |url: &str| explained(&conf, "GET", url, &[]).into_iter().filter_map(|l| l.split_once(ADDED_FOR).map(|(_, v)| v.trim().to_string())).collect::<Vec<_>>();
            let unknown = ["unevaluated A: $by", "unevaluated B: $twice", "unevaluated C: $of", "unevaluated D: $deep", "unevaluated E: $half", "unevaluated F: $g", "G: yes", "H: y"];
            assert_eq!(said("http://a/"), unknown, "{name}");
            let known = ["unevaluated A: $by", "unevaluated B: $twice", "C: known", "D: k", "unevaluated E: $half", "unevaluated F: $g", "G: yes", "H: y"];
            assert_eq!(said("http://a/k"), known, "{name}");
        }
    }

    #[test]
    fn leaves_a_return_a_rewrite_or_a_fallback_that_differs_between_requests_unevaluated() {
        let conf = "location /r {\nreturn 200 \"$msec $uri\";\n}\nlocation /w {\nrewrite ^ /to?t=$request_id last;\n}\nlocation /t {\nroot /usr;\ntry_files $uri /to?t=$pid;\n}\nlocation /to {\nreturn 204;\n}";
        let said = |url: &str| explained(&format!("server {{ listen 80;\n{conf}\n}}"), "GET", url, &[])[2..].to_vec();
        assert_eq!(said("http://a/r"), ["return t:5 unevaluated 200 $msec $uri"]);
        assert_eq!(said("http://a/w"), ["rewrite t:8 unevaluated ^ /to?t=$request_id last", "location t:14 /to", "return t:15 204"]);
        assert_eq!(said("http://a/t/no-such-file"), ["try_files t:12 unevaluated $uri /to?t=$pid"]);
    }

    #[test]
    fn leaves_the_uri_unevaluated_after_a_set_of_args_that_differs_between_requests() {
        let conf = "server { listen 80;\nlocation / {\nset $args $request_id;\nadd_header X $args;\nproxy_pass http://127.0.0.1:9000;\n}\n}";
        let lines = explained(conf, "GET", "http://a/?q=1", &[]);
        assert!(lines.contains(&"uri t:7 unevaluated".to_string()), "{lines:?}");
        assert_eq!(lines.last().unwrap(), &format!("header t:6 {ADDED_FOR} unevaluated X: $args"));
    }

    #[test]
    fn gives_server_addr_the_address_connected_to() {
        let said = |listen: &str, url: &str| headers_at(listen, "add_header X $server_addr:$server_port;", url);
        let unknown = " unevaluated X: $server_addr:$server_port";
        for (listen, url, wanted) in [
            ("80", "http://192.0.2.1/", " X: 192.0.2.1:80"),
            ("*:8080", "http://192.0.2.1:8080/", " X: 192.0.2.1:8080"),
            ("[::]:80", "http://[2001:db8::1]/", " X: 2001:db8::1:80"),
            ("127.0.0.1:80", "http://a/", " X: 127.0.0.1:80"),
            ("127.0.0.1:80", "http://192.0.2.1/", " X: 127.0.0.1:80"),
            ("[::1]:80", "http://a/", " X: ::1:80"),
            ("80", "http://a/", unknown),
            ("[::]:80", "http://a/", unknown),
            ("80", "http://0.0.0.0/", unknown),
            ("80", "http://[2001:db8::1]/", unknown),
            ("[::]:80 ipv6only=off", "http://192.0.2.1/", unknown),
            ("[::]:80 ipv6only=off", "http://[::ffff:192.0.2.1]/", unknown),
        ] {
            assert_eq!(said(listen, url), [wanted], "{listen} {url}");
        }
        let both = "80; listen 192.0.2.1:80";
        assert_eq!(said(both, "http://192.0.2.1/"), [" X: 192.0.2.1:80"]);
        assert_eq!(said(both, "http://192.0.2.2/"), [" X: 192.0.2.2:80"]);
        assert_eq!(said(both, "http://a/"), [unknown]);
        let unix = asked_with("server { listen unix:/s;\nadd_header X $server_addr;\n}", "http://192.0.2.1/", &["--unix", "/s"]).unwrap();
        assert_eq!(unix.last().unwrap(), &format!("header t:4 {ADDED_FOR} X: unix:/s"));
        let http2 = asked_with("server { listen 80 http2;\nadd_header X $server_addr;\n}", "http://192.0.2.1/", &["--http", "2"]).unwrap();
        assert_eq!(http2.last().unwrap(), &format!("header t:4 {ADDED_FOR} X: 192.0.2.1"));
    }

    fn headers_at(listen: &str, body: &str, url: &str) -> Vec<String> {
        let lines = explained(&format!("server {{ listen {listen};\n{body}\n}}"), "GET", url, &[]);
        lines.into_iter().filter_map(|l| l.split_once(ADDED_FOR).map(|(_, v)| v.to_string())).collect()
    }

    #[test]
    fn reads_server_addr_in_a_table_only_when_it_is_known() {
        let conf = "map $server_addr $m { default other; 192.0.2.1 own; }\nmap $uri $v { default $server_addr; }\ngeo $server_addr $g { default out; 192.0.2.0/24 in; }\nsplit_clients $server_addr $s { * all; }\nserver { listen 80;\nset $a $server_addr;\nadd_header M $m;\nadd_header V $v;\nadd_header G $g;\nadd_header S $s;\nadd_header A $a;\n}";
        let said = |url: &str| explained(conf, "GET", url, &[]).into_iter().filter_map(|l| l.split_once(ADDED_FOR).map(|(_, v)| v.trim().to_string())).collect::<Vec<_>>();
        assert_eq!(said("http://192.0.2.1/"), ["M: own", "V: 192.0.2.1", "G: in", "S: all", "A: 192.0.2.1"]);
        assert_eq!(said("http://a/"), ["unevaluated M: $m", "unevaluated V: $v", "unevaluated G: $g", "unevaluated S: $s", "unevaluated A: $a"]);
    }

    #[test]
    fn uses_server_addr_in_a_directive_only_when_it_is_known() {
        let conf = "server { listen 80;\nlocation /r {\nreturn 200 $server_addr;\n}\nlocation /w {\nrewrite ^ /to?a=$server_addr last;\n}\nlocation /t {\nroot /usr;\ntry_files $uri /to?a=$server_addr;\n}\nlocation /p {\nproxy_pass http://$server_addr:9000;\n}\nlocation /f {\nfastcgi_param A $server_addr;\nfastcgi_pass 127.0.0.1:9000;\n}\nlocation /to {\nreturn 200 $args;\n}\n}";
        let said = |url: &str| explained(conf, "GET", url, &[])[2..].to_vec();
        assert_eq!(said("http://192.0.2.1/r"), ["return t:5 200 192.0.2.1"]);
        assert_eq!(said("http://a/r"), ["return t:5 unevaluated 200 $server_addr"]);
        assert_eq!(said("http://192.0.2.1/w").last().unwrap(), "return t:22 200 a=192.0.2.1");
        assert_eq!(said("http://a/w")[0], "rewrite t:8 unevaluated ^ /to?a=$server_addr last");
        assert_eq!(said("http://192.0.2.1/t/no-such-file").last().unwrap(), "return t:22 200 a=192.0.2.1");
        assert_eq!(said("http://a/t/no-such-file")[0], "try_files t:12 unevaluated $uri /to?a=$server_addr");
        assert_eq!(said("http://192.0.2.1/p")[0], "upstream t:15 http://192.0.2.1:9000");
        assert_eq!(said("http://a/p")[..2], ["upstream t:15 unevaluated http://$server_addr:9000", "uri t:15 unevaluated"]);
        assert_eq!(said("http://192.0.2.1/f")[1], "fastcgi_param t:18 A: 192.0.2.1");
        assert_eq!(said("http://a/f")[1], "fastcgi_param t:18 unevaluated A: $server_addr");
    }

    #[test]
    fn leaves_an_index_that_differs_between_requests_unevaluated() {
        let lines = explained("server { listen 80;\nroot /r;\nindex $msec.html i.html;\n}\n", "GET", "http://a/", &[]);
        assert!(!lines.iter().any(|l| l.contains("file /r/") && !l.ends_with("/i.html")), "{lines:?}");
        let lines = explained("server { listen 80;\nlocation / {\nroot /r;\nindex $msec.html i.html;\n}\n}", "GET", "http://a/", &[]);
        assert_eq!(lines[lines.len() - 2..], ["file unevaluated", "file /r/i.html"]);
    }

    fn headers_of(conf: &str, url: &str) -> Vec<String> {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, &[]).into_iter().filter(|l| l.starts_with("header ")).collect()
    }

    #[test]
    fn says_the_headers_a_location_inherits_from_its_server() {
        let conf = "add_header X-A a;\nadd_header X-B b;\nlocation / { }";
        assert_eq!(headers_of(conf, "http://a:8080/"), [format!("header t:4 {ADDED_FOR} X-A: a"), format!("header t:5 {ADDED_FOR} X-B: b")]);
        assert_eq!(headers_of("add_header X-A a;", "http://a:8080/"), [format!("header t:4 {ADDED_FOR} X-A: a")]);
    }

    #[test]
    fn says_only_the_headers_of_a_location_with_its_own() {
        let conf = "add_header X-A a;\nlocation / {\nadd_header X-C c;\n}\nlocation /m/ {\nadd_header_inherit merge;\nadd_header X-M m;\n}";
        assert_eq!(headers_of(conf, "http://a:8080/"), [format!("header t:6 {ADDED_FOR} X-C: c")]);
        assert_eq!(headers_of(conf, "http://a:8080/m/"), [format!("header t:10 {ADDED_FOR} X-M: m"), format!("header t:4 {ADDED_FOR} X-A: a")]);
        assert_eq!(headers_of("add_header X-A a;\nlocation / { add_header_inherit off; }", "http://a:8080/"), Vec::<String>::new());
    }

    #[test]
    fn says_always_for_a_header_added_to_every_status() {
        assert_eq!(headers_of("add_header X-A \"a b\" always;", "http://a:8080/"), ["header t:4 always X-A: a b"]);
    }

    #[test]
    fn evaluates_a_value_with_the_request() {
        let conf = "server_name s.example;\nlocation ~ ^/(?<p>\\w+)$ { add_header X-H \"$host $uri $server_name $p $arg_a\"; }";
        assert_eq!(headers_of(conf, "http://A.example:8080/x?a=1"), [format!("header t:5 {ADDED_FOR} X-H: a.example /x s.example x 1")]);
    }

    #[test]
    fn leaves_a_value_known_only_with_the_response_as_written() {
        let conf = "add_header X-U \"$host:$upstream_status\" always;\nadd_header X-S $sent_http_etag;";
        assert_eq!(headers_of(conf, "http://a:8080/"), ["header t:4 always unevaluated X-U: $host:$upstream_status".to_string(), format!("header t:5 {ADDED_FOR} unevaluated X-S: $sent_http_etag")]);
    }

    fn files_of(conf: &str, method: &str, url: &str) -> Vec<String> {
        let wanted = ["root ", "alias ", "file ", "index ", "internal "];
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), method, url, &[]).into_iter().filter(|l| wanted.iter().any(|w| l.starts_with(w))).collect()
    }

    #[test]
    fn says_the_root_and_the_file_a_location_serves() {
        let conf = "root /srv;\nlocation / { proxy_pass http://127.0.0.1:9000; }\nlocation /static/ {\nroot /var/www;\n}\nlocation /in/ { }";
        assert_eq!(files_of(conf, "GET", "http://a:8080/static/logo.png"), ["root t:7 /var/www", "file /var/www/static/logo.png"]);
        assert_eq!(files_of(conf, "GET", "http://a:8080/in/a%20b.txt?x=1"), ["root t:4 /srv", "file /srv/in/a b.txt"]);
        assert!(files_of(conf, "GET", "http://a:8080/x").is_empty());
        assert_eq!(files_of(conf, "PUT", "http://a:8080/static/a"), ["root t:7 /var/www", "file status=405"]);
        let default = explained("server { listen 127.0.0.1:8080;\nlocation / { }\n}", "GET", "http://a:8080/a", &[]);
        assert_eq!(default[2..], [format!("root default {}", std::env::temp_dir().join("html").display()), format!("file {}", std::env::temp_dir().join("html/a").display())]);
    }

    #[test]
    fn leaves_a_method_of_dav_methods_unevaluated() {
        let conf = "root /srv;\nlocation / { }\nlocation /dav/ {\ndav_methods PUT DELETE MKCOL COPY MOVE;\nlocation /dav/off/ { dav_methods off; }\nlocation /dav/in/ { }\n}\nlocation /put/ { dav_methods put; }\nlocation /var/ { root /srv/$request_id; dav_methods PUT; }\nlocation /gif/ { empty_gif; dav_methods PUT; }";
        let last = |method: &str, path: &str| files_of(conf, method, &format!("http://a:8080{path}")).pop();
        for method in ["PUT", "DELETE", "MKCOL", "COPY", "MOVE"] {
            for path in ["/dav/f", "/dav/d/", "/dav/in/f"] {
                assert_eq!(files_of(conf, method, &format!("http://a:8080{path}")), ["root t:4 /srv"], "{method} {path}");
                assert_eq!(explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), method, &format!("http://a:8080{path}"), &[]).last().unwrap(), "dav unevaluated", "{method} {path}");
            }
            for path in ["/f", "/dav/off/f"] { assert_eq!(last(method, path).unwrap(), "file status=405", "{method} {path}"); }
            assert_eq!(last(method, "/put/f").unwrap() == "file status=405", method != "PUT", "{method}");
        }
        assert_eq!(last("PATCH", "/dav/f").unwrap(), "file status=405");
        assert_eq!(last("GET", "/dav/f").unwrap(), "file /srv/dav/f");
        assert_eq!(last("DELETE", "/var/f").unwrap(), "file unevaluated");
        assert!(last("PUT", "/var/f").unwrap().starts_with("root "));
        let gif = explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "PUT", "http://a:8080/gif/f", &[]);
        assert!(gif.last().unwrap().starts_with("empty_gif ") && gif.last().unwrap().ends_with("status=405"), "{gif:?}");
    }

    #[test]
    fn says_that_a_post_to_a_file_that_exists_is_refused() {
        let conf = "root /srv;\nlocation / { }\nlocation /ix/ {\nindex a.html b.html /fallback;\n}\nlocation /al/ {\nalias /data/;\n}\nlocation /dav/ { dav_methods PUT DELETE MKCOL COPY MOVE; }\nlocation /le/ {\nlimit_except GET {\nallow all;\n}\n}\nlocation /var/ { root /srv/$request_id; }\nlocation /iv/ { index $request_id b.html; }";
        for (method, refused) in [("GET", ""), ("HEAD", ""), ("POST", " status=405 when it exists")] {
            let said = |path: &str| files_of(conf, method, &format!("http://a:8080{path}"));
            for (path, root, file) in [("/f", "root t:4 /srv", "/srv/f"), ("/al/f", "alias t:10 /data/", "/data/f"), ("/dav/f", "root t:4 /srv", "/srv/dav/f"), ("/le/f", "root t:4 /srv", "/srv/le/f")] {
                assert_eq!(said(path), [root.to_string(), format!("file {file}{refused}")], "{method} {path}");
            }
            assert_eq!(said("/ix/"), [
                "root t:4 /srv".to_string(), "index t:7 a.html b.html /fallback".into(),
                format!("file /srv/ix/a.html{refused}"), format!("file /srv/ix/b.html{refused}"), "internal t:7 /fallback".into(),
            ], "{method}");
            assert_eq!(said("/al/"), ["alias t:10 /data/".to_string(), "index default index.html".into(), format!("file /data/index.html{refused}")], "{method}");
            assert_eq!(said("/var/f").pop().unwrap(), "file unevaluated", "{method}");
            assert_eq!(said("/iv/")[2..], ["file unevaluated".to_string(), format!("file /srv/iv/b.html{refused}")], "{method}");
            let limited = explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), method, "http://a:8080/le/f", &[]);
            assert_eq!(limited.contains(&"limit_except t:14 (GET) applies".to_string()), method == "POST", "{limited:?}");
        }
    }

    #[test]
    fn says_stub_status_and_empty_gif_in_place_of_a_file() {
        let conf = "server { listen 127.0.0.1:8080;\nroot /srv;\nlocation /s/ {\nstub_status;\n}\nlocation /g/ {\nempty_gif;\n}\nlocation /s/in/ { }\n}";
        for (path, line) in [("/s/", "stub_status t:6"), ("/s/x", "stub_status t:6"), ("/g/", "empty_gif t:9"), ("/g/x", "empty_gif t:9")] {
            for (method, status) in [("GET", 200), ("HEAD", 200), ("POST", 405), ("PUT", 405), ("DELETE", 405)] {
                assert_eq!(explained(conf, method, &format!("http://a:8080{path}"), &[])[2..], [format!("{line} status={status}")], "{method} {path}");
            }
        }
        assert_eq!(explained(conf, "GET", "http://a:8080/s/in/x", &[])[2..], ["root t:4 /srv", "file /srv/s/in/x"]);
    }

    #[test]
    fn says_stub_status_after_try_files_and_not_where_a_pass_or_a_return_answers() {
        let said = |body: &str| explained(&format!("server {{ listen 127.0.0.1:8080;\nlocation / {{ {body} }}\n}}"), "GET", "http://a:8080/x", &[]).into_iter().filter(|l| ["stub_status ", "empty_gif ", "root ", "file "].iter().any(|w| l.starts_with(w))).collect::<Vec<_>>();
        assert_eq!(said("stub_status; try_files /$request_id =404;"), ["stub_status t:4 unevaluated"]);
        let root = std::env::temp_dir();
        assert!(said(&format!("root {}; stub_status; try_files /twinx-explain-none =404;", root.display())).is_empty());
        assert_eq!(said(&format!("root {}; stub_status; try_files / =404;", root.parent().unwrap().display())).len(), 1);
        assert!(said("stub_status; proxy_pass http://127.0.0.1:9000;").is_empty());
        assert!(said("empty_gif; return 204;").is_empty());
        assert!(said("empty_gif; deny all;").is_empty());
    }

    #[test]
    fn says_the_alias_in_place_of_the_matched_prefix() {
        let conf = "location /i/ {\nalias /data/img/;\nlocation /i/n/ { }\n}\nlocation ~ ^/r/(.+)$ {\nalias /data/r/$1;\n}\nlocation /s { alias /data/s; }";
        assert_eq!(files_of(conf, "GET", "http://a:8080/i/a.png"), ["alias t:5 /data/img/", "file /data/img/a.png"]);
        assert_eq!(files_of(conf, "GET", "http://a:8080/r/x/y.txt"), ["alias t:9 /data/r/$1", "file /data/r/x/y.txt"]);
        assert_eq!(files_of(conf, "GET", "http://a:8080/s.txt"), ["alias t:11 /data/s", "file /data/s.txt"]);
    }

    #[test]
    fn strips_the_aliased_location_in_a_nested_location() {
        let conf = "location /i/ {\nalias /d/;\nlocation /i/n/ { }\n}";
        assert_eq!(files_of(conf, "GET", "http://a:8080/i/n/b"), ["alias t:5 /d/", "file /d/n/b"]);
    }

    #[test]
    fn says_the_index_and_the_files_it_tries_for_a_directory() {
        let conf = "root /usr/share/nginx/html;\nlocation / {\nindex index.html index.htm /fallback;\n}\nlocation /d/ { }";
        assert_eq!(files_of(conf, "GET", "http://a:8080/"), [
            "root t:4 /usr/share/nginx/html", "index t:6 index.html index.htm /fallback",
            "file /usr/share/nginx/html/index.html", "file /usr/share/nginx/html/index.htm", "internal t:6 /fallback",
        ]);
        assert_eq!(files_of(conf, "GET", "http://a:8080/d/"), ["root t:4 /usr/share/nginx/html", "index default index.html", "file /usr/share/nginx/html/d/index.html"]);
    }
}
