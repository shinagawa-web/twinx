//! `twinx explain`: says what twinx, as nginx, does with a request under a configuration. It
//! chooses the server and the location with the code serving uses, `http::route`.

use std::net::{IpAddr, SocketAddr};

use crate::conf::{Condition, Config, Fallback, Level, Location, Match, Proxy, Server, ServerName};
use crate::http::{Script, Stop};
use crate::vars::{Part, Sent, Var};

pub const USAGE: &str = "usage: twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]

Reads <config> as `twinx check` does and says which server and which location
a request goes to, one line each:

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

then, when the location has try_files, what it does: the URI of the first
file that exists, with its path, or its last argument, the fallback, a URI
searched as a new location line says, or a status. Files are looked for under
the root or alias on the machine explain runs on, as serving does; when that
directory is not there, the line says \"unevaluated\":

  try_files FILE:LINE ARGS -> URI (file PATH)
  try_files FILE:LINE ARGS -> URI|=STATUS (fallback)
  try_files FILE:LINE unevaluated ARGS

and, when the file is a directory and the location passes nowhere, the URI
the index module sends the request to when one of the index files is there:

  index -> URI

then, when the location has limit_except, whether its level applies to the
request, and whether allow and deny answer 403:

  limit_except FILE:LINE (METHODS) applies|not applied
  access status=403|unevaluated

then, when the location has proxy_pass, where it sends the request and the
request line URI it sends there:

  upstream FILE:LINE URL
  uri FILE:LINE URI
  proxy_header FILE:LINE[ unevaluated] NAME: VALUE

then, when the location has fastcgi_pass, where it sends the request and the
FastCGI parameters it sends there:

  fastcgi FILE:LINE ADDRESS
  fastcgi_param FILE:LINE[ unevaluated] NAME: VALUE

then, when the location serves files (no proxy_pass, fastcgi_pass, return or
try_files), the root or alias in effect, inherited as nginx inherits it, with
FILE:LINE the directive (\"root default PATH\" for nginx's default), and the
file the URI maps to: root and the URI, or alias in place of the part the
location matched, or for a regex location the alias with its captures, with
serving's own code. For a URI that ends in \"/\", the index in effect
(\"index default index.html\" for nginx's default) and one file line for each
name it tries; a name that starts with \"/\" is an internal redirect to that
URI. A method but GET, HEAD and POST says \"file status=405\"; alias after a
rewrite \"file status=500\"; a root with a variable known only later \"file
unevaluated\":

  root|alias FILE:LINE PATH
  index FILE:LINE NAME ...
  file PATH
  internal FILE:LINE URI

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
every client: the request is then answered with 403 and not passed on, so no
upstream or fastcgi lines follow. When the first rule names addresses, or
satisfy is any, the line says \"unevaluated\": the client's address or
another check decides.

The server is chosen by the port of <URL> and by its host, or by a Host header
given with -H. The address is the host of <URL> when it is an IP address a
server listens on, else the wildcard address on that port, else the first
address on that port.

FILE:LINE is the proxy_pass directive. URL is its scheme and host, with the
name of an upstream block or the address as written, or as its variables give
them. URI is the path and the query string, as serving sends them: the URI as
received when proxy_pass has no URI part, else its URI part in place of the
part the location matched. When proxy_pass uses a variable that request
processing gives later, both lines say \"unevaluated\" and the upstream line
gives the URL as written. After a rewrite, the URI is the rewritten one, sent
whole as serving sends it. When try_files is not run, as its directory is
not on this machine, the URI is \"unevaluated\"; when it is, the URI is the
one it sets.
When the URL is invalid, the upstream line says \"status=500\" and why.

The proxy_header lines are the request headers sent upstream, in order: one
for each proxy_set_header of the location, or the ones it inherits when it has
none, with FILE:LINE the directive; an empty VALUE means the header is not
sent, nor the request's own of that name. Then, unless proxy_set_header sets
Host, \"proxy_header default Host: \" and the value of $proxy_host. Then, when
proxy_pass_request_headers is on, \"proxy_header default *:\" and the request's
headers that are not passed on, besides those set above. VALUE is the value
for this request, or as written with \"unevaluated\", as for add_header.
Content-Length, Transfer-Encoding and the conditions of cache revalidation,
which depend on the body and the cache, are not said.

FILE:LINE of the fastcgi line is the fastcgi_pass directive and ADDRESS its
address as written; twinx does not speak FastCGI, and explain says what nginx
sends. There is one fastcgi_param line for each fastcgi_param of the location,
or the ones it inherits when it has none, those of included files such as
fastcgi.conf too, with FILE:LINE the directive. VALUE is the value for this
request: $document_root is the root or the alias; $fastcgi_script_name and
$fastcgi_path_info come from the URI as fastcgi_split_path_info splits it, with
fastcgi_index added to a script name that ends in \"/\"; $request_method,
$query_string, $args, $uri, $document_uri, $request_uri, $host, $content_type,
$content_length, $server_*, $scheme and $https are the request's, https on a
listen ... ssl address, and $remote_addr is 127.0.0.1, as for proxy_header and
access; a variable set gives a value to has that value. When the value uses another
variable, the line says \"unevaluated\" and VALUE is the value as written. A
parameter with if_not_empty whose value is empty is not sent and has no line.
The request's headers, which nginx also sends as HTTP_* parameters, are not
said.

The headers are those of the location, or of the server when no location
takes the request, as add_header and add_header_inherit give them, in the
order they are added. FILE:LINE is the add_header directive. WHEN is
\"always\" for add_header ... always, else
\"status=200,201,204,206,301,302,303,304,307,308\": the header is added only
when the response has one of these statuses, which explain does not know.
VALUE is the value for this request; a header with an empty value is not
added. When the value uses a variable known only once the response is made,
such as $status, $upstream_* or $sent_http_*, or one that other
request processing gives, the line says \"unevaluated\" and VALUE is
the value as written.";

/// The statuses add_header without "always" adds its header to.
const ADDED_FOR: &str = "status=200,201,204,206,301,302,303,304,307,308";

/// The parts of a `twinx explain` command line after the configuration file.
#[derive(Debug, PartialEq)]
pub struct Ask {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// What `twinx explain` says when arguments are missing: the usage line and where the rest is.
pub fn missing() -> String {
    format!("{}\nrun \"twinx explain -h\" for more", USAGE.lines().next().unwrap_or_default())
}

pub fn ask(list: &[String]) -> Result<Ask, String> {
    let [method, url, rest @ ..] = list else { return Err(missing()) };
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
    let (server, location, mut r) = crate::http::route(config, listen, &head).map_err(|status| format!("the request is answered with status {status}"))?;
    // A connection to a listen ... ssl address is a TLS one, as serving takes it: $scheme is https.
    if config.servers.iter().any(|s| s.ssl.contains(&listen)) { r.ssl = Some(Default::default()) }
    let mut location = location.map(|i| &server.locations[i]);
    let mut lines = vec![server_line(server)];
    lines.extend(default_line(config, listen, r.host.as_deref()));
    lines.push(location_line(location));
    let mut to = std::borrow::Cow::Owned(r);
    let (mut ended, mut moved) = (false, false);
    // The server's script runs first, and a rewrite there searches the location again.
    if !server.level.script.is_empty() {
        let mut s = Script { proxied: false, ..Script::new(&server.level, true) };
        let stop = crate::http::script(&mut to, &server.level.script, &mut s);
        lines.extend(s.said.take().unwrap_or_default());
        ended = !matches!(stop, Stop::No | Stop::Yes);
        if !ended && s.moved {
            location = crate::http::relocated(server, &to).map(|i| &server.locations[i]);
            lines.push(location_line(location));
        }
    }
    let mut level = None;
    // A rewrite ... last searches the location again, up to nginx's 10 cycles.
    let mut cycles = 0;
    // Whether try_files was run against the filesystem; it is not when its directory is not here.
    let mut tried = false;
    'search: loop {
        while let (Some(l), false) = (location, ended) {
            let limited = crate::http::limited(&l.level, &to);
            if let Some((_, _, w)) = &l.level.limit_except {
                lines.push(format!("limit_except {} ({}) {}", w.at, w.value, if limited.is_some() { "applies" } else { "not applied" }));
            }
            let taken = limited.unwrap_or(&l.level);
            let mut s = Script::new(taken, true);
            let stop = crate::http::script(&mut to, &taken.script, &mut s);
            lines.extend(s.said.take().unwrap_or_default());
            level = Some(s.level);
            moved |= s.moved;
            ended = !matches!(stop, Stop::No | Stop::Yes);
            if ended || !s.changed { break }
            cycles += 1;
            if cycles > 10 { lines.push("rewrite cycles status=500".into()); ended = true; break }
            location = crate::http::relocated(server, &to).map(|i| &server.locations[i]);
            lines.push(location_line(location));
            level = None;
        }
        // try_files runs after the access phase, with serving's own `http::tried_file`; a fallback URI
        // searches the location again, as serving's internal redirect does.
        let Some(lv) = level.filter(|_| !ended) else { break };
        let Some(tf) = lv.try_files.as_deref() else { break };
        if access_line(lv).is_some_and(|a| a.ends_with("status=403")) { break }
        if !crate::http::try_files_dir(lv, &to).is_dir() {
            lines.push(format!("try_files {} unevaluated {}", tf.at, tf.written));
            break
        }
        tried = true;
        let head = format!("try_files {} {} ->", tf.at, tf.written);
        let target = if let Some((name, path)) = crate::http::tried_file(tf, lv, &to) {
            lines.push(format!("{head} {name} (file {})", path.display()));
            to.to_mut().uri = name;
            // A directory found is served by the index module when the location passes nowhere.
            let passes = lv.proxy.is_some() || lv.skipped_here("fastcgi_pass").next().is_some();
            match crate::http::index_target(lv, &to, &path).filter(|_| to.uri.ends_with('/') && !passes) {
                Some(target) => { lines.push(format!("index -> {target}")); target }
                None => break,
            }
        } else {
            match &tf.fallback {
                Fallback::Status(code) => { lines.push(format!("{head} ={code} (fallback)")); ended = true; break }
                Fallback::Uri(t) => { let target = t.render(&to, &Sent::default()); lines.push(format!("{head} {target} (fallback)")); target }
            }
        };
        cycles += 1;
        if cycles > 10 { lines.push("rewrite cycles status=500".into()); ended = true; break }
        to.set_internal();
        location = match server.locations.iter().find(|l| matches!(l.kind, Match::Named) && l.path == target) {
            Some(named) => Some(named),
            None => {
                to.to_mut().redirect(target.split('?').next().unwrap_or_default().to_string(), target.clone());
                crate::http::relocated(server, &to).map(|i| &server.locations[i])
            }
        };
        lines.push(location_line(location));
        (level, tried) = (None, false);
        if location.is_none() { break 'search }
    }
    let r = &*to;
    let access = level.filter(|_| !ended).and_then(access_line);
    let denied = ended || access.as_ref().is_some_and(|a| a.ends_with("status=403"));
    lines.extend(access);
    if !denied {
        lines.extend(location.zip(level).map_or_else(Vec::new, |(l, level)| proxy_lines(l, level, r, moved, tried)));
        lines.extend(level.map_or_else(Vec::new, |level| fastcgi_lines(level, r)));
        lines.extend(location.zip(level).map_or_else(Vec::new, |(l, level)| file_lines(l, level, r)));
    }
    lines.extend(header_lines(level.unwrap_or(&server.level), r));
    Ok(lines)
}

fn location_line(location: Option<&Location>) -> String {
    location.map_or_else(|| "location none".to_string(), |l| format!("location {} {}", l.at, l.args.join(" ")))
}

/// Whether explain cannot evaluate the if condition `cond` for `r`: -f, -d, -e and -x ask the
/// filesystem, and some variables are known only later.
pub(crate) fn unknown(cond: &Condition, r: &crate::vars::Request) -> bool {
    let vars = match cond {
        Condition::Var(t) | Condition::Match(t, ..) => vec![t],
        Condition::Equal(t, to, _) => vec![t, to],
        Condition::File(..) => return true,
    };
    vars.iter().any(|t| t.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r))))
}

/// The line of what the allow and deny rules of `level` do, as serving's access phase does with
/// `http::denied`: "access status=403" when they deny every client, "access unevaluated" when the
/// first names addresses, as the client's address decides then, or satisfy is any, and none when
/// they allow every client or there are none.
fn access_line(level: &Level) -> Option<String> {
    let (net, _) = level.access.first()?;
    if net.is_some() || level.satisfy_any { return Some("access unevaluated".into()) }
    crate::http::denied(level, IpAddr::from([127, 0, 0, 1])).then(|| "access status=403".into())
}

/// The lines of where the location's proxy_pass sends `r` and the URI it sends, as serving builds
/// them with `http::upstream_uri`.
fn proxy_lines(l: &Location, level: &Level, r: &crate::vars::Request, moved: bool, tried: bool) -> Vec<String> {
    let (Some(p), Some(w)) = (&level.proxy, &level.proxy_pass) else { return Vec::new() };
    if p.url.as_ref().is_some_and(|u| u.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r)))) {
        let mut lines = vec![format!("upstream {} unevaluated {}", w.at, w.value), format!("uri {} unevaluated", w.at)];
        lines.extend(proxy_header_lines(level, r, None));
        return lines;
    }
    // After a rewrite, serving sends the URI as rewritten, without proxy_pass's URI part.
    let unparted = Proxy { uri: None, ..(**p).clone() };
    let sent = if moved && p.uri.is_some() && level.try_files.is_none() { &unparted } else { &**p };
    let (host, uri, ssl) = match crate::http::upstream_uri(sent, r, &l.path) {
        Ok(t) => t,
        Err(e) => return vec![format!("upstream {} status=500 {e}", w.at)],
    };
    let upstream = match &p.url {
        None => w.value.strip_suffix(p.uri.as_deref().unwrap_or_default()).unwrap_or(&w.value).to_string(),
        Some(_) => format!("{}://{host}", if ssl { "https" } else { "http" }),
    };
    // try_files, which asks the filesystem, can change the URI; it is not run when its directory is not here.
    let uri = if level.try_files.is_some() && !tried { "unevaluated".to_string() } else { uri };
    let mut lines = vec![format!("upstream {} {upstream}", w.at), format!("uri {} {uri}", w.at)];
    lines.extend(proxy_header_lines(level, r, Some(host)));
    lines
}

/// The lines of the file a location that serves files maps `r` to, as serving's `http::file`
/// maps it with `http::file_path`: the root or alias in effect, then the file, or for a URI
/// ending in "/" the index in effect and the files it tries. None when the location proxies,
/// passes to FastCGI or has try_files.
fn file_lines(l: &Location, level: &Level, r: &crate::vars::Request) -> Vec<String> {
    if level.proxy.is_some() || level.fastcgi.is_some() || level.memcached.is_some() || level.try_files.is_some() { return Vec::new() }
    let mut lines = vec![match &level.root_written {
        Some((name, w)) => format!("{name} {} {}", w.at, w.value),
        None => format!("root default {}", level.root.display()),
    }];
    let vars = if level.alias.is_some() { &level.alias_vars } else { &level.root_vars };
    if vars.as_ref().is_some_and(|t| t.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r)))) {
        lines.push("file unevaluated".into());
        return lines;
    }
    if !matches!(r.method.as_str(), "GET" | "HEAD" | "POST") { lines.push("file status=405".into()); return lines }
    if level.alias.is_some() && r.rewritten() { lines.push("file status=500 alias where the URI was rewritten".into()); return lines }
    let path = crate::http::file_path(level, r, &l.path);
    if !r.uri.ends_with('/') { lines.push(format!("file {}", path.display())); return lines }
    let at = level.index_written.as_ref().map_or("default", |w| &w.at);
    lines.push(format!("index {at} {}", level.index_written.as_ref().map_or("index.html", |w| &w.value)));
    for name in level.index.iter().map(|t| t.render(r, &Sent::default())) {
        // A name that starts with "/" is a URI the request is redirected to internally, as serving does.
        if name.starts_with('/') { lines.push(format!("internal {at} {name}")); break }
        lines.push(format!("file {}", path.join(&name).display()));
    }
    lines
}

/// The lines of the request headers serving sends upstream at `level`, as `http::proxy` builds
/// them, with `host`, the value of $proxy_host, when it is known.
fn proxy_header_lines(level: &Level, r: &crate::vars::Request, host: Option<String>) -> Vec<String> {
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
        lines.push(host.map_or_else(|| "proxy_header default unevaluated Host: $proxy_host".to_string(), |h| format!("proxy_header default Host: {h}")));
    }
    if level.proxy_pass_request_headers {
        lines.push(format!("proxy_header default *: the request's other headers but {}", crate::http::PROXY_DROPPED.join(", ")));
    }
    lines
}

/// The lines of where the location's fastcgi_pass sends `r` and the fastcgi_param values it sends,
/// as nginx computes them; twinx does not speak FastCGI, so they come from the skipped directives.
fn fastcgi_lines(level: &Level, r: &crate::vars::Request) -> Vec<String> {
    let Some(pass) = level.skipped_here("fastcgi_pass").next() else { return Vec::new() };
    let mut lines = vec![format!("fastcgi {}:{} {}", pass.file, pass.line, pass.args.join(" "))];
    // $fastcgi_script_name and $fastcgi_path_info, as ngx_http_fastcgi_split gives them.
    let split = level.skipped_inherited("fastcgi_split_path_info").last().and_then(|s| regex::Regex::new(s.args.first()?).ok());
    let (mut script, path_info) = match split.as_ref().and_then(|re| re.captures(&r.uri)) {
        Some(c) if c.len() >= 3 => (c.get(1).map_or("", |m| m.as_str()).to_string(), c.get(2).map_or("", |m| m.as_str()).to_string()),
        _ => (r.uri.clone(), String::new()),
    };
    if script.ends_with('/') && let Some(index) = level.skipped_inherited("fastcgi_index").last().and_then(|s| s.args.first()) {
        script += index;
    }
    let document_root = match &level.alias {
        Some(alias) => level.alias_vars.as_ref().map_or_else(|| alias.display().to_string(), |t| t.render(r, &Sent::default())),
        None => level.root_vars.as_ref().map_or_else(|| level.root.display().to_string(), |t| t.render(r, &Sent::default())),
    };
    let known = |name: &str| -> Option<String> {
        match name {
            "fastcgi_script_name" => return Some(script.clone()),
            "fastcgi_path_info" => return Some(path_info.clone()),
            "document_root" => return Some(document_root.clone()),
            _ => {}
        }
        let Ok(t) = crate::vars::Template::parse(&format!("${{{name}}}")) else { return None };
        let [Part::Var(v)] = &t.0[..] else { return None };
        let request = matches!(v, Var::Uri | Var::RequestMethod | Var::Args | Var::IsArgs | Var::RequestUri | Var::Host | Var::Arg(_)
            | Var::ServerName | Var::ServerAddr | Var::ServerPort | Var::ServerProtocol | Var::Capture(_)
            | Var::Scheme | Var::Https | Var::RemoteAddr | Var::ContentLength)
            || matches!(v, Var::Http(h) if h == "content-type" || h == "content-length")
            // A variable set has given a value to, as serving's script sets it.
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

/// `value` with each of its variables replaced by what `known` gives, or None when one of them
/// is not known.
fn evaluate(value: &str, known: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let (mut out, mut rest) = (String::new(), value);
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let braced = after.starts_with('{');
        let body = if braced { &after[1..] } else { after };
        let len = if body.starts_with(|c: char| c.is_ascii_digit()) { 1 } else { body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(body.len()) };
        if len == 0 || (braced && !body[len..].starts_with('}')) { return None }
        out.push_str(&known(&body[..len])?);
        rest = &body[len + braced as usize..];
    }
    out.push_str(rest);
    Some(out)
}

/// The lines of the headers add_header adds at `level`, with their values for `r`.
fn header_lines(level: &Level, r: &crate::vars::Request) -> Vec<String> {
    level.add_header.iter().map(|(name, value, always, written)| {
        let when = if *always { "always" } else { ADDED_FOR };
        match value.0.iter().any(|p| matches!(p, Part::Var(v) if later(v, r))) {
            true => format!("header {} {when} unevaluated {name}: {}", written.at, written.value),
            false => format!("header {} {when} {name}: {}", written.at, value.render(r, &Sent::default())),
        }
    }).collect()
}

/// Whether a variable's value is known only once the response is made, or is given by request
/// processing that explain does not do, such as set and rewrite; a capture of the server name or
/// of a regex location is known.
fn later(v: &Var, r: &crate::vars::Request) -> bool {
    if let Var::User(name) = v { return !r.shared.vars.lock().unwrap().iter().any(|v| v.0 == *name) }
    matches!(v,
        Var::Status | Var::BytesSent | Var::BodyBytesSent | Var::RequestCompletion | Var::GzipRatio | Var::LimitReq | Var::LimitConn | Var::LimitRate
        | Var::UpstreamAddr | Var::UpstreamStatus | Var::UpstreamCacheStatus | Var::UpstreamTime(_) | Var::UpstreamBytes(_)
        | Var::UpstreamHttp(_) | Var::UpstreamCookie(_) | Var::UpstreamTrailer(_) | Var::SentHttp(_) | Var::SentTrailer(_)
        | Var::ProxyHost | Var::ProxyPort | Var::RequestFilename | Var::RealpathRoot | Var::Set(..))
}

/// When no server name on `listen` matches `host`, says that the server is the default one there,
/// by the listen ... default_server directive or as the first server on the address.
fn default_line(config: &Config, listen: SocketAddr, host: Option<&str>) -> Option<String> {
    if crate::http::named(config, listen, host).is_some() { return None }
    let server = crate::http::default_server(config, listen);
    let by = server.defaults_at.iter().find(|(a, _)| *a == listen).map_or_else(|| format!("implicit {listen} (the first server there)"), |(_, at)| format!("{at} {listen}"));
    Some(format!("default_server {by}: no server_name matched \"{}\"", host.unwrap_or_default()))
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

    /// The lines of explain but the default_server line, which the tests of the other lines leave out.
    fn explained(conf: &str, method: &str, url: &str, headers: &[&str]) -> Vec<String> {
        explained_all(conf, method, url, headers).into_iter().filter(|l| !l.starts_with("default_server ")).collect()
    }

    fn explained_all(conf: &str, method: &str, url: &str, headers: &[&str]) -> Vec<String> {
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
        assert_eq!(ask(&["GET".to_string()]).unwrap_err(), missing());
        assert_eq!(missing(), "usage: twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]\nrun \"twinx explain -h\" for more");
        assert!(ask(&["GET", "http://a/", "-X"].map(String::from)).is_err());
        assert_eq!(url("http://a.b:8080/x?y").unwrap(), ("a.b:8080", "a.b", 8080, "/x?y".to_string()));
        assert_eq!(url("https://[::1]?y").unwrap(), ("[::1]", "[::1]", 443, "/?y".to_string()));
        assert_eq!(url("ftp://a/").unwrap_err(), "invalid URL \"ftp://a/\": give an absolute URL such as http://example.com/");
        assert_eq!(url("/api/users").unwrap_err(), "invalid URL \"/api/users\": give an absolute URL such as http://example.com/api/users");
        assert_eq!(url("a.b/x").unwrap_err(), "invalid URL \"a.b/x\": give an absolute URL such as http://a.b/x");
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
        // A name that matches, the default server's own too, gives no default_server line.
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

    fn proxied(conf: &str, url: &str) -> Vec<String> {
        explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", url, &[])[2..].iter().filter(|l| !l.starts_with("proxy_header ")).cloned().collect()
    }

    #[test]
    fn says_the_uri_proxy_pass_sends_without_a_uri_part() {
        // As received, with the query string.
        assert_eq!(proxied("location /a/ { proxy_pass http://127.0.0.1:9000; }", "http://127.0.0.1:8080/a/b%20c?x=1"), ["upstream t:4 http://127.0.0.1:9000", "uri t:4 /a/b%20c?x=1"]);
        // Not normalized, as nginx sends it, though the location is chosen by the normalized URI.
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
        // A variable that set gives, as serving runs set first.
        assert_eq!(proxied("location / { set $b u; proxy_pass http://$b; }", "http://a:8080/p"), ["upstream t:4 http://u", "uri t:4 /p"]);
        // One that only the response gives is not known.
        assert_eq!(proxied("location / { proxy_pass http://$status; }", "http://a:8080/p"), ["upstream t:4 unevaluated http://$status", "uri t:4 unevaluated"]);
    }

    #[test]
    fn says_the_uri_a_rewrite_changes() {
        let conf = "location / { rewrite ^/a(.*)$ /b$1 break; proxy_pass http://127.0.0.1:9000/x/; }";
        assert_eq!(explained(&format!("server {{ listen 127.0.0.1:8080;\n{conf}\n}}"), "GET", "http://a:8080/a1?k", &[])[2..5], ["rewrite t:4 /a1 -> /b1?k (break)", "upstream t:4 http://127.0.0.1:9000", "uri t:4 /b1?k"]);
    }

    fn script_of(conf: &str, url: &str) -> Vec<String> {
        let wanted = ["location ", "rewrite ", "return ", "if ", "upstream ", "uri "];
        explained(conf, "GET", url, &[]).into_iter().skip(1).filter(|l| wanted.iter().any(|w| l.starts_with(w))).collect()
    }

    #[test]
    fn runs_rewrite_last_and_searches_the_location_again() {
        let conf = "server { listen 127.0.0.1:8080;\nlocation /a/ {\nrewrite ^/a/(.*)$ /b/$1 last;\n}\nlocation /b/ {\nproxy_pass http://127.0.0.1:9000;\n}\n}";
        assert_eq!(script_of(conf, "http://a:8080/a/z"), ["location t:4 /a/", "rewrite t:5 /a/z -> /b/z (last)", "location t:7 /b/", "upstream t:8 http://127.0.0.1:9000", "uri t:8 /b/z"]);
        // A loop ends after nginx's 10 cycles.
        let looped = "server { listen 127.0.0.1:8080;\nlocation / {\nrewrite ^ /x last;\n}\n}";
        assert_eq!(explained(looped, "GET", "http://a:8080/", &[]).last().unwrap(), "rewrite cycles status=500");
    }

    #[test]
    fn runs_the_server_script_first_and_ends_at_return_or_redirect() {
        let conf = "server { listen 127.0.0.1:8080;\nrewrite ^/old/(.*)$ /new/$1;\nlocation /new/ {\nreturn 302 /n$uri;\n}\nlocation /p {\nrewrite ^ http://e.example/p permanent;\n}\nlocation /t {\nreturn 200 \"t $uri\";\n}\n}";
        assert_eq!(script_of(conf, "http://a:8080/old/z"), ["location none", "rewrite t:4 /old/z -> /new/z (no flag)", "location t:5 /new/", "return t:6 302 /n/new/z"]);
        assert_eq!(script_of(conf, "http://a:8080/p"), ["location t:8 /p", "rewrite t:9 /p -> http://e.example/p (permanent)"]);
        assert_eq!(script_of(conf, "http://a:8080/t"), ["location t:11 /t", "return t:12 200 t /t"]);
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
        // Not known when the upstream is not.
        assert_eq!(proxy_headers_of("location / { proxy_pass http://$status; }", "http://a:8080/"), ["proxy_header default unevaluated Host: $proxy_host", PASSED]);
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

    /// The fastcgi lines for a server holding `conf`, read as `twinx check` reads, which keeps the
    /// fastcgi_* directives twinx skips.
    fn fastcgi_of(conf: &str, url: &str, headers: &[&str]) -> Vec<String> {
        let text = format!("events {{ }}\nhttp {{\nserver {{ listen 127.0.0.1:8080;\n{conf}\n}}\n}}");
        let (config, _) = crate::config::analysis(|| crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t")).unwrap(), &std::env::temp_dir()));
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
            let (config, _) = crate::config::analysis(|| crate::conf::build(&crate::config::parse(&text, std::path::Path::new("t")).unwrap(), &std::env::temp_dir()));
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
        // a directory goes on to its index file, which searches the location again
        assert_eq!(index, ["location t:5 /".to_string(), format!("{tf} / (file {}/)", dir.display()), "index -> /index.html".into(),
            "location t:5 /".into(), format!("{tf} /index.html (file {}/index.html)", dir.display())]);
        assert_eq!(status, ["location t:13 /s/", "try_files t:14 $uri =404 -> =404 (fallback)"]);
        assert_eq!(away, ["location t:5 /", "try_files t:6 unevaluated $uri $uri/ /index.php?$args"]);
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
    fn splits_the_path_info_off_the_script_name() {
        let conf = "location ~ \\.php(/|$) {\nfastcgi_split_path_info ^(.+\\.php)(/.*)$;\nfastcgi_param SCRIPT_NAME $fastcgi_script_name;\nfastcgi_param PATH_INFO $fastcgi_path_info;\nfastcgi_pass 127.0.0.1:9000;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/a.php/b/c?q", &[]), ["fastcgi t:8 127.0.0.1:9000", "fastcgi_param t:6 SCRIPT_NAME: /a.php", "fastcgi_param t:7 PATH_INFO: /b/c"]);
        // When the regex does not match, the script name is the URI.
        assert_eq!(fastcgi_of(conf, "http://a:8080/a.php", &[]), ["fastcgi t:8 127.0.0.1:9000", "fastcgi_param t:6 SCRIPT_NAME: /a.php", "fastcgi_param t:7 PATH_INFO: "]);
    }

    #[test]
    fn says_only_the_fastcgi_params_of_a_location_with_its_own() {
        let conf = "fastcgi_param A a;\nfastcgi_param B $server_port;\nlocation / {\nfastcgi_param C $uri;\nfastcgi_pass 127.0.0.1:9000;\n}\nlocation /i/ {\nfastcgi_pass 127.0.0.1:9000;\n}";
        assert_eq!(fastcgi_of(conf, "http://a:8080/x", &[]), ["fastcgi t:8 127.0.0.1:9000", "fastcgi_param t:7 C: /x"]);
        assert_eq!(fastcgi_of(conf, "http://a:8080/i/", &[]), ["fastcgi t:11 127.0.0.1:9000", "fastcgi_param t:4 A: a", "fastcgi_param t:5 B: 8080"]);
        // No fastcgi_pass, no lines.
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
        // Its level replaces the location's, with no if blocks.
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
        // The last that holds gives the level.
        assert_eq!(ifs_of(conf, "http://a:8080/?x=1", &["X-Y: A12"]), [
            "if t:6 ($arg_x = 1)".to_string(), "if t:9 ($http_x_y ~* ^a\\d+$)".into(), "upstream t:5 http://127.0.0.1:9000".into(), format!("header t:10 {ADDED_FOR} X-I: i"),
        ]);
        // Not an if that a return comes before.
        assert_eq!(ifs_of("location / {\nif ($request_method = GET) {\nreturn 204;\n}\nif ($request_method = GET) { }\n}", "http://a:8080/", &[]), ["if t:5 ($request_method = GET)"]);
    }

    #[test]
    fn leaves_a_condition_on_files_unevaluated_and_runs_set() {
        let conf = "location / {\nif (!-f $request_filename) {\nadd_header X-F f;\n}\nif ($uri) { }\nset $a 1;\nif ($a) { }\n}";
        assert_eq!(ifs_of(conf, "http://a:8080/", &[]), ["if t:5 unevaluated (!-f $request_filename)", "if t:8 ($uri)", "if t:10 ($a)"]);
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
        assert_eq!(headers_of(conf, "http://a:8080/m/"), [format!("header t:4 {ADDED_FOR} X-A: a"), format!("header t:10 {ADDED_FOR} X-M: m")]);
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
    fn says_the_alias_in_place_of_the_matched_prefix() {
        let conf = "location /i/ {\nalias /data/img/;\nlocation /i/n/ { }\n}\nlocation ~ ^/r/(.+)$ {\nalias /data/r/$1;\n}\nlocation /s { alias /data/s; }";
        assert_eq!(files_of(conf, "GET", "http://a:8080/i/a.png"), ["alias t:5 /data/img/", "file /data/img/a.png"]);
        assert_eq!(files_of(conf, "GET", "http://a:8080/r/x/y.txt"), ["alias t:9 /data/r/$1", "file /data/r/x/y.txt"]);
        assert_eq!(files_of(conf, "GET", "http://a:8080/s.txt"), ["alias t:11 /data/s", "file /data/s.txt"]);
    }

    #[test]
    fn strips_the_aliased_location_in_a_nested_location() {
        // nginx strips the prefix of the location where alias is written, not the nested one's (#713).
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
