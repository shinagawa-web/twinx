#!/usr/bin/env python3
"""Write harness/nginx-tests/extra/twinx_explain.t, which holds "twinx explain" to nginx.

Each case is a configuration and a request. Every server and location in the
configuration answers with its own tag: a server adds the header "X-S: sN"
(always), a location returns "lN" as its body. The generator writes the tag as a
comment at the end of the line that opens the server or location, so the line
number "twinx explain" names leads to the tag.

On nginx the test sends the request and reads the tags off the answer. On twinx
it runs "twinx explain" with the same configuration and request and maps each
FILE:LINE to the tag on that line. Both are compared with the tags the case
expects, column by column, and the test ends with "COLUMN: N of M" for each.

A case gives values only for the columns it is about, and the test counts it
only in those. The server and location cases are tagged as above. The headers
cases are not: their configurations are written as they are, every location
returns 200, and the column is the set of "X-*" headers in the answer (nginx's
own headers are left out) against the "header" lines of "twinx explain". The
upstream URI cases proxy to a recording server on port 8082 that answers with
the URI of the request line it got, against the "uri" line. The proxy headers
cases proxy to one that answers with the X-A, X-B and Host headers it got, as
"X-A=...|X-B=...|Host=...", against the "proxy_header" lines. A value twinx
marks "unevaluated" is a miss.

COLUMNS lists the columns. Adding one (FastCGI) means naming it there, giving
cases its expected value, and writing its nginx_ and twinx_ readers in the
test's Perl (see READERS).

  scripts/twinx-explain-t.py
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "harness" / "nginx-tests" / "extra" / "twinx_explain.t"

COLUMNS = ["server", "location", "headers", "uri", "proxy_headers"]

# Lines that open a server or a location; each gets the next tag.
OPENS = re.compile(r"^\s*(server|location)\b.*\{\s*$")

# Configurations: the http block's contents. Each server and location opens on a
# line of its own; the generator adds its tag. %%PORT_8080%% and %%PORT_8081%% are
# the test's ports.
SERVERS = r"""
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / {
        }
    }
"""

LOCATIONS = r"""
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
        }
        location = /x {
        }
        location /p/ {
        }
        location /p/q/ {
        }
        location ^~ /n/ {
        }
        location ~ \.txt$ {
        }
        location ~* \.TXT$ {
        }
        location /o/ {
            location ~ \.php$ {
            }
        }
    }
"""

NO_ROOT = r"""
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location = /x {
        }
    }
"""

HEADERS = r"""
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
"""

PROXY = r"""
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
"""

PROXY_HEADERS = r"""
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
"""


def sl(name, conf, port, host, uri, server, location):
    return (name, conf, port, host, uri, {"server": server, "location": location})


def hd(name, uri, host, headers):
    return (name, HEADERS, 8080, host, uri, {"headers": "; ".join(sorted(headers))})


def up(name, uri, upstream_uri):
    return (name, PROXY, 8080, "a.example", uri, {"uri": upstream_uri})


def ph(name, uri, host, sent):
    return (name, PROXY_HEADERS, 8080, host, uri, {"proxy_headers": sent})


# Each: a name, a configuration, the port (8080 or 8081), the Host header, the
# URI, and the expected value of the columns it is about. "none" is no location;
# headers are "NAME: VALUE" sorted and joined with "; ".
CASES = [sl(*c) for c in [
    ("server: exact name", SERVERS, 8080, "a.example", "/", "s1", "l1"),
    ("server: exact name, other case", SERVERS, 8080, "A.Example", "/", "s1", "l1"),
    ("server: exact name, trailing dot", SERVERS, 8080, "a.example.", "/", "s1", "l1"),
    ("server: wildcard in front", SERVERS, 8080, "x.w.example", "/", "s2", "l2"),
    ("server: wildcard at the back", SERVERS, 8080, "www.b.org", "/", "s3", "l3"),
    ("server: exact before wildcard", SERVERS, 8080, "a.w.example", "/", "s3", "l3"),
    ("server: front wildcard before back", SERVERS, 8080, "www.b.w.example", "/", "s2", "l2"),
    ("server: regex", SERVERS, 8080, "r12.example", "/", "s4", "l4"),
    ("server: no match, first is default", SERVERS, 8080, "none.example", "/", "s1", "l1"),
    ("server: port", SERVERS, 8081, "a.example", "/", "s5", "l5"),
    ("server: no match, default_server", SERVERS, 8081, "r12.example", "/", "s6", "l6"),
    ("location: prefix /", LOCATIONS, 8080, "a.example", "/a", "s1", "l1"),
    ("location: exact", LOCATIONS, 8080, "a.example", "/x", "s1", "l2"),
    ("location: exact, not longer", LOCATIONS, 8080, "a.example", "/x/", "s1", "l1"),
    ("location: longest prefix", LOCATIONS, 8080, "a.example", "/p/a", "s1", "l3"),
    ("location: longest prefix, deeper", LOCATIONS, 8080, "a.example", "/p/q/a", "s1", "l4"),
    ("location: ^~ stops regexes", LOCATIONS, 8080, "a.example", "/n/a.txt", "s1", "l5"),
    ("location: regex before prefix", LOCATIONS, 8080, "a.example", "/p/a.txt", "s1", "l6"),
    ("location: first matching regex", LOCATIONS, 8080, "a.example", "/p/a.TXT", "s1", "l7"),
    ("location: nested regex", LOCATIONS, 8080, "a.example", "/o/a.php", "s1", "l9"),
    ("location: nested, outer prefix", LOCATIONS, 8080, "a.example", "/o/a", "s1", "l8"),
    ("location: nested regex, outside", LOCATIONS, 8080, "a.example", "/y/a.php", "s1", "l1"),
    ("location: normalized URI", LOCATIONS, 8080, "a.example", "/%70/./q//a", "s1", "l4"),
    ("location: normalized dot-dot", LOCATIONS, 8080, "a.example", "/p/../x", "s1", "l2"),
    ("location: none", NO_ROOT, 8080, "a.example", "/y", "s1", "none"),
]] + [
    hd("headers: from http", "/", "a.example", ["X-H: http"]),
    hd("headers: location's own drop http's", "/own/", "a.example", ["X-L: own"]),
    hd("headers: always and not", "/always/", "a.example", ["X-A: a", "X-B: b"]),
    hd("headers: variables", "/var/a", "a.example", ["X-Host: a.example", "X-Uri: /var/a"]),
    hd("headers: merge with http", "/merge/", "a.example", ["X-H: http", "X-L: merged"]),
    hd("headers: server's own drop http's", "/", "b.example", ["X-S: b"]),
    hd("headers: location's own drop server's", "/own/", "b.example", ["X-L: own"]),
    hd("headers: merge with server", "/merge/", "b.example", ["X-L: merged", "X-S: b"]),
    hd("headers: merge at server and location", "/", "c.example", ["X-H: http", "X-L: c", "X-S: c"]),
    hd("headers: inherit off", "/off/", "c.example", []),
] + [
    up("uri: no URI part", "/np/a", "/np/a"),
    up("uri: no URI part, not normalized", "/np/./a//b", "/np/./a//b"),
    up("uri: URI part with trailing slash", "/api/x/y", "/v1/x/y"),
    up("uri: URI part without trailing slash", "/bare/x", "/v2x"),
    up("uri: /apix against location /api", "/apix", "/xx"),
    up("uri: query string", "/api/x?q=1&r=2", "/v1/x?q=1&r=2"),
    up("uri: no URI part, query string", "/np/a?q=1", "/np/a?q=1"),
    up("uri: variable", "/var/a", "/w/var/a"),
    up("uri: argument variable", "/arg/?p=z", "/a/z"),
    up("uri: regex capture", "/re/a/b", "/cap/a/b"),
] + [
    # %%PORT_N%% in an expected value is the port the test gives N.
    ph("proxy_headers: default Host, from http", "/default/", "a.example", "X-A=http|X-B=|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: Host $host, location's own drop http's", "/host/", "a.example", "X-A=|X-B=|Host=a.example"),
    ph("proxy_headers: variables", "/own/x?a=1", "a.example", "X-A=|X-B=/own/x 1|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: empty value", "/empty/", "a.example", "X-A=|X-B=b|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: upstream name as Host", "/name/", "a.example", "X-A=http|X-B=|Host=u"),
    ph("proxy_headers: $proxy_host", "/proxy_host/", "a.example", "X-A=|X-B=u|Host=u"),
    ph("proxy_headers: server's own drop http's", "/", "b.example", "X-A=|X-B=server|Host=127.0.0.1:%%PORT_8082%%"),
]


def tagged(conf):
    """The configuration with each server and location tagged, in order (for
    the server and location cases only)."""
    out, n = [], {"server": 0, "location": 0}
    for line in conf.strip("\n").split("\n"):
        m = OPENS.match(line)
        if m:
            kind = m.group(1)
            n[kind] += 1
            tag = f"{kind[0]}{n[kind]}"
            if kind == "server":
                line += f" add_header X-S {tag} always; # {tag}"
            else:
                line += f' return 200 "{tag}"; # {tag}'
        out.append(line)
    return "\n".join(out) + "\n"


def perl_string(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def cases_perl():
    out = []
    for name, conf, port, host, uri, expected in CASES:
        assert expected and set(expected) <= set(COLUMNS)
        conf = tagged(conf) if "server" in expected else conf.strip("\n") + "\n"
        out.append("\t[" + ", ".join(perl_string(v) for v in (name, str(port), host, uri)) + ", {"
                   + ", ".join(f"{c} => {perl_string(v)}" for c, v in expected.items()) + "},\n"
                   + "\t\t<<'END'],\n" + conf + "END\n")
    return "".join(out)


HEAD = r"""#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: "twinx explain" against
# nginx. Written by scripts/twinx-explain-t.py; do not edit by hand.
# Each case is a configuration and a request. In the server and location
# cases every server adds the header "X-S: sN" and every location returns
# "lN", so on nginx the answer to the request shows which server and location
# took it. On twinx each case runs "twinx explain" and maps the FILE:LINE it
# names to the tag on that line. The headers cases compare the "X-*" headers
# of the answer with explain's "header" lines; the uri cases compare the URI a
# recording server on port 8082 got with explain's "uri" line. Both are
# compared with what the case expects, in each column the case gives.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

"""

BODY = r"""
my $t = Test::Nginx->new()->has(qw/http rewrite proxy/)
	->plan(eval { my $n = 0; $n += keys %{$_->[4]} for @cases; $n });

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

my %right = map { $_ => 0 } @columns;
my %all = map { $_ => 0 } @columns;
my %unevaluated = map { $_ => 0 } @columns;

for my $case (@cases) {
	my ($name, $port, $host, $uri, $expected, $conf) = @$case;
	$t->stop() unless $twinx;
	$t->write_file_expand('nginx.conf', conf($conf));
	my %got;
	if ($twinx) {
		%got = twinx_explain($t, $port, $host, $uri);
	} else {
		eval { $t->run(); };
		%got = nginx_answer($port, $host, $uri);
	}
	for my $c (grep { exists $expected->{$_} } @columns) {
		(my $want = $expected->{$c}) =~ s/%%PORT_(\d+)%%/port($1)/ge;
		$all{$c}++;
		$unevaluated{$c}++ if $got{$c} eq 'unevaluated';
		$right{$c}++ if is($got{$c}, $want, "$c, $name");
	}
}

note("$_: $right{$_} of $all{$_}"
	. ($unevaluated{$_} ? " ($unevaluated{$_} unevaluated)" : ''))
	for @columns;

# Test::Nginx's own checks at exit (no alerts) read the log of a server it
# started: on twinx, start it once on the last case's configuration

eval { $t->run(); } if $twinx;

###############################################################################

sub conf {
	my ($conf) = @_;
	return <<'END' . $conf . "}\n";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

END
}

# READERS: each column's value on nginx, from the answer to the request

sub nginx_answer {
	my ($port, $host, $uri) = @_;
	my $r = http(<<"EOF", PeerAddr => '127.0.0.1:' . port($port));
GET $uri HTTP/1.0
Host: $host

EOF
	return map { $_ => 'no answer' } @columns
		unless defined $r && $r =~ /^(.*?)\x0d\x0a\x0d\x0a(.*)$/s;
	my ($head, $body) = ($1, $2);
	my ($server) = $head =~ /^X-S: (\S+)/mi;
	my @headers = $head =~ /^(X-[^:]+: .*?)\x0d?$/mg;
	return (
		server => $server // 'none',
		location => $body =~ /^(l\d+)$/ ? $1 : 'none',
		headers => join('; ', sort @headers),
		uri => $body =~ m!^(/.*)$!s ? $1 : 'none',
		proxy_headers => $body =~ /^(X-A=.*)$/s ? $1 : 'none',
	);
}

# READERS: each column's value on twinx, from "twinx explain": the tag on the
# line each of its lines names

sub twinx_explain {
	my ($t, $port, $host, $uri) = @_;
	my $d = $t->testdir();
	my $url = 'http://127.0.0.1:' . port($port) . $uri;
	my $out = `cd $d && $Test::Nginx::NGINX explain $d/nginx.conf GET '$url' -H 'Host: $host' 2>&1`;
	my @lines = split /\n/, $t->read_file('nginx.conf');
	my %got = map { $_ => "explain: $out" } @columns;
	for my $c (qw/server location/) {
		if ($out =~ /^$c none$/m) {
			$got{$c} = 'none';
		} elsif ($out =~ /^$c \S*:(\d+)\b/m) {
			my $line = $lines[$1 - 1] // '';
			$got{$c} = $line =~ /# (\w+)$/ ? $1 : "line $1 has no tag";
		}
	}
	if ($out =~ /^location /m) {
		my @headers = $out =~ /^header \S+ \S+ (.*)$/mg;
		$got{headers} = (grep { /^unevaluated / } @headers) ? 'unevaluated'
			: join('; ', sort @headers);
		$got{uri} = $out =~ /^uri \S+ (.*)$/m
			? ($1 =~ /^unevaluated\b/ ? 'unevaluated' : $1) : 'none';
		$got{proxy_headers} = proxy_headers($out);
	}
	return %got;
}

# The X-A, X-B and Host headers the "proxy_header" lines say are sent, as the
# recording server answers them; the request sends no other header than Host,
# which is not passed on

sub proxy_headers {
	my ($out) = @_;
	return 'none' unless $out =~ /^proxy_header /m;
	my @sent;
	for my $n (qw/X-A X-B Host/) {
		my ($u, $v) = $out =~ /^proxy_header \S+ (unevaluated )?\Q$n\E: (.*)$/mi;
		return 'unevaluated' if $u;
		push @sent, "$n=" . ($v // '');
	}
	return join('|', @sent);
}

###############################################################################
"""


def main():
    text = (HEAD + "my @columns = qw/" + " ".join(COLUMNS) + "/;\n\n"
            + "# each: a name, the port, the Host header, the URI, the expected value of\n"
            + "# each column, and the http block's contents\n\n"
            + "my @cases = (\n" + cases_perl() + ");\n" + BODY)
    OUT.write_text(text)


if __name__ == "__main__":
    main()
