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

COLUMNS lists the columns. Adding one (headers, upstream URI, FastCGI) means
naming it there, giving each case its expected value, and writing its nginx_
and twinx_ readers in the test's Perl (see READERS).

  scripts/twinx-explain-t.py
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "harness" / "nginx-tests" / "extra" / "twinx_explain.t"

COLUMNS = ["server", "location"]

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

# Each: a name, a configuration, the port (8080 or 8081), the Host header, the
# URI, and the expected value of each column. "none" is no location.
CASES = [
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
]


def tagged(conf):
    """The configuration with each server and location tagged, in order."""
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
    for name, conf, port, host, uri, *expected in CASES:
        assert len(expected) == len(COLUMNS)
        out.append("\t[" + ", ".join(perl_string(v) for v in (name, str(port), host, uri)) + ", {"
                   + ", ".join(f"{c} => {perl_string(v)}" for c, v in zip(COLUMNS, expected)) + "},\n"
                   + "\t\t<<'END'],\n" + tagged(conf) + "END\n")
    return "".join(out)


HEAD = r"""#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: "twinx explain" against
# nginx. Written by scripts/twinx-explain-t.py; do not edit by hand.
# Each case is a configuration and a request. Every server adds the header
# "X-S: sN" and every location returns "lN", so on nginx the answer to the
# request shows which server and location took it. On twinx each case runs
# "twinx explain" and maps the FILE:LINE it names to the tag on that line.
# Both are compared with the tags the case expects, column by column.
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
my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(@cases * @columns);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

my %right = map { $_ => 0 } @columns;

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
	for my $c (@columns) {
		$right{$c}++ if is($got{$c}, $expected->{$c}, "$c, $name");
	}
}

note("$_: $right{$_} of " . scalar(@cases)) for @columns;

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
	return (server => 'no answer', location => 'no answer')
		unless defined $r && $r =~ /^(.*?)\x0d\x0a\x0d\x0a(.*)$/s;
	my ($head, $body) = ($1, $2);
	my ($server) = $head =~ /^X-S: (\S+)/mi;
	return (
		server => $server // 'none',
		location => $body =~ /^(l\d+)$/ ? $1 : 'none',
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
	my %got = (server => "explain: $out", location => "explain: $out");
	for my $c (qw/server location/) {
		if ($out =~ /^$c none$/m) {
			$got{$c} = 'none';
		} elsif ($out =~ /^$c \S*:(\d+)\b/m) {
			my $line = $lines[$1 - 1] // '';
			$got{$c} = $line =~ /# (\w+)$/ ? $1 : "line $1 has no tag";
		}
	}
	return %got;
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
