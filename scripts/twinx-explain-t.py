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
"X-A=...|X-B=...|Host=...", against the "proxy_header" lines. The FastCGI
cases pass to a FastCGI responder on port 8083, written in the test's Perl,
that answers with the params it got but the HTTP_* ones, sorted, as
"NAME=VALUE|...", against the "fastcgi_param" lines. In the if cases each if
block, tagged "iN" by a comment on its line, proxies to the recording server
through the upstream named iN, and the location itself through the one named
"none"; the recording server answers with the Host header it got, which is
the upstream's name, against the tag on the line of the last "if" line of
"twinx explain", or "none" when there is none. The limit_except cases send
the method the case gives; each limit_except block, tagged "eN", proxies
through the upstream named eN, and its location through "none", and the
recording server adds the header "X-U" with the Host it got, which a HEAD
answer has too. The column is that name, or "403" when the answer is 403,
against the tag on the "limit_except" line when it says "applies", "none"
when it says "not applied", or "403" when an "access status=403" line follows.
The rewrite cases proxy through upstreams named rN, or "none", to a recording
server that answers "R:" and the Host and the URI it got; the column is
"up=NAME uri=URI" from that answer, or "STATUS LOCATION" for a redirect, or
"STATUS BODY" for any other answer, against explain's last "rewrite" or
"return" line when it answers the request, or else its "upstream" and "uri"
lines.
The file cases serve files the test writes under its directory, each holding
"P:" and its own path there; the column is that path from the answer, against
explain's "file" line, or for a URI ending in "/" the first of its "file" lines
that exists, as nginx's index takes the first that exists. explain's "root" or
"alias" line must name a line that holds that directive, its path must begin
the file's, and a URI ending in "/" must have an "index" line.
A value twinx marks
"unevaluated" is a miss.

COLUMNS lists the columns. Adding one means naming it there, giving cases its
expected value, and writing its nginx_ and twinx_ readers in the test's Perl
(see READERS).

  scripts/twinx-explain-t.py
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "harness" / "nginx-tests" / "extra" / "twinx_explain.t"

COLUMNS = ["server", "location", "headers", "uri", "proxy_headers", "fastcgi", "if", "limit_except", "rewrite", "file"]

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
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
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
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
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

# Port 8083 is the test's FastCGI responder, which answers with the params it got.
FASTCGI = r"""
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
"""

# Port 8082 answers with the Host header it got: the name of the upstream the
# request was proxied through. Each if block is tagged by hand.
IFS = r"""
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
"""

# Port 8082 answers with the Host header it got, as the header X-U too, so that
# a HEAD answer shows it. Each limit_except block is tagged by hand.
LIMITS = r"""
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
"""

# Port 8082 answers "R:" and the Host and the URI it got: the name of the
# upstream the request was proxied through, and the URI it was sent.
REWRITES = r"""
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
"""

# Files the file cases serve, under the test's directory; each holds "P:" and
# its own path. %%TESTDIR%% is the test's directory; %%TEST_GLOBALS_HTTP%% gives
# the http level "root %%TESTDIR%%;".
FILE_PATHS = ["h.txt", "s/inh/a.txt", "s/inh/a b.txt", "o/own/a.txt", "o/own/n/a.txt",
              "a/b.txt", "a/f.txt", "c/x/y.txt", "s/ix/i2.html", "s/dx/index.html",
              "d/n/b.txt"]

FILES = r"""
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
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


def fi(name, uri, host, taken):
    return (name, IFS, 8080, host, uri, {"if": taken})


def le(name, method, uri, taken):
    return (name, LIMITS, 8080, "a.example", uri, {"limit_except": taken}, method)


def rw(name, uri, answer):
    return (name, REWRITES, 8080, "a.example", uri, {"rewrite": answer})


def fc(name, uri, params):
    return (name, FASTCGI, 8080, "a.example", uri, {"fastcgi": "|".join(sorted(params))})


def fl(name, uri, host, path):
    return (name, FILES, 8080, host, uri, {"file": path})


# Each: a name, a configuration, the port (8080 or 8081), the Host header, the
# URI, the expected value of the columns it is about, and the method when it is
# not GET. "none" is no location;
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
    hd("headers: inside if, it holds", "/if/?a=1", "a.example", ["X-I: if", "X-J: j"]),
    hd("headers: inside if, it does not hold", "/if/", "a.example", ["X-L: loc"]),
    hd("headers: if without add_header, it holds", "/ifset/?a=1", "a.example", ["X-L: loc"]),
    hd("headers: if without add_header, it does not hold", "/ifset/", "a.example", ["X-L: loc"]),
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
    fc("fastcgi: SCRIPT_FILENAME, location's own drop server's", "/own/a.php?x=1",
       ["SCRIPT_FILENAME=/srv/www/own/a.php", "QUERY_STRING=x=1", "REQUEST_METHOD=GET"]),
    fc("fastcgi: from the server", "/inherit/a", ["X_SERVER=server"]),
    fc("fastcgi: fastcgi_index", "/index/d/", ["SCRIPT_NAME=/index/d/index.php", "REQUEST_URI=/index/d/"]),
    fc("fastcgi: fastcgi_split_path_info", "/split/a.php/b/c", ["SCRIPT_NAME=/split/a.php", "PATH_INFO=/b/c"]),
    fc("fastcgi: if_not_empty, empty values", "/empty/", ["CONTENT_LENGTH=", "SERVER_NAME=a.example", "SERVER_PORT=%%PORT_8080%%"]),
    fc("fastcgi: alias as $document_root", "/alias/a.php", ["SCRIPT_FILENAME=/srv/other//alias/a.php"]),
    fc("fastcgi: $uri after rewrite ... break", "/rw/a.php?q=1", ["SCRIPT_NAME=/new/a.php", "REQUEST_URI=/rw/a.php?q=1"]),
    fc("fastcgi: a variable set by set", "/setx/?a=1", ["X=v-1", "SCRIPT_NAME=/setx/"]),
] + [
    # %%PORT_N%% in an expected value is the port the test gives N.
    ph("proxy_headers: default Host, from http", "/default/", "a.example", "X-A=http|X-B=|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: Host $host, location's own drop http's", "/host/", "a.example", "X-A=|X-B=|Host=a.example"),
    ph("proxy_headers: variables", "/own/x?a=1", "a.example", "X-A=|X-B=/own/x 1|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: empty value", "/empty/", "a.example", "X-A=|X-B=b|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: upstream name as Host", "/name/", "a.example", "X-A=http|X-B=|Host=u"),
    ph("proxy_headers: $proxy_host", "/proxy_host/", "a.example", "X-A=|X-B=u|Host=u"),
    ph("proxy_headers: server's own drop http's", "/", "b.example", "X-A=|X-B=server|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: $uri after rewrite ... break, $request_uri not", "/rw/z?q=1", "a.example", "X-A=/new/z|X-B=/rw/z?q=1|Host=127.0.0.1:%%PORT_8082%%"),
    ph("proxy_headers: a variable set by set", "/setx/a?a=1", "a.example", "X-A=v-1|X-B=/setx/a|Host=127.0.0.1:%%PORT_8082%%"),
] + [
    fi("if: $arg_x equal", "/eq/?x=1", "a.example", "i1"),
    fi("if: $arg_x not equal", "/eq/?x=2", "a.example", "none"),
    fi("if: $arg_x regex", "/re/?x=a12", "a.example", "i2"),
    fi("if: $arg_x regex, no match", "/re/?x=b", "a.example", "none"),
    fi("if: $http_host regex, case-insensitive", "/host/", "B.example", "i3"),
    fi("if: $http_host regex, no match", "/host/", "a.example", "none"),
    fi("if: $request_method, second of two", "/method/", "a.example", "i5"),
    fi("if: first of two", "/two/?a=1", "a.example", "i6"),
    fi("if: both of two, the last", "/two/?a=1&b=1", "a.example", "i7"),
    fi("if: none of two", "/two/?a=0", "a.example", "none"),
] + [
    le("limit_except: GET listed, GET", "GET", "/get/", "none"),
    le("limit_except: GET listed, HEAD", "HEAD", "/get/", "none"),
    le("limit_except: GET listed, POST", "POST", "/get/", "e1"),
    le("limit_except: GET listed, DELETE", "DELETE", "/get/", "e1"),
    le("limit_except: GET POST listed, POST", "POST", "/getpost/", "none"),
    le("limit_except: GET POST listed, PUT", "PUT", "/getpost/", "e2"),
    le("limit_except: deny all, GET", "GET", "/deny/", "none"),
    le("limit_except: deny all, POST", "POST", "/deny/", "403"),
] + [
    rw("rewrite: break, proxy_pass's URI part left out", "/brk/z?q=1", "up=rb uri=/b/z?q=1"),
    rw("rewrite: last, another location", "/lst/z", "up=rl uri=/tgt/z"),
    rw("rewrite: permanent", "/perm/z", "301 http://e.example/z"),
    rw("rewrite: redirect", "/red/z", "302 http://e.example/r/z"),
    rw("rewrite: return 302 URL", "/ret/", "302 http://e.example/ret"),
    rw("rewrite: return 200 text", "/txt/", "200 text /txt/"),
    rw("rewrite: set, if on it holds", "/set/?v=1", "up=r1 uri=/set/?v=1"),
    rw("rewrite: set, if on it does not hold", "/set/?v=2", "up=none uri=/set/?v=2"),
    rw("rewrite: set, proxy_pass with it", "/var/a", "up=rv uri=/"),
    rw("rewrite: in the server", "/old/z", "up=rl uri=/tgt/z"),
] + [
    fl("file: root from http", "/h.txt", "b.example", "h.txt"),
    fl("file: root from the server", "/inh/a.txt", "a.example", "s/inh/a.txt"),
    fl("file: root from the server, escaped URI", "/inh/a%20b.txt?q=1", "a.example", "s/inh/a b.txt"),
    fl("file: location's own root", "/own/a.txt", "a.example", "o/own/a.txt"),
    fl("file: root from the outer location", "/own/n/a.txt", "a.example", "o/own/n/a.txt"),
    fl("file: alias for a prefix", "/al/b.txt", "a.example", "a/b.txt"),
    fl("file: alias for an exact location, a file", "/alf", "a.example", "a/f.txt"),
    fl("file: alias for a regex, with captures", "/re/x/y.txt", "a.example", "c/x/y.txt"),
    fl("file: alias for a regex, no variables, a file", "/rf/x/y.txt", "a.example", "a/f.txt"),
    fl("file: alias from the outer prefix location", "/i/n/b.txt", "a.example", "d/n/b.txt"),
    fl("file: index, the first that exists", "/ix/", "a.example", "s/ix/i2.html"),
    fl("file: default index", "/dx/", "a.example", "s/dx/index.html"),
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
    for name, conf, port, host, uri, expected, *method in CASES:
        assert expected and set(expected) <= set(COLUMNS)
        method = method[0] if method else "GET"
        conf = tagged(conf) if "server" in expected else conf.strip("\n") + "\n"
        out.append("\t[" + ", ".join(perl_string(v) for v in (name, str(port), host, uri, method)) + ", {"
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
# recording server on port 8082 got with explain's "uri" line; the fastcgi
# cases compare the params a FastCGI responder on port 8083 got with explain's
# "fastcgi_param" lines; the if cases compare the upstream an if block proxies
# through with explain's last "if" line; the limit_except cases compare the
# upstream a limit_except block proxies through, or a 403, with explain's
# "limit_except" and "access" lines; the rewrite cases compare the upstream
# and URI a recording server got, or the status and Location or body, with
# explain's "rewrite", "return", "upstream" and "uri" lines; the file cases
# compare the file nginx serves, of those the test writes, with explain's
# "root", "alias", "index" and "file" lines. Both are
# compared with what the case expects, in each column the case gives.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use File::Path ();
use IO::Socket::INET;
use POSIX ();

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

"""

BODY = r"""
my $t = Test::Nginx->new()->has(qw/http rewrite proxy/)
	->plan(eval { my $n = 0; $n += keys %{$_->[5]} for @cases; $n });

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

# On nginx, the FastCGI responder the fastcgi cases pass to, in a child process
# of its own; twinx explain does not connect to it

my $fastcgi_pid;
unless ($twinx) {
	my $server = IO::Socket::INET->new(Proto => 'tcp', LocalAddr => '127.0.0.1:' . port(8083),
		Listen => 5, Reuse => 1) or die "Can't listen on port 8083: $!\n";
	$fastcgi_pid = fork() // die "Can't fork: $!\n";
	if ($fastcgi_pid == 0) {
		fastcgi_echo($server);
		POSIX::_exit(0);
	}
	close $server;
}
END { kill 'TERM', $fastcgi_pid if $fastcgi_pid; }

# The files the file cases serve, each holding "P:" and its own path

for my $f (@files) {
	my $path = $t->testdir() . '/' . $f;
	(my $dir = $path) =~ s!/[^/]*$!!;
	File::Path::make_path($dir);
	$t->write_file($f, "P:$f");
}

my %right = map { $_ => 0 } @columns;
my %all = map { $_ => 0 } @columns;
my %unevaluated = map { $_ => 0 } @columns;

for my $case (@cases) {
	my ($name, $port, $host, $uri, $method, $expected, $conf) = @$case;
	$t->stop() unless $twinx;
	$t->write_file_expand('nginx.conf', conf($conf));
	my %got;
	if ($twinx) {
		%got = twinx_explain($t, $port, $host, $uri, $method);
	} else {
		eval { $t->run(); };
		%got = nginx_answer($port, $host, $uri, $method);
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
	my ($port, $host, $uri, $method) = @_;
	my $length = $method =~ /^(GET|HEAD)$/ ? '' : "Content-Length: 0\n";
	my $r = http(<<"EOF", PeerAddr => '127.0.0.1:' . port($port));
$method $uri HTTP/1.0
Host: $host
$length
EOF
	return map { $_ => 'no answer' } @columns
		unless defined $r && $r =~ /^(.*?)\x0d\x0a\x0d\x0a(.*)$/s;
	my ($head, $body) = ($1, $2);
	my ($server) = $head =~ /^X-S: (\S+)/mi;
	my ($status) = $head =~ m!^HTTP/\S+ (\d+)!;
	my ($upstream) = $head =~ /^X-U: (\S+)/mi;
	my @headers = $head =~ /^(X-[^:]+: .*?)\x0d?$/mg;
	return (
		server => $server // 'none',
		location => $body =~ /^(l\d+)$/ ? $1 : 'none',
		headers => join('; ', sort @headers),
		uri => $body =~ m!^(/.*)$!s ? $1 : 'none',
		proxy_headers => $body =~ /^(X-A=.*)$/s ? $1 : 'none',
		fastcgi => $body =~ /^F:(.*)$/s ? $1 : 'none',
		if => $body =~ /^H:(.*)$/s ? $1 : 'no answer',
		limit_except => ($status // '') eq '403' ? '403' : $upstream // 'no answer',
		rewrite => rewrite_answer($status, $head, $body),
		file => $body =~ /^P:(.*)$/s ? $1 : ($status // 'no answer'),
	);
}

# The upstream and URI the recording server got, as "up=NAME uri=URI", or the
# status and Location of a redirect, or the status and body of another answer

sub rewrite_answer {
	my ($status, $head, $body) = @_;
	$status //= 'none';
	return "up=$1 uri=$2" if $body =~ /^R:(\S+) (.*)$/s;
	if ($status =~ /^30[1278]$/) {
		my ($location) = $head =~ /^Location: (.*?)\x0d?$/mi;
		return "$status " . ($location // 'none');
	}
	return "$status $body";
}

# A FastCGI responder: for each connection, reads one request's records and
# answers "F:" and the params it got but the HTTP_* ones, sorted, as
# "NAME=VALUE|..."

sub fastcgi_echo {
	my ($server) = @_;
	while (my $c = $server->accept()) {
		my ($params, $id) = ('', 1);
		while (defined(my $h = fastcgi_read($c, 8))) {
			my (undef, $type, $rid, $len, $pad) = unpack('CCnnC', $h);
			my $body = fastcgi_read($c, $len + $pad) // last;
			$id = $rid;
			$params .= substr($body, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}
		my @sent;
		while (length $params) {
			my @len;
			for (1, 2) {
				if (ord($params) & 0x80) {
					push @len, unpack('N', $params) & 0x7fffffff;
					substr($params, 0, 4) = '';
				} else {
					push @len, ord($params);
					substr($params, 0, 1) = '';
				}
			}
			my $n = substr($params, 0, $len[0]);
			my $v = substr($params, $len[0], $len[1]);
			substr($params, 0, $len[0] + $len[1]) = '';
			push @sent, "$n=$v" unless $n =~ /^HTTP_/;
		}
		my $out = "Content-Type: text/plain\x0d\x0a\x0d\x0aF:" . join('|', sort @sent);
		print $c pack('CCnnCC', 1, 6, $id, length($out), 0, 0) . $out
			. pack('CCnnCC', 1, 6, $id, 0, 0, 0)
			. pack('CCnnCC', 1, 3, $id, 8, 0, 0) . pack('NCCCC', 0, 0, 0, 0, 0);
		close $c;
	}
}

sub fastcgi_read {
	my ($c, $n) = @_;
	my $buf = '';
	while (length($buf) < $n) {
		my $got = sysread($c, $buf, $n - length($buf), length($buf));
		return undef unless $got;
	}
	return $buf;
}

# READERS: each column's value on twinx, from "twinx explain": the tag on the
# line each of its lines names

sub twinx_explain {
	my ($t, $port, $host, $uri, $method) = @_;
	my $d = $t->testdir();
	my $url = 'http://127.0.0.1:' . port($port) . $uri;
	my $out = `cd $d && $Test::Nginx::NGINX explain $d/nginx.conf $method '$url' -H 'Host: $host' 2>&1`;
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
		$got{fastcgi} = fastcgi_params($out);
		$got{if} = if_taken($out, @lines);
		$got{limit_except} = limit_taken($out, @lines);
		$got{rewrite} = rewrite_said($out);
		$got{file} = file_said($t, $out, $uri, @lines);
	}
	return %got;
}

# The params the "fastcgi_param" lines say are sent, as the FastCGI responder
# answers them

sub fastcgi_params {
	my ($out) = @_;
	return 'none' unless $out =~ /^fastcgi /m;
	my @params = $out =~ /^fastcgi_param \S+ (.*)$/mg;
	return 'unevaluated' if grep { /^unevaluated / } @params;
	return join('|', sort map { s/: /=/r } @params);
}

# The tag on the line of the last "if" line, the level the request takes, or
# "none"; the "upstream" line must name the upstream of that tag

sub if_taken {
	my ($out, @lines) = @_;
	my @ifs = $out =~ /^if \S*:(\d+) (.*)$/mg;
	return 'unevaluated' if grep { /^unevaluated / } @ifs;
	my $taken = 'none';
	if (@ifs) {
		my $line = $lines[$ifs[-2] - 1] // '';
		$taken = $line =~ /# (\w+)$/ ? $1 : "line $ifs[-2] has no tag";
	}
	my ($upstream) = $out =~ m!^upstream \S+ http://(\S+)$!m;
	return "if $taken, upstream " . ($upstream // 'none')
		unless ($upstream // '') eq $taken;
	return $taken;
}

# The tag on the "limit_except" line when it applies, or "none", or "403" when
# allow and deny answer 403; the "upstream" line must name the upstream of
# that tag, and there is none after a 403

sub limit_taken {
	my ($out, @lines) = @_;
	my ($at, $applies) = $out =~ /^limit_except \S*:(\d+) \(.*\) (applies|not applied)$/m
		or return 'no limit_except line';
	my ($upstream) = $out =~ m!^upstream \S+ http://(\S+)$!m;
	if ($out =~ /^access (.*)$/m) {
		return $1 eq 'status=403' && !defined $upstream ? '403' : "access $1";
	}
	my $taken = 'none';
	if ($applies eq 'applies') {
		my $line = $lines[$at - 1] // '';
		$taken = $line =~ /# (\w+)$/ ? $1 : "line $at has no tag";
	}
	return "limit_except $taken, upstream " . ($upstream // 'none')
		unless ($upstream // '') eq $taken;
	return $taken;
}

# What answers the request: the last "rewrite" or "return" line when it does,
# as "STATUS LOCATION" or "STATUS TEXT", or the "upstream" and "uri" lines as
# "up=NAME uri=URI", or "500" after too many cycles

sub rewrite_said {
	my ($out) = @_;
	return '500' if $out =~ /^rewrite cycles status=500$/m;
	my @said = $out =~ /^((?:if|rewrite|return) .*)$/mg;
	return 'unevaluated' if grep { /^\S+ \S+ unevaluated / } @said;
	my $last = $said[-1] // '';
	return "$1 " . ($2 // '') if $last =~ /^return \S+ (\d+)(?: (.*))?$/;
	return ($2 eq 'permanent' ? '301' : '302') . " $1"
		if $last =~ /^rewrite \S+ \S+ -> (\S+) \((redirect|permanent)\)$/;
	my @upstreams = $out =~ m!^upstream \S+ (.*)$!mg;
	my @uris = $out =~ /^uri \S+ (.*)$/mg;
	return 'unevaluated' if grep { /^unevaluated\b/ } @upstreams, @uris;
	my ($up) = ($upstreams[-1] // '') =~ m!^http://([^/\s]+)!;
	return 'up=' . ($up // 'none') . ' uri=' . ($uris[-1] // 'none');
}

# The file the "file" lines say is served, as a path under the test's
# directory: the only one, or for a URI ending in "/" the first that exists.
# The "root" or "alias" line must name a line with that directive, and its
# path, up to a variable, must begin the file's

sub file_said {
	my ($t, $out, $uri, @lines) = @_;
	my $d = $t->testdir();
	my ($kind, $at, $root) = $out =~ /^(root|alias) (\S+) (.*)$/m
		or return 'no root or alias line';
	my @files = $out =~ /^file (.*)$/mg or return 'no file line';
	return 'unevaluated' if $files[0] eq 'unevaluated';
	if ($at ne 'default') {
		my ($n) = $at =~ /:(\d+)$/;
		my $line = $lines[($n // 0) - 1] // '';
		return "$kind $at: line has no $kind" unless $line =~ /^\s*\Q$kind\E\s/;
	}
	(my $begin = $root) =~ s/\$.*//s;
	return "$kind $root does not begin $_" for grep { index($_, $begin) != 0 } @files;
	(my $path = $uri) =~ s/\?.*//s;
	if ($path =~ m!/$!) {
		return 'no index line' unless $out =~ /^index /m;
		@files = grep { -e } @files;
	} elsif (@files > 1) {
		return 'more than one file line';
	}
	my $file = $files[0] // return 'none of the files exists';
	return $file =~ s!^\Q$d\E/!!r;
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
            + "my @files = (" + ", ".join(perl_string(f) for f in FILE_PATHS) + ");\n\n"
            + "my @cases = (\n" + cases_perl() + ");\n" + BODY)
    OUT.write_text(text)


if __name__ == "__main__":
    main()
