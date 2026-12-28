# twinx explain

`twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...] [-s NAME] [--http VERSION] [--unix PATH] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]` says where a request would go: which server and location take it, where `proxy_pass` sends it, with which URI and request headers, and which response headers `add_header` adds. It reads the configuration the way `twinx check` does, with no side effects, and picks the server and location with the same code twinx serves with, so it gives no second answer of its own. Like `twinx check`, it is in twinx since v0.7.0 ([installing](../README.md#installing)), and `twinx explain -h` prints the formats below.

## Options of a request

- `-H 'Name: value'`: a request header; it may be given more than once.
- `-s NAME`: the server name (SNI) the client sends in its TLS ClientHello. It is read on an address with `listen ... ssl`, and with `--http 3`; elsewhere the client speaks no TLS and it has no effect. When nginx ends the handshake with an alert, as with `ssl_reject_handshake on`, the only line is `handshake unrecognized_name` (or `handshake no_application_protocol` for HTTP/3 on a server with `http3 off`). When NAME chooses a server and the host is another name, a server with `ssl_verify_client` answers 421. Without `-s`, HTTP/1 and HTTP/2 requests are taken as if the handshake succeeded.
- `--http VERSION`: the HTTP version: `1.0`, `1.1` (the default), `2` or `3`. HTTP/2 is answered with 400 on an address without `http2`, and HTTP/3 needs a `listen ... quic` address.
- `--unix PATH`: the request comes in on `listen unix:PATH`; the port of `<URL>` is then not used to choose the address. It cannot be given with `--http 3`.
- `--client ADDRESS`: the IPv4 or IPv6 address the request comes from, without a port; it cannot be given with `--unix`. `allow`, `deny`, `$remote_addr` and a `geo` without a source variable then answer for it, as [below](#a-client-address-example). Without it, `$remote_addr` is `127.0.0.1` and an `allow` or `deny` by address is `unevaluated`. When a `set_real_ip_from` of the server or of one of its locations holds the address, nginx may replace it: then, or when it is not of the family of the address the request comes in on, what uses it is `unevaluated`, and so is each `map`, `geo`, `split_clients` and GeoIP variable. Where a server listens on both `80` and `[::]:80` and the host of `<URL>` is a name, the request comes in on the one of the family of ADDRESS. `stream` takes it too.
- `-g DIRECTIVES`: global directives read before the configuration file, as `nginx -g` takes them. `stream` and `mail` take it too.
- `--nginx VERSION`: the nginx version to answer for, from 1.18 to 1.31, such as `1.24`, as in [`twinx check`](check.md#another-nginx-version). `stream` and `mail` take it too.
- `-p PREFIX`: the prefix a relative `root`, `alias`, `load_module`, `*_cache_path`, `*_temp_path` and, from nginx 1.31, `working_directory` are resolved against, `/etc/nginx` by default, as in [`twinx check`](check.md#another-prefix). `stream` and `mail` take it too.

The files `try_files` asks about, and the index files of a directory it finds, are looked up on the machine `twinx explain` runs on. Without `try_files`, the `file` lines name each index file nginx tries, whether it is there or not.

## Choosing the server

The server is chosen by the port of `<URL>` and by its host, or by a `Host` header given with `-H`. The address is the host of `<URL>` when it is an IP address a server listens on, else the wildcard address on that port, else the first address on that port. When the host is an IP address, or is a name and `--client` is given, an address of the same family (IPv4 or IPv6) is taken before one of the other: for `http://[::1]/`, `[::]:80` before `80`. Where only the other family listens, its address is taken, whatever its `ipv6only`. The configuration is read as nginx run as root reads it, whoever runs `twinx explain`: a server without `listen` listens on `*:80`, where nginx run by another user takes `*:8000`.

## Output format

It prints one line for each of these, in this order, with `FILE:LINE` the directive the line comes from. A control byte (below 0x20, or 0x7f) is written as `\xNN`, such as `\x0A` for a line break, so that each line stays one line:

- `server FILE:LINE listen ADDR[ default_server] ... server_name NAME ...`: the server, each address it listens on (a unix socket as `unix:PATH`, with `default_server` where it is the default server) and each of its names (`""` is the empty name).
- `default_server FILE:LINE ADDR: no server_name matched "HOST"`, or `default_server implicit ADDR (the first server there): no server_name matched "HOST"`, only when none of the server names on ADDR, the address the request comes in on, matches the host: the server takes the request as the default server for ADDR, by the `listen ... default_server` directive at FILE:LINE, or as the first server listening on ADDR when none has `default_server`. A request that goes to the wrong site often goes there this way.
- `location FILE:LINE MATCH`: the location, with its arguments as written, such as `= /a`, `^~ /b/`, `~* \.php$` or `/c/`; `location none` when no location takes the request.
- `if FILE:LINE[ unevaluated] (CONDITION)`: one for each `if` whose condition holds, first those of the server, then those of the location; the request takes the level of the last one that holds, and the lines below are those of that level. There is no line for a condition that does not hold. `unevaluated` when explain cannot know the condition: `-f`, `-d`, `-e` and `-x`, which ask the filesystem, or a variable known only later; the level is then the one of the conditions before.
- `rewrite FILE:LINE URI -> NEWURI (last|break|redirect|permanent|no flag)`: one for each `rewrite` that matches, with the URI before and after it and its flag. When it searches the location again, a new `location` line follows, with the lines of that location; after nginx's 10 cycles the line is `rewrite cycles status=500`. With `redirect` or `permanent` it answers the request: no `upstream` or `fastcgi` lines follow.
- `return FILE:LINE STATUS[ TEXT]`, when a `return` answers the request, with its status and its text or URL: no `upstream` or `fastcgi` lines follow. A `rewrite` or `return` whose value explain cannot know is `FILE:LINE unevaluated` and its arguments as written.
- `internal status=404`, when the location has `internal` and the client's request was not rewritten: nginx answers 404 there.
- `try_files FILE:LINE ARGS -> URI (file PATH)`, when the location has `try_files` and one of its files exists: the URI of the first one, with its path. `try_files FILE:LINE ARGS -> URI|=STATUS (fallback)` when none does: its last argument, a URI or a named location, with a new `location` line after it, or a status. `try_files FILE:LINE unevaluated ARGS` when the root or alias is not there on the machine explain runs on, or an argument it comes to has a variable whose value is not known.
- `index -> URI`, when the file `try_files` finds is a directory, the location passes nowhere and one of the index files is there: the URI the request is sent to, with a new `location` line after it.
- `limit_except FILE:LINE (METHODS) applies|not applied`, when the location has `limit_except`: it applies when the method is not one of METHODS, as written; GET lists HEAD too. Its level then replaces the location's, with its own `proxy_pass`, `allow` and `deny`, and the `if` blocks and `try_files` of the location are not run. It comes before the `if` lines of the location.
- `access status=403`, when `allow` and `deny` refuse every client, or the one `--client` gives: no `upstream` or `fastcgi` lines follow. `access unevaluated` when the first rule names addresses and `--client` is not given, or with `satisfy any`. There is no line when they let the client in.
- `auth_basic FILE:LINE unevaluated`, when `auth_basic` and `auth_basic_user_file` are in effect: the server answers 401 without a right password, and the lines below hold with one. explain reads no password file, so the line always says `unevaluated`. There is no line with `auth_basic off`, after `access status=403`, or when `satisfy` is `any` and `allow` lets the client in. As with `access`, it comes before the `try_files` line, and a location that returns has none.
- `auth_request FILE:LINE URI unevaluated`, when `auth_request` is in effect, with its URI as written: the server answers 401 or 403 when a subrequest to the URI does, and the lines below hold when it answers 2xx. explain does not follow the subrequest, so the line always says `unevaluated`. There is no line with `auth_request off`, after `access status=403`, or when `satisfy` is `any` and `allow` lets the client in. As with `auth_basic`, it comes before the `try_files` line, and a location that returns has none.
- `upstream FILE:LINE URL`, when the location has `proxy_pass`: the scheme and host it sends the request to, with the name of an `upstream` block or the address as written, or as its variables give them. When the URL is invalid, the line says `status=500` and why.
- `uri FILE:LINE URI`: the path and query string of the request line sent upstream, as serving sends them: the URI as received when `proxy_pass` has no URI part, else its URI part in place of the part the location matched.
- `proxy_header FILE:LINE[ unevaluated] NAME: VALUE`: the request headers sent upstream, in order. One for each `proxy_set_header` of the location, or the ones it inherits when it has none; an empty VALUE means the header is not sent, nor the request's own of that name. Then, unless `proxy_set_header` sets `Host`, `proxy_header default Host: ` and the value of `$proxy_host`. Then, when `proxy_pass_request_headers` is on, `proxy_header default *:` and the request's headers that are not passed on. `Content-Length`, `Transfer-Encoding` and the conditions of cache revalidation, which depend on the body and the cache, are not said.
- `fastcgi FILE:LINE ADDRESS`, when the location has `fastcgi_pass`: the `fastcgi_pass` directive and its address as written. In an `if` without a pass of its own, and in `limit_except`, it is the one of the location. twinx sends the request there as nginx does.
- `fastcgi_param FILE:LINE[ unevaluated] NAME: VALUE`: one for each `fastcgi_param` of the location, or the ones it inherits when it has none, those of included files such as `fastcgi.conf` too. `$document_root` is the root or the alias; `$fastcgi_script_name` and `$fastcgi_path_info` come from the URI as `fastcgi_split_path_info` splits it, with `fastcgi_index` added to a script name that ends in `/`; `$request_method`, `$query_string`, `$args`, `$uri`, `$document_uri`, `$request_uri`, `$host`, `$content_type`, `$content_length`, `$server_*`, `$scheme` and `$https` are the request's; `$remote_addr` is the address of `--client`, or `127.0.0.1` without it; a variable `set` gives a value to has that value. A value that uses another variable is `unevaluated`. A parameter with `if_not_empty` whose value is empty is not sent and has no line. The request's headers, which nginx also sends as `HTTP_*` parameters, are not said.
- `grpc FILE:LINE[ unevaluated] ADDRESS`, `uwsgi FILE:LINE[ unevaluated] ADDRESS` or `scgi FILE:LINE[ unevaluated] ADDRESS`, when the location has `grpc_pass`, `uwsgi_pass` or `scgi_pass`: the directive and its address as written, or as its variables give it. `unevaluated` when it uses a variable explain cannot know; the address is then as written. When the address its variables give is invalid, the line says `status=500` and why. The parameters and headers sent (`uwsgi_param`, `scgi_param`, `grpc_set_header`) are not said.
- `stub_status FILE:LINE status=200` or `empty_gif FILE:LINE status=200`, when the location has `stub_status` or `empty_gif`, which answer with the status page or a picture and read no file: the directive and the status, 200 for GET and HEAD and `status=405` for another method (an `If-Modified-Since` can turn the 200 of `empty_gif` into 304), or `unevaluated` when `try_files` is. No `root`, `index` or `file` lines follow.
- `root FILE:LINE PATH` or `alias FILE:LINE PATH`, when the location serves files (no `proxy_pass`, `fastcgi_pass`, `grpc_pass`, `uwsgi_pass`, `scgi_pass`, `stub_status`, `empty_gif`, `return` or `try_files`): the `root` or `alias` in effect, inherited from the server or http level as nginx inherits it; `root default PATH` for nginx's default root. Then `file PATH`, the file the URI maps to, with serving's own code: root and the URI, or the alias in place of the part the location matched, or for a regex location the alias with its captures. For a URI ending in `/`, `index FILE:LINE NAME ...` (`index default index.html` for nginx's default) and one `file PATH` line for each name it tries; a name starting with `/` gives `internal FILE:LINE URI`, an internal redirect. `dav unevaluated` in place of the `file` and `index` lines for a method that `dav_methods` of the location allows, as its status depends on the files there. For POST, `file PATH status=405 when it exists`, for each name of the index too: the server refuses it once it has opened the file. `file status=405` for another method but GET, HEAD and POST, `file status=500` for `alias` after a rewrite, `file unevaluated` for a root or an index name with a variable known only later. `error_page` and `autoindex` are not said yet.
- `header FILE:LINE WHEN[ unevaluated] NAME: VALUE`: one for each response header `add_header` adds, those of the location, or of the server when no location takes the request, as `add_header` and `add_header_inherit` give them, in the order they are added. WHEN is `always` for `add_header ... always`, else `status=200,201,204,206,301,302,303,304,307,308`: the header is added only when the response has one of these statuses, which explain does not know. A header with an empty value is not added.

A value is the one for this request. `unevaluated` marks one explain cannot know: a variable known only once the response is made, such as `$status`, `$upstream_*` or `$sent_http_*`, one that differs from one request to the next, or one that other request processing gives. `set` and `rewrite` are run as serving runs them, and the values they give are used in the lines after them. A `map`, `geo` or `split_clients` that reads a variable of the response, or a `map` whose value for this request uses one, is `unevaluated` too. Such a line gives the value as written instead. When `proxy_pass` itself uses such a variable, the `upstream` line says `unevaluated` with the URL as written, and so does the `uri` line. After a `rewrite`, or when `try_files` falls back to a URI, the URI is the new one; when `try_files` finds a file or falls back to a named location, a `proxy_pass` without a URI part still sends the URI as received. The URI is `unevaluated` when the `try_files` line is, or when `set` gives `$args` a value explain cannot know.

`$invalid_referer` is what `valid_referers` gives for the `Referer` of `-H`, or for a request without one. `$secure_link` is evaluated from the URL and the headers given, with the current time for a link that expires; it is `unevaluated` when `secure_link` or `secure_link_md5` uses a variable explain cannot know. `$secure_link_expires` has a value once a line before it has evaluated `$secure_link`, and is `unevaluated` until then or when the link has no expiry time.

`$modern_browser`, `$ancient_browser` and `$msie` answer for the `User-Agent` of `-H`, or for a request without one, and `$uid_got` for the `Cookie` of `-H`. `$document_root` is the root or the alias of the level the request is at, in every directive, and `unevaluated` when that uses a variable explain cannot know; `$fastcgi_script_name` and `$fastcgi_path_info` have their value in every directive too. `$uid_set` is `unevaluated` where `userid` is `on` or `v1`, and empty elsewhere. `$content_length` is `unevaluated` with a `Transfer-Encoding`. `$realpath_root`, `$request_filename`, `$slice_range`, `$request_body`, `$request_body_file`, `$tcpinfo_*`, `$proxy_protocol_*` and `$geoip_*` are always `unevaluated`.

A value that differs from one request to the next is `unevaluated`, as neither the URL nor the options give it: `$request_id`, `$request_length`, `$request_time`, `$msec`, `$time_iso8601`, `$time_local`, `$date_gmt`, `$date_local`, `$pid`, `$pipe`, `$connection`, `$connection_requests`, `$connection_time`, `$connections_*`, `$remote_port` and `$realip_remote_port`. A variable `set` from one of these is `unevaluated` too, and so is a `map`, `geo` or `split_clients` that reads one, or a `map` whose value for this request uses one. A `return` or a `rewrite` that uses such a value gives `unevaluated` and its arguments as written, and the lines after it take that value as empty. `try_files` gives `unevaluated` and its arguments as written when it comes to a name, a last URI or a named location that uses a variable explain cannot know, and no file, status or location is said for it; a file found by a name before that one still decides. `$server_addr` is the address of the `listen`, or that of `<URL>` when the `listen` is a wildcard of its family, and `unevaluated` when neither names one, as with `listen 80` and a name in `<URL>`; a `map`, `geo`, `split_clients` or directive that uses it follows the same rules. `$hostname` is the name of the machine `twinx explain` runs on.

For an `https` URL on an address with `listen ... ssl`, the `$ssl_*` variables the TLS handshake gives, such as `$ssl_protocol`, `$ssl_cipher` and `$ssl_session_reused`, are `unevaluated`. What is sure has its value: `$ssl_server_name` is the name of `-s`, or else the host of the URL when it is a name; `$ssl_client_verify` is `NONE`, and the other `$ssl_client_*` empty, when the server of the handshake has `ssl_verify_client` off; `$ssl_early_data` is empty without `ssl_early_data`; `$ssl_alpn_protocol` is known with `--http 2` and `--http 3`, and `$ssl_protocol` with `--http 3`. For an `http` URL without `-s` they are empty.

## Stream and mail connections

`twinx explain <config> stream|mail HOST:PORT [-s NAME] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]` says which server of the `stream` or `mail` block takes a TCP connection to `HOST:PORT`, with the code the engine's WASM `explain` uses. The address is chosen as for a request. `-s NAME`, for `stream` only, is the server name the client sends in its TLS ClientHello: it chooses the server on an address with `listen ... ssl`, or where the default server of the address has `ssl_preread on`. For this `stream.conf`:

```
events { }
stream {
    server {
        listen 9000;
        ssl_preread on;
        proxy_pass 127.0.0.1:9001;
    }
    server {
        listen 9000;
        server_name b.example;
        proxy_pass 127.0.0.1:9002;
    }
}
```

it prints:

```
$ twinx explain stream.conf stream 127.0.0.1:9000 -s b.example
server stream.conf:8 listen 0.0.0.0:9000 server_name b.example
listen stream.conf:9 9000
proxy_pass stream.conf:11 127.0.0.1:9002
```

- `server FILE:LINE listen ADDR[ default_server][ udp] ... server_name NAME ...`: the server. A mail server has no `server_name` here, as its address alone chooses it.
- `default_server FILE:LINE ADDR` or `default_server implicit ADDR (the first server there)`, for `stream` when no name chose the server; with `: no server_name matched "NAME"` when `-s` gives a name that could have chosen one.
- `access status=403`, in place of the lines below, when `allow` and `deny` of the stream server, its own or those of the `stream` level, refuse every client, or the one `--client` gives: nginx closes the connection without an answer. `access unevaluated` when the first rule names addresses and the client is not known; the lines below then hold if the client is let in. There is no line when they let it in. From nginx 1.25 the rules are those of the default server of the address, which nginx applies before it reads the name, so a refused connection has that server in `server`, whatever `-s` gives.
- `handshake unrecognized_name`, in place of the lines below, when the stream server has `ssl_reject_handshake on` and the address has `listen ... ssl`.
- `SETTING FILE:LINE[ unevaluated] VALUE`: each setting as written, but `return` with the text the client gets and `proxy_pass` with the values of its variables. In `stream`: `listen`, `ssl_preread`, `proxy_pass`, `pass` and `return`. In `mail`: `listen`, `protocol`, `starttls`, `ssl` and `auth_http`, with `protocol default NAME` for a protocol taken from the port of `listen`. `unevaluated` marks `pass`, a `return` or `proxy_pass` with a variable whose value is not known, and `ssl_preread` on an address with `listen ... ssl` where another server has a name. The variables known are `$server_addr` and `$server_port` (from the address connected to, or the one a `pass` names), `$protocol`, `$server_name` and `$nginx_version`, and a `map`, `geo` or `split_clients` of these; `$remote_addr` and a `geo` without a source variable are known with `--client`, unless a `set_real_ip_from` of the server holds the address.

## Exit status

The exit status is 0 when it says where the request goes, 1 when nginx would refuse the configuration, the file cannot be read, the URL is invalid, no server listens on its port or the request would be refused before a server takes it, and 2 when the arguments are wrong, an invalid `HOST:PORT` or an `--nginx` version out of range among them. With too few arguments it prints only its usage line and `run "twinx explain -h" for more`. The URL must be absolute, with the scheme and the host: given a path, it says `invalid URL "/api/users": give an absolute URL such as http://example.com/api/users`.

## A client address example

For an admin site open to one network, this `admin.conf`:

```
server {
    listen 80;
    server_name admin.example.com;
    location / {
        allow 192.0.2.0/24;
        deny all;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

lets in a client of that network and refuses another:

```
$ twinx explain admin.conf GET http://admin.example.com/ --client 192.0.2.7
server admin.conf:1 listen 0.0.0.0:80 server_name admin.example.com
location admin.conf:4 /
upstream admin.conf:7 http://127.0.0.1:8080
uri admin.conf:7 /
proxy_header default Host: 127.0.0.1:8080
proxy_header default *: the request's other headers but host, connection, content-length, transfer-encoding, keep-alive, te, expect, upgrade
$ twinx explain admin.conf GET http://admin.example.com/ --client 198.51.100.1
server admin.conf:1 listen 0.0.0.0:80 server_name admin.example.com
location admin.conf:4 /
access status=403
```

## A FastCGI example

For a PHP site, this `site.conf`:

```
server {
    listen 80;
    server_name example.com;
    root /var/www/html;
    location ~ \.php$ {
        fastcgi_pass 127.0.0.1:9000;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param QUERY_STRING $query_string;
        fastcgi_param REQUEST_METHOD $request_method;
        fastcgi_param HTTPS $https if_not_empty;
    }
}
```

prints:

```
$ twinx explain site.conf GET 'http://example.com/index.php?page=2'
server site.conf:1 listen 0.0.0.0:80 server_name example.com
location site.conf:5 ~ \.php$
fastcgi site.conf:6 127.0.0.1:9000
fastcgi_param site.conf:7 SCRIPT_FILENAME: /var/www/html/index.php
fastcgi_param site.conf:8 QUERY_STRING: page=2
fastcgi_param site.conf:9 REQUEST_METHOD: GET
```

`$https` is empty for an `http` URL, so `if_not_empty` leaves `HTTPS` out.

## How it is tested

`twinx explain` is held to nginx 1.30.6. `harness/nginx-tests/extra/twinx_explain.t`, generated by `scripts/twinx-explain-t.py`, gives each case a configuration and a request. It sends the request to nginx and reads off the answer which server and location took it, the `X-*` headers added, through a recording upstream the URI and the headers proxying sent, and through a FastCGI responder written in the test's Perl the parameters `fastcgi_pass` sent, but the `HTTP_*` ones, and from files the test writes under its directory, each holding its own path, the file nginx serves for a location's `root`, `alias` or `index`. It runs `twinx explain` on the same configuration and request, and compares both with what the case expects, item by item. It ends with one line per item, `server`, `location`, `headers`, `uri`, `proxy_headers`, `fastcgi`, `if`, `limit_except`, `rewrite` and `file`, each `N of N`; an `unevaluated` answer counts as a miss.

## What it does not do yet

- For `stream`, it takes no UDP connection and no unix socket, and does not follow `pass` to the server it names.
- It does not say what `error_page` and `autoindex` do.
