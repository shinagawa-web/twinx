# twinx check

`twinx check <file>` reads an nginx configuration the way nginx 1.30.6 does, and says what twinx would leave out of it. Like `nginx -t`, it loads the certificates, keys and other TLS files that nginx loads at start, in http, stream and mail: the server's certificates and keys with their password files, trusted and client CAs, CRLs, `ssl_dhparam`, `ssl_session_ticket_key`, `ssl_stapling_file` and the files `ssl_conf_command` names, and the client certificates of `proxy_ssl_*`, `grpc_ssl_*` and `uwsgi_ssl_*`. It also resolves the host names that nginx resolves at start: those of http and stream `listen`, of http `upstream` servers without `resolve`, and of `proxy_pass`, `fastcgi_pass`, `scgi_pass`, `uwsgi_pass`, `grpc_pass` and `memcached_pass` to a host that is not an `upstream`. When a name is not found it stops with nginx's message and line (`host not found in upstream "backend.example" in /etc/nginx/nginx.conf:12`). Like nginx, it looks the names up one at a time with the system's resolver and waits for each, so a configuration with many names that the resolver is slow to answer takes as long as nginx -t would. It creates nothing: no log files, temporary directories or shared memory. It also refuses a stream `proxy_pass` to a host and port whose name is not found (`host not found in upstream "backend.example"`). With and without `--offline`, it resolves the names of stream `upstream` servers, stream `proxy_pass` and `pass`, and `set_real_ip_from`; with `--offline`, a stream `proxy_pass` name that is not found is listed instead of refused. Not resolved yet (#1823): mail `listen`, mail `auth_http`, syslog servers, `ssl_stapling_responder` and `debug_connection`; `resolver` names are listed as not resolved.

`twinx check --offline <file>` loads none of these TLS files and resolves none of the names of `listen`, http `upstream` servers and the `*_pass` directives above, for a configuration checked away from the server it is for. In http each file is listed as not loaded (`ssl_certificate "/etc/ssl/site.crt" not loaded`) and the names of `listen`, `upstream` servers and `proxy_pass` as not resolved; the names of the other `*_pass` directives, and the files and names in stream and mail, are not listed yet. `twinx explain` reads a configuration as `--offline` does. The [WebAssembly package](../crates/engine-wasm/README.md) does not load them either, as a browser cannot read the files. A file with no `http`, `events`, `stream` or `mail` block, such as a site file of `conf.d`, is read as what an `http` block holds, or as what a `server` block holds if it has only locations and other directives of a server. `twinx check` is in twinx since v0.7.0; the [README](../README.md#installing) says how to install it.

## What it reports

It stops where nginx would refuse the configuration, with nginx's own message on standard error, such as `twinx: "proxy_pass" directive is not allowed here in site.conf:3`, or, for a key it cannot read, `twinx: cannot load certificate key "/etc/ssl/site.key": BIO_new_file() failed (SSL: error:8000000D:system library::Permission denied:calling fopen(/etc/ssl/site.key, r) error:10080002:BIO routines::system lib)`, which has no line, as nginx gives none. Otherwise it reads to the end and lists, one line each with the file and line, what twinx leaves out and the directives nginx does not know:

- directives nginx has that twinx does not implement (`"image_filter" directive is not supported by twinx: it needs libgd`)
- Lua (`"content_by_lua_block" is Lua (lua-nginx-module), which twinx does not run`), which makes the exit status 1, as `nginx -t` refuses it
- directives nginx does not have, which make the exit status 1, as `nginx -t` refuses them: a close match to a directive nginx has is suggested (`unknown directive "proxy_pas"; did you mean "proxy_pass"?`), a directive removed from nginx is named as such (`unknown directive "ssl"; it was removed in nginx 1.25.1, "listen ... ssl" replaces it`), and any other is taken to be from a third-party module (`unknown directive "geoip2", perhaps from a third-party module`)
- variables whose value is not known (`the value of $upstream_cache_etag is not known: twinx does not provide it`)
- TLS files of http it did not load, with `--offline` (`ssl_certificate "/etc/ssl/site.crt" not loaded`), and host names it did not resolve

Some things can be missing only because they stand in a file that was not read. In a main file they are refused as nginx refuses them:

- a `listen ... ssl` or `starttls` with no `ssl_certificate`, and an `ssl_certificate` with no `ssl_certificate_key` (in mail only where TLS is on)
- an `access_log` with an unknown log format, or with one that a `log_format` defines only after it, as nginx looks the format up where it reads the `access_log`
- an `upstream` with no servers, in http and in stream
- a `proxy_cache`, `fastcgi_cache`, `scgi_cache` or `uwsgi_cache` with a zone that no cache path declares
- in stream, a `proxy_pass` to a name with no port that is not an `upstream`

They are only listed, and do not change the exit status, when the file was read as the inside of `http` or `server`, or when an `include` in a block that could hold what is missing was not read. A missing certificate in http or stream is also only listed when a server listens on a host name and the default server depends on its address, or when its address also has a `quic` listen (in stream, a `udp` one) and a server on that address has a certificate or `ssl_reject_handshake`.

It also prints nginx's warnings, such as a server name that two servers have on the same address.

## Exit status

The exit status is 0 when it reads to the end with no unknown directive and no Lua, other notes and warnings or not, 1 when the configuration has an unknown directive or a Lua directive, when nginx would refuse the configuration in another way, or when the file cannot be read, and 2 when it is not given one file (after `--offline`, if given), after its usage line and `run "twinx check -h" for more` on standard error. `twinx check -h` (or `--help`) prints its usage and exits 0.

## How it is tested

`twinx check` is held to nginx's `-t`. `harness/nginx-tests/extra/twinx_directives.t` gives each directive nginx has in a context it is allowed in and in one it is not, and with too few and too many arguments, and expects `twinx check` to accept or refuse each as `-t` does, with nginx's message. `twinx_variable_names.t` expects a reference to each variable nginx has not to stop the reading. Both are generated from tables of nginx 1.30.6 (`scripts/twinx-directives-t.py`, `scripts/twinx-variables-t.py`) and run in CI with the other nginx-tests files. CI also runs `twinx check` on every configuration the nginx-tests files start the server with (see [The automated loop](experiment.md#the-automated-loop)).
