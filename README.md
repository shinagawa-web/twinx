# twinx

If you run nginx, twinx gives you two commands for your configuration. `twinx check` reads it the way nginx 1.30.6 does and lists what nginx would refuse and what twinx would leave out. `twinx explain` says where a request would go: which server and location take it, and what is sent upstream. Neither creates anything: `twinx check` loads the certificates and keys that nginx loads at start and resolves the host names it resolves there, and `twinx check --offline` and `twinx explain` do not.

## What twinx is

twinx is a reverse proxy written in Rust that reads nginx configuration. Its configuration is written as nginx's is, and it does what nginx does as a reverse proxy, without the rest of nginx ([docs/proxy.md](docs/proxy.md)). `check` and `explain` work beside the nginx you already run: you do not have to serve with twinx to use them. `twinx --help` lists both commands and the nginx-compatible options.

## Installing

`twinx check` and `twinx explain` are in every release since v0.7.0. There are three ways to get twinx.

**The binary.** The [v0.13.0 release](https://github.com/shinagawa-web/twinx/releases/tag/v0.13.0) has `twinx-v0.13.0-x86_64-linux-gnu` and `twinx-v0.13.0-aarch64-linux-gnu`, and `SHA256SUMS` to check them with. They run on Linux with glibc 2.36 or newer, as they are built in the `rust:1.100-slim-bookworm` image (Debian 12). On x86_64:

```
curl -LO https://github.com/shinagawa-web/twinx/releases/download/v0.13.0/twinx-v0.13.0-x86_64-linux-gnu
curl -LO https://github.com/shinagawa-web/twinx/releases/download/v0.13.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod +x twinx-v0.13.0-x86_64-linux-gnu
./twinx-v0.13.0-x86_64-linux-gnu check site.conf
```

**The container image.** `ghcr.io/shinagawa-web/twinx:v0.13.0` is built for amd64 and arm64, and runs anywhere Docker does:

```
docker run --rm --entrypoint twinx -v "$PWD/site.conf:/site.conf:ro" ghcr.io/shinagawa-web/twinx:v0.13.0 check /site.conf
docker run --rm --entrypoint twinx -v "$PWD/site.conf:/site.conf:ro" ghcr.io/shinagawa-web/twinx:v0.13.0 explain /site.conf GET http://example.com/
```

`--entrypoint twinx` skips the image's `/docker-entrypoint.sh`, which would otherwise print its setup lines and edit `default.conf` before running the command. File names in the output are those inside the container, such as `/site.conf:9`; to have them read `site.conf:9`, mount the directory and set the working directory with `-w`, as in [docs/container.md](docs/container.md#checking-and-explaining-a-configuration).

**In place of nginx in docker-compose.** The image has its files where the official `nginx` image has them, so a compose file for `nginx:1.30.6` runs twinx when its `image:` line names `ghcr.io/shinagawa-web/twinx:<tag>` instead, with the same volumes. [docs/compose.md](docs/compose.md) has three such files, a static site, a proxy to an app and PHP-FPM, and how to run `twinx explain` in the running container. `<tag>` is the next release; until then the page shows how to build the image from main.

**From source**, on Linux: `cargo build --release --locked` in a clone of this repository builds `target/release/twinx`; the binaries of the releases after v0.15.0 are also profile-guided (`packaging/pgo`), which that build is not. `rust-toolchain.toml` pins Rust 1.100.0, which rustup installs on the first build.

## Checking a configuration

`twinx check <file>` stops where nginx would refuse the configuration, with nginx's own message, also when a certificate or key it names cannot be loaded, and otherwise lists, one line each with the file and line, what twinx leaves out. For this `site.conf`:

```
server {
    listen 80;
    server_name example.com;
    location / {
        add_header X-Cache-ETag $upstream_cache_etag;
        proxy_pass http://127.0.0.1:8080;
    }
    location /lua {
        content_by_lua_block { ngx.say("hi") }
    }
}
server {
    listen 80;
    server_name example.com;
}
```

it prints:

```
$ twinx check site.conf
read site.conf and 0 included files
read as the inside of "http": the file has no http, events, stream or mail block
site.conf:9: "content_by_lua_block" is Lua (lua-nginx-module), which twinx does not run
site.conf:5: the value of $upstream_cache_etag is not known: twinx does not provide it
warning: conflicting server name "example.com" on 0.0.0.0:80, ignored in site.conf:12
$ echo $?
1
```

The exit status is 0 when it reads to the end with no unknown directive and no Lua, 1 when the configuration has an unknown directive (a misspelled one comes with `did you mean "proxy_pass"?`) or a Lua directive, as `nginx -t` refuses both, when nginx would refuse it in another way, or when the file cannot be read, and 2 when it is not given one file. `twinx check --offline <file>` loads no certificate, key or other TLS file and resolves no host name of `listen`, http `upstream` servers, the http `*_pass` directives, mail `auth_http` or syslog servers; in http it lists the files, and the names of `listen`, `upstream` servers and `proxy_pass`, as not loaded or not resolved. Names of stream upstreams, stream `proxy_pass` and `pass`, and `set_real_ip_from` are still resolved. It is meant for a configuration checked away from the server it is for. `twinx check --nginx VERSION <file>` answers for another nginx version, from 1.18 to 1.31, such as `1.24`; `twinx explain` takes the same option. `twinx check -p PREFIX <file>` names the prefix a relative `root`, `alias`, `load_module`, `*_cache_path`, `*_temp_path` and, from nginx 1.31, `working_directory` are resolved against, by default `/etc/nginx`, the one of nginx.org's packages and the official nginx image; `twinx explain` takes the same option. More in [docs/check.md](docs/check.md).

## Explaining a request

`twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...] [-s NAME] [--http VERSION] [--unix PATH] [--client ADDRESS] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]` says which server and location take a request, where `proxy_pass` sends it, with which URI and request headers, and which response headers `add_header` adds. For this `site.conf`:

```
server {
    listen 80;
    server_name example.com;
    add_header X-Frame-Options DENY;
    location /api/ {
        proxy_pass http://127.0.0.1:8080/v1/;
        proxy_set_header X-Forwarded-Host $host;
        add_header X-Upstream $upstream_status always;
    }
}
```

it prints:

```
$ twinx explain site.conf GET 'http://example.com/api/users?id=7'
server site.conf:1 listen 0.0.0.0:80 server_name example.com
location site.conf:5 /api/
upstream site.conf:6 http://127.0.0.1:8080
uri site.conf:6 /v1/users?id=7
proxy_header site.conf:7 X-Forwarded-Host: example.com
proxy_header default Host: 127.0.0.1:8080
proxy_header default *: the request's other headers but host, connection, content-length, transfer-encoding, keep-alive, te, expect, upgrade
header site.conf:8 always unevaluated X-Upstream: $upstream_status
```

The location has an `add_header` of its own, so it does not inherit the server's `X-Frame-Options`, as in nginx. The options, the output format, FastCGI and what it does not do yet are in [docs/explain.md](docs/explain.md).

`twinx explain <config> stream|mail HOST:PORT [-s NAME] [-g DIRECTIVES] [--nginx VERSION] [-p PREFIX]` says which server of the `stream` or `mail` block takes a connection, and its settings; NAME is the server name the client sends over TLS ([more](docs/explain.md#stream-and-mail-connections)).

## How it is built

twinx is built by a loop: Claude Code sessions change the code, and CI compares twinx with nginx 1.30.6 through nginx's own tests, nginx-tests, before anything merges. [docs/testing.md](docs/testing.md) describes which files are judged, what CI checks and what a human decides.

## More

- [docs/check.md](docs/check.md): what `twinx check` reports, its exit status, and how it is held to nginx's `-t`
- [docs/explain.md](docs/explain.md): the output of `twinx explain`, line by line, and how it is tested
- [docs/container.md](docs/container.md): the container image, and running `check` and `explain` in it
- [docs/compose.md](docs/compose.md): docker-compose files for nginx 1.30.6 that run twinx with one line changed
- [docs/directives.md](docs/directives.md): the directives twinx accepts when serving, per nginx module
- [docs/proxy.md](docs/proxy.md): what twinx has as a reverse proxy, what it does not have yet, and what is out of scope
- [docs/testing.md](docs/testing.md): how twinx is tested against nginx, what CI checks, and where twinx may differ
- [docs/loop.md](docs/loop.md): how one change reaches main
- [docs/performance.md](docs/performance.md): twinx measured against nginx under the same load, by hand and outside CI (`perf/`)
- [SECURITY.md](SECURITY.md): how to report a vulnerability in private, and which release gets the fix
