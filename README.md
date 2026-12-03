# twinx

If you run nginx, twinx gives you two commands for your configuration. `twinx check` reads it the way nginx 1.30.6 does and lists what nginx would refuse and what twinx would leave out. `twinx explain` says where a request would go: which server and location take it, and what is sent upstream. Neither has side effects.

## What twinx is

twinx is a reverse proxy written in Rust that reads nginx configuration. Its configuration is written as nginx's is, and it does what nginx does as a reverse proxy, without the rest of nginx ([docs/proxy.md](docs/proxy.md)). `check` and `explain` work beside the nginx you already run: you do not have to serve with twinx to use them.

## Installing

`twinx check` and `twinx explain` are on main and not yet in a release: v0.6.0 does not have them. Build twinx from main, on Linux:

```
git clone https://github.com/shinagawa-web/twinx.git
cd twinx
cargo build --release --locked
```

`rust-toolchain.toml` pins Rust 1.100.0, which rustup installs on the first build; releases are built the same way in the `rust:1.100-slim-bookworm` image. The binary is `target/release/twinx`.

Each release publishes a container image used as the official `nginx` image is ([docs/container.md](docs/container.md)); v0.6.0's image does not have `check` or `explain`.

## Checking a configuration

`twinx check <file>` stops where nginx would refuse the configuration, with nginx's own message, and otherwise lists, one line each with the file and line, what twinx leaves out. For this `site.conf`:

```
server {
    listen 80;
    server_name example.com;
    location / {
        add_header X-Date $date_gmt;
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
read as what an http block holds: it has no http or events block
site.conf:9: "content_by_lua_block" is Lua (lua-nginx-module), which twinx does not run
site.conf:5: the value of $date_gmt is not known: twinx does not provide it
warning: conflicting server name "example.com" on 0.0.0.0:80, ignored in site.conf:12
$ echo $?
0
```

The exit status is 0 when it reads to the end, 1 when nginx would refuse the configuration or the file cannot be read, and 2 when it is not given one file. More in [docs/check.md](docs/check.md).

## Explaining a request

`twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]` says which server and location take a request, where `proxy_pass` sends it, with which URI and request headers, and which response headers `add_header` adds. For this `site.conf`:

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

The location has an `add_header` of its own, so it does not inherit the server's `X-Frame-Options`, as in nginx. The output format, FastCGI and what it does not do yet are in [docs/explain.md](docs/explain.md).

## How it is built

twinx is built by an automated loop: a scheduled Claude Code session changes the code, and a judge compares twinx with nginx 1.30.6 through nginx's own tests, nginx-tests, before anything merges. [docs/experiment.md](docs/experiment.md) describes the stages, the loop and where a human steps in.

## More

- [docs/check.md](docs/check.md): what `twinx check` reports, its exit status, and how it is held to nginx's `-t`
- [docs/explain.md](docs/explain.md): the output of `twinx explain`, line by line, and how it is tested
- [docs/container.md](docs/container.md): the container image
- [docs/directives.md](docs/directives.md): the directives twinx accepts when serving, per nginx module
- [docs/proxy.md](docs/proxy.md): what twinx has as a reverse proxy, what it does not have yet, and what is out of scope
- [docs/experiment.md](docs/experiment.md): the approach, the stages and the automated loop
- [docs/loop.md](docs/loop.md): one run of the loop
- [docs/performance.md](docs/performance.md): twinx measured against nginx under the same load, by hand and outside the judge (`perf/`)
