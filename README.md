# twinx

A reverse proxy that behaves like nginx, built by an agent loop and judged by nginx's own tests. The aim now is to get it used, starting with a tool that checks and explains nginx configurations beside the nginx people already run (#520).

## What twinx is

twinx is a reverse proxy written in Rust. Its configuration is written as nginx's is, and it does what nginx does as a reverse proxy, without the rest of nginx. What it does is what the nginx-tests files of stages 1 to 5 check.

It has:

- Proxying to HTTP/1.1 and HTTP/2 servers, over TLS too, and WebSocket upgrades
- Load balancing by round robin, ip_hash or least_conn, with weights, max_fails and backup servers; kept connections to servers; retries on the next server
- TLS termination: SNI, client certificates, OCSP stapling, session reuse
- HTTP/2 with clients
- proxy_cache
- gzip
- Static files

Of a reverse proxy, it does not have yet:

- The other load-balancing methods (hash, random, sticky), and zone in upstream blocks
- limit_req and limit_conn
- realip and proxy_protocol
- auth_request
- map, geo and split_clients
- grpc_pass
- Proxying to servers over protocols other than HTTP: fastcgi, uwsgi, scgi and memcached. FastCGI comes first, for checking and explaining configurations (#520)
- HTTP/3

It does not have what is not a reverse proxy: mail, stream (TCP and UDP), SSI, WebDAV.

A configuration with a directive twinx does not know does not start: twinx stops with "unknown directive". `docs/directives.md` lists, per nginx module, the directives twinx accepts when serving and those it does not.

## Approach

twinx is judged by nginx's own test suite, nginx-tests (https://github.com/nginx/nginx-tests), pinned to one commit. nginx-tests starts the server under test from the binary it is given, writes each test's configuration, sends requests and checks the answers.

nginx 1.30.6, pinned by its Docker image digest, is the reference: it passes every nginx-tests file at that commit. A subtest is expected of twinx only when it passes on nginx in the same environment, and a file passes when twinx passes every subtest of it that nginx passes.

## Stages

Each stage is a list of nginx-tests files (`harness/stages.toml`). A stage is done when every file in it passes on main, or when the human cuts it; either way main is tagged and released, and the files that do not pass yet move to the next stage. The files of earlier stages keep running in later stages.

| Stage | Scope | Files |
|---|---|---|
| 1 | Static file serving and reverse proxying over HTTP/1.1 | cut at v0.1.0 (2026-11-20): the 12 files that passed then |
| 2 | What stage 1 left, and gzip | done at v0.2.0 (2026-11-22): the stage 1 files that did not pass at v0.1.0, those that also need the gzip, gunzip or gzip_static modules, and twinx's own tests |
| 3 | TLS | done at v0.3.0 (2026-11-23): those that also need only http_ssl and the test client's TLS features (40; HTTP/2, HTTP/3, stream and mail wait) |
| 4 | HTTP/2 | done at v0.4.0 (2026-11-24): those that also need only http_v2 (33; grpc, HTTP/3, caching and other modules wait) |
| 5 | Caching (proxy_cache), and kept connections to servers | done at v0.5.0 (2026-11-25): those that also need only cache and upstream_keepalive (30; fastcgi, grpc, HTTP/3 and other modules wait), and twinx's own tests of behaviour nginx-tests does not check (29) |
| 6 | What the files of stage 5 leave unchecked | twinx's own tests of behaviour nginx-tests does not check |
| 7 | Configurations people write | done at v0.7.0 (2026-12-03): those that also need only map, geo, split_clients, charset, auth_basic, autoindex, limit_req, limit_conn, realip and auth_request (44; fastcgi, uwsgi, scgi, memcached, grpc, HTTP/3 and other modules wait), and one of twinx's own tests; all 43 files that count pass |

## The automated loop

The work queue is the set of nginx-tests files in the current stages that fail on main.

The Fixer, a scheduled Claude Code session, picks one failing file, changes the Rust code until it passes, and opens a pull request from `claude/fix-<stage>-<file>` with auto-merge on. It does not decide whether its change is good; the judge does. main's ruleset (`main requires judge`) accepts a merge only through a pull request whose `judge` check passed, with no exceptions, the owner included. It does not ask for a branch that is up to date with main: the judge tries the pull request merged into main as main is when the judge starts, and a branch is updated only when it conflicts with main. So two pull requests that pass apart can still break main together.

The judge is a GitHub Actions workflow (`.github/workflows/judge.yml`, `harness/judge.sh`, `harness/judge.py`). It runs on `pull_request_target`, so the workflow and the harness always come from main, never from the pull request. The job that runs the pull request's code can only read the repository, and it runs that code (cargo build with its build scripts, cargo test, twinx) only in containers: the build sees a copy of the merged tree, and twinx runs inside the nginx-tests container, from which the reference nginx is removed, with no network but loopback. For every pull request it takes the results of nginx-tests against nginx and against main as it is (`.github/workflows/baseline.yml` measures them when main changes; where they are missing, the judge does), merges the pull request into main without committing, builds twinx with coverage instrumentation, runs `cargo test`, runs nginx-tests again, and comments the verdict on the pull request.

```
pull request into main
  ├─ it touched only what its role may touch?
  │     Fixer: src/, tests/, benches/, Cargo.toml, Cargo.lock
  │     anything not under claude/: a human, no limit
  ├─ build and cargo test pass?
  ├─ every subtest that passes on main still passes?
  ├─ on files that pass, twinx check gives no skip note or refusal main's does not?
  ├─ (Fixer) the file it names now passes?
  ├─ (Fixer) nginx-tests run at least 99% of the lines it adds?
  │
  ├─ yes → judge passes, auto-merge merges it
  └─ no  → judge fails with the reasons in a comment; the pull request stays open
```

While nginx-tests run, the judge also runs `twinx check` on every configuration a file starts the server with (`harness/check-configs.sh`). On the files that pass on main and with the pull request, it fails the pull request when the check gives a note that it skipped something (`is not implemented by twinx`, `unknown directive`, `is Lua`) or a non-zero exit that main's check of the same file did not give: twinx would run such a configuration while dropping part of it, or `twinx check` would refuse a configuration that works (#572). Starts are matched by order and notes by text without line numbers. Findings main's check also has, such as the `unknown directive` of configurations written that way on purpose, are listed as recorded, not judged. Where main's results were measured before they recorded the checks, nothing is judged and the findings are only listed. `python3 harness/test_judge.py` tests these rules on hand-written results.

Files that fail on main are allowed: they are the Fixer's work queue. A green `judge` on main means main did not get worse, not that every file passes.

A pull request the judge fails stays open, and the Fixer pushes fixes to it.

When the Fixer judges that it cannot fix something within its role, it is blocked. It opens an issue labelled `blocked` saying what it was working on, why it cannot go on and what a human has to decide, links the issue from its pull request, leaves the pull request open and sends a push notification. A file with an open `blocked` issue is not picked again. A human decides how to fix it, fixes it and closes the issue. The next Fixer run first takes up the pull requests whose `blocked` issue was closed, updating them with main so the judge runs again.

`scripts/run.sh` is the one way to run a command: in place on Linux, inside the Lima VM on macOS. To run several worktrees at once in the same VM, give each its own `VM_DIR` (a directory name in the VM's home, default `twinx`), so none empties another's copy.

## Where a human steps in

Only through what the judge enforces: the harness, the judging rules, the stage lists and these documents, changed by pull requests that pass the same `judge` check.

- Blocked issues: deciding how to fix what the loop could not, and fixing it
- Stalled pull requests: files the Fixer could not make pass within a run (label `stalled`)
- Whether to move on to the next stage (`status/stage.txt`)
- Changes to the judging rules, such as adding a header that is excluded from comparison

## Issues

| Kind | Opened by | Closed by |
|---|---|---|
| Plan (label `plan`): what the human follows, such as finishing a stage | the human | the human |
| Harness work: a change to the harness, the judging rules, the stage lists or the documents | the human | the pull request that makes the change, when it merges |
| Blocked (label `blocked`): something the loop cannot fix within its role | the Fixer | the human, after fixing it |

The human includes the Claude Code session the human instructs; the loop is the scheduled Fixer.

## Installing

Each release publishes a container image used as the official `nginx` image is (`docs/container.md`).

## Checking a configuration

`twinx check <file>` reads an nginx configuration the way nginx 1.30.6 does, and says what twinx would leave out of it. It has no side effects: it creates, resolves and loads nothing the configuration names, such as log files, temporary directories, host names or certificates. A file with no `http` or `events` block, such as a site file of `conf.d`, is read as what an `http` block holds. `twinx check` is on main and not yet in a release: v0.6.0 does not have it. Built from main (on Linux), it is `target/release/twinx check <file>`.

It stops only where nginx would refuse the configuration, with nginx's own message on standard error, such as `twinx: "proxy_pass" directive is not allowed here in site.conf:3`. Otherwise it reads to the end and lists, one line each with the file and line, what twinx leaves out:

- directives nginx has that twinx does not implement (`"ssi" is not implemented by twinx`)
- Lua (`"content_by_lua_block" is Lua (lua-nginx-module), which twinx does not run`)
- directives nginx does not have, such as those of third-party modules (`unknown directive "geoip2", perhaps from a third-party module`)
- variables whose value is not known (`the value of $date_gmt is not known: twinx does not provide it`)
- files it did not load (`ssl_certificate "/etc/ssl/site.crt" not loaded`) and host names it did not resolve

It also prints nginx's warnings, such as a server name that two servers have on the same address.

The exit status is 0 when it reads to the end, notes and warnings or not, 1 when nginx would refuse the configuration or the file cannot be read, and 2 when it is not given one file.

For this `site.conf`:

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

`twinx check` is held to nginx's `-t`. `harness/nginx-tests/extra/twinx_directives.t` gives each directive nginx has in a context it is allowed in and in one it is not, and with too few and too many arguments, and expects `twinx check` to accept or refuse each as `-t` does, with nginx's message. `twinx_variable_names.t` expects a reference to each variable nginx has not to stop the reading. Both are generated from tables of nginx 1.30.6 (`scripts/twinx-directives-t.py`, `scripts/twinx-variables-t.py`) and run in the judge with the other nginx-tests files. The judge also runs `twinx check` on every configuration the nginx-tests files start the server with (see "The automated loop").

## Explaining a request

`twinx explain <config> <METHOD> <URL> [-H 'Name: value' ...]` says where a request would go: which server and location take it, where `proxy_pass` sends it, with which URI and request headers, and which response headers `add_header` adds. It reads the configuration the way `twinx check` does, with no side effects, and picks the server and location with the same code twinx serves with, so it gives no second answer of its own. Like `twinx check`, it is on main and not yet in a release; built from main (on Linux), it is `target/release/twinx explain ...`, and `twinx explain -h` prints the formats below.

The server is chosen by the port of `<URL>` and by its host, or by a `Host` header given with `-H`. The address is the host of `<URL>` when it is an IP address a server listens on, else the wildcard address on that port, else the first address on that port.

It prints one line for each of these, in this order, with `FILE:LINE` the directive the line comes from:

- `server FILE:LINE listen ADDR[ default_server] ... server_name NAME ...`: the server, each address it listens on (with `default_server` where it is the default server) and each of its names (`""` is the empty name).
- `location FILE:LINE MATCH`: the location, with its arguments as written, such as `= /a`, `^~ /b/`, `~* \.php$` or `/c/`; `location none` when no location takes the request.
- `upstream FILE:LINE URL`, when the location has `proxy_pass`: the scheme and host it sends the request to, with the name of an `upstream` block or the address as written, or as its variables give them. When the URL is invalid, the line says `status=500` and why.
- `uri FILE:LINE URI`: the path and query string of the request line sent upstream, as serving sends them: the URI as received when `proxy_pass` has no URI part, else its URI part in place of the part the location matched.
- `proxy_header FILE:LINE[ unevaluated] NAME: VALUE`: the request headers sent upstream, in order. One for each `proxy_set_header` of the location, or the ones it inherits when it has none; an empty VALUE means the header is not sent, nor the request's own of that name. Then, unless `proxy_set_header` sets `Host`, `proxy_header default Host: ` and the value of `$proxy_host`. Then, when `proxy_pass_request_headers` is on, `proxy_header default *:` and the request's headers that are not passed on. `Content-Length`, `Transfer-Encoding` and the conditions of cache revalidation, which depend on the body and the cache, are not said.
- `fastcgi FILE:LINE ADDRESS`, when the location has `fastcgi_pass`: the `fastcgi_pass` directive and its address as written. twinx does not speak FastCGI; explain says what nginx sends.
- `fastcgi_param FILE:LINE[ unevaluated] NAME: VALUE`: one for each `fastcgi_param` of the location, or the ones it inherits when it has none, those of included files such as `fastcgi.conf` too. `$document_root` is the root or the alias; `$fastcgi_script_name` and `$fastcgi_path_info` come from the URI as `fastcgi_split_path_info` splits it, with `fastcgi_index` added to a script name that ends in `/`; `$request_method`, `$query_string`, `$args`, `$uri`, `$document_uri`, `$request_uri`, `$host`, `$content_type`, `$content_length` and `$server_*` are the request's. A value that uses another variable is `unevaluated`. A parameter with `if_not_empty` whose value is empty is not sent and has no line. The request's headers, which nginx also sends as `HTTP_*` parameters, are not said.
- `header FILE:LINE WHEN[ unevaluated] NAME: VALUE`: one for each response header `add_header` adds, those of the location, or of the server when no location takes the request, as `add_header` and `add_header_inherit` give them, in the order they are added. WHEN is `always` for `add_header ... always`, else `status=200,201,204,206,301,302,303,304,307,308`: the header is added only when the response has one of these statuses, which explain does not know. A header with an empty value is not added.

A value is the one for this request. `unevaluated` marks one explain cannot know: a variable known only once the response is made, such as `$status`, `$upstream_*` or `$sent_http_*`, or one that `set`, `rewrite` or other request processing gives. Such a line gives the value as written instead. When `proxy_pass` itself uses such a variable, the `upstream` line says `unevaluated` with the URL as written, and so does the `uri` line; when `rewrite`, `set` or `try_files` would run before proxying, the URI is `unevaluated`.

The exit status is 0 when it says where the request goes, 1 when nginx would refuse the configuration, the file cannot be read, the URL is invalid, no server listens on its port or the request would be refused before a server takes it, and 2 when the arguments are wrong.

For this `site.conf`:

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

The location has an `add_header` of its own, so it does not inherit the server's `X-Frame-Options`, as in nginx.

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
fastcgi_param site.conf:10 unevaluated HTTPS: $https
```

`$https` is not one explain evaluates, so the last line gives it as written.

`twinx explain` is held to nginx 1.30.6. `harness/nginx-tests/extra/twinx_explain.t`, generated by `scripts/twinx-explain-t.py`, gives each case a configuration and a request. It sends the request to nginx and reads off the answer which server and location took it, the `X-*` headers added, through a recording upstream the URI and the headers proxying sent, and through a FastCGI responder written in the test's Perl the parameters `fastcgi_pass` sent, but the `HTTP_*` ones. It runs `twinx explain` on the same configuration and request, and compares both with what the case expects, item by item. It ends with one line per item, `server`, `location`, `headers`, `uri`, `proxy_headers` and `fastcgi`, each `N of N`; an `unevaluated` answer counts as a miss.

What it does not do yet:

- It does not show the `if` and `limit_except` levels, nor the headers `add_header` adds inside them.
- It does not run `set` or `rewrite`: values that depend on them are `unevaluated`, and so is the URI when they would run.

## Performance

`perf/` measures twinx against nginx under the same load, by hand and outside the judge (`docs/performance.md`).

## Out of scope

- nginx's C modules and Lua (lua-nginx-module)
