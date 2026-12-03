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
| 7 | Configurations people write | those that also need only map, geo, split_clients, charset, auth_basic, autoindex, limit_req, limit_conn, realip and auth_request (44; fastcgi, uwsgi, scgi, memcached, grpc, HTTP/3 and other modules wait) |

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

## Performance

`perf/` measures twinx against nginx under the same load, by hand and outside the judge (`docs/performance.md`).

## Out of scope

- nginx's C modules and Lua (lua-nginx-module)
