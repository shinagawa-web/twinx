# Performance measurements

`perf/` measures twinx releases and pull requests against nginx under the same load, to show the scenarios where twinx is behind nginx, in requests per second, latency, CPU or memory. Recorded only: it is not part of CI, the twinx loop does not act on it, and a human reads it and opens issues. It was a repository of its own, shinagawa-web/twinx-perf, until it moved here at its commit 2b16a57.

```
perf/run.sh v0.4.0              # measure a tag against nginx
perf/run.sh v0.4.0 --quick      # one short round, to try it out (not to record)
perf/run.sh v0.4.0 --group tls  # only one group of scenarios (not recorded)
perf/run.sh --pr 123 --scenario "static 4k" --scenario "TLS, full handshakes"
                                # only the scenarios of these exact names (not recorded)
perf/run.sh --pr 123            # measure the head of a twinx pull request against nginx (not recorded)
perf/run.sh --ref main          # a twinx commit or branch against nginx (not recorded)
perf/run.sh --ref main --base v0.15.0
                                # two versions of twinx, and nginx, in the same rounds (not recorded)
perf/run.sh --binary target/release/twinx "my build"  # a twinx already built against nginx (not recorded)
```

Every run measures nginx 1.30.6 beside twinx. With `--base`, a tag, a commit or a branch, it measures a second twinx, the base, too, on the same machine and in the same container; the base may be the same version, which shows how much two measurements of one binary differ. In the results it is `base` beside `nginx` and `twinx`.

`perf/run.sh` fetches a tag's binary for the machine's architecture from its release with `gh`, or, when the release has none, builds it from the tag's source in twinx's pinned Rust image; a pull request's head, or a commit, it builds the same way, but without LTO unless there is a base: what is compared with a base, and the base, are built with the release's settings. Release binaries are profile-guided since `packaging/pgo/build.sh` is part of the release; what `perf/run.sh` or a plain `cargo build --release` builds is not, so a tag's binary measured beside a commit's build differs by that too. On macOS all of it runs in the Lima VM named by `$VM` (default `twinx`), in the directory `$VM_DIR` of its home (default `perf-run`). The measuring image (`perf/lib/Dockerfile`) is pulled from `ghcr.io/shinagawa-web/twinx/perf`, to which `.github/workflows/perf-image.yml` pushes it from main, tagged by a digest of the Dockerfile and what it copies (`perf/lib/image-tag.sh`); when it cannot be pulled, it is built.

## Measurements

`perf/lib/bench.py` measures nginx, twinx and the base, if there is one, with the same configuration in one container (`perf/lib/Dockerfile`: the same nginx 1.30.6, with wrk, h2load and openssl) with no network but loopback, in 128 scenarios (`perf/lib/scenarios/`, a file for each group), each there for a feature of twinx, level with nginx or not: a scenario is there so that twinx being behind nginx in its feature shows. All of them are measured in the same run, so what they differ in does not come from the machine. The servers are pinned to the machine's first CPU and run one worker each; the load, the slow clients and the upstreams run on the others. Two scenarios of the `balancing` group (`workers` in the scenario) give the servers `worker_processes 2` and the first two CPUs, which leaves two of the runner's four for the load and the upstreams.

A third scenario of that group is the proxying one with one worker on one CPU, and with the load and the upstreams on the same two CPUs as there (`load_cpus`), so that the two differ in the servers' CPUs only and show what a second one gives. In the scenarios with more than one worker, each round also records the CPU seconds of each worker, without the master, the busiest first (`worker_cpu_seconds`), and the busiest one's share of them all (`busiest_worker_percent`; 50 is an even split for two). The summary has both in its section "Workers": requests per second on one CPU and on two, how many times as many that is, the CPU used of 200%, and the busiest worker's share. Where the load or the upstreams are the limit, a second CPU gives less than the server could; the CPU used shows that.

The servers are started for each scenario, with only the configuration it needs, so nothing carries over from another, and again for each round: started once, two processes of the same binary differed by up to 21% (gzip_static) though the rounds of each agreed. Before any load, each server's answer is checked, after a first request that fills the cache where a scenario is about what is in it (status, length of the body, the HTTP version, the headers the scenario is about): nginx's against what the scenario expects, twinx's and the base's against nginx's. A server that does not start with the configuration, as a tag that does not know a directive, or does not answer as it should is not measured: it shows "–", and the reason is listed. Each scenario is measured on every server in turn, five rounds of 3 seconds (nine where the noise was above 5%) in a different order each round, and the median is kept, except of errors (socket errors, and answers with a wrong status), which are added up over the rounds (`error_sums`), so that those of one round show.

What is recorded of each round, and its median: requests per second and MB/s; p50, p90, p99 and the longest latency; CPU time, in the kernel and outside it, and for each 1000 requests of a load; peak memory, its growth within the round, what it was before the load, and, in the scenarios of the `memory` group, what it was 2 seconds after the clients closed their connections; threads; the sockets' queues and TCP counters; and connections to the upstream for each request, where the scenario names one to ask. Not every load has all of them: `s_time`, of most of the TLS handshakes, gives no latency; h2load gives the longest only, but for HTTP/3; and the scenarios of first bytes, of slow clients and beside another load have no CPU time for each request.

The first byte is timed by curl from the start of its connection, 40 times a round, each a curl of its own. For a resumed session, each curl makes two connections: one with a full handshake, closed after its answer and not timed, for the session, and then the one that is timed. The server says in a header whether it resumed the session (`$ssl_session_reused`), and an answer on one that was not counts as an error and not in the times. This scenario does not show the wait of about 41 ms that wrk's first requests on resumed connections had on v0.15.0 (#2416): with curl, twinx's first byte came after 0.93 ms.

Memory after the clients is the resident memory of the server's processes 2 seconds after the clients' process has ended, which closes all its connections at once (`AFTER_CLIENTS` in `bench.py`, `after_rss_mb` in the results).

HTTP/3 is loaded by an h2load of its own, `h2load-h3`: nghttp2 1.69.0, built in `perf/lib/Dockerfile` with ngtcp2 and nghttp3, since Debian's h2load does not have it. It gives p50 and p99 too, which are not corrected. The scenarios of HTTP/2, HTTP/3 and gRPC take away nginx's limit of 1000 requests on a connection (`keepalive_requests`), since h2load does not connect again after the GOAWAY; one of HTTP/2 keeps the limit, with h2load run again and again.

The p99 of a load by wrk is recorded twice. wrk itself corrects its latencies for coordinated omission: for each answer slower than twice the mean interval between a connection's requests, it adds the requests the connection would have sent while it waited, so a few slow answers can move the p99 far. `p99_ms` is that corrected one, as in the results recorded before; `p99_uncorrected_ms` is of the requests as they were timed. `perf/lib/report.lua` gets it by taking what wrk added back out of its histogram, and records none if what is left is not the number of requests made. p50 and p90 are the corrected ones. The latencies of the WebSocket and UDP loads, of HTTP/3 and of the first bytes are never corrected, so their `p99_ms` is shown as uncorrected.

| Group | Scenarios | Feature | What they are |
|---|---|---|---|
| http | 8 | Connections | `return` with 64 connections, with 1000, with a new connection per request, beside 1000 slow clients |
|  |  | Finding the configuration | a regex location with rewrite and variables, 200 locations, 1000 server names |
|  |  | Logging | `access_log` on |
| config | 8 | Finding the configuration | 50 regex locations, 50 wildcard and 50 regex server names, `error_page` to an internal redirect |
|  |  | Headers, logging, files | 18 request headers and a 1 KB cookie, `access_log` to a path with a variable and with a `log_format` of 12 variables, index with alias, `if` and expires, a 1 MB file without sendfile |
| files | 8 | Static files | 1 MB, 4 KB, `try_files`, a range, 304 |
|  |  | Compression | gzip, gunzip, gzip_static |
| proxy | 14 | Proxying | 64 connections with the default pool and with `keepalive 64`, an upstream answering after 100 ms (`perf/lib/slow_upstream.py`), a 1 MB answer, a 64 KB POST, next_upstream, WebSocket (`perf/lib/websocket.py`), headers set and passed on, cookies, redirects and headers rewritten, errors answered by `error_page`, a 1 MB answer unbuffered, a name looked up (`perf/lib/dns.py`), not kept alive, a 64 KB POST with its body and headers not passed on |
| upstreams | 12 | Upstreams | a keepalive pool of 16 for 1000 connections, TLS kept alive with the default pool and with `keepalive 64`, not kept alive, and verified with a client certificate, HTTP/2, HTTP/2 over TLS, a 64 KB POST to HTTP/2, a chunked answer, the same with gzip, a 1 MB chunked POST, TLS before and plain HTTP behind |
| cache | 8 | Proxy cache | a HIT of 100 bytes and of 1 MB, a MISS stored under a key for each request, a 304 and a range from a HIT, a request past the cache, an answer kept stale while it is updated in the background (`proxy_cache_use_stale updating`), a new key each second behind `proxy_cache_lock` |
| tls | 8 | TLS | keep-alive, full handshakes (RSA, ECDSA, with a client certificate, its chain and a CRL of 10000, with a certificate named by a variable), resumed handshakes (tickets, and sessions with TLS 1.2), 1 MB |
| http2 | 7 | HTTP/2 | one stream a connection, 32 at once, the same with new connections after 1000 requests, 1 MB, a proxied 64 KB POST, proxied, 18 headers sent in full |
| latency | 11 | Operation | a reload every 0.7 s under load, and the same with 200 servers with certificates |
|  |  | Fairness | `return` beside gzip of 5 MB, and beside full handshakes |
|  |  | First byte | `return`, TLS, TLS with the session resumed, HTTP/2, proxied as it comes |
|  |  | Growth | 40 s of new connections, and of HTTP/2 |
| memory | 9 | Clients that read or send slowly | 50 reading 10 MB: static, proxied, TLS, HTTP/2; 50 uploading 10 MB, with `proxy_request_buffering` on and off |
|  |  | Idle connections | 1000: plain, TLS, HTTP/2 |
| access | 8 | Limits | `limit_req` and `limit_conn` below the limits, `limit_req` refusing most requests |
|  |  | Access | `auth_request` to a proxied check, `auth_basic`, 1000 `allow` and `deny` rules, `real_ip` from X-Forwarded-For |
|  |  | Variables | a `map` of 1000 keys, a `geo` of 1000 networks |
| backends | 5 | gRPC, FastCGI, uwsgi (`perf/lib/app_backends.py`) | `grpc_pass`, `fastcgi_pass` with 100 bytes and with 64 KB, a HIT of `fastcgi_cache`, `uwsgi_pass` |
| http3 | 4 | HTTP/3 | one stream a connection, 32 at once, 1 MB with `quic_gso`, the first byte |
| stream | 4 | TCP proxy | kept alive, a new connection per session, an upstream by `ssl_preread`, TLS before and plain TCP behind |
| balancing | 5 | Workers | proxying, and a new connection per request, with two workers on two CPUs; the same proxying with one worker on one CPU and the load on two |
|  |  | Load balancing (`perf/lib/peers.py`) | 8 servers, with `least_conn` and a zone, and with `hash consistent` |
| body | 4 | Bodies and files | `sub_filter` in 64 KB, `mirror` of a 64 KB POST, 1 MB from the cache in 4 slices, a 4 KB file with `open_file_cache` |
| site | 5 | A site as deployed (`perf/lib/site_app.py`) | HTTP/2 over TLS with a browser's headers, gzip and an access log: its page proxied, its stylesheet, an image of 200 KB |
|  |  | PROXY protocol, UDP (`perf/lib/udp.py`) | `listen proxy_protocol` with a new connection per request, a UDP datagram each way through `stream` |

Each group is measured in a job of its own in CI, on a runner of its own, so servers are only ever compared within one. `s_time` counts the connections that were not resumed when they were to be, or were when they were not, as errors; the proxying table shows how many connections to the upstreams a request took.

Not measured: OCSP, stapling, HTTP/2 connections during a reload (h2load does not connect again after the GOAWAY), and directives that only set a limit, a timeout, a path or a size, `proxy_limit_rate` among them (`limit_rate` too: twinx does not slow an answer it can send within a second, so it is not like for like with nginx), and revalidation (`proxy_cache_revalidate`): nginx keeps an answer for a second at least, so under load all but a few requests a second are the HITs measured already.

The summary (`perf/lib/compare.py`) treats every measure alike. It starts with the scenarios in which a server had errors, with how many. Then, for each of requests per second, p50, p99, CPU time per 1000 requests and peak memory, it has:

- in how many scenarios twinx is better, within 5% of nginx, or worse, and in how many there is no such figure;
- the scenarios furthest from nginx, up to five on the worse side and five on the better;
- after the tables of memory (slow clients and idle connections), of latency (beside another load, and first bytes) and of workers, a table a group with the five side by side for each scenario, each cell `nginx / twinx (twinx over nginx)`, or – where the scenario or the load generator gives none.

The p99 there is the uncorrected one where both servers have it; else it is the corrected one, marked †. ⚠ marks a scenario with errors, whose figures may not be of what it is there for. Where the load generator or an upstream is the limit, requests per second do not show a difference, and CPU time does.

Folded away is the rest: a table each for MB/s and the other latencies, CPU and memory, proxying, slow clients, and the sockets' queues (accept queue, Recv-Q, Send-Q, listen queue overflows, retransmissions), with both p99s wherever a table has the p99, but only the corrected one for proxying. The run's own summary has all of it. A comment on a pull request holds 65,536 characters, so `perf/lib/comment.sh` gives `compare.py` a `--limit`: whole tables are left out until it fits, the folded ones first, from the queues on, then those of the groups from the last, and the comment names them.

The servers get the same configuration, `worker_processes` and `worker_connections` included; nginx alone is given the temporary paths of FastCGI, uwsgi and SCGI, since it runs without root.

Measurements run in the `perf` workflow (`.github/workflows/perf.yml`; Actions, Run workflow, with a tag, a twinx pull request number or a commit or branch, a `base` if wanted, and the scenarios) on aarch64 runners: the questions do not depend on the architecture, and x86_64 runners change CPU model from run to run (for aarch64, see "One CPU model"). `scenarios` takes the names of scenarios as the summary and `perf/lib/scenarios/` have them, separated by commas, such as `static 4k, TLS, full handshakes` (a name has commas of its own, so the list is read as the longest names it starts with); a name that is not a scenario stops the run before anything is measured. The scenarios named are measured in one job, whatever their groups. A pull request or a commit has to name its scenarios, or, with a `base`, `all`; `all`, the default for a tag, measures every scenario, a job for each of the 17 groups, side by side when there are runners for all of them. A tag's results of all the scenarios, when there is no base, are committed to `perf/results/aarch64/<tag>.json` on the branch the run is started on, which cannot be main (main takes changes only through pull requests), and, when the branch has an open pull request, put in one comment there (`perf/lib/comment.sh`) that each later run replaces. A pull request that changes `perf/`, `perf.yml`, `perf-group.yml`, `perf-try.yml` or `perf-image.yml` runs the workflow too, on one scenario (`return, 64 connections`) of twinx's latest release in one short round (`--quick`), to check in a few minutes that measuring still works, and gets the results in one comment that each later push replaces; nothing is committed. Other pull requests do not run it. For a twinx pull request, `perf/run.sh` builds its head, and it is measured against nginx; the results are shown in the run's summary, put in one comment on the pull request that each later run replaces, and kept as an artifact; nothing is committed.

With `profile` checked, which is taken only with scenarios named, each of them is run once more after its rounds, on twinx alone, under `perf record` (Debian's `linux-perf` in the measuring image), and nothing of that round goes into the measurements. `perf report --stdio --no-children --sort sym` of it, the symbols that took 1% of the samples or more, the most first, is kept in `aarch64/profile/<scenario>.txt` of the artifact, and the first 10 lines of each are in the run's summary. For it, and only then, the container gets `CAP_PERFMON` and the runner's `kernel.perf_event_paranoid` is set to -1 and `kernel.kptr_restrict` to 0. `perf/run.sh --profile` does the same, given those two settings on the machine.

## Other servers

`perf/run.sh <tag> --other haproxy` measures a server of `perf/others/` in the same rounds as nginx and twinx, with the same CPUs, workers and load, and only the scenarios it has a configuration for. `.github/workflows/perf-compare.yml` does so for all of them when they change on the branch `compare-servers`, with the latest twinx release and twinx main. A job of that run builds main once with `packaging/pgo/build.sh`, as `release.yml` builds a release, and every group measures that binary through `perf/run.sh --binary <file> <label>`.

- A server is a directory of `perf/others/`. Its `server.json` has its name, its command and the command that prints its version; its `Dockerfile` adds its program, pinned by digest, to the measuring image, given as the argument `PERF`.
- A scenario is a directory in it, named as the scenario with everything but letters and digits made a hyphen: `return-64-connections`. Its files are put in `@prefix@/conf`. In them, `@prefix@` is the server's directory, `@port@` its port and `@workers@` the number of workers or threads it gets.
- Its answer must have nginx's status, HTTP version and body, and the headers that the scenario expects, but for `Connection`. The other headers that differ are recorded as `headers_not_as_nginx`.
- `differs.json` in a scenario's directory names the fields of its answer that cannot be nginx's though the server does the work, each with the reason: `{"length": "libslz compresses less than zlib"}`. It can name `length` and the headers that the scenario expects. Exactly these fields may then differ. A named field that is the same as nginx's is an error, and the server is not measured in that round. With `length`, the body must be gzipped and hold the same as nginx's once unpacked. The results have `differs` with what nginx and the server answered and the reason, and the table of `perf-compare.yml` marks the row and lists the reasons under it.
- CPU time, memory and threads are summed over all processes below the one started.
- `reload` in `server.json` says how the server reloads, for the two scenarios that do so: `signal`, sent to the process started, and `done`, a text the server writes to stderr when the reload is done. Without `done`, a reload counts as done when there is a process that was not there before, as for nginx and twinx, whose master reads the configuration before it starts new workers. HAProxy's new worker is there before it has read the configuration, so its entry has `done`. A server without `reload` is not measured in them, and the results say so. In each, the processes from before the first reload must be gone 1 s after the load, so a server that reloads within one process, as Caddy does, cannot be measured this way.

## One CPU model

GitHub's aarch64 runners have one of two CPU models, by chance, and results from one do not compare with those from the other: twinx had 0.68 and 0.69 of nginx's requests per second in `return` on CPU part 0xd84, and 0.52 on 0xd49 (#2421). So the `perf` workflow measures on 0xd84 only, the faster one, which 7 of 20 runners had. The wanted part is written in one place, the output `cpu` of the job `what` in `perf.yml`.

Each group is tried by itself, in the same run (`.github/workflows/perf-group.yml`): a try (`perf-try.yml`) reads the part from `/proc/cpuinfo` before anything else, and on another CPU it ends at once, without an error, and the next try takes another runner. A measurement that fails is not tried again. After 20 tries without the wanted CPU the group fails, and so does the run, with nothing merged or recorded: with 7 of 20 runners right, that happens to about 1 full run of 17 groups in 300; with 12 tries it would be 1 in 11. Before merging, the workflow checks that every group is there and was measured on that part (`machine.cpu` in the results).

The check on a pull request that changes `perf/` or its workflows takes any CPU, with a single try, since it only shows that measuring works. `perf/run.sh` on a machine of your own does not look at the CPU either.

## Noise

Two measurements of the same binary differ, by an amount that depends on the scenario and the measure. To tell a change of twinx from that, a version is measured against itself: runs in which the base and twinx are the same version, all on one CPU model. `perf/lib/noise.py` takes their results and writes `perf/results/<arch>/noise.json`:

```
python3 perf/lib/noise.py perf/results/aarch64/noise.json run1.json run2.json run3.json
```

For each scenario it has the scenario's `definition` and, for each of requests per second, p50, p99, CPU time per 1000 requests and peak memory, the difference of twinx from the base in each run, in percent, and the largest of them without its sign; and for all of them the version, the CPU model and the number of runs. The p99 is chosen as in the summary, and `p99_corrected` says which one it is. Results of different versions, of different CPU models or with different definitions of a scenario are refused.

The summary of a run with a base starts its comparison with "Change from the base": for each of the five measures, in how many scenarios twinx is better, has no change, is worse, or is not known, and then a table a group with the five side by side, each cell `base → twinx (difference) ± noise`. A difference is a change, in bold, only when it is larger than the largest one in `noise.json` for that scenario and measure, both to 0.1%. It is not known, and never called a change, when `noise.json` has no such entry, has it for another `definition` of the scenario or another CPU model, or when either version has no figure. `compare.py` reads `noise.json` from `perf/results/<arch>/`, or the file given with `--noise`. When a comment has a limit, these tables are the last to be left out.

The noise has to be taken again when the scenarios or the CPU model change; a scenario whose definition changed is not known until then.
