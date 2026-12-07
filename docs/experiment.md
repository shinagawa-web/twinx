# The experiment

A reverse proxy that behaves like nginx, built by an agent loop and judged by nginx's own tests. The aim now is to get it used, starting with a tool that checks and explains nginx configurations beside the nginx people already run (#520).

## Approach

twinx is judged by nginx's own test suite, nginx-tests (https://github.com/nginx/nginx-tests), pinned to one commit. nginx-tests starts the server under test from the binary it is given, writes each test's configuration, sends requests and checks the answers.

nginx 1.30.6, pinned by its Docker image digest, is the reference: it passes every nginx-tests file at that commit. A subtest is expected of twinx only when it passes on nginx in the same environment, and a file passes when twinx passes every subtest of it that nginx passes.

## Stages

Each stage is a list of nginx-tests files (`harness/stages.toml`). A stage is done when every file in it passes on main, or when the human cuts it; either way main is tagged and released, and the files that do not pass yet move to the next stage. The files of earlier stages keep running in later stages.

| Stage | Scope | Files |
|---|---|---|
| 1 | Static file serving and reverse proxying over HTTP/1.1 | cut at v0.1.0 (2026-11-20): the 12 files that passed then |
| 2 | What stage 1 left, and gzip | done at v0.2.0 (2026-11-22): the stage 1 files that did not pass at v0.1.0, those that also need the gzip, gunzip or gzip_static modules, and twinx's own tests |
| 3 | TLS | done at v0.3.0 (2026-11-23): those that also need only http_ssl and the test client's TLS features (40; HTTP/2, HTTP/3, stream and mail wait); ssl_sigalg.t added after stage 9 (#1018) |
| 4 | HTTP/2 | done at v0.4.0 (2026-11-24): those that also need only http_v2 (33; grpc, HTTP/3, caching and other modules wait) |
| 5 | Caching (proxy_cache), and kept connections to servers | done at v0.5.0 (2026-11-25): those that also need only cache and upstream_keepalive (30; fastcgi, grpc, HTTP/3 and other modules wait), and twinx's own tests of behaviour nginx-tests does not check (29) |
| 6 | What the files of stage 5 leave unchecked | twinx's own tests of behaviour nginx-tests does not check |
| 7 | Configurations people write | done at v0.7.0 (2026-12-03): those that also need only map, geo, split_clients, charset, auth_basic, autoindex, limit_req, limit_conn, realip and auth_request (44; fastcgi, uwsgi, scgi, memcached, grpc, HTTP/3 and other modules wait), and one of twinx's own tests; all 43 files that count pass; config_dump.t added after stage 9 (#1018) |
| 8 | Access, fastcgi and stub_status | cut at v0.8.0 (2026-12-04): the 130 files that passed then, of those that also need only access, fastcgi and stub_status (20), the HTTP files that use directives twinx did not accept yet (#724), the scgi, memcached, uwsgi, grpc and mp4 files, stream and mail; the HTTP/3 files and proxy_h2_keepalive.t moved to stage 9; three unix-socket files added after stage 9 (#1018) |
| 9 | What stage 8 had not passed at v0.8.0, and HTTP/3 | done at v0.9.0 (2026-12-07): the stage 8 files that did not pass at v0.8.0 (38 HTTP, the 33 group B extra tests of #736, 48 stream), all 24 HTTP/3 files (QUIC key update, #880) and group B extra tests written since (2); 145 files, all those that count pass (#1006); proxy_h2_keepalive.t moved to stage 10; 16 files twinx passed added after (3 http upstream, 2 that need http_v3, 11 extra tests; #1018) |
| 10 | proxy_h2_keepalive.t, and files nginx passes that twinx does not yet | proxy_h2_keepalive.t, held out of the completed stages (#983): it misses rarely, in a window nginx has too (#865); access.t, geo_unix.t and twinx_directives.t (#1018); recorded, not judged |

## The automated loop

The work queue is the set of nginx-tests files in the current stages that fail on main.

The Fixer, a scheduled Claude Code session, picks one failing file, changes the Rust code until it passes, and opens a pull request from `claude/fix-<stage>-<file>` with auto-merge on. It does not decide whether its change is good; the judge does. main's ruleset (`main requires judge`) accepts a merge only through a pull request whose `judge` check passed, with no exceptions, the owner included. It does not ask for a branch that is up to date with main: the judge tries the pull request merged into main as main is when the judge starts, and a branch is updated only when it conflicts with main. So two pull requests that pass apart can still break main together.

The judge is a GitHub Actions workflow (`.github/workflows/judge.yml`, `harness/judge.sh`, `harness/judge.py`). It runs on `pull_request_target`, so the workflow and the harness always come from main, never from the pull request. The one exception is the pull request's own `harness/nginx-tests/extra/*.t`: those it adds or changes, as merged into main, are laid over main's published test images in a thin layer of their own (a file it deletes keeps main's copy), so new cases run on nginx and on twinx, in the same containers, before they merge, and the comment names them. The job that runs the pull request's code can only read the repository, and it runs that code (cargo build with its build scripts, cargo test, twinx) only in containers: the build sees a copy of the merged tree, and twinx runs inside the nginx-tests container, from which the reference nginx is removed, with no network but loopback. For every pull request it merges the pull request into main without committing, builds twinx with Cargo.toml's `fast` profile (release without LTO), runs `cargo test`, runs nginx-tests against the merged tree, and comments the verdict on the pull request. It does not measure main. nginx 1.30.6's results (the reference) are kept in the Actions cache under the tag of the image the tests run in, the files that run and `harness/run_tests.py`; main's compiled dependencies are cached the same way. A run on `pull_request_target` may only read the cache, so `.github/workflows/judge-caches.yml` measures nginx and builds main's dependencies on every push to main and saves both under the keys the judge restores (`harness/judge-keys.sh`). Where a key finds nothing, the judge runs nginx-tests against nginx beside the build, or builds the dependencies with the pull request, and saves nothing. A pull request that changes only paths that nothing the judge builds, runs or reads comes from (documents and the like, as `harness/same_as_main.py` lists them) is neither built nor measured: it passes as docs only, once it merges cleanly and its role may touch those paths. A pull request fails when a subtest that nginx passes fails in a file of the completed stages: the stages of `harness/stages.toml` below the current one in main's `status/stage.txt`. Files of the open stage may fail; they are the Fixer's work queue. Its comment gives, per stage and in total, the files and subtests compared and how many twinx passes, and beside them what is not compared: subtests nginx skips, files nginx skips whole, subtests nginx fails (not ok, TODO included), and of those the ones twinx skips.

```
pull request into main
  ├─ it touched only what its role may touch?
  │     Fixer: src/, tests/, benches/, Cargo.toml, Cargo.lock
  │     anything not under claude/: a human, no limit
  ├─ build and cargo test pass?
  ├─ every subtest nginx passes in the files of the completed stages passes?
  ├─ (Fixer) the file it names now passes?
  │
  ├─ yes → judge passes, auto-merge merges it
  └─ no  → judge fails with the reasons in a comment; the pull request stays open
```

`python3 harness/test_judge.py` tests these rules on hand-written results.

Files that fail on main are allowed: they are the Fixer's work queue. A green `judge` on main means main did not get worse, not that every file passes.

A pull request the judge fails stays open, and the Fixer pushes fixes to it.

When the Fixer judges that it cannot fix something within its role, it is blocked. It opens an issue labelled `blocked` saying what it was working on, why it cannot go on and what a human has to decide, links the issue from its pull request, leaves the pull request open and sends a push notification. A file with an open `blocked` issue is not picked again. A human decides how to fix it, fixes it and closes the issue. The next Fixer run first takes up the pull requests whose `blocked` issue was closed, updating them with main so the judge runs again.

`scripts/run.sh` is the one way to run a command: in place on Linux, inside the Lima VM on macOS. To run several worktrees at once in the same VM, give each its own `VM_DIR` (a directory name in the VM's home, default `twinx`), so none empties another's copy. `cargo build --profile fast` (at `target/fast/twinx`) is the quick build for tests, the one the judge uses; `--release` with its LTO is for shipped binaries and performance numbers.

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
