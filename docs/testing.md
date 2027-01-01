# How twinx is tested

twinx is judged by nginx's own test suite, nginx-tests (https://github.com/nginx/nginx-tests), pinned to one commit. nginx-tests starts the server under test from the binary it is given, writes each test's configuration, sends requests and checks the answers.

nginx 1.30.6, pinned by its Docker image digest, is the reference: it passes every nginx-tests file at that commit. What nginx does not pass is recorded once per judged file in `harness/nginx-not-passing/<file>.t.json` (the subtests it fails or skips, or that it skips the file whole, and under `why` the reason for a subtest where it is known, which a rebuild keeps), rebuilt only when nginx or nginx-tests is upgraded. A file nginx 1.30.6 cannot run at all is out in `harness/tests.toml` with its reason. A file passes when twinx passes every subtest of it except the recorded ones; a file nginx skips whole is not required to run on twinx.

## Which files are judged

Every nginx-tests file at the pinned commit has one state in `harness/tests.toml`: judged, pending or out. twinx's own tests sit in `harness/nginx-tests/extra/`, and their directory is their state: `extra/` is judged, `extra/pending/` is pending, `extra/out/` is out, with a `.reason` file beside each. Judged files must pass. Pending files run and are recorded, not judged. Out files do not run, each with its reason. Tests run as uid 65534 with no capabilities; the files listed under `root` (quic_bpf's, which load BPF programs, and proxy_bind transparent's) run as root with only the capabilities nginx needs for them (BPF, PERFMON and NET_ADMIN to load the program and maps; NET_RAW, which a worker keeps for IP_TRANSPARENT; CHOWN, SETUID, SETGID and KILL for a master run as root and its workers), on nginx and twinx alike. A file changes state by a pull request that passes the judge.

## Where twinx may differ from nginx

What a configuration means (which server and location a request gets, what a level inherits, what a variable holds) is the same as in nginx, for each nginx version twinx knows. What twinx does at run time (signals, processes, error paths) may differ only where twinx is safer or where it is a detail of the implementation, and a normal request gets the same answer. Everything else matches nginx.

The BPF program of `quic_bpf` (`src/bpf.rs`) is not 1.30.6's. It is the one in `src/event/quic/ngx_event_quic_bpf_code.c` of nginx commit 63af971a1ec5, first released in 1.31.7; its C source is `src/event/quic/bpf/ngx_quic_reuseport_helper.c`. That commit reworked how packets reach the workers, for reload and binary upgrade. One result differs from 1.30.6: a packet too short to hold the connection ID the program reads is dropped, where 1.30.6 passes it to a worker.

With `slice` and `sub_filter` in one location, twinx runs one filter over the whole body, where nginx starts a new one for each slice. So `sub_filter_once on`, the default, replaces the first match of the body in twinx and the first match of each slice in nginx, and a match that lies over the edge of two slices is replaced in twinx and not in nginx. twinx's answer does not depend on the size of the slices (`harness/nginx-tests/extra/twinx_slice_sub_filter_once.t`).

## Other nginx versions

nginx-tests judges the twinx server against nginx 1.30.6 only. `.github/workflows/nginx-minors.yml` (`harness/nginx-minors/run.py`) runs the configurations in `harness/nginx-minors/cases/` on one nginx release of each minor from 1.18 to 1.31, once a day and before a release. It compares two things with nginx:

- `twinx check`: whether the configuration is accepted, with which errors and warnings, and the warnings and errors nginx logs when it starts.
- `twinx explain`: the status, redirect or text nginx answers the requests and connections of a case with. Other response headers are not compared.

The same workflow compares the answers of the wasm32 build of the engine with those of the native one on these cases (`harness/nginx-minors/wasm.py`).

twinx's side is the code behind these two commands. The twinx server is never started, so a green run says nothing about what it does with a request: a fault there needs a test in `harness/nginx-tests/extra/`.

## What CI checks

How a change reaches main is in [loop.md](loop.md). Whoever makes a change does not decide whether it is good; CI does. main's ruleset (`main requires ci`) accepts a merge only through a pull request whose `ci` check passed, with no exceptions, the owner included. It does not ask for a branch that is up to date with main: CI tests the pull request's head commit, and a branch is updated only when it conflicts with main. So two pull requests that pass apart can still break main together.

The judge is a GitHub Actions workflow (`.github/workflows/ci.yml`, `harness/ci.sh`, `harness/ci.py`). It runs on `pull_request` and checks out the pull request's head commit, so the workflow and the harness are the pull request's own: a change to CI is tested by its own pull request. What the pull request changes is taken against its merge-base with main, not the current main, so a broken or newer main does not change the verdict. This trusts the branch's author: pull requests come only from the maintainer and their agents on branches of this repository. A pull request from a fork fails, and on `pull_request` a fork would get no secrets and no token that can write. The pull request's `harness/nginx-tests/extra/*.t` that it adds or changes are laid over main's published test images in a thin layer of their own (a file it deletes keeps main's copy), so new cases run on twinx before they merge, and the verdict names them. The job that runs the pull request's code can only read the repository, and it runs that code (cargo build with its build scripts, cargo test, twinx) only in containers: the build sees a copy of the pull request's tree, and twinx runs inside the nginx-tests container, from which the reference nginx is removed, with no network but loopback. For every pull request it builds twinx with Cargo.toml's `ci` profile (release without LTO, in 256 incremental codegen units, twinx and twinx-engine at opt-level 0), runs `cargo test`, runs nginx-tests against the pull request's tree, and writes the verdict to the run's job summary and its `ci-<pr>-<attempt>` artifact; it does not comment on the pull request. Four jobs share the nginx-tests files and two share the unit tests, so that a run ends within two minutes when runners are free; each file and each test runs in exactly one of them. It does not measure main. It does not run nginx: it reads the pull request's `harness/nginx-not-passing/` instead. Main's compiled dependencies are kept in the Actions cache. A run on a pull request may only read main's cache, so `.github/workflows/ci-caches.yml` builds main's dependencies on every push to main and saves them under the keys the judge restores (`harness/ci-keys.sh`). Where a key finds nothing, the judge builds the dependencies with the pull request and saves nothing. A pull request that changes only paths that nothing the judge builds, runs or reads comes from (documents and the like, as `harness/same_as_main.py` lists them) is neither built nor measured: it passes as docs only. A pull request fails when a subtest of a judged file (as the pull request's `harness/tests.toml` and `harness/nginx-tests/extra/` place it) fails, is skipped or does not run on twinx and is not recorded as not passing on nginx; a new extra file has no record, so every subtest of it must pass. Extra files are run on nginx by hand (`.github/workflows/nginx-extra.yml`, which also runs the judged or pending files given in its `files` input; the run ends red and its summary names the files when one fails on nginx, and skips, TODO subtests and what `harness/nginx-not-passing/` records are not failures). Pending files may fail. Its verdict gives how many judged files pass, the pending files and the failing ones.

```
pull request into main
  ├─ build and cargo test pass?
  ├─ every subtest nginx passes in the judged files passes?
  │
  ├─ yes → ci passes, auto-merge merges it
  └─ no  → ci fails with the reasons in the job summary; the pull request stays open
```

`python3 harness/test_ci.py` tests these rules on hand-written results.

A green `ci` on main means main did not get worse, not that every file passes.

A pull request CI fails stays open, and fixes are pushed to it.

## What a human decides

The harness, the judging rules, the placement of files in `harness/tests.toml` and these documents change like the code: by pull requests that pass the same `ci` check. Beyond the code, a human decides:

- Which files are judged, pending or out (`harness/tests.toml`)
- Changes to the judging rules, such as adding a header that is excluded from comparison
