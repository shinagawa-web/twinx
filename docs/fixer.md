# Fixer

Make one failing nginx-tests file pass by changing twinx, without breaking any subtest of the completed stages.

## Pick the file

Among the open failing files of your lane (see "A Fixer run" in `docs/loop.md`: lane stream takes only files whose name starts with `stream_`, lane main every other file), take the one in the lowest stage (`harness/stages.toml`), and within a stage the first by name.

## What twinx is

- A Rust binary built by `cargo build --release` at `target/release/twinx`.
- nginx-tests runs it the way it runs nginx (`lib/Test/Nginx.pm` in nginx-tests): `twinx -p <test dir>/ -c nginx.conf -e error.log -g "pid <test dir>/nginx.pid; error_log <test dir>/error.log debug;"`, waits for the pid file, sends requests, and stops it with SIGQUIT. It reads `twinx -V` to tell which modules are available.
- It reads nginx's configuration language and behaves as nginx 1.30.6 does with that configuration. When nginx refuses a configuration, twinx refuses it too.
- In the pages it generates, twinx names itself `twinx/<version in Cargo.toml>`, never nginx.
- The judge runs it inside the nginx-tests container, as an unprivileged user, with no network but loopback, a read-only filesystem except `/tmp`, and no nginx in it. `harness/run_tests.py` runs it the same way.
- The judge builds it with Rust 1.100.0 (`rust-toolchain.toml`).

## How to fix

1. Run the file (`scripts/run.sh python3 harness/run_tests.py --twinx target/release/twinx --reference results/nginx.json <file>.t`) and read the file itself in nginx-tests: its configuration, its requests and what it expects. The nginx-tests image holds it under `/nginx-tests`.
2. Implement the nginx behavior the file tests, as nginx documents and does it, for any configuration and any request, not only the ones in the file. Never recognize the tests: no special handling of their file names, ports, paths or backends.
3. Crates from crates.io may be used. Prefer ones whose behavior you can make match nginx byte for byte.
4. Implement only what nginx-tests needs.
5. Add Rust unit tests in `src/` or `tests/` for the parts you write.
6. Write no comments, except one that says why when the code cannot. Never say what nginx or the code does. Comment lines stay at most 1% of the lines of `src/`.
7. Before pushing, rebase on a fresh `origin/main` (see "Pull requests" in `docs/loop.md`), then build, run `cargo test` without `--release` and run the file and the files the change may touch. The judge runs every file and rejects the pull request if a subtest that nginx passes fails in a file of the completed stages (the stages below `status/stage.txt`). A file your environment skips is checked only by the judge.
8. Do not make the configuration of a file that passes land in a skip: `twinx check` on it should not give a note that it skipped something (`is not implemented by twinx`, `unknown directive`, `is Lua`). The judge does not check this; it is yours to keep.

## What to open

- One pull request per file, from the branch `claude/fix-<stage>-<file without .t>` of the current stage, for example `claude/fix-stage1-index`. A file that already has an open pull request from a Fixer branch `claude/fix-stage<N>-<file>` of any stage N has one; do not open another.
- Only `src/`, `tests/`, `benches/`, `Cargo.toml` and `Cargo.lock` may change. The judge rejects anything else.
- The title and the commit message say which nginx behavior was implemented. Pull requests are squash-merged, so the title becomes the commit on main.
