# quinn, patched for twinx

Upstream: quinn 0.11.12 from crates.io
(sha256 `4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11`).
Every file here but this one is the published crate, byte for byte, except the
change below. twinx uses it through `[patch.crates-io]` in the root `Cargo.toml`,
with the patched quinn-proto in `vendor/quinn-proto`.
When a published advisory is fixed in this copy, its GHSA id is written in this
file, because `harness/vendored_advisories.py` stops a release on any other one.

## Change 1: a stream read to its end leaves the waiting readers (#3557)

`src/recv_stream.rs`, `RecvStream::poll_read_generic`, at
`ReadStatus::Finished`: the stream's entry in `blocked_readers` is removed when
`all_data_read` is set. The line carries no comment.

### Why

A request whose field section waits for QPACK inserts polls
`RecvStream::received_reset()` (`Session::grown` in `src/h3.rs`), which puts the
stream in `blocked_readers`. When the FIN came before that, no later frame of
the stream takes the entry out. Upstream's read of the end leaves it there too,
so it stayed until the connection ended, about 0.3 kB for each such request, and
a debug build panicked in `RecvStream`'s `Drop`.

A reset needs no such line: its `Readable` event takes the entry out.

## Tests in ci

ci runs `cargo test` for twinx only, not the tests in this directory, and builds
without debug assertions. `h3_headers.t` on a debug build shows the panic when
the change is missing.

## Re-applying on an upgrade

1. Download the new version's `.crate` from
   `https://static.crates.io/crates/quinn/quinn-<version>.crate`, check its
   sha256 against the `checksum` crates.io gives for it, and replace this
   directory with its contents unchanged (keep this file). Commit that alone.
2. Check whether `poll_read_generic` still leaves the entry at
   `ReadStatus::Finished`; if not, remove this directory and its line in the
   root `Cargo.toml`.
3. Re-apply the change in its own commit, then update this file's version and
   checksum. `diff -r` against the unpacked crate must show only this change and
   this file.
