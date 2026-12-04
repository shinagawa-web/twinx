# quinn-proto, patched for twinx

Upstream: quinn-proto 0.11.19 from crates.io
(sha256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`).
Every file here but this one is the published crate, byte for byte, except the
change below. twinx uses it through `[patch.crates-io]` in the root `Cargo.toml`.

## The change

`src/connection/mod.rs`, `Connection::upgrade_crypto`: when the 1-RTT keys are
installed, `key_phase_size` is set to the keys' confidentiality limit minus
`KEY_UPDATE_MARGIN`, the value `update_keys` sets after every key update. The
change is marked with a comment naming #880.

## Why (#880)

Upstream sets `key_phase_size: rng.random_range(10..1000)` in `Connection::new`,
so a connection starts a key update on its own after 10 to 1000 1-RTT packets
(`PacketBuilder::new`: "routine key update due to phase exhaustion"). nginx
never does this, and the HTTP/3 client of nginx-tests (Test::Nginx::HTTP3)
cannot follow a key update started by the peer, so tests with long answers
failed at random. With the patch twinx updates its keys only near the AEAD
confidentiality limit, as RFC 9001 section 6.6 requires, and still answers key
updates started by the peer.

## Re-applying on an upgrade

1. Download the new version's `.crate` from
   `https://static.crates.io/crates/quinn-proto/quinn-proto-<version>.crate`,
   check its sha256 against the new `Cargo.lock` entry, and replace this
   directory with its contents unchanged (keep this file). Commit that alone.
2. Check that `key_phase_size` still starts random in `Connection::new`; if
   upstream gained a setting to turn off the early update, use it instead and
   remove this directory.
3. Re-apply the block in `upgrade_crypto` (`git show` the patch commit of #880)
   and commit it separately, then update this file's version and checksum.
