# quinn-proto, patched for twinx

Upstream: quinn-proto 0.11.19 from crates.io
(sha256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`).
Every file here but this one is the published crate, byte for byte, except the
two changes below. twinx uses it through `[patch.crates-io]` in the root `Cargo.toml`.

## Change 1: no early key update (#880)

`src/connection/mod.rs`, `Connection::upgrade_crypto`: when the 1-RTT keys are
installed, `key_phase_size` is set to the keys' confidentiality limit minus
`KEY_UPDATE_MARGIN`, the value `update_keys` sets after every key update. The
change is marked with a comment naming #880.

### Why

Upstream sets `key_phase_size: rng.random_range(10..1000)` in `Connection::new`,
so a connection starts a key update on its own after 10 to 1000 1-RTT packets
(`PacketBuilder::new`: "routine key update due to phase exhaustion"). nginx
never does this, and the HTTP/3 client of nginx-tests (Test::Nginx::HTTP3)
cannot follow a key update started by the peer, so tests with long answers
failed at random. With the patch twinx updates its keys only near the AEAD
confidentiality limit, as RFC 9001 section 6.6 requires, and still answers key
updates started by the peer.

## Change 2: PTO probes in the Data space are PINGs (#890)

`src/connection/spaces.rs`, `PacketSpace::maybe_queue_probe`, gains a
`retransmit_in_flight` argument; when it is false the loop that moves the
oldest in-flight packet's frames back to `pending` is skipped, so the probe
falls through to the existing PING. `src/connection/mod.rs`,
`Connection::poll_transmit`, passes `space != SpaceId::Data`. Both places carry
a comment naming #890. A probe still carries new data when there is some, and
data declared lost is still queued again by loss detection as before; only the
probe no longer copies in-flight data. The Initial and Handshake spaces keep
upstream's behaviour: before the handshake completes, a probe that resends the
CRYPTO data is what lets the handshake progress when that data was lost (RFC
9002 section 6.2.4), and a PING there would only buy an ACK.

### Why

nginx-tests' HTTP/3 client (`Test::Nginx::HTTP3`) trims a session ticket from
its CRYPTO buffer once it has parsed it, and dies with `bad inner` when the
same CRYPTO range arrives again. Tests that wait before reading (for example
`h3_proxy.t`, `h3_headers.t`) do not acknowledge the packet carrying the
NewSessionTicket in time, so the upstream probe sent that ticket again. nginx
probes with a PING (`ngx_quic_ping_peer`) and resends data only once it is
declared lost. RFC 9002 section 6.2.4 allows this: a probe must be
ack-eliciting, and a PING is enough when the sender has nothing new to send.
With the patch twinx sends TLS 1.3 session tickets over QUIC always, as nginx
does.

## Re-applying on an upgrade

1. Download the new version's `.crate` from
   `https://static.crates.io/crates/quinn-proto/quinn-proto-<version>.crate`,
   check its sha256 against the new `Cargo.lock` entry, and replace this
   directory with its contents unchanged (keep this file). Commit that alone.
2. Check that `key_phase_size` still starts random in `Connection::new`; if
   upstream gained a setting to turn off the early update, use it instead and
   remove this directory.
3. Check that `maybe_queue_probe` still resends in-flight data in the Data
   space; if upstream gained a setting for PING-only probes, use it instead.
4. Re-apply the block in `upgrade_crypto` (`git show` the patch commit of #880)
   and the probe change (`git show` the patch commit of #890), each in its own
   commit, then update this file's version and checksum. `diff -r` against the
   unpacked crate must show only these two changes and this file.
