# quinn-proto, patched for twinx

Upstream: quinn-proto 0.11.19 from crates.io
(sha256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`).
Every file here but this one and `twinx.patch` is the published crate, byte for byte, except the
changes below. twinx uses it through `[patch.crates-io]` in the root `Cargo.toml`.
When a published advisory is fixed in this copy, its RUSTSEC, GHSA or CVE id is
written in this file, because `harness/vendored_advisories.py` stops a release on any other one.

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

## Change 3: the address of an unvalidated migration is not reported (#906)

`src/connection/mod.rs`, `Connection::remote_address`: while the current path
is not validated and a previous path is kept (`prev_path`), the previous
path's remote address is returned. Sending is unchanged: `poll_transmit` uses
`self.path.remote` directly. The test `path_changes_unblock_oversized_datagrams`
in `src/tests/mod.rs`, which reads the address right after an unvalidated
migration, now expects the old address. Both places carry a comment naming
#906.

### Why

nginx handles a packet's frames first, a new stream copying the connection's
address, and moves to the new address only after them, so a request carried by
the packet that moves the client sees the old address, and a request after the
new path is validated sees the new one (`quic_migration.t`). quinn also
migrates after the frames, but wakes `accept_bi()` only after the whole
datagram is handled, when upstream `remote_address()` already returns the new
address, and no public API gives the path's validation state, so twinx could
not tell the two cases apart. With the patch twinx reads `remote_address()`
for each accepted stream: a stream opened by the migrating packet finds the
new path unvalidated and gets the old address.

`Connection::migrate` also records the address before the move and the counts
of bidirectional streams the peer had opened and the application had accepted
(`StreamsState::remote_counts`, new). `remote_address()` returns that address
while the stream accepted last was opened before the move and accepted after
it, whether or not the new path is validated yet. Without it the answer
depended on whether the client's PATH_RESPONSE was handled before twinx read
the address, and `quic_migration.t` subtest 3 failed at random (#1329). The
test `stream_opened_by_migrating_packet_keeps_old_address` in
`src/tests/mod.rs` covers it.

## Change 4: an undecryptable token is refused (#906)

`src/token.rs`, `IncomingToken::from_header`: a token in an Initial packet that
cannot be decrypted with the server's token key yields `InvalidRetryTokenError`
instead of being treated as no token, so `Endpoint::handle_first_packet` closes
with INVALID_TOKEN before any connection exists. The test `undecryptable_token`
in `src/tests/token.rs` covers it. Both places carry a comment naming #906.

### Why

nginx (`ngx_quic_validate_token` returning NGX_ABORT, "cannot decrypt token")
answers such a token with an early CONNECTION_CLOSE INVALID_TOKEN, whether it
came from a Retry or from NEW_TOKEN; `quic_retry.t` ("retry token decrypt
error") expects that. Upstream follows the SHOULD of RFC 9000 section 8.1.3 and
proceeds as if there were no token. As in nginx without `quic_host_key`, a
token issued before a restart (twinx makes a new token key per start) or by
another server is refused, and the client has to connect again without it. A
token that decrypts but is expired, from another address or reused keeps
upstream's handling.

## Change 5: the server keeps the client's first connection ID (#1413)

`src/connection/mod.rs`, `Connection::process_payload`, the
`Frame::NewConnectionId` arm: the block that made a server still on the
client's first connection ID switch to the new one at once (upstream's comment
"switch immediately to enable clientside stateless resets") is removed. A
connection ID retired by `retire_prior_to` still makes the server move on, and
a migration still takes a new connection ID for the new path. The test
`server_keeps_initial_remote_cid` in `src/tests/mod.rs` covers it. Neither place
carries a comment.

### Why

nginx (`ngx_quic_handle_new_connection_id_frame`) stores the client's new
connection IDs and keeps sending with the one in use until it is retired or the
client moves to a new path. Test::Nginx::HTTP3 reads a short-header packet's
destination connection ID with the length of its own first connection ID, so
after the client sent NEW_CONNECTION_ID with a 15-byte ID, upstream answered
with that ID, the client read the packet number two bytes too far and died with
`sizeof(iv) should be equal to blocksize (16)` on a short packet
(`twinx_h3_bpf_migration.t`).

## Change 6: an acknowledged reset ends a stream like an acknowledged finish (#1503)

`src/connection/streams/state.rs`, `StreamsState::reset_acked`: once the
peer acknowledges a RESET_STREAM and the stream is freed, a
`StreamEvent::Finished` is queued, as `received_ack_of` does when the last
byte of a finished stream is acknowledged. The line carries no comment.

### Why

nginx (`ngx_quic_close_stream`) keeps a request stream until its send side
reaches DATA_RECVD or RESET_RECVD, and only then lets an HTTP/3 connection
that sent GOAWAY close (`ngx_quic_shutdown_quic`). twinx waits on
`SendStream::stopped()` for the same moment. Upstream wakes that future on
`Finished` and `Stopped` only, so for a stream twinx had reset it did not
complete until the connection closed.

## Change 7: an acknowledgement due by count waits for the next poll (#2438)

`src/connection/spaces.rs`, `PendingAcks::packet_received` no longer asks for
an ACK-only packet when more ack-eliciting packets than the threshold have
arrived; `PendingAcks::threshold_exceeded` (new) reports it, and
`src/connection/mod.rs`, `Connection::process_payload`, then sets the
`MaxAckDelay` timer to the present instead. ACKs for packets out of order are
still asked for at once. No place carries a comment.

### Why

nginx (`ngx_quic_ack_packet`) posts its push event, so the ACK is written after
the requests of the same packets have been handled and goes with their answers.
Upstream sent it alone while it handled the packets, before a request could
run. quinn's driver transmits, then handles the timers that are due and polls
again; twinx puts that second poll at the end of the runtime's pass
(`Passes` in `src/h3.rs`), where the answers are ready. With nothing to answer
the ACK goes alone in that poll.

## Change 8: a limit on what a stream has queued and unacknowledged (#2492)

`TransportConfig::stream_send_window` (new, no limit by default) bounds the
bytes a stream holds that were written and not acknowledged. `Send::write`
takes no more than the room left (`SendBuffer::unacked`) and otherwise returns
`Blocked` and marks the stream (`window_blocked`); `StreamsState::received_ack_of`
queues one `StreamEvent::Writable` for a marked stream once an acknowledgement
leaves enough room (change 16). A stream blocked this way sends no
STREAM_DATA_BLOCKED. Acknowledged bytes count as room in any order. No place
carries a comment.

### Why

nginx (`ngx_quic_stream_send_chain`, `ngx_quic_handle_stream_ack`) lets a stream
have at most `http3_stream_buffer_size` bytes sent and not acknowledged.
Upstream limits only the whole connection (`send_window`, 10 MB), so all answers
of a connection were held in memory at once.

## Change 9: a run of padding is one frame (#2438)

`src/frame.rs`, `Iter::try_next`: the `FrameType::PADDING` arm skips all the
zero bytes that follow and returns one `Frame::Padding` for them, as
upstream's main branch does. Every reader of the frames skips `Frame::Padding`
before it counts or logs anything, so only the time changes. The test
`a_run_of_padding_is_one_frame` in the same file covers it. No place carries a
comment.

### Why

nginx (`ngx_quic_parse_frame`) skips a run of padding in one loop. Upstream
0.11.19 returned a frame for every zero byte, and with a client that pads its
packets this took a third of the CPU of a request.

## Change 10: a first packet that closes the connection starts the close timer (#2707)

`src/connection/mod.rs`, `Connection::handle_first_packet`: when the first
packet left the connection closed or draining, the timers are stopped and the
close timer is set, as `handle_packet` does for every later packet. No place
carries a comment.

### Why

Upstream only sets the state to `Draining`. Such a connection has no close
timer, so it stays until its idle timeout, which is the server's own because
the client's was never read. After a reload a new worker gets such packets: the
CONNECTION_CLOSE of a client whose first packets went to the old worker. They
then held that worker for up to 75 s at the next reload.

## Change 11: what came before a reset can still be read (#2802)

`src/connection/streams/recv.rs`, `Recv::reset`: the received data is no longer
cleared when nothing of the stream was read yet and the stream is not stopped,
so `Chunks::next` gives the contiguous data first and then `ReadError::Reset`.
The reset still gives the connection's credit for the whole stream at once;
`Chunks::next` therefore counts nothing it reads from a reset stream, and
`Recv::stop` gives no credit for one (upstream gave it a second time). The
comments at these places are changed to say so. The data is held until the
stream is read, stopped or its reset is asked for, at most one stream window
for each stream the peer may open.

### Why

nginx (`ngx_quic_recvmsg`) takes one datagram per event, so a request is read
before the RESET_STREAM in the next datagram and is logged with 400. quinn
handles all waiting datagrams before a task can read the stream, and upstream
then dropped the request, so twinx had nothing to log.

## Change 12: a server's close without an error in the handshake says NO_ERROR (#2759)

`src/connection/mod.rs`, `Connection::close`: when a server closes with code 0
and no reason before the handshake is complete, the CONNECTION_CLOSE is the one
of the transport (type 0x1c) with NO_ERROR, in every packet number space. No
place carries a comment.

### Why

quinn closes a connection dropped in its handshake with the application code 0.
Upstream sends that as APPLICATION_ERROR in Initial and Handshake packets, while
nginx sends NO_ERROR when `client_header_timeout` ends a handshake.

## Change 13: a call deprecated by rustls 0.23.49 is allowed (#3700)

`src/crypto/rustls.rs`: `ring::default_provider()` is still used, with an
`#[allow(deprecated)]`. Nothing else changes. The place carries a comment
naming #3700.

## Change 14: rustls is given the packet number space of handshake data (#3702)

`src/crypto.rs`, `Session::read_handshake` takes the `SpaceId` the data came in
as a further argument. `src/lib.rs` exports `SpaceId`, whose missing doc
comments are added in `src/packet.rs`.
`src/connection/mod.rs`, `Connection::read_crypto`, passes it, and
`src/crypto/rustls.rs` calls `read_hs_in_space()` with it. The changed places
carry a comment naming #3702.

### Why

rustls 0.23.47 deprecated `read_hs()` for `read_hs_in_space()`, which refuses a
handshake message that starts in one packet number space and goes on in another.

## Change 15: sent packets are kept in a ring (#3630)

`src/connection/sent_packets.rs` (new): `SentPackets` takes the place of the
`BTreeMap` in `PacketSpace::sent_packets`. It holds the packets in a `VecDeque`
indexed by packet number. When fewer than one in four slots would hold a packet
and there are more than 64 slots, the oldest packets move to a map, so a packet
that stays unacknowledged does not make the ring grow.

`src/connection/mod.rs`, `Connection::set_due_loss_timer` (new):
`PacketBuilder::finish_and_track` only notes that the loss detection timer is
due, and `Connection::poll_transmit` sets it once for all packets of a
transmit. It does so before the bytes count in `total_sent`: after that, a
server at its anti-amplification limit would stop the timer.

`src/connection/send_buffer.rs`, `SendBuffer::ack`: an acknowledgement of the
oldest data, with no other range waiting, does not go through the range set.

These places carry a comment. The tests are in `sent_packets.rs`,
`send_buffer.rs` (`acked_in_any_order`) and `src/tests/mod.rs`
(`generated_loss_and_reordering`,
`loss_timer_is_set_when_amplification_limit_is_reached`).

### Why

A large answer sends and acknowledges many packets in order. Each took a search
in the map, a new setting of the timer and a pass through the range set.

## Change 16: a blocked stream is woken when half of its window is free (#3630)

`src/connection/streams/state.rs`, `StreamsState::received_ack_of`: a stream
that `stream_send_window` blocked gets its `StreamEvent::Writable` when at most
half of the window is unacknowledged, not at the first free byte. The line
carries a comment naming #3630. A stream blocked by the peer's limits is woken
as before.

### Why

With a wake at the first free byte, a long answer was written in pieces of one
or two packets, each with a wake of its task. Everything sent is acknowledged
in the end, so the wake always comes, with a window of one byte too.

## Tests in ci

ci's unit job runs `cargo test` for twinx only; the tests under `src/tests/`
here need dev-dependencies that are not in twinx's `Cargo.lock`, so they never
run there (#1332). twinx's own tests drive two `quinn_proto::Endpoint`s in
memory and cover the patches instead:

- `a_migration_reports_the_old_address_until_the_new_path_is_validated` (change 3)
- `a_stream_opened_by_the_migrating_packet_keeps_the_old_address_after_validation`
  (change 3, #1329)
- `an_undecryptable_token_is_refused_with_invalid_token` (change 4)
- `the_server_keeps_the_client_first_connection_id_after_new_connection_id`
  (change 5)
- `an_acknowledgement_due_by_count_goes_with_the_answer` (change 7)
- `a_stream_holds_no_more_unacknowledged_than_the_stream_buffer_size` (change 8)
- `frames_before_between_and_after_runs_of_padding_are_all_read` (change 9)
- `a_connection_whose_first_packet_closes_it_ends_after_three_probe_timeouts`
  (change 10)
- `a_request_received_with_its_reset_is_read_first_and_credited_once` (change 11)
- `a_handshake_message_split_over_two_packet_number_spaces_is_an_error` (change 14)
- `an_answer_with_lost_and_reordered_packets_arrives_whole` (change 15)
- `the_loss_timer_is_set_when_the_amplification_limit_is_reached` (change 15)
- `a_blocked_writer_is_woken_when_half_of_its_window_is_free` (change 16)
- `no_answer_hangs_whatever_window_blocks_its_writer` (changes 8 and 16)

A patch that adds a test here adds its twin under twinx's `src/` and names it
in this list; `harness/test_ci.py` checks that every name listed exists.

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
4. Check whether upstream gained a way to read a path's validation state or to
   refuse undecryptable tokens; if so, use it instead of changes 3 and 4.
5. Check whether a server still switches to the client's new connection ID as
   soon as one arrives in the `Frame::NewConnectionId` arm.
6. Re-apply the block in `upgrade_crypto` (`git show` the patch commit of #880),
   the probe change (`git show` the patch commit of #890) and the address and
   token changes (`git show` the patch commit of #906) and the connection ID
   change (`git show` the patch commit of #1413) and the reset event
   (`git show` the patch commit of #1503) and the ACK change (`git show` the
   patch commit of #2438) and the limit for a stream (`git show` the patch
   commit of #2492) and the padding change (`git show` the patch commit of
   #2438 that changes `src/frame.rs`) and the close timer of a first packet
   (`git show` the patch commit of #2707) and the data before a reset
   (`git show` the patch commit of #2802) and the ring of sent packets
   (`git show` the patch commit of #3630) and the wake at half of the window
   (`git show` the patch commit of #3630), each in its own commit,
   then update this file's version and checksum, and write `twinx.patch` anew
   (docs/loop.md). It must hold only these changes.
