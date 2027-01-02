# rustls, patched for twinx

Upstream: rustls 0.23.49 from crates.io
(sha256 `4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f`).
Every file here but this one and `twinx.patch` is the published crate, byte for byte, except the
four changes below. twinx uses it through `[patch.crates-io]` in the root `Cargo.toml`.
When a published advisory is fixed in this copy, its RUSTSEC, GHSA or CVE id is
written in this file, because `harness/vendored_advisories.py` stops a release on any other one.

## Change: a server name that is no host name is no error (#2789)

`src/server/hs.rs`, `process_client_hello`: a ClientHello whose server name is
not a valid host name (`.wild.example`, `a..example`, `.`) goes on as one
without a server name. Upstream ends the handshake with `illegal_parameter`.

### Why

nginx goes on with the handshake and picks the server by the name as it was
sent. `Accepted` and the connection give no name for such a ClientHello, so
twinx reads it from the ClientHello itself (`sni` and `hello_name` in
`src/tls.rs`) for `http`, `stream` and HTTP/3. As in nginx, `.wild.example` gets
the server of `*.wild.example`; `a..wild.example` and `.` get the default server.

`$ssl_server_name` holds the name as it was sent in `http` and `stream`. Over
HTTP/3 it comes from the connection, so it is empty for such a name, where nginx
gives the name.

`harness/nginx-tests/extra/twinx_ssl_name_not_a_host.t` tests `http` and `stream`.

## Change: the key exchange group is the first of the client's list (#3700)

`src/server/hs.rs`, `choose_suite_and_kx_group`: the server takes the first group
of the client's list that it has, as up to 0.23.48. Upstream takes P-384 before
X25519 and P-256 since 0.23.49, whatever the order of the client or of
`kx_groups`. A client that sends a key share for X25519 and also lists P-384
would then be asked for a second ClientHello. `NamedGroup::rank` in
`src/msgs/enums.rs` is unused since, so it has an `#[allow(dead_code)]`.

Tests in `src/tls.rs`: `the_group_of_the_key_share_needs_no_second_client_hello`
and `an_upstream_is_offered_an_x25519_key_share`.

## Change: the suite of QUIC's first packets need not be configured (#3738)

`src/crypto/mod.rs`, `CryptoProvider::quic_initial`: when the provider's list has
no QUIC-compatible `TLS13_AES_128_GCM_SHA256`, the one of ring is taken. Upstream
refuses the connection since 0.23.48. QUIC protects its first packets with this
suite whatever suites are configured (RFC 9001, section 5.2), and nginx does so
too when `ssl_conf_command Ciphersuites` leaves it out. The handshake still
chooses only from the provider's list.

`harness/nginx-tests/extra/twinx_h3_ciphersuites.t` tests it.

## Change: application data is encrypted where it was read (#3748)

`ConnectionCommon::in_place` and `write_in_place` (`src/conn.rs`), with what they
need in `src/common_state.rs`, `src/record_layer.rs`, `src/msgs/fragmenter.rs`,
`src/msgs/message/outbound.rs`, `src/crypto/cipher.rs` and
`src/crypto/ring/tls13.rs`. Upstream's writer copies the data into a new buffer
for each record and encrypts it there. `write_in_place` takes these buffers from
the caller, who has read a file into them, encrypts each where it is and queues
it behind what is queued already. `in_place` says how a buffer is laid out: the
bytes left free for the record's head, the most data (`max_fragment_size`) and
the capacity left for the content type and the tag.

It uses the sequence numbers and keys of the connection. When the records and a
key update after them would pass the limit of the key, the key is updated first,
for all of them, where upstream updates it between two records.

It takes all records or encrypts none. It refuses before the handshake is over,
for TLS 1.2 and QUIC, for a cipher without `MessageEncrypter::in_place_room`
(only ring's for TLS 1.3 have it), above the buffer limit, when a new key would
not last for all records, and when a buffer is not laid out as it should be.

Tests: `records_encrypted_in_place_are_those_of_the_usual_way`,
`records_that_cannot_be_encrypted_in_place_are_refused_whole` and
`records_in_place_count_for_the_limit_of_a_key_and_bring_its_update` in
`src/tls.rs`, and `a_file_over_tls_is_read_into_its_records` in `src/http.rs`.

### When this copy can go

rustls 0.24 has `ServerConfig::invalid_sni_policy`, and its `IgnoreAll` is meant
for this. It was read in 0.24.0-dev.4, not tried.
