# twinx as a reverse proxy

twinx is a reverse proxy written in Rust. Its configuration is written as nginx's is, and it does what nginx does as a reverse proxy, without the rest of nginx. What it does is what the judged nginx-tests files check.

## What it has

It has:

- Proxying to HTTP/1.1 and HTTP/2 servers, over TLS too, and WebSocket upgrades
- Load balancing by round robin, ip_hash or least_conn, with weights, max_fails and backup servers; kept connections to servers; retries on the next server
- TLS termination: SNI, client certificates, OCSP stapling, session reuse
- HTTP/2 with clients
- proxy_cache
- gzip
- Static files

## PKCS#11 keys

`ssl_certificate_key` takes a key on a PKCS#11 token as nginx does, in http, stream and mail, and so do `proxy_ssl_certificate_key` and the other upstream `*_ssl_certificate_key` directives:

- `engine:pkcs11:<id>`, where the id is a slot and key id (`0:01`, `id_01`, `label_name`) or a `pkcs11:` URI, as libp11's engine reads it
- `store:pkcs11:<uri>`, a `pkcs11:` URI, as pkcs11-provider reads it

twinx does not load OpenSSL engines or providers. It reads the pkcs11 engine and provider sections of openssl.cnf, opens the PKCS#11 module itself with cryptoki, finds the key on the token, and signs with it there; the key does not leave the token.

It reads openssl.cnf from `OPENSSL_CONF`, or `/usr/lib/ssl/openssl.cnf` without it, once per process. It follows `.include` as OpenSSL does: a file, or the `.cnf` and `.conf` files of a directory, with a relative path taken under `OPENSSL_CONF_INCLUDE` or `.pragma includedir` when one is set; a missing file is skipped, and so is every `.include` after the first 1000. Of it, it reads:

- for `engine:`, the engine section whose `engine_id` is `pkcs11`: `MODULE_PATH`, `PIN` and `init`
- for `store:`, the provider section whose `identity` is `pkcs11`: `activate`, `pkcs11-module-path` and `pkcs11-module-token-pin` (a PIN, or `file:` and a path)

Other entries are skipped; `dynamic_path` names the engine's shared object, which twinx does not load.

The module is found in this order:

- `engine:`: `MODULE_PATH`, then the `PKCS11_MODULE_PATH` environment variable
- `store:`: the `PKCS11_PROVIDER_MODULE` environment variable, then `pkcs11-module-path`

Without either, twinx uses p11-kit's proxy module (`p11-kit-proxy.so`), as Debian's libp11 and pkcs11-provider do.

The PIN comes from `pin-value` or `pin-source` in the URI (`pin-source` takes `file:`, a path, or `env:` and a variable name), then from openssl.cnf (`PIN`, `pkcs11-module-token-pin`). For `store:` keys without either, it is the first line of `ssl_password_file`, as nginx passes it to the provider. A `store:` key needs the pkcs11 provider section with `activate = 1`; without it, twinx fails as nginx does, with `OSSL_STORE_open() failed`.

Errors are nginx's. A key that cannot be loaded at start stops twinx with `cannot load certificate key "...": ENGINE_load_private_key() failed` and libp11's error queue as nginx prints it (such as `error:40000065:pkcs11 engine::object not found` and `error:13000080:engine routines::failed loading private key`), or with `OSSL_STORE_load() failed`. A key with variables that cannot be loaded for a connection writes nginx's line to the server's error log, in http and stream: `cannot load certificate key "...": ... while SSL handshaking, client: ..., server: ...`.

Tests:

- `ssl_engine_keys.t` and `ssl_provider_keys.t` of nginx-tests (judged) check `engine:` and `store:` keys on a SoftHSM token
- `extra/twinx_pkcs11_keys.t` checks `store:` keys in http, stream, mail and `proxy_ssl_certificate_key`
- `extra/twinx_pkcs11_errors.t` checks the error lines, at start and for a connection
- `extra/twinx_pkcs11_conf_include.t` checks `.include` in openssl.cnf for both kinds of key

No `differs` note is recorded for PKCS#11 keys.

## What it does not have yet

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

A configuration with a directive twinx does not implement does not start: twinx stops with "directive is not implemented by twinx", or with "unknown directive" for one nginx does not have either. [directives.md](directives.md) lists, per nginx module, the directives twinx accepts when serving and those it does not.

## Out of scope

- nginx's C modules and Lua (lua-nginx-module)
