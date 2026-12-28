# twinx-engine for WebAssembly

The nginx configuration parser, the directive and variable tables, and the checks of `twinx check` and `twinx explain`, for a browser or node. Each twinx release has it as `twinx-engine-wasm-<version>.tgz`.

The WebAssembly module has to be loaded once before the first call.

### In Node

Give `initSync` the bytes of the module; `init()` without an argument fetches it, which Node cannot do for a file. Save this as `check.mjs`:

```js
import { readFileSync } from "node:fs";
import { check, initSync } from "@shinagawa-web/twinx-engine";

const wasm = import.meta.resolve("@shinagawa-web/twinx-engine/twinx_engine_wasm_bg.wasm");
initSync({ module: readFileSync(new URL(wasm)) });

const text = "events {}\nhttp {\n    include conf.d/*.conf;\n}\n";
const site = "server {\n    listen 8080;\n    prox_pass http://127.0.0.1:3000;\n}\n";
const { error } = check({ "nginx.conf": text, "conf.d/site.conf": site }, "nginx.conf");
console.log(`${error.message} in ${error.file}:${error.line}`);
```

It prints `unknown directive "prox_pass" in conf.d/site.conf:3`.

### In a browser

`init()` fetches `twinx_engine_wasm_bg.wasm` from the directory of the package's script. The import needs a bundler or an import map that names the script.

```js
import init, { check } from "@shinagawa-web/twinx-engine";

await init();
const text = "events {}\nhttp {\n    include conf.d/*.conf;\n}\n";
const site = "server {\n    listen 8080;\n}\n";
const answer = check({ "nginx.conf": text, "conf.d/site.conf": site }, "nginx.conf");
```

## The arguments

`files` maps paths to text, and the second argument names the main file. A file that is not text, such as a MaxMind database, can be given as a `Uint8Array` or an array of byte values. `include` is looked up in `files`, relative to the directory of the main file.

`parse`, `check`, `explain`, `directives` and `variables` take an nginx version as an optional last argument, such as `"1.22"` (a patch number is ignored), from 1.18 to 1.31. It decides which directives and variables exist, where they are allowed and how many arguments they take. Left out, or `"1.30"`, it is nginx 1.30.6, the version `version()` names. Any other value is an error such as `unknown nginx version "1.99"`: `parse` answers `{ error }`, `check` an answer with that `error`, empty lists and `refused: true`, `explain` an answer with that `error` and no server, and `directives` and `variables` an empty list.

`version()` answers `engine`, the version of this package; `nginx`, the default nginx version; `versions`, each nginx minor that can be given, in order, with `minor` (such as `"1.22"`) and `tag`, the nginx release it is read as (such as `"release-1.22.1"`); and `default`, the minor used when none is given.

```js
const old = check({ "nginx.conf": text }, "nginx.conf", "1.18");
```

`check` takes `true` as a fourth argument when `files` holds every file the configuration can name. A certificate or key that is not in `files` is then missing, as for `nginx -t`, and not a note that it could not be checked. The same holds for the file of a `load_module`; its relative path is resolved against `/etc/nginx`, nginx's prefix in the official images, and not against the directory of the configuration.

```js
const strict = check({ "nginx.conf": text }, "nginx.conf", undefined, true);
```

A fifth argument holds what the check cannot see of the server. `mtimes` maps paths of `files` to their modification times, in whole seconds since 1970. They decide the warnings about the binary base `r.conf.bin` that nginx looks for beside an `include r.conf` in a `geo` with `ranges`, such as `stale binary geo range base`, and whether nginx reads that base instead of `r.conf`, which `warnings` then says with nginx's notice `using binary geo range base`; without both times `check` gives none of these and reads `r.conf`. `control_api` is `true` when nginx is started with `-l`, the address of its control API: with `master_process off`, `start` at 1.31 then has the warning `control API unavailable in single process mode`. `globals` is the text given to nginx with `-g`: it is read before the main file, and an error in it is placed `in command line`, at the end of the message. `bpf` is `false` when the kernel does not let nginx use BPF, as in a container without `CAP_BPF`: with `quic_bpf on` and a `listen ... quic reuseport`, nginx then does not start, and `start` holds only `failed to create BPF map (1: Operation not permitted)` and `ngx_quic_bpf_module failed to initialize, check limits`. Without it `check` takes BPF as allowed. `taken` is an array of the TCP ports that another process holds on all IPv4 addresses: nginx does not start when it listens on one of them, and `start` holds only `bind() to 0.0.0.0:8080 failed (98: Address already in use)` and `try again to bind() after 500ms`, five times, and `still could not bind()`. Without it `check` takes every port as free. `unresolved` is an array of the host names that do not resolve on the server: a directive that looks one of them up is refused, as with `host not found in set_real_ip_from "nosuch.invalid"`, and `warnings` says when `ssl_stapling` is ignored because the host of the OCSP responder is one of them. For any other name `check` looks nothing up and says so in `notes`. `missing_dirs` is an array of the absolute paths of directories that do not exist on the server: a `pid`, `error_log` or `access_log` file in or below one is refused, as with `open() "/var/log/site/access.log" failed (2: No such file or directory)`. The files nginx.org's builds open when these directives are not written, `/run/nginx.pid` (`/var/run/nginx.pid` before nginx 1.27), `/var/log/nginx/error.log` and `/var/log/nginx/access.log`, are refused in the same way, but not for a site file, read as what an `http` or `server` block holds, or a configuration with an include that was not given. Without it `check` takes every directory of these files as there. With and without it, a path that is a directory of `files` is refused with `(21: Is a directory)`. `hostname` is the host name of the server: nginx puts it, in lower case, in place of `$hostname` in `server_name`, so `conflicts` then has a `$hostname` and the same name written out. Without it `$hostname` stays as it is written. Anything else in this argument, a time that is not a whole number, a `control_api` or `bpf` that is not `true` or `false`, a `taken` that is not an array of port numbers, an `unresolved` or `missing_dirs` that is not an array of strings, or a `hostname` or `globals` that is not a string, is an `error` in the answer.

```js
const timed = check(files, "nginx.conf", undefined, true, { mtimes: { "r.conf": 1000000000, "r.conf.bin": 1000001000 } });
```

## The answer of `check`

| Field | Holds |
|---|---|
| `error` | the first error, or `null` |
| `notes` | what twinx does not implement, and what could not be checked |
| `warnings` | the warnings nginx prints |
| `ignored` | parameters that are read and have no effect |
| `conflicts` | settings that cancel each other, such as a server name used twice |
| `start` | what nginx writes to its log when it starts, the notices and warnings twinx knows; empty when `refused` is `true`; it ends when nginx has started its processes and can serve, so it has `start cache loader process <pid>` but not what that process logs when it begins its work 60 s later (`http file cache: ...`) nor its exit (`cache loader process <pid> exited with code 0`) |
| `refused` | `true` when `twinx check` would end with exit code 1 for this answer |
| `wrapped` | `true` when the main file has no `http`, `events`, `stream` or `mail` block and was read as the inside of a `server` block (it has a `location`, and everything in it may stand in `server`) or else of an `http` block |

`error` and the entries of the lists have `message`, `file` and `line`. `file` and `line` are `null` when the message has no place.

The check sees only the given files. It has no DNS, users or groups, and it does not try to allocate shared memory zones. TLS files, such as certificates and keys, are checked when they are in `files`: a broken certificate, or a key of another certificate, is an error, as for `nginx -t`. A file, host name or user it would need becomes a note that starts with `not checked:`, `include "..." not read:` or `host "..." not resolved`, not an error.

Some things can be missing only because the file that has them was not given. They are an error in a main file, and a note when `wrapped` is `true` or an `include` that was not read could hold them:

- the `ssl_certificate` of a `listen ... ssl` or of `starttls`, and the key of an `ssl_certificate` (in mail only where TLS is on)
- the log format an `access_log` names, which counts only where a `log_format` defines it before the `access_log`
- the servers of an `upstream`, in http and in stream
- the zone of a `proxy_cache`, `fastcgi_cache`, `scgi_cache` or `uwsgi_cache`
- in stream, the `upstream` that a `proxy_pass` without a port names

A missing certificate in http or stream also stays a note when a server listens on a host name and the default server depends on its address, or when its address also has a `quic` listen and a server on that address has a certificate or `ssl_reject_handshake`.

Give all the files a pattern such as `conf.d/*.conf` matches. With some of them given the `include` counts as read, and a setting in a missing one can make the answer wrong.

## The answer of `explain`

`explain(files, main, request)` says which server and location take a request, why, and the settings in force there. After the nginx version it takes an object with `mtimes`, as `check` does: with both times `explain` answers from the binary base `r.conf.bin` where nginx reads it instead of `r.conf`. The object also takes `hostname`, as `check` does: a `$hostname` in `server_name` then takes the requests for that name. Anything else in that object is an `error` in the answer.

```js
const answer = explain(files, "nginx.conf", { scheme: "http", host: "example.com", method: "GET", path: "/a.php?b=c" });
```

`port` (the port of the scheme when left out) and `headers` (an object of strings, or `null` for a header line without a colon, over HTTP/1 only) are optional. The scheme only gives the port. A `Host` header takes the place of `host` in the choice of the server name.

`check` and `explain` read the configuration as nginx run as root does: a server without `listen` listens on `*:80`.

| Field | Holds |
|---|---|
| `error` | the first error of the configuration, as in `check`, or what is wrong with the request, such as a port no server listens on; or `null` |
| `notes` | as in `check` |
| `status` | the status of the answer when the request is refused before a server is chosen, such as 400; or `null` |
| `server` | `file` and `line`; `reason`: `exact`, `wildcard` or `regex` for the kind of server name that matched, `default_server` or `first` when none did; `name`: the name that matched, or `null`; `address`: the address the request comes in on, or `null` when it is a host name; `default_at`: the place of `listen ... default_server` when that is the reason |
| `location` | `file`, `line` and `args` as written; `reason`: `exact` (`=`), `prefix`, `prefix_no_regex` (`^~`), `regex` or `predicate` (a variable, from nginx 1.31); `adds_slash`: `true` when the request is answered with a redirect to the URI with a slash at its end; `null` when no location matches |
| `settings` | `root` or `alias`, `index`, `try_files`, `limit_except`, `add_header`, `add_trailer` and the proxy, gRPC and FastCGI settings for which reading keeps the place, each with `name`, `value` as written, `file` and `line`; a default has no place |
| `not_evaluated` | each `rewrite`, `if`, `return`, `try_files` and `index` that may change the outcome, and each `location` with a variable whose value `explain` cannot know, taken as not matching, in the form of `settings` |
| `may_differ` | `true` when the final server or location may be another one: something is in `not_evaluated`, an `include` was not read, or a server listens on a host name |

The location is the last one the request reaches after rewrites and internal redirects. When it has `proxy_pass`, the last of `steps` is `uri FILE:LINE URI`, the URI sent upstream, or `uri FILE:LINE unevaluated` when `explain` cannot know it, as with a variable in `proxy_pass`; there is none when `allow` and `deny` refuse the client. `explain` follows `error_page` to a URI, a named location or a URL, more than once only with `recursive_error_pages on`, and does not check the size of the request.

The request can carry `files`, the list of every file and directory on the server, a directory with `/` at its end. With it, a missing file is answered with 404, and a directory without an index file and without `autoindex on` with 403, and `error_page` applies to both. Without it, or where an access rule or `gzip_static`, `mp4` or `flv` may decide, `status` in `answer` is `null`. In a location with `try_files`, `allow` and `deny` come first: a client they refuse is answered with 403, and `status` is `null` when that depends on a `client` that is not given or on `satisfy any`, with the step `access unevaluated`. `auth_basic` with an `auth_basic_user_file`, and `auth_request`, come next: unless one is `off`, `status` is `null` for a client that is not refused, with the step `auth_basic unevaluated` or `auth_request unevaluated`, the first of the two when both are there. With `satisfy any`, a client that `allow` lets in needs neither, and `try_files` is followed; for any other client, or one that is not given, `status` is `null`.

`client` is the address the request comes from, an IPv4 or IPv6 address without a port, not allowed with `unix`. When `host` is a name, it also chooses between `80` and `[::]:80` by its family. With it `$remote_addr`, `$binary_remote_addr` and a `geo` without a source variable are known; without it they are not. They stay unknown when a `set_real_ip_from` of the server or one of its locations holds the address, as nginx may then replace it, and when the address is not of the same family as the address the request comes in on, or that one is a host name.

### A connection to a `stream` server

With the scheme `stream`, `explain` says which server of the `stream` block takes a connection.

```js
const answer = explain(files, "nginx.conf", { scheme: "stream", host: "127.0.0.1", port: 9000 });
```

`host` is the address connected to, and `port` is required. `unix` (the path of a socket, in place of `host` and `port`), `udp` (`true` for a UDP listener), `sni` and `client` (the address the connection comes from, as for a request) are optional. `method`, `path`, `headers`, `version`, `host_header`, `authority`, `files` and `resumed_hostname` are an error.

The answer has the same fields. `location` and `status` are `null`, and:

| Field | Holds |
|---|---|
| `handshake` | `"unrecognized_name"` when the chosen server has `ssl_reject_handshake on` on an address with `listen ... ssl`; `server` is then `null`, or the server that passed the connection to it |
| `server` | the server chosen by `sni`, with `reason` `exact`, `wildcard` or `regex` and the `name` that matched; or else the `default_server` of the address, or its first server, with `reason` `default_server` or `first` and `name` `null` |
| `settings` | each `listen`, `ssl_preread`, and `proxy_pass`, `pass` or `return`, as written, but `proxy_pass` with the values of its variables when they are known |
| `not_evaluated` | each `allow` and `deny` when the first one names addresses and the client is not known, a `pass` with a variable, a `return` or `proxy_pass` with a variable whose value is not known, a `pass` to `0.0.0.0` or `[::]` when another address listens on its port, and what is listed below |
| `steps` | for each `pass` followed, `pass ADDRESS` and then `stream server FILE:LINE`, `http default server FILE:LINE` (the `Host` header or `sni` may choose another server of that address) or `mail server FILE:LINE`; when nginx closes the connection instead, its reason: `port not found for "ADDRESS"`, `cannot pass udp connection`, `cannot pass connection with preread data` (`ssl_preread on` with `listen ... ssl`), `stream pass cycle` (after 10 passes) or, also without a `pass`, `access forbidden by rule`, when `allow` and `deny` refuse the client. As in nginx, a `pass` reaches a `mail` server only at the address its `listen` has, not through a wildcard |
| `answer` | the text of a `return`, with the values of its variables, of the server the last `pass` reaches, in `text`; an empty `text` when nginx closes the connection at a `pass`, or, with `status` 403, when `allow` and `deny` refuse the client; or `null` when there is none or something is in `not_evaluated` |

The variables known in a `return` or `proxy_pass` are `$server_addr` and `$server_port` (from the address connected to, or the one a `pass` names), `$protocol`, `$server_name` and `$nginx_version`, and a `map`, `geo` or `split_clients` of these. `$remote_addr`, `$binary_remote_addr` and a `geo` without a source variable are known when the request has `client`, unless a `set_real_ip_from` of a server the connection goes through holds it.

`allow` and `deny` are those of the server, or of the `stream` level when it has none; `unix:` rules hold for a connection to `unix`. From nginx 1.25 they are those of the default server of the address, which nginx applies before it reads `sni`: a refused connection has that server in `server`.

nginx 1.25 or later chooses the server by `sni` on an address with `listen ... ssl`, where the client is taken to speak TLS; no `sni` is a handshake without a server name. Without `ssl` on the address, it does so when the default server of the address has `ssl_preread on`; the `ssl_preread` of the other servers is not read, and `sni` is then the name in the ClientHello that passes through. `ssl_preread` is not evaluated on an address with `ssl`: `not_evaluated` has the `ssl_preread on` of the chosen server when another server on the address has a name.

### A connection to a `mail` server

With the scheme `mail`, `explain` says which server of the `mail` block takes a connection, and with which protocol and TLS mode.

```js
const answer = explain(files, "nginx.conf", { scheme: "mail", host: "127.0.0.1", port: 143 });
```

`host` is the address connected to, and `port` is required. Every other field of a request is an error, `unix`, `udp`, `sni` and `client` too: the server is chosen by the address alone.

The answer has the same fields. `location`, `status` and `answer` are `null`, `not_evaluated` is empty, and:

| Field | Holds |
|---|---|
| `server` | the server of the address; `reason` is always `first`, and `name` and `default_at` are `null` |
| `settings` | each `listen`, `protocol`, `starttls` when written, `ssl` when it is on (nginx 1.24 and earlier), and `auth_http`, as written; a `protocol` guessed from the port of `listen` has no place |

## Limits

Blocks can be nested 32 deep, includes 128 deep, and the text read through all includes can be 4 MiB. Beyond that the answer is an error. A check blocks its thread: a typical configuration takes about a millisecond, 1 MB of `server` blocks 0.25 to 0.35 seconds and 4 MB about a second. A page that takes any text should call `check` in a worker.

Regular expressions are read as nginx's PCRE2 reads them, with look-around, backreferences, atomic groups and possessive quantifiers. These are valid in nginx but an error here: conditional groups `(?(1)...)`, recursion and subpattern calls, verbs such as `(*UTF8)`, `\X` and `\C`, the flags `J`, `U` and `n` in patterns that need look-around or the like, and look-behind of variable length.

`\p` and `\P` are always an error in `location`. In `map`, `rewrite`, `if` and `server_name` they are read when they name a general category, such as `\p{L}` or `\p{Lu}`. There they are an error with a script, such as `\p{Greek}`, and in patterns that need look-around, backreferences or atomic groups.
