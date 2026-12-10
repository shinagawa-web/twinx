# twinx-engine for WebAssembly

The nginx configuration parser, the directive and variable tables and the check of `twinx check`, for a browser or node. Each twinx release has it as `twinx-engine-wasm-<version>.tgz`.

```js
import init, { check } from "@shinagawa-web/twinx-engine";

await init();
const answer = check({ "nginx.conf": text, "conf.d/site.conf": site }, "nginx.conf");
```

`files` maps paths to text, and the second argument names the main file. `include` is looked up in `files`, relative to the directory of the main file.

## The answer of `check`

| Field | Holds |
|---|---|
| `error` | the first error, or `null` |
| `notes` | what twinx does not implement, and what could not be checked |
| `warnings` | the warnings nginx prints |
| `ignored` | parameters that are read and have no effect |
| `conflicts` | settings that cancel each other, such as a server name used twice |
| `refused` | `true` when `twinx check` would end with exit code 1 for this answer |
| `wrapped` | `true` when the main file has no `http` or `events` block and was read as the inside of an `http` block |

`error` and the entries of the lists have `message`, `file` and `line`. `file` and `line` are `null` when the message has no place.

The check sees only the given files. It has no DNS, users or groups, and it does not try to allocate shared memory zones. A file, host name or user it would need becomes a note that starts with `not checked:`, `include "..." not read:` or `host "..." not resolved`, not an error.

## Limits

Blocks can be nested 32 deep, includes 128 deep, and the text read through all includes can be 4 MiB. Beyond that the answer is an error. A check blocks its thread: a typical configuration takes about a millisecond, 1 MB of `server` blocks about 5 seconds and 4 MB about a minute. A page that takes any text should call `check` in a worker.
