# Ways to send 1 MB over TLS

A small HTTPS server on rustls that sends one file in one of several ways, to be measured by `perf/lib/bench.py` in the place of twinx.

`cargo build --release`, then `./run.sh TWINX OUT ROUND real` measures nginx and the binary TWINX with AES-256-GCM and AES-128-GCM, and `./run.sh TWINX OUT ROUND way` the ways in `scenarios.py`. OUT must be writable by user 1000. `python3 summary.py OUT/*.json` prints the medians.

A way is `name-records-bits`: `buffered` (rustls's usual API), `unbuffered` (its unbuffered API) or `inplace` (ring on the keys taken out of rustls); how many 16 KB records go into one write; and the AES key's length.
