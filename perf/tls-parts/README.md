# The parts of twinx's TLS

`cargo run --release -- rsa.pem rsa.key ec.pem ec.key` times the server's side of handshakes and of 1 MB, by part, client and server in one process over memory.

`python3 profile_parts.py DIR` sums the profiles of a run of `perf/lib/bench.py --quick --profile` in DIR by part. For that run, `bench.py` needs `--sort dso,sym` and `--percent-limit 0` in its `perf report`.

`groups.sh`, in the perf image with twinx, c.pem and k.pem in `/s`, shows the key exchange group nginx and twinx agree on.
