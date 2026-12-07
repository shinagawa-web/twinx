#!/bin/sh
# usage: check.sh <image>
set -eu
image=$1
page=$(dirname "$0")/html/index.html
id=$(docker run -d -p 127.0.0.1::80 "$image")
trap 'docker rm -f "$id" >/dev/null' EXIT
port=$(docker port "$id" 80/tcp | head -n 1 | sed 's/.*://')
body=$(mktemp)
for _ in $(seq 50); do
    code=$(curl -s -o "$body" -w '%{http_code}' "http://127.0.0.1:$port/") && break
    sleep 0.2
done
if [ "${code:-}" != 200 ] || ! cmp -s "$body" "$page"; then
    echo "GET / answered ${code:-nothing}:" >&2
    head -c 2000 "$body" >&2 || true
    echo "--- docker logs" >&2
    docker logs "$id" >&2 2>&1 || true
    exit 1
fi
echo "GET / answered 200 with the default page"

# Tests the image's nginx.conf with "load_module modules/<file>;" put first and
# prints twinx -t's output; fails as twinx -t fails.
conftest() {
    docker run --rm --entrypoint sh "$image" -c \
        '{ echo "load_module modules/$1;"; cat /etc/nginx/nginx.conf; } > /tmp/load_module.conf && twinx -t -c /tmp/load_module.conf' \
        sh "$1" 2>&1
}

# nginx's modules are where load_module looks for them, as in the official image.
if ! out=$(conftest ngx_http_geoip_module.so); then
    echo "twinx -t refused load_module modules/ngx_http_geoip_module.so:" >&2
    echo "$out" >&2
    exit 1
fi
echo "twinx -t accepted load_module modules/ngx_http_geoip_module.so"

# A module file that is not there fails with nginx's dlopen() text.
missing=/usr/local/twinx/modules/ngx_missing_module.so
want="dlopen() \"$missing\" failed ($missing: cannot open shared object file: No such file or directory)"
if out=$(conftest ngx_missing_module.so) || ! printf '%s\n' "$out" | grep -qF "$want"; then
    echo "twinx -t did not refuse load_module modules/ngx_missing_module.so with: $want" >&2
    echo "$out" >&2
    exit 1
fi
echo "twinx -t refused load_module modules/ngx_missing_module.so as nginx does"
