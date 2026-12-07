# The images nginx-tests run in: Perl for the tests and nginx-tests itself at a
# pinned commit, on top of the reference nginx 1.30.6. The "nginx" target keeps
# nginx to test it; the "twinx" target removes it, so twinx cannot hand the
# tests to the reference it is compared with.
FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703 AS nginx

ARG NGINX_TESTS_COMMIT=cf2b5bf5f98f578a0a3da13c8c507c996f5f74fe

# Besides Perl and its TLS modules, what nginx-tests' files skip without: FCGI
# (fastcgi), SCGI (scgi), memcached with Cache::Memcached and ::Fast (memcached),
# uwsgi with its Python 3 plugin (uwsgi), ffmpeg (mp4, mp4_ssi), CryptX (grpc) and
# Protocol::WebSocket (proxy_websocket).
RUN apt-get update -q \
 && apt-get install -y -q --no-install-recommends perl libio-socket-ssl-perl libnet-ssleay-perl libfcgi-perl git ca-certificates \
      libscgi-perl \
      memcached libcache-memcached-perl libcache-memcached-fast-perl \
      uwsgi-core uwsgi-plugin-python3 \
      ffmpeg \
      libcryptx-perl \
      libprotocol-websocket-perl \
 && git init -q /nginx-tests \
 && git -C /nginx-tests fetch -q --depth 1 https://github.com/nginx/nginx-tests.git "$NGINX_TESTS_COMMIT" \
 && git -C /nginx-tests checkout -q FETCH_HEAD \
 && rm -rf /nginx-tests/.git \
 && apt-get purge -y -q git >/dev/null && apt-get autoremove -y -q >/dev/null \
 && rm -rf /var/lib/apt/lists/*

# The subtests nginx-tests marks unsafe: long or timing-sensitive tests, tests
# that read the error log, that leave processes behind or listen on a wildcard
# address. Each file runs in its own disposable container with no network, so
# they cannot touch the machine running them; nginx and twinx both get them.
ENV TEST_NGINX_UNSAFE=1

COPY tap.pl /nginx-tests/tap.pl

# Subtests named in Perl's random hash order get a fixed one, for nginx and twinx.
COPY order.pl /tmp/order.pl
RUN perl /tmp/order.pl && rm /tmp/order.pl

# twinx's own tests, beside nginx-tests' files: behaviour nginx-tests does not
# check, written in its style and checked against nginx 1.30.6.
COPY extra/ /tmp/extra/
RUN find /tmp/extra -maxdepth 2 -type f -regex '/tmp/extra/\(pending/\)?[^/]*\.t' \
      -exec cp -t /nginx-tests/ {} + \
 && rm -rf /tmp/extra

# nginx's dynamic modules in /usr/lib/nginx/modules stay, as the release image
# has them: the tests that load them (twinx_geoip.t, twinx_variable_names.t,
# twinx_directives.t) find the same files in both images, so twinx can check a
# load_module file as nginx does, a missing one included (#1018, #1044).
# Without the nginx binary they cannot serve anything.
FROM nginx AS twinx
RUN rm -rf /usr/sbin/nginx /usr/sbin/nginx-debug /etc/nginx /docker-entrypoint.sh /docker-entrypoint.d
COPY rename.pl /tmp/rename.pl
RUN perl /tmp/rename.pl && rm /tmp/rename.pl
ENTRYPOINT []
