# Built from the repository's root, with the release binaries in dist/ as the
# release workflow names them.
ARG TARGETARCH

FROM scratch AS twinx-amd64
COPY dist/twinx-*-x86_64-linux-gnu /twinx

FROM scratch AS twinx-arm64
COPY dist/twinx-*-aarch64-linux-gnu /twinx

FROM twinx-${TARGETARCH} AS twinx

# The official image of nginx 1.30.6, the reference twinx is compared with, at
# the digest of its multi-arch index (as harness/nginx-tests/Dockerfile pins
# it); each platform's build takes the modules of its own arch from it.
FROM nginx@sha256:42c68eab6f7e22611786a9fe1d1c019e275c50185bd54b8f75dc2b9184322703 AS nginx

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

LABEL org.opencontainers.image.source="https://github.com/shinagawa-web/twinx"

# twinx looks under /usr/local/twinx/ for what nginx is built to find in
# /etc/nginx, /var/log/nginx and /var/cache/nginx.
RUN set -x \
    && groupadd --system --gid 101 nginx \
    && useradd --system --gid nginx --no-create-home --home /nonexistent --comment "nginx user" --shell /bin/false --uid 101 nginx \
    && apt-get update \
    && apt-get install --no-install-recommends --no-install-suggests -y ca-certificates gettext-base curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/nginx/conf.d /var/log/nginx /usr/share/nginx/html /usr/share/twinx /usr/local/twinx /docker-entrypoint.d \
    && install -d -o nginx -g nginx -m 700 /var/cache/nginx/client_temp /var/cache/nginx/proxy_temp \
    && ln -s /etc/nginx /usr/local/twinx/conf \
    && ln -s /var/log/nginx /usr/local/twinx/logs \
    && ln -s /var/cache/nginx/client_temp /usr/local/twinx/client_body_temp \
    && ln -s /var/cache/nginx/proxy_temp /usr/local/twinx/proxy_temp \
    && ln -s /usr/lib/nginx/modules /etc/nginx/modules \
    && ln -s /etc/nginx/modules /usr/local/twinx/modules \
    && ln -sf /dev/stdout /var/log/nginx/access.log \
    && ln -sf /dev/stderr /var/log/nginx/error.log

# nginx/ holds pkg-oss's debian/nginx.conf and debian/nginx.default.conf
# unchanged (github.com/nginx/pkg-oss at 2bd07c53a97815f0b45fc02b155582eec187dfb5),
# which the official image installs from the nginx package.
COPY packaging/docker/nginx/nginx.conf /etc/nginx/nginx.conf
COPY packaging/docker/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY conf/mime.types /etc/nginx/mime.types
COPY conf/fastcgi_params /etc/nginx/fastcgi_params
COPY packaging/docker/html/ /usr/share/nginx/html/
COPY packaging/docker/nginx/LICENSE /usr/share/doc/twinx/pkg-oss.LICENSE
COPY packaging/docker/entrypoint/LICENSE /usr/share/doc/twinx/docker-nginx.LICENSE
# nginx's dynamic modules, the same files at the same paths as in the official
# image (/etc/nginx/modules links to them, as there), so that load_module finds
# what it finds in nginx. twinx only checks them as nginx does (the file is
# there and is an ELF file); it loads nothing, as its modules are built in.
COPY --from=nginx /usr/lib/nginx/modules /usr/lib/nginx/modules
# The copyright files of the official image's packages those modules come from
# (docker-nginx's stable/debian/Dockerfile at 4b9f658be76820b24e4ef4605413a5c08707a512,
# nginx 1.30.6, installs nginx and nginx-module-{xslt,geoip,image-filter,njs,acme}).
# pkg-oss's debian/Makefile (at 2bd07c53a97815f0b45fc02b155582eec187dfb5) copies
# docs/<package>.copyright to each package's debian/copyright, which
# dh_installdocs installs as /usr/share/doc/<package>/copyright; the slim
# Debian base keeps /usr/share/doc/*/copyright (debuerreotype's .slimify-includes).
# nginx's is its BSD-2-Clause licence; acme's module is under Apache-2.0.
COPY --from=nginx /usr/share/doc/nginx/copyright /usr/share/doc/twinx/nginx.copyright
COPY --from=nginx /usr/share/doc/nginx-module-xslt/copyright /usr/share/doc/twinx/nginx-module-xslt.copyright
COPY --from=nginx /usr/share/doc/nginx-module-geoip/copyright /usr/share/doc/twinx/nginx-module-geoip.copyright
COPY --from=nginx /usr/share/doc/nginx-module-image-filter/copyright /usr/share/doc/twinx/nginx-module-image-filter.copyright
COPY --from=nginx /usr/share/doc/nginx-module-njs/copyright /usr/share/doc/twinx/nginx-module-njs.copyright
COPY --from=nginx /usr/share/doc/nginx-module-acme/copyright /usr/share/doc/twinx/nginx-module-acme.copyright
RUN md5sum /etc/nginx/conf.d/default.conf | cut -d' ' -f1 > /usr/share/twinx/default.conf.md5

COPY packaging/docker/entrypoint/docker-entrypoint.sh /
COPY packaging/docker/entrypoint/10-listen-on-ipv6-by-default.sh /docker-entrypoint.d
COPY packaging/docker/entrypoint/15-local-resolvers.envsh /docker-entrypoint.d
COPY packaging/docker/entrypoint/20-envsubst-on-templates.sh /docker-entrypoint.d
COPY packaging/docker/entrypoint/30-tune-worker-processes.sh /docker-entrypoint.d
COPY --from=twinx --chmod=755 /twinx /usr/sbin/twinx
ENTRYPOINT ["/docker-entrypoint.sh"]

EXPOSE 80

STOPSIGNAL SIGQUIT

CMD ["twinx", "-g", "daemon off;"]
