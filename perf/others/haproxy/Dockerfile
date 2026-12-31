ARG PERF
FROM haproxy:3.4.11@sha256:6dc3d03965d4288ff2633b36459c9f2cc45cf4cebe6bced46cf21d9ea02311ba AS haproxy

FROM ${PERF}
RUN apt-get update && apt-get install -y --no-install-recommends liblua5.4-0 libpcre2-8-0 && rm -rf /var/lib/apt/lists/*
COPY --from=haproxy /usr/local/sbin/haproxy /usr/local/sbin/
RUN haproxy -v
